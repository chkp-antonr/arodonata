"""Stateful synchronous Check Point `show-logs` emulator, `logs/` overlays, and seeding."""

from __future__ import annotations

import copy
import json
from collections import Counter, OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from arodonata.core.models.common import ApiCallResult

from ._emulator_models import cp_error, cp_ok
from ._overlays import validate_safe_token
from ._replay_log_filter import LogFilterSyntaxError, compile_log_filter, matches_log_filter

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock

MAX_LOG_CURSORS = 256

_V19_NEW_QUERY_KEYS: frozenset[str] = frozenset(
    {"filter", "time-frame", "custom-start", "custom-end", "max-logs-per-request", "top", "type", "log-servers"}
)
_V21_EXTRA_KEYS: frozenset[str] = frozenset({"returned-fields", "show-total-record-count", "group", "sort"})
_VALID_TIME_FRAMES: frozenset[str] = frozenset(
    {
        "last-hour",
        "today",
        "last-24-hours",
        "yesterday",
        "this-week",
        "last-7-days",
        "this-month",
        "last-30-days",
        "all-time",
        "custom",
    }
)
_TOP_FIELD_MAP: dict[str, str] = {
    "sources": "src",
    "destinations": "dst",
    "services": "service",
    "actions": "action",
    "blades": "blade",
    "origins": "orig",
    "users": "user",
    "applications": "resource",
    "access_rules": "rule_name",
    "log_types": "type",
}


@dataclass
class LogCursor:
    """Frozen cursor state for two-phase `show-logs` (`new-query` -> `query-id`) pagination."""

    query_id: str
    domain: str
    entries: list[dict[str, Any]]
    offset: int
    page_size: int
    total: int


@dataclass
class LogEmulatorState:
    """In-memory log storage, active cursors, and optional deterministic reference clock."""

    base_logs_by_domain: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    logs_by_domain: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    replaced_domains: set[str] = field(default_factory=set)
    cursors: OrderedDict[str, LogCursor] = field(default_factory=OrderedDict)
    cursor_seq: int = 0
    seed_seq: int = 0
    reference_time: datetime | None = None


def parse_reference_time(value: datetime | str | None) -> datetime | None:
    """Parse a timezone-aware UTC/offset `reference_time` or `None` to clear."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("reference_time datetime must be timezone-aware")
        return value.astimezone(UTC)
    if isinstance(value, str):
        return _parse_iso_timestamp(value, param_name="reference_time")
    raise ValueError("reference_time must be an ISO-8601 string, timezone-aware datetime, or None")


def _parse_iso_timestamp(raw: Any, *, param_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Parameter '{param_name}' must be a valid ISO-8601 timestamp string")
    text = raw.strip()
    if text[-1] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Parameter '{param_name}' is not a valid ISO-8601 timestamp: {raw!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"Parameter '{param_name}' must include timezone offset or 'Z'")
    return dt.astimezone(UTC)


def _extract_explicit_posix_ms(time_val: Any) -> int:
    if isinstance(time_val, Mapping):
        if "posix" in time_val:
            posix = time_val["posix"]
            if isinstance(posix, bool) or not isinstance(posix, (int, float)):
                raise ValueError("Log entry 'time.posix' must be numeric")
            return int(posix) if abs(posix) >= 10_000_000_000 else int(posix * 1000)
        if "iso-8601" in time_val:
            dt = _parse_iso_timestamp(time_val["iso-8601"], param_name="time.iso-8601")
            return int(dt.timestamp() * 1000)
        raise ValueError("Log entry 'time' mapping must contain 'posix' or 'iso-8601'")
    if isinstance(time_val, str):
        dt = _parse_iso_timestamp(time_val, param_name="time")
        return int(dt.timestamp() * 1000)
    if isinstance(time_val, (int, float)) and not isinstance(time_val, bool):
        return int(time_val) if abs(time_val) >= 10_000_000_000 else int(time_val * 1000)
    raise ValueError("Log entry 'time' must be a mapping, ISO-8601 string, or numeric epoch")


def _validate_log_entry(
    raw: Any,
    *,
    default_id_prefix: str | None = None,
    seq: int = 0,
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("Each log entry must be a JSON object")
    entry = copy.deepcopy(dict(raw))
    raw_id = entry.get("id")
    if raw_id is None:
        if default_id_prefix is None:
            raise ValueError("Log entry is missing required non-empty 'id'")
        entry["id"] = f"{default_id_prefix}-{seq:06d}"
    elif not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError("Log entry 'id' must be a non-empty string")
    if "relative_age_seconds" in entry:
        age = entry["relative_age_seconds"]
        if isinstance(age, bool) or not isinstance(age, int) or age < 0:
            raise ValueError("Log entry 'relative_age_seconds' must be a non-negative integer")
    if "time" in entry:
        _extract_explicit_posix_ms(entry["time"])
    return entry


def _upsert_entries(target: list[dict[str, Any]], incoming: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, int] = {str(item["id"]): idx for idx, item in enumerate(target)}
    out = list(target)
    for item in incoming:
        item_id = str(item["id"])
        if item_id in by_id:
            out[by_id[item_id]] = copy.deepcopy(item)
        else:
            by_id[item_id] = len(out)
            out.append(copy.deepcopy(item))
    return out


def _read_overlay_file(path: Path) -> tuple[list[dict[str, Any]], bool]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    replace = False
    if isinstance(payload, list):
        raw_entries = payload
    elif isinstance(payload, Mapping):
        raw_replace = payload.get("__replace__", False)
        if not isinstance(raw_replace, bool):
            raise ValueError(f"Invalid '__replace__' flag in {path.name}: must be boolean")
        replace = raw_replace
        raw_entries = payload.get("logs", [])
        if not isinstance(raw_entries, list):
            raise ValueError(f"Invalid 'logs' list in {path.name}")
    else:
        raise ValueError(f"Log overlay {path.name} must be a JSON list or object")
    validated = [_validate_log_entry(item) for item in raw_entries]
    return validated, replace


def _safe_child_json(logs_dir: Path, stem: str) -> Path:
    validate_safe_token(stem, field_name="log file")
    resolved_root = logs_dir.resolve()
    candidate = (resolved_root / f"{stem}.json").resolve()
    if not candidate.is_relative_to(resolved_root):
        raise ValueError(f"Unsafe log overlay path: {stem!r}")
    return candidate


def init_log_state(mock: FileReplayApiMock) -> None:
    """Load base and overlay `logs/` directories into immutable `base_logs_by_domain`."""
    user_domains = [d for d in mock._domain_data if d != "Global"]
    logs_by_domain: dict[str, list[dict[str, Any]]] = {d: [] for d in user_domains}
    logs_dirs: Sequence[Path] = getattr(mock, "_logs_dirs", ())

    for logs_dir in logs_dirs:
        if not logs_dir.is_dir():
            continue
        for json_file in sorted(logs_dir.glob("*.json")):
            validate_safe_token(json_file.stem, field_name="log file")
            if not json_file.resolve().is_relative_to(logs_dir.resolve()):
                raise ValueError(f"Unsafe log overlay file path: {json_file.name!r}")

        all_path = _safe_child_json(logs_dir, "all")
        if all_path.is_file():
            all_entries, all_replace = _read_overlay_file(all_path)
            if all_replace:
                for d in user_domains:
                    logs_by_domain[d] = []
            for entry in all_entries:
                target_dom = entry.get("domain")
                if target_dom is not None:
                    dom_str = str(target_dom)
                    validate_safe_token(dom_str, field_name="domain")
                    if dom_str in logs_by_domain:
                        logs_by_domain[dom_str] = _upsert_entries(logs_by_domain[dom_str], [entry])
                else:
                    for d in user_domains:
                        logs_by_domain[d] = _upsert_entries(logs_by_domain[d], [entry])

        for dom in user_domains:
            dom_path = _safe_child_json(logs_dir, dom)
            if not dom_path.is_file():
                continue
            dom_entries, dom_replace = _read_overlay_file(dom_path)
            if dom_replace:
                logs_by_domain[dom] = [copy.deepcopy(e) for e in dom_entries]
            else:
                logs_by_domain[dom] = _upsert_entries(logs_by_domain[dom], dom_entries)

    mock._log_state = LogEmulatorState(
        base_logs_by_domain=copy.deepcopy(logs_by_domain),
        logs_by_domain=copy.deepcopy(logs_by_domain),
    )


def snapshot_log_state(mock: FileReplayApiMock) -> LogEmulatorState | None:
    """Capture an isolated deep copy of `mock._log_state`."""
    state: LogEmulatorState | None = getattr(mock, "_log_state", None)
    return copy.deepcopy(state) if isinstance(state, LogEmulatorState) else None


def restore_log_state(mock: FileReplayApiMock, snap: Any) -> None:
    """Restore `mock._log_state` from a snapshot (handling `None` safely for legacy subclasses)."""
    if isinstance(snap, LogEmulatorState):
        mock._log_state = copy.deepcopy(snap)
        return
    cur: LogEmulatorState | None = getattr(mock, "_log_state", None)
    if isinstance(cur, LogEmulatorState):
        reset_log_state(mock)


def reset_log_state(mock: FileReplayApiMock) -> None:
    """Reset in-memory logs, cursors, and reference clock from cached baseline with zero disk I/O."""
    state: LogEmulatorState | None = getattr(mock, "_log_state", None)
    if not isinstance(state, LogEmulatorState):
        return
    state.logs_by_domain = copy.deepcopy(state.base_logs_by_domain)
    state.replaced_domains.clear()
    state.cursors.clear()
    state.cursor_seq = 0
    state.seed_seq = 0
    state.reference_time = None


def _ensure_log_state(mock: FileReplayApiMock) -> LogEmulatorState:
    state: LogEmulatorState | None = getattr(mock, "_log_state", None)
    if not isinstance(state, LogEmulatorState):
        init_log_state(mock)
        state = mock._log_state
    if not isinstance(state, LogEmulatorState):
        raise RuntimeError("Failed to initialize LogEmulatorState")
    return state


def seed_logs(
    mock: FileReplayApiMock,
    domain: str,
    entries: Sequence[Mapping[str, Any]],
    *,
    replace: bool = False,
) -> list[dict[str, Any]]:
    """Append/upsert or replace in-memory log entries for `domain` atomically."""
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        raise ValueError("Parameter 'entries' must be a sequence of log entry mappings")
    norm_dom = mock._normalize_domain(domain)
    if norm_dom == "System Data":
        raise ValueError("Cannot seed logs directly into System Data domain")
    if norm_dom not in mock._domain_data or norm_dom == "Global":
        raise LookupError(f"Domain [{domain}] not found")

    state = _ensure_log_state(mock)
    next_seq = state.seed_seq
    validated: list[dict[str, Any]] = []
    for raw in entries:
        next_seq += 1
        validated.append(_validate_log_entry(raw, default_id_prefix=f"log-seed-{norm_dom.lower()}", seq=next_seq))

    state.seed_seq = next_seq
    if replace:
        state.logs_by_domain[norm_dom] = [copy.deepcopy(e) for e in validated]
        state.replaced_domains.add(norm_dom)
    else:
        existing = state.logs_by_domain.setdefault(norm_dom, [])
        state.logs_by_domain[norm_dom] = _upsert_entries(existing, validated)
    return [copy.deepcopy(e) for e in validated]


def set_log_reference_time(mock: FileReplayApiMock, reference_time: datetime | str | None) -> datetime | None:
    """Pin or clear the deterministic UTC clock used to materialize `relative_age_seconds`."""
    parsed = parse_reference_time(reference_time)
    state = _ensure_log_state(mock)
    state.reference_time = parsed
    return parsed


def handle_testing_seed_logs(mock: FileReplayApiMock, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
    """Handle `POST /__testing__/seed` payloads containing `logs` and/or `reference_time`."""
    if any(
        k in payload for k in ("gateway", "gateway_name_or_uid", "patch", "collection_command", "command", "object")
    ):
        return (
            400,
            {"code": "err_validation_failed", "message": "Cannot mix log seeding with gateway/object seeding"},
        )

    has_logs = "logs" in payload
    has_ref_time = "reference_time" in payload
    result: dict[str, Any] = {"status": "ok"}

    if has_ref_time:
        try:
            parsed_ref = parse_reference_time(payload["reference_time"])
        except ValueError as exc:
            return 400, {"code": "err_validation_failed", "message": str(exc)}
    else:
        parsed_ref = None

    if has_logs:
        raw_domain = payload.get("domain")
        if not isinstance(raw_domain, str) or not raw_domain.strip():
            return 400, {"code": "err_validation_failed", "message": "Parameter 'domain' is required for 'logs'"}
        raw_replace = payload.get("replace", False)
        if not isinstance(raw_replace, bool):
            return 400, {"code": "err_validation_failed", "message": "Parameter 'replace' must be a boolean"}
        raw_logs = payload.get("logs")
        if not isinstance(raw_logs, list):
            return 400, {"code": "err_validation_failed", "message": "Parameter 'logs' must be a JSON array"}
        try:
            stored = seed_logs(mock, raw_domain, raw_logs, replace=raw_replace)
        except LookupError as exc:
            return 404, {"code": "generic_err_object_not_found", "message": str(exc)}
        except ValueError as exc:
            return 400, {"code": "err_validation_failed", "message": str(exc)}
        result["domain"] = mock._normalize_domain(raw_domain)
        result["seeded_count"] = len(stored)
        result["replace"] = raw_replace

    if has_ref_time:
        set_log_reference_time(mock, parsed_ref)
        result["reference_time"] = parsed_ref.strftime("%Y-%m-%dT%H:%M:%SZ") if parsed_ref is not None else None

    return 200, result


def _parse_bounded_int(raw: Any, *, name: str, lo: int, hi: int) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be an integer between {lo} and {hi}")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        val = int(raw.strip())
    else:
        raise ValueError(f"Parameter '{name}' must be an integer between {lo} and {hi}")
    if val < lo or val > hi:
        raise ValueError(f"Parameter '{name}' must be between {lo} and {hi}")
    return val


def _time_window_bounds(
    time_frame: str, ref_now: datetime, custom_start: datetime | None, custom_end: datetime | None
) -> tuple[int | None, int | None]:
    end_ms = int(ref_now.timestamp() * 1000)
    if time_frame == "all-time":
        return None, None
    if time_frame == "custom":
        assert custom_start is not None and custom_end is not None
        return int(custom_start.timestamp() * 1000), int(custom_end.timestamp() * 1000)
    deltas = {
        "last-hour": timedelta(hours=1),
        "last-24-hours": timedelta(hours=24),
        "last-7-days": timedelta(days=7),
        "last-30-days": timedelta(days=30),
    }
    if time_frame in deltas:
        return int((ref_now - deltas[time_frame]).timestamp() * 1000), end_ms
    day_start = ref_now.replace(hour=0, minute=0, second=0, microsecond=0)
    if time_frame == "today":
        return int(day_start.timestamp() * 1000), end_ms
    if time_frame == "yesterday":
        return int((day_start - timedelta(days=1)).timestamp() * 1000), int(day_start.timestamp() * 1000) - 1
    if time_frame == "this-week":
        return int((day_start - timedelta(days=day_start.weekday())).timestamp() * 1000), end_ms
    return int(day_start.replace(day=1).timestamp() * 1000), end_ms


def _materialize_entry(raw: Mapping[str, Any], ref_now: datetime) -> tuple[dict[str, Any], int]:
    entry = copy.deepcopy(dict(raw))
    if "time" in entry:
        entry.pop("relative_age_seconds", None)
        return entry, _extract_explicit_posix_ms(entry["time"])
    dt = (ref_now - timedelta(seconds=int(entry.pop("relative_age_seconds", 0)))).astimezone(UTC)
    posix_ms = int(dt.timestamp() * 1000)
    entry["time"] = {"iso-8601": dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "posix": posix_ms}
    return entry, posix_ms


def _bad_param(msg: str) -> ApiCallResult:
    return cp_error("generic_err_invalid_parameter", msg, status_code=400)


def _handle_query_id(state: LogEmulatorState, dom_name: str, raw_qid: Any) -> ApiCallResult:
    if not isinstance(raw_qid, str) or not raw_qid.strip():
        return _bad_param("Parameter 'query-id' must be a non-empty string")
    cursor = state.cursors.get(raw_qid)
    if cursor is None or cursor.domain != dom_name:
        return cp_error("generic_err_object_not_found", f"Query [{raw_qid}] not found", status_code=404)
    state.cursors.move_to_end(raw_qid)
    if cursor.offset >= cursor.total:
        return cp_ok(
            {"from": 0, "to": 0, "total": cursor.total, "logs-count": 0, "query-id": cursor.query_id, "logs": []}
        )
    start, end = cursor.offset, min(cursor.offset + cursor.page_size, cursor.total)
    page = copy.deepcopy(cursor.entries[start:end])
    cursor.offset = end
    return cp_ok(
        {
            "from": start + 1,
            "to": end,
            "total": cursor.total,
            "logs-count": len(page),
            "query-id": cursor.query_id,
            "logs": page,
        }
    )


def handle_show_logs(
    mock: FileReplayApiMock,
    dom_name: str,
    req: Mapping[str, Any],
    *,
    binding: Any = None,
) -> ApiCallResult:
    """Execute synchronous Check Point `show-logs` (`new-query` or `query-id`)."""
    del binding
    state = _ensure_log_state(mock)

    if dom_name != "System Data" and dom_name not in mock._domain_data:
        return cp_error("generic_err_object_not_found", f"Domain [{dom_name}] not found", status_code=404)

    has_qid = "query-id" in req
    has_new = "new-query" in req
    if has_qid and has_new:
        return _bad_param("Specify either 'new-query' or 'query-id', not both")
    if not has_qid and not has_new:
        return _bad_param("Either 'new-query' or 'query-id' is required")
    if has_qid:
        return _handle_query_id(state, dom_name, req.get("query-id"))

    nq = req.get("new-query")
    if not isinstance(nq, Mapping):
        return _bad_param("Parameter 'new-query' must be an object")

    is_v21_plus = mock.api_version in ("v2.1", "v2.2")
    allowed_keys = _V19_NEW_QUERY_KEYS | (_V21_EXTRA_KEYS if is_v21_plus else frozenset())
    for key in nq:
        if key not in allowed_keys:
            return cp_error("generic_err_invalid_parameter_name", f"Unrecognized parameter [{key}]", status_code=400)

    time_frame = nq.get("time-frame", "last-24-hours")
    if not isinstance(time_frame, str) or time_frame not in _VALID_TIME_FRAMES:
        return _bad_param(f"Invalid time-frame [{time_frame!r}]")

    try:
        c_start = _parse_iso_timestamp(nq["custom-start"], param_name="custom-start") if "custom-start" in nq else None
        c_end = _parse_iso_timestamp(nq["custom-end"], param_name="custom-end") if "custom-end" in nq else None
        if time_frame == "custom":
            if c_start is None or c_end is None:
                raise ValueError("Parameters 'custom-start' and 'custom-end' are required for time-frame 'custom'")
            if c_start > c_end:
                raise ValueError("Parameter 'custom-start' must not be after 'custom-end'")
        page_size = _parse_bounded_int(nq.get("max-logs-per-request", 100), name="max-logs-per-request", lo=1, hi=100)
    except ValueError as exc:
        return _bad_param(str(exc))

    log_type = nq.get("type", "logs")
    allowed_types = ("logs", "audit", "all") if is_v21_plus else ("logs", "audit")
    if not isinstance(log_type, str) or log_type not in allowed_types:
        return _bad_param(f"Invalid log type [{log_type!r}]")

    raw_servers = nq.get("log-servers")
    server_filter: set[str] | None = None
    if raw_servers is not None:
        if not isinstance(raw_servers, list) or not all(isinstance(s, str) and s.strip() for s in raw_servers):
            return _bad_param("Parameter 'log-servers' must be a list of strings")
        lowered = [s.strip().casefold() for s in raw_servers]
        if "all" in lowered:
            if len(lowered) > 1:
                return _bad_param("Cannot combine 'all' with specific log-servers")
        elif lowered:
            server_filter = set(lowered)

    top_spec: tuple[str, int] | None = None
    if "top" in nq:
        top_raw = nq["top"]
        if not isinstance(top_raw, Mapping):
            return _bad_param("Parameter 'top' must be an object")
        top_field = top_raw.get("field")
        if not isinstance(top_field, str) or top_field not in _TOP_FIELD_MAP:
            return _bad_param(f"Invalid top field [{top_field!r}]")
        try:
            top_count = _parse_bounded_int(top_raw.get("count", 10), name="top.count", lo=1, hi=50)
        except ValueError as exc:
            return _bad_param(str(exc))
        top_spec = (_TOP_FIELD_MAP[top_field], top_count)

    returned_fields: list[str] | None = None
    if "returned-fields" in nq:
        rf = nq["returned-fields"]
        if not isinstance(rf, list) or not all(isinstance(f, str) and f.strip() for f in rf):
            return _bad_param("Parameter 'returned-fields' must be a list of strings")
        if rf:
            returned_fields = list(rf)

    if "show-total-record-count" in nq and not isinstance(nq["show-total-record-count"], bool):
        return _bad_param("Parameter 'show-total-record-count' must be boolean")

    if "group" in nq and not isinstance(nq["group"], Mapping):
        return _bad_param("Parameter 'group' must be an object")

    sort_spec: list[tuple[str, bool]] = []
    if "sort" in nq:
        raw_sort = nq["sort"]
        if not isinstance(raw_sort, list):
            return _bad_param("Parameter 'sort' must be a list")
        for item in raw_sort:
            if not isinstance(item, Mapping) or not isinstance(item.get("field"), str) or not item["field"].strip():
                return _bad_param("Each 'sort' item requires a 'field' string")
            order = item.get("order", "desc")
            if order not in ("asc", "desc"):
                return _bad_param(f"Invalid sort order [{order!r}]")
            sort_spec.append((item["field"], order == "desc"))

    raw_filter = nq.get("filter", "")
    try:
        compiled_filter = compile_log_filter(raw_filter if raw_filter is not None else "")
    except LogFilterSyntaxError as exc:
        return _bad_param(str(exc))

    ref_now = state.reference_time or datetime.now(UTC)
    win_start_ms, win_end_ms = _time_window_bounds(time_frame, ref_now, c_start, c_end)

    source_pairs: list[tuple[str, dict[str, Any]]] = []
    if dom_name == "System Data":
        for d_key in sorted(state.logs_by_domain):
            for row in state.logs_by_domain[d_key]:
                source_pairs.append((d_key, row))
    else:
        for row in state.logs_by_domain.get(dom_name, ()):
            source_pairs.append((dom_name, row))

    matched: list[tuple[int, str, dict[str, Any]]] = []
    for owner_dom, raw_entry in source_pairs:
        entry, posix_ms = _materialize_entry(raw_entry, ref_now)
        if win_start_ms is not None and posix_ms < win_start_ms:
            continue
        if win_end_ms is not None and posix_ms > win_end_ms:
            continue
        entry_type = str(entry.get("type") or "Log")
        if log_type == "logs" and entry_type.casefold() == "audit":
            continue
        if log_type == "audit" and entry_type.casefold() != "audit":
            continue
        if server_filter is not None:
            candidates = {
                str(entry.get("orig") or "").casefold(),
                str(entry.get("log_server") or "").casefold(),
                owner_dom.casefold(),
            }
            if not (candidates & server_filter):
                continue
        if not matches_log_filter(entry, compiled_filter):
            continue
        matched.append((posix_ms, str(entry.get("id") or ""), entry))

    matched.sort(key=lambda t: (-t[0], t[1]))
    if sort_spec:
        for field_name, descending in reversed(sort_spec):
            matched.sort(key=lambda t: str(t[2].get(field_name, "")), reverse=descending)

    ordered_entries = [item[2] for item in matched]
    if top_spec is not None:
        top_key, top_count = top_spec
        counts = Counter(str(e.get(top_key)) for e in ordered_entries if e.get(top_key) is not None)
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top_count]
        return cp_ok(
            {"top-results": [{"value": val, "count": cnt} for val, cnt in ranked], "total": len(ordered_entries)}
        )

    if returned_fields is not None:
        keep = set(returned_fields) | {"id"}
        ordered_entries = [{k: v for k, v in e.items() if k in keep} for e in ordered_entries]

    state.cursor_seq += 1
    qid = f"log-q-{state.cursor_seq:06d}"
    total = len(ordered_entries)
    first_end = min(page_size, total)
    page = copy.deepcopy(ordered_entries[:first_end])
    state.cursors[qid] = LogCursor(
        query_id=qid, domain=dom_name, entries=ordered_entries, offset=first_end, page_size=page_size, total=total
    )
    state.cursors.move_to_end(qid)
    while len(state.cursors) > MAX_LOG_CURSORS:
        state.cursors.popitem(last=False)

    return cp_ok(
        {
            "from": 1 if page else 0,
            "to": first_end,
            "total": total,
            "logs-count": len(page),
            "query-id": qid,
            "logs": page,
        }
    )
