"""Range-bound ADTs, pagination predicates, SID collection, and safe primitive parsers (`arodonata.reports._collector_range`)."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, assert_never

from arodonata.core.models.common import parse_cp_publish_timestamp, to_naive_utc
from arodonata.core.ports import ApiPort
from arodonata.reports.models import (
    OwnedSession,
    RangeScope,
    ReportScope,
    ReportWarning,
    ReportWarningCode,
    SessionScope,
    _normalize_known_sids,
)

_RANGE_EARLY_STOP_MARGIN = timedelta(minutes=5)
_RANGE_EARLY_STOP_PAGE_LIMIT = 100


@dataclass(frozen=True, slots=True)
class DateRange:
    """Published session range bounded purely by UTC datetimes."""

    from_date: datetime | None
    to_date: datetime | None


@dataclass(frozen=True, slots=True)
class SessionRange:
    """Published session range bounded purely by reference session UIDs."""

    from_session: str | None
    to_session: str | None


@dataclass(frozen=True, slots=True)
class HybridRange:
    """Published session range combining datetime bounds and session UID bounds."""

    from_date: datetime | None
    to_date: datetime | None
    from_session: str | None
    to_session: str | None


RangeBounds = DateRange | SessionRange | HybridRange


def _classify_range_bounds(scope: RangeScope) -> RangeBounds:
    has_dates = scope.from_date is not None or scope.to_date is not None
    has_sessions = scope.from_session is not None or scope.to_session is not None
    if has_dates and has_sessions:
        return HybridRange(
            from_date=scope.from_date,
            to_date=scope.to_date,
            from_session=scope.from_session,
            to_session=scope.to_session,
        )
    if has_sessions:
        return SessionRange(from_session=scope.from_session, to_session=scope.to_session)
    return DateRange(from_date=scope.from_date, to_date=scope.to_date)


def _parse_bool_flag(val: Any, *, default: bool) -> bool:
    """Safely parse Check Point boolean values (handling `'false'`, `'0'`, `'no'`, etc.)."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes", "on", "enabled"):
            return True
        if norm in ("false", "0", "no", "off", "disabled", ""):
            return False
    return default


def _parse_strict_int(val: Any, *, default: int) -> int:
    """Parse an integer safely, rejecting `bool` and non-numeric strings without raising."""
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val) if val.is_integer() else default
    if isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            return default
        try:
            return int(cleaned)
        except ValueError:
            return default
    return default


def _parse_nonneg_int(val: Any, *, default: int = 0) -> int:
    """Parse a non-negative integer safely, rejecting `bool` and non-numeric/negative values."""
    parsed = _parse_strict_int(val, default=default)
    return parsed if parsed >= 0 else default


def _build_range_stop_predicate(scope: RangeScope) -> Callable[[list[dict[str, Any]]], bool] | None:
    """Stop descending `show-sessions` pagination once a full page is monotone descending past `from_date`."""
    bounds = _classify_range_bounds(scope)
    match bounds:
        case DateRange(from_date=from_dt):
            if from_dt is None:
                return None
            from_utc = to_naive_utc(from_dt)
            if from_utc is None:
                return None
            cutoff = from_utc - _RANGE_EARLY_STOP_MARGIN

            def _stop_when(page_items: list[dict[str, Any]]) -> bool:
                dts: list[datetime] = []
                for item in page_items:
                    if not isinstance(item, dict):
                        continue
                    dt = parse_cp_publish_timestamp(item.get("publish-time") or item.get("last-modify-time"))
                    if dt is not None:
                        dts.append(dt)
                if len(dts) < 2 or dts[0] <= dts[-1]:
                    return False
                if not all(dts[i] >= dts[i + 1] for i in range(len(dts) - 1)):
                    return False
                return dts[-1] < cutoff

            return _stop_when
        case SessionRange() | HybridRange():
            return None
        case _ as unreachable:
            assert_never(unreachable)


def _supports_stop_when(api: ApiPort) -> bool:
    """Return True if `api.api_query` accepts a `stop_when` keyword argument."""
    try:
        params = inspect.signature(api.api_query).parameters
    except (TypeError, ValueError):
        return False
    return "stop_when" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _collect_scope_known_sids(
    validated_scopes: Sequence[ReportScope],
    extra_known_sids: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Collect and normalize all caller-supplied SIDs across `SessionScope.owned_sessions` and `extra_known_sids`."""
    raw_sids: list[str] = list(extra_known_sids or ())
    for scope in validated_scopes:
        if not isinstance(scope, SessionScope) or scope.owned_sessions is None:
            continue
        owned_raw = scope.owned_sessions
        candidates: list[OwnedSession]
        if isinstance(owned_raw, OwnedSession):
            candidates = [owned_raw]
        elif isinstance(owned_raw, dict):
            candidates = list(owned_raw.values())
        else:
            candidates = list(owned_raw)
        for owned in candidates:
            if owned.sid:
                raw_sids.append(owned.sid)
    return _normalize_known_sids(raw_sids)


def _filter_range_sessions(
    sessions: list[dict[str, Any]],
    scope: RangeScope,
    *,
    warnings: list[ReportWarning] | None = None,
    mgmt_name: str | None = None,
    domain: str | None = None,
) -> list[dict[str, Any]]:
    """Filter `show-sessions` objects by exact UTC publish timestamp and optional `from_session` / `to_session`."""
    with_ts: list[tuple[datetime | None, int, dict[str, Any]]] = []
    for idx, s in enumerate(sessions):
        pub_dt = parse_cp_publish_timestamp(s.get("publish-time") or s.get("last-modify-time"))
        with_ts.append((pub_dt, idx, s))

    uid_to_dt: dict[str, datetime] = {str(s.get("uid")): dt for dt, _, s in with_ts if dt is not None and s.get("uid")}

    bounds = _classify_range_bounds(scope)
    from_bound_dt: datetime | None = None
    to_bound_dt: datetime | None = None
    from_sess: str | None = None
    to_sess: str | None = None

    match bounds:
        case DateRange(from_date=f_dt, to_date=t_dt):
            from_bound_dt = to_naive_utc(f_dt)
            to_bound_dt = to_naive_utc(t_dt)
        case SessionRange(from_session=f_uid, to_session=t_uid):
            from_sess = f_uid
            to_sess = t_uid
        case HybridRange(from_date=f_dt, to_date=t_dt, from_session=f_uid, to_session=t_uid):
            from_bound_dt = to_naive_utc(f_dt)
            to_bound_dt = to_naive_utc(t_dt)
            from_sess = f_uid
            to_sess = t_uid
        case _ as unreachable:
            assert_never(unreachable)

    # Fail closed if a requested session bound is missing or lacks a parseable timestamp.
    if from_sess and from_sess not in uid_to_dt:
        return []
    if to_sess and to_sess not in uid_to_dt:
        return []

    if from_sess:
        s_dt = uid_to_dt[from_sess]
        from_bound_dt = max(from_bound_dt, s_dt) if from_bound_dt is not None else s_dt
    if to_sess:
        s_dt = uid_to_dt[to_sess]
        to_bound_dt = min(to_bound_dt, s_dt) if to_bound_dt is not None else s_dt

    if from_bound_dt is not None and to_bound_dt is not None and from_bound_dt > to_bound_dt:
        if warnings is not None:
            eff_mgmt = mgmt_name if mgmt_name is not None else scope.mgmt_name
            eff_dom = domain if domain is not None else (scope.domain or None)
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.RANGE_BOUNDS_INVERTED,
                    mgmt_name=eff_mgmt,
                    domain=eff_dom,
                    message=(
                        f"Inverted RangeScope bounds resolved in {eff_mgmt}:{eff_dom or ''}: "
                        f"effective lower bound ({from_bound_dt.isoformat()}Z) is newer than "
                        f"upper bound ({to_bound_dt.isoformat()}Z); returning empty selection."
                    ),
                )
            )
        return []

    filtered: list[dict[str, Any]] = []
    for pub_dt, _idx, s in with_ts:
        if from_bound_dt is not None and (pub_dt is None or pub_dt < from_bound_dt):
            continue
        if to_bound_dt is not None and (pub_dt is None or pub_dt > to_bound_dt):
            continue
        filtered.append(s)

    return filtered


__all__ = [
    "DateRange",
    "HybridRange",
    "RangeBounds",
    "SessionRange",
    "_RANGE_EARLY_STOP_MARGIN",
    "_RANGE_EARLY_STOP_PAGE_LIMIT",
    "_build_range_stop_predicate",
    "_classify_range_bounds",
    "_collect_scope_known_sids",
    "_filter_range_sessions",
    "_parse_bool_flag",
    "_parse_nonneg_int",
    "_parse_strict_int",
    "_supports_stop_when",
]
