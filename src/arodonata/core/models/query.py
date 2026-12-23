"""Typed cache query models (`RawFilter`, `CacheQueryBase`, `ObjectQuery`, `ServiceQuery`) and pure-Python evaluators."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic import ValidationError as PydanticValidationError

from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService

RAW_FILTER_PATH_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\Z")
RAW_FILTER_MAX_PATH_LENGTH = 128
RAW_FILTER_MAX_DEPTH = 8

RawFilterOp = Literal[
    "eq",
    "ne",
    "contains",
    "icontains",
    "in",
    "exists",
    "any_eq",
    "any_contains",
    "any_icontains",
]

VALID_RAW_FILTER_OPS: frozenset[str] = frozenset(
    {
        "eq",
        "ne",
        "contains",
        "icontains",
        "in",
        "exists",
        "any_eq",
        "any_contains",
        "any_icontains",
    }
)

ALLOWED_ORDER_BY_FIELDS: frozenset[str] = frozenset(
    {
        "name",
        "uid",
        "type",
        "domain_name",
        "mgmt_name",
        "updated_at",
    }
)

_ScalarValue = str | int | float | bool


def _is_valid_scalar(val: Any) -> bool:
    """Return `True` if `val` is a finite JSON scalar (`str`, `int`, `float`, or `bool`)."""
    if isinstance(val, bool):
        return True
    if isinstance(val, str):
        return True
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _validate_raw_filter_path(path: Any) -> str:
    """Validate a Check Point JSON dot-separated path against the strict allow-list."""
    if not isinstance(path, str) or not path:
        raise ValidationError("RawFilter.path must be a non-empty string")
    if len(path) > RAW_FILTER_MAX_PATH_LENGTH:
        raise ValidationError(f"RawFilter.path exceeds max length {RAW_FILTER_MAX_PATH_LENGTH}: {len(path)}")
    if not RAW_FILTER_PATH_RE.match(path):
        raise ValidationError(
            f"RawFilter.path {path!r} contains disallowed characters; "
            "expected dot-separated segments matching [A-Za-z0-9_-]+"
        )
    segments = path.split(".")
    if len(segments) > RAW_FILTER_MAX_DEPTH:
        raise ValidationError(f"RawFilter.path depth {len(segments)} exceeds max depth {RAW_FILTER_MAX_DEPTH}")
    return path


def _validate_raw_filter_op_value(op: Any, value: Any) -> tuple[RawFilterOp, Any]:
    """Validate `(op, value)` compatibility fail-closed and return normalized `(op, value)`."""
    if not isinstance(op, str) or op not in VALID_RAW_FILTER_OPS:
        raise ValidationError(f"Unsupported RawFilter operator {op!r}; allowed: {sorted(VALID_RAW_FILTER_OPS)}")

    if op == "exists":
        if value is None:
            return "exists", True
        if not isinstance(value, bool):
            raise ValidationError(f"RawFilter(op='exists') requires a bool value, got {type(value).__name__}")
        return "exists", value

    if op in ("eq", "ne"):
        if value is not None and not _is_valid_scalar(value):
            raise ValidationError(
                f"RawFilter(op={op!r}) requires a finite scalar (str/int/float/bool) or None, "
                f"got {type(value).__name__}"
            )
        return op, value  # type: ignore[return-value]

    if op in ("contains", "icontains", "any_contains", "any_icontains"):
        if not isinstance(value, str) or not value:
            raise ValidationError(f"RawFilter(op={op!r}) requires a non-empty str value")
        return op, value  # type: ignore[return-value]

    if op == "any_eq":
        if not _is_valid_scalar(value):
            raise ValidationError(
                f"RawFilter(op='any_eq') requires a finite scalar (str/int/float/bool), got {type(value).__name__}"
            )
        return "any_eq", value

    # op == "in"
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise ValidationError(
            f"RawFilter(op='in') requires a sequence of scalars (not str/bytes), got {type(value).__name__}"
        )
    items: list[_ScalarValue] = []
    for item in value:
        if not _is_valid_scalar(item):
            raise ValidationError(
                f"RawFilter(op='in') elements must be finite scalars (str/int/float/bool), got {type(item).__name__}"
            )
        items.append(item)
    return "in", tuple(items)


class RawFilter(BaseModel):
    """Typed, SQL-injection-safe predicate against Check Point `raw_data` JSON attributes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    op: RawFilterOp
    value: Any = None

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except PydanticValidationError as exc:
            raise ValidationError(str(exc)) from exc

    @classmethod
    def model_validate(
        cls,
        obj: Any,
        *,
        strict: bool | None = None,
        extra: Literal["allow", "ignore", "forbid"] | None = None,
        from_attributes: bool | None = None,
        context: Any | None = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> RawFilter:
        try:
            return super().model_validate(
                obj,
                strict=strict,
                extra=extra,
                from_attributes=from_attributes,
                context=context,
                by_alias=by_alias,
                by_name=by_name,
            )
        except PydanticValidationError as exc:
            raise ValidationError(str(exc)) from exc

    @model_validator(mode="before")
    @classmethod
    def _validate_inputs(cls, data: Any) -> Any:
        if not isinstance(data, Mapping):
            raise ValidationError("RawFilter expects a mapping of (path, op, value)")
        extra_keys = set(data.keys()) - {"path", "op", "value"}
        if extra_keys:
            raise ValidationError(f"Unexpected RawFilter field(s): {sorted(extra_keys)}")
        if "path" not in data or "op" not in data:
            raise ValidationError("RawFilter requires both 'path' and 'op'")
        path = _validate_raw_filter_path(data["path"])
        op_raw = data["op"]
        val_raw = data.get("value", True if op_raw == "exists" else None)
        op, val = _validate_raw_filter_op_value(op_raw, val_raw)
        return {"path": path, "op": op, "value": val}

    @property
    def segments(self) -> tuple[str, ...]:
        """Return validated dot-split path segments."""
        return tuple(self.path.split("."))


def _coerce_optional_str_tuple(raw: Any, field_name: str) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, Sequence):
        raise ValidationError(f"{field_name} must be a sequence of strings, got {type(raw).__name__}")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValidationError(f"{field_name} elements must be str, got {type(item).__name__}")
        out.append(item)
    return tuple(out)


def _validate_order_by(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ("name", "uid")
    if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, Sequence):
        raise ValidationError(f"order_by must be a sequence of field names, got {type(raw).__name__}")
    items = list(raw)
    if not items:
        raise ValidationError("order_by must not be empty")
    normalized: list[str] = []
    for entry in items:
        if not isinstance(entry, str) or not entry:
            raise ValidationError("order_by entries must be non-empty strings")
        col_name = entry[1:] if entry.startswith("-") else entry
        if col_name not in ALLOWED_ORDER_BY_FIELDS:
            raise ValidationError(
                f"Unsupported order_by field {entry!r}; allowed: {sorted(ALLOWED_ORDER_BY_FIELDS)} "
                "(optional '-' prefix for descending)"
            )
        normalized.append(entry)
    return tuple(normalized)


def _validate_raw_filters(raw: Any) -> tuple[RawFilter, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, Sequence):
        raise ValidationError(f"raw_filters must be a sequence of RawFilter, got {type(raw).__name__}")
    out: list[RawFilter] = []
    for item in raw:
        if isinstance(item, RawFilter):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(RawFilter.model_validate(item))
        else:
            raise ValidationError(f"raw_filters elements must be RawFilter instances, got {type(item).__name__}")
    return tuple(out)


def _validate_non_negative_int(raw: Any, field_name: str, *, allow_none: bool) -> int | None:
    if raw is None:
        if allow_none:
            return None
        raise ValidationError(f"{field_name} must be a non-negative integer, got None")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValidationError(f"{field_name} must be an integer, got {type(raw).__name__}")
    if raw < 0:
        raise ValidationError(f"{field_name} must be >= 0, got {raw}")
    return raw


class CacheQueryBase(BaseModel):
    """Shared frozen cache query predicates for network objects and services."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mgmt_name: str | None = None
    domain_name: str | None = None
    domains: Sequence[str] | None = None
    types: Sequence[str] | None = None
    names: Sequence[str] | None = None
    uids: Sequence[str] | None = None
    tags: Sequence[str] | None = None
    name_pattern: str | None = None
    exclude_global: bool = False
    case_insensitive: bool = False
    match_identifiers: bool = False
    raw_filters: Sequence[RawFilter] = Field(default=())
    limit: int | None = None
    # Examined-row budget for streams that still need a Python post-filter after SQL compilation;
    # enforced only on post-filtered streams, ignored when the query compiles fully into SQL.
    max_scanned_rows: int | None = None
    offset: int = 0
    order_by: Sequence[str] = Field(default=("name", "uid"))

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except PydanticValidationError as exc:
            raise ValidationError(str(exc)) from exc

    @classmethod
    def model_validate(
        cls,
        obj: Any,
        *,
        strict: bool | None = None,
        extra: Literal["allow", "ignore", "forbid"] | None = None,
        from_attributes: bool | None = None,
        context: Any | None = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Any:
        try:
            return super().model_validate(
                obj,
                strict=strict,
                extra=extra,
                from_attributes=from_attributes,
                context=context,
                by_alias=by_alias,
                by_name=by_name,
            )
        except PydanticValidationError as exc:
            raise ValidationError(str(exc)) from exc

    @classmethod
    def _allowed_field_names(cls) -> frozenset[str]:
        return frozenset(cls.model_fields.keys())

    @model_validator(mode="before")
    @classmethod
    def _validate_query_inputs(cls, data: Any) -> Any:
        if not isinstance(data, Mapping):
            raise ValidationError(f"{cls.__name__} expects a mapping of query fields")
        extra_keys = set(data.keys()) - cls._allowed_field_names()
        if extra_keys:
            raise ValidationError(f"Unexpected {cls.__name__} field(s): {sorted(extra_keys)}")

        cleaned: dict[str, Any] = dict(data)
        for str_field in ("mgmt_name", "domain_name", "name_pattern"):
            val = cleaned.get(str_field)
            if val is not None and not isinstance(val, str):
                raise ValidationError(f"{str_field} must be str or None, got {type(val).__name__}")

        if "exclude_global" in cleaned and not isinstance(cleaned["exclude_global"], bool):
            raise ValidationError(f"exclude_global must be bool, got {type(cleaned['exclude_global']).__name__}")
        if "case_insensitive" in cleaned and not isinstance(cleaned["case_insensitive"], bool):
            raise ValidationError(f"case_insensitive must be bool, got {type(cleaned['case_insensitive']).__name__}")
        if "match_identifiers" in cleaned and not isinstance(cleaned["match_identifiers"], bool):
            raise ValidationError(f"match_identifiers must be bool, got {type(cleaned['match_identifiers']).__name__}")

        for seq_field in ("domains", "types", "names", "uids", "tags"):
            if seq_field in cleaned:
                cleaned[seq_field] = _coerce_optional_str_tuple(cleaned[seq_field], seq_field)

        if cleaned.get("domain_name") is not None and cleaned.get("domains") is not None:
            raise ValidationError("Cannot specify both 'domain_name' and 'domains' on the same query")

        if "raw_filters" in cleaned:
            cleaned["raw_filters"] = _validate_raw_filters(cleaned["raw_filters"])

        if "limit" in cleaned:
            cleaned["limit"] = _validate_non_negative_int(cleaned["limit"], "limit", allow_none=True)

        if "max_scanned_rows" in cleaned:
            cleaned["max_scanned_rows"] = _validate_non_negative_int(
                cleaned["max_scanned_rows"], "max_scanned_rows", allow_none=True
            )

        if "offset" in cleaned:
            cleaned["offset"] = _validate_non_negative_int(cleaned["offset"], "offset", allow_none=False)

        if "order_by" in cleaned:
            cleaned["order_by"] = _validate_order_by(cleaned["order_by"])

        return cleaned


class ObjectQuery(CacheQueryBase):
    """Typed cache read query for `arodonata_objects` (`CPObject`)."""


class ServiceQuery(CacheQueryBase):
    """Typed cache read query for `arodonata_services` (`CPService`)."""

    port: str | None = None
    protocol: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _validate_service_fields(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            for str_field in ("port", "protocol"):
                val = data.get(str_field)
                if val is not None and not isinstance(val, str):
                    raise ValidationError(f"{str_field} must be str or None, got {type(val).__name__}")
        return data


# ---------------------------------------------------------------------------
# Pure-Python Query Evaluators (zero SQLAlchemy dependency)
# ---------------------------------------------------------------------------


def _json_scalar_eq(actual: Any, expected: Any) -> bool:
    """Compare two JSON scalar values strictly without bool/int/str coercion."""
    if isinstance(expected, bool):
        return isinstance(actual, bool) and actual is expected
    if isinstance(actual, bool):
        return False
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return bool(actual == expected)
    if isinstance(expected, str) and isinstance(actual, str):
        return actual == expected
    return False


def _extract_json_path(raw_data: Mapping[str, Any], segments: tuple[str, ...]) -> tuple[bool, Any]:
    """Traverse `raw_data` along `segments`, returning `(found, value)`."""
    cur: Any = raw_data
    for seg in segments:
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        else:
            return False, None
    return True, cur


def matches_raw_filter(raw_data: Mapping[str, Any], rf: RawFilter) -> bool:
    """Evaluate a single `RawFilter` against a Check Point `raw_data` dictionary."""
    found, actual = _extract_json_path(raw_data, rf.segments)
    op = rf.op
    val = rf.value

    if op == "exists":
        present = found and actual is not None
        return present if bool(val) else not present

    if op == "eq":
        if val is None:
            return (not found) or (actual is None)
        if not found or actual is None:
            return False
        return _json_scalar_eq(actual, val)

    if op == "ne":
        if val is None:
            return found and actual is not None
        if not found or actual is None:
            return False
        return not _json_scalar_eq(actual, val)

    if op == "contains":
        return found and isinstance(actual, str) and (val in actual)

    if op == "icontains":
        return found and isinstance(actual, str) and (val.lower() in actual.lower())

    if op == "in":
        if not found or actual is None:
            return False
        return any(_json_scalar_eq(actual, cand) for cand in val)

    if op == "any_eq":
        return found and isinstance(actual, list) and any(_json_scalar_eq(el, val) for el in actual)

    if op == "any_contains":
        return found and isinstance(actual, list) and any(isinstance(el, str) and val in el for el in actual)

    # op == "any_icontains"
    needle = val.lower()
    return found and isinstance(actual, list) and any(isinstance(el, str) and needle in el.lower() for el in actual)


def matches_name_pattern(name: str, pattern: str) -> bool:
    """Match `name` case-insensitively against `pattern` (substring or `*`/`?` glob)."""
    pat_lower = pattern.lower()
    name_lower = name.lower()
    if "*" not in pat_lower and "?" not in pat_lower:
        return pat_lower in name_lower
    regex_parts: list[str] = [r"\A"]
    for ch in pat_lower:
        if ch == "*":
            regex_parts.append(".*")
        elif ch == "?":
            regex_parts.append(".")
        else:
            regex_parts.append(re.escape(ch))
    regex_parts.append(r"\Z")
    return re.match("".join(regex_parts), name_lower, flags=re.DOTALL) is not None


def _matches_base_query(entity: CPObject | CPService, query: CacheQueryBase) -> bool:
    """Evaluate all shared `CacheQueryBase` predicates against `entity`."""
    if query.mgmt_name is not None and entity.mgmt_name != query.mgmt_name:
        return False
    if query.domain_name is not None:
        if entity.domain_name != query.domain_name:
            return False
    elif query.exclude_global and entity.domain_name == "Global":
        return False
    if query.domains is not None and entity.domain_name not in query.domains:
        return False
    if query.types is not None and entity.type not in query.types:
        return False
    if query.names is not None:
        if query.case_insensitive:
            if entity.name.lower() not in {n.lower() for n in query.names}:
                return False
        elif entity.name not in query.names:
            return False
    if query.uids is not None:
        if query.case_insensitive:
            if entity.uid.lower() not in {u.lower() for u in query.uids}:
                return False
        elif entity.uid not in query.uids:
            return False
    if query.tags is not None:
        if not query.tags:
            return False
        tag_set = {t.lower() for t in query.tags}
        if not any(t.lower() in tag_set for t in entity.tags):
            return False
    if query.name_pattern is not None and not matches_name_pattern(entity.name, query.name_pattern):
        if not query.match_identifiers:
            return False
        comp_id = getattr(entity, "object_id", "") or getattr(entity, "service_id", "")
        candidates = [entity.id] + ([comp_id] if comp_id else [])
        if not any(matches_name_pattern(candidate, query.name_pattern) for candidate in candidates):
            return False
    return all(matches_raw_filter(entity.raw_data, rf) for rf in query.raw_filters)


def matches_object_query(obj: CPObject, query: ObjectQuery) -> bool:
    """Return `True` if `obj` satisfies every predicate in `query`."""
    return _matches_base_query(obj, query)


def matches_service_query(svc: CPService, query: ServiceQuery) -> bool:
    """Return `True` if `svc` satisfies every predicate in `query`."""
    if not _matches_base_query(svc, query):
        return False
    if query.port is not None and svc.port != query.port:
        return False
    return not (query.protocol is not None and (svc.protocol is None or svc.protocol.lower() != query.protocol.lower()))


def effective_order_by(order_by: Sequence[str]) -> tuple[tuple[str, bool], ...]:
    """Parse `order_by` into `(column_name, is_desc)` pairs with deterministic `uid` tie-breaker."""
    parsed: list[tuple[str, bool]] = []
    seen_cols: set[str] = set()
    for entry in order_by:
        is_desc = entry.startswith("-")
        col_name = entry[1:] if is_desc else entry
        if col_name not in seen_cols:
            parsed.append((col_name, is_desc))
            seen_cols.add(col_name)
    if "uid" not in seen_cols:
        parsed.append(("uid", False))
    return tuple(parsed)


def sort_entities_by_order[TEntity: (CPObject, CPService)](
    items: Sequence[TEntity],
    order_by: Sequence[str],
) -> list[TEntity]:
    """Sort `items` deterministically by `order_by` (matching SQL `ORDER BY` with `uid` tie-breaker)."""
    result = list(items)
    for col_name, is_desc in reversed(effective_order_by(order_by)):
        if col_name == "updated_at":
            result.sort(
                key=lambda item: getattr(item, col_name) or datetime.min,
                reverse=is_desc,
            )
        else:
            result.sort(
                key=lambda item: str(getattr(item, col_name) or ""),
                reverse=is_desc,
            )
    return result


__all__ = [
    "ALLOWED_ORDER_BY_FIELDS",
    "RAW_FILTER_MAX_DEPTH",
    "RAW_FILTER_MAX_PATH_LENGTH",
    "RAW_FILTER_PATH_RE",
    "VALID_RAW_FILTER_OPS",
    "CacheQueryBase",
    "ObjectQuery",
    "RawFilter",
    "RawFilterOp",
    "ServiceQuery",
    "effective_order_by",
    "matches_name_pattern",
    "matches_object_query",
    "matches_raw_filter",
    "matches_service_query",
    "sort_entities_by_order",
]
