"""Strict fail-closed input validation helpers for CPCRUD (`arodonata.cpcrud._validation`)."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.errors import ValidationError


class DiffSafetyError(ValidationError):
    """Raised when an incremental diff violates Check Point safety invariants."""


_ALLOWED_POSITION_DICT_KEYS: frozenset[str] = frozenset({"top", "bottom", "above", "below"})


def require_strict_int(
    value: Any,
    *,
    field_name: str,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Validate that `value` is an exact `int` (never `bool` or `float`) within optional bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an int (not bool), got {value!r}.")
    if min_value is not None and value < min_value:
        raise ValidationError(f"{field_name} must be >= {min_value}, got {value!r}.")
    if max_value is not None and value > max_value:
        raise ValidationError(f"{field_name} must be <= {max_value}, got {value!r}.")
    return value


def require_strict_bool(value: Any, *, field_name: str) -> bool:
    """Validate that `value` is strictly a `bool` (never coercing `'false'` or integers)."""
    if not isinstance(value, bool):
        raise ValidationError(f"{field_name} must be a bool, got {value!r}.")
    return value


def reject_bool_field(value: Any, *, field_name: str) -> None:
    """Reject `bool` values for string/numeric service fields so `port=True` never coerces to `'True'` (`DA-022`)."""
    if isinstance(value, bool):
        raise ValidationError(f"{field_name} must not be a bool, got {value!r}.")


def extract_strict_bool(
    mapping: Mapping[str, Any],
    kebab_key: str,
    snake_key: str | None = None,
) -> bool | None:
    """Read an optional boolean field by kebab/snake key and fail closed if non-`None` and non-`bool`."""
    if snake_key is not None and snake_key in mapping:
        val = mapping[snake_key]
    elif kebab_key in mapping:
        val = mapping[kebab_key]
    else:
        return None
    if val is None:
        return None
    return require_strict_bool(val, field_name=kebab_key)


def extract_strict_int(
    mapping: Mapping[str, Any],
    kebab_key: str,
    snake_key: str | None = None,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int | None:
    """Read an optional integer field by kebab/snake key and fail closed on `bool`/out-of-range."""
    if snake_key is not None and snake_key in mapping:
        val = mapping[snake_key]
    elif kebab_key in mapping:
        val = mapping[kebab_key]
    else:
        return None
    if val is None:
        return None
    return require_strict_int(val, field_name=kebab_key, min_value=min_value, max_value=max_value)


def require_positive_finite_timeout(value: Any, *, field_name: str = "timeout") -> float:
    """Validate that `value` is a finite positive number (never `bool`, `<= 0`, `nan`, or `inf`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field_name} must be a positive finite number, got {value!r}.")
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise ValidationError(f"{field_name} must be finite and > 0, got {value!r}.")
    return num


def require_non_blank_identifier(value: Any, *, field_name: str) -> str:
    """Validate that `value` is a non-empty, non-whitespace string free of NUL bytes."""
    if not isinstance(value, str) or "\x00" in value or not value.strip():
        raise ValidationError(f"{field_name} must be a non-empty string without whitespace-only or NUL characters.")
    return value.strip()


def validate_rule_position(requested_position: Any) -> str | int | dict[str, str]:
    """Validate and normalize a CPCRUD rule `position` value fail-closed."""
    pos = "bottom" if requested_position is None else requested_position
    if isinstance(pos, bool):
        raise ValidationError(f"Rule position must not be bool, got {pos!r}.")
    if isinstance(pos, int):
        return require_strict_int(pos, field_name="position", min_value=1)
    if isinstance(pos, str):
        clean = pos.strip()
        low = clean.lower()
        if low in ("top", "bottom"):
            return low
        if clean.isascii() and clean.isdigit():
            return require_strict_int(int(clean), field_name="position", min_value=1)
        raise ValidationError(
            f"Unsupported rule position {requested_position!r}; expected 'top', 'bottom', or positive integer."
        )
    if isinstance(pos, Mapping):
        if len(pos) != 1:
            raise ValidationError(f"Dict rule position must contain exactly one anchor key, got {dict(pos)!r}.")
        raw_k, raw_v = next(iter(pos.items()))
        if not isinstance(raw_k, str):
            raise ValidationError(f"Rule position key must be a string, got {raw_k!r}.")
        key = raw_k.strip().lower()
        if key not in _ALLOWED_POSITION_DICT_KEYS:
            raise ValidationError(
                f"Unknown rule position key {raw_k!r}; expected one of {sorted(_ALLOWED_POSITION_DICT_KEYS)}."
            )
        if not isinstance(raw_v, str) or "\x00" in raw_v or not raw_v.strip():
            raise ValidationError(f"Rule position {key!r} anchor must be a non-empty string, got {raw_v!r}.")
        return {key: raw_v.strip()}
    raise ValidationError(f"Invalid rule position type {type(pos).__name__}: {pos!r}.")


def validate_member_items(field_key: str, raw_items: Any) -> list[str]:
    """Reject non-string, empty, or whitespace-only member references."""
    if raw_items is None:
        return []
    if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes)):
        raise DiffSafetyError(f"{field_key!r} must be a sequence of non-empty strings, got {type(raw_items).__name__}.")
    cleaned: list[str] = []
    for item in raw_items:
        if not isinstance(item, str) or "\x00" in item or not item.strip():
            raise DiffSafetyError(f"Refusing empty or whitespace-only item in {field_key!r}: {item!r}.")
        cleaned.append(item.strip())
    return cleaned


def check_no_contradictory_delta(field_key: str, adds: Sequence[str], removes: Sequence[str]) -> None:
    """Reject incremental `{add, remove}` mappings that both add and remove the same item."""
    if not adds or not removes:
        return
    remove_set = set(removes)
    overlap = list(dict.fromkeys(item for item in adds if item in remove_set))
    if overlap:
        raise DiffSafetyError(
            f"Contradictory incremental delta on {field_key!r}: {overlap!r} appear in both 'add' and 'remove'."
        )


def extract_add_url_list(spec: Mapping[str, Any]) -> list[str]:
    """Extract initial `url-list` entries from a list or `{add, remove}` mapping."""
    raw_urls = spec.get("url-list") if "url-list" in spec else spec.get("url_list")
    if isinstance(raw_urls, list):
        return list(dict.fromkeys(str(u).strip() for u in raw_urls if str(u).strip()))
    if isinstance(raw_urls, Mapping):
        raw_add = raw_urls.get("add")
        if isinstance(raw_add, list):
            return list(dict.fromkeys(str(u).strip() for u in raw_add if str(u).strip()))
    return []


def apply_service_bounds_fields(payload: dict[str, Any], spec: Mapping[str, Any]) -> None:
    """Populate strict ICMP (`0..255`) and `session-timeout` (`>= 0`) fields onto `payload`."""
    for kebab_k, snake_k, min_v, max_v in (
        ("icmp-type", "icmp_type", 0, 255),
        ("icmp-code", "icmp_code", 0, 255),
        ("session-timeout", "session_timeout", 0, None),
    ):
        val = extract_strict_int(spec, kebab_k, snake_k, min_value=min_v, max_value=max_v)
        if val is not None:
            payload[kebab_k] = val


__all__ = [
    "DiffSafetyError",
    "apply_service_bounds_fields",
    "check_no_contradictory_delta",
    "extract_add_url_list",
    "extract_strict_bool",
    "extract_strict_int",
    "require_non_blank_identifier",
    "require_positive_finite_timeout",
    "require_strict_bool",
    "require_strict_int",
    "validate_member_items",
    "validate_rule_position",
]
