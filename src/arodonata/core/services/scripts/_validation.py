"""Validation and metadata-matching helpers for Check Point Script Repository operations."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

from arodonata.core.errors import (
    RepositoryScriptPermissionError,
    RepositoryScriptUnsupportedError,
    ValidationError,
)
from arodonata.core.models.scripts import RepositoryScript, RepositoryScriptStatus


def _metadata_matches(
    existing: RepositoryScript,
    *,
    comments: str | None,
    color: str | None,
    tags: Sequence[str] | None,
) -> bool:
    """Return True if all explicitly supplied metadata fields match `existing`."""
    if comments is not None and existing.comments != comments:
        return False
    if color is not None and existing.color.strip().lower() != color.strip().lower():
        return False
    if tags is not None:
        expected_tags = sorted(str(t).strip() for t in tags if str(t).strip())
        existing_tags = sorted(t.strip() for t in existing.tags if t.strip())
        if existing_tags != expected_tags:
            return False
    return True


def validate_script_ref(value: Any, *, label: str = "script_name_or_uid") -> str:
    """Validate non-blank script name or UID string without NUL bytes."""
    if not isinstance(value, str) or "\x00" in value or not value.strip():
        raise ValidationError(f"{label} must be a non-blank string without NUL bytes.")
    return value.strip()


def validate_script_body(value: Any) -> str:
    """Validate non-blank repository script body string without NUL bytes."""
    if not isinstance(value, str) or "\x00" in value or not value.strip():
        raise ValidationError("script_body must be a non-blank string without NUL bytes.")
    return value


def validate_strictly_positive_int(value: Any, *, label: str) -> int:
    """Validate strictly positive integer rejecting booleans (`isinstance(True, int)`)."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{label} must be a positive integer (got {value!r}).")
    return value


def validate_optional_timeout(value: Any, *, label: str = "timeout") -> float | None:
    """Validate optional finite positive numeric timeout, rejecting booleans, NaN, and Inf."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{label} must be a finite positive number (got {value!r}).")
    fval = float(value)
    if math.isnan(fval) or math.isinf(fval) or fval <= 0:
        raise ValidationError(f"{label} must be a finite number > 0 (got {value!r}).")
    return fval


def ensure_status_writable(
    status: RepositoryScriptStatus,
    *,
    mgmt_name: str,
    dom_key: str,
    script_name: str,
) -> None:
    """Raise typed script permission/unsupported errors when pre-check failed fail-closed."""
    if status.error_code == "repository_script_permission_denied":
        raise RepositoryScriptPermissionError(
            mgmt_name,
            dom_key,
            script_name,
            operation="check",
            message=status.error,
        )
    if status.error_code == "repository_script_unsupported":
        raise RepositoryScriptUnsupportedError(
            mgmt_name,
            dom_key,
            script_name,
            operation="ensure-repository-script",
            message=status.error,
        )


def build_script_extra_fields(
    *,
    comments: str | None,
    color: str | None,
    tags: Sequence[str] | None,
) -> dict[str, Any]:
    """Assemble optional Check Point repository script metadata payload fields."""
    fields: dict[str, Any] = {}
    if comments is not None:
        fields["comments"] = comments
    if color is not None:
        fields["color"] = color
    if tags is not None:
        fields["tags"] = list(tags)
    return fields


__all__ = [
    "_metadata_matches",
    "build_script_extra_fields",
    "ensure_status_writable",
    "validate_optional_timeout",
    "validate_script_body",
    "validate_script_ref",
    "validate_strictly_positive_int",
]
