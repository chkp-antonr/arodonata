"""Error classification, SID scrubbing, and session-exception mapping for repository scripts."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager

from arodonata.core.errors import (
    AuthenticationError,
    RepositoryScriptError,
    RepositoryScriptNotFoundError,
    RepositoryScriptPermissionError,
    RepositoryScriptUnsupportedError,
    ServerIdentityError,
    SessionError,
    SessionStateError,
    is_script_permission_error,
    is_unsupported_script_command_error,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult

_NOT_FOUND_CODES: frozenset[str] = frozenset({"generic_err_object_not_found"})


def _is_not_found_text(code: str, message: str) -> bool:
    low_code = code.strip().lower()
    low_msg = message.strip().lower()
    if low_code in _NOT_FOUND_CODES:
        return True
    return "not found" in low_msg or "does not exist" in low_msg or "doesn't exist" in low_msg


def _is_target_not_found_in_run_script(
    low_msg: str,
    script_ref: str,
    target_refs: Sequence[str] | None,
) -> bool:
    """Return True when a `run-script` object-not-found error points to a target rather than the script."""
    low_ref = script_ref.strip().lower()
    other_targets = [t.strip().lower() for t in (target_refs or ()) if t.strip() and t.strip().lower() != low_ref]
    for tgt in other_targets:
        if f"[{tgt}]" in low_msg or f"'{tgt}'" in low_msg or f'"{tgt}"' in low_msg:
            return True
    if (
        (low_ref and low_ref in low_msg)
        or "repository script" in low_msg
        or "repository-script" in low_msg
        or "script-name" in low_msg
    ):
        return False
    return (
        any(tgt in low_msg for tgt in other_targets)
        or "target" in low_msg
        or "gateway" in low_msg
        or "requested object [" in low_msg
    )


def _classify_api_error(
    mgmt_name: str,
    domain_label: str,
    script_ref: str,
    *,
    operation: str,
    res: ApiCallResult,
    target_refs: Sequence[str] | None = None,
    known_sids: Sequence[str] | None = None,
) -> RepositoryScriptError:
    """Map an unsuccessful Check Point Management `ApiCallResult` to a typed script error."""
    code = str(res.error_code or (res.data.get("code") if isinstance(res.data, dict) else "") or "")
    msg = str(res.error_message or (res.data.get("message") if isinstance(res.data, dict) else "") or "").strip()
    if not msg:
        msg = f"{operation} failed with status {res.status_code}"
    if is_script_permission_error(code, msg):
        return RepositoryScriptPermissionError(
            mgmt_name,
            domain_label,
            script_ref,
            operation=operation,
            message=msg,
            known_sids=known_sids,
        )
    if is_unsupported_script_command_error(code, msg):
        return RepositoryScriptUnsupportedError(
            mgmt_name,
            domain_label,
            script_ref,
            operation=operation,
            message=msg,
            known_sids=known_sids,
        )
    if _is_not_found_text(code, msg):
        if operation == "run-script" and _is_target_not_found_in_run_script(msg.lower(), script_ref, target_refs):
            return RepositoryScriptError(
                f"Repository script {operation!r} failed for {script_ref!r} on {mgmt_name!r} ({domain_label!r}): {msg}",
                known_sids=known_sids,
            )
        return RepositoryScriptNotFoundError(
            mgmt_name,
            domain_label,
            script_ref,
            message=msg,
            known_sids=known_sids,
        )
    return RepositoryScriptError(
        f"Repository script {operation!r} failed for {script_ref!r} on {mgmt_name!r} ({domain_label!r}): {msg}",
        known_sids=known_sids,
    )


def _scrub_and_map_session_exception(
    exc: Exception,
    *,
    mgmt_name: str,
    dom_key: str,
    ref: str,
    operation: str,
    known_sids: Sequence[str] | None,
) -> tuple[Exception, bool]:
    """Scrub bare SIDs and map session/auth permission errors to `RepositoryScriptPermissionError`.

    Returns `(mapped_exc, suppress_cause)` so callers can `raise mapped_exc from None` when
    scrubbing stripped a bare SID from the original exception's message/chain.
    """
    if isinstance(exc, RepositoryScriptError):
        return exc, False
    raw_msg = str(exc)
    has_bare_sid = bool(known_sids and redact_sid(raw_msg, known_sids=known_sids) != raw_msg)
    if isinstance(exc, (SessionError, SessionStateError, AuthenticationError)):
        if is_script_permission_error(None, raw_msg):
            return (
                RepositoryScriptPermissionError(
                    mgmt_name,
                    dom_key,
                    ref,
                    operation=operation,
                    message=raw_msg,
                    known_sids=known_sids or None,
                ),
                has_bare_sid,
            )
        if has_bare_sid:
            return RepositoryScriptError(raw_msg, known_sids=known_sids), True
        return exc, False
    if has_bare_sid:
        return RepositoryScriptError(raw_msg, known_sids=known_sids), True
    return exc, False


@asynccontextmanager
async def _map_script_session_errors(
    *,
    mgmt_name: str,
    dom_key: str,
    ref: str,
    operation: str | Callable[[], str],
    known_sids: Callable[[], Sequence[str] | None] | Sequence[str] | None = None,
) -> AsyncIterator[None]:
    """Scrub bare SIDs and map session/auth permission errors to `RepositoryScriptPermissionError`."""
    try:
        yield
    except ServerIdentityError:
        raise
    except Exception as exc:
        eff_op = operation() if callable(operation) else operation
        eff_sids = known_sids() if callable(known_sids) else known_sids
        mapped, suppress_cause = _scrub_and_map_session_exception(
            exc,
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            operation=eff_op,
            known_sids=eff_sids,
        )
        if suppress_cause:
            raise mapped from None
        if mapped is exc:
            raise
        raise mapped from exc


__all__ = [
    "_NOT_FOUND_CODES",
    "_classify_api_error",
    "_is_not_found_text",
    "_is_target_not_found_in_run_script",
    "_map_script_session_errors",
    "_scrub_and_map_session_exception",
]
