"""Contextvars propagation for authentication, operator metadata, and WriteSession overlays.

Public facade: the cohesive implementation submodules live under `arodonata.core._context`
(`auth`, `overlay`, `write_session`, `lifecycle`, audit finding `DA-032`). Every public and
internal symbol imported from `arodonata.core.context` (including patch/monkeypatch targets
such as `logger`, `_AUTH_IDENTITY_HMAC_KEY`, and `_await_shielded_step`) is re-exported here;
callers and tests MUST keep importing from `arodonata.core.context`, never from the private
package directly.
"""

from __future__ import annotations

from arodonata.core._context import (
    SMC_USER_DOMAIN,
    SYSTEM_DOMAIN_KEY,
    logger,
    normalize_domain_key,
)
from arodonata.core._context.auth import (
    _AUTH_IDENTITY_HMAC_KEY,
    _PEPPER_UNSET,
    AuthContext,
    UserContext,
    _derive_credential_identity_digest,
    _PepperUnsetType,
    auth_context,
    get_auth_context,
    get_user_context,
    user_context,
)
from arodonata.core._context.lifecycle import (
    _await_shielded_step,
    _discard_write_session_best_effort,
    _guarded_discard_capture,
    open_api_write_session,
    run_cancel_resilient_cleanup,
    run_write_session_lifecycle,
    shielded_best_effort,
)
from arodonata.core._context.overlay import (
    NON_OVERLAY_MUTATION_TARGETS,
    SERVICE_COMMAND_TYPES,
    SessionOverlay,
    _base_raw_from_existing,
    _find_overlay_entry_for_set,
    _sanitize_overlay_value,
    update_overlay_from_command,
)
from arodonata.core._context.write_session import (
    PublishOutcomeKind,
    WriteSession,
    WriteSessionCommandTracker,
    WriteSessionState,
    classify_publish_outcome,
    get_write_session,
    is_presend_failure,
    is_self_discard_payload,
    is_write_session_mutating_command,
    write_session_context,
)

__all__ = [
    "NON_OVERLAY_MUTATION_TARGETS",
    "SERVICE_COMMAND_TYPES",
    "SMC_USER_DOMAIN",
    "SYSTEM_DOMAIN_KEY",
    "AuthContext",
    "PublishOutcomeKind",
    "SessionOverlay",
    "UserContext",
    "WriteSession",
    "WriteSessionCommandTracker",
    "WriteSessionState",
    "_AUTH_IDENTITY_HMAC_KEY",
    "_PEPPER_UNSET",
    "_PepperUnsetType",
    "_await_shielded_step",
    "_base_raw_from_existing",
    "_derive_credential_identity_digest",
    "_discard_write_session_best_effort",
    "_find_overlay_entry_for_set",
    "_guarded_discard_capture",
    "_sanitize_overlay_value",
    "auth_context",
    "classify_publish_outcome",
    "get_auth_context",
    "get_user_context",
    "get_write_session",
    "is_presend_failure",
    "is_self_discard_payload",
    "is_write_session_mutating_command",
    "logger",
    "normalize_domain_key",
    "open_api_write_session",
    "run_cancel_resilient_cleanup",
    "run_write_session_lifecycle",
    "shielded_best_effort",
    "update_overlay_from_command",
    "user_context",
    "write_session_context",
]
