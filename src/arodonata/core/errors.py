"""Exception hierarchy and secret/SID redaction utilities for Arodonata."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, assert_never

REDACTED_PLACEHOLDER = "***REDACTED***"

# Patterns matching Check Point SIDs or secret fields in JSON/text payloads and headers
_KEY_EXPR = (
    r"(?:[A-Za-z0-9_.-]*[_.-])?(?:x-chkp-sid|x-api-key|sid|session[-_]id|api[-_]keys?"
    r"|passwords?|passwd|passphrases?|shared[-_]secret|one[-_]time[-_]password|secret|tokens?|authorization)"
)
_QUOTED_SECRET_VALUE_RE = r'(?:"(?:\\.|[^"\\])*(?:"|$)|\'(?:\\.|[^\'\\])*(?:\'|$))'
_SID_HEADER_RE = re.compile(r"(?i)(x-chkp-sid\s*[:=]\s*['\"]?)([A-Za-z0-9_\-+/=]{8,})(['\"]?)")
_X_API_KEY_HEADER_RE = re.compile(r"(?i)(x-api-key\s*[:=]\s*['\"]?)([^\s,'\";]+)(['\"]?)")
_SID_JSON_RE = re.compile(rf"""(?i)(['"]?(?:{_KEY_EXPR})['"]?\s*:\s*)({_QUOTED_SECRET_VALUE_RE})""")
_SID_COLON_UNQUOTED_RE = re.compile(
    rf"(?i)\b((?:{_KEY_EXPR})\s*:\s*)(?!['\"{{\[\s]|[A-Za-z][A-Za-z0-9._-]*\s+{re.escape(REDACTED_PLACEHOLDER)}\b)([^\s,'\";&}}]+)"
)
_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*[A-Za-z][A-Za-z0-9._-]*\s+)([^\s,'\";]+)")
_BARE_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{8,})")
_KV_EQUALS_QUOTED_RE = re.compile(rf"""(?i)\b({_KEY_EXPR}\s*=\s*)({_QUOTED_SECRET_VALUE_RE})""")
_KV_EQUALS_UNQUOTED_RE = re.compile(rf"(?i)\b({_KEY_EXPR})\s*=\s*(?!['\"])([^\s,'\";&}}]+)")
_URL_PASSWORD_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]*:)([^@\s]+)(@)")


def _redact_quoted_secret_match(match: re.Match[str]) -> str:
    """Replace a delimiter-matched (or truncated unclosed) quoted secret value in linear time."""
    prefix = match.group(1)
    raw_quoted = match.group(2)
    quote = raw_quoted[0]
    if len(raw_quoted) >= 2 and raw_quoted[-1] == quote:
        backslashes = 0
        idx = len(raw_quoted) - 2
        while idx >= 1 and raw_quoted[idx] == "\\":
            backslashes += 1
            idx -= 1
        if backslashes % 2 == 0:
            return f"{prefix}{quote}{REDACTED_PLACEHOLDER}{quote}"
    return f"{prefix}{quote}{REDACTED_PLACEHOLDER}"


SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "sid",
        "session_id",
        "session-id",
        "x-chkp-sid",
        "x_chkp_sid",
        "api_key",
        "api-key",
        "api_keys",
        "password",
        "passwd",
        "passphrase",
        "ssh_passphrase",
        "one_time_password",
        "shared_secret",
        "secret",
        "token",
        "tokens",
        "access_token",
        "bearer_token",
        "authorization",
    }
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a key name represents a credential, token, or session identifier."""
    normalized = key.strip().lower().replace("-", "_")
    if normalized.startswith("arodonata."):
        normalized = normalized.removeprefix("arodonata.")
    return normalized in SENSITIVE_FIELD_NAMES or normalized.endswith(
        ("_sid", "_password", "_passphrase", "_api_key", "_api_keys", "_secret", "_token", "_tokens")
    )


def redact_secret(value: str | None) -> str:
    """Return a constant placeholder for any secret or SID value."""
    if not value:
        return ""
    return REDACTED_PLACEHOLDER


def redact_sid(text: str, known_sids: Iterable[str] | None = None) -> str:
    """Mask Check Point session identifiers and credentials in arbitrary text."""
    if not text:
        return text
    sanitized = _SID_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}\3", text)
    sanitized = _X_API_KEY_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}\3", sanitized)
    sanitized = _BEARER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _BARE_BEARER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _SID_JSON_RE.sub(_redact_quoted_secret_match, sanitized)
    sanitized = _SID_COLON_UNQUOTED_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _KV_EQUALS_QUOTED_RE.sub(_redact_quoted_secret_match, sanitized)
    sanitized = _KV_EQUALS_UNQUOTED_RE.sub(rf"\1={REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _URL_PASSWORD_RE.sub(rf"\1{REDACTED_PLACEHOLDER}\3", sanitized)
    if known_sids:
        ordered_sids = sorted({s for s in known_sids if s and len(s) >= 4}, key=len, reverse=True)
        for sid in ordered_sids:
            if sid in sanitized:
                sanitized = sanitized.replace(sid, REDACTED_PLACEHOLDER)
    return sanitized


def _sanitize_sequence(seq: Iterable[Any], known_sids: Iterable[str] | None = None) -> list[Any]:
    """Recursively redact items in a list, tuple, or set."""
    items: list[Any] = []
    for item in seq:
        if isinstance(item, Mapping):
            items.append(sanitize_mapping(item, known_sids=known_sids))
        elif isinstance(item, (list, tuple, set, frozenset)):
            items.append(_sanitize_sequence(item, known_sids=known_sids))
        elif isinstance(item, bytes):
            items.append(redact_sid(item.decode("utf-8", errors="replace"), known_sids=known_sids))
        elif isinstance(item, str):
            items.append(redact_sid(item, known_sids=known_sids))
        elif item is None or isinstance(item, (bool, int, float)):
            items.append(item)
        else:
            items.append(redact_sid(str(item), known_sids=known_sids))
    return items


def sanitize_mapping(data: Mapping[str, Any], known_sids: Iterable[str] | None = None) -> dict[str, Any]:
    """Recursively redact sensitive keys, dictionary keys, and SID strings from a dictionary."""
    result: dict[str, Any] = {}
    for key, val in data.items():
        key_str = str(key)
        sensitive = is_sensitive_key(key_str)
        safe_key = redact_sid(key_str, known_sids=known_sids)
        if safe_key in result:
            suffix = 2
            while f"{safe_key}#{suffix}" in result:
                suffix += 1
            safe_key = f"{safe_key}#{suffix}"
        if sensitive:
            result[safe_key] = REDACTED_PLACEHOLDER if val is not None else None
        elif isinstance(val, Mapping):
            result[safe_key] = sanitize_mapping(val, known_sids=known_sids)
        elif isinstance(val, (list, tuple, set, frozenset)):
            result[safe_key] = _sanitize_sequence(val, known_sids=known_sids)
        elif isinstance(val, bytes):
            result[safe_key] = redact_sid(val.decode("utf-8", errors="replace"), known_sids=known_sids)
        elif isinstance(val, str):
            result[safe_key] = redact_sid(val, known_sids=known_sids)
        elif val is None or isinstance(val, (bool, int, float)):
            result[safe_key] = val
        else:
            result[safe_key] = redact_sid(str(val), known_sids=known_sids)
    return result


class ArodonataError(Exception):
    """Base exception for all Arodonata errors with automatic SID/secret redaction."""

    def __init__(self, message: str = "", *, known_sids: Iterable[str] | None = None) -> None:
        sanitized_message = redact_sid(message, known_sids=known_sids)
        super().__init__(sanitized_message)
        self.message = sanitized_message


class ValidationError(ArodonataError, ValueError):
    """Raised when a command, object type, template, or input parameter fails validation."""


class AmbiguousObjectError(ValidationError):
    """Raised when a cross-domain lookup (domain=None) matches entities in multiple domains."""

    def __init__(
        self,
        mgmt_name: str,
        query: str,
        candidates: list[dict[str, Any]],
        *,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        domains = sorted(
            {
                str(c.get("domain") or c.get("domain_name") or "")
                for c in candidates
                if c.get("domain") or c.get("domain_name")
            }
        )
        ids = [
            str(c.get("object_id") or c.get("service_id") or c.get("asset_id") or c.get("id") or "") for c in candidates
        ]
        preview = ", ".join(i for i in ids if i)[:200]
        super().__init__(
            f"Ambiguous lookup for {query!r} on {mgmt_name!r} matched across multiple domains "
            f"({', '.join(domains)}): {preview}. Specify 'domain' or a 'mgmt:domain:name' composite ID.",
            known_sids=known_sids,
        )
        self.mgmt_name = mgmt_name
        self.query = query
        self.candidates = candidates


class ConfigurationError(ArodonataError):
    """Raised when configuration values are invalid, inconsistent, or unsupported."""


class MissingConfigurationError(ConfigurationError):
    """Raised when required configuration parameters (e.g. target servers) are missing."""


class AuthenticationError(ArodonataError):
    """Raised when authentication with a Check Point management server fails."""


class InvalidCredentialsError(AuthenticationError):
    """Raised when the server explicitly rejects credentials or API keys (non-retryable)."""


class SessionError(ArodonataError):
    """Base exception for Check Point management session lifecycle errors."""


class SessionExpiredError(SessionError):
    """Raised when a Check Point session identifier (SID) has expired or is invalid."""


class DirtySessionError(SessionError):
    """Raised when a shared read session holds unpublished changes or object locks."""


class SessionStateError(SessionError):
    """Raised when an operation violates session isolation or lifecycle constraints."""


class ServerIdentityError(ArodonataError):
    """Base exception for TLS certificate fingerprint verification failures (never retried)."""


class UnknownServerCertificateError(ServerIdentityError):
    """Raised in pinned mode when a server presents an unpinned certificate fingerprint."""


class CertificateMismatchError(ServerIdentityError):
    """Raised when a server presents a certificate differing from its pinned/TOFU fingerprint."""


class TrustStoreError(ServerIdentityError):
    """Raised when the TLS trust store file cannot be read, parsed, or safely written."""


class PeerAddressBlockedError(ServerIdentityError):
    """Raised fail-closed when a target host or resolved peer IP is rejected by `PeerAddressPolicy`."""

    def __init__(
        self,
        message: str = "",
        *,
        host: str | None = None,
        peer_ip: str | None = None,
        port: int | None = None,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        super().__init__(message, known_sids=known_sids)
        self.host = host
        self.peer_ip = peer_ip
        self.port = port


TransportPhase = Literal["connect", "post-send", "read"]


class _UnsetType:
    """Sentinel distinguishing omitted legacy kwargs from explicit constructor flags."""


_UNSET = _UnsetType()


@dataclass(frozen=True, slots=True)
class PreConnectFailure:
    """Failure occurring before any HTTP request bytes were written to the socket."""

    is_timeout: bool = False


@dataclass(frozen=True, slots=True)
class PostSendAmbiguous:
    """Failure after socket write where server execution is ambiguous and unsafe to resend."""

    phase: Literal["post-send", "read"] = "post-send"
    is_timeout: bool = False


@dataclass(frozen=True, slots=True)
class ReadTruncatedRetryable:
    """Mid-response truncation/reset eligible only for bounded read-only `show-*` fresh-socket retries."""

    phase: Literal["read", "post-send"] = "read"


@dataclass(frozen=True, slots=True)
class RedirectRejected:
    """Fail-closed rejection of an HTTP `3xx` redirect response without following `Location`."""

    status_code: int


@dataclass(frozen=True, slots=True)
class ResponseOversized:
    """Fail-closed rejection when response headers or body exceed `max_response_bytes`."""

    limit_bytes: int
    observed_bytes: int | None = None


TransportFailure = PreConnectFailure | PostSendAmbiguous | ReadTruncatedRetryable | RedirectRejected | ResponseOversized


def resolve_transport_failure_flags(failure: TransportFailure) -> tuple[TransportPhase, bool, bool]:
    """Project a closed `TransportFailure` variant to `(phase, request_sent, retryable_readonly_read)`."""
    match failure:
        case PreConnectFailure():
            return ("connect", False, False)
        case PostSendAmbiguous(phase=phase):
            return (phase, True, False)
        case ReadTruncatedRetryable(phase=phase):
            return (phase, True, True)
        case RedirectRejected():
            return ("post-send", True, False)
        case ResponseOversized():
            return ("read", True, False)
        case _:
            assert_never(failure)


def _validate_and_resolve_transport_args(
    *,
    phase: TransportPhase | _UnsetType,
    request_sent: bool | None | _UnsetType,
    retryable_readonly_read: bool | _UnsetType,
    failure: TransportFailure | None,
    default_phase: TransportPhase = "post-send",
    is_timeout: bool = False,
) -> tuple[TransportPhase, bool, bool, TransportFailure]:
    """Resolve and validate `(phase, request_sent, retryable_readonly_read, failure)` without contradictions."""
    if failure is not None:
        eff_phase, eff_request_sent, eff_retryable = resolve_transport_failure_flags(failure)
        if not isinstance(phase, _UnsetType) and phase != eff_phase:
            raise ValueError(
                f"Contradictory TransportError arguments: failure={failure!r} conflicts with phase={phase!r}."
            )
        if (
            not isinstance(request_sent, _UnsetType)
            and request_sent is not None
            and bool(request_sent) != eff_request_sent
        ):
            raise ValueError(
                f"Contradictory TransportError arguments: failure={failure!r} conflicts with request_sent={request_sent!r}."
            )
        if not isinstance(retryable_readonly_read, _UnsetType) and bool(retryable_readonly_read) != eff_retryable:
            raise ValueError(
                f"Contradictory TransportError arguments: failure={failure!r} conflicts with "
                f"retryable_readonly_read={retryable_readonly_read!r}."
            )
        return eff_phase, eff_request_sent, eff_retryable, failure

    if isinstance(phase, _UnsetType):
        eff_phase = "connect" if request_sent is False else default_phase
    else:
        if phase not in ("connect", "post-send", "read"):
            raise ValueError(f"Invalid TransportError phase={phase!r}.")
        eff_phase = phase

    if isinstance(request_sent, _UnsetType) or request_sent is None:
        eff_request_sent = eff_phase != "connect"
    else:
        eff_request_sent = bool(request_sent)

    eff_retryable = False if isinstance(retryable_readonly_read, _UnsetType) else bool(retryable_readonly_read)

    if eff_phase == "connect" and eff_request_sent:
        raise ValueError("Contradictory TransportError arguments: phase='connect' cannot have request_sent=True.")
    if eff_phase in ("post-send", "read") and not eff_request_sent:
        raise ValueError(f"Contradictory TransportError arguments: phase={eff_phase!r} cannot have request_sent=False.")
    if eff_retryable and (not eff_request_sent or eff_phase == "connect"):
        raise ValueError(
            "Contradictory TransportError arguments: retryable_readonly_read=True requires request_sent=True and non-connect phase."
        )

    if eff_phase == "connect":
        synthesized: TransportFailure = PreConnectFailure(is_timeout=is_timeout)
    elif eff_retryable:
        synthesized = ReadTruncatedRetryable(phase=eff_phase)
    else:
        synthesized = PostSendAmbiguous(phase=eff_phase, is_timeout=is_timeout)
    return eff_phase, eff_request_sent, eff_retryable, synthesized


class TransportError(ArodonataError):
    """Raised when low-level HTTP/TCP transport communication fails."""

    def __init__(
        self,
        message: str = "",
        *,
        phase: TransportPhase | _UnsetType = _UNSET,
        request_sent: bool | None | _UnsetType = _UNSET,
        retryable_readonly_read: bool | _UnsetType = _UNSET,
        failure: TransportFailure | None = None,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        super().__init__(message, known_sids=known_sids)
        eff_phase, eff_request_sent, eff_retryable, eff_failure = _validate_and_resolve_transport_args(
            phase=phase,
            request_sent=request_sent,
            retryable_readonly_read=retryable_readonly_read,
            failure=failure,
        )
        self.phase: TransportPhase = eff_phase
        self.request_sent: bool = eff_request_sent
        self.retryable_readonly_read: bool = eff_retryable
        self.failure: TransportFailure = eff_failure


class ApiTimeoutError(TransportError, TimeoutError):
    """Raised when a socket connect/TLS handshake or HTTP response read times out."""

    def __init__(
        self,
        message: str,
        *,
        phase: TransportPhase | _UnsetType = _UNSET,
        request_sent: bool | None | _UnsetType = _UNSET,
        retryable_readonly_read: bool | _UnsetType = _UNSET,
        failure: TransportFailure | None = None,
        host: str | None = None,
        port: int | None = None,
        command: str | None = None,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        eff_phase, eff_request_sent, eff_retryable, eff_failure = _validate_and_resolve_transport_args(
            phase=phase,
            request_sent=request_sent,
            retryable_readonly_read=retryable_readonly_read,
            failure=failure,
            default_phase="read",
            is_timeout=True,
        )
        super().__init__(
            message,
            phase=eff_phase,
            request_sent=eff_request_sent,
            retryable_readonly_read=eff_retryable,
            failure=eff_failure,
            known_sids=known_sids,
        )
        self.host = host
        self.port = port
        self.command = command


class RateLimitTimeoutError(TransportError, TimeoutError):
    """Raised when acquiring a concurrency slot from RateLimiter exceeds rate_limit_slot_timeout."""

    def __init__(
        self,
        message: str = "",
        *,
        phase: TransportPhase | _UnsetType = _UNSET,
        request_sent: bool | None | _UnsetType = _UNSET,
        retryable_readonly_read: bool | _UnsetType = _UNSET,
        failure: TransportFailure | None = None,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        eff_phase, eff_request_sent, eff_retryable, eff_failure = _validate_and_resolve_transport_args(
            phase=phase,
            request_sent=request_sent,
            retryable_readonly_read=retryable_readonly_read,
            failure=failure,
            default_phase="connect",
            is_timeout=True,
        )
        if eff_phase != "connect" or eff_request_sent or eff_retryable:
            raise ValueError("RateLimitTimeoutError always represents a pre-connect failure.")
        super().__init__(
            message,
            phase=eff_phase,
            request_sent=eff_request_sent,
            retryable_readonly_read=eff_retryable,
            failure=eff_failure,
            known_sids=known_sids,
        )


class TaskError(ArodonataError):
    """Base exception for asynchronous Check Point server task failures."""


class TaskPollError(TaskError):
    """Raised when consecutive show-task polling failures exceed the tolerance threshold."""


class TaskTimeoutError(TaskError, TimeoutError):
    """Raised when a server task does not reach a terminal state within task_timeout."""


class CacheError(ArodonataError):
    """Base exception for database cache and synchronization errors."""


class LockAcquisitionError(CacheError):
    """Raised when a distributed database lock cannot be acquired within the timeout."""

    def __init__(
        self,
        message: str = "",
        *,
        lock_key: str | None = None,
        requester_owner_id: str | None = None,
        holder_owner_id: str | None = None,
        holder_expires_at: datetime | None = None,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        super().__init__(message, known_sids=known_sids)
        self.lock_key = lock_key
        self.requester_owner_id = requester_owner_id
        self.holder_owner_id = holder_owner_id
        self.holder_expires_at = holder_expires_at


class DomainNotFoundError(ArodonataError):
    """Raised when a requested Check Point domain does not exist on the target server."""


class AmbiguousLayerName(ArodonataError):
    """Raised when a domainless rulebase query matches layers/packages in multiple domains."""

    def __init__(self, layer_or_package: str, candidates: list[tuple[str, str]]) -> None:
        formatted = ", ".join(f"({domain}, {uid})" for domain, uid in candidates)
        super().__init__(f"Ambiguous layer or package {layer_or_package!r} found in multiple domains: {formatted}")
        self.layer_or_package = layer_or_package
        self.candidates = candidates


class ChangeReportInputError(ArodonataError):
    """Raised when ChangeReport scope bounds or options are invalid."""


class UnsupportedFormat(ArodonataError):
    """Raised when an unsupported report rendering format (e.g. 'docx') is requested."""


class RepositoryScriptError(ArodonataError):
    """Base exception for Check Point Script Repository operations."""


class RepositoryScriptNotFoundError(RepositoryScriptError):
    """Raised when a Check Point Script Repository entry does not exist in the target domain."""

    def __init__(
        self,
        mgmt_name: str,
        domain_name: str,
        script_ref: str,
        message: str | None = None,
        *,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        eff_msg = message or (f"Repository script {script_ref!r} not found on {mgmt_name!r} (domain {domain_name!r}).")
        super().__init__(eff_msg, known_sids=known_sids)
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self.script_ref = script_ref


class RepositoryScriptPermissionError(RepositoryScriptError):
    """Raised when Check Point denies permission to inspect, manage, or run a repository script."""

    def __init__(
        self,
        mgmt_name: str,
        domain_name: str,
        script_ref: str,
        operation: str = "execute",
        message: str | None = None,
        *,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        eff_msg = message or (
            f"Permission denied for repository script {operation!r} on {script_ref!r} "
            f"({mgmt_name!r}, domain {domain_name!r})."
        )
        super().__init__(eff_msg, known_sids=known_sids)
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self.script_ref = script_ref
        self.operation = operation


class RepositoryScriptUnsupportedError(RepositoryScriptError):
    """Raised when the Check Point Management API does not support Script Repository commands (< R81.20 / v1.9)."""

    def __init__(
        self,
        mgmt_name: str,
        domain_name: str,
        script_ref: str,
        operation: str = "execute",
        message: str | None = None,
        *,
        known_sids: Iterable[str] | None = None,
    ) -> None:
        eff_msg = message or (
            f"Check Point Script Repository API command {operation!r} is not supported on "
            f"{mgmt_name!r} ({domain_name!r})."
        )
        super().__init__(eff_msg, known_sids=known_sids)
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self.script_ref = script_ref
        self.operation = operation


_SCRIPT_PERMISSION_CODES: frozenset[str] = frozenset(
    {
        "generic_err_no_permissions",
        "generic_err_object_read_only",
    }
)
_SCRIPT_PERMISSION_TOKENS: tuple[str, ...] = (
    "no permission",
    "permission denied",
    "lacks permission",
    "insufficient permission",
    "must have a permission profile",
    "read only",
    "read-only",
    "not allowed in read only",
    "not allowed to run",
    "unauthorized",
    "forbidden",
)
_UNSUPPORTED_SCRIPT_COMMAND_CODES: frozenset[str] = frozenset(
    {
        "generic_err_command_not_found",
        "generic_err_command_not_recognized",
    }
)
_UNSUPPORTED_SCRIPT_COMMAND_TOKENS: tuple[str, ...] = (
    "command not found",
    "command not recognized",
    "unrecognized parameter [script-type]",
    "unrecognized parameter: [script-type]",
)


def is_script_permission_error(error_code: str | None, error_message: str | None) -> bool:
    """Return True if a Check Point API code or message indicates script or read-only permission denial."""
    low_code = (error_code or "").strip().lower()
    low_msg = (error_message or "").strip().lower()
    if low_code in _SCRIPT_PERMISSION_CODES:
        return True
    return any(tok in low_msg for tok in _SCRIPT_PERMISSION_TOKENS)


def is_unsupported_script_command_error(error_code: str | None, error_message: str | None) -> bool:
    """Return True if a Check Point API error indicates Script Repository commands are unsupported (< v1.9)."""
    low_code = (error_code or "").strip().lower()
    low_msg = (error_message or "").strip().lower()
    if low_code in _UNSUPPORTED_SCRIPT_COMMAND_CODES:
        return True
    if any(tok in low_msg for tok in _UNSUPPORTED_SCRIPT_COMMAND_TOKENS):
        return True
    return "api command" in low_msg and "not found" in low_msg


def is_not_found_error(
    status_code: int,
    error_code: str | None,
    error_message: str | None,
) -> bool:
    """Return `True` if a Check Point API response indicates not-found (any HTTP `404` status, `not_found` error code, or `'not found'` message)."""
    if status_code == 404:
        return True
    code_low = (error_code or "").strip().lower()
    msg_low = (error_message or "").strip().lower()
    if "not_found" in code_low or "not found" in msg_low:
        return True
    return "requested object" in msg_low and "not found" in msg_low
