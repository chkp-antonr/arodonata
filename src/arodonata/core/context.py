"""Contextvars propagation for authentication, operator metadata, and WriteSession overlays."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from enum import StrEnum
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Final, Literal

import arlogi
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer

from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ApiTimeoutError,
    MissingConfigurationError,
    ServerIdentityError,
    SessionError,
    SessionStateError,
    TaskPollError,
    TaskTimeoutError,
    TransportError,
    is_sensitive_key,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.primitives import is_readonly_command

if TYPE_CHECKING:
    from arodonata.core.ports import ApiPort

SMC_USER_DOMAIN = "SMC User"
SYSTEM_DOMAIN_KEY = "System Data"
logger = arlogi.get_logger("arodonata.core.context")

SERVICE_COMMAND_TYPES: frozenset[str] = frozenset(
    {
        "service-tcp",
        "service-udp",
        "service-icmp",
        "service-icmp6",
        "service-other",
        "service-dce-rpc",
        "service-rpc",
        "service-sctp",
        "service-gtp",
        "service-citrix-tcp",
        "service-compound-tcp",
        "service-group",
    }
)

NON_OVERLAY_MUTATION_TARGETS: frozenset[str] = frozenset(
    {
        "access-rule",
        "access-section",
        "access-layer",
        "nat-rule",
        "nat-section",
        "https-rule",
        "https-section",
        "https-layer",
        "threat-rule",
        "threat-exception",
        "threat-layer",
        "package",
        "domain",
        "administrator",
        "session",
        "trust",
        "repository-script",
        "api-key",
        "md-permissions-profile",
        "domain-permissions-profile",
    }
)


def normalize_domain_key(domain: str | None) -> str:
    """Normalize `domain=None` or whitespace-only domain strings to `'System Data'`."""
    if not domain or not domain.strip():
        return SYSTEM_DOMAIN_KEY
    return domain.strip()


_AUTH_IDENTITY_HMAC_KEY = b"arodonata-v2-auth-identity-hmac-key"


@lru_cache(maxsize=1024)
def _derive_credential_identity_digest(
    user_id: str,
    username: str,
    secret_hash: bytes,
    pepper_hash: bytes,
) -> str:
    """Derive a slow PBKDF2-HMAC-SHA256 24-hex digest for username/password credentials."""
    salt = hashlib.sha256(
        b"arodonata-v2-auth-identity-pbkdf2|" + user_id.encode() + b"|" + username.encode() + b"|" + pepper_hash
    ).digest()
    dk = hashlib.pbkdf2_hmac("sha256", secret_hash, salt, 200_000)
    return dk.hex()[:24]


class _PepperUnsetType:
    """Sentinel distinguishing omitted pepper from explicit `None` or empty string."""


_PEPPER_UNSET: Final[_PepperUnsetType] = _PepperUnsetType()


class AuthContext(BaseModel):
    """Runtime authentication credentials propagated via `contextvars`."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    api_key: str | None = Field(default=None, repr=False)
    user_id: str | None = None

    @field_serializer("password", "api_key")
    def _mask_secret_field(self, value: str | None) -> str | None:
        """Mask secret fields during Pydantic serialization without hiding Python attributes."""
        return REDACTED_PLACEHOLDER if value else value

    def model_post_init(self, __context: Any) -> None:
        has_key = bool(self.api_key)
        has_user_pass = bool(self.username and self.password)
        if not has_key and not has_user_pass:
            raise MissingConfigurationError("AuthContext requires either api_key or both username and password.")

    def identity_key_for(self, pepper: SecretStr | str | None | _PepperUnsetType = _PEPPER_UNSET) -> str:
        """Stable cryptographic identifier bound to resolved credentials and an explicit or env pepper (`C4`)."""
        if isinstance(pepper, _PepperUnsetType):
            pepper_str = os.environ.get("ARODONATA_SID_CACHE_KEY", "")
        elif isinstance(pepper, SecretStr):
            pepper_str = pepper.get_secret_value()
        elif isinstance(pepper, str):
            pepper_str = pepper
        else:
            pepper_str = ""
        pepper_raw = pepper_str.encode("utf-8")
        pepper_hash = hashlib.sha256(pepper_raw).digest()
        principal = self.user_id or self.username or "api_key"
        if self.api_key:
            msg = f"api_key|{self.user_id or ''}|{self.username or ''}|{self.api_key}".encode()
            hmac_key = (
                hashlib.sha256(_AUTH_IDENTITY_HMAC_KEY + pepper_hash).digest()
                if pepper_raw
                else _AUTH_IDENTITY_HMAC_KEY
            )
            digest = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()[:24]
            return f"{principal}:{digest}"
        msg = f"credential|{self.user_id or ''}|{self.username or ''}|{self.username or ''}:{self.password or ''}".encode()
        secret_hash = hashlib.sha256(msg).digest()
        digest = _derive_credential_identity_digest(
            self.user_id or "",
            self.username or "",
            secret_hash,
            pepper_hash,
        )
        return f"{principal}:{digest}"

    @property
    def identity_key(self) -> str:
        """Stable cryptographic identifier bound to the resolved credentials (`C4`)."""
        return self.identity_key_for()

    def __repr__(self) -> str:
        pw = REDACTED_PLACEHOLDER if self.password else None
        key = REDACTED_PLACEHOLDER if self.api_key else None
        return f"AuthContext(username={self.username!r}, user_id={self.user_id!r}, password={pw!r}, api_key={key!r})"

    def __str__(self) -> str:
        return self.__repr__()


class UserContext(BaseModel):
    """Operator and session attribution context propagated via `contextvars`."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    user_id: str
    username: str | None = None
    session_name: str | None = None
    session_description: str | None = None
    client_id: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class SessionOverlay:
    """In-memory read-your-own-writes overlay for an active `WriteSession`.

    Tracks uncommitted object and service creations, updates, and deletions so read
    methods within the same `WriteSession` context reflect uncommitted state without
    mutating the shared database cache prior to `publish`.
    """

    def __init__(self, mgmt_name: str, domain_name: str) -> None:
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self._upserted_objects: dict[str, CPObject] = {}
        self._deleted_object_uids: set[str] = set()
        self._deleted_object_names: set[tuple[str, str]] = set()

        self._upserted_services: dict[str, CPService] = {}
        self._deleted_service_uids: set[str] = set()
        self._deleted_service_names: set[tuple[str, str]] = set()

    @property
    def upserted_objects(self) -> dict[str, CPObject]:
        """Return a shallow copy of upserted `CPObject` instances keyed by UID."""
        return dict(self._upserted_objects)

    @property
    def deleted_object_uids(self) -> set[str]:
        """Return a copy of deleted object UID tombstones."""
        return set(self._deleted_object_uids)

    @property
    def upserted_services(self) -> dict[str, CPService]:
        """Return a shallow copy of upserted `CPService` instances keyed by UID."""
        return dict(self._upserted_services)

    @property
    def deleted_service_uids(self) -> set[str]:
        """Return a copy of deleted service UID tombstones."""
        return set(self._deleted_service_uids)

    def record_object_upsert(self, obj: CPObject) -> None:
        """Record an uncommitted object creation or update in this session."""
        # Remove any prior upserted entry with the same (type, name) if UID changed
        stale_uids = [
            uid
            for uid, existing in self._upserted_objects.items()
            if existing.type == obj.type and existing.name == obj.name and uid != obj.uid
        ]
        for stale_uid in stale_uids:
            del self._upserted_objects[stale_uid]

        self._upserted_objects[obj.uid] = obj
        self._deleted_object_uids.discard(obj.uid)
        self._deleted_object_names.discard((obj.type, obj.name))

    def record_object_delete(
        self,
        *,
        uid: str | None = None,
        name: str | None = None,
        obj_type: str | None = None,
    ) -> None:
        """Record an uncommitted object deletion in this session."""
        if uid:
            existing = self._upserted_objects.pop(uid, None)
            if existing is not None:
                self._deleted_object_names.add((existing.type, existing.name))
            self._deleted_object_uids.add(uid)
        if name:
            matched_uids = [
                u
                for u, existing in self._upserted_objects.items()
                if existing.name == name and (obj_type is None or existing.type == obj_type)
            ]
            for matched_uid in matched_uids:
                removed = self._upserted_objects.pop(matched_uid)
                self._deleted_object_uids.add(removed.uid)
                self._deleted_object_names.add((removed.type, removed.name))
            if obj_type:
                self._deleted_object_names.add((obj_type, name))
            else:
                self._deleted_object_names.add(("*", name))

    def record_service_upsert(self, svc: CPService) -> None:
        """Record an uncommitted service creation or update in this session."""
        stale_uids = [
            uid
            for uid, existing in self._upserted_services.items()
            if existing.type == svc.type and existing.name == svc.name and uid != svc.uid
        ]
        for stale_uid in stale_uids:
            del self._upserted_services[stale_uid]

        self._upserted_services[svc.uid] = svc
        self._deleted_service_uids.discard(svc.uid)
        self._deleted_service_names.discard((svc.type, svc.name))

    def record_service_delete(
        self,
        *,
        uid: str | None = None,
        name: str | None = None,
        svc_type: str | None = None,
    ) -> None:
        """Record an uncommitted service deletion in this session."""
        if uid:
            existing = self._upserted_services.pop(uid, None)
            if existing is not None:
                self._deleted_service_names.add((existing.type, existing.name))
            self._deleted_service_uids.add(uid)
        if name:
            matched_uids = [
                u
                for u, existing in self._upserted_services.items()
                if existing.name == name and (svc_type is None or existing.type == svc_type)
            ]
            for matched_uid in matched_uids:
                removed = self._upserted_services.pop(matched_uid)
                self._deleted_service_uids.add(removed.uid)
                self._deleted_service_names.add((removed.type, removed.name))
            if svc_type:
                self._deleted_service_names.add((svc_type, name))
            else:
                self._deleted_service_names.add(("*", name))

    def is_object_deleted(self, obj: CPObject) -> bool:
        """Return `True` when `obj` is marked deleted by UID or `(type, name)` tombstone."""
        return self._is_object_deleted(obj)

    def _is_object_deleted(self, obj: CPObject) -> bool:
        return (
            obj.uid in self._deleted_object_uids
            or (obj.type, obj.name) in self._deleted_object_names
            or ("*", obj.name) in self._deleted_object_names
        )

    def _is_service_deleted(self, svc: CPService) -> bool:
        return (
            svc.uid in self._deleted_service_uids
            or (svc.type, svc.name) in self._deleted_service_names
            or ("*", svc.name) in self._deleted_service_names
        )

    def apply_to_objects(
        self,
        cached_objects: Sequence[CPObject],
        *,
        types: Sequence[str] | None = None,
    ) -> list[CPObject]:
        """Merge uncommitted object creations, updates, and deletions onto `cached_objects`."""
        allowed_types = set(types) if types is not None else None
        merged: list[CPObject] = []
        seen_uids: set[str] = set()
        upserted_by_name: dict[tuple[str, str], CPObject] = {
            (o.type, o.name): o for o in self._upserted_objects.values()
        }

        for item in cached_objects:
            if allowed_types is not None and item.type not in allowed_types:
                continue
            if self._is_object_deleted(item):
                continue
            replacement = self._upserted_objects.get(item.uid) or upserted_by_name.get((item.type, item.name))
            if replacement is not None:
                if allowed_types is None or replacement.type in allowed_types:
                    merged.append(replacement)
                    seen_uids.add(replacement.uid)
                seen_uids.add(item.uid)
            else:
                merged.append(item)
                seen_uids.add(item.uid)

        for uid, upserted in self._upserted_objects.items():
            if uid in seen_uids:
                continue
            if allowed_types is not None and upserted.type not in allowed_types:
                continue
            merged.append(upserted)
            seen_uids.add(uid)

        return merged

    def apply_to_services(
        self,
        cached_services: Sequence[CPService],
        *,
        types: Sequence[str] | None = None,
    ) -> list[CPService]:
        """Merge uncommitted service creations, updates, and deletions onto `cached_services`."""
        allowed_types = set(types) if types is not None else None
        merged: list[CPService] = []
        seen_uids: set[str] = set()
        upserted_by_name: dict[tuple[str, str], CPService] = {
            (s.type, s.name): s for s in self._upserted_services.values()
        }

        for item in cached_services:
            if allowed_types is not None and item.type not in allowed_types:
                continue
            if self._is_service_deleted(item):
                continue
            replacement = self._upserted_services.get(item.uid) or upserted_by_name.get((item.type, item.name))
            if replacement is not None:
                if allowed_types is None or replacement.type in allowed_types:
                    merged.append(replacement)
                    seen_uids.add(replacement.uid)
                seen_uids.add(item.uid)
            else:
                merged.append(item)
                seen_uids.add(item.uid)

        for uid, upserted in self._upserted_services.items():
            if uid in seen_uids:
                continue
            if allowed_types is not None and upserted.type not in allowed_types:
                continue
            merged.append(upserted)
            seen_uids.add(uid)

        return merged

    def lookup_object_by_uid(self, uid: str) -> tuple[bool, CPObject | None]:
        """Check whether `uid` is overridden or deleted in this overlay.

        Returns:
            `(True, None)` if deleted in the overlay,
            `(True, obj)` if created/updated in the overlay,
            `(False, None)` if untouched by the overlay.
        """
        if uid in self._deleted_object_uids:
            return True, None
        if uid in self._upserted_objects:
            return True, self._upserted_objects[uid]
        return False, None

    def lookup_service_by_uid(self, uid: str) -> tuple[bool, CPService | None]:
        """Check whether service `uid` is overridden or deleted in this overlay."""
        if uid in self._deleted_service_uids:
            return True, None
        if uid in self._upserted_services:
            return True, self._upserted_services[uid]
        return False, None

    def apply_to_single_object(self, obj: CPObject) -> CPObject | None:
        """Apply uncommitted updates/deletions to a single `CPObject` without appending unrelated entities."""
        if self._is_object_deleted(obj):
            return None
        if obj.uid in self._upserted_objects:
            return self._upserted_objects[obj.uid]
        for replacement in self._upserted_objects.values():
            if replacement.type == obj.type and replacement.name == obj.name:
                return replacement if replacement.uid == obj.uid else None
        return obj

    def apply_to_single_service(self, svc: CPService) -> CPService | None:
        """Apply uncommitted updates/deletions to a single `CPService` without appending unrelated entities."""
        if self._is_service_deleted(svc):
            return None
        if svc.uid in self._upserted_services:
            return self._upserted_services[svc.uid]
        for replacement in self._upserted_services.values():
            if replacement.type == svc.type and replacement.name == svc.name:
                return replacement if replacement.uid == svc.uid else None
        return svc

    def clear(self) -> None:
        """Discard all uncommitted overlay state (called on publish or discard)."""
        self._upserted_objects.clear()
        self._deleted_object_uids.clear()
        self._deleted_object_names.clear()
        self._upserted_services.clear()
        self._deleted_service_uids.clear()
        self._deleted_service_names.clear()


class WriteSessionState(StrEnum):
    """Algebraic lifecycle state of a `WriteSession`."""

    ACTIVE = "active"
    PUBLISHED = "published"
    DISCARDED = "discarded"
    PUBLISH_INDETERMINATE = "publish_indeterminate"
    CLOSED = "closed"


class PublishOutcomeKind(StrEnum):
    """Algebraic classification of a `publish` attempt outcome (`ADR-001`, `EA-032`)."""

    PUBLISHED = "published"
    DISCARDED = "discarded"
    FAILED = "failed"
    INDETERMINATE = "indeterminate"
    PARTIAL_FAILURE = "partial_failure"


_NON_MUTATING_SESSION_COMMANDS: frozenset[str] = frozenset(
    {
        "verify-policy",
        "install-policy",
        "run-script",
        "revert-to-revision",
        "take-over-session",
        "switch-session",
        "publish",
        "discard",
        "logout",
        "login",
        "keepalive",
    }
)

_INDETERMINATE_PUBLISH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "task_unknown",
        "invalid_json_response",
        "publish_indeterminate",
    }
)

_PARTIAL_PUBLISH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "task_partially_succeeded",
        "task_partial_failure_indeterminate",
    }
)


def is_write_session_mutating_command(command: str) -> bool:
    """Return `True` if `command` creates uncommitted session writes inside a `WriteSession`."""
    clean = command.strip().lower().lstrip("/")
    if clean.startswith("web_api/"):
        clean = clean.removeprefix("web_api/")
    if not clean or is_readonly_command(clean):
        return False
    return clean not in _NON_MUTATING_SESSION_COMMANDS


def classify_publish_outcome(exc_or_result: BaseException | ApiCallResult) -> PublishOutcomeKind:
    """Classify a `publish` exception or `ApiCallResult` per `ADR-001` and `EA-032`."""
    if isinstance(exc_or_result, ApiCallResult):
        if exc_or_result.success:
            return PublishOutcomeKind.PUBLISHED
        err_code = str(exc_or_result.error_code or "").strip().lower()
        if err_code in _PARTIAL_PUBLISH_ERROR_CODES:
            return PublishOutcomeKind.PARTIAL_FAILURE
        if err_code in _INDETERMINATE_PUBLISH_ERROR_CODES or exc_or_result.status_code in (502, 503, 504):
            return PublishOutcomeKind.INDETERMINATE
        return PublishOutcomeKind.FAILED
    if isinstance(exc_or_result, (ApiTimeoutError, TaskTimeoutError, TaskPollError)):
        return PublishOutcomeKind.INDETERMINATE
    if isinstance(exc_or_result, TransportError):
        return PublishOutcomeKind.INDETERMINATE if exc_or_result.request_sent else PublishOutcomeKind.FAILED
    if isinstance(exc_or_result, BaseException) and not isinstance(exc_or_result, Exception):
        return PublishOutcomeKind.INDETERMINATE
    return PublishOutcomeKind.FAILED


def is_presend_failure(exc: BaseException) -> bool:
    """Return `True` when `exc` provably failed before the request hit the wire (rollback is safe).

    `RateLimitTimeoutError` subclasses `TransportError` and is always `phase="connect"` /
    `request_sent=False`, so it counts as pre-send; post-send `TransportError`/`ApiTimeoutError`
    (default `phase="read"`) count as confirmed-dirty; `ServerIdentityError` is not a
    `TransportError` and stays confirmed-dirty per ADR-011.
    """
    return isinstance(exc, TransportError) and not exc.request_sent


def is_self_discard_payload(ws: WriteSession, payload: Mapping[str, Any] | None) -> bool:
    """Return `True` only when `discard` targets `ws` itself (never foreign or unverifiable `uid`)."""
    if not payload:
        return True
    raw_uid = payload.get("uid")
    if raw_uid is None or not str(raw_uid).strip():
        return True
    target_uid = str(raw_uid).strip().lower()
    if not ws.session_uid or not ws.session_uid.strip():
        logger.warning(
            "Ignoring discard uid check on WriteSession without session_uid; treating as foreign discard.",
            mgmt_name=ws.mgmt_name,
            domain=ws.domain_name,
        )
        return False
    return target_uid == ws.session_uid.strip().lower()


class WriteSession:
    """Isolated write session handle bound to `contextvars` with an in-memory `SessionOverlay`."""

    def __init__(
        self,
        *,
        mgmt_name: str,
        domain_name: str,
        sid: str,
        server_ip: str,
        session_uid: str | None = None,
        session_name: str | None = None,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        overlay: SessionOverlay | None = None,
    ) -> None:
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self._sid = sid
        self.server_ip = server_ip
        self.session_uid = session_uid
        self.session_name = session_name
        self.auth = auth
        self.user = user
        self.overlay = overlay if overlay is not None else SessionOverlay(mgmt_name, domain_name)
        self._state: WriteSessionState = WriteSessionState.ACTIVE
        self._is_closed: bool = False
        self._has_uncommitted_writes: bool = False
        self._pending_mutations: int = 0
        self._confirmed_dirty: bool = False
        self._last_checkpoint: Literal["published", "discarded"] | None = None
        self._checkpoint_before_mutation: Literal["published", "discarded"] | None = None
        self._checkpoint_before_mutation_captured: bool = False
        self._exit_auto_action_suppressed: bool = False

    @property
    def state(self) -> WriteSessionState:
        """Return the current algebraic `WriteSessionState`."""
        return self._state

    @property
    def is_closed(self) -> bool:
        """Return `True` once the session SID has been cleared/logged out."""
        return self._is_closed

    @property
    def has_uncommitted_writes(self) -> bool:
        """Return `True` if mutating writes occurred since the last publish/discard checkpoint."""
        return self._has_uncommitted_writes

    @property
    def last_checkpoint(self) -> Literal["published", "discarded"] | None:
        """Return the most recent in-block manual checkpoint outcome, if any."""
        return self._last_checkpoint

    @property
    def published(self) -> bool:
        """Return `True` when this `WriteSession` ended in `WriteSessionState.PUBLISHED`."""
        return self._state == WriteSessionState.PUBLISHED

    @published.setter
    def published(self, value: bool) -> None:
        if value:
            self.mark_published()
        elif self._state == WriteSessionState.PUBLISHED:
            raise SessionStateError("Cannot reset WriteSession.published=False after publish.")

    @property
    def discarded(self) -> bool:
        """Return `True` when this `WriteSession` ended in `WriteSessionState.DISCARDED`."""
        return self._state == WriteSessionState.DISCARDED

    @discarded.setter
    def discarded(self, value: bool) -> None:
        if value:
            self.mark_discarded()
        elif self._state == WriteSessionState.DISCARDED:
            raise SessionStateError("Cannot reset WriteSession.discarded=False after discard.")

    def begin_mutation(self) -> None:
        """Track the start of a concurrent-safe mutating API dispatch on this `WriteSession`."""
        if self._state != WriteSessionState.ACTIVE or self._is_closed:
            raise SessionStateError(
                f"Cannot mark WriteSession dirty in state {self._state!r} (closed={self._is_closed})."
            )
        # Capture the pre-mutation checkpoint only on the 0->1 pending transition so nested or
        # concurrent begins can never overwrite the outer value (single O(1) snapshot, REQ-SESS-028).
        if self._pending_mutations == 0 and not self._checkpoint_before_mutation_captured:
            self._checkpoint_before_mutation = self._last_checkpoint
            self._checkpoint_before_mutation_captured = True
        self._pending_mutations += 1
        self._has_uncommitted_writes = True
        self._last_checkpoint = None

    def finish_mutation(self, *, presend_failed: bool = False) -> None:
        """Finalize an in-flight mutation, rolling back dirty only if no mutation confirmed or remains in flight."""
        if self._pending_mutations > 0:
            self._pending_mutations -= 1
        if not presend_failed:
            self._confirmed_dirty = True
            if self._pending_mutations == 0:
                self._clear_checkpoint_snapshot()
        elif (
            self._state == WriteSessionState.ACTIVE
            and not self._is_closed
            and not self._confirmed_dirty
            and self._pending_mutations == 0
        ):
            self._has_uncommitted_writes = False
            if self._checkpoint_before_mutation_captured:
                self._last_checkpoint = self._checkpoint_before_mutation
                self._clear_checkpoint_snapshot()

    def _clear_checkpoint_snapshot(self) -> None:
        """Drop the captured pre-mutation checkpoint once it is consumed or no longer meaningful."""
        self._checkpoint_before_mutation = None
        self._checkpoint_before_mutation_captured = False

    def mark_dirty(self) -> None:
        """Record uncommitted mutations on an active, open `WriteSession`."""
        if self._state != WriteSessionState.ACTIVE or self._is_closed:
            raise SessionStateError(
                f"Cannot mark WriteSession dirty in state {self._state!r} (closed={self._is_closed})."
            )
        self._has_uncommitted_writes = True
        self._confirmed_dirty = True
        self._last_checkpoint = None

    def record_checkpoint_publish(self) -> None:
        """Record an in-block manual `publish` while keeping `WriteSession` active for subsequent work."""
        if self._state != WriteSessionState.ACTIVE or self._is_closed:
            raise SessionStateError(
                f"Cannot record publish checkpoint in state {self._state!r} (closed={self._is_closed})."
            )
        self._has_uncommitted_writes = False
        self._confirmed_dirty = False
        self._pending_mutations = 0
        self._last_checkpoint = "published"
        self._clear_checkpoint_snapshot()
        self.overlay.clear()

    def record_checkpoint_discard(self) -> None:
        """Record an in-block manual self-`discard` while keeping `WriteSession` active for subsequent work."""
        if self._state != WriteSessionState.ACTIVE or self._is_closed:
            raise SessionStateError(
                f"Cannot record discard checkpoint in state {self._state!r} (closed={self._is_closed})."
            )
        self._has_uncommitted_writes = False
        self._confirmed_dirty = False
        self._pending_mutations = 0
        self._last_checkpoint = "discarded"
        self._clear_checkpoint_snapshot()
        self.overlay.clear()

    def mark_published(self) -> None:
        """Transition `ACTIVE -> PUBLISHED` (idempotent when already `PUBLISHED`)."""
        if self._state == WriteSessionState.PUBLISHED:
            return
        if self._state != WriteSessionState.ACTIVE:
            raise SessionStateError(f"Forbidden WriteSession transition {self._state.value!r} -> 'published'.")
        self._state = WriteSessionState.PUBLISHED
        self._has_uncommitted_writes = False
        self._confirmed_dirty = False
        self._pending_mutations = 0
        self._last_checkpoint = None
        self._clear_checkpoint_snapshot()
        self.overlay.clear()

    def mark_discarded(self) -> None:
        """Transition `ACTIVE -> DISCARDED` (idempotent when already `DISCARDED`)."""
        if self._state == WriteSessionState.DISCARDED:
            return
        if self._state != WriteSessionState.ACTIVE:
            raise SessionStateError(f"Forbidden WriteSession transition {self._state.value!r} -> 'discarded'.")
        self._state = WriteSessionState.DISCARDED
        self._has_uncommitted_writes = False
        self._confirmed_dirty = False
        self._pending_mutations = 0
        self._last_checkpoint = None
        self._clear_checkpoint_snapshot()
        self.overlay.clear()

    def mark_publish_indeterminate(self) -> None:
        """Transition `ACTIVE -> PUBLISH_INDETERMINATE` (idempotent when already `PUBLISH_INDETERMINATE`)."""
        if self._state == WriteSessionState.PUBLISH_INDETERMINATE:
            return
        if self._state != WriteSessionState.ACTIVE:
            raise SessionStateError(
                f"Forbidden WriteSession transition {self._state.value!r} -> 'publish_indeterminate'."
            )
        self._state = WriteSessionState.PUBLISH_INDETERMINATE
        self._has_uncommitted_writes = False
        self._confirmed_dirty = False
        self._pending_mutations = 0
        self._last_checkpoint = None
        self._clear_checkpoint_snapshot()
        self.overlay.clear()

    @property
    def exit_auto_actions_suppressed(self) -> bool:
        """Return `True` if manual failure handling already took over exit discard/publish."""
        return self._exit_auto_action_suppressed

    def suppress_exit_auto_actions(self) -> None:
        """Prevent lifecycle exit from auto-publishing or re-discarding after manual failure cleanup."""
        self._exit_auto_action_suppressed = True

    def clear_sid(self) -> None:
        """Clear raw SID and mark closed (`active -> closed` while preserving terminal commit outcomes)."""
        self._sid = ""
        self._is_closed = True
        if self._state == WriteSessionState.ACTIVE:
            self._state = WriteSessionState.CLOSED

    @property
    def sid(self) -> str:
        """Return the raw session identifier for transport calls (never included in repr)."""
        return self._sid

    def matches_scope(self, mgmt_name: str | None = None, domain_name: str | None = None) -> bool:
        """Return True if this write session targets the specified `(mgmt_name, domain_name)`."""
        if mgmt_name is not None and self.mgmt_name != mgmt_name:
            return False
        return not (domain_name is not None and self.domain_name != domain_name)

    def __repr__(self) -> str:
        return (
            f"WriteSession(mgmt_name={self.mgmt_name!r}, domain_name={self.domain_name!r}, "
            f"server_ip={self.server_ip!r}, session_uid={self.session_uid!r}, "
            f"sid={REDACTED_PLACEHOLDER!r}, state={self._state.value!r}, "
            f"is_closed={self._is_closed!r}, published={self.published!r}, discarded={self.discarded!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


_current_auth_context: ContextVar[AuthContext | None] = ContextVar("arodonata_auth_context", default=None)
_current_user_context: ContextVar[UserContext | None] = ContextVar("arodonata_user_context", default=None)
_current_write_session: ContextVar[WriteSession | None] = ContextVar("arodonata_write_session", default=None)


def get_auth_context() -> AuthContext | None:
    """Return the active `AuthContext` bound in the current execution context, if any."""
    return _current_auth_context.get()


@contextmanager
def auth_context(
    auth: AuthContext | None = None,
    *,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    user_id: str | None = None,
) -> Iterator[AuthContext]:
    """Bind an `AuthContext` to the current `contextvars` scope.

    Warning:
        Never hold `with auth_context(...)` across a `yield` in an async generator (such as SSE streams):
        Python's `ContextVar.reset(token)` fails closed with `ValueError` (or risks cross-request credential
        bleed) when resumed or closed in a different context. Scope `auth_context(...)` tightly around
        individual non-yielding `await` calls instead.
    """
    resolved = (
        auth
        if auth is not None
        else AuthContext(username=username, password=password, api_key=api_key, user_id=user_id)
    )
    token = _current_auth_context.set(resolved)
    try:
        yield resolved
    finally:
        _current_auth_context.reset(token)


def get_user_context() -> UserContext | None:
    """Return the active `UserContext` bound in the current execution context, if any."""
    return _current_user_context.get()


@contextmanager
def user_context(
    user: UserContext | None = None,
    *,
    user_id: str | None = None,
    username: str | None = None,
    session_name: str | None = None,
    session_description: str | None = None,
    client_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> Iterator[UserContext]:
    """Bind a `UserContext` to the current `contextvars` scope.

    Warning:
        Never hold `with user_context(...)` across a `yield` in an async generator (such as SSE streams):
        Python's `ContextVar.reset(token)` fails closed with `ValueError` (or risks cross-request context
        bleed) when resumed or closed in a different context. Scope `user_context(...)` tightly around
        individual non-yielding `await` calls instead.
    """
    if user is not None:
        resolved = user
    else:
        if not user_id:
            raise MissingConfigurationError("user_context requires user_id when UserContext is not passed.")
        resolved = UserContext(
            user_id=user_id,
            username=username,
            session_name=session_name,
            session_description=session_description,
            client_id=client_id,
            extra=extra or {},
        )
    token = _current_user_context.set(resolved)
    try:
        yield resolved
    finally:
        _current_user_context.reset(token)


def get_write_session(
    mgmt_name: str | None = None,
    domain_name: str | None = None,
) -> WriteSession | None:
    """Return the active `WriteSession` if one is bound, open, active, and matches `(mgmt_name, domain_name)`."""
    ws = _current_write_session.get()
    if ws is None or ws.state != WriteSessionState.ACTIVE or ws.is_closed:
        return None
    if not ws.matches_scope(mgmt_name=mgmt_name, domain_name=domain_name):
        return None
    return ws


@contextmanager
def write_session_context(session: WriteSession) -> Iterator[WriteSession]:
    """Bind a `WriteSession` to the current `contextvars` scope."""
    token = _current_write_session.set(session)
    try:
        yield session
    finally:
        _current_write_session.reset(token)


async def _await_shielded_step[T](
    awaitable: Awaitable[T],
    *,
    known_sids: Sequence[str] | None = None,
    label: str | None = None,
    timeout: float | None = 30.0,
) -> tuple[T | None, asyncio.CancelledError | None]:
    """Await a cleanup coroutine to completion under cancel protection and deadline bound."""
    task = asyncio.ensure_future(awaitable)
    pending_cancel: asyncio.CancelledError | None = None
    loop = asyncio.get_running_loop()
    deadline = (loop.time() + timeout) if timeout is not None else None
    while not task.done():
        remaining: float | None = None
        if deadline is not None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                task.cancel()
                try:
                    await asyncio.wait({task}, timeout=0.05)
                except asyncio.CancelledError as drain_exc:
                    # A cancellation arriving during the drain window must be captured (at most
                    # one) and re-raised by the caller's finally chain – never silently dropped
                    # (REQ-SESS-028 / SCN-SESS-028-3 cancel-resilient cleanup).
                    if pending_cancel is None:
                        pending_cancel = drain_exc
                if task.done() and not task.cancelled():
                    task.exception()
                desc = label or "Shielded cleanup"
                logger.warning(f"{desc} timed out after {timeout}s during shielded cleanup.")
                return None, pending_cancel
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=remaining)
            break
        except TimeoutError:
            task.cancel()
            try:
                await asyncio.wait({task}, timeout=0.05)
            except asyncio.CancelledError as drain_exc:
                if pending_cancel is None:
                    pending_cancel = drain_exc
            if task.done() and not task.cancelled():
                task.exception()
            desc = label or "Shielded cleanup"
            logger.warning(f"{desc} timed out after {timeout}s during shielded cleanup.")
            return None, pending_cancel
        except asyncio.CancelledError as exc:
            if pending_cancel is None:
                pending_cancel = exc
        except ServerIdentityError:
            raise
        except Exception as exc:
            desc = label or "Shielded cleanup"
            logger.warning(
                f"{desc} failed: {redact_sid(str(exc), known_sids=known_sids)}",
                error_type=type(exc).__name__,
            )
            return None, pending_cancel
    try:
        return task.result(), pending_cancel
    except asyncio.CancelledError as exc:
        return None, pending_cancel or exc
    except ServerIdentityError:
        raise
    except Exception as exc:
        desc = label or "Shielded cleanup"
        logger.warning(
            f"{desc} failed: {redact_sid(str(exc), known_sids=known_sids)}",
            error_type=type(exc).__name__,
        )
        return None, pending_cancel


async def shielded_best_effort[T](
    awaitable: Awaitable[T],
    *,
    known_sids: Sequence[str] | None = None,
    label: str | None = None,
) -> T | None:
    """Await a cleanup coroutine under `asyncio.shield`, logging non-identity failures visibly."""
    res, pending_cancel = await _await_shielded_step(awaitable, known_sids=known_sids, label=label)
    if pending_cancel is not None:
        raise pending_cancel
    return res


async def run_cancel_resilient_cleanup(
    *steps: tuple[str, Callable[[], Awaitable[Any]]],
    known_sids: Sequence[str] | None = None,
) -> None:
    """Execute cleanup steps sequentially under shield so `CancelledError` never skips later steps or detaches tasks."""
    pending_identity_err: ServerIdentityError | None = None
    pending_cancel: asyncio.CancelledError | None = None
    for label, step_fn in steps:
        try:
            _, step_cancel = await _await_shielded_step(step_fn(), known_sids=known_sids, label=label)
            if step_cancel is not None and pending_cancel is None:
                pending_cancel = step_cancel
        except ServerIdentityError as exc:
            if pending_identity_err is None:
                pending_identity_err = exc
    if pending_identity_err is not None:
        raise pending_identity_err
    if pending_cancel is not None:
        raise pending_cancel


async def _discard_write_session_best_effort(
    ws: WriteSession,
    api_call_fn: Callable[..., Awaitable[ApiCallResult]],
    *,
    domain: str | None,
    label: str,
) -> None:
    """Invoke `discard` under shielded completion, marking `ws.mark_discarded()` only on confirmed success."""
    if not ws.sid:
        return
    known = [ws.sid]
    res, pending_cancel = await _await_shielded_step(
        api_call_fn(
            ws.mgmt_name,
            "discard",
            {},
            domain=domain,
            sid=ws.sid,
            server_ip=ws.server_ip,
        ),
        label=label,
        known_sids=known,
    )
    if res is not None and res.success:
        ws.mark_discarded()
    elif res is not None:
        detail = redact_sid(res.error_message or f"status={res.status_code}", known_sids=known)
        logger.warning(
            f"{label} failed on '{ws.mgmt_name}:{ws.domain_name}': {detail}",
            mgmt_name=ws.mgmt_name,
            domain=ws.domain_name,
            error_code=res.error_code,
        )
    if pending_cancel is not None:
        raise pending_cancel


@asynccontextmanager
async def run_write_session_lifecycle(
    ws: WriteSession,
    *,
    api_call_fn: Callable[..., Awaitable[ApiCallResult]],
    logout_fn: Callable[..., Awaitable[Any]],
    domain: str | None = None,
    publish_on_exit: bool = True,
    discard_on_exit: bool = True,
    on_domain_invalidated: Callable[[str, str | None], None] | None = None,
) -> AsyncIterator[WriteSession]:
    """Bind `ws` to `contextvars`, auto-discard/publish per exit mode, and always run cancel-resilient logout."""
    mgmt_name = ws.mgmt_name
    dom_key = ws.domain_name
    known = [ws.sid] if ws.sid else None
    pending_cancel: asyncio.CancelledError | None = None
    pending_identity_err: ServerIdentityError | None = None
    try:
        with write_session_context(ws):
            try:
                yield ws
            except BaseException as block_exc:
                if ws.state == WriteSessionState.ACTIVE and not ws.exit_auto_actions_suppressed:
                    try:
                        await _discard_write_session_best_effort(
                            ws,
                            api_call_fn,
                            domain=domain,
                            label="write_session.discard_on_error",
                        )
                    except asyncio.CancelledError as cancel_exc:
                        if pending_cancel is None and not isinstance(block_exc, asyncio.CancelledError):
                            pending_cancel = cancel_exc
                    except ServerIdentityError as id_exc:
                        pending_identity_err = id_exc
                    finally:
                        ws.overlay.clear()
                if pending_identity_err is not None and not isinstance(block_exc, ServerIdentityError):
                    raise pending_identity_err from block_exc
                raise

            if ws.state == WriteSessionState.ACTIVE and not ws.exit_auto_actions_suppressed:
                if publish_on_exit:
                    if ws.last_checkpoint == "published" and not ws.has_uncommitted_writes:
                        ws.mark_published()
                    elif ws.last_checkpoint == "discarded" and not ws.has_uncommitted_writes:
                        ws.mark_discarded()
                    else:
                        try:
                            pub_res = await api_call_fn(
                                mgmt_name,
                                "publish",
                                {},
                                domain=domain,
                                sid=ws.sid,
                                server_ip=ws.server_ip,
                                wait_for_task=True,
                            )
                        except BaseException as pub_exc:
                            outcome = classify_publish_outcome(pub_exc)
                            if outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
                                ws.mark_publish_indeterminate()
                                if on_domain_invalidated is not None:
                                    on_domain_invalidated(mgmt_name, domain)
                            elif not isinstance(pub_exc, ServerIdentityError):
                                try:
                                    await _discard_write_session_best_effort(
                                        ws,
                                        api_call_fn,
                                        domain=domain,
                                        label="write_session.discard_on_publish_error",
                                    )
                                except asyncio.CancelledError as cancel_exc:
                                    pending_cancel = cancel_exc
                                except ServerIdentityError as id_exc:
                                    pending_identity_err = id_exc
                                finally:
                                    ws.overlay.clear()
                            if pending_identity_err is not None and not isinstance(pub_exc, ServerIdentityError):
                                raise pending_identity_err from pub_exc
                            raise

                        pub_outcome = classify_publish_outcome(pub_res)
                        if pub_outcome == PublishOutcomeKind.PUBLISHED:
                            ws.mark_published()
                            if on_domain_invalidated is not None:
                                on_domain_invalidated(mgmt_name, domain)
                        elif pub_outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
                            ws.mark_publish_indeterminate()
                            if on_domain_invalidated is not None:
                                on_domain_invalidated(mgmt_name, domain)
                            raise SessionError(
                                f"Publish outcome indeterminate on {mgmt_name!r} ({dom_key!r}): "
                                f"{pub_res.error_message or pub_res.error_code or 'publish indeterminate'}",
                                known_sids=known,
                            )
                        else:
                            try:
                                await _discard_write_session_best_effort(
                                    ws,
                                    api_call_fn,
                                    domain=domain,
                                    label="write_session.discard_on_publish_failure",
                                )
                            except asyncio.CancelledError as cancel_exc:
                                pending_cancel = cancel_exc
                            except ServerIdentityError as id_exc:
                                pending_identity_err = id_exc
                            finally:
                                ws.overlay.clear()
                            if pending_identity_err is not None:
                                raise pending_identity_err
                            raise SessionError(
                                f"Failed to publish WriteSession on {mgmt_name!r} ({dom_key!r}): "
                                f"{pub_res.error_message or 'publish failed'}",
                                known_sids=known,
                            )
                else:
                    if ws.has_uncommitted_writes and discard_on_exit:
                        try:
                            await _discard_write_session_best_effort(
                                ws,
                                api_call_fn,
                                domain=domain,
                                label="write_session.discard_on_dirty_exit",
                            )
                        except asyncio.CancelledError as cancel_exc:
                            pending_cancel = cancel_exc
                        except ServerIdentityError as id_exc:
                            pending_identity_err = id_exc
                        finally:
                            ws.overlay.clear()
                        if pending_identity_err is not None:
                            raise pending_identity_err
                    elif ws.last_checkpoint == "published" and not ws.has_uncommitted_writes:
                        ws.mark_published()
                    elif ws.last_checkpoint == "discarded" and not ws.has_uncommitted_writes:
                        ws.mark_discarded()
    finally:
        ws.overlay.clear()
        logout_identity_err: ServerIdentityError | None = None
        logout_cancel: asyncio.CancelledError | None = None
        try:
            if ws.sid:
                _, logout_cancel = await _await_shielded_step(
                    logout_fn(mgmt_name, ws.sid, server_ip=ws.server_ip),
                    label="write_session.logout",
                    known_sids=known,
                )
        except ServerIdentityError as exc:
            logout_identity_err = exc
        finally:
            ws.clear_sid()
        if logout_identity_err is not None:
            raise logout_identity_err
        if pending_identity_err is not None:
            raise pending_identity_err
        if logout_cancel is not None:
            raise logout_cancel
        if pending_cancel is not None:
            raise pending_cancel


@asynccontextmanager
async def open_api_write_session(
    api: ApiPort,
    mgmt_name: str,
    domain: str | None = None,
    *,
    auth: AuthContext | None = None,
    user: UserContext | None = None,
    session_name: str | None = None,
    session_description: str | None = None,
    session_uid: str | None = None,
    publish_on_exit: bool = True,
    discard_on_exit: bool = True,
    on_domain_invalidated: Callable[[str, str | None], None] | None = None,
) -> AsyncIterator[WriteSession]:
    """Open an isolated `WriteSession` directly against an `ApiPort` with discard/publish/logout lifecycle.

    When `session_uid` is omitted it is resolved best-effort via a no-`uid` `show-session` self-query
    (EA-050) **inside** the lifecycle-protected region, so cancellation during resolution still runs
    shielded logout + `clear_sid()`; any failure keeps `None` (previous behavior) and never raises.
    """
    dom_key = normalize_domain_key(domain)
    resolved_user = user or get_user_context()
    eff_name = session_name or (resolved_user.session_name if resolved_user else None)
    eff_desc = session_description or (resolved_user.session_description if resolved_user else None)

    sid, server_ip = await api.create_dedicated_session(
        mgmt_name,
        domain,
        auth=auth,
        session_name=eff_name,
        session_description=eff_desc,
    )
    ws = WriteSession(
        mgmt_name=mgmt_name,
        domain_name=dom_key,
        sid=sid,
        server_ip=server_ip,
        session_uid=session_uid,
        session_name=eff_name,
        auth=auth,
        user=resolved_user,
        overlay=SessionOverlay(mgmt_name, dom_key),
    )
    async with run_write_session_lifecycle(
        ws,
        api_call_fn=api.api_call,
        logout_fn=api.logout_sid,
        domain=domain,
        publish_on_exit=publish_on_exit,
        discard_on_exit=discard_on_exit,
        on_domain_invalidated=on_domain_invalidated,
    ) as bound_ws:
        if bound_ws.session_uid is None:
            try:
                uid_res = await api.api_call(
                    mgmt_name,
                    "show-session",
                    {},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                    wait_for_task=False,
                )
                raw_uid = uid_res.data.get("uid") if uid_res.success else None
                if raw_uid is not None and str(raw_uid).strip():
                    bound_ws.session_uid = str(raw_uid)
                else:
                    # Unresolved uid hint: warn for both the error-result shape (success=False)
                    # and the missing-uid shape (EA-050) so operators get a signal either way.
                    logger.warning(
                        "show-session uid hint unavailable; in-block manual self-discard with explicit uid "
                        "will not checkpoint on this WriteSession.",
                        mgmt_name=mgmt_name,
                        domain=dom_key,
                        error_type=uid_res.error_code if not uid_res.success else "uid_absent",
                        detail=redact_sid(uid_res.error_message or "", known_sids=[sid]),
                    )
            except ServerIdentityError:
                # ADR-011: never suppress ServerIdentityError; the lifecycle finally block still runs
                # shielded logout + clear_sid() before the error propagates.
                raise
            except Exception as exc:
                logger.warning(
                    "show-session uid hint unavailable; in-block manual self-discard with explicit uid "
                    "will not checkpoint on this WriteSession.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                    error_type=type(exc).__name__,
                    detail=redact_sid(str(exc), known_sids=[sid]),
                )
        yield bound_ws


def _sanitize_overlay_value(val: Any) -> Any:
    """Recursively omit sensitive mapping keys and redact SIDs in overlay payloads."""
    if isinstance(val, Mapping):
        return {k: _sanitize_overlay_value(v) for k, v in val.items() if not is_sensitive_key(str(k))}
    if isinstance(val, list):
        return [_sanitize_overlay_value(item) for item in val]
    if isinstance(val, tuple):
        return tuple(_sanitize_overlay_value(item) for item in val)
    if isinstance(val, str):
        return redact_sid(val)
    return val


def _find_overlay_entry_for_set(
    store: Mapping[str, CPObject | CPService],
    *,
    target_type: str,
    req_uid: str,
    old_name: str,
) -> CPObject | CPService | None:
    if req_uid and req_uid in store:
        return store[req_uid]
    if old_name:
        synth = f"overlay:{target_type}:{old_name}"
        if synth in store:
            return store[synth]
        for entry in store.values():
            if entry.type == target_type and entry.name == old_name:
                return entry
    return None


def _base_raw_from_existing(existing: CPObject | CPService | None) -> dict[str, Any]:
    if existing is None:
        return {}
    base = existing.model_dump(
        by_alias=True,
        exclude={"raw_data", "id", "object_id", "service_id", "mgmt_name", "domain_name"},
        exclude_none=True,
    )
    if isinstance(existing.raw_data, Mapping):
        for k, v in existing.raw_data.items():
            if not is_sensitive_key(str(k)):
                base[k] = v
    return base


def update_overlay_from_command(
    overlay: SessionOverlay,
    command: str,
    payload: dict[str, Any] | None,
    result: ApiCallResult,
) -> None:
    """Update `SessionOverlay` when `add-*`, `set-*`, or `delete-*` succeeds inside a `WriteSession`."""
    if not result.success:
        return
    clean = command.strip().lower().lstrip("/")
    if not clean.startswith(("add-", "set-", "delete-")):
        return

    verb, _, target_type = clean.partition("-")
    if not target_type or target_type in NON_OVERLAY_MUTATION_TARGETS:
        return

    is_service = target_type in SERVICE_COMMAND_TYPES or target_type.startswith("service-")
    req_data = payload or {}
    resp_data = result.data if isinstance(result.data, dict) else {}

    if verb in ("add", "set"):
        clean_req_raw = _sanitize_overlay_value(req_data)
        clean_resp_raw = _sanitize_overlay_value(resp_data)
        clean_req = dict(clean_req_raw) if isinstance(clean_req_raw, dict) else {}
        clean_resp = dict(clean_resp_raw) if isinstance(clean_resp_raw, dict) else {}

        old_name = str(clean_req.get("name") or "").strip()
        new_name_raw = clean_req.get("new-name")
        new_name = str(new_name_raw).strip() if isinstance(new_name_raw, str) and new_name_raw.strip() else ""
        req_uid = str(clean_resp.get("uid") or clean_req.get("uid") or "").strip()

        existing_entry: CPObject | CPService | None = None
        if verb == "set":
            store: Mapping[str, CPObject | CPService] = (
                overlay._upserted_services if is_service else overlay._upserted_objects
            )
            existing_entry = _find_overlay_entry_for_set(
                store, target_type=target_type, req_uid=req_uid, old_name=old_name
            )

        base_raw = _base_raw_from_existing(existing_entry)
        merged_raw: dict[str, Any] = {**base_raw, **clean_req, **clean_resp}
        merged_raw.pop("new-name", None)
        if "type" not in merged_raw or not merged_raw.get("type"):
            merged_raw["type"] = target_type

        eff_name = str(
            clean_resp.get("name") or new_name or clean_req.get("name") or base_raw.get("name") or ""
        ).strip()
        if eff_name:
            merged_raw["name"] = eff_name

        eff_uid = req_uid
        if not eff_uid and existing_entry is not None and not existing_entry.uid.startswith("overlay:"):
            eff_uid = existing_entry.uid
        if not eff_uid and not eff_name:
            return
        if not eff_uid:
            eff_uid = f"overlay:{target_type}:{eff_name}"
        merged_raw["uid"] = eff_uid

        # Clean up stale synthetic entry (and suppress cached pre-rename name when synthetic) on rename
        if verb == "set" and new_name and old_name and eff_name and old_name != eff_name:
            old_synth = f"overlay:{target_type}:{old_name}"
            if is_service:
                overlay._upserted_services.pop(old_synth, None)
                if eff_uid.startswith("overlay:"):
                    overlay._deleted_service_names.add((target_type, old_name))
            else:
                overlay._upserted_objects.pop(old_synth, None)
                if eff_uid.startswith("overlay:"):
                    overlay._deleted_object_names.add((target_type, old_name))

        if is_service:
            svc = CPService.from_cp_dict(overlay.mgmt_name, overlay.domain_name, merged_raw)
            overlay.record_service_upsert(svc)
        else:
            obj = CPObject.from_cp_dict(overlay.mgmt_name, overlay.domain_name, merged_raw)
            overlay.record_object_upsert(obj)
        return

    if verb == "delete":
        uid_val = req_data.get("uid") or resp_data.get("uid")
        name_val = req_data.get("name") or resp_data.get("name")
        uid_str = str(uid_val) if isinstance(uid_val, str) and uid_val else None
        name_str = str(name_val) if isinstance(name_val, str) and name_val else None
        if is_service:
            overlay.record_service_delete(uid=uid_str, name=name_str, svc_type=target_type)
        else:
            overlay.record_object_delete(uid=uid_str, name=name_str, obj_type=target_type)


class WriteSessionCommandTracker:
    """Shared WriteSession mutation, overlay, checkpoint, indeterminate-publish, and invalidation tracker.

    Consolidates the command-tracking lifecycle across `AMgmtClient.api_call()` and
    `ClientLifecycleMixin.api_call()` so both paths enforce `ADR-001` / `INV-WS-002` identically.
    """

    def __init__(
        self,
        *,
        target_ws: WriteSession | None,
        active_ws: WriteSession | None,
        clean_cmd: str,
        payload: dict[str, Any] | None,
        mgmt_name: str,
        domain: str | None,
        track_mutation: bool = True,
        update_overlay: bool = True,
        invalidate_domain_fn: Callable[[str, str | None], None] | None = None,
    ) -> None:
        self._target_ws = target_ws
        self._clean_cmd = clean_cmd
        self._payload = payload
        self._mgmt_name = mgmt_name
        self._eff_domain = domain or (active_ws.domain_name if active_ws is not None else None)
        self._update_overlay = update_overlay
        self._invalidate_domain_fn = invalidate_domain_fn
        self._tracked_mut = track_mutation and target_ws is not None and is_write_session_mutating_command(clean_cmd)

    def begin(self) -> None:
        """Mark the target `WriteSession` as having an in-flight mutation before dispatch."""
        if self._tracked_mut and self._target_ws is not None:
            self._target_ws.begin_mutation()

    def on_exception(self, exc: BaseException, *, allow_presend_rollback: bool = False) -> None:
        """Finish mutation tracking and handle indeterminate publish outcomes on exception."""
        if self._tracked_mut and self._target_ws is not None:
            presend = allow_presend_rollback and is_presend_failure(exc)
            self._target_ws.finish_mutation(presend_failed=presend)
            self._tracked_mut = False
        if self._clean_cmd == "publish" and classify_publish_outcome(exc) in (
            PublishOutcomeKind.INDETERMINATE,
            PublishOutcomeKind.PARTIAL_FAILURE,
        ):
            if self._target_ws is not None and self._target_ws.state == WriteSessionState.ACTIVE:
                self._target_ws.mark_publish_indeterminate()
            if self._invalidate_domain_fn is not None:
                self._invalidate_domain_fn(self._mgmt_name, self._eff_domain)

    def on_result(self, res: ApiCallResult) -> None:
        """Finish mutation tracking, update overlay/checkpoints, and handle publish outcomes on result."""
        if self._tracked_mut and self._target_ws is not None:
            self._target_ws.finish_mutation(presend_failed=False)
            self._tracked_mut = False

        if self._update_overlay and self._target_ws is not None:
            update_overlay_from_command(self._target_ws.overlay, self._clean_cmd, self._payload, res)
            if self._clean_cmd == "publish" and res.success:
                self._target_ws.record_checkpoint_publish()
            elif (
                self._clean_cmd == "discard" and res.success and is_self_discard_payload(self._target_ws, self._payload)
            ):
                self._target_ws.record_checkpoint_discard()

        if self._clean_cmd == "publish":
            outcome = classify_publish_outcome(res)
            if (
                outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)
                and self._target_ws is not None
                and self._target_ws.state == WriteSessionState.ACTIVE
            ):
                self._target_ws.mark_publish_indeterminate()
            if (
                outcome
                in (
                    PublishOutcomeKind.PUBLISHED,
                    PublishOutcomeKind.INDETERMINATE,
                    PublishOutcomeKind.PARTIAL_FAILURE,
                )
                and self._invalidate_domain_fn is not None
            ):
                self._invalidate_domain_fn(self._mgmt_name, self._eff_domain)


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
    "auth_context",
    "classify_publish_outcome",
    "get_auth_context",
    "get_user_context",
    "get_write_session",
    "is_presend_failure",
    "is_self_discard_payload",
    "is_write_session_mutating_command",
    "normalize_domain_key",
    "open_api_write_session",
    "run_cancel_resilient_cleanup",
    "run_write_session_lifecycle",
    "shielded_best_effort",
    "update_overlay_from_command",
    "user_context",
    "write_session_context",
]
