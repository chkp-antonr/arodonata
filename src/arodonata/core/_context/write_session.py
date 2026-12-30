"""`WriteSession` FSM subsystem: states, outcome classification, mutation tracking, `contextvars` binding, and `WriteSessionCommandTracker`."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from arodonata.core._context import logger
from arodonata.core._context.overlay import SessionOverlay, update_overlay_from_command
from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ApiTimeoutError,
    SessionStateError,
    TaskPollError,
    TaskTimeoutError,
    TransportError,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.primitives import is_readonly_command

if TYPE_CHECKING:
    from arodonata.core._context.auth import AuthContext, UserContext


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


_current_write_session: ContextVar[WriteSession | None] = ContextVar("arodonata_write_session", default=None)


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
