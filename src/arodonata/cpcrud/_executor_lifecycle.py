"""Concurrency, lifecycle, close(), and ADR-001 helpers for CPCRUD `Executor` (`arodonata.cpcrud._executor_lifecycle`)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Any
from weakref import WeakKeyDictionary

from arodonata.core.context import (
    PublishOutcomeKind,
    WriteSession,
    WriteSessionState,
    classify_publish_outcome,
    normalize_domain_key,
    run_cancel_resilient_cleanup,
)
from arodonata.core.errors import CacheError, ServerIdentityError, redact_sid
from arodonata.core.events import (
    CPCRUDActionEvent,
    CPCRUDCompletedEvent,
    CPCRUDDomainPublishedEvent,
    CPCRUDEvent,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.ports import ApiPort
from arodonata.cpcrud._executor_helpers import (
    _discard_and_logout_staged_info,
    _extract_published_session_uid,
    _is_domain_head_stale,
    _select_staged_eviction_key,
    build_staged_failure_events,
    is_indeterminate_publish,
    safe_invalidate_domain,
)
from arodonata.cpcrud.models import ActionResult, DomainStamp, Outcome, PlannedAction, StagedSessionInfo


class StagedRegistryGuard:
    """Loop-scoped `asyncio.Lock` + `in_flight_keys` + close guard for `Executor._staged_sessions`."""

    def __init__(self) -> None:
        self._locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()
        self._fallback_lock: asyncio.Lock | None = None
        self.in_flight_keys: set[tuple[str, str, str]] = set()
        self.closed: bool = False

    def _lock(self) -> asyncio.Lock:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover
            if self._fallback_lock is None:
                self._fallback_lock = asyncio.Lock()
            return self._fallback_lock
        lock = self._locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[loop] = lock
        return lock

    def ensure_open(self) -> None:
        """Raise `RuntimeError` if this `Executor` / `CPCRUDService` has been closed."""
        if self.closed:
            raise RuntimeError("CPCRUDService is closed.")

    async def try_begin_in_flight(self, key: tuple[str, str, str]) -> ApiCallResult | None:
        """Acquire exclusive in-flight ownership of staged key `(mgmt, dom_key, session_uid)`."""
        async with self._lock():
            self.ensure_open()
            if key in self.in_flight_keys:
                return ApiCallResult(
                    success=False,
                    status_code=409,
                    error_code="staged_session_in_flight",
                    error_message=(
                        f"Staged session {key[2]} on {key[0]}:{key[1]} already has a publish or discard in flight."
                    ),
                )
            self.in_flight_keys.add(key)
            return None

    async def finish_in_flight(
        self,
        key: tuple[str, str, str],
        *,
        pop_entry: bool,
        registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
    ) -> None:
        """Release `key` from `in_flight_keys` and optionally pop from `registry` (always if closed)."""
        async with self._lock():
            self.in_flight_keys.discard(key)
            if pop_entry or self.closed:
                entry = registry.pop(key, None)
                if self.closed and entry is not None:
                    entry.clear_sid()

    async def register_and_evict(
        self,
        api: ApiPort,
        registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
        staged_sessions: list[StagedSessionInfo],
        st_key: tuple[str, str, str],
        staged_info: StagedSessionInfo,
        owner_key: str,
        cleaned_up_ref: list[bool] | None,
    ) -> None:
        """Register `staged_info` under lock and evict capacity overflow skipping `in_flight_keys`."""
        evicted_entries: list[StagedSessionInfo] = []
        overflow_rejected = False
        async with self._lock():
            self.ensure_open()
            staged_sessions.append(staged_info)
            registry.pop(st_key, None)
            registry[st_key] = staged_info
            while len(registry) > 256:
                evict_key = _select_staged_eviction_key(
                    registry,
                    owner_key,
                    exclude_key=st_key,
                    exclude_keys=self.in_flight_keys,
                )
                if evict_key is None:
                    registry.pop(st_key, None)
                    if staged_sessions and staged_sessions[-1] is staged_info:
                        staged_sessions.pop()
                    overflow_rejected = True
                    break
                evicted_entries.append(registry.pop(evict_key))

        if overflow_rejected:
            try:
                await _discard_and_logout_staged_info(api, staged_info)
            finally:
                if cleaned_up_ref is not None:
                    cleaned_up_ref[0] = True
            raise CacheError(
                "Executor staged session registry is full (256 distinct single-session callers); "
                "publish or discard an existing staged session before staging another."
            )

        try:
            for ev_info in evicted_entries:
                await _discard_and_logout_staged_info(api, ev_info)
        except BaseException:
            await self._rollback_registration(registry, staged_sessions, st_key, staged_info)
            raise

    async def _rollback_registration(
        self,
        registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
        staged_sessions: list[StagedSessionInfo],
        st_key: tuple[str, str, str],
        staged_info: StagedSessionInfo,
    ) -> None:
        """Pop a just-registered entry under lock and clear its SID so aborted registration leaves zero ghost entries."""
        async with self._lock():
            if registry.get(st_key) is staged_info:
                registry.pop(st_key, None)
                if staged_sessions and staged_sessions[-1] is staged_info:
                    staged_sessions.pop()
        staged_info.clear_sid()

    async def close(self, registry: OrderedDict[tuple[str, str, str], StagedSessionInfo]) -> None:
        """Idempotently mark closed under lock and clear local SID handles without discarding remote sessions."""
        async with self._lock():
            self.closed = True
            for entry in registry.values():
                entry.clear_sid()
            registry.clear()


async def cleanup_executor_write_session(
    *,
    api: ApiPort,
    mgmt_name: str,
    dom_name: str,
    ws: WriteSession,
    registration_ok: bool,
    no_publish: bool,
    keep_session: bool,
    staged_cleanup_done: bool,
    discard_attempted_ref: list[bool],
    events: list[CPCRUDEvent],
    warnings: list[str] | None,
    shielded_discard_fn: Callable[..., Awaitable[bool]],
) -> None:
    """Cancel-resilient batch cleanup running optional discard + mandatory logout_sid and clearing SID."""
    if staged_cleanup_done:
        ws.clear_sid()
        return
    if registration_ok and no_publish and keep_session:
        return
    ws.overlay.clear()
    steps: list[tuple[str, Callable[[], Awaitable[Any]]]] = []
    if ws.state == WriteSessionState.ACTIVE and not discard_attempted_ref[0]:
        steps.append(
            (
                f"cpcrud_pass.discard {mgmt_name}:{dom_name}",
                lambda: shielded_discard_fn(
                    api,
                    mgmt_name,
                    dom_name,
                    ws,
                    events=events,
                    warnings=warnings,
                    discard_attempted_ref=discard_attempted_ref,
                ),
            )
        )
    if ws.sid:
        steps.append(
            (
                f"cpcrud_pass.logout_sid {mgmt_name}:{dom_name}",
                lambda: api.logout_sid(mgmt_name, ws.sid, server_ip=ws.server_ip),
            )
        )
    try:
        if steps:
            await run_cancel_resilient_cleanup(*steps, known_sids=[ws.sid] if ws.sid else None)
    finally:
        ws.clear_sid()


def record_indeterminate_publish(
    *,
    ws: WriteSession,
    invalidate_domain: Callable[[str, str | None], None],
    mgmt_name: str,
    dom_name: str,
    dom_label: str,
    dom_actions: list[PlannedAction],
    results_by_id: dict[str, ActionResult],
    events: list[CPCRUDEvent],
    indeterminate_domains: set[tuple[str, str]] | None,
    detail: str,
) -> None:
    """Apply `ADR-001` indeterminate `publish` state transitions, cache invalidation, and action errors."""
    ws.mark_publish_indeterminate()
    invalidate_domain(mgmt_name, dom_name or None)
    if indeterminate_domains is not None:
        indeterminate_domains.add((mgmt_name, normalize_domain_key(dom_name or None)))
    safe_detail = redact_sid(detail, known_sids=[ws.sid] if ws.sid else None)
    msg = (
        f"Publish outcome indeterminate on {dom_label} (per ADR-001, session was NOT discarded "
        f"and mutations will NOT be replayed): {safe_detail}"
    )
    for act in dom_actions:
        prev_r = results_by_id.get(act.action_id)
        if prev_r is not None and prev_r.outcome in (Outcome.CREATE, Outcome.UPDATE, Outcome.DELETE):
            results_by_id[act.action_id] = prev_r.model_copy(
                update={
                    "outcome": Outcome.ERROR,
                    "status": "error",
                    "success": False,
                    "error": msg,
                    "message": msg,
                }
            )
    events.append(
        CPCRUDActionEvent(
            phase="failed",
            mgmt_name=mgmt_name,
            domain=dom_name or None,
            outcome=Outcome.ERROR.value,
            error=msg,
            message=msg,
        )
    )


async def collect_known_sids_best_effort(api: ApiPort, mgmt_name: str) -> list[str] | None:
    """Best-effort collection of known SIDs from `api.list_known_sids` for error scrubbing."""
    list_fn = getattr(api, "list_known_sids", None)
    if not callable(list_fn):
        return None
    try:
        res = list_fn(mgmt_name=mgmt_name)
        sids = await res if asyncio.iscoroutine(res) or hasattr(res, "__await__") else res
        if isinstance(sids, (list, tuple, set)):
            return [str(s) for s in sids if s]
    except ServerIdentityError:
        raise
    except Exception:
        return None
    return None


def handle_executor_cleanup_error(exc: BaseException, *, label: str, known_sids: list[str] | None = None) -> str:
    """Propagate `ServerIdentityError` and return a SID-redacted summary for other cleanup exceptions."""
    if isinstance(exc, ServerIdentityError):
        raise exc
    return redact_sid(f"{label}: {exc}", known_sids=known_sids)


async def execute_and_classify_publish(
    *,
    api: ApiPort,
    check_domain_head: Callable[[str, str], Awaitable[tuple[bool, str | None, Any, str | None]]],
    invalidate_domain: Callable[[str, str | None], None],
    shielded_discard_fn: Callable[..., Awaitable[bool]],
    mgmt_name: str,
    dom_name: str,
    dom_label: str,
    ws: WriteSession,
    dom_actions: list[PlannedAction],
    session_uid: str | None,
    results_by_id: dict[str, ActionResult],
    events: list[CPCRUDEvent],
    published_domains: list[str],
    published_sessions: dict[str, str],
    warnings: list[str] | None,
    discard_attempted_ref: list[bool] | None,
    indeterminate_domains: set[tuple[str, str]] | None,
) -> None:
    """Execute `publish` for a domain batch and handle success, ADR-001 indeterminacy, or discard."""
    try:
        pub_res = await api.api_call(
            mgmt_name,
            "publish",
            {},
            domain=dom_name or None,
            sid=ws.sid,
            server_ip=ws.server_ip,
            wait_for_task=True,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        ws.overlay.clear()
        if classify_publish_outcome(exc) in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
            record_indeterminate_publish(
                ws=ws,
                invalidate_domain=invalidate_domain,
                mgmt_name=mgmt_name,
                dom_name=dom_name,
                dom_label=dom_label,
                dom_actions=dom_actions,
                results_by_id=results_by_id,
                events=events,
                indeterminate_domains=indeterminate_domains,
                detail=str(exc) or type(exc).__name__,
            )
            return
        safe_pub_exc = redact_sid(str(exc), known_sids=[ws.sid])
        pub_res = ApiCallResult(success=False, status_code=500, error_code="publish_failed", error_message=safe_pub_exc)
    except BaseException as exc:
        ws.overlay.clear()
        record_indeterminate_publish(
            ws=ws,
            invalidate_domain=invalidate_domain,
            mgmt_name=mgmt_name,
            dom_name=dom_name,
            dom_label=dom_label,
            dom_actions=dom_actions,
            results_by_id=results_by_id,
            events=events,
            indeterminate_domains=indeterminate_domains,
            detail=str(exc) or type(exc).__name__,
        )
        raise

    ws.overlay.clear()
    pub_outcome = classify_publish_outcome(pub_res)
    if pub_outcome == PublishOutcomeKind.PUBLISHED:
        ws.mark_published()
        published_domains.append(dom_label)
        pub_data = pub_res.data if isinstance(pub_res.data, dict) else {}
        pub_uid = _extract_published_session_uid(pub_data) or session_uid or None
        if pub_uid is None:
            head_ok, head_uid, _, _ = await check_domain_head(mgmt_name, dom_name)
            if head_ok and head_uid:
                pub_uid = head_uid
        if pub_uid:
            published_sessions[dom_label] = pub_uid
        invalidate_domain(mgmt_name, dom_name or None)
        events.append(
            CPCRUDDomainPublishedEvent(
                mgmt_name=mgmt_name,
                domain=dom_name or None,
                session_uid=pub_uid,
                message=f"Published changes on {dom_label}.",
            )
        )
        return

    if pub_outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
        record_indeterminate_publish(
            ws=ws,
            invalidate_domain=invalidate_domain,
            mgmt_name=mgmt_name,
            dom_name=dom_name,
            dom_label=dom_label,
            dom_actions=dom_actions,
            results_by_id=results_by_id,
            events=events,
            indeterminate_domains=indeterminate_domains,
            detail=pub_res.error_message or pub_res.error_code or f"HTTP {pub_res.status_code}",
        )
        return

    pub_err = redact_sid(pub_res.error_message or pub_res.error_code or "publish failed", known_sids=[ws.sid])
    await shielded_discard_fn(
        api, mgmt_name, dom_name, ws, events=events, warnings=warnings, discard_attempted_ref=discard_attempted_ref
    )
    for act in dom_actions:
        prev_r = results_by_id.get(act.action_id)
        if prev_r is not None and prev_r.outcome in (Outcome.CREATE, Outcome.UPDATE, Outcome.DELETE):
            results_by_id[act.action_id] = prev_r.model_copy(
                update={
                    "outcome": Outcome.ERROR,
                    "status": "error",
                    "success": False,
                    "error": f"Publish failed: {pub_err}",
                    "message": f"Publish failed: {pub_err}",
                }
            )
    events.append(
        CPCRUDActionEvent(
            phase="failed",
            mgmt_name=mgmt_name,
            domain=dom_name or None,
            outcome=Outcome.ERROR.value,
            error=f"Publish failed: {pub_err}",
            message=f"Publish failed on {dom_label}: {pub_err}",
        )
    )


async def check_staged_pre_takeover_staleness(
    *,
    mgmt_name: str,
    dom_key: str,
    session_uid: str,
    allow_stale: bool,
    sid: str | None,
    staged_entry: StagedSessionInfo | None,
    baseline_readable: bool | None,
    baseline_session_uid: str | None,
    baseline_published_at: datetime | None,
    head_check: Callable[[str, str], Awaitable[tuple[bool, str | None, datetime | None, str | None]]],
    now_fn: Callable[[], datetime],
) -> ApiCallResult | None:
    """Verify staged session domain head against the pre-apply baseline prior to takeover."""
    if allow_stale:
        return None
    has_explicit_baseline = (
        baseline_readable is not None or baseline_session_uid is not None or baseline_published_at is not None
    )
    if has_explicit_baseline:
        eff_baseline: tuple[bool, str | None, datetime | None] | None = (
            bool(baseline_readable)
            if baseline_readable is not None
            else bool(baseline_session_uid or baseline_published_at),
            baseline_session_uid,
            baseline_published_at,
        )
    elif staged_entry is not None:
        eff_baseline = (
            staged_entry.baseline_readable,
            staged_entry.baseline_session_uid,
            staged_entry.baseline_published_at,
        )
    else:
        eff_baseline = None

    if eff_baseline is None:
        return ApiCallResult(
            success=False,
            status_code=409,
            error_message=(
                f"Refusing to publish staged session {session_uid}: "
                "no verified pre-apply domain head baseline is available "
                "(pass allow_stale=True or an explicit baseline stamp)."
            ),
            error_code="stale_plan",
        )

    b_readable, b_session_uid, b_published_at = eff_baseline
    head_readable, curr_uid, curr_pub, head_err = await head_check(mgmt_name, dom_key)
    baseline_stamp = DomainStamp(
        mgmt_name=mgmt_name,
        domain_name=dom_key,
        readable=b_readable,
        last_session_uid=b_session_uid,
        last_published_at=b_published_at,
        captured_at=now_fn(),
    )
    if _is_domain_head_stale(baseline_stamp, curr_uid, curr_pub, head_readable):
        check_known_sids = [s for s in (sid, staged_entry.sid if staged_entry else None) if s]
        safe_head_err = redact_sid(head_err, known_sids=check_known_sids) if head_err else None
        stale_reason = (
            (safe_head_err or "pre-apply domain head baseline was unreadable")
            if not b_readable
            else (safe_head_err or f"published head drifted to {curr_uid or curr_pub}")
        )
        return ApiCallResult(
            success=False,
            status_code=409,
            error_message=f"Refusing to publish stale staged session {session_uid}: {stale_reason}",
            error_code="stale_plan",
        )
    return None


async def run_on_adopted_staged_session(
    *,
    api: ApiPort,
    notify_logged_out: Callable[[str, str], None],
    mgmt_name: str,
    sid: str | None,
    server_ip: str | None,
    active_sid: str,
    active_ip: str | None,
    known_sids: list[str],
    error_code: str,
    action: Callable[[], Awaitable[ApiCallResult]],
    classify_publish: bool = False,
    domain: str | None = None,
    invalidate_domain: Callable[[str, str | None], None] | None = None,
) -> ApiCallResult:
    """Execute an action on an adopted staged session and shield logout cleanup."""
    invalidated_already = False
    action_succeeded = False
    try:
        res = await action()
        action_succeeded = res.success
        return res
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=known_sids)
        eff_error_code = error_code
        if classify_publish and is_indeterminate_publish(exc):
            eff_error_code = "publish_indeterminate"
            safe_invalidate_domain(
                invalidate_domain,
                mgmt_name,
                domain,
                known_sids=known_sids,
                context="indeterminate staged publish",
            )
            invalidated_already = True
        return ApiCallResult(
            success=False,
            status_code=500,
            error_message=safe_err,
            error_code=eff_error_code,
        )
    except BaseException as exc:
        if classify_publish and is_indeterminate_publish(exc):
            safe_invalidate_domain(
                invalidate_domain,
                mgmt_name,
                domain,
                known_sids=known_sids,
                context="cancelled staged publish",
            )
            invalidated_already = True
        raise
    finally:
        steps: list[tuple[str, Callable[[], Awaitable[bool]]]] = [
            (
                "cpcrud_staged.logout_active_sid",
                lambda: api.logout_sid(mgmt_name, active_sid, server_ip=active_ip),
            )
        ]
        if sid and sid != active_sid:
            steps.append(
                (
                    "cpcrud_staged.logout_caller_sid",
                    lambda: api.logout_sid(mgmt_name, sid, server_ip=server_ip),
                )
            )
        try:
            await run_cancel_resilient_cleanup(*steps, known_sids=known_sids)
        except BaseException as cleanup_exc:
            if (
                classify_publish
                and not invalidated_already
                and (action_succeeded or is_indeterminate_publish(cleanup_exc))
            ):
                safe_invalidate_domain(
                    invalidate_domain,
                    mgmt_name,
                    domain,
                    known_sids=known_sids,
                    context="cancelled staged publish logout cleanup",
                )
            raise
        finally:
            notify_logged_out(mgmt_name, active_sid)
            if sid and sid != active_sid:
                notify_logged_out(mgmt_name, sid)


def finalize_staged_publish_outcome(
    *,
    pub_res: ApiCallResult,
    mgmt_name: str,
    domain: str | None,
    dom_label: str,
    session_uid: str,
    known_sids: list[str],
    invalidate_domain: Callable[[str, str | None], None],
) -> tuple[bool, ApiCallResult, list[CPCRUDEvent]]:
    """Build outcome result and events for staged `publish` while invalidating domain on success or indeterminacy."""
    if pub_res.success:
        invalidate_domain(mgmt_name, domain)
        return (
            True,
            pub_res,
            [
                CPCRUDDomainPublishedEvent(
                    mgmt_name=mgmt_name,
                    domain=domain or None,
                    session_uid=session_uid,
                    message=f"Published staged session {session_uid} on {dom_label}.",
                ),
                CPCRUDCompletedEvent(
                    phase="completed",
                    mgmt_name=mgmt_name,
                    domain=domain or None,
                    succeeded_count=1,
                    failed_count=0,
                    skipped_count=0,
                    message=f"Published staged session {session_uid} on {dom_label}.",
                    details={"published_domains": [dom_label], "session_uid": session_uid},
                ),
            ],
        )

    is_indeterminate = is_indeterminate_publish(pub_res)
    if is_indeterminate and pub_res.error_code != "publish_indeterminate":
        safe_invalidate_domain(
            invalidate_domain,
            mgmt_name,
            domain,
            known_sids=known_sids,
            context="indeterminate staged publish outcome",
        )

    safe_err = redact_sid(pub_res.error_message or pub_res.error_code or "publish failed", known_sids=known_sids)
    redacted_res = pub_res.model_copy(update={"error_message": safe_err})
    return (
        is_indeterminate,
        redacted_res,
        [
            CPCRUDActionEvent(
                phase="failed",
                mgmt_name=mgmt_name,
                domain=domain or None,
                outcome=Outcome.ERROR.value,
                error=safe_err,
                message=f"Publish failed for staged session {session_uid} on {dom_label}: {safe_err}",
            ),
            CPCRUDCompletedEvent(
                phase="failed",
                mgmt_name=mgmt_name,
                domain=domain or None,
                succeeded_count=0,
                failed_count=1,
                skipped_count=0,
                error=safe_err,
                message=f"Publish failed for staged session {session_uid} on {dom_label}: {safe_err}",
            ),
        ],
    )


__all__ = [
    "StagedRegistryGuard",
    "build_staged_failure_events",
    "check_staged_pre_takeover_staleness",
    "cleanup_executor_write_session",
    "collect_known_sids_best_effort",
    "execute_and_classify_publish",
    "finalize_staged_publish_outcome",
    "handle_executor_cleanup_error",
    "is_indeterminate_publish",
    "record_indeterminate_publish",
    "run_on_adopted_staged_session",
    "safe_invalidate_domain",
]
