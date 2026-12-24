"""Dedicated-session CPCRUD executor (`src/arodonata/cpcrud/executor.py`).

Implements `Executor`:
- Paired `await apply(plan, ...) -> ApplyReport` and `stream_apply(plan, ...) -> AsyncIterator[CPCRUDEvent]`.
- Verifies each target domain's current `show-last-published-session` against the `DomainStamp`
  recorded in `Plan` when `force=False`; if drifted or unreadable, marks all actions in that
  domain as `Outcome.PLAN_STALE` and performs zero writes in that domain.
- Executes planned write actions inside an isolated `WriteSession` per `(mgmt_name, domain_name)`,
  updating `SessionOverlay` as each action succeeds.
- Supports `no_publish=True, keep_session=True` staging mode, leaving the dedicated session open,
  recording `StagedSessionInfo` in `ApplyReport.staged_sessions`, and emitting `StagedSessionEvent`.
- Calls `invalidate_domain(mgmt_name, domain_name)` after publish and supports `retry_remaining > 0`
  passes that re-run failed/remaining actions and fold their `ApplyReport` into the cumulative report.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime
from typing import Unpack

from arodonata.core.context import (
    SYSTEM_DOMAIN_KEY,
    AuthContext,
    UserContext,
    get_auth_context,
    get_user_context,
    normalize_domain_key,
)
from arodonata.core.errors import ValidationError, redact_sid
from arodonata.core.events import (
    CPCRUDActionEvent,
    CPCRUDCompletedEvent,
    CPCRUDEvent,
    CPCRUDStartedEvent,
    StagedSessionEvent,
)
from arodonata.core.models.common import ApiCallResult, utc_now
from arodonata.core.ports import ApiPort
from arodonata.core.telemetry import span_attrs, traced
from arodonata.cpcrud._executor_helpers import (
    ALLOWED_COMMAND_MAP,
    EXECUTABLE_RULE_TYPES,
    _extract_published_session_uid,
    _fold_retry_report,
    _is_domain_head_stale,
    _resolve_executor_owner_key,
    check_current_domain_head,
    resolve_allowlisted_command,
)
from arodonata.cpcrud._executor_lifecycle import (
    StagedRegistryGuard,
    build_staged_failure_events,
    check_staged_pre_takeover_staleness,
    finalize_staged_publish_outcome,
    is_indeterminate_publish,
    run_on_adopted_staged_session,
)
from arodonata.cpcrud._executor_pass import _HeadCheckFn, execute_single_pass
from arodonata.cpcrud._executor_staged import adopt_staged_session
from arodonata.cpcrud._validation import (
    require_non_blank_identifier,
    require_positive_finite_timeout,
    require_strict_int,
)
from arodonata.cpcrud.models import (
    ApplyReport,
    Outcome,
    Plan,
    StagedSessionDiscardOptions,
    StagedSessionInfo,
    StagedSessionPublishOptions,
)


class Executor:
    """Executes `Plan` actions in an isolated `WriteSession` per `(mgmt_name, domain_name)`."""

    def __init__(
        self,
        *,
        api: ApiPort,
        on_domain_invalidated: Callable[[str, str | None], None] | None = None,
        now_fn: Callable[[], datetime] = utc_now,
        check_domain_head: _HeadCheckFn | None = None,
    ) -> None:
        self._api = api
        self._on_domain_invalidated = on_domain_invalidated
        self._now = now_fn
        self._check_domain_head = check_domain_head
        self._last_report: ApplyReport | None = None
        self._last_staged_publish_result: ApiCallResult | None = None
        self._staged_sessions: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
        self._staged_guard = StagedRegistryGuard()

    async def close(self) -> None:
        """Idempotently close this executor and clear local staged SID references without discarding remote sessions."""
        await self._staged_guard.close(self._staged_sessions)

    @property
    def last_report(self) -> ApplyReport | None:
        """Return the `ApplyReport` produced by the most recent `stream_apply` or `apply` run."""
        return self._last_report

    def _invalidate_domain(self, mgmt_name: str, domain_name: str | None) -> None:
        if self._on_domain_invalidated is not None:
            self._on_domain_invalidated(mgmt_name, domain_name or None)
        elif hasattr(self._api, "invalidate_domain"):
            self._api.invalidate_domain(mgmt_name, domain_name or None)

    async def _check_current_domain_head(
        self,
        mgmt_name: str,
        domain_name: str,
    ) -> tuple[bool, str | None, datetime | None, str | None]:
        """Read `show-last-published-session` (or injected `check_domain_head`) and return head status."""
        if self._check_domain_head is not None:
            return await self._check_domain_head(mgmt_name, domain_name)
        return await check_current_domain_head(self._api, mgmt_name, domain_name)

    async def _stream_single_pass(
        self,
        plan: Plan,
        *,
        force: bool = False,
        no_publish: bool = False,
        keep_session: bool = False,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
        events_out: list[CPCRUDEvent] | None = None,
        indeterminate_domains_out: set[tuple[str, str]] | None = None,
    ) -> tuple[list[CPCRUDEvent], ApplyReport]:
        """Execute one pass of `plan`, collecting both `CPCRUDEvent` items and the pass `ApplyReport`."""
        return await execute_single_pass(
            api=self._api,
            now_fn=self._now,
            on_domain_invalidated=self._on_domain_invalidated,
            staged_registry=self._staged_sessions,
            plan=plan,
            check_domain_head=self._check_current_domain_head,
            invalidate_domain=self._invalidate_domain,
            force=force,
            no_publish=no_publish,
            keep_session=keep_session,
            auth=auth,
            user=user,
            session_name=session_name,
            session_description=session_description,
            events_out=events_out,
            staged_guard=self._staged_guard,
            indeterminate_domains_out=indeterminate_domains_out,
        )

    async def stream_apply(
        self,
        plan: Plan,
        *,
        force: bool = False,
        no_publish: bool = False,
        keep_session: bool = False,
        retry_remaining: int = 0,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> AsyncIterator[CPCRUDEvent]:
        """Execute `plan` in a dedicated `WriteSession` per domain and yield `CPCRUDEvent` updates."""
        self._staged_guard.ensure_open()
        max_retries = require_strict_int(retry_remaining, field_name="retry_remaining", min_value=0)
        if max_retries > 0 and no_publish:
            raise ValidationError("retry_remaining > 0 cannot be combined with no_publish=True.")
        pass_events: list[CPCRUDEvent] = []
        indeterminate_domains: set[tuple[str, str]] = set()
        try:
            events, cumulative_report = await self._stream_single_pass(
                plan,
                force=force,
                no_publish=no_publish,
                keep_session=keep_session,
                auth=auth,
                user=user,
                session_name=session_name,
                session_description=session_description,
                events_out=pass_events,
                indeterminate_domains_out=indeterminate_domains,
            )
        except BaseException:
            for ev in pass_events:
                if isinstance(ev, StagedSessionEvent):
                    yield ev
            raise
        for ev in events:
            yield ev

        # Handle retry_remaining > 0 for failed/remaining write actions (excluding PLAN_STALE and ADR-001 indeterminate domains)
        retry_pass = 0
        current_stamps = dict(plan.domain_stamps)
        last_pass_published_sessions = dict(cumulative_report.published_sessions)

        while retry_pass < max_retries and not cumulative_report.stale_domains:
            action_by_id = {a.action_id: a for a in plan.actions}
            failed_ids = {
                r.action_id
                for r in cumulative_report.results
                if not r.success
                and r.planned_outcome in (Outcome.CREATE, Outcome.UPDATE, Outcome.DELETE)
                and (
                    (
                        action_by_id[r.action_id].mgmt_name,
                        normalize_domain_key(action_by_id[r.action_id].domain_name or None),
                    )
                    not in indeterminate_domains
                    if r.action_id in action_by_id
                    else True
                )
            }
            if not failed_ids:
                break

            # Advance domain_stamps ONLY for domains that THIS executor itself published in the previous pass
            for dom_label, own_pub_uid in last_pass_published_sessions.items():
                m_part, _, d_part = dom_label.partition(":")
                stamp_key = (
                    dom_label
                    if dom_label in current_stamps
                    else (f"{m_part}:" if d_part == SYSTEM_DOMAIN_KEY and f"{m_part}:" in current_stamps else None)
                )
                if stamp_key is not None:
                    r_ok, r_uid, r_pub_at, _ = await self._check_current_domain_head(m_part, d_part)
                    if r_ok and r_uid == own_pub_uid:
                        current_stamps[stamp_key] = current_stamps[stamp_key].model_copy(
                            update={
                                "last_session_uid": r_uid,
                                "last_published_at": r_pub_at,
                            }
                        )

            retry_pass += 1
            remaining_actions = [a for a in plan.actions if a.action_id in failed_ids]
            retry_plan = Plan(
                created_at=self._now(),
                domain_stamps=dict(current_stamps),
                actions=remaining_actions,
                name_resolutions=plan.name_resolutions,
                domain_name_resolutions=plan.domain_name_resolutions,
                template=plan.template,
            )

            # Retry passes honor the caller's force flag (never forcing force=True automatically)
            r_events, r_report = await self._stream_single_pass(
                retry_plan,
                force=force,
                no_publish=no_publish,
                keep_session=keep_session,
                auth=auth,
                user=user,
                session_name=session_name,
                session_description=session_description,
                indeterminate_domains_out=indeterminate_domains,
            )
            for ev in r_events:
                if not isinstance(ev, (CPCRUDStartedEvent, CPCRUDCompletedEvent)):
                    yield ev

            last_pass_published_sessions = dict(r_report.published_sessions)
            _fold_retry_report(cumulative_report, r_report)

        succeeded_cnt = sum(1 for r in cumulative_report.results if r.success)
        failed_cnt = cumulative_report.failed_count
        skipped_cnt = sum(
            1 for r in cumulative_report.results if r.outcome in (Outcome.SKIPPED, Outcome.SKIPPED_DEPENDENCY)
        )

        self._last_report = cumulative_report
        yield CPCRUDCompletedEvent(
            phase="completed" if failed_cnt == 0 else "failed",
            succeeded_count=succeeded_cnt,
            failed_count=failed_cnt,
            skipped_count=skipped_cnt,
            message=f"Completed CPCRUD apply: {succeeded_cnt} succeeded, {failed_cnt} failed, {skipped_cnt} skipped.",
            details={
                "published_domains": list(cumulative_report.published_domains),
                "stale_domains": list(cumulative_report.stale_domains),
                "retry_passes": cumulative_report.retry_passes,
            },
            report=cumulative_report,
        )

    @traced
    async def apply(
        self,
        plan: Plan,
        *,
        force: bool = False,
        no_publish: bool = False,
        keep_session: bool = False,
        retry_remaining: int = 0,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> ApplyReport:
        """Execute `plan` and return the final `ApplyReport`."""
        span_attrs(
            action_count=len(plan.actions),
            force=force,
            no_publish=no_publish,
            keep_session=keep_session,
            retry_remaining=retry_remaining,
        )
        run_report: ApplyReport | None = None
        async for ev in self.stream_apply(
            plan,
            force=force,
            no_publish=no_publish,
            keep_session=keep_session,
            retry_remaining=retry_remaining,
            auth=auth,
            user=user,
            session_name=session_name,
            session_description=session_description,
        ):
            if isinstance(ev, CPCRUDCompletedEvent) and isinstance(ev.report, ApplyReport):
                run_report = ev.report
        if run_report is not None:
            return run_report
        raise RuntimeError("Executor.stream_apply completed without emitting CPCRUDCompletedEvent.")

    async def _adopt_staged_session(
        self,
        mgmt_name: str,
        domain: str | None,
        *,
        session_uid: str,
        sid: str | None = None,
        server_ip: str | None = None,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        force_disconnect: bool = False,
        expected_session_name: str | None = None,
        allow_foreign: bool = False,
        pre_takeover_check: Callable[[], Awaitable[ApiCallResult | None]] | None = None,
    ) -> tuple[str | None, str | None, ApiCallResult]:
        """Adopt ownership of `session_uid` via direct SID reuse or verified `take-over-session`."""
        return await adopt_staged_session(
            api=self._api,
            staged_registry=self._staged_sessions,
            mgmt_name=mgmt_name,
            domain=domain,
            session_uid=session_uid,
            sid=sid,
            server_ip=server_ip,
            auth=auth,
            user=user,
            force_disconnect=force_disconnect,
            expected_session_name=expected_session_name,
            allow_foreign=allow_foreign,
            pre_takeover_check=pre_takeover_check,
        )

    async def _stream_publish_staged_session_with_box(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        session_uid: str,
        sid: str | None = None,
        server_ip: str | None = None,
        timeout: float | None = None,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        force_disconnect: bool = False,
        expected_session_name: str | None = None,
        allow_foreign: bool = False,
        allow_stale: bool = False,
        baseline_readable: bool | None = None,
        baseline_session_uid: str | None = None,
        baseline_published_at: datetime | None = None,
        result_box: list[ApiCallResult] | None = None,
    ) -> AsyncIterator[CPCRUDEvent]:
        """Internal generator executing staged publish and capturing per-call `ApiCallResult` into `result_box`."""
        self._staged_guard.ensure_open()
        mgmt_name = require_non_blank_identifier(mgmt_name, field_name="mgmt_name")
        session_uid = require_non_blank_identifier(session_uid, field_name="session_uid")
        if timeout is not None:
            timeout = require_positive_finite_timeout(timeout, field_name="timeout")
        dom_key = normalize_domain_key(domain)
        dom_label = f"{mgmt_name}:{dom_key}"
        st_key = (mgmt_name, dom_key, session_uid)
        yield CPCRUDStartedEvent(
            mgmt_name=mgmt_name,
            domain=domain or None,
            message=f"Publishing staged session {session_uid} on {dom_label}...",
            details={"session_uid": session_uid},
        )
        conflict_res = await self._staged_guard.try_begin_in_flight(st_key)
        if conflict_res is not None:
            err_msg = conflict_res.error_message or "staged session already in flight"
            if result_box is not None:
                result_box.append(conflict_res)
            for ev in build_staged_failure_events(mgmt_name=mgmt_name, domain=domain, error=err_msg, message=err_msg):
                yield ev
            return

        pop_staged_entry = False
        publish_dispatched = False
        publish_finalized = False
        try:
            caller_owner_key = _resolve_executor_owner_key(
                auth or get_auth_context(),
                user or get_user_context(),
                api=self._api,
            )
            raw_staged_entry = self._staged_sessions.get(st_key)
            staged_entry = (
                None
                if raw_staged_entry is not None and raw_staged_entry.owner_key != caller_owner_key
                else raw_staged_entry
            )

            async def _check_pre_takeover_staleness() -> ApiCallResult | None:
                return await check_staged_pre_takeover_staleness(
                    mgmt_name=mgmt_name,
                    dom_key=dom_key,
                    session_uid=session_uid,
                    allow_stale=allow_stale,
                    sid=sid,
                    staged_entry=staged_entry,
                    baseline_readable=baseline_readable,
                    baseline_session_uid=baseline_session_uid,
                    baseline_published_at=baseline_published_at,
                    head_check=self._check_domain_head or self._check_current_domain_head,
                    now_fn=self._now,
                )

            active_sid, active_ip, take_res = await self._adopt_staged_session(
                mgmt_name,
                domain,
                session_uid=session_uid,
                sid=sid,
                server_ip=server_ip,
                auth=auth,
                user=user,
                force_disconnect=force_disconnect,
                expected_session_name=expected_session_name,
                allow_foreign=allow_foreign,
                pre_takeover_check=_check_pre_takeover_staleness,
            )
            if not take_res.success or active_sid is None:
                err_msg = take_res.error_message or take_res.error_code or "take-over-session failed"
                self._last_staged_publish_result = take_res
                if result_box is not None:
                    result_box.append(take_res)
                yield CPCRUDActionEvent(
                    phase="failed",
                    mgmt_name=mgmt_name,
                    domain=domain or None,
                    outcome=Outcome.ERROR.value,
                    error=err_msg,
                    message=f"Failed to adopt staged session {session_uid} on {dom_label}: {err_msg}",
                )
                yield CPCRUDCompletedEvent(
                    phase="failed",
                    mgmt_name=mgmt_name,
                    domain=domain or None,
                    succeeded_count=0,
                    failed_count=1,
                    skipped_count=0,
                    error=err_msg,
                    message=f"Failed to publish staged session {session_uid} on {dom_label}: {err_msg}",
                )
                return

            known_sids = [s for s in (sid, active_sid) if s]

            async def _do_publish() -> ApiCallResult:
                return await self._api.api_call(
                    mgmt_name,
                    "publish",
                    {},
                    domain=domain or None,
                    sid=active_sid,
                    server_ip=active_ip,
                    wait_for_task=True,
                    timeout=timeout,
                )

            publish_dispatched = True
            pub_res = await self._run_on_adopted_staged_session(
                mgmt_name,
                sid=sid,
                server_ip=server_ip,
                active_sid=active_sid,
                active_ip=active_ip,
                known_sids=known_sids,
                error_code="publish_failed",
                action=_do_publish,
                classify_publish=True,
                domain=domain,
                invalidate_domain=self._invalidate_domain,
            )

            pop_staged_entry, final_pub_res, pub_events = finalize_staged_publish_outcome(
                pub_res=pub_res,
                mgmt_name=mgmt_name,
                domain=domain,
                dom_label=dom_label,
                session_uid=session_uid,
                known_sids=known_sids,
                invalidate_domain=self._invalidate_domain,
            )
            publish_finalized = True
            self._last_staged_publish_result = final_pub_res
            if result_box is not None:
                result_box.append(final_pub_res)
            for pub_ev in pub_events:
                yield pub_ev
        except BaseException as exc:
            if (
                publish_dispatched
                and not publish_finalized
                and not isinstance(exc, GeneratorExit)
                and is_indeterminate_publish(exc)
            ):
                pop_staged_entry = True
            raise
        finally:
            await self._staged_guard.finish_in_flight(
                st_key, pop_entry=pop_staged_entry, registry=self._staged_sessions
            )

    async def stream_publish_staged_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        session_uid: str,
        **options: Unpack[StagedSessionPublishOptions],
    ) -> AsyncIterator[CPCRUDEvent]:
        """Adopt `session_uid`, publish it while streaming `CPCRUDEvent` items, log out, and invalidate domain cache."""
        async for ev in self._stream_publish_staged_session_with_box(
            mgmt_name,
            domain,
            session_uid=session_uid,
            **options,
        ):
            yield ev

    @traced
    async def publish_staged_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        session_uid: str,
        **options: Unpack[StagedSessionPublishOptions],
    ) -> ApiCallResult:
        """Adopt `session_uid`, publish it, log out, and invalidate the domain cache."""
        span_attrs(mgmt_name=mgmt_name, domain=domain, session_uid=session_uid)
        result_box: list[ApiCallResult] = []
        async for _ in self._stream_publish_staged_session_with_box(
            mgmt_name,
            domain,
            session_uid=session_uid,
            **options,
            result_box=result_box,
        ):
            pass
        if result_box:
            return result_box[-1]
        raise RuntimeError("Executor.publish_staged_session completed without producing a result.")

    def notify_sid_logged_out(self, mgmt_name: str, sid: str) -> None:
        """Clear `_sid` on any tracked staged session whose `sid` was explicitly logged out."""
        if not sid:
            return
        for entry in self._staged_sessions.values():
            if entry.sid == sid and (not mgmt_name or entry.mgmt_name == mgmt_name):
                entry.clear_sid()

    async def _run_on_adopted_staged_session(
        self,
        mgmt_name: str,
        *,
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
        """Execute an action on an adopted staged session and always shield logout cleanup."""
        return await run_on_adopted_staged_session(
            api=self._api,
            notify_logged_out=self.notify_sid_logged_out,
            mgmt_name=mgmt_name,
            sid=sid,
            server_ip=server_ip,
            active_sid=active_sid,
            active_ip=active_ip,
            known_sids=known_sids,
            error_code=error_code,
            action=action,
            classify_publish=classify_publish,
            domain=domain,
            invalidate_domain=invalidate_domain,
        )

    @traced
    async def discard_staged_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        session_uid: str,
        **options: Unpack[StagedSessionDiscardOptions],
    ) -> ApiCallResult:
        """Adopt `session_uid`, discard all uncommitted changes in the session, and log out."""
        self._staged_guard.ensure_open()
        mgmt_name = require_non_blank_identifier(mgmt_name, field_name="mgmt_name")
        session_uid = require_non_blank_identifier(session_uid, field_name="session_uid")
        span_attrs(mgmt_name=mgmt_name, domain=domain, session_uid=session_uid)
        dom_key = normalize_domain_key(domain)
        st_key = (mgmt_name, dom_key, session_uid)
        conflict_res = await self._staged_guard.try_begin_in_flight(st_key)
        if conflict_res is not None:
            return conflict_res

        disc_succeeded = False
        try:
            sid = options.get("sid")
            server_ip = options.get("server_ip")
            active_sid, active_ip, take_res = await self._adopt_staged_session(
                mgmt_name,
                domain,
                session_uid=session_uid,
                **options,
            )
            if not take_res.success or active_sid is None:
                return take_res

            known_sids = [s for s in (sid, active_sid) if s]

            async def _do_discard() -> ApiCallResult:
                disc_res = await self._api.api_call(
                    mgmt_name,
                    "discard",
                    {},
                    domain=domain or None,
                    sid=active_sid,
                    server_ip=active_ip,
                )
                if not disc_res.success:
                    safe_err = redact_sid(
                        disc_res.error_message or disc_res.error_code or "discard failed",
                        known_sids=known_sids,
                    )
                    return disc_res.model_copy(update={"error_message": safe_err})
                return disc_res

            res = await self._run_on_adopted_staged_session(
                mgmt_name,
                sid=sid,
                server_ip=server_ip,
                active_sid=active_sid,
                active_ip=active_ip,
                known_sids=known_sids,
                error_code="discard_failed",
                action=_do_discard,
            )
            disc_succeeded = bool(res.success)
            return res
        finally:
            await self._staged_guard.finish_in_flight(st_key, pop_entry=disc_succeeded, registry=self._staged_sessions)


__all__ = [
    "ALLOWED_COMMAND_MAP",
    "EXECUTABLE_RULE_TYPES",
    "Executor",
    "_extract_published_session_uid",
    "_fold_retry_report",
    "_is_domain_head_stale",
    "resolve_allowlisted_command",
]
