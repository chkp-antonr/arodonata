"""Unit tests for CPCRUD `Executor` (`src/arodonata/cpcrud/executor.py`)."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

import pytest

from arodonata.core.context import get_write_session
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.events import (
    CPCRUDActionEvent,
    CPCRUDCompletedEvent,
    CPCRUDDomainPublishedEvent,
    CPCRUDStartedEvent,
    StagedSessionEvent,
)
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.cpcrud.executor import Executor
from arodonata.cpcrud.models import DomainStamp, Outcome, Plan, PlannedAction


class ExecutorFakeApi:
    """Configurable `ApiPort` double for `Executor` tests."""

    def __init__(self) -> None:
        self.published_uid: str = "pub-head-1"
        self.published_iso: str = "2026-10-24T08:00:00Z"
        self.head_readable: bool = True
        self.calls: list[tuple[str, str, dict[str, Any] | None, str | None, str | None]] = []
        self.logged_out_sids: list[str] = []
        self.overlay_snapshots: list[list[str]] = []
        self.flaky_command_failures_remaining: dict[str, int] = {}
        self.adopt_sids: set[str] = set()
        self.current_user: str = "admin"

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
    ) -> ApiCallResult:
        self.calls.append((mgmt_name, command, payload, domain, sid))

        # Capture current WriteSession overlay keys while inside write_session_context
        ws = get_write_session()
        if ws is not None:
            hosts_in_overlay = [o.name for o in ws.overlay.apply_to_objects([])]
            self.overlay_snapshots.append(hosts_in_overlay)

        if command == "show-last-published-session":
            if not self.head_readable:
                return ApiCallResult(success=False, status_code=503, error_message="Head unreadable")
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )

        if command == "show-session":
            req_uid = (payload or {}).get("uid")
            if not req_uid and sid in self.adopt_sids:
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "adopt-helper-uid-000",
                        "name": "arodonata-cpcrud-adopt",
                        "application": "WEB_API",
                        "user-name": self.current_user,
                        "state": "open",
                    },
                )
            target_uid = req_uid or "staged-sess-uid-777"
            return ApiCallResult(
                success=True,
                data={
                    "uid": target_uid,
                    "name": "arodonata-cpcrud-staged",
                    "application": "arodonata",
                    "user-name": self.current_user,
                    "state": "open",
                },
            )

        remaining = self.flaky_command_failures_remaining.get(command, 0)
        if remaining > 0:
            self.flaky_command_failures_remaining[command] = remaining - 1
            return ApiCallResult(
                success=False,
                status_code=500,
                error_code="generic_err",
                error_message=f"Transient error on {command} (sid={sid})",
            )

        if command.startswith(("add-", "set-")) and payload:
            _, _, obj_type = command.partition("-")
            name = str(payload.get("name") or "unnamed")
            uid = str(payload.get("uid") or f"uid-{obj_type}-{name}")
            return ApiCallResult(success=True, data={**payload, "uid": uid, "name": name, "type": obj_type})

        if command == "publish":
            return ApiCallResult(success=True, data={"uid": "new-pub-sess-200"})

        return ApiCallResult(success=True, data={"message": "OK"})

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        **kwargs: Any,
    ) -> tuple[str, str]:
        if kwargs.get("session_name") == "arodonata-cpcrud-adopt":
            self.adopt_sids.add("secret-ws-sid-999")
        else:
            self.adopt_sids.discard("secret-ws-sid-999")
        return "secret-ws-sid-999", "10.1.0.1"

    async def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> bool:
        self.logged_out_sids.append(sid)
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


def _make_sample_plan(*, session_uid: str = "pub-head-1") -> Plan:
    pub_at = datetime(2026, 10, 24, 8, 0, 0)
    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        last_session_uid=session_uid,
        last_published_at=pub_at,
        readable=True,
    )
    return Plan(
        domain_stamps={stamp.key: stamp},
        actions=[
            PlannedAction(
                action_id="act-1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="web-01",
                requested_name="web-01",
                resolved_name="web-01",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "web-01", "ipv4-address": "10.10.1.1"},
                desired_spec={"type": "host", "name": "web-01", "ipv4-address": "10.10.1.1"},
            ),
            PlannedAction(
                action_id="act-2",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="group",
                name="grp-web",
                requested_name="grp-web",
                resolved_name="grp-web",
                outcome=Outcome.CREATE,
                command="add-group",
                payload={"name": "grp-web", "members": ["web-01"]},
                desired_spec={"type": "group", "name": "grp-web", "members": ["web-01"]},
            ),
        ],
    )


@pytest.mark.asyncio
async def test_executor_aborts_stale_plan_with_zero_writes_when_force_is_false() -> None:
    """`Executor` marks all domain actions `Outcome.PLAN_STALE` and performs zero writes when the domain's `show-last-published-session` drifted or is unreadable."""
    api = ExecutorFakeApi()
    invalidated: list[tuple[str, str | None]] = []
    executor = Executor(api=api, on_domain_invalidated=lambda m, d: invalidated.append((m, d)))

    plan = _make_sample_plan(session_uid="pub-head-1")
    # Simulate another operator publishing a new session on Corp after plan() was created
    api.published_uid = "pub-head-2-drifted"

    report = await executor.apply(plan, force=False)
    assert report.has_failures is True
    assert report.stale_domains == ["mds1:Corp"]
    assert all(r.outcome == Outcome.PLAN_STALE for r in report.results)
    assert all(r.status == "plan_stale" for r in report.results)
    # Zero write commands or session openings
    assert [c[1] for c in api.calls] == ["show-last-published-session"]
    assert invalidated == []


@pytest.mark.spec("SCN-CPCRUD-010-4")
@pytest.mark.asyncio
async def test_executor_apply_updates_overlay_publishes_and_invalidates_domain() -> None:
    """`Executor` executes write actions inside a `WriteSession`, updates `SessionOverlay` after each command, publishes, and invalidates the domain."""
    api = ExecutorFakeApi()
    invalidated: list[tuple[str, str | None]] = []
    executor = Executor(api=api, on_domain_invalidated=lambda m, d: invalidated.append((m, d)))

    plan = _make_sample_plan(session_uid="pub-head-1")
    events = [ev async for ev in executor.stream_apply(plan)]

    report = executor.last_report
    assert report is not None
    assert report.has_failures is False
    assert report.published_domains == ["mds1:Corp"]
    assert report.published_sessions == {"mds1:Corp": "new-pub-sess-200"}
    assert invalidated == [("mds1", "Corp")]
    assert "secret-ws-sid-999" in api.logged_out_sids

    # When `add-group` (second command inside WriteSession) ran, `web-01` from `add-host` was already in `ws.overlay`!
    assert any("web-01" in snap for snap in api.overlay_snapshots)

    # Verify event stream lifecycle
    assert isinstance(events[0], CPCRUDStartedEvent)
    assert any(isinstance(e, CPCRUDDomainPublishedEvent) for e in events)
    assert isinstance(events[-1], CPCRUDCompletedEvent)


@pytest.mark.asyncio
async def test_executor_keep_session_staging_mode_and_sid_redaction() -> None:
    """With `no_publish=True, keep_session=True`, `Executor` leaves the session open, emits `StagedSessionEvent`, and redacts `sid` in `StagedSessionInfo` `repr()`."""
    api = ExecutorFakeApi()
    executor = Executor(api=api)
    plan = _make_sample_plan(session_uid="pub-head-1")

    events = [ev async for ev in executor.stream_apply(plan, no_publish=True, keep_session=True)]
    report = executor.last_report
    assert report is not None
    assert report.published_domains == []
    assert len(report.staged_sessions) == 1

    staged = report.staged_sessions[0]
    assert staged.mgmt_name == "mds1"
    assert staged.domain_name == "Corp"
    assert staged.session_uid == "staged-sess-uid-777"
    assert staged.sid == "secret-ws-sid-999"
    # Security hygiene: SID must never appear in repr(), str(), or model_dump()
    assert "secret-ws-sid-999" not in repr(staged)
    assert "secret-ws-sid-999" not in str(staged)
    assert "secret-ws-sid-999" not in str(staged.model_dump())

    # Session was kept open (not logged out and not published/discarded)
    assert api.logged_out_sids == []
    assert not any(c[1] in ("publish", "discard") for c in api.calls)

    staged_events = [e for e in events if isinstance(e, StagedSessionEvent)]
    assert len(staged_events) == 1
    assert staged_events[0].session_uid == "staged-sess-uid-777"
    assert "secret-ws-sid-999" not in repr(staged_events[0])


@pytest.mark.spec("SCN-CPCRUD-010-4")
@pytest.mark.asyncio
async def test_executor_retry_remaining_folds_retry_pass_into_cumulative_report() -> None:
    """`retry_remaining > 0` re-runs failed/skipped-dependency write actions and folds the retry results into the cumulative `ApplyReport`."""
    api = ExecutorFakeApi()
    # Fail `add-host` on pass 1; this causes `add-host` to fail with ERROR and `add-group` to be skipped with SKIPPED_DEPENDENCY.
    # On retry pass 1, `add-host` and `add-group` both succeed!
    api.flaky_command_failures_remaining["add-host"] = 1

    executor = Executor(api=api)
    plan = _make_sample_plan(session_uid="pub-head-1")

    events = [ev async for ev in executor.stream_apply(plan, retry_remaining=1)]
    report = executor.last_report
    assert report is not None

    # After the retry pass, both actions succeeded and the domain was published
    assert report.has_failures is False
    assert [r.outcome for r in report.results] == [Outcome.CREATE, Outcome.CREATE]
    assert all(r.success for r in report.results)
    assert report.published_domains == ["mds1:Corp"]

    # Ensure SID from transient error message was redacted in events
    failed_events = [e for e in events if isinstance(e, CPCRUDActionEvent) and e.phase == "action_failed"]
    assert len(failed_events) >= 1
    for fe in failed_events:
        assert "secret-ws-sid-999" not in (fe.error or "")


@pytest.mark.spec("SCN-CPCRUD-011-2", "SCN-CPCRUD-011-3")
@pytest.mark.asyncio
async def test_staged_session_takeover_publish_discard_expired_sid_fallback_and_failure() -> None:
    """Verify `publish_staged_session`, `stream_publish_staged_session`, and `discard_staged_session`:
    - Inspect session provenance via `show-session {"uid": session_uid}` before takeover.
    - Omit `"disconnect-active-session"` by default (`force_disconnect=False`).
    - Reuse active `sid` directly when `show-session {}` confirms ownership of `session_uid`.
    - Fall back to a fresh session when `sid` expired, and fall back to `switch-session` when `take-over-session` fails.
    - Refuse foreign/SmartConsole or already published/discarded sessions (`C1`, `W6`).
    - Report both `take-over-session` and `switch-session` errors when both fail (`I6`).
    """
    api = ExecutorFakeApi()
    invalidated: list[tuple[str, str | None]] = []
    executor = Executor(api=api, on_domain_invalidated=lambda m, d: invalidated.append((m, d)))

    # 1. Staged session takeover + publish (without passing sid -> opens fresh session, inspects show-session, takes over non-disruptively)
    pub_events = [
        ev
        async for ev in executor.stream_publish_staged_session(
            "mds1",
            "Corp",
            session_uid="staged-sess-uid-777",
            allow_stale=True,
        )
    ]
    assert isinstance(pub_events[0], CPCRUDStartedEvent)
    assert any(isinstance(e, CPCRUDDomainPublishedEvent) and e.session_uid == "staged-sess-uid-777" for e in pub_events)
    assert isinstance(pub_events[-1], CPCRUDCompletedEvent) and pub_events[-1].phase == "completed"
    assert invalidated == [("mds1", "Corp")]
    assert (
        "mds1",
        "show-session",
        {"uid": "staged-sess-uid-777"},
        "Corp",
        "secret-ws-sid-999",
    ) in api.calls
    assert (
        "mds1",
        "take-over-session",
        {"uid": "staged-sess-uid-777"},
        "Corp",
        "secret-ws-sid-999",
    ) in api.calls
    assert ("mds1", "publish", {}, "Corp", "secret-ws-sid-999") in api.calls
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 1b. Direct SID reuse when active `sid` still owns `session_uid` (no take-over-session needed!)
    api.calls.clear()
    api.logged_out_sids.clear()
    invalidated.clear()
    reuse_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-777",
        sid="active-staged-sid-555",
        server_ip="10.1.0.1",
        allow_stale=True,
    )
    assert reuse_res.success is True
    assert invalidated == [("mds1", "Corp")]
    assert [c[1] for c in api.calls] == ["show-session", "publish"]
    assert "active-staged-sid-555" in api.logged_out_sids

    # 2. Fallback to fresh session when the supplied staged `sid` expired (`show-session {}` fails on expired sid)
    api.calls.clear()
    api.logged_out_sids.clear()
    invalidated.clear()
    api.flaky_command_failures_remaining["show-session"] = 1

    pub_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-888",
        sid="expired-staged-sid-111",
        server_ip="10.1.0.1",
        allow_stale=True,
    )
    assert pub_res.success is True
    assert invalidated == [("mds1", "Corp")]
    show_sids = [c[4] for c in api.calls if c[1] == "show-session"]
    assert show_sids == ["expired-staged-sid-111", "secret-ws-sid-999", "secret-ws-sid-999"]
    assert ("mds1", "discard", {"uid": "adopt-helper-uid-000"}, "Corp", "secret-ws-sid-999") in api.calls
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 2b. Fallback to switch-session on fresh session when take-over-session is rejected
    api.calls.clear()
    api.logged_out_sids.clear()
    invalidated.clear()
    api.flaky_command_failures_remaining["take-over-session"] = 1

    pub_sw_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-889",
        allow_stale=True,
    )
    assert pub_sw_res.success is True
    assert invalidated == [("mds1", "Corp")]
    assert [c[1] for c in api.calls] == [
        "show-session",
        "show-session",
        "take-over-session",
        "switch-session",
        "discard",
        "publish",
    ]
    assert api.calls[4][2] == {"uid": "adopt-helper-uid-000"}
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 2c. Both take-over-session and switch-session fail -> combined error message (I6) and fresh_sid logged out
    api.calls.clear()
    api.logged_out_sids.clear()
    api.flaky_command_failures_remaining["take-over-session"] = 1
    api.flaky_command_failures_remaining["switch-session"] = 1
    both_fail_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-both-fail",
        allow_stale=True,
    )
    assert both_fail_res.success is False
    assert "take-over-session failed" in (both_fail_res.error_message or "")
    assert "switch-session fallback failed" in (both_fail_res.error_message or "")
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 3. Staged session takeover + discard (with force_disconnect=True explicitly)
    api.calls.clear()
    api.logged_out_sids.clear()
    disc_res = await executor.discard_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-999",
        force_disconnect=True,
    )
    assert disc_res.success is True
    assert [c[1] for c in api.calls] == [
        "show-session",
        "show-session",
        "take-over-session",
        "discard",
        "discard",
    ]
    assert api.calls[2][2] == {"uid": "staged-sess-uid-999", "disconnect-active-session": True}
    assert api.calls[3][2] == {"uid": "adopt-helper-uid-000"}
    assert api.calls[4][2] == {}
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 4. Failure containment and SID redaction when publish task fails
    api.calls.clear()
    api.logged_out_sids.clear()
    invalidated.clear()
    api.flaky_command_failures_remaining["publish"] = 1

    fail_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="staged-sess-uid-fail",
    )
    assert fail_res.success is False
    assert "secret-ws-sid-999" not in (fail_res.error_message or "")
    assert invalidated == []
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 5. C1 & W6: Foreign SmartConsole session and already-published session are refused before take-over-session!
    orig_call = api.api_call

    async def provenance_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-session":
            t_uid = (payload or {}).get("uid")
            if t_uid == "foreign-smartconsole-uid":
                return ApiCallResult(
                    success=True,
                    data={"uid": t_uid, "name": "Admin-Edit", "application": "SmartConsole", "state": "open"},
                )
            if t_uid == "already-published-uid":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": t_uid,
                        "name": "arodonata-cpcrud-staged",
                        "application": "arodonata",
                        "state": "published",
                        "publish-time": {"iso-8601": "2026-10-30T10:00:00Z"},
                    },
                )
        return await orig_call(mgmt_name, command, payload, **kwargs)

    api.api_call = provenance_api_call  # type: ignore[method-assign]
    api.calls.clear()
    api.logged_out_sids.clear()
    foreign_res = await executor.discard_staged_session("mds1", "Corp", session_uid="foreign-smartconsole-uid")
    assert foreign_res.success is False
    assert foreign_res.error_code == "foreign_session_refused"
    assert not any(c[1] in ("take-over-session", "switch-session", "discard") for c in api.calls)
    assert "secret-ws-sid-999" in api.logged_out_sids

    api.calls.clear()
    api.logged_out_sids.clear()
    pub_already_res = await executor.publish_staged_session("mds1", "Corp", session_uid="already-published-uid")
    assert pub_already_res.success is False
    assert pub_already_res.error_code == "session_not_open"
    assert not any(c[1] in ("take-over-session", "switch-session", "publish") for c in api.calls)
    assert "secret-ws-sid-999" in api.logged_out_sids


@pytest.mark.spec("SCN-CPCRUD-010-2")
@pytest.mark.asyncio
async def test_executor_command_allowlist_and_forged_command_rejection() -> None:
    """Adversarial test for C1 & C2: Executor rejects forged PlannedAction.command or unlisted (object_type, outcome) before opening a session."""
    api = ExecutorFakeApi()
    executor = Executor(api=api)

    forged_plan = _make_sample_plan(session_uid="pub-head-1")
    forged_plan.actions[0].command = "run-script"

    with pytest.raises(ValidationError, match="disagrees with allowlisted command"):
        await executor.apply(forged_plan)
    assert api.calls == []

    unlisted_plan = _make_sample_plan(session_uid="pub-head-1")
    unlisted_plan.actions[0].object_type = "administrator"
    unlisted_plan.actions[0].command = "add-administrator"

    with pytest.raises(ValidationError, match="Unsupported CPCRUD action pair"):
        await executor.apply(unlisted_plan)
    assert api.calls == []


@pytest.mark.spec("SCN-CPCRUD-010-3", "SCN-CPCRUD-010-4")
@pytest.mark.asyncio
async def test_executor_cancellation_publish_exception_prepublish_stale_and_none_head_drift() -> None:
    """Adversarial test for W8, W10, W11, W12:
    - W8: CancelledError during execution shields discard before logout_sid.
    - W10: Exception raised by publish triggers discard and marks actions ERROR without crashing apply().
    - W11: StagedSessionInfo is recorded immediately upon session creation when keep_session=True.
    - W12: Domain head drift detected when stamp.last_session_uid is None, pre-publish head check, and retry_remaining with force=False.
    """
    # 1. W8: CancelledError inside action execution shields discard before logout_sid
    api_cancel = ExecutorFakeApi()
    orig_call = api_cancel.api_call

    async def cancelling_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "add-group":
            raise asyncio.CancelledError("Simulated task cancellation mid-domain")
        return await orig_call(mgmt_name, command, payload, **kwargs)

    api_cancel.api_call = cancelling_api_call  # type: ignore[method-assign]
    exec_cancel = Executor(api=api_cancel)
    with pytest.raises(asyncio.CancelledError):
        await exec_cancel.apply(_make_sample_plan())
    cmds_after_cancel = [c[1] for c in api_cancel.calls]
    assert "discard" in cmds_after_cancel
    assert "secret-ws-sid-999" in api_cancel.logged_out_sids

    # 2. W10: Transport/task exception during publish triggers discard and records Outcome.ERROR
    api_pub_exc = ExecutorFakeApi()
    orig_pub_call = api_pub_exc.api_call

    async def publish_raising_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "publish":
            raise RuntimeError("Publish task timed out with token secret-ws-sid-999")
        return await orig_pub_call(mgmt_name, command, payload, **kwargs)

    api_pub_exc.api_call = publish_raising_api_call  # type: ignore[method-assign]
    exec_pub_exc = Executor(api=api_pub_exc)
    rep_pub_exc = await exec_pub_exc.apply(_make_sample_plan())
    assert rep_pub_exc.has_failures is True
    assert all(r.outcome == Outcome.ERROR for r in rep_pub_exc.results)
    assert all("secret-ws-sid-999" not in (r.error or "") for r in rep_pub_exc.results)
    assert any(c[1] == "discard" for c in api_pub_exc.calls)
    assert "secret-ws-sid-999" in api_pub_exc.logged_out_sids

    # 3. W11: keep_session=True records StagedSessionInfo immediately even if an action fails
    api_staged = ExecutorFakeApi()
    api_staged.flaky_command_failures_remaining["add-host"] = 1
    exec_staged = Executor(api=api_staged)
    rep_staged = await exec_staged.apply(_make_sample_plan(), no_publish=True, keep_session=True)
    assert len(rep_staged.staged_sessions) == 1
    assert rep_staged.staged_sessions[0].session_uid == "staged-sess-uid-777"

    # 4. W12: Stamp with last_session_uid=None detects drift when domain now has a published session
    api_none_head = ExecutorFakeApi()
    exec_none_head = Executor(api=api_none_head)
    none_stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        last_session_uid=None,
        last_published_at=None,
        readable=True,
    )
    none_plan = _make_sample_plan()
    none_plan.domain_stamps = {none_stamp.key: none_stamp}
    rep_none = await exec_none_head.apply(none_plan, force=False)
    assert rep_none.stale_domains == ["mds1:Corp"]
    assert all(r.outcome == Outcome.PLAN_STALE for r in rep_none.results)

    # 5. W12: Pre-publish head drift check discards session and marks actions PLAN_STALE
    api_prepub = ExecutorFakeApi()
    orig_prepub_call = api_prepub.api_call

    async def drifting_mid_run_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        res = await orig_prepub_call(mgmt_name, command, payload, **kwargs)
        if command == "add-group":
            # Another operator publishes right before our publish!
            api_prepub.published_uid = "concurrent-external-pub-999"
        return res

    api_prepub.api_call = drifting_mid_run_api_call  # type: ignore[method-assign]
    exec_prepub = Executor(api=api_prepub)
    rep_prepub = await exec_prepub.apply(_make_sample_plan(), force=False)
    assert rep_prepub.stale_domains == ["mds1:Corp"]
    assert all(r.outcome == Outcome.PLAN_STALE for r in rep_prepub.results)
    assert any(c[1] == "discard" for c in api_prepub.calls)
    assert not any(c[1] == "publish" for c in api_prepub.calls)

    # 6. W12: retry_remaining does NOT force=True when another operator publishes between retry passes
    api_retry_drift = ExecutorFakeApi()
    orig_retry_call = api_retry_drift.api_call

    async def retry_drifting_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "add-host" and api_retry_drift.published_uid == "pub-head-1":
            # Pass 1 fails add-host, and an external operator publishes before Pass 2 starts
            api_retry_drift.published_uid = "external-drift-between-retries"
            return ApiCallResult(success=False, status_code=500, error_message="Transient failure")
        return await orig_retry_call(mgmt_name, command, payload, **kwargs)

    api_retry_drift.api_call = retry_drifting_api_call  # type: ignore[method-assign]
    exec_retry_drift = Executor(api=api_retry_drift)
    rep_retry_drift = await exec_retry_drift.apply(_make_sample_plan(), force=False, retry_remaining=1)
    assert "mds1:Corp" in rep_retry_drift.stale_domains
    assert all(r.outcome == Outcome.PLAN_STALE for r in rep_retry_drift.results)


@pytest.mark.spec("SCN-CPCRUD-011-2", "SCN-CPCRUD-011-3")
@pytest.mark.asyncio
async def test_staged_session_mmp_restart_web_api_provenance_and_adopt_helper_cleanup() -> None:
    """Verify:
    1. After a process restart / across workers (`_staged_sessions` empty), an MMP staged session
       with custom `name="[ant]-MMP_Rules-261102-Draft-db5ef1d0"` and `application="WEB_API"`
       owned by the same Check Point administrator is adopted and published/discarded without
       false `foreign_session_refused`.
    2. A Web API session created by a different administrator (`user-name="bob"` vs `current_user="alice"`)
       is refused by default (`foreign_session_refused`), refused when `expected_session_name` mismatches,
       and allowed when `expected_session_name` matches or `allow_foreign=True`.
    3. The temporary `"arodonata-cpcrud-adopt"` session (`initial_uid="adopt-helper-uid-000"`) is discarded
       via `discard {"uid": "adopt-helper-uid-000"}` right after `take-over-session` / `switch-session`
       so no orphaned `arodonata-cpcrud-adopt` session remains in `show-sessions`.
    """
    api = ExecutorFakeApi()
    api.current_user = "alice"
    orig_call = api.api_call

    async def mmp_session_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-session":
            t_uid = (payload or {}).get("uid")
            if t_uid == "mmp-own-draft-uid":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": t_uid,
                        "name": "[ant]-MMP_Rules-261102-Draft-db5ef1d0",
                        "application": "WEB_API",
                        "user-name": "alice",
                        "state": "open",
                    },
                )
            if t_uid == "mmp-other-admin-draft-uid":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": t_uid,
                        "name": "[bob]-MMP_Rules-261102-Draft-99999999",
                        "application": "WEB_API",
                        "user-name": "bob",
                        "state": "open",
                    },
                )
        return await orig_call(mgmt_name, command, payload, **kwargs)

    api.api_call = mmp_session_api_call  # type: ignore[method-assign]
    invalidated: list[tuple[str, str | None]] = []
    # Fresh Executor with empty `_staged_sessions` simulating backend restart / CLI worker
    executor = Executor(api=api, on_domain_invalidated=lambda m, d: invalidated.append((m, d)))
    assert len(executor._staged_sessions) == 0

    # 1. Own MMP `WEB_API` session after restart succeeds with explicit allow_stale=True and discards `adopt-helper-uid-000`
    pub_own = await executor.publish_staged_session("mds1", "Corp", session_uid="mmp-own-draft-uid", allow_stale=True)
    assert pub_own.success is True
    assert invalidated == [("mds1", "Corp")]
    assert ("mds1", "take-over-session", {"uid": "mmp-own-draft-uid"}, "Corp", "secret-ws-sid-999") in api.calls
    assert ("mds1", "discard", {"uid": "adopt-helper-uid-000"}, "Corp", "secret-ws-sid-999") in api.calls
    assert ("mds1", "publish", {}, "Corp", "secret-ws-sid-999") in api.calls
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 1b. Own MMP `WEB_API` session discard after restart also discards both `adopt-helper-uid-000` and the target session
    api.calls.clear()
    api.logged_out_sids.clear()
    disc_own = await executor.discard_staged_session("mds1", "Corp", session_uid="mmp-own-draft-uid")
    assert disc_own.success is True
    discard_payloads = [c[2] for c in api.calls if c[1] == "discard"]
    assert discard_payloads == [{"uid": "adopt-helper-uid-000"}, {}]
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 2. Other administrator's `WEB_API` session (`user-name="bob"` vs `current_user="alice"`) refused by default
    api.calls.clear()
    api.logged_out_sids.clear()
    foreign_admin_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="mmp-other-admin-draft-uid",
    )
    assert foreign_admin_res.success is False
    assert foreign_admin_res.error_code == "foreign_session_refused"
    assert not any(c[1] in ("take-over-session", "switch-session", "publish") for c in api.calls)
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 3. Mismatched `expected_session_name` refused even on own session
    api.calls.clear()
    api.logged_out_sids.clear()
    mismatch_name_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="mmp-own-draft-uid",
        expected_session_name="[wrong]-MMP_Rules-Other",
    )
    assert mismatch_name_res.success is False
    assert mismatch_name_res.error_code == "foreign_session_refused"
    assert not any(c[1] in ("take-over-session", "switch-session", "publish") for c in api.calls)

    # 4. Matching `expected_session_name` allows adopting another admin's staged MMP session
    api.calls.clear()
    api.logged_out_sids.clear()
    expected_name_ok = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="mmp-other-admin-draft-uid",
        expected_session_name="[bob]-MMP_Rules-261102-Draft-99999999",
        allow_stale=True,
    )
    assert expected_name_ok.success is True
    assert ("mds1", "discard", {"uid": "adopt-helper-uid-000"}, "Corp", "secret-ws-sid-999") in api.calls

    # 5. Explicit `allow_foreign=True` allows discarding another admin's session
    api.calls.clear()
    api.logged_out_sids.clear()
    allow_foreign_ok = await executor.discard_staged_session(
        "mds1",
        "Corp",
        session_uid="mmp-other-admin-draft-uid",
        allow_foreign=True,
    )
    assert allow_foreign_ok.success is True
    assert [c[2] for c in api.calls if c[1] == "discard"] == [{"uid": "adopt-helper-uid-000"}, {}]

    # 6. R1: Fail-closed when current_user is empty or target session user-name is missing
    api.current_user = ""
    api.calls.clear()
    api.logged_out_sids.clear()
    empty_caller_res = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="mmp-own-draft-uid",
    )
    assert empty_caller_res.success is False
    assert empty_caller_res.error_code == "foreign_session_refused"
    assert not any(c[1] in ("take-over-session", "switch-session", "publish") for c in api.calls)
    assert "secret-ws-sid-999" in api.logged_out_sids

    # 7. R4: Untrusted server_ip ValidationError in step 1 show-session is surfaced, not swallowed
    from arodonata.core.errors import ValidationError

    async def untrusted_ip_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-session" and kwargs.get("server_ip") == "198.51.100.99":
            raise ValidationError("Untrusted explicit server_ip '198.51.100.99'")
        return await orig_call(mgmt_name, command, payload, **kwargs)

    api.api_call = untrusted_ip_api_call  # type: ignore[method-assign]
    with pytest.raises(ValidationError, match="Untrusted explicit server_ip '198.51.100.99'"):
        await executor.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="mmp-own-draft-uid",
            sid="explicit-caller-sid-123",
            server_ip="198.51.100.99",
        )


@pytest.mark.asyncio
async def test_executor_extracts_published_session_uid_from_polled_show_task_payload() -> None:
    """Extract published session UID from `publishResponse` or Check Point canonical `revision` without extra `show-session`."""
    for task_detail in (
        {"uid": "td-pub-301", "publishResponse": {"uid": "async-pub-uid-301", "mode": "async"}},
        {"uid": "td-pub-401", "revision": "cp-rev-uid-401"},
        {"uid": "td-pub-402", "revision": {"uid": "cp-rev-uid-402"}},
    ):
        expected_uid = (
            task_detail["publishResponse"]["uid"]
            if "publishResponse" in task_detail
            else (
                task_detail["revision"]["uid"]
                if isinstance(task_detail["revision"], dict)
                else str(task_detail["revision"])
            )
        )
        api = ExecutorFakeApi()
        orig_call = api.api_call

        async def async_task_publish_call(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            _orig=orig_call,
            _detail=task_detail,
            **kwargs: Any,
        ) -> ApiCallResult:
            if command == "publish":
                return ApiCallResult(
                    success=True,
                    data={
                        "tasks": [
                            {
                                "task-id": "task-pub-301",
                                "status": "succeeded",
                                "progress-percentage": 100,
                                "task-details": [_detail],
                            }
                        ]
                    },
                    task_id="task-pub-301",
                )
            return await _orig(mgmt_name, command, payload, **kwargs)

        api.api_call = async_task_publish_call  # type: ignore[method-assign]
        executor = Executor(api=api)
        emitted_events = [ev async for ev in executor.stream_apply(_make_sample_plan(session_uid="pub-head-1"))]

        report = executor.last_report
        assert report is not None
        assert report.published_domains == ["mds1:Corp"]
        assert report.published_sessions == {"mds1:Corp": expected_uid}
        assert not any(c[1] == "show-session" for c in api.calls)
        pub_events = [e for e in emitted_events if isinstance(e, CPCRUDDomainPublishedEvent)]
        assert len(pub_events) == 1
        assert pub_events[0].session_uid == expected_uid


@pytest.mark.spec("SCN-CPCRUD-015-1")
@pytest.mark.asyncio
async def test_staged_publish_head_staleness_and_arodonata_provenance() -> None:
    """SCN-CPCRUD-015-1: Staged publish rejects stale domain head and adopts post-restart arodonata* session."""
    from datetime import datetime

    from arodonata.cpcrud.models import StagedSessionInfo

    api = ExecutorFakeApi()
    executor = Executor(
        api=api,
        check_domain_head=lambda _m, _d: _const_head("sess-head-new", datetime(2026, 11, 24, 12, 0, 0)),
    )
    executor._staged_sessions[("mds1", "Corp", "staged-1")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        session_uid="staged-1",
        session_name="arodonata-cpcrud-staged-1",
        server_ip="10.0.0.1",
        baseline_session_uid="sess-head-old",
        baseline_published_at=datetime(2026, 11, 24, 11, 0, 0),
        created_at=datetime(2026, 11, 24, 11, 5, 0),
    )
    stale_res = await executor.publish_staged_session("mds1", "Corp", session_uid="staged-1", allow_stale=False)
    assert stale_res.success is False
    assert stale_res.error_code == "stale_plan"
    assert "secret-ws-sid-999" in api.logged_out_sids

    # Post-restart arodonata* session with empty user-name is still adopted when not conflicting with a known creator.
    api2 = ExecutorFakeApi()
    orig_call = api2.api_call

    async def _arodonata_session_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-session" and (payload or {}).get("uid") == "aro-restart-uid":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "aro-restart-uid",
                    "name": "arodonata-cpcrud-draft",
                    "application": "WEB_API",
                    "user-name": "",
                    "state": "open",
                },
            )
        return await orig_call(mgmt_name, command, payload, **kwargs)

    api2.api_call = _arodonata_session_call  # type: ignore[method-assign]
    exec2 = Executor(api=api2)
    pub_blocked = await exec2.publish_staged_session("mds1", "Corp", session_uid="aro-restart-uid")
    assert pub_blocked.success is False
    assert pub_blocked.error_code == "stale_plan"
    pub_ok = await exec2.publish_staged_session("mds1", "Corp", session_uid="aro-restart-uid", allow_stale=True)
    assert pub_ok.success is True


async def _const_head(uid: str, ts: Any) -> tuple[bool, str | None, Any, str | None]:
    return True, uid, ts, None


async def test_cpcrud_redaction_unreadable_baseline_and_shielded_logout(monkeypatch: pytest.MonkeyPatch) -> None:
    """DA-001/DA-002/DA-003: Redact SIDs in results/events, block unreadable baseline without allow_stale, shield logout."""
    import asyncio
    from unittest.mock import AsyncMock

    from arodonata.core.errors import AuthenticationError, ServerIdentityError
    from arodonata.core.events import CPCRUDEvent
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import ActionResult, StagedSessionInfo

    res = ActionResult(
        action_id="a1",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="add",
        object_type="host",
        name="H1",
        planned_outcome=Outcome.CREATE,
        outcome=Outcome.CREATE,
        message='{"sid": "secret_sid_value_1234"}',
        error="X-chkp-sid: another_sid_5678",
    )
    assert "secret_sid_value_1234" not in (res.message or "")
    assert "another_sid_5678" not in (res.error or "")

    ev = CPCRUDEvent(
        stage="apply",
        status="failed",
        message='{"sid": "ev_secret_sid_1234"}',
        error='{"password": "topsecret"}',
    )
    assert "ev_secret_sid_1234" not in (ev.message or "")
    assert "topsecret" not in ev.error

    # DA-002: unreadable baseline refuses publish unless allow_stale=True
    api = ExecutorFakeApi()
    executor = Executor(api=api)
    executor._staged_sessions[("mds1", "Corp", "sess-u1")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        server_ip="10.0.0.1",
        session_uid="sess-u1",
        session_name="arodonata-cpcrud-sess-u1",
        baseline_session_uid=None,
        baseline_published_at=None,
        baseline_readable=False,
    )
    blocked = await executor.publish_staged_session("mds1", "Corp", session_uid="sess-u1")
    assert blocked.success is False
    assert "baseline" in (blocked.error_message or "").lower()

    allowed = await executor.publish_staged_session("mds1", "Corp", session_uid="sess-u1", allow_stale=True)
    assert allowed.success is True

    # DA-003: logout_sid is shielded on task cancellation in _run_on_adopted_staged_session
    shielded_calls: list[bool] = []
    orig_shield = asyncio.shield

    def _spy_shield(aw: Any) -> Any:
        shielded_calls.append(True)
        return orig_shield(aw)

    monkeypatch.setattr(asyncio, "shield", _spy_shield)

    class _CancelApi:
        logout_sid = AsyncMock(return_value=True)

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "helper-sid-999", "10.0.0.1"

        async def api_call(self, mgmt: str, cmd: str, payload: Any = None, **kwargs: Any) -> ApiCallResult:
            raise asyncio.CancelledError

    cancel_exec = Executor(api=_CancelApi())  # type: ignore[arg-type]
    with pytest.raises(asyncio.CancelledError):
        await cancel_exec._adopt_staged_session("mds1", "Corp", session_uid="sess-cancel")
    assert len(shielded_calls) >= 1
    assert cancel_exec._api.logout_sid.await_count >= 1  # type: ignore[attr-defined]

    with pytest.raises(asyncio.CancelledError):
        await cancel_exec._run_on_adopted_staged_session(
            "mds1",
            sid=None,
            server_ip=None,
            active_sid="sid-adopted-1234",
            active_ip="10.0.0.1",
            known_sids=["sid-adopted-1234"],
            error_code="discard_failed",
            action=lambda: cancel_exec._api.api_call("mds1", "discard"),
        )
    assert len(shielded_calls) >= 2

    async def _raise_auth() -> ApiCallResult:
        raise AuthenticationError("bad token sid-adopted-1234")

    err_res = await cancel_exec._run_on_adopted_staged_session(
        "mds1",
        sid=None,
        server_ip=None,
        active_sid="sid-adopted-1234",
        active_ip="10.0.0.1",
        known_sids=["sid-adopted-1234"],
        error_code="discard_failed",
        action=_raise_auth,
    )
    assert err_res.success is False
    assert err_res.error_code == "discard_failed"
    assert "sid-adopted-1234" not in (err_res.error_message or "")

    async def _raise_identity() -> ApiCallResult:
        raise ServerIdentityError("cert mismatch")

    with pytest.raises(ServerIdentityError, match="cert mismatch"):
        await cancel_exec._run_on_adopted_staged_session(
            "mds1",
            sid=None,
            server_ip=None,
            active_sid="sid-adopted-1234",
            active_ip="10.0.0.1",
            known_sids=["sid-adopted-1234"],
            error_code="discard_failed",
            action=_raise_identity,
        )


@pytest.mark.spec("SCN-CPCRUD-017-1")
@pytest.mark.asyncio
async def test_staged_publish_baseline_fail_closed_and_check_domain_head_dispatch() -> None:
    """SCN-CPCRUD-017-1 (DA-008, DA-044): Fail closed without baseline unless explicit stamp or allow_stale; invoke check_domain_head everywhere."""
    from datetime import UTC, datetime

    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import DomainStamp, Outcome, Plan, PlannedAction

    api = ExecutorFakeApi()
    head_calls: list[tuple[str, str]] = []
    ts_head = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)

    async def _custom_head(mgmt_name: str, domain_name: str) -> tuple[bool, str | None, datetime | None, str | None]:
        head_calls.append((mgmt_name, domain_name))
        return True, "head-uid-1", ts_head, None

    executor = Executor(api=api, check_domain_head=_custom_head)

    # 1. Evicted/missing _staged_sessions entry fails closed when allow_stale=False
    blocked = await executor.publish_staged_session("mds1", "Corp", session_uid="evicted-sess-uid")
    assert blocked.success is False
    assert blocked.error_code == "stale_plan"
    assert "baseline" in (blocked.error_message or "").lower()

    # 2. Explicit baseline parameters matching domain head succeed
    head_calls.clear()
    explicit_ok = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="evicted-sess-uid",
        baseline_readable=True,
        baseline_session_uid="head-uid-1",
        baseline_published_at=ts_head,
    )
    assert explicit_ok.success is True
    assert head_calls == [("mds1", "Corp")]

    # 3. Drifted explicit baseline fails closed with stale_plan
    drifted = await executor.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="evicted-sess-uid",
        baseline_readable=True,
        baseline_session_uid="head-uid-OLD",
        baseline_published_at=ts_head,
    )
    assert drifted.success is False
    assert drifted.error_code == "stale_plan"

    # 4. Injected check_domain_head callback is used in apply() / retry_remaining passes
    head_calls.clear()
    plan = Plan(
        domain_stamps={
            "mds1:Corp": DomainStamp(
                mgmt_name="mds1",
                domain_name="Corp",
                readable=True,
                last_session_uid="head-uid-1",
                last_published_at=ts_head,
                captured_at=ts_head,
            )
        },
        actions=[
            PlannedAction(
                action_id="a-ok",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="H_exec",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "H_exec", "ipv4-address": "10.0.0.10"},
            )
        ],
    )
    rep = await executor.apply(plan)
    assert rep.created_count == 1
    assert head_calls == [("mds1", "Corp"), ("mds1", "Corp")]


@pytest.mark.spec("SCN-CPCRUD-018-2")
async def test_executor_concurrent_apply_publish_and_owner_fair_staged_registry_eviction() -> None:
    """DA-028 & DA-033: Concurrent Executor.apply() returns own report without _last_report race, and >256 staged sessions evict owner-fairly."""
    import asyncio

    from arodonata.core.context import AuthContext, WriteSession
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_pass import _register_staged_session
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import DomainStamp, Outcome, Plan, PlannedAction, StagedSessionInfo

    discarded_sids: list[str] = []
    logged_out_sids: list[str] = []

    class _ConcurrentApi:
        async def create_dedicated_session(self, *_a: Any, **_k: Any) -> tuple[str, str]:
            return f"sid-{len(logged_out_sids) + 1}", "10.0.0.1"

        async def logout_sid(self, _m: str, sid: str, **_k: Any) -> bool:
            logged_out_sids.append(sid)
            return True

        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> ApiCallResult:
            if cmd == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": "head-1", "publish-time": {"posix": 1700000000000}})
            if cmd == "show-session":
                return ApiCallResult(success=True, data={"uid": f"suid-{payload or 'x'}"})
            if cmd == "add-host":
                name = (payload or {}).get("name", "")
                await asyncio.sleep(0.02 if name == "slow-host" else 0.001)
                return ApiCallResult(success=True, data={"uid": f"uid-{name}", "name": name})
            if cmd == "discard" and kw.get("sid"):
                discarded_sids.append(str(kw["sid"]))
            return ApiCallResult(success=True, data={})

    ex = Executor(api=_ConcurrentApi())  # type: ignore[arg-type]
    stamp = DomainStamp(mgmt_name="mds1", domain_name="Corp", readable=True, last_session_uid="head-1")
    plan_slow = Plan(
        domain_stamps={"mds1:Corp": stamp},
        actions=[
            PlannedAction(
                action_id="a-slow",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="slow-host",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "slow-host", "ip-address": "10.0.0.1"},
            )
        ],
    )
    plan_fast = Plan(
        domain_stamps={"mds1:Corp": stamp},
        actions=[
            PlannedAction(
                action_id="a-fast",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="fast-host",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "fast-host", "ip-address": "10.0.0.2"},
            )
        ],
    )
    rep_slow, rep_fast = await asyncio.gather(ex.apply(plan_slow), ex.apply(plan_fast))
    assert [r.action_id for r in rep_slow.results] == ["a-slow"]
    assert [r.action_id for r in rep_fast.results] == ["a-fast"]

    # DA-033: 256 staged sessions across single-session peer + greedy owner -> new caller evicts greedy owner, not peer
    from collections import OrderedDict

    registry: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
    peer_info = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-peer",
        server_ip="10.0.0.1",
        session_uid="suid-peer",
        owner_key="peer-1",
    )
    registry[("mds1", "Corp", "suid-peer")] = peer_info
    for i in range(255):
        registry[("mds1", "Corp", f"suid-g-{i}")] = StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-g-{i}",
            server_ip="10.0.0.1",
            session_uid=f"suid-g-{i}",
            owner_key="greedy",
        )
    auth_new = AuthContext(api_key="brand-new-caller")
    ws_new = WriteSession(
        mgmt_name="mds1", domain_name="Corp", sid="sid-new", server_ip="10.0.0.1", session_uid="suid-new"
    )
    staged_out: list[StagedSessionInfo] = []
    await _register_staged_session(
        _ConcurrentApi(),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        "Corp",
        ws_new,
        "sess-new",
        staged_out,
        registry,
        stamp=stamp,
        owner_key=auth_new.identity_key,
    )
    assert ("mds1", "Corp", "suid-peer") in registry
    assert ("mds1", "Corp", "suid-g-0") not in registry
    assert "sid-g-0" in discarded_sids
    assert "sid-g-0" in logged_out_sids


@pytest.mark.spec("SCN-CPCRUD-019-2")
@pytest.mark.asyncio
async def test_scn_cpcrud_019_2_user_context_owner_isolation_and_single_peer_capacity_rejection() -> None:
    """SCN-CPCRUD-019-2: Executor staged registry isolates UserContext callers and rejects 257th single-peer session instead of evicting peers."""
    from collections import OrderedDict

    from arodonata.core.context import AuthContext, UserContext, WriteSession
    from arodonata.core.errors import CacheError
    from arodonata.cpcrud._executor_helpers import StagedSessionInfo
    from arodonata.cpcrud._executor_pass import _register_staged_session, _resolve_executor_owner_key

    assert _resolve_executor_owner_key(None, UserContext(client_id="TEAM_A", user_id="TEAM_A")) == "TEAM_A"
    assert _resolve_executor_owner_key(None, UserContext(client_id="TEAM_B", user_id="u2")) == "TEAM_B:u2"
    assert _resolve_executor_owner_key(AuthContext(api_key="k1"), UserContext(client_id="TEAM_A", user_id="u1")) != (
        _resolve_executor_owner_key(AuthContext(api_key="k1"), UserContext(client_id="TEAM_B", user_id="u2"))
    )

    discarded: list[str] = []
    logged_out: list[str] = []

    class _PeerCapApi:
        async def api_call(self, _m: str, cmd: str, _p: dict[str, Any] | None = None, **kw: Any) -> ApiCallResult:
            if cmd == "discard" and kw.get("sid"):
                discarded.append(str(kw["sid"]))
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, sid: str, **_kw: Any) -> None:
            logged_out.append(sid)

    registry: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
    for i in range(256):
        registry[("mds1", "Corp", f"suid-peer-{i}")] = StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-peer-{i}",
            server_ip="10.0.0.1",
            session_uid=f"suid-peer-{i}",
            owner_key=f"peer-{i}",
        )

    ws_overflow = WriteSession(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-257",
        server_ip="10.0.0.1",
        session_uid="suid-257",
    )
    staged_out: list[StagedSessionInfo] = []
    with pytest.raises(CacheError, match="256 distinct single-session callers"):
        await _register_staged_session(
            _PeerCapApi(),  # type: ignore[arg-type]
            "mds1",
            "Corp",
            "Corp",
            ws_overflow,
            "sess-257",
            staged_out,
            registry,
            stamp=None,
            owner_key="peer-257",
        )
    assert len(registry) == 256
    assert ("mds1", "Corp", "suid-peer-0") in registry
    assert "sid-peer-0" not in discarded
    assert "sid-257" in discarded
    assert "sid-257" in logged_out


@pytest.mark.spec("SCN-CPCRUD-020-1")
@pytest.mark.asyncio
async def test_staged_adoption_refuses_foreign_owner_key_and_known_creator_mismatch() -> None:
    """SCN-CPCRUD-020-1: Different UserContext/AuthContext refuses foreign SID reuse and preserves creator mismatch check."""
    from arodonata.core.context import AuthContext, UserContext, auth_context, user_context
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import StagedSessionInfo

    api_calls: list[tuple[str, str | None]] = []

    class _OwnershipApi:
        async def create_dedicated_session(
            self,
            _m: str,
            _d: str | None = None,
            **_kw: Any,
        ) -> tuple[str, str]:
            return "fresh-b-sid", "10.0.0.1"

        async def api_call(
            self,
            _m: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            sid: str | None = None,
            **_kw: Any,
        ) -> ApiCallResult:
            api_calls.append((command, sid))
            if command == "show-session" and payload and payload.get("uid") == "suid-owned-a":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "suid-owned-a",
                        "state": "open",
                        "name": "arodonata-staged-a",
                        "application": "web_api",
                        "user-name": "admin-a",
                    },
                )
            if command == "show-session":
                return ApiCallResult(
                    success=True,
                    data={"uid": "helper-b-uid", "user-name": "admin-b"},
                )
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, _sid: str, **_kw: Any) -> None:
            return None

    async def _head_ok(*_a: Any, **_kw: Any) -> tuple[bool, str | None, datetime | None, str | None]:
        return True, "pub-1", None, None

    ex = Executor(api=_OwnershipApi(), check_domain_head=_head_ok)  # type: ignore[arg-type]
    auth_shared = AuthContext(api_key="tok-1", username="admin-a")
    user_a = UserContext(client_id="client-a", user_id="u-a")
    user_b = UserContext(client_id="client-b", user_id="u-b")

    from arodonata.cpcrud._executor_helpers import _resolve_executor_owner_key

    owner_a = _resolve_executor_owner_key(auth_shared, user_a)
    ex._staged_sessions[("mds1", "Corp", "suid-owned-a")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-caller-a-secret",
        server_ip="10.0.0.1",
        session_uid="suid-owned-a",
        owner_key=owner_a,
        baseline_readable=True,
    )

    # 1. Same AuthContext, different UserContext -> refused without touching Caller A's SID
    with auth_context(auth_shared), user_context(user=user_b):
        pub_res = await ex.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-owned-a",
            allow_foreign=False,
        )
        assert pub_res.success is False
        assert pub_res.error_code == "foreign_session_refused"
        assert ("show-session", "sid-caller-a-secret") not in api_calls

        disc_res = await ex.discard_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-owned-a",
            allow_foreign=False,
        )
        assert disc_res.success is False
        assert disc_res.error_code == "foreign_session_refused"
        assert ("show-session", "sid-caller-a-secret") not in api_calls

    # 2. Staged entry with legacy empty owner_key cannot bypass known_creator_mismatch when creator differs
    api_calls.clear()
    ex._staged_sessions.clear()
    ex._staged_sessions[("mds1", "Corp", "suid-owned-a")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-legacy",
        server_ip="10.0.0.1",
        session_uid="suid-owned-a",
        owner_key="",
        baseline_readable=True,
    )
    with auth_context(AuthContext(api_key="tok-b", username="admin-b")), user_context(user=user_b):
        takeover_refused = await ex.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-owned-a",
            allow_foreign=False,
        )
        assert takeover_refused.success is False
        assert takeover_refused.error_code == "foreign_session_refused"
        assert not any(cmd == "take-over-session" for cmd, _ in api_calls)


@pytest.mark.spec("SCN-CPCRUD-021-1")
@pytest.mark.asyncio
async def test_staged_unconditional_owner_key_and_direct_sid_creator_verification() -> None:
    """SCN-CPCRUD-021-1: Unconditional owner_key comparison and direct SID creator username check refuse foreign callers."""
    from arodonata.core.context import AuthContext, UserContext, auth_context, user_context
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import StagedSessionInfo

    api_calls: list[tuple[str, str | None]] = []

    class _DirectSidApi(ExecutorFakeApi):
        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            **_kwargs: Any,
        ) -> ApiCallResult:
            api_calls.append((command, sid))
            if command == "show-session" and sid == "direct-sid-admin-a":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "suid-direct-a",
                        "name": "arodonata-cpcrud-direct",
                        "application": "WEB_API",
                        "user-name": "admin-a",
                        "state": "open",
                    },
                )
            return await super().api_call(
                mgmt_name, command, payload, domain=domain, sid=sid, server_ip=server_ip, **_kwargs
            )

    api = _DirectSidApi()
    ex = Executor(
        api=api,
        check_domain_head=lambda _m, _d: _const_head("sess-head-1", datetime(2026, 11, 24, 12, 0, 0)),
    )
    user_b = UserContext(client_id="CLIENT_B", user_id="admin-b")

    # 1. Empty owner_key staged entry is STILL refused for non-empty caller_owner_key
    ex._staged_sessions[("mds1", "Corp", "suid-empty-owner")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-internal",
        server_ip="10.0.0.1",
        session_uid="suid-empty-owner",
        owner_key="",
        baseline_readable=True,
        baseline_session_uid="sess-head-1",
        baseline_published_at=datetime(2026, 11, 24, 12, 0, 0),
    )
    with auth_context(AuthContext(api_key="tok-b", username="admin-b")), user_context(user=user_b):
        res_empty = await ex.discard_staged_session("mds1", "Corp", session_uid="suid-empty-owner", allow_foreign=False)
        assert res_empty.success is False
        assert res_empty.error_code == "foreign_session_refused"
        assert api_calls == []

    # 2. Direct caller-supplied SID with differing creator username is refused before publish/takeover
    with auth_context(AuthContext(api_key="tok-b", username="admin-b")), user_context(user=user_b):
        res_direct = await ex.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-direct-a",
            sid="direct-sid-admin-a",
            server_ip="10.0.0.1",
            allow_foreign=False,
            allow_stale=True,
        )
        assert res_direct.success is False
        assert res_direct.error_code == "foreign_session_refused"
        assert ("publish", "direct-sid-admin-a") not in api_calls
        assert not any(cmd == "take-over-session" for cmd, _ in api_calls)


@pytest.mark.spec("SCN-CPCRUD-021-2")
@pytest.mark.asyncio
async def test_pre_takeover_staleness_prevents_takeover_and_preserves_403_precedence() -> None:
    """SCN-CPCRUD-021-2: Stale or missing baseline refuses publish BEFORE take-over-session, preserving 403 precedence."""
    from arodonata.core.context import AuthContext, UserContext, auth_context, user_context
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import StagedSessionInfo

    api_calls: list[tuple[str, str | None]] = []

    class _TrackingApi(ExecutorFakeApi):
        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            **_kwargs: Any,
        ) -> ApiCallResult:
            api_calls.append((command, sid))
            if command == "show-session" and not payload and sid != "direct-sid-own":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={"uid": "helper-uid", "user-name": "admin-a", "state": "open"},
                )
            if command == "show-session" and (payload or {}).get("uid") in ("suid-stale", "suid-foreign"):
                uid_val = (payload or {}).get("uid")
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": uid_val,
                        "name": "arodonata-cpcrud-s" if uid_val == "suid-stale" else "other-tool-session",
                        "application": "WEB_API" if uid_val == "suid-stale" else "SmartConsole",
                        "user-name": "admin-a",
                        "state": "open",
                    },
                )
            if command == "show-session" and sid == "direct-sid-own":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "suid-stale",
                        "name": "arodonata-cpcrud-s",
                        "application": "WEB_API",
                        "user-name": "admin-a",
                        "state": "open",
                    },
                )
            return await super().api_call(
                mgmt_name, command, payload, domain=domain, sid=sid, server_ip=server_ip, **_kwargs
            )

    api = _TrackingApi()
    ex = Executor(
        api=api,
        check_domain_head=lambda _m, _d: _const_head("sess-head-new", datetime(2026, 11, 24, 13, 0, 0)),
    )
    user_a = UserContext(client_id="CLIENT_A", user_id="admin-a")

    # 1. Stale fresh takeover path: 409 stale_plan returned WITHOUT calling take-over-session
    with auth_context(AuthContext(api_key="tok-a", username="admin-a")), user_context(user=user_a):
        stale_res = await ex.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-stale",
            baseline_readable=True,
            baseline_session_uid="sess-head-old",
            baseline_published_at=datetime(2026, 11, 24, 11, 0, 0),
            allow_stale=False,
        )
        assert stale_res.success is False
        assert stale_res.error_code == "stale_plan"
        assert not any(cmd == "take-over-session" for cmd, _ in api_calls)
        assert not any(cmd == "publish" for cmd, _ in api_calls)

    # 2. Stale direct SID path: 409 stale_plan returned WITHOUT calling publish
    api_calls.clear()
    with auth_context(AuthContext(api_key="tok-a", username="admin-a")), user_context(user=user_a):
        direct_stale = await ex.publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-stale",
            sid="direct-sid-own",
            server_ip="10.0.0.1",
            baseline_readable=True,
            baseline_session_uid="sess-head-old",
            allow_stale=False,
        )
        assert direct_stale.success is False
        assert direct_stale.error_code == "stale_plan"
        assert not any(cmd == "publish" for cmd, _ in api_calls)

    # 3. Foreign session WITHOUT baseline: 403 foreign_session_refused precedes 409 stale_plan
    api_calls.clear()
    ex._staged_sessions[("mds1", "Corp", "suid-foreign")] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-owner-other",
        server_ip="10.0.0.1",
        session_uid="suid-foreign",
        owner_key="owner-other",
        baseline_readable=False,
    )
    with auth_context(AuthContext(api_key="tok-a", username="admin-a")), user_context(user=user_a):
        res_403 = await ex.publish_staged_session("mds1", "Corp", session_uid="suid-foreign", allow_stale=False)
        assert res_403.success is False
        assert res_403.error_code == "foreign_session_refused"
        assert not any(cmd == "take-over-session" for cmd, _ in api_calls)


@pytest.mark.spec("SCN-CPCRUD-023-1")
@pytest.mark.asyncio
async def test_staged_uid_recovery_fails_closed_and_mid_batch_abort_emits_staged_event() -> None:
    """SCN-CPCRUD-023-1: Unrecoverable session_uid discards/logouts and raises; mid-batch abort yields StagedSessionEvent."""
    from arodonata.core.errors import ServerIdentityError, SessionStateError
    from arodonata.core.events import StagedSessionEvent
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import DomainStamp, Outcome, Plan, PlannedAction

    plan = Plan(
        domain_stamps={
            "mds1:Corp": DomainStamp(mgmt_name="mds1", domain_name="Corp", last_session_uid="head-1", readable=True)
        },
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="H_Staged_1",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "H_Staged_1", "ipv4-address": "10.90.0.1"},
            ),
            PlannedAction(
                action_id="a2",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="H_Staged_2",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "H_Staged_2", "ipv4-address": "10.90.0.2"},
            ),
        ],
    )

    # 1. show-session fails twice -> shielded discard + logout, SessionStateError with scrubbed SID, no staged entry
    api_calls: list[str] = []
    logged_out: list[str] = []

    class _NoUidApi:
        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return ("sid-secret-nouid", "10.0.0.1")

        async def logout_sid(self, _mgmt: str, sid: str, **_kw: Any) -> bool:
            logged_out.append(sid)
            return True

        async def api_call(self, _mgmt: str, command: str, *_a: Any, **_kw: Any) -> ApiCallResult:
            api_calls.append(command)
            if command == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": "head-1"})
            if command == "show-session":
                return ApiCallResult(
                    success=False,
                    status_code=500,
                    error_code="err_internal",
                    error_message="show-session failed for sid-secret-nouid",
                )
            return ApiCallResult(success=True, data={})

    ex_fail = Executor(api=_NoUidApi())  # type: ignore[arg-type]
    with pytest.raises(SessionStateError) as exc_info:
        await ex_fail.apply(plan, force=True, no_publish=True, keep_session=True)
    assert "sid-secret-nouid" not in str(exc_info.value)
    assert api_calls.count("show-session") == 2
    assert "discard" in api_calls
    assert "sid-secret-nouid" in logged_out
    assert ex_fail._staged_sessions == {}

    # 2. show-session retries once on transient error, succeeds, then action #2 raises ServerIdentityError -> StagedSessionEvent emitted!
    show_attempts = 0

    class _AbortMidBatchApi:
        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return ("sid-staged-ok", "10.0.0.1")

        async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
            return True

        async def api_call(
            self, _mgmt: str, command: str, payload: dict[str, Any] | None = None, **_kw: Any
        ) -> ApiCallResult:
            nonlocal show_attempts
            if command == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": "head-1"})
            if command == "show-session":
                show_attempts += 1
                if show_attempts == 1:
                    raise RuntimeError("transient show-session timeout")
                return ApiCallResult(success=True, data={"uid": "suid-recovered-42", "name": "staged-42"})
            if command == "add-host" and (payload or {}).get("name") == "H_Staged_2":
                raise ServerIdentityError("TLS mismatch mid-batch")
            return ApiCallResult(success=True, data={"uid": "obj-1"})

    ex_abort = Executor(api=_AbortMidBatchApi())  # type: ignore[arg-type]
    seen_events: list[Any] = []
    with pytest.raises(ServerIdentityError):
        async for ev in ex_abort.stream_apply(plan, force=True, no_publish=True, keep_session=True):
            seen_events.append(ev)

    assert show_attempts == 2
    staged_events = [e for e in seen_events if isinstance(e, StagedSessionEvent)]
    assert len(staged_events) == 1
    assert staged_events[0].session_uid == "suid-recovered-42"
    assert ("mds1", "Corp", "suid-recovered-42") in ex_abort._staged_sessions


@pytest.mark.spec("SCN-CPCRUD-029-3")
@pytest.mark.asyncio
async def test_staged_show_session_guard_shielded_discard_and_domain_stamp_redaction() -> None:
    """SCN-CPCRUD-029-3: Staged provenance guard redacts SIDs, shielded discard propagates cancel/TLS, DomainStamp redacts error."""
    import asyncio

    from arodonata.core.context import WriteSession
    from arodonata.core.errors import REDACTED_PLACEHOLDER, ServerIdentityError
    from arodonata.cpcrud._executor_pass import _shielded_discard
    from arodonata.cpcrud._executor_staged import _inspect_and_verify_provenance
    from arodonata.cpcrud.models import DomainStamp

    # 1. DomainStamp auto-redacts SID patterns on construction
    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        readable=False,
        error="error with X-chkp-sid=0123456789abcdef0123456789abcdef",
    )
    assert "0123456789abcdef0123456789abcdef" not in (stamp.error or "")
    assert REDACTED_PLACEHOLDER in (stamp.error or "")

    # 2. _inspect_and_verify_provenance guards first `show-session {}` call
    class _ShowSelfErrApi:
        def __init__(self, exc: BaseException) -> None:
            self._exc = exc

        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            raise self._exc

    _, fail_res = await _inspect_and_verify_provenance(
        _ShowSelfErrApi(RuntimeError("boom bare_staged_sid_555")),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        session_uid="target-uid",
        fresh_sid="helper-sid",
        fresh_ip="10.0.0.1",
        resolved_auth=None,
        staged_entry=None,
        expected_name_clean=None,
        allow_foreign=False,
        known_sids=["bare_staged_sid_555"],
    )
    assert fail_res is not None and fail_res.success is False
    assert fail_res.error_code == "session_inspect_failed"
    assert "bare_staged_sid_555" not in (fail_res.error_message or "")
    assert REDACTED_PLACEHOLDER in (fail_res.error_message or "")

    with pytest.raises(ServerIdentityError):
        await _inspect_and_verify_provenance(
            _ShowSelfErrApi(ServerIdentityError("tls mismatch")),  # type: ignore[arg-type]
            "mds1",
            "Corp",
            session_uid="target-uid",
            fresh_sid="helper-sid",
            fresh_ip="10.0.0.1",
            resolved_auth=None,
            staged_entry=None,
            expected_name_clean=None,
            allow_foreign=False,
            known_sids=[],
        )

    # 3. _shielded_discard uses shielded_best_effort -> CancelledError & ServerIdentityError propagate
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-disc", server_ip="10.0.0.1")
    with pytest.raises(asyncio.CancelledError):
        await _shielded_discard(
            _ShowSelfErrApi(asyncio.CancelledError()),  # type: ignore[arg-type]
            "mds1",
            "Corp",
            ws,
        )
    with pytest.raises(ServerIdentityError):
        await _shielded_discard(
            _ShowSelfErrApi(ServerIdentityError("tls err")),  # type: ignore[arg-type]
            "mds1",
            "Corp",
            ws,
        )


@pytest.mark.spec("SCN-CPCRUD-030-3")
async def test_no_publish_retry_rejected_and_discard_failure_keeps_ws_not_discarded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CPCRUD-030-3: Executor rejects retry_remaining>0 with no_publish=True; failed discard keeps ws.discarded=False."""
    import asyncio

    from arodonata.core.context import WriteSession
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud import _executor_helpers as eh_mod
    from arodonata.cpcrud import _executor_pass as ep_mod
    from arodonata.cpcrud._executor_helpers import _discard_and_logout_staged_info
    from arodonata.cpcrud._executor_pass import _shielded_discard
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.models import Plan, StagedSessionInfo

    class _FailDiscardApi:
        async def api_call(self, _m: str, cmd: str, _p: Any = None, **_kw: Any) -> ApiCallResult:
            if cmd == "discard":
                return ApiCallResult(success=False, status_code=500, error_message="discard error sid=sec-disc-1")
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
            return True

    ex = Executor(api=_FailDiscardApi())  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="no_publish"):
        async for _ in ex.stream_apply(Plan(actions=[]), no_publish=True, retry_remaining=1):
            pass

    ep_warns: list[str] = []
    eh_warns: list[str] = []
    monkeypatch.setattr(ep_mod.logger, "warning", lambda msg, **_kw: ep_warns.append(str(msg)))
    monkeypatch.setattr(eh_mod.logger, "warning", lambda msg, **_kw: eh_warns.append(str(msg)))

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sec-disc-1", server_ip="10.0.0.1")
    ok = await _shielded_discard(_FailDiscardApi(), "mds1", "Corp", ws)  # type: ignore[arg-type]
    assert ok is False
    assert ws.discarded is False
    assert any("discard failed" in w.lower() and "sec-disc-1" not in w for w in ep_warns)

    info = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sec-disc-1",
        server_ip="10.0.0.1",
        session_uid="suid-1",
        owner_key="owner-1",
    )
    await _discard_and_logout_staged_info(_FailDiscardApi(), info)  # type: ignore[arg-type]
    assert any("discard failed" in w.lower() and "sec-disc-1" not in w for w in eh_warns)
    await asyncio.sleep(0)


@pytest.mark.spec("SCN-CPCRUD-031-3")
@pytest.mark.asyncio
async def test_where_used_https_threat_classification_and_single_discard_warning_reporting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CPCRUD-031-3 (DA-031, DA-032): HTTPS/Threat where-used rules classify accurately; single discard emits warning."""
    from collections import OrderedDict
    from datetime import UTC, datetime

    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_pass import execute_single_pass
    from arodonata.cpcrud._planner_entity_steps import _find_active_where_used_refs
    from arodonata.cpcrud.models import Plan, PlannedAction

    seen_rb_keys: list[tuple[str, str] | None] = []

    class _FakeReader:
        def is_entity_virtually_deleted(self, _m: str, _d: str, **kw: Any) -> bool:
            seen_rb_keys.append(kw.get("rulebase_key"))
            return True

    refs = await _find_active_where_used_refs(
        {
            "used-directly": {
                "https-rules": [
                    {"layer": {"name": "HTTPS_Layer", "type": "https-layer"}, "rule": {"uid": "hr1", "name": "R_HTTPS"}}
                ],
                "threat-prevention-rules": [
                    {
                        "layer": {"name": "Threat_Layer", "type": "threat-layer"},
                        "rule": {"uid": "tr1", "name": "R_THREAT"},
                    }
                ],
            }
        },
        mgmt_name="mds1",
        domain_name="Corp",
        reader=_FakeReader(),  # type: ignore[arg-type]
    )
    assert refs == []
    assert ("https", "HTTPS_Layer") in seen_rb_keys
    assert ("threat", "Threat_Layer") in seen_rb_keys

    # Single discard + ApplyReport warning + CPCRUDEvent on failed discard
    discard_calls = 0

    class _FailDiscardApi:
        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return "sid-disc-once", "10.0.0.1"

        async def api_call(self, _m: str, cmd: str, *_a: Any, **_kw: Any) -> ApiCallResult:
            nonlocal discard_calls
            if cmd == "add-host":
                return ApiCallResult(success=False, status_code=400, error_message="boom add")
            if cmd == "discard":
                discard_calls += 1
                return ApiCallResult(success=False, status_code=500, error_message="discard error sid=sid-disc-once")
            return ApiCallResult(success=True, data={"uid": "u1"})

        async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
            return True

    _ = monkeypatch
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="create",
                object_type="host",
                name="h1",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "h1", "ip-address": "10.0.0.99"},
            )
        ]
    )
    events, report = await execute_single_pass(
        api=_FailDiscardApi(),  # type: ignore[arg-type]
        now_fn=lambda: datetime.now(UTC),
        on_domain_invalidated=None,
        staged_registry=OrderedDict(),
        plan=plan,
        check_domain_head=lambda _m, _d: __import__("asyncio").sleep(0, result=(True, None, None, None)),
        force=True,
        no_publish=True,
    )
    assert discard_calls == 1
    assert len(report.warnings) == 1
    assert "sid-disc-once" not in report.warnings[0]
    assert any(e.event_type == "cpcrud_warning" and "sid-disc-once" not in e.message for e in events)


@pytest.mark.spec("SCN-CPCRUD-035-2")
@pytest.mark.asyncio
@pytest.mark.parametrize("exc_kind", ["transport", "api_timeout", "task_timeout"])
async def test_staged_publish_indeterminate_exceptions_invalidate_cache_and_pop_entry(
    exc_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CPCRUD-035-2 (DA-025): Indeterminate staged publish exceptions emit publish_indeterminate, invalidate cache, and pop registry entry."""
    from arodonata.core.context import PublishOutcomeKind, classify_publish_outcome
    from arodonata.core.errors import ApiTimeoutError, TaskTimeoutError, TransportError
    from arodonata.cpcrud.models import StagedSessionInfo

    exc_map: dict[str, Exception] = {
        "transport": TransportError("socket reset after publish", request_sent=True),
        "api_timeout": ApiTimeoutError("read timed out during publish"),
        "task_timeout": TaskTimeoutError("publish task poll timed out"),
    }
    invalidated: list[tuple[str, str | None]] = []
    api = ExecutorFakeApi()
    orig_api_call = api.api_call

    async def _faulty_publish(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiCallResult:
        if command == "publish":
            raise exc_map[exc_kind]
        return await orig_api_call(mgmt_name, command, *args, **kwargs)

    monkeypatch.setattr(api, "api_call", _faulty_publish)

    ex = Executor(
        api=api,  # type: ignore[arg-type]
        on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
    )
    st_key = ("mds1", "Corp", "suid-indet-1")
    ex._staged_sessions[st_key] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-staged-indet",
        server_ip="10.0.0.1",
        session_uid="suid-indet-1",
    )

    res = await ex.publish_staged_session(
        "mds1",
        "Corp",
        session_uid="suid-indet-1",
        sid="sid-staged-indet",
        server_ip="10.0.0.1",
        allow_stale=True,
    )
    assert res.success is False
    assert res.error_code == "publish_indeterminate"
    assert classify_publish_outcome(res) == PublishOutcomeKind.INDETERMINATE
    assert ("mds1", "Corp") in invalidated
    assert st_key not in ex._staged_sessions


@pytest.mark.spec("SCN-CPCRUD-035-2")
@pytest.mark.asyncio
async def test_staged_publish_cancelled_error_invalidates_cache_pops_entry_and_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CPCRUD-035-2 (DA-025): CancelledError during staged publish invalidates cache, pops registry entry, and propagates even if invalidation raises."""
    from arodonata.cpcrud.models import StagedSessionInfo

    invalidated: list[tuple[str, str | None]] = []
    api = ExecutorFakeApi()
    orig_api_call = api.api_call

    async def _cancel_publish(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiCallResult:
        if command == "publish":
            raise asyncio.CancelledError()
        return await orig_api_call(mgmt_name, command, *args, **kwargs)

    monkeypatch.setattr(api, "api_call", _cancel_publish)

    def _flaky_invalidate(m: str, d: str | None) -> None:
        invalidated.append((m, d))
        raise RuntimeError("cache callback boom")

    ex = Executor(
        api=api,  # type: ignore[arg-type]
        on_domain_invalidated=_flaky_invalidate,
    )
    st_key = ("mds1", "Corp", "suid-cancel-1")
    ex._staged_sessions[st_key] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-staged-cancel",
        server_ip="10.0.0.1",
        session_uid="suid-cancel-1",
    )

    with pytest.raises(asyncio.CancelledError):
        async for _ in ex.stream_publish_staged_session(
            "mds1",
            "Corp",
            session_uid="suid-cancel-1",
            sid="sid-staged-cancel",
            server_ip="10.0.0.1",
            allow_stale=True,
        ):
            pass

    assert invalidated == [("mds1", "Corp")]
    assert st_key not in ex._staged_sessions

    # Early-closed stream (GeneratorExit) after a definitive FAILED publish must preserve the staged registry entry
    failed_api = ExecutorFakeApi()
    orig_fail_call = failed_api.api_call

    async def _definitive_fail_publish(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiCallResult:
        if command == "publish":
            return ApiCallResult(success=False, status_code=400, error_code="err_validation", error_message="bad")
        return await orig_fail_call(mgmt_name, command, *args, **kwargs)

    monkeypatch.setattr(failed_api, "api_call", _definitive_fail_publish)
    ex_fail = Executor(api=failed_api)  # type: ignore[arg-type]
    fail_key = ("mds1", "Corp", "suid-fail-400")
    ex_fail._staged_sessions[fail_key] = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        sid="sid-staged-fail",
        server_ip="10.0.0.1",
        session_uid="suid-fail-400",
    )
    stream = ex_fail.stream_publish_staged_session(
        "mds1",
        "Corp",
        session_uid="suid-fail-400",
        sid="sid-staged-fail",
        server_ip="10.0.0.1",
        allow_stale=True,
    )
    first_ev = await stream.__anext__()
    assert first_ev is not None
    await stream.aclose()
    assert fail_key in ex_fail._staged_sessions


@pytest.mark.spec("SCN-CPCRUD-039-3")
@pytest.mark.asyncio
async def test_retry_remaining_folds_deduplicated_discard_failure_warnings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CPCRUD-039-3 (DA-019): Discard-failure warnings from retry_remaining passes surface on top-level ApplyReport.warnings."""
    pass_num = 0
    api = ExecutorFakeApi()
    orig_api_call = api.api_call

    async def _create_sess(*_a: Any, **_kw: Any) -> tuple[str, str]:
        nonlocal pass_num
        pass_num += 1
        return (f"sid-retry-pass-{pass_num}", "10.0.0.1")

    async def _retry_api_call(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiCallResult:
        if command == "add-host":
            return ApiCallResult(success=False, status_code=400, error_message="transient write failure")
        if command == "discard":
            if pass_num == 1:
                return ApiCallResult(success=True, data={})
            return ApiCallResult(
                success=False,
                status_code=500,
                error_message=f"discard failed on retry sid=sid-retry-pass-{pass_num}",
            )
        return await orig_api_call(mgmt_name, command, *args, **kwargs)

    monkeypatch.setattr(api, "create_dedicated_session", _create_sess)
    monkeypatch.setattr(api, "api_call", _retry_api_call)

    plan = Plan(
        actions=[
            PlannedAction(
                action_id="a-retry-1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="H_Retry_Warn",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "H_Retry_Warn", "ipv4-address": "10.88.0.1"},
            )
        ]
    )
    ex = Executor(api=api)  # type: ignore[arg-type]
    report = await ex.apply(plan, force=True, retry_remaining=1)

    assert report.retry_passes == 1
    assert len(report.warnings) == 1
    assert "Discard failed" in report.warnings[0]
    assert "sid-retry-pass-2" not in report.warnings[0]
    assert report.warnings == report.retry_reports[0].warnings


@pytest.mark.spec("SCN-CPCRUD-015-3")
@pytest.mark.parametrize("use_guard", [False, True])
@pytest.mark.parametrize("abort_exc_cls", [asyncio.CancelledError, ServerIdentityError])
async def test_staged_eviction_abort_always_logs_out_and_leaves_zero_ghost_entries(
    abort_exc_cls: type[BaseException],
    use_guard: bool,
    contract_checked: Any,
) -> None:
    """SCN-CPCRUD-015-3 (DA-009): Aborted eviction still logs out + redacts evicted SID and rolls back the fresh registration."""
    from collections import OrderedDict

    from arodonata.core.context import WriteSession
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_lifecycle import StagedRegistryGuard
    from arodonata.cpcrud._executor_staged import _register_staged_session
    from arodonata.cpcrud.models import DomainStamp, StagedSessionInfo

    logged_out: list[str] = []

    class _AbortApi:
        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> ApiCallResult:
            if cmd == "show-session":
                return ApiCallResult(success=True, data={"uid": "suid-new"})
            if cmd == "discard":
                raise abort_exc_cls("staged eviction cleanup aborted")
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, sid: str, **_kw: Any) -> bool:
            logged_out.append(sid)
            return True

    registry: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
    for i in range(256):
        registry[("mds1", "Corp", f"suid-g-{i}")] = StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid="sid-victim" if i == 0 else f"sid-g-{i}",
            server_ip="10.0.0.1",
            session_uid=f"suid-g-{i}",
            owner_key="greedy" if i == 0 else f"peer-{i}",
        )
    victim = registry[("mds1", "Corp", "suid-g-0")]
    ws_new = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-new", server_ip="10.0.0.1")
    staged_out: list[StagedSessionInfo] = []
    stamp = DomainStamp(mgmt_name="mds1", domain_name="Corp", readable=True, last_session_uid="head-1")

    with pytest.raises(abort_exc_cls):
        await _register_staged_session(
            contract_checked(_AbortApi()),
            "mds1",
            "Corp",
            "Corp",
            ws_new,
            "sess-new",
            staged_out,
            registry,
            stamp=stamp,
            owner_key="greedy",
            staged_guard=StagedRegistryGuard() if use_guard else None,
        )

    # Evicted session: logout + SID redaction always run after the aborted discard
    assert "sid-victim" in logged_out
    assert victim.sid == ""
    # Aborted registration: the fresh entry was rolled back, leaving zero ghost entries
    assert ("mds1", "Corp", "suid-new") not in registry
    assert all(info.session_uid != "suid-new" for info in registry.values())
    assert len(registry) == 255
    assert staged_out == []


@pytest.mark.spec("SCN-CPCRUD-015-3")
@pytest.mark.parametrize("use_guard", [False, True])
async def test_staged_overflow_rejection_marks_cleanup_done_with_single_discard(
    use_guard: bool,
    contract_checked: Any,
) -> None:
    """SCN-CPCRUD-015-3 (DA-009): The 257th single-peer session is discarded exactly once and flagged cleaned up."""
    from collections import OrderedDict

    from arodonata.core.context import WriteSession
    from arodonata.core.errors import CacheError
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_lifecycle import StagedRegistryGuard
    from arodonata.cpcrud._executor_staged import _register_staged_session
    from arodonata.cpcrud.models import DomainStamp, StagedSessionInfo

    discarded: list[str] = []
    logged_out: list[str] = []

    class _OverflowApi:
        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> ApiCallResult:
            if cmd == "show-session":
                return ApiCallResult(success=True, data={"uid": "suid-257"})
            if cmd == "discard" and kw.get("sid"):
                discarded.append(str(kw["sid"]))
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, sid: str, **_kw: Any) -> None:
            logged_out.append(sid)

    registry: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
    for i in range(256):
        registry[("mds1", "Corp", f"suid-p-{i}")] = StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-p-{i}",
            server_ip="10.0.0.1",
            session_uid=f"suid-p-{i}",
            owner_key=f"peer-{i}",
        )
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-257", server_ip="10.0.0.1")
    cleaned_up_ref = [False]
    stamp = DomainStamp(mgmt_name="mds1", domain_name="Corp", readable=True, last_session_uid="head-1")

    with pytest.raises(CacheError, match="registry is full"):
        await _register_staged_session(
            contract_checked(_OverflowApi()),
            "mds1",
            "Corp",
            "Corp",
            ws,
            "sess-257",
            [],
            registry,
            stamp=stamp,
            owner_key="caller-257",
            cleaned_up_ref=cleaned_up_ref,
            staged_guard=StagedRegistryGuard() if use_guard else None,
        )

    assert cleaned_up_ref[0] is True
    assert discarded == ["sid-257"]
    assert "sid-257" in logged_out
    assert ("mds1", "Corp", "suid-257") not in registry


@pytest.mark.spec("SCN-CPCRUD-015-3")
async def test_staged_missing_session_uid_flags_cleanup_done_under_abort(
    contract_checked: Any,
) -> None:
    """SCN-CPCRUD-015-3 (DA-009): Missing-`session_uid` staged cleanup sets the cleaned-up flag even when discard aborts."""
    from collections import OrderedDict

    from arodonata.core.context import WriteSession
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_staged import _register_staged_session

    logged_out: list[str] = []
    discard_count = 0

    class _NoUidAbortApi:
        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> ApiCallResult:
            nonlocal discard_count
            if cmd == "show-session":
                return ApiCallResult(success=True, data={})
            if cmd == "discard":
                discard_count += 1
                raise asyncio.CancelledError("missing-uid cleanup aborted")
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, sid: str, **_kw: Any) -> None:
            logged_out.append(sid)

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-miss", server_ip="10.0.0.1")
    cleaned_up_ref = [False]

    with pytest.raises(asyncio.CancelledError):
        await _register_staged_session(
            contract_checked(_NoUidAbortApi()),
            "mds1",
            "Corp",
            "Corp",
            ws,
            "sess-miss",
            [],
            OrderedDict(),
            owner_key="solo",
            cleaned_up_ref=cleaned_up_ref,
        )

    assert cleaned_up_ref[0] is True
    assert discard_count == 1
    assert logged_out == ["sid-miss"]


@pytest.mark.spec("SCN-CPCRUD-015-3")
async def test_batch_cleanup_skips_second_discard_when_staged_cleanup_completed(
    contract_checked: Any,
) -> None:
    """SCN-CPCRUD-015-3 (DA-009): `staged_cleanup_done=True` clears the write-session SID without a second discard."""
    from arodonata.core.context import WriteSession
    from arodonata.core.models.common import ApiCallResult
    from arodonata.cpcrud._executor_lifecycle import cleanup_executor_write_session

    calls: list[str] = []

    class _QuietApi:
        async def api_call(self, _m: str, cmd: str, *_a: Any, **_k: Any) -> ApiCallResult:
            calls.append(cmd)
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, _m: str, sid: str, **_kw: Any) -> bool:
            calls.append("logout_sid")
            return True

    async def _never_discard(*_a: Any, **_k: Any) -> bool:
        raise AssertionError("discard must not run after staged cleanup completed")

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-ws", server_ip="10.0.0.1")
    await cleanup_executor_write_session(
        api=contract_checked(_QuietApi()),
        mgmt_name="mds1",
        dom_name="Corp",
        ws=ws,
        registration_ok=True,
        no_publish=True,
        keep_session=True,
        staged_cleanup_done=True,
        discard_attempted_ref=[False],
        events=[],
        warnings=None,
        shielded_discard_fn=_never_discard,
    )
    assert calls == []
    assert ws.sid == ""
