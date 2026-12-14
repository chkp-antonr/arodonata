"""Stateful property-based tests for CPCRUD write-session lifecycle invariants (P5)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.core.errors import ApiTimeoutError, SessionError, TaskPollError, TaskTimeoutError, TransportError
from arodonata.core.models.common import ApiCallResult
from arodonata.cpcrud.executor import Executor
from arodonata.cpcrud.models import Outcome, Plan, PlannedAction, StagedSessionInfo
from arodonata.testing import ContractCheckingApiPort, FileReplayApiMock
from tests.property.strategies import run_async_isolated
from tests.unit._mock_helpers import FailureInjectingApiPort, mock_login

_TEST_DOMAIN = "Branch"
_TEST_LAYER = "Branch_Standard_Pkg Network"
_HOST_POOL = ("sm_host_0", "sm_host_1", "sm_host_2")
_RULE_POOL = ("sm_rule_0", "sm_rule_1")


def _new_client(mock: FileReplayApiMock) -> tuple[asyncio.AbstractEventLoop, FailureInjectingApiPort, ArodonataClient]:
    loop = asyncio.new_event_loop()
    port = FailureInjectingApiPort(mock)
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        login_throttle_window=0.01,
    )
    client = ArodonataClient(
        settings=settings,
        api=port,  # type: ignore[arg-type]
        trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
    )
    loop.run_until_complete(client.__aenter__())
    return loop, port, client


def test_failure_injecting_api_port_triggers_exact_single_failure() -> None:
    """Task 6.2: FailureInjectingApiPort injects a failed ApiCallResult once for the named command."""

    async def _check() -> None:
        mock = FileReplayApiMock()
        port = FailureInjectingApiPort(mock)
        login_res = await mock_login(port)  # type: ignore[arg-type]
        assert login_res.success
        sid = login_res.data["sid"]

        port.fail_next("show-hosts", error_code="err_injected", error_message="boom once")
        failed = await port.api_call("mds", "show-hosts", {"limit": 1}, domain=_TEST_DOMAIN, sid=sid)
        assert not failed.success
        assert failed.error_code == "err_injected"

        recovered = await port.api_call("mds", "show-hosts", {"limit": 1}, domain=_TEST_DOMAIN, sid=sid)
        assert recovered.success
        assert len(port.injected_calls) == 1
        assert port.injected_calls[0][0] == "show-hosts"

    run_async_isolated(_check)


class CpcrudLifecycleStateMachine(RuleBasedStateMachine):
    """Drives CPCRUD add/set/delete, publish/discard, and injected failures across runs."""

    def __init__(self) -> None:
        super().__init__()
        self.mock = FileReplayApiMock()
        self.loop, self.port, self.client = _new_client(self.mock)
        self.seq = 0
        self.known_host_state: dict[str, bool] = {}
        self.known_rule_state: dict[str, bool] = {}
        self.failed_discard_session_uids: set[str] = set()
        self.seen_sids_before: set[str] = set()

    def _new_sids(self) -> set[str]:
        current = {b.sid for b in self.mock._sid_bindings.values() if b.sid}
        added = current - self.seen_sids_before
        self.seen_sids_before = current
        return added

    def _mock_discard_count_for_sids(self, sids: set[str], start_log_idx: int) -> int:
        mock_calls = sum(
            1
            for entry in self.mock.call_log[start_log_idx:]
            if entry.get("command") == "discard" and entry.get("sid") in sids
        )
        # Injected failures return before reaching mock.call_log; include them via injected_calls.
        return mock_calls

    def _apply_and_verify_plan(self, plan: Plan, *, no_publish: bool) -> None:
        start_log_idx = len(self.mock.call_log)
        start_inj_idx = len(self.port.injected_calls)
        prev_ws_uids = set(self.mock._work_sessions.keys())

        report = self.loop.run_until_complete(self.client.cpcrud.apply(plan, no_publish=no_publish))

        run_sids = self._new_sids()
        new_ws = [ws for uid, ws in self.mock._work_sessions.items() if uid not in prev_ws_uids and not ws.read_only]
        injected_slice = self.port.injected_calls[start_inj_idx:]
        injected_discards = sum(
            1 for cmd, sid in injected_slice if cmd == "discard" and (sid in run_sids or sid is None)
        )

        for ws in new_ws:
            if ws.domain == _TEST_DOMAIN:
                if _TEST_DOMAIN in report.published_domains:
                    assert ws.state == "published"
                elif ws.state == "published":
                    raise AssertionError("Server session was published without report.published_domains entry")
                if injected_discards > 0 and ws.state != "published":
                    self.failed_discard_session_uids.add(ws.uid)

        if injected_discards > 0 and _TEST_DOMAIN not in report.published_domains:
            total_discard_calls = self._mock_discard_count_for_sids(run_sids, start_log_idx) + injected_discards
            assert total_discard_calls == 1, f"Expected single discard attempt on failure, got {total_discard_calls}"
            assert any("discard" in w.lower() for w in report.warnings)

        all_issued_sids = {b.sid for b in self.mock._sid_bindings.values() if b.sid}
        for warn in report.warnings:
            for sid in all_issued_sids:
                assert sid not in warn

    @rule(cmd=st.sampled_from(["publish", "discard", "add-host", "set-host", "delete-host", "add-access-rule"]))
    def inject_next_command_failure(self, cmd: str) -> None:
        self.port.fail_next(cmd, status_code=500, error_code="err_injected_step", error_message=f"injected {cmd}")

    @rule(
        slot=st.sampled_from(_HOST_POOL),
        op=st.sampled_from(["add", "set", "delete"]),
        no_publish=st.booleans(),
        octet=st.integers(min_value=10, max_value=240),
    )
    def execute_host_op(self, slot: str, op: str, no_publish: bool, octet: int) -> None:
        self.seq += 1
        exists = self.known_host_state.get(slot, False)
        if op == "add" and not exists:
            act = PlannedAction(
                action_id=f"h-add-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="add",
                object_type="host",
                name=slot,
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": slot, "ipv4-address": f"10.220.0.{octet}"},
            )
        elif op == "set" and exists:
            act = PlannedAction(
                action_id=f"h-set-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="set",
                object_type="host",
                name=slot,
                outcome=Outcome.UPDATE,
                command="set-host",
                payload={"name": slot, "comments": f"rev-{self.seq}"},
            )
        elif op == "delete" and exists:
            act = PlannedAction(
                action_id=f"h-del-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="delete",
                object_type="host",
                name=slot,
                outcome=Outcome.DELETE,
                command="delete-host",
                payload={"name": slot},
            )
        else:
            # Ensure valid server state transition when precondition does not hold
            act = PlannedAction(
                action_id=f"h-add-fallback-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="add",
                object_type="host",
                name=f"{slot}_extra_{self.seq}",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": f"{slot}_extra_{self.seq}", "ipv4-address": f"10.221.0.{octet}"},
            )

        plan = Plan(actions=[act])
        before_inj = len(self.port.injected_calls)
        self._apply_and_verify_plan(plan, no_publish=no_publish)
        had_failure = len(self.port.injected_calls) > before_inj
        if not no_publish and not had_failure and act.name == slot:
            if act.outcome == Outcome.CREATE:
                self.known_host_state[slot] = True
            elif act.outcome == Outcome.DELETE:
                self.known_host_state[slot] = False

    @rule(
        slot=st.sampled_from(_RULE_POOL),
        op=st.sampled_from(["add", "set", "delete"]),
        no_publish=st.booleans(),
    )
    def execute_access_rule_op(self, slot: str, op: str, no_publish: bool) -> None:
        self.seq += 1
        exists = self.known_rule_state.get(slot, False)
        if op == "set" and exists:
            act = PlannedAction(
                action_id=f"r-set-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="set",
                object_type="access-rule",
                name=slot,
                layer=_TEST_LAYER,
                outcome=Outcome.UPDATE,
                command="set-access-rule",
                payload={"layer": _TEST_LAYER, "name": slot, "comments": f"rule-rev-{self.seq}"},
            )
        elif op == "delete" and exists:
            act = PlannedAction(
                action_id=f"r-del-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="delete",
                object_type="access-rule",
                name=slot,
                layer=_TEST_LAYER,
                outcome=Outcome.DELETE,
                command="delete-access-rule",
                payload={"layer": _TEST_LAYER, "name": slot},
            )
        else:
            target_name = slot if not exists else f"{slot}_extra_{self.seq}"
            act = PlannedAction(
                action_id=f"r-add-{self.seq}",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="add",
                object_type="access-rule",
                name=target_name,
                layer=_TEST_LAYER,
                outcome=Outcome.CREATE,
                command="add-access-rule",
                payload={
                    "layer": _TEST_LAYER,
                    "position": "top",
                    "name": target_name,
                    "action": "Accept",
                },
            )

        plan = Plan(actions=[act])
        before_inj = len(self.port.injected_calls)
        self._apply_and_verify_plan(plan, no_publish=no_publish)
        had_failure = len(self.port.injected_calls) > before_inj
        if not no_publish and not had_failure and act.name == slot:
            if act.outcome == Outcome.CREATE:
                self.known_rule_state[slot] = True
            elif act.outcome == Outcome.DELETE:
                self.known_rule_state[slot] = False

    @invariant()
    def no_locks_and_consistent_states(self) -> None:
        """No finished run leaves active SID bindings or object locks (except explicit failed-discard)."""
        for ws in self.mock._work_sessions.values():
            if ws.read_only:
                continue
            if ws.uid not in self.failed_discard_session_uids:
                assert not ws.locked_uids, f"Leaked locks on session {ws.uid}: {ws.locked_uids}"
                assert ws.state in ("published", "discarded"), f"Unexpected session state {ws.state!r}"

    def teardown(self) -> None:
        self.loop.run_until_complete(self.client.__aexit__(None, None, None))
        self.loop.close()


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-032-1")
@pytest.mark.spec("SCN-CPCRUD-032-2")
@pytest.mark.spec("SCN-CPCRUD-032-3")
@pytest.mark.invariant("INV-CPCRUD-001")
def test_cpcrud_state_machine_invariants() -> None:
    """Run stateful sequences checking lock release, publish/discard flags, and failure handling."""
    CpcrudLifecycleStateMachine.TestCase().runTest()


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-032-2")
@pytest.mark.spec("SCN-CPCRUD-032-3")
@pytest.mark.invariant("INV-CPCRUD-002")
@given(fail_mode=st.sampled_from(["none", "fail_publish", "fail_discard", "fail_both"]))
def test_write_session_flags_and_single_discard_warning_under_failure(fail_mode: str) -> None:
    """Explicit WriteSession flags (`published`, `discarded`) always mirror mock server state."""

    async def _run() -> None:
        mock = FileReplayApiMock()
        port = FailureInjectingApiPort(mock)
        settings = ArodonataSettings(
            mgmt_name="mds",
            mgmt_ip="127.0.0.1",
            api_key="test-key",
            tls_trust="lab-memory",
            database_url="sqlite+aiosqlite:///:memory:",
            login_throttle_window=0.01,
        )
        if fail_mode in ("fail_publish", "fail_both"):
            port.fail_next("publish", error_code="err_pub", error_message="injected publish error")
        if fail_mode in ("fail_discard", "fail_both"):
            port.fail_next("discard", error_code="err_disc", error_message="injected discard error")

        async with ArodonataClient(
            settings=settings,
            api=port,  # type: ignore[arg-type]
            trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
        ) as client:
            if fail_mode == "none":
                async with client.write_session("mds", _TEST_DOMAIN, publish_on_exit=True) as ws:
                    initial_uid = mock._sid_bindings[ws.sid].session_uid
                    res = await client.add_object(
                        "mds", "host", {"name": "ws_prop_h1", "ipv4-address": "10.222.0.1"}, domain=_TEST_DOMAIN
                    )
                    assert res.success
                server_ws = mock._work_sessions[initial_uid]
                assert ws.published is True
                assert ws.discarded is False
                assert server_ws.state == "published"
                assert not server_ws.locked_uids
            else:
                ws_ref: list[Any] = []
                initial_uids: list[str] = []
                with pytest.raises((SessionError, RuntimeError)):
                    async with client.write_session("mds", _TEST_DOMAIN, publish_on_exit=True) as ws:
                        ws_ref.append(ws)
                        initial_uids.append(mock._sid_bindings[ws.sid].session_uid)
                        await client.add_object(
                            "mds", "host", {"name": "ws_prop_h2", "ipv4-address": "10.222.0.2"}, domain=_TEST_DOMAIN
                        )
                        if fail_mode == "fail_discard":
                            raise RuntimeError("abort to trigger discard")
                ws = ws_ref[0]
                assert ws.published is False
                server_ws = mock._work_sessions[initial_uids[0]]
                if fail_mode == "fail_publish":
                    assert ws.discarded is True
                    assert server_ws.state == "discarded"
                    assert not server_ws.locked_uids
                else:
                    assert ws.discarded is False
                    assert server_ws.state != "discarded"
                    assert [c for c, _ in port.injected_calls if c == "discard"] == ["discard"]

    run_async_isolated(_run)


def _make_host_plan(host_name: str = "prop_adr001_h") -> Plan:
    return Plan(
        actions=[
            PlannedAction(
                action_id="act-1",
                mgmt_name="mds",
                domain_name=_TEST_DOMAIN,
                operation="present",
                object_type="host",
                name=host_name,
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": host_name, "ipv4-address": "10.221.0.10"},
                desired_spec={"type": "host", "name": host_name, "ipv4-address": "10.221.0.10"},
            )
        ]
    )


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-035-1")
@pytest.mark.invariant("INV-CPCRUD-003")
@given(first_loser=st.sampled_from(["discard", "publish"]))
def test_staged_session_concurrent_race_and_registration_cleanup_invariants(first_loser: str) -> None:
    """INV-CPCRUD-003: concurrent staged publish/discard serializes fail-closed and registration failure cleans up once."""

    async def _run() -> None:
        mock = FileReplayApiMock()

        class _SlowStagedApi:
            def __init__(self, inner: FileReplayApiMock) -> None:
                self._inner = inner
                self.slow = False
                self.logged_out: list[str] = []

            async def create_dedicated_session(
                self, mgmt_name: str, domain: str | None = None, **kwargs: Any
            ) -> tuple[str, str]:
                return await self._inner.create_dedicated_session(mgmt_name, domain, **kwargs)

            async def logout_sid(self, mgmt_name: str, sid: str, server_ip: str | None = None) -> bool:
                self.logged_out.append(sid)
                return await self._inner.logout_sid(mgmt_name, sid, server_ip=server_ip)

            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
            ) -> ApiCallResult:
                if self.slow and command in ("publish", "discard"):
                    await asyncio.sleep(0.03)
                return await self._inner.api_call(mgmt_name, command, payload, **kwargs)

        api = _SlowStagedApi(mock)
        executor = Executor(api=ContractCheckingApiPort(api))  # type: ignore[arg-type]
        plan = _make_host_plan("prop_staged_h1")
        rep = await executor.apply(plan, force=True, no_publish=True, keep_session=True, session_name="staged-race")
        assert len(rep.staged_sessions) == 1
        staged = rep.staged_sessions[0]
        assert staged.session_uid
        assert staged.sid

        api.slow = True
        if first_loser == "discard":
            r1, r2 = await asyncio.gather(
                executor.publish_staged_session(
                    "mds", _TEST_DOMAIN, session_uid=staged.session_uid, allow_foreign=True, allow_stale=True
                ),
                executor.discard_staged_session(
                    "mds", _TEST_DOMAIN, session_uid=staged.session_uid, allow_foreign=True
                ),
            )
        else:
            r1, r2 = await asyncio.gather(
                executor.discard_staged_session(
                    "mds", _TEST_DOMAIN, session_uid=staged.session_uid, allow_foreign=True
                ),
                executor.publish_staged_session(
                    "mds", _TEST_DOMAIN, session_uid=staged.session_uid, allow_foreign=True, allow_stale=True
                ),
            )
        assert r1.success is True
        assert r2.success is False
        assert r2.error_code == "staged_session_in_flight"
        assert r2.status_code == 409

        # notify_sid_logged_out clears matching cached SID
        extra = StagedSessionInfo(
            mgmt_name="mds",
            domain_name=_TEST_DOMAIN,
            session_uid="uid-notify-test",
            sid="sid-notify-999",
            server_ip="10.0.0.1",
            session_name="s-notify",
        )
        executor._staged_sessions[("mds", _TEST_DOMAIN, "uid-notify-test")] = extra
        executor.notify_sid_logged_out("mds", "sid-notify-999")
        assert extra.sid == ""

        # Registration failure in keep_session=True runs at most 1 discard and 1 logout_sid
        api2 = _SlowStagedApi(FileReplayApiMock())
        exec2 = Executor(api=ContractCheckingApiPort(api2))  # type: ignore[arg-type]
        orig_register = exec2._staged_guard.register_and_evict

        async def _boom_register(*args: Any, **kwargs: Any) -> Any:
            _ = orig_register
            raise RuntimeError("synthetic registration failure")

        exec2._staged_guard.register_and_evict = _boom_register  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="synthetic registration failure"):
            await exec2.apply(_make_host_plan("prop_staged_h2"), force=True, no_publish=True, keep_session=True)
        discard_calls = [c for c in api2._inner.call_log if c.get("command") == "discard"]
        assert len(discard_calls) <= 1
        assert len(api2.logged_out) == 1

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-035-2", "SCN-CPCRUD-037-2")
@pytest.mark.invariant("INV-CPCRUD-002")
@given(
    mode=st.sampled_from(
        [
            "transport_sent",
            "api_timeout",
            "task_timeout",
            "task_poll",
            "partial_succeeded",
            "partial_indeterminate",
            "task_unknown",
            "invalid_json",
            "http_502",
            "http_503",
            "http_504",
            "cancelled",
            "transport_unsent",
        ]
    )
)
def test_executor_adr001_indeterminate_publish_invariants(mode: str) -> None:
    """INV-CPCRUD-002: indeterminate publish skips discard, invalidates cache, and blocks domain retry replay."""

    async def _run() -> None:
        mock = FileReplayApiMock()
        invalidated: list[tuple[str, str | None]] = []
        commands_seen: list[str] = []

        class _PublishFaultApi:
            def __init__(self, inner: FileReplayApiMock) -> None:
                self._inner = inner
                self.fault_fired = False

            async def create_dedicated_session(
                self, mgmt_name: str, domain: str | None = None, **kwargs: Any
            ) -> tuple[str, str]:
                return await self._inner.create_dedicated_session(mgmt_name, domain, **kwargs)

            async def logout_sid(self, mgmt_name: str, sid: str, server_ip: str | None = None) -> bool:
                return await self._inner.logout_sid(mgmt_name, sid, server_ip=server_ip)

            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
            ) -> ApiCallResult:
                commands_seen.append(command)
                if command == "publish" and not self.fault_fired:
                    self.fault_fired = True
                    if mode == "transport_sent":
                        raise TransportError("reset mid publish", request_sent=True)
                    if mode == "transport_unsent":
                        raise TransportError("connect refused before publish", request_sent=False)
                    if mode == "api_timeout":
                        raise ApiTimeoutError("publish timed out")
                    if mode == "task_timeout":
                        raise TaskTimeoutError("publish task timed out")
                    if mode == "task_poll":
                        raise TaskPollError("publish poll failed")
                    if mode == "cancelled":
                        raise asyncio.CancelledError()
                    if mode == "partial_succeeded":
                        return ApiCallResult(
                            success=False,
                            status_code=200,
                            error_code="task_partially_succeeded",
                            error_message="partial",
                        )
                    if mode == "partial_indeterminate":
                        return ApiCallResult(
                            success=False,
                            status_code=200,
                            error_code="task_partial_failure_indeterminate",
                            error_message="partial indet",
                        )
                    if mode == "task_unknown":
                        return ApiCallResult(
                            success=False, status_code=200, error_code="task_unknown", error_message="unknown task"
                        )
                    if mode == "invalid_json":
                        return ApiCallResult(
                            success=False,
                            status_code=200,
                            error_code="invalid_json_response",
                            error_message="bad json",
                        )
                    if mode.startswith("http_"):
                        code = int(mode.split("_")[1])
                        return ApiCallResult(
                            success=False, status_code=code, error_code="err_gateway", error_message=f"HTTP {code}"
                        )
                return await self._inner.api_call(mgmt_name, command, payload, **kwargs)

        executor = Executor(
            api=ContractCheckingApiPort(_PublishFaultApi(mock)),  # type: ignore[arg-type]
            on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
        )
        plan = _make_host_plan("prop_indet_h")
        if mode == "cancelled":
            with pytest.raises(asyncio.CancelledError):
                await executor.apply(plan, force=True, retry_remaining=2)
            assert "discard" not in commands_seen
            assert ("mds", _TEST_DOMAIN) in invalidated
            assert commands_seen.count("add-host") == 1
        elif mode == "transport_unsent":
            report = await executor.apply(plan, force=True, retry_remaining=0)
            assert report.has_failures is True
            assert "discard" in commands_seen
        else:
            report = await executor.apply(plan, force=True, retry_remaining=2)
            assert report.has_failures is True
            assert "discard" not in commands_seen
            assert ("mds", _TEST_DOMAIN) in invalidated
            assert report.retry_passes == 0
            assert commands_seen.count("add-host") == 1

    run_async_isolated(_run)
