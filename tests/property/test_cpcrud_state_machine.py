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
from arodonata.core.errors import SessionError
from arodonata.cpcrud.models import Outcome, Plan, PlannedAction
from arodonata.testing import FileReplayApiMock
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
