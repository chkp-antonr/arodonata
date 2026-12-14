"""Property-based and stateful invariants for `WriteSession` and `SessionOverlay` (`INV-WS-001..003`)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.core.context import (
    SessionOverlay,
    WriteSession,
    WriteSessionState,
    get_write_session,
    run_write_session_lifecycle,
    update_overlay_from_command,
    write_session_context,
)
from arodonata.core.errors import (
    RateLimitTimeoutError,
    SessionStateError,
    TransportError,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import ContractCheckingApiPort, FileReplayApiMock
from tests.property.strategies import run_async_isolated

_DOMAIN = "Branch"


def _make_settings() -> ArodonataSettings:
    return ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        login_throttle_window=0.01,
    )


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-028-1")
@pytest.mark.invariant("INV-WS-001")
@given(
    target_state=st.sampled_from(["published", "discarded", "indeterminate", "closed"]),
    clear_after=st.booleans(),
)
def test_write_session_state_transitions_and_idempotency_property(target_state: str, clear_after: bool) -> None:
    """INV-WS-001: WriteSession enforces closed algebraic transitions and idempotent repeat setters."""
    ws = WriteSession(mgmt_name="mds", domain_name=_DOMAIN, sid="sid-ws-1", server_ip="10.0.0.1")
    assert ws.state == WriteSessionState.ACTIVE
    assert ws.is_closed is False

    with write_session_context(ws):
        assert get_write_session("mds", _DOMAIN) is ws

        if target_state == "published":
            ws.mark_published()
            ws.published = True  # idempotent repeat
            assert ws.state == WriteSessionState.PUBLISHED
            assert ws.published is True and ws.discarded is False
            assert get_write_session("mds", _DOMAIN) is None
            with pytest.raises(SessionStateError):
                ws.mark_discarded()
            with pytest.raises(SessionStateError):
                ws.published = False
        elif target_state == "discarded":
            ws.mark_discarded()
            ws.discarded = True  # idempotent repeat
            assert ws.state == WriteSessionState.DISCARDED
            assert ws.discarded is True and ws.published is False
            assert get_write_session("mds", _DOMAIN) is None
            with pytest.raises(SessionStateError):
                ws.mark_published()
            with pytest.raises(SessionStateError):
                ws.discarded = False
        elif target_state == "indeterminate":
            ws.mark_publish_indeterminate()
            ws.mark_publish_indeterminate()  # idempotent repeat
            assert ws.state == WriteSessionState.PUBLISH_INDETERMINATE
            assert get_write_session("mds", _DOMAIN) is None
            with pytest.raises(SessionStateError):
                ws.mark_discarded()
            with pytest.raises(SessionStateError):
                ws.mark_published()
        else:
            ws.clear_sid()
            assert ws.state == WriteSessionState.CLOSED
            assert ws.is_closed is True
            assert ws.sid == ""
            assert get_write_session("mds", _DOMAIN) is None
            with pytest.raises(SessionStateError):
                ws.mark_published()
            with pytest.raises(SessionStateError):
                ws.mark_discarded()
            with pytest.raises(SessionStateError):
                ws.mark_dirty()

        if clear_after:
            ws.clear_sid()
            assert ws.is_closed is True
            assert ws.sid == ""
            assert get_write_session("mds", _DOMAIN) is None
            if target_state == "published":
                assert ws.state == WriteSessionState.PUBLISHED
            elif target_state == "discarded":
                assert ws.state == WriteSessionState.DISCARDED
            elif target_state == "indeterminate":
                assert ws.state == WriteSessionState.PUBLISH_INDETERMINATE
            else:
                assert ws.state == WriteSessionState.CLOSED


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-028-1")
@pytest.mark.invariant("INV-WS-001")
@given(
    checkpoint_op=st.sampled_from(["publish", "self_discard_no_uid", "self_discard_upper_uid"]),
    non_mut_cmd=st.sampled_from(
        ["show-hosts", "verify-policy", "install-policy", "run-script", "revert-to-revision", "take-over-session"]
    ),
    uid_known=st.booleans(),
)
def test_write_session_inblock_checkpoints_and_foreign_discard_property(
    checkpoint_op: str,
    non_mut_cmd: str,
    uid_known: bool,
) -> None:
    """INV-WS-001: in-block publish/self-discard update checkpoints cleanly while foreign/non-mutating stay scoped."""

    async def _run() -> None:
        mock = FileReplayApiMock()
        async with ArodonataClient(
            settings=_make_settings(),
            api=mock,  # type: ignore[arg-type]
            trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
        ) as client:
            async with client.write_session("mds", _DOMAIN, publish_on_exit=True) as ws:
                if uid_known:
                    ws.session_uid = mock._sid_bindings[ws.sid].session_uid.upper()
                else:
                    ws.session_uid = None
                await client.api_call("mds", non_mut_cmd, {}, domain=_DOMAIN)
                assert ws.has_uncommitted_writes is False

                # Foreign discard must NOT mark ws discarded or clear dirty
                await client.api_call(
                    "mds", "add-host", {"name": "cp_h1", "ipv4-address": "10.220.0.1"}, domain=_DOMAIN
                )
                assert ws.has_uncommitted_writes is True
                await client.api_call("mds", "discard", {"uid": "foreign-other-uid"}, domain=_DOMAIN)
                assert ws.state == WriteSessionState.ACTIVE
                assert ws.has_uncommitted_writes is True

                if checkpoint_op == "publish":
                    await client.api_call("mds", "publish", {}, domain=_DOMAIN)
                    assert ws.state == WriteSessionState.ACTIVE
                    assert ws.last_checkpoint == "published"
                    assert ws.has_uncommitted_writes is False
                elif checkpoint_op == "self_discard_no_uid":
                    await client.api_call("mds", "discard", {}, domain=_DOMAIN)
                    assert ws.state == WriteSessionState.ACTIVE
                    assert ws.last_checkpoint == "discarded"
                    assert ws.has_uncommitted_writes is False
                elif uid_known and ws.session_uid:
                    await client.api_call("mds", "discard", {"uid": ws.session_uid.lower()}, domain=_DOMAIN)
                    assert ws.state == WriteSessionState.ACTIVE
                    assert ws.last_checkpoint == "discarded"
                    assert ws.has_uncommitted_writes is False

            # On clean exit with no new dirty writes, checkpoint finalizes without duplicate publish/discard
            if checkpoint_op == "publish":
                assert ws.state == WriteSessionState.PUBLISHED
                assert len([c for c in mock.call_log if c.get("command") == "publish"]) == 1
            elif checkpoint_op == "self_discard_no_uid" or uid_known:
                assert ws.state == WriteSessionState.DISCARDED
            else:
                # Unknown ws.session_uid + payload uid did NOT trigger self-discard checkpoint, so exit publishes
                assert ws.state == WriteSessionState.PUBLISHED
            assert ws.is_closed is True

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-028-2", "SCN-SESS-028-3")
@pytest.mark.invariant("INV-WS-002")
@given(
    dirty=st.booleans(),
    discard_on_exit=st.booleans(),
    indet_mode=st.sampled_from(["none", "cancelled", "transport_sent", "task_unknown", "invalid_json", "http_503"]),
    nested_cancel=st.booleans(),
)
def test_write_session_exit_autodiscard_indeterminate_and_cancel_cleanup_property(
    dirty: bool,
    discard_on_exit: bool,
    indet_mode: str,
    nested_cancel: bool,
) -> None:
    """INV-WS-002: EA-003 auto-discard, ADR-001 indeterminate publish invalidation, and cancel-safe logout."""

    async def _run() -> None:
        calls: list[str] = []
        logged_out: list[str] = []
        invalidated: list[tuple[str, str | None]] = []

        async def api_call_fn(
            mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
        ) -> ApiCallResult:
            calls.append(command)
            if command == "publish" and indet_mode != "none":
                if indet_mode == "cancelled":
                    raise asyncio.CancelledError()
                if indet_mode == "transport_sent":
                    raise TransportError("post-send", request_sent=True)
                if indet_mode in ("task_unknown", "invalid_json"):
                    code = "task_unknown" if indet_mode == "task_unknown" else "invalid_json_response"
                    return ApiCallResult(success=False, status_code=200, error_code=code, error_message=code)
                if indet_mode == "http_503":
                    return ApiCallResult(success=False, status_code=503, error_code="err_503", error_message="503")
            if command == "discard" and nested_cancel:
                raise asyncio.CancelledError()
            return ApiCallResult(success=True, status_code=200, data={})

        async def logout_fn(mgmt_name: str, sid: str, server_ip: str | None = None) -> bool:
            logged_out.append(sid)
            return True

        ws = WriteSession(mgmt_name="mds", domain_name=_DOMAIN, sid="sid-life-1", server_ip="10.0.0.1")

        # 1. publish_on_exit=False check (dirty auto-discard unless discard_on_exit=False)
        if indet_mode == "none":
            if nested_cancel and dirty and discard_on_exit:
                with pytest.raises(asyncio.CancelledError):
                    async with run_write_session_lifecycle(
                        ws,
                        api_call_fn=api_call_fn,
                        logout_fn=logout_fn,
                        domain=_DOMAIN,
                        publish_on_exit=False,
                        discard_on_exit=discard_on_exit,
                        on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
                    ):
                        ws.mark_dirty()
            else:
                async with run_write_session_lifecycle(
                    ws,
                    api_call_fn=api_call_fn,
                    logout_fn=logout_fn,
                    domain=_DOMAIN,
                    publish_on_exit=False,
                    discard_on_exit=discard_on_exit,
                    on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
                ):
                    if dirty:
                        ws.mark_dirty()
                expected_discard = dirty and discard_on_exit
                assert ("discard" in calls) is expected_discard
            assert logged_out == ["sid-life-1"]
            assert ws.is_closed is True
            assert ws.sid == ""
            return

        # 2. publish_on_exit=True with indeterminate publish failure
        if indet_mode == "cancelled":
            with pytest.raises(asyncio.CancelledError):
                async with run_write_session_lifecycle(
                    ws,
                    api_call_fn=api_call_fn,
                    logout_fn=logout_fn,
                    domain=_DOMAIN,
                    publish_on_exit=True,
                    on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
                ):
                    ws.mark_dirty()
        else:
            with pytest.raises((TransportError, Exception)):
                async with run_write_session_lifecycle(
                    ws,
                    api_call_fn=api_call_fn,
                    logout_fn=logout_fn,
                    domain=_DOMAIN,
                    publish_on_exit=True,
                    on_domain_invalidated=lambda m, d: invalidated.append((m, d)),
                ):
                    ws.mark_dirty()
        assert ws.state == WriteSessionState.PUBLISH_INDETERMINATE
        assert "discard" not in calls
        assert ("mds", _DOMAIN) in invalidated
        assert logged_out == ["sid-life-1"]
        assert ws.is_closed is True

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-028-3")
@pytest.mark.invariant("INV-WS-002")
@given(
    in_write_session=st.booleans(),
    explicit_sid=st.booleans(),
    discard_ok=st.booleans(),
)
def test_failover_pinning_and_mutate_object_discard_gating_property(
    in_write_session: bool,
    explicit_sid: bool,
    discard_ok: bool,
) -> None:
    """INV-WS-002: AMgmtClient failover only runs outside WriteSession on cached SID; _mutate_object gates discard."""

    async def _run() -> None:
        # 1. Failover gating check on AMgmtClient
        settings = _make_settings()
        client = AMgmtClient(settings=settings, trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"))
        await client.db.initialize()
        failover_calls: list[str] = []

        async def _fake_get_ro(mgmt_name: str, dom: str | None = None, **kwargs: Any) -> tuple[str, str]:
            return "sid-cached", "10.0.0.11"

        async def _fake_exec_retry(*args: Any, **kwargs: Any) -> ApiCallResult:
            raise TransportError("connect failed", request_sent=False, phase="connect")

        async def _fake_failover(*args: Any, **kwargs: Any) -> tuple[bool, ApiCallResult | None]:
            failover_calls.append("failover")
            return True, ApiCallResult(success=True, status_code=200, data={"objects": []})

        client._login_coordinator.get_readonly_session = _fake_get_ro  # type: ignore[method-assign]
        client._execute_with_readonly_retry = _fake_exec_retry  # type: ignore[method-assign]
        client._retry_domain_failover = _fake_failover  # type: ignore[method-assign]

        async def _call() -> ApiCallResult:
            if in_write_session:
                ws = WriteSession(mgmt_name="mds", domain_name=_DOMAIN, sid="sid-ws", server_ip="10.0.0.11")
                with write_session_context(ws):
                    return await client.api_call("mds", "show-hosts", {}, domain=_DOMAIN)
            if explicit_sid:
                return await client.api_call("mds", "show-hosts", {}, domain=_DOMAIN, sid="sid-explicit")
            return await client.api_call("mds", "show-hosts", {}, domain=_DOMAIN)

        if in_write_session or explicit_sid:
            with pytest.raises(TransportError):
                await _call()
            assert failover_calls == []
        else:
            res = await _call()
            assert res.success is True
            assert failover_calls == ["failover"]

        await client.close()

        # 2. _mutate_object discard_res.success gating check
        mock = FileReplayApiMock()

        class _MutateGateApi:
            def __init__(self, inner: FileReplayApiMock) -> None:
                self._inner = inner

            async def create_dedicated_session(self, *a: Any, **kw: Any) -> tuple[str, str]:
                return await self._inner.create_dedicated_session(*a, **kw)

            async def logout_sid(self, *a: Any, **kw: Any) -> bool:
                return await self._inner.logout_sid(*a, **kw)

            async def close(self, *, logout: bool = True) -> None:
                await self._inner.close(logout=logout)

            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
            ) -> ApiCallResult:
                if command == "add-host":
                    return ApiCallResult(success=False, status_code=400, error_code="err_add", error_message="bad")
                if command == "discard" and not discard_ok:
                    return ApiCallResult(
                        success=False, status_code=500, error_code="err_disc", error_message="disc fail"
                    )
                return await self._inner.api_call(mgmt_name, command, payload, **kw)

        seen_ws: list[WriteSession] = []
        async with ArodonataClient(
            settings=_make_settings(),
            api=ContractCheckingApiPort(_MutateGateApi(mock)),  # type: ignore[arg-type]
            trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
        ) as ac:
            orig_ws_cm = ac.write_session

            def _tracking_ws(*a: Any, **kw: Any) -> Any:
                cm = orig_ws_cm(*a, **kw)

                class _Wrap:
                    async def __aenter__(self_w) -> WriteSession:
                        w = await cm.__aenter__()
                        seen_ws.append(w)
                        return w

                    async def __aexit__(self_w, *exc: Any) -> Any:
                        return await cm.__aexit__(*exc)

                return _Wrap()

            ac.write_session = _tracking_ws  # type: ignore[method-assign]
            res = await ac.add_object("mds", "host", {"name": "fail_h", "ipv4-address": "10.1.1.1"}, domain=_DOMAIN)
            assert res.success is False
        assert len(seen_ws) == 1
        assert seen_ws[0].discarded is discard_ok

    run_async_isolated(_run)


class SessionOverlayStateMachine(RuleBasedStateMachine):
    """Stateful oracle comparing `SessionOverlay` updates against a reference dictionary."""

    def __init__(self) -> None:
        super().__init__()
        self.overlay = SessionOverlay("mds", _DOMAIN)
        # name -> {"ipv4": str, "comments": str, "uid": str | None}
        self.ref: dict[str, dict[str, Any]] = {}
        self.seq = 0

    @rule(with_real_uid=st.booleans())
    def add_host(self, with_real_uid: bool) -> None:
        self.seq += 1
        name = f"ov_h_{self.seq % 5}"
        if name in self.ref:
            return
        ip = f"10.50.0.{(self.seq % 200) + 1}"
        uid = f"real-uid-{self.seq}" if with_real_uid else ""
        resp: dict[str, Any] = {"name": name, "ipv4-address": ip}
        if uid:
            resp["uid"] = uid
        update_overlay_from_command(
            self.overlay,
            "add-host",
            {"name": name, "ipv4-address": ip, "comments": "init"},
            ApiCallResult(success=True, status_code=200, data=resp),
        )
        self.ref[name] = {"ipv4": ip, "comments": "init", "uid": uid or None}

    @rule(comment=st.sampled_from(["c1", "c2", "updated"]))
    def partial_set_comment(self, comment: str) -> None:
        if not self.ref:
            return
        name = sorted(self.ref)[self.seq % len(self.ref)]
        self.seq += 1
        entry = self.ref[name]
        # Minimal Check Point set-host response omitting ipv4-address
        resp: dict[str, Any] = {"comments": comment}
        if entry["uid"]:
            resp["uid"] = entry["uid"]
        update_overlay_from_command(
            self.overlay,
            "set-host",
            {"name": name, "comments": comment},
            ApiCallResult(success=True, status_code=200, data=resp),
        )
        entry["comments"] = comment

    @rule()
    def rename_host(self) -> None:
        if not self.ref:
            return
        old_name = sorted(self.ref)[self.seq % len(self.ref)]
        self.seq += 1
        new_name = f"ov_renamed_{self.seq}"
        entry = self.ref.pop(old_name)
        resp: dict[str, Any] = {"name": new_name}
        if entry["uid"]:
            resp["uid"] = entry["uid"]
        update_overlay_from_command(
            self.overlay,
            "set-host",
            {"name": old_name, "new-name": new_name},
            ApiCallResult(success=True, status_code=200, data=resp),
        )
        self.ref[new_name] = entry

    @rule()
    def delete_host(self) -> None:
        if not self.ref:
            return
        name = sorted(self.ref)[self.seq % len(self.ref)]
        self.seq += 1
        entry = self.ref.pop(name)
        update_overlay_from_command(
            self.overlay,
            "delete-host",
            {"name": name, **({"uid": entry["uid"]} if entry["uid"] else {})},
            ApiCallResult(success=True, status_code=200, data={}),
        )

    @rule()
    def clear_overlay(self) -> None:
        self.overlay.clear()
        self.ref.clear()

    @invariant()
    def overlay_matches_reference(self) -> None:
        visible = self.overlay.apply_to_objects([])
        assert len(visible) == len(self.ref)
        by_name = {o.name: o for o in visible}
        assert set(by_name) == set(self.ref)
        for name, expected in self.ref.items():
            obj = by_name[name]
            assert obj.ipv4_address == expected["ipv4"]
            assert obj.comments == expected["comments"]


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-029-1", "SCN-SESS-029-2")
@pytest.mark.invariant("INV-WS-003")
def test_session_overlay_stateful_oracle() -> None:
    """INV-WS-003: SessionOverlay partial sets and renames stay identical to reference oracle with no duplicates."""
    SessionOverlayStateMachine.TestCase().runTest()


@pytest.mark.property
@pytest.mark.spec("SCN-SESS-028-2", "SCN-SESS-028-3")
@pytest.mark.invariant("INV-WS-002")
def test_concurrent_presend_failure_and_bounded_shielded_cancel() -> None:
    """INV-WS-002: concurrent pre-send failure keeps confirmed dirty state; shielded step obeys deadline and cancel."""
    from arodonata.core.context import _await_shielded_step

    async def _run() -> None:
        # 1. Concurrent gather on one WriteSession: Call A fails pre-send while Call B succeeds on server
        mock = FileReplayApiMock()
        discard_calls: list[str] = []

        class _ConcurrentRaceApi:
            def __init__(self, inner: FileReplayApiMock) -> None:
                self._inner = inner

            async def create_dedicated_session(self, *a: Any, **kw: Any) -> tuple[str, str]:
                return await self._inner.create_dedicated_session(*a, **kw)

            async def logout_sid(self, *a: Any, **kw: Any) -> bool:
                return await self._inner.logout_sid(*a, **kw)

            async def close(self, *, logout: bool = True) -> None:
                await self._inner.close(logout=logout)

            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
            ) -> ApiCallResult:
                if command == "add-host" and (payload or {}).get("name") == "presend_fail_h":
                    await asyncio.sleep(0.02)
                    raise TransportError("connect refused", request_sent=False, phase="connect")
                if command == "discard":
                    discard_calls.append(command)
                return await self._inner.api_call(mgmt_name, command, payload, **kw)

        async with ArodonataClient(
            settings=_make_settings(),
            api=ContractCheckingApiPort(_ConcurrentRaceApi(mock)),  # type: ignore[arg-type]
            trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
        ) as client:
            async with client.write_session("mds", _DOMAIN, publish_on_exit=False) as ws:
                res_a, res_b = await asyncio.gather(
                    client.api_call(
                        "mds", "add-host", {"name": "presend_fail_h", "ipv4-address": "10.9.9.1"}, domain=_DOMAIN
                    ),
                    client.api_call(
                        "mds", "add-host", {"name": "confirmed_ok_h", "ipv4-address": "10.9.9.2"}, domain=_DOMAIN
                    ),
                    return_exceptions=True,
                )
                assert isinstance(res_a, TransportError)
                assert isinstance(res_b, ApiCallResult) and res_b.success
                assert ws.has_uncommitted_writes is True
            assert "discard" in discard_calls

        # 2. _await_shielded_step deadline cancels hung cleanup coroutine cleanly
        cancelled_inner = False

        async def _hung() -> str:
            nonlocal cancelled_inner
            try:
                await asyncio.sleep(10.0)
                return "never"
            except asyncio.CancelledError:
                cancelled_inner = True
                raise

        out_val, out_cancel = await _await_shielded_step(_hung(), label="test.hung", timeout=0.05)
        assert out_val is None
        assert out_cancel is None
        assert cancelled_inner is True

        # 3. _mutate_object receiving CancelledError during discard sets ws.discarded without double-discard
        mock2 = FileReplayApiMock()
        discard_attempts = 0
        seen_ws: list[WriteSession] = []

        class _CancelDiscardApi:
            def __init__(self, inner: FileReplayApiMock) -> None:
                self._inner = inner

            async def create_dedicated_session(self, *a: Any, **kw: Any) -> tuple[str, str]:
                return await self._inner.create_dedicated_session(*a, **kw)

            async def logout_sid(self, *a: Any, **kw: Any) -> bool:
                return await self._inner.logout_sid(*a, **kw)

            async def close(self, *, logout: bool = True) -> None:
                await self._inner.close(logout=logout)

            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
            ) -> ApiCallResult:
                nonlocal discard_attempts
                if command == "add-host":
                    return ApiCallResult(success=False, status_code=400, error_code="err_bad", error_message="bad")
                if command == "discard":
                    discard_attempts += 1
                    await asyncio.sleep(0.05)
                return await self._inner.api_call(mgmt_name, command, payload, **kw)

        async with ArodonataClient(
            settings=_make_settings(),
            api=ContractCheckingApiPort(_CancelDiscardApi(mock2)),  # type: ignore[arg-type]
            trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
        ) as client2:
            orig_ws_cm = client2.write_session

            def _track_ws(*a: Any, **kw: Any) -> Any:
                cm = orig_ws_cm(*a, **kw)

                class _Wrap:
                    async def __aenter__(self_w) -> WriteSession:
                        w = await cm.__aenter__()
                        seen_ws.append(w)
                        return w

                    async def __aexit__(self_w, *exc: Any) -> Any:
                        return await cm.__aexit__(*exc)

                return _Wrap()

            client2.write_session = _track_ws  # type: ignore[method-assign]
            t = asyncio.create_task(
                client2.add_object("mds", "host", {"name": "c_h", "ipv4-address": "10.8.8.1"}, domain=_DOMAIN)
            )
            await asyncio.sleep(0.02)
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t
        assert discard_attempts == 1
        assert len(seen_ws) == 1
        assert seen_ws[0].discarded is True

        # 4. Exit publish raising RateLimitTimeoutError (non-transport FAILED) triggers discard before logout
        rl_calls: list[str] = []
        rl_ws = WriteSession(mgmt_name="mds", domain_name=_DOMAIN, sid="sid-rl", server_ip="10.0.0.1")

        async def _rl_api_call(mgmt: str, cmd: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            rl_calls.append(cmd)
            if cmd == "publish":
                raise RateLimitTimeoutError("rate limited before publish")
            return ApiCallResult(success=True, status_code=200, data={})

        async def _rl_logout(mgmt: str, sid: str, **kw: Any) -> bool:
            return True

        with pytest.raises(RateLimitTimeoutError):
            async with run_write_session_lifecycle(
                rl_ws,
                api_call_fn=_rl_api_call,
                logout_fn=_rl_logout,
                domain=_DOMAIN,
                publish_on_exit=True,
            ):
                rl_ws.mark_dirty()
        assert rl_calls == ["publish", "discard"]
        assert rl_ws.discarded is True

    run_async_isolated(_run)
