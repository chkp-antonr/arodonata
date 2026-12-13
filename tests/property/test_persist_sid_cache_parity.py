"""Differential property tests for `persist_sid_cache=True` vs `False` parity (P4)."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import VerifiedConnectionPool
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import FileReplayApiMock
from arodonata.testing.contract import ContractCheckingApiPort
from tests.property.strategies import run_async_isolated

_AVAILABLE_DOMAINS = ["Branch", "Partner_DMZ"]


class _ControllableAuthMock(FileReplayApiMock):
    """Replay mock subclass allowing per-step forced invalid-credential failure."""

    def __init__(self) -> None:
        super().__init__()
        self.force_invalid_auth = False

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
        task_timeout: float | None = None,
    ) -> ApiCallResult:
        if command == "login" and self.force_invalid_auth:
            self.force_invalid_auth = False
            return ApiCallResult(
                success=False,
                status_code=401,
                error_code="generic_err_wrong_user_name_or_password",
                error_message="Authentication to server failed.",
            )
        return await super().api_call(
            mgmt_name,
            command,
            payload,
            domain=domain,
            sid=sid,
            server_ip=server_ip,
            wait_for_task=wait_for_task,
            timeout=timeout,
            task_timeout=task_timeout,
        )


class _ReplayTransport:
    """Minimal `ApiTransport` stand-in routing HTTP-level calls to `FileReplayApiMock`."""

    def __init__(self, mock: FileReplayApiMock) -> None:
        self._mock = mock
        self._checked_port = ContractCheckingApiPort(mock)
        self.connection_pool = VerifiedConnectionPool()

    async def execute(
        self,
        host: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        port: int = 443,
        sid: str | None = None,
        timeout: float | None = None,
        session_scope: str | None = None,
        tls_identity_host: str | None = None,
        force_fresh_connection: bool = False,
    ) -> ApiCallResult:
        _ = (port, session_scope, tls_identity_host, force_fresh_connection)
        return await self._checked_port.api_call(
            "mds",
            command,
            payload,
            sid=sid,
            server_ip=host,
            wait_for_task=False,
            timeout=timeout,
        )

    async def close(self) -> None:
        return None


def _issued_sids(mock: FileReplayApiMock) -> set[str]:
    return {b.sid for b in mock._sid_bindings.values() if b.sid}


def _assert_no_sid(text: str, sids: set[str]) -> None:
    for sid in sids:
        assert sid not in text, f"Issued SID leaked into parity output: {sid!r}"


@pytest.mark.property
@pytest.mark.spec("SCN-ITEST-038-4")
@pytest.mark.sid_visible(
    "aiosqlite DEBUG driver log echoes SQL bind parameters when persisting mock SIDs to arodonata_sid_cache"
)
@given(
    ops=st.lists(
        st.one_of(
            st.tuples(st.just("domains")),
            st.tuples(st.just("hosts"), st.sampled_from(_AVAILABLE_DOMAINS)),
            st.tuples(st.just("bad_auth"), st.sampled_from(_AVAILABLE_DOMAINS)),
            st.tuples(st.just("cleanup")),
        ),
        min_size=1,
        max_size=6,
    )
)
def test_persist_sid_cache_modes_preserve_results_errors_and_sid_secrecy(
    ops: list[tuple[str, ...]],
) -> None:
    """Two clients differing only in `persist_sid_cache` produce equal results, error types, and messages."""

    async def _run_sequence(persist: bool) -> tuple[list[tuple[Any, ...]], set[str], list[str]]:
        mock = _ControllableAuthMock()
        settings = ArodonataSettings(
            mgmt_name="mds",
            mgmt_ip="127.0.0.1",
            api_key="test-key",
            tls_trust="lab-memory",
            persist_sid_cache=persist,
            database_url="sqlite+aiosqlite:///:memory:",
            login_throttle_window=0.01,
        )
        outcomes: list[tuple[Any, ...]] = []
        known_after: list[str] = []
        transport = _ReplayTransport(mock)
        trust = TrustPolicy(mode="lab-memory", lab_env="1")
        client = ArodonataClient(settings=settings, transport=transport, trust_policy=trust)  # type: ignore[arg-type]
        try:
            await client.initialize(run_startup_cleanup=False)
            for step_idx, op in enumerate(ops):
                kind = op[0]
                try:
                    if kind == "domains":
                        doms = await client.get_domains(mgmt_name="mds", cache_mode="smart")
                        outcomes.append(("ok", "domains", sorted(d.name for d in doms)))
                    elif kind == "hosts":
                        hosts = await client.get_hosts(mgmt_name="mds", domain=op[1], cache_mode="smart")
                        outcomes.append(("ok", "hosts", op[1], sorted(h.uid for h in hosts)))
                    elif kind == "bad_auth":
                        mock.force_invalid_auth = True
                        with client.auth_context(api_key=f"bad-key-{step_idx}", user_id=f"prop-bad-{step_idx}"):
                            await client.api_call("mds", "show-hosts", {"limit": 1}, domain=op[1])
                        outcomes.append(("unexpected_ok", op[1]))
                    elif kind == "cleanup":
                        assert client._amgmt is not None
                        await client._amgmt.login_coordinator.logout_all(include_cached_readonly=True)
                        outcomes.append(("ok", "cleanup"))
                except Exception as exc:
                    outcomes.append(("err", type(exc).__name__, str(exc)))
                if not persist:
                    assert await client.cache.list_sids("mds") == []
                known_after = await client.list_known_sids(mgmt_name="mds")
                _assert_no_sid(repr(outcomes[-1]), _issued_sids(mock))
        finally:
            await client.close()
        return outcomes, _issued_sids(mock), known_after

    async def _compare() -> None:
        res_true, sids_true, known_true = await _run_sequence(True)
        res_false, sids_false, known_false = await _run_sequence(False)
        assert res_true == res_false
        assert len(known_true) == len(known_false)
        for sid in sids_true | sids_false:
            _assert_no_sid(repr(res_true), {sid})
            _assert_no_sid(repr(res_false), {sid})

    run_async_isolated(_compare)
