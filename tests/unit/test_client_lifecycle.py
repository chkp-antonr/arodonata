"""Unit tests for `ArodonataClient` write-session lifecycle exit handling with an injected `AMgmtClient`."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata import ArodonataClient
from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import WriteSessionState
from arodonata.core.errors import ApiTimeoutError
from arodonata.core.models.common import ApiCallResult


@pytest.mark.spec("SCN-SESS-028-2")
@pytest.mark.asyncio
async def test_injected_amgmt_exit_publish_indeterminate_invalidates_domain_in_finally() -> None:
    """DA-001 / SCN-SESS-028-2: exit-time indeterminate `publish` with injected `AMgmtClient` still invalidates the domain in `finally`.

    Regression: before the fix the facade `write_session` invalidated only AFTER the nested
    `self._amgmt.write_session(...)` context exited cleanly, so an exit-time `publish` raising
    (`PUBLISH_INDETERMINATE`) propagated past the invalidation line and left stale cache slices.
    """
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    amgmt = AMgmtClient(settings)
    await amgmt.initialize(run_startup_cleanup=False)

    executed_cmds: list[str] = []

    async def _fake_create_dedicated(*args: Any, **kwargs: Any) -> tuple[str, str, str | None]:
        return ("ded-sid-ind", "10.0.0.1", "sess-uid-ind")

    async def _fake_logout(*args: Any, **kwargs: Any) -> bool:
        executed_cmds.append("logout")
        return True

    async def _fake_exec_ro_retry(
        mgmt_name: str,
        dom_key: str,
        clean_cmd: str,
        payload: dict[str, Any] | None,
        ctx: Any,
        call_budget: float,
    ) -> ApiCallResult:
        _ = (mgmt_name, dom_key, payload, ctx, call_budget)
        executed_cmds.append(clean_cmd)
        if clean_cmd == "publish":
            raise ApiTimeoutError("read timed out during exit publish", phase="read", request_sent=True)
        return ApiCallResult(success=True, status_code=200, data={"uid": "obj-1", "name": "H1", "type": "host"})

    amgmt._login_coordinator.create_dedicated_session = _fake_create_dedicated  # type: ignore[method-assign]
    amgmt._login_coordinator.logout_sid = _fake_logout  # type: ignore[method-assign]
    amgmt._execute_with_readonly_retry = _fake_exec_ro_retry  # type: ignore[method-assign]

    invalidated: list[tuple[str, str | None]] = []
    client = ArodonataClient(settings, api=amgmt)
    await client.initialize(run_startup_cleanup=False)
    try:
        assert client._amgmt is amgmt
        assert client._amgmt_invalidation_wired is False

        orig_inv = client.invalidate_domain

        def _spy_inv(mgmt: str, dom: str | None = None) -> None:
            invalidated.append((mgmt, dom))
            orig_inv(mgmt, dom)

        client.invalidate_domain = _spy_inv  # type: ignore[method-assign]

        captured_ws = None
        with pytest.raises(ApiTimeoutError):
            async with client.write_session("mds1", "Corp") as ws:
                captured_ws = ws
                await client.api_call("mds1", "add-host", {"name": "H1", "ipv4-address": "1.2.3.4"}, domain="Corp")

        assert captured_ws is not None
        assert captured_ws.state == WriteSessionState.PUBLISH_INDETERMINATE
        assert captured_ws.has_uncommitted_writes is False
        # Exit publish ran exactly once, never discarded, and the domain was invalidated in `finally`.
        assert executed_cmds.count("publish") == 1
        assert "discard" not in executed_cmds
        assert ("mds1", "Corp") in invalidated
    finally:
        await client.close()
