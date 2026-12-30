"""Specification acceptance tests for `transport-and-tls` (`SCN-TRANS-*`)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.adapters.checkpoint.pager import TASK_QUERY_COMMANDS
from arodonata.adapters.checkpoint.tls import TrustPolicy, compute_der_fingerprint
from arodonata.adapters.checkpoint.transport import ApiTransport, PooledSocketEntry, RawHttpResponse
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ServerIdentityError, TransportError
from arodonata.core.models.domains import DomainInfo


def _make_der(seed: str = "spec-trans") -> tuple[bytes, str]:
    der = f"der-{seed}".encode()
    digest = hashlib.sha256(der).hexdigest().upper()
    return der, ":".join(digest[i : i + 2] for i in range(0, 64, 2))


@pytest.mark.spec("SCN-TRANS-002-4")
async def test_api_transport_execute_uses_trust_env_false_and_ignores_proxy_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-002-4: `ApiTransport.execute()` initializes `ClientSession(trust_env=False)` ignoring proxy env vars."""
    from arodonata.testing.mock_server import CheckPointReplayHttpServer

    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")

    observed_trust_env: list[bool] = []
    orig_client_session = aiohttp.ClientSession

    def _spy_session(*args: Any, **kwargs: Any) -> aiohttp.ClientSession:
        observed_trust_env.append(bool(kwargs.get("trust_env", True)))
        return orig_client_session(*args, **kwargs)

    monkeypatch.setattr(aiohttp, "ClientSession", _spy_session)

    async with CheckPointReplayHttpServer(host="127.0.0.1", port=0) as srv:
        settings = ArodonataSettings(mgmt_name="local", mgmt_ip="127.0.0.1", mgmt_port=srv.port, api_key="mock-api-key")
        policy = TrustPolicy(mode="tofu", known_hosts_path=tmp_path / "known_hosts.json")
        transport = ApiTransport(settings=settings, trust_policy=policy)
        try:
            login_res = await transport.execute("127.0.0.1", "login", {"api-key": "mock-api-key"}, port=srv.port)
            assert login_res.success is True
            res = await transport.execute(
                "127.0.0.1",
                "show-domains",
                {},
                port=srv.port,
                sid=str(login_res.data["sid"]),
            )
            assert res.success is True
            assert observed_trust_env == [False]
        finally:
            await transport.close()


@pytest.mark.spec("SCN-TRANS-002-5")
async def test_keepalive_and_sweep_propagate_server_identity_error_immediately(tmp_path: Path) -> None:
    """SCN-TRANS-002-5: `keepalive_sid` and `sweep_keepalives` propagate `ServerIdentityError` immediately."""
    der_1, fp_1 = _make_der("trusted")
    der_2, _fp_2 = _make_der("rogue")
    current_der = der_1
    send_calls = 0

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        nonlocal send_calls
        send_calls += 1
        return RawHttpResponse(status=200, body=b'{"message":"OK"}'), kwargs.get("reused_entry")

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp_1}",
    )
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp_1}",
    )
    transport = ApiTransport(
        settings=cfg,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: current_der,
        request_sender=_sender,
    )
    now = datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy, now_fn=lambda: now)
    try:
        await client.initialize()
        from arodonata.core.models.domains import SIDCacheEntry

        await client.cache.upsert_sid(
            SIDCacheEntry(
                id="mds1:Corp:default",
                mgmt_name="mds1",
                domain_name="Corp",
                sid="sid_1_secret",
                server_ip="10.0.0.1",
                last_used_at=now,
                expires_at=now + timedelta(seconds=300),
            )
        )
        # Switch peer certificate to mismatching rogue cert before keepalive runs
        current_der = der_2
        assert compute_der_fingerprint(der_2) != fp_1

        with pytest.raises(ServerIdentityError):
            await client._login_coordinator.keepalive_sid("mds1", "Corp", sid="sid_1_secret")
        assert send_calls == 0

        with pytest.raises(ServerIdentityError):
            await client._login_coordinator.sweep_keepalives("mds1")
        assert send_calls == 0
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-006-3")
async def test_task_based_query_commands_through_api_query_and_fail_on_page_error(tmp_path: Path) -> None:
    """SCN-TRANS-006-3 (FC-08): `TASK_QUERY_COMMANDS` + `AMgmtClient.api_query('show-changes', ...)` through TaskWaiter.

    `show-logs` is a synchronous cursor-paginated query (`EA-044`/`EA-045`) and must NOT be a task query.
    """
    assert "show-gateways-and-servers-task" in TASK_QUERY_COMMANDS
    assert "show-changes" in TASK_QUERY_COMMANDS
    assert "show-unused-objects" in TASK_QUERY_COMMANDS
    assert "where-used" in TASK_QUERY_COMMANDS
    assert "show-logs" not in TASK_QUERY_COMMANDS
    assert "show-Gateways-and-servers-task" not in TASK_QUERY_COMMANDS

    der, fp = _make_der("pager-changes")
    calls: list[dict[str, Any]] = []
    mode = "ok"

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        cmd = kwargs["command"]
        payload = json.loads(kwargs["body"].decode("utf-8")) if kwargs["body"] else {}
        calls.append({"cmd": cmd, "payload": payload})
        if cmd == "login":
            return RawHttpResponse(status=200, body=b'{"sid":"sid_chg_1","uid":"u1"}'), kwargs.get("reused_entry")
        if cmd == "show-changes":
            offset = int(payload.get("offset", 0))
            return (
                RawHttpResponse(status=200, body=json.dumps({"task-id": f"task-p-{offset}"}).encode("utf-8")),
                kwargs.get("reused_entry"),
            )
        if cmd == "show-task":
            raw_tid = payload["task-id"]
            tid = raw_tid[0] if isinstance(raw_tid, list) else str(raw_tid)
            if tid == "task-p-0":
                detail = {"changes": [{"uid": "c1"}, {"uid": "c2"}], "from": 1, "to": 2, "total": 3}
            elif mode == "fail":
                return (
                    RawHttpResponse(
                        status=200,
                        body=json.dumps(
                            {
                                "tasks": [
                                    {
                                        "task-id": tid,
                                        "status": "failed",
                                        "progress-percentage": 100,
                                        "task-details": [{"fault-message": "page 2 failed"}],
                                    }
                                ]
                            }
                        ).encode("utf-8"),
                    ),
                    kwargs.get("reused_entry"),
                )
            elif mode == "stall":
                detail = {"changes": [], "from": 2, "to": 1, "total": 3}
            else:
                detail = {"changes": [{"uid": "c3"}], "from": 3, "to": 3, "total": 3}
            return (
                RawHttpResponse(
                    status=200,
                    body=json.dumps(
                        {
                            "tasks": [
                                {
                                    "task-id": tid,
                                    "status": "succeeded",
                                    "progress-percentage": 100,
                                    "task-details": [detail],
                                }
                            ]
                        }
                    ).encode("utf-8"),
                ),
                kwargs.get("reused_entry"),
            )
        return RawHttpResponse(status=200, body=b"{}"), kwargs.get("reused_entry")

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp}",
    )
    policy = TrustPolicy(
        mode="pinned", known_hosts_path=tmp_path / "known.json", pinned_fingerprints=f"10.0.0.1:443={fp}"
    )
    transport = ApiTransport(
        settings=cfg, trust_policy=policy, peer_cert_getter=lambda _h, _p: der, request_sender=_sender
    )
    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy)
    try:
        q_ok = await client.api_query("mds1", "show-changes", limit=2)
        assert q_ok.success is True
        assert [obj["uid"] for obj in q_ok.objects] == ["c1", "c2", "c3"]
        assert [c["cmd"] for c in calls].count("show-task") == 2

        # Whole query must fail if page 2 fails or stalls without advancing
        mode = "fail"
        q_fail = await client.api_query("mds1", "show-changes", limit=2)
        assert q_fail.success is False

        mode = "stall"
        q_stall = await client.api_query("mds1", "show-changes", limit=2)
        assert q_stall.success is False
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-007-3")
async def test_cma_failover_loop_never_resends_after_post_send_transport_error(tmp_path: Path) -> None:
    """SCN-TRANS-007-3: Mutating commands, BrokenPipeError, and CMA failover never resend after `request_sent=True`."""
    der, fp = _make_der("failover")
    hosts_hit: list[str] = []
    err_mode = "reset"

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        cmd = kwargs["command"]
        hosts_hit.append(f"{kwargs['host']}:{cmd}")
        if cmd == "login":
            return RawHttpResponse(status=200, body=b'{"sid":"sid_fo_1","uid":"u1"}'), kwargs.get("reused_entry")
        if cmd == "show-domains":
            # Should NOT even be reached on post-send error, and if it were, standby is 10.0.0.11
            return (
                RawHttpResponse(
                    status=200,
                    body=json.dumps(
                        {
                            "objects": [
                                {
                                    "name": "Corp",
                                    "uid": "d1",
                                    "servers": [
                                        {"ipv4-address": "10.0.0.11", "active": True},
                                        {"ipv4-address": "10.0.0.10", "active": False},
                                    ],
                                }
                            ]
                        }
                    ).encode("utf-8"),
                ),
                kwargs.get("reused_entry"),
            )
        if err_mode == "broken_pipe":
            raise BrokenPipeError("broken pipe after write")
        raise ConnectionResetError("connection reset after write")

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp},10.0.0.10:443={fp},10.0.0.11:443={fp}",
    )
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=cfg.tls_fingerprints,
    )
    transport = ApiTransport(
        settings=cfg, trust_policy=policy, peer_cert_getter=lambda _h, _p: der, request_sender=_sender
    )
    sleep_delays: list[float] = []

    async def _no_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy, sleep_fn=_no_sleep)
    try:
        await client.initialize()
        await client.cache.upsert_domains(
            [
                DomainInfo(
                    id="mds1:Corp",
                    mgmt_name="mds1",
                    name="Corp",
                    uid="d1",
                    active_ip="10.0.0.10",
                    active_mds_ip="10.0.0.1",
                    standby_ips=["10.0.0.11"],
                )
            ],
        )

        # 1. BrokenPipeError on show-hosts never retries and never triggers CMA failover
        err_mode = "broken_pipe"
        with pytest.raises(TransportError) as exc_info:
            await client.api_call("mds1", "show-hosts", domain="Corp")
        assert exc_info.value.request_sent is True
        assert exc_info.value.phase == "post-send"
        assert exc_info.value.retryable_readonly_read is False
        assert hosts_hit == ["10.0.0.10:login", "10.0.0.10:show-hosts"]

        # 2. Mutating command on ConnectionResetError never retries and never triggers CMA failover
        hosts_hit.clear()
        err_mode = "reset"
        with pytest.raises(TransportError) as mut_exc:
            await client.api_call("mds1", "add-host", {"name": "h1"}, domain="Corp", sid="ded_sid_1")
        assert mut_exc.value.request_sent is True
        assert mut_exc.value.phase == "post-send"
        assert hosts_hit == ["10.0.0.10:add-host"]

        # 3. show-hosts on ConnectionResetError retries on SAME target (10.0.0.10), never triggers CMA failover to 10.0.0.11
        hosts_hit.clear()
        with pytest.raises(TransportError) as ro_exc:
            await client.api_call("mds1", "show-hosts", domain="Corp")
        assert ro_exc.value.request_sent is True
        assert ro_exc.value.phase == "post-send"
        assert hosts_hit == ["10.0.0.10:show-hosts", "10.0.0.10:show-hosts", "10.0.0.10:show-hosts"]
        assert not any("10.0.0.11" in h or "show-domains" in h for h in hosts_hit)
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-012-1", "SCN-TRANS-012-2", "SCN-TRANS-012-3")
async def test_bounded_fresh_socket_retry_for_show_commands_and_c8_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-012-1/2/3: Paginated show-hosts recovers on fresh non-pooled socket; mutating/timeout/disabled never retry."""
    from arodonata.adapters.checkpoint import client as client_mod
    from arodonata.core.errors import REDACTED_PLACEHOLDER, ApiTimeoutError

    der, fp = _make_der("ro-retry")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-ro.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    # Track calls, headers, reused_entry, and whether RateLimiter slot is free during sleep
    events_log: list[dict[str, Any]] = []
    warn_logs: list[str] = []
    monkeypatch.setattr(client_mod.logger, "warning", lambda msg, **_kw: warn_logs.append(str(msg)))

    page2_failures_left = 1
    always_fail = False
    current_exc: list[BaseException] = [
        aiohttp.ClientPayloadError(
            "Response payload is not completed: <TransferEncodingError: 400, sid=sid_ro_secret_999>"
        )
    ]
    login_count = 0

    class _FakeProto:
        def __init__(self) -> None:
            self.closed = False

        def is_connected(self) -> bool:
            return not self.closed

        def close(self) -> None:
            self.closed = True

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        nonlocal page2_failures_left, login_count
        cmd = kwargs["command"]
        payload = json.loads(kwargs["body"].decode("utf-8")) if kwargs["body"] else {}
        reused = kwargs.get("reused_entry")
        events_log.append(
            {
                "cmd": cmd,
                "offset": payload.get("offset"),
                "reused": reused is not None,
                "conn_hdr": kwargs["headers"].get("Connection"),
            }
        )
        entry = reused or PooledSocketEntry(
            host=kwargs["host"],
            port=kwargs["port"],
            fingerprint=fp,
            protocol=_FakeProto(),
            last_used_at=100.0,
        )
        if cmd == "login":
            login_count += 1
            return RawHttpResponse(status=200, body=b'{"sid":"sid_ro_secret_999","uid":"u1"}'), entry
        if always_fail:
            raise current_exc[0]
        if cmd == "show-hosts":
            offset = int(payload.get("offset", 0))
            if offset == 2 and page2_failures_left > 0:
                page2_failures_left -= 1
                raise current_exc[0]
            if offset == 0:
                body = {"objects": [{"uid": "h1"}, {"uid": "h2"}], "from": 1, "to": 2, "total": 4}
            else:
                body = {"objects": [{"uid": "h3"}, {"uid": "h4"}], "from": 3, "to": 4, "total": 4}
            return RawHttpResponse(status=200, body=json.dumps(body).encode("utf-8")), entry
        raise current_exc[0]

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp}",
        concurrent_limit=1,
        readonly_transport_retries=2,
    )
    transport = ApiTransport(
        settings=cfg, trust_policy=policy, peer_cert_getter=lambda _h, _p: der, request_sender=_sender
    )
    sleep_calls: list[tuple[float, int]] = []
    client: AMgmtClient | None = None

    async def _checking_sleep(delay: float) -> None:
        assert client is not None
        # RateLimiter slot MUST be released before backoff sleep!
        q = client.rate_limiter._get_queue("10.0.0.1")
        sleep_calls.append((delay, len(q.available_slots)))

    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy, sleep_fn=_checking_sleep)
    try:
        # 1. SCN-TRANS-012-1: Mid-stream truncated page 2 recovers transparently on fresh non-pooled socket
        q_res = await client.api_query("mds1", "show-hosts", limit=2)
        assert q_res.success is True
        assert [o["uid"] for o in q_res.objects] == ["h1", "h2", "h3", "h4"]
        assert login_count == 1  # Cached read-only SID preserved (no re-login)
        show_events = [e for e in events_log if e["cmd"] == "show-hosts"]
        # Page 1 (offset 0), Page 2 initial fail (offset 2), Page 2 fresh retry (offset 2) — NO restart from offset 0!
        assert [e["offset"] for e in show_events] == [0, 2, 2]
        assert show_events[2]["reused"] is False
        assert show_events[2]["conn_hdr"] == "close"
        assert len(sleep_calls) == 1
        assert 0.25 <= sleep_calls[0][0] <= 0.50
        assert sleep_calls[0][1] == 1  # RateLimiter slot was free during sleep
        assert warn_logs and all("sid_ro_secret_999" not in m for m in warn_logs)
        assert any(REDACTED_PLACEHOLDER in m for m in warn_logs)

        # 2. SCN-TRANS-012-2: Mutating & non-show-* commands never retry after request_sent=True
        always_fail = True
        for non_retry_cmd in (
            "add-host",
            "set-host",
            "delete-host",
            "publish",
            "discard",
            "run-script",
            "keepalive",
            "where-used",
        ):
            events_log.clear()
            with pytest.raises(TransportError):
                await client.api_call("mds1", non_retry_cmd, {}, sid="ded_sid_c8")
            assert len(events_log) == 1, f"{non_retry_cmd} must never retry"

        # Socket read timeout on show-hosts never retries
        events_log.clear()
        current_exc[0] = TimeoutError("read timed out")
        with pytest.raises(ApiTimeoutError) as to_exc:
            await client.api_call("mds1", "show-hosts")
        assert to_exc.value.retryable_readonly_read is False
        assert len(events_log) == 1

        # 3. SCN-TRANS-012-3: Retry ceiling (1 + 2 = 3 attempts) vs readonly_transport_retries=0 (1 attempt)
        current_exc[0] = aiohttp.ClientPayloadError("TransferEncodingError persistent")
        events_log.clear()
        with pytest.raises(TransportError):
            await client.api_call("mds1", "show-hosts")
        assert len(events_log) == 3

        cfg_zero = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            tls_trust="pinned",
            tls_fingerprints=f"10.0.0.1:443={fp}",
            readonly_transport_retries=0,
        )
        t_zero = ApiTransport(
            settings=cfg_zero, trust_policy=policy, peer_cert_getter=lambda _h, _p: der, request_sender=_sender
        )
        c_zero = AMgmtClient(
            settings=cfg_zero, engine=None, transport=t_zero, trust_policy=policy, sleep_fn=_checking_sleep
        )
        try:
            events_log.clear()
            with pytest.raises(TransportError):
                await c_zero.api_call("mds1", "show-hosts", sid="sid_ro_secret_999")
            assert len(events_log) == 1
        finally:
            await c_zero.close(logout=False)
    finally:
        await client.close(logout=False)
