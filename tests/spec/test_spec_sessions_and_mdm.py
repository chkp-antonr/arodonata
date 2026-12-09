"""Specification acceptance tests for `sessions-and-mdm` (`SCN-SESS-*`)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from arodonata import ArodonataClient
from arodonata.adapters.checkpoint import rate_limiter as rate_limiter_mod
from arodonata.adapters.checkpoint import sessions as sessions_mod
from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.adapters.checkpoint.rate_limiter import RateLimiter
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import ApiTransport, PooledSocketEntry, RawHttpResponse
from arodonata.adapters.storage import DatabaseManager, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import get_user_context
from arodonata.core.errors import ApiTimeoutError, AuthenticationError, ValidationError
from arodonata.core.models.domains import DomainInfo, SIDCacheEntry


def _make_der(seed: str = "spec-sessions") -> tuple[bytes, str]:
    der = f"der-{seed}".encode()
    digest = hashlib.sha256(der).hexdigest().upper()
    return der, ":".join(digest[i : i + 2] for i in range(0, 64, 2))


class _FakeTimeRig:
    def __init__(self) -> None:
        self.mono = 100.0
        self.wall = datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.mono

    def now(self) -> datetime:
        return self.wall

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.mono += seconds
        self.wall += timedelta(seconds=seconds)
        await asyncio.sleep(0)


class _ScriptedServer:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.handlers: list[Any] = []
        self.login_counter = 0

    async def sender(
        self,
        *,
        host: str,
        port: int,
        command: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        connect_timeout: float,
        read_timeout: float,
        reused_entry: PooledSocketEntry | None,
    ) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        payload = json.loads(body.decode("utf-8")) if body else {}
        rec = {
            "host": host,
            "port": port,
            "command": command,
            "url": url,
            "sid": headers.get("X-chkp-sid"),
            "payload": payload,
        }
        self.calls.append(rec)
        if self.handlers:
            h = self.handlers.pop(0)
            out = h(rec) if callable(h) else h
            if isinstance(out, BaseException):
                raise out
            status, body_dict = out
            return RawHttpResponse(status=status, body=json.dumps(body_dict).encode("utf-8")), reused_entry
        if command == "login":
            self.login_counter += 1
            return (
                RawHttpResponse(
                    status=200,
                    body=json.dumps(
                        {
                            "sid": f"sid_{self.login_counter}_secret",
                            "uid": f"sess-{self.login_counter}",
                        }
                    ).encode("utf-8"),
                ),
                reused_entry,
            )
        return RawHttpResponse(status=200, body=b'{"message":"OK"}'), reused_entry


def _build_amgmt(
    tmp_path: Path,
    server: _ScriptedServer,
    rig: _FakeTimeRig,
    *,
    settings: ArodonataSettings | None = None,
    known_hosts_ips: tuple[str, ...] = ("10.0.0.1",),
) -> AMgmtClient:
    der, fp = _make_der()
    cfg = settings or ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="static-secret-key",
        tls_trust="pinned",
        tls_fingerprints=",".join(f"{ip}:443={fp}" for ip in known_hosts_ips),
    )
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=",".join(f"{ip}:443={fp}" for ip in known_hosts_ips),
    )
    transport = ApiTransport(
        settings=cfg,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=server.sender,
    )
    return AMgmtClient(
        settings=cfg,
        engine=None,
        transport=transport,
        trust_policy=policy,
        monotonic_fn=rig.monotonic,
        now_fn=rig.now,
        sleep_fn=rig.sleep,
    )


@pytest.mark.spec("SCN-SESS-001-3")
async def test_global_domain_cold_cache_resolution_and_debug_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-001-3: Resolve `Global` domain via `show-global-domain` on cold cache and log DEBUG resolution."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    debug_logs: list[str] = []

    def _capture_debug(msg: object, *args: object, **_kwargs: object) -> None:
        debug_logs.append(str(msg))

    monkeypatch.setattr(sessions_mod.logger, "debug", _capture_debug)

    # Handlers: system login -> show-domains (empty for Global) -> show-mdss -> show-global-domain -> Global login -> show-hosts
    def _route(rec: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        cmd = rec["command"]
        if cmd == "login":
            server.login_counter += 1
            return (200, {"sid": f"sid_{server.login_counter}_tok", "uid": f"suid-{server.login_counter}"})
        if cmd == "show-domains":
            return (
                200,
                {"objects": [{"name": "Corp", "uid": "d1", "servers": [{"ipv4-address": "10.0.0.1", "active": True}]}]},
            )
        if cmd == "show-mdss":
            return (200, {"objects": [{"name": "mds-node-1", "ipv4-address": "10.0.0.1"}]})
        if cmd == "show-global-domain":
            return (
                200,
                {
                    "name": "Global",
                    "uid": "uid-global",
                    "domain-type": "global domain",
                    "servers": [{"ipv4-address": "10.0.0.1", "active": True}],
                },
            )
        return (200, {"objects": []})

    server.handlers = [_route] * 6
    amgmt = _build_amgmt(tmp_path, server, rig)
    try:
        await amgmt.initialize()
        resolved = await amgmt._login_coordinator.refresh_domain_active_ip("mds1", "Global")
        assert resolved is not None
        assert resolved.name == "Global"
        assert resolved.is_global is True

        res = await amgmt.api_call("mds1", "show-hosts", domain="Global")
        assert res.success is True
        cmds = [c["command"] for c in server.calls]
        assert "show-global-domain" in cmds
        assert any("Resolved active server for domain 'mds1:Global'" in m for m in debug_logs)
    finally:
        await amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-003-3")
async def test_write_session_task_cancellation_shields_discard_and_logout(tmp_path: Path) -> None:
    """SCN-SESS-003-3: `asyncio.CancelledError` inside `write_session` shields `discard` and `logout_sid`."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    amgmt = _build_amgmt(tmp_path, server, rig)
    entered = asyncio.Event()
    never = asyncio.Event()

    async def _worker() -> None:
        async with amgmt.write_session("mds1", "Corp"):
            entered.set()
            await never.wait()

    try:
        task = asyncio.create_task(_worker())
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        cmds = [c["command"] for c in server.calls]
        assert "login" in cmds
        assert "discard" in cmds
        assert "logout" in cmds
        assert cmds.index("discard") < cmds.index("logout")
        assert "publish" not in cmds
    finally:
        await amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-006-1")
async def test_throttled_login_logs_warning_and_read_timeout_records_backoff_cooldown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-006-1: Throttled login logs WARNING with IP+principal+cooldown without exposing secrets."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    warnings: list[str] = []
    gate_warnings: list[str] = []
    monkeypatch.setattr(sessions_mod.logger, "warning", lambda msg, *_a, **_kw: warnings.append(str(msg)))
    monkeypatch.setattr(rate_limiter_mod.logger, "warning", lambda msg, *_a, **_kw: gate_warnings.append(str(msg)))

    secret_api_key = "super-secret-api-key-never-log"
    secret_password = "super-secret-password-never-log"

    amgmt = _build_amgmt(
        tmp_path,
        server,
        rig,
        settings=ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key=secret_api_key,
            login_throttle_window=70.0,
            login_max_wait=600.0,
        ),
    )
    try:
        # 1. API-key login throttled before first login succeeds -> falls back to non-secret 'api_key', never exposes key
        server.handlers = [
            (429, {"code": "err_too_many_requests", "message": "Too many requests in a given amount of time"}),
            (200, {"sid": "sid_ok_1", "uid": "u-1", "user-name": "fpcr_ro"}),
        ]
        sid, _ip = await amgmt.create_dedicated_session("mds1", domain=None)
        assert sid == "sid_ok_1"
        assert rig.sleeps == [70.0]
        assert any("10.0.0.1" in w and "70s" in w and "user='api_key'" in w for w in warnings)
        assert any("10.0.0.1" in w and "user='api_key'" in w for w in gate_warnings)
        assert all(secret_api_key not in w for w in warnings + gate_warnings)

        # 2. Post-send read-phase ApiTimeoutError fails closed after recording 2.0s cooldown with 'fpcr_ro',
        #    and a subsequent call waits out the recorded cooldown and second throttle before succeeding
        warnings.clear()
        gate_warnings.clear()
        rig.sleeps.clear()
        server.handlers = [
            ApiTimeoutError("read timed out", host="10.0.0.1", command="login", phase="read", request_sent=True),
        ]
        with pytest.raises(AuthenticationError, match="failed after transmitting request: read timed out"):
            await amgmt.create_dedicated_session("mds1", domain=None)
        assert rig.sleeps == []
        assert any("10.0.0.1" in w and "2.0s cooldown" in w and "user='fpcr_ro'" in w for w in warnings)

        server.handlers = [
            (429, {"code": "err_too_many_requests", "message": "Too many requests in a given amount of time"}),
            (200, {"sid": "sid_ok_2", "uid": "u-2", "user-name": "fpcr_ro"}),
        ]
        sid2, _ip2 = await amgmt.create_dedicated_session("mds1", domain=None)
        assert sid2 == "sid_ok_2"
        assert rig.sleeps == [2.0, 70.0]
        assert any("10.0.0.1" in w and "70s" in w and "user='fpcr_ro'" in w for w in warnings)
        assert any("10.0.0.1" in w and "user='fpcr_ro'" in w for w in gate_warnings)
        assert all(secret_api_key not in w for w in warnings + gate_warnings)
    finally:
        await amgmt.close(logout=False)

    # 3. Credential auth throttling logs engineer username directly without exposing password
    warnings.clear()
    gate_warnings.clear()
    cred_server = _ScriptedServer()
    cred_rig = _FakeTimeRig()
    cred_amgmt = _build_amgmt(
        tmp_path,
        cred_server,
        cred_rig,
        settings=ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            auth_mode="credential",
            username="AntonR",
            password=secret_password,
            login_throttle_window=70.0,
            login_max_wait=300.0,
        ),
    )
    try:
        cred_server.handlers = [
            (429, {"code": "err_too_many_requests", "message": "Too many requests in a given amount of time"}),
            (200, {"sid": "sid_ok_3", "uid": "u-3", "user-name": "AntonR"}),
        ]
        sid3, _ip3 = await cred_amgmt.create_dedicated_session("mds1", domain=None)
        assert sid3 == "sid_ok_3"
        assert any("10.0.0.1" in w and "70s" in w and "user='AntonR'" in w for w in warnings)
        assert any("10.0.0.1" in w and "user='AntonR'" in w for w in gate_warnings)
        assert all(secret_password not in w for w in warnings + gate_warnings)
    finally:
        await cred_amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-007-1")
async def test_rate_limiter_suppresses_lock_release_error_without_leaking_local_slot() -> None:
    """SCN-SESS-007-1: Distributed DB lock release exception during slot exit is suppressed without leaking local slots."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    real_lock = SqlLockAdapter(db)

    class _FailingReleaseLock:
        async def acquire(self, key: str, *, ttl_seconds: float, owner_id: str, wait_timeout: float = 0.0) -> bool:
            return await real_lock.acquire(key, ttl_seconds=ttl_seconds, owner_id=owner_id, wait_timeout=wait_timeout)

        async def release(self, key: str, *, owner_id: str) -> bool:
            await real_lock.release(key, owner_id=owner_id)
            raise RuntimeError("transient db error during unlock")

    limiter = RateLimiter(concurrent_limit=1, slot_timeout=1.0, lock_port=_FailingReleaseLock())  # type: ignore[arg-type]
    try:
        async with limiter.slot("10.0.0.1"):
            pass

        # Subsequent acquisition must succeed immediately without timeout or leaked local slot
        async with limiter.slot("10.0.0.1", timeout=0.2) as slot_idx:
            assert slot_idx == 0
    finally:
        await db.close()


@pytest.mark.spec("SCN-SESS-007-1")
async def test_login_coordinator_logout_sid_propagates_cancelled_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-007-1 (DA-019): LoginCoordinator.logout_sid propagates asyncio.CancelledError without swallowing it."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    amgmt = _build_amgmt(tmp_path, server, rig)
    try:
        await amgmt.initialize()

        async def _cancel_execute(*_args: Any, **_kwargs: Any) -> Any:
            raise asyncio.CancelledError

        monkeypatch.setattr(amgmt._transport, "execute", _cancel_execute)
        with pytest.raises(asyncio.CancelledError):
            await amgmt._login_coordinator.logout_sid("mds1", "sid_to_cancel")
    finally:
        await amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-008-1")
async def test_explicit_server_ip_rejected_before_connect_or_sid_across_keepalive_cache_hit_and_logout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-008-1 (FC-01): Untrusted explicit `server_ip` fails closed in keepalive, cached hit, and logout_sid."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    amgmt = _build_amgmt(tmp_path, server, rig, known_hosts_ips=("10.0.0.1", "10.0.0.50"))
    try:
        await amgmt.initialize()
        await amgmt.cache.upsert_domains(
            [
                DomainInfo(
                    id="mds1:Corp",
                    mgmt_name="mds1",
                    name="Corp",
                    uid="dom-corp",
                    active_ip="10.0.0.50",
                    active_mds_ip="10.0.0.2",
                )
            ],
        )
        await amgmt.cache.upsert_sid(
            SIDCacheEntry(
                id="mds1:Corp:default",
                mgmt_name="mds1",
                domain_name="Corp",
                sid="sid_cached_secret",
                server_ip="10.0.0.50",
                last_used_at=rig.wall,
                expires_at=rig.wall + timedelta(seconds=300),
            )
        )
        server.calls.clear()

        # 1. Cache-hit get_readonly_session rejects untrusted explicit server_ip BEFORE returning SID
        with pytest.raises(ValidationError, match="Untrusted explicit server_ip"):
            await amgmt._login_coordinator.get_readonly_session("mds1", "Corp", server_ip="192.0.2.99")

        # 2. keepalive_sid rejects untrusted explicit server_ip BEFORE connecting or transmitting SID
        with pytest.raises(ValidationError, match="Untrusted explicit server_ip"):
            await amgmt._login_coordinator.keepalive_sid(
                "mds1", "Corp", sid="sid_cached_secret", server_ip="192.0.2.99"
            )

        # 3. logout_sid rejects untrusted explicit server_ip BEFORE evicting or transmitting SID
        with pytest.raises(ValidationError, match="Untrusted explicit server_ip"):
            await amgmt.logout_sid("mds1", "sid_cached_secret", server_ip="192.0.2.99")

        assert server.calls == []

        # 4. Valid CMA logout_sid bills RateLimiter slot against resolved `active_mds_ip` ("10.0.0.2")
        billed_mds_ips: list[str] = []
        orig_slot = amgmt._login_coordinator._rate_limiter.slot

        def _spy_slot(mds_ip: str, **kwargs: Any) -> Any:
            billed_mds_ips.append(mds_ip)
            return orig_slot(mds_ip, **kwargs)

        monkeypatch.setattr(amgmt._login_coordinator._rate_limiter, "slot", _spy_slot)
        ok = await amgmt.logout_sid("mds1", "sid_cached_secret", server_ip="10.0.0.50")
        assert ok is True
        assert billed_mds_ips == ["10.0.0.2"]
        assert len(server.calls) == 1
        assert server.calls[0]["host"] == "10.0.0.50"
        assert server.calls[0]["sid"] == "sid_cached_secret"
    finally:
        await amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-008-1")
async def test_explicit_server_ip_dns_rebinding_subset_rejection_and_pinned_ip_use(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-008-1 (DA-001): Require resolved_ips.issubset(trusted_ips) and connect to pinned IP."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    amgmt = _build_amgmt(tmp_path, server, rig, known_hosts_ips=("10.0.0.1", "10.0.0.50"))

    async def _fake_resolve(host: str) -> set[str]:
        if host == "rebind.attacker.test":
            return {"10.0.0.50", "169.254.169.254"}
        if host == "trusted-alias.internal":
            return {"10.0.0.50"}
        return set()

    monkeypatch.setattr(
        "arodonata.adapters.checkpoint.target_resolver._resolve_hostname_ips",
        _fake_resolve,
    )

    try:
        await amgmt.initialize()
        await amgmt.cache.upsert_domains(
            [
                DomainInfo(
                    id="mds1:Corp",
                    mgmt_name="mds1",
                    name="Corp",
                    uid="dom-corp",
                    active_ip="10.0.0.50",
                    active_mds_ip="10.0.0.1",
                )
            ]
        )

        # Dual-A-record mixing a trusted IP with 169.254.169.254 MUST fail closed with zero network I/O
        server.calls.clear()
        with pytest.raises(ValidationError, match="Untrusted explicit server_ip"):
            await amgmt.api_call("mds1", "show-hosts", domain="Corp", server_ip="rebind.attacker.test")
        assert server.calls == []

        # Trusted hostname resolving exclusively to trusted IPs pins to canonical IP before transport
        res = await amgmt.api_call("mds1", "show-hosts", domain="Corp", server_ip="trusted-alias.internal")
        assert res.success is True
        assert all(call["host"] == "10.0.0.50" for call in server.calls)
    finally:
        await amgmt.close(logout=False)


@pytest.mark.spec("SCN-SESS-010-1")
async def test_unresolvable_explicit_hostname_fails_closed_before_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-SESS-010-1: A non-IP explicit hostname with zero DNS records is never forwarded unpinned."""
    from arodonata.adapters.checkpoint.target_resolver import validate_explicit_server_ip
    from arodonata.core.config import ServerEndpointConfig

    async def _no_dns(host: str) -> set[str]:
        return set()

    monkeypatch.setattr("arodonata.adapters.checkpoint.target_resolver._resolve_hostname_ips", _no_dns)

    async def _collect(mgmt_name: str, host: str) -> tuple[set[str], list[DomainInfo]]:
        # Even an exact textual match in the trusted set must not bypass IP pinning.
        return {"mgmt.example.com", "10.0.0.1"}, []

    async def _refresh(mgmt_name: str, domain: str) -> DomainInfo | None:
        return None

    with pytest.raises(ValidationError, match="Untrusted explicit server_ip"):
        await validate_explicit_server_ip(
            mgmt_name="mds1",
            domain=None,
            explicit_server_ip="mgmt.example.com",
            endpoint=ServerEndpointConfig(name="mds1", host="10.0.0.1"),
            collect_hosts_fn=_collect,
            refresh_domain_fn=_refresh,
        )


@pytest.mark.spec("SCN-SESS-009-1")
async def test_user_context_attributes_dedicated_session_and_restores_outer_scope(tmp_path: Path) -> None:
    """SCN-SESS-009-1: `UserContext` applies attribution to dedicated sessions and isolates concurrent tasks."""
    server = _ScriptedServer()
    rig = _FakeTimeRig()
    amgmt = _build_amgmt(tmp_path, server, rig)
    cfg = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    client = ArodonataClient(cfg, api=amgmt)
    concurrent_seen: list[str | None] = []

    try:
        assert get_user_context() is None

        async def _sibling_task() -> None:
            ctx = get_user_context()
            concurrent_seen.append(ctx.username if ctx else None)

        with client.user_context(
            session_name="chg-42",
            session_description="firewall ticket #42",
            user_id="u-alice",
            username="alice",
        ):
            active_ctx = get_user_context()
            assert active_ctx is not None
            assert active_ctx.username == "alice"

            sibling = asyncio.create_task(_sibling_task())
            await sibling

            async with client.write_session("mds1", domain=None) as ws:
                assert ws.session_name == "chg-42"
                assert ws.user is not None
                assert ws.user.user_id == "u-alice"

        assert get_user_context() is None
        login_calls = [c for c in server.calls if c["command"] == "login"]
        assert len(login_calls) == 1
        assert login_calls[0]["payload"]["session-name"] == "chg-42"
        assert login_calls[0]["payload"]["session-description"] == "firewall ticket #42"
        assert concurrent_seen == ["alice"]  # copied task context sees binding; outer scope stayed None

        sibling_after = asyncio.create_task(_sibling_task())
        await sibling_after
        assert concurrent_seen[-1] is None
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-SESS-012-1")
@pytest.mark.asyncio
@pytest.mark.parametrize("tls_mode", ["pinned", "tofu"])
async def test_hostname_pinned_and_tofu_fingerprints_enforced_across_ip_pinning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tls_mode: str,
) -> None:
    """SCN-SESS-012-1: Hostname-pinned and TOFU-learned fingerprints are enforced when connecting via resolved IP."""
    from arodonata.adapters.checkpoint import target_resolver
    from arodonata.adapters.checkpoint.tls import compute_der_fingerprint
    from arodonata.core.errors import CertificateMismatchError

    rig = _FakeTimeRig()
    server = _ScriptedServer()
    expected_der = b"expected-mgmt-example-com-cert"
    rogue_der = b"rogue-mitm-cert-bytes"
    expected_fp = compute_der_fingerprint(expected_der)
    rogue_fp = compute_der_fingerprint(rogue_der)

    async def _fake_resolve(host: str) -> set[str]:
        if host == "mgmt.example.com":
            return {"10.0.0.50"}
        return set()

    monkeypatch.setattr(target_resolver, "_resolve_hostname_ips", _fake_resolve)

    known_hosts = tmp_path / "tls_known_hosts.json"
    if tls_mode == "pinned":
        policy = TrustPolicy(
            mode="pinned",
            known_hosts_path=known_hosts,
            pinned_fingerprints=f"mgmt.example.com:443={expected_fp},other.example.com:443={rogue_fp}",
        )
    else:
        policy = TrustPolicy(
            mode="tofu",
            known_hosts_path=known_hosts,
        )
        # Pre-learn mgmt.example.com:443 via TOFU; 10.0.0.50:443 is unseen.
        assert policy.verify_der("mgmt.example.com", 443, expected_der) == expected_fp

    presented_cert = {"der": expected_der}
    dialed_hosts: list[str] = []

    async def _recording_sender(**kwargs: Any) -> Any:
        dialed_hosts.append(kwargs["host"])
        return await server.sender(**kwargs)

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.50",
        api_key="static-secret-key",
        tls_trust=tls_mode,  # type: ignore[arg-type]
    )
    transport = ApiTransport(
        settings=cfg,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: presented_cert["der"],
        request_sender=_recording_sender,
    )
    client = AMgmtClient(
        settings=cfg,
        engine=None,
        transport=transport,
        trust_policy=policy,
        monotonic_fn=rig.monotonic,
        now_fn=rig.now,
        sleep_fn=rig.sleep,
    )
    await client.initialize()
    try:
        # 1. Matching cert on resolved canonical IP 10.0.0.50 succeeds and dials IP directly.
        res = await client.api_call("mds1", "show-domains", {}, sid="sid-1", server_ip="mgmt.example.com")
        assert res.success is True
        assert dialed_hosts and all(h == "10.0.0.50" for h in dialed_hosts)

        # 2. Mismatched cert (even if pinned under another host or unseen in TOFU) fails before HTTP write.
        client._transport.connection_pool.close_all()
        presented_cert["der"] = rogue_der
        calls_before = len(server.calls)

        with pytest.raises(CertificateMismatchError):
            await client.api_call("mds1", "show-domains", {}, sid="sid-1", server_ip="mgmt.example.com")
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client._login_coordinator._perform_gated_login(
                "mds1",
                None,
                auth=await client._login_coordinator.resolve_credentials("mds1", None),
                explicit_server_ip="mgmt.example.com",
            )
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client._login_coordinator.keepalive_sid("mds1", None, sid="sid-1", server_ip="mgmt.example.com")
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client._login_coordinator.logout_sid("mds1", "sid-1", server_ip="mgmt.example.com")
        assert len(server.calls) == calls_before
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-SESS-014-1")
@pytest.mark.asyncio
async def test_hostname_tls_pin_preserved_across_keepalive_sweep_logout_all_and_cached_calls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-014-1: Cached/dedicated session lifecycle preserves tls_identity_host for keepalive, logout_all, and cached calls."""
    from arodonata.adapters.checkpoint import target_resolver
    from arodonata.adapters.checkpoint.tls import compute_der_fingerprint
    from arodonata.core.errors import CertificateMismatchError

    rig = _FakeTimeRig()
    server = _ScriptedServer()
    expected_der = b"expected-mgmt-cert"
    rogue_der = b"rogue-other-pinned-cert"
    expected_fp = compute_der_fingerprint(expected_der)
    rogue_fp = compute_der_fingerprint(rogue_der)

    async def _fake_resolve(host: str) -> set[str]:
        if host == "mgmt.example.com":
            return {"10.0.0.50"}
        return set()

    monkeypatch.setattr(target_resolver, "_resolve_hostname_ips", _fake_resolve)

    # Pin mgmt.example.com to expected_fp and other.example.com to rogue_fp (10.0.0.50 is not directly pinned).
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "tls_known_hosts.json",
        pinned_fingerprints=f"mgmt.example.com:443={expected_fp},other.example.com:443={rogue_fp}",
    )
    presented = {"der": expected_der}

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="mgmt.example.com",
        api_key="static-secret-key",
        tls_trust="pinned",
    )
    transport = ApiTransport(
        settings=cfg,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: presented["der"],
        request_sender=server.sender,
    )
    client = AMgmtClient(
        settings=cfg,
        engine=None,
        transport=transport,
        trust_policy=policy,
        monotonic_fn=rig.monotonic,
        now_fn=lambda: rig.now().replace(tzinfo=None),
        sleep_fn=rig.sleep,
    )
    await client.initialize()
    try:
        # 1. Login via hostname server_ip -> SIDCacheEntry retains tls_identity_host="mgmt.example.com"
        ro_sid, ro_ip = await client.login_coordinator.get_readonly_session(
            "mds1",
            "Corp",
            server_ip="mgmt.example.com",
        )
        assert ro_ip == "10.0.0.50"
        cached = await client.cache.get_sid(
            "mds1",
            "Corp",
            auth_identity=(await client.login_coordinator.resolve_credentials("mds1", "Corp")).identity_key,
        )
        assert cached is not None and cached.tls_identity_host == "mgmt.example.com"

        # 2. Dedicated session also retains tls_identity_host for logout_all
        ded_sid, ded_ip = await client.create_dedicated_session("mds1", "Corp")
        assert ded_ip == "mgmt.example.com" or ded_ip == "10.0.0.50"
        ded_host_sid, ded_host_ip, _ = await client.login_coordinator.create_dedicated_session(
            "mds1",
            None,
            server_ip="mgmt.example.com",
        )
        assert ded_host_ip == "10.0.0.50"

        # 3. Switch presented cert to rogue_der (trusted only for other.example.com):
        #    non-system cached api_call, sweep_keepalives(), and logout_all() MUST reject before sending X-chkp-sid!
        client.connection_pool.close_all()
        presented["der"] = rogue_der
        calls_before = len(server.calls)

        with pytest.raises(CertificateMismatchError):
            await client.api_call("mds1", "show-hosts", {}, domain="Corp")
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client.login_coordinator.sweep_keepalives("mds1")
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client.login_coordinator.logout_sid("mds1", ded_host_sid, server_ip="10.0.0.50")
        assert len(server.calls) == calls_before

        with pytest.raises(CertificateMismatchError):
            await client.login_coordinator.logout_all(include_cached_readonly=True)
        assert len(server.calls) == calls_before

        assert ro_sid
        assert ded_sid
    finally:
        presented["der"] = expected_der
        await client.close(logout=False)


@pytest.mark.spec("SCN-SESS-020-1")
async def test_hardened_active_mds_ip_resolution_across_r80_to_r82_shapes() -> None:
    """SCN-SESS-020-1: show-domains and show-mdss resolve active_mds_ip across all R80.40-R82 shapes."""
    from arodonata.core.models.common import ApiCallResult
    from arodonata.core.models.domains import parse_domain_entry
    from arodonata.core.services._domain_discovery import discover_mds_domains

    mdss_levels: list[str] = []

    async def _exec(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
        if cmd == "show-domains":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        # 1. Dict with name only (no ipv4-address) + log server listed before mgmt server
                        {
                            "uid": "d-1",
                            "name": "APAC-01",
                            "servers": [
                                {"type": "log server", "ip-address": "10.198.33.200", "active": True},
                                {
                                    "type": "management server",
                                    "ip-address": "10.198.33.141",
                                    "active": True,
                                    "multi-domain-server": {"name": "MDS-PRIMARY", "uid": "uid-mds-1"},
                                },
                            ],
                        },
                        # 2. Dict with uid only (no name or IP)
                        {
                            "uid": "d-2",
                            "name": "APAC-02",
                            "servers": [
                                {
                                    "ipv4-address": "10.198.33.142",
                                    "active": True,
                                    "multi-domain-server": {"uid": "uid-mds-2"},
                                }
                            ],
                        },
                        # 3. String IP literal directly (no lookup needed)
                        {
                            "uid": "d-3",
                            "name": "EMEA-01",
                            "servers": [
                                {
                                    "ipv4-address": "10.198.33.143",
                                    "active": True,
                                    "multi-domain-server": "10.198.33.12",
                                }
                            ],
                        },
                        # 4. Dict-shaped servers + omitted multi-domain-server resolved via show-mdss domains[]
                        {
                            "uid": "d-4",
                            "name": "AMER-01",
                            "servers": {
                                "domain-management-server": [
                                    {"ipv4-address": "10.198.33.144", "active": True},
                                ],
                                "domain-log-server": [],
                            },
                        },
                        # 5. Case-insensitive MDS name string + flat multi-domain-server-ip fallback
                        {
                            "uid": "d-5",
                            "name": "AMER-02",
                            "servers": [
                                {
                                    "ipv4-address": "10.198.33.145",
                                    "active": False,
                                    "multi-domain-server": "mds-primary",
                                }
                            ],
                        },
                    ]
                },
            )
        if cmd == "show-mdss":
            lvl = str(payload.get("details-level") or "")
            mdss_levels.append(lvl)
            if lvl == "full":
                return ApiCallResult(
                    success=False, status_code=403, error_code="err_forbidden", error_message="forbidden"
                )
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {
                            "uid": "uid-mds-1",
                            "name": "MDS-PRIMARY",
                            "ip-address": "10.198.33.10",
                            "domains": [{"uid": "d-4", "name": "AMER-01"}],
                        },
                        {
                            "uid": "uid-mds-2",
                            "name": "MDS-SECONDARY",
                            "ipv4-address": "10.198.33.11",
                            "domains": [],
                        },
                    ]
                },
            )
        return ApiCallResult(success=False)

    disc = await discover_mds_domains("DEFRNRAPFWMGMT1", _exec, existing_domains=[], default_host="10.198.33.99")
    assert mdss_levels == ["full", "standard"]
    by_name = {d.name: d for d in disc.domains}
    assert by_name["APAC-01"].active_ip == "10.198.33.141"
    assert by_name["APAC-01"].active_mds_ip == "10.198.33.10"
    assert by_name["APAC-02"].active_ip == "10.198.33.142"
    assert by_name["APAC-02"].active_mds_ip == "10.198.33.11"
    assert by_name["EMEA-01"].active_ip == "10.198.33.143"
    assert by_name["EMEA-01"].active_mds_ip == "10.198.33.12"
    assert by_name["AMER-01"].active_ip == "10.198.33.144"
    assert by_name["AMER-01"].active_mds_ip == "10.198.33.10"
    assert by_name["AMER-02"].active_ip == "10.198.33.145"
    assert by_name["AMER-02"].active_mds_ip == "10.198.33.10"

    # Without default_host and without MDS metadata, active_mds_ip stays None (never falls back to active_ip)
    unresolved = parse_domain_entry(
        "mds1",
        {"uid": "u-x", "name": "NoMds", "servers": [{"ipv4-address": "10.1.2.3", "active": True}]},
        default_host=None,
    )
    assert unresolved.active_ip == "10.1.2.3"
    assert unresolved.active_mds_ip is None


@pytest.mark.spec("SCN-SESS-020-2", "SCN-SESS-020-3")
async def test_unresolved_mds_ip_falls_back_to_endpoint_host_and_preserves_per_mds_cap(
    tmp_path: Path,
) -> None:
    """SCN-SESS-020-2/3: Unresolved MDS IP (and legacy poisoned cache rows) group under endpoint.host; multi-MDS stays parallel."""
    from arodonata.adapters.storage import SqlCacheAdapter
    from arodonata.core.models.common import ApiCallResult
    from arodonata.core.models.domains import parse_domain_entry, resolve_domain_mds_host
    from arodonata.core.services import DomainService, DomainSyncCoordinator

    db = DatabaseManager(engine=None)
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(
        mgmt_name="DEFRNRAPFWMGMT1",
        mgmt_ip="10.198.33.10",
        api_key="k",
        concurrent_limit=4,  # default domain_sync_concurrency == 2
    )

    class _FakeApi:
        async def api_call(self, _m: str, cmd: str, _p: Any = None, **kw: Any) -> ApiCallResult:
            if cmd == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": f"s-{kw.get('domain')}"})
            if cmd == "show-session":
                return ApiCallResult(success=True, data={"locks": 0, "changes": 0})
            return ApiCallResult(success=True, data={})

    api = _FakeApi()
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
    domain_service.tracker.mark_refreshed("DEFRNRAPFWMGMT1")

    # 1. Seed 9 domains: mix of newly parsed (unresolved -> default_host) and legacy poisoned rows (active_mds_ip == active_ip)
    seeded: list[DomainInfo] = []
    for idx in range(1, 10):
        cma_ip = f"10.198.33.{140 + idx}"
        if idx <= 5:
            dom = parse_domain_entry(
                "DEFRNRAPFWMGMT1",
                {
                    "uid": f"d-{idx}",
                    "name": f"DOM-{idx:02d}",
                    "servers": [{"ipv4-address": cma_ip, "active": True, "multi-domain-server": {"name": "UNKNOWN"}}],
                },
                default_host="10.198.33.10",
            )
            assert dom.active_ip == cma_ip
            assert dom.active_mds_ip == "10.198.33.10"
        else:
            # Simulate legacy poisoned cache row persisted before upgrade
            dom = DomainInfo(
                mgmt_name="DEFRNRAPFWMGMT1",
                uid=f"d-{idx}",
                name=f"DOM-{idx:02d}",
                active_ip=cma_ip,
                active_mds_ip=cma_ip,
                servers=[{"ipv4-address": cma_ip, "active": True, "multi-domain-server": {"name": "DEFRNRAPFWMGMT1"}}],
            )
            assert resolve_domain_mds_host(dom, "10.198.33.10") == "10.198.33.10"
        seeded.append(dom)
    await cache.upsert_domains(seeded)

    # Verify LoginCoordinator also resolves all 9 domains to mds_ip == 10.198.33.10 (RateLimiter / LoginGate grouping)
    rig = _FakeTimeRig()
    amgmt = AMgmtClient(
        settings=settings,
        db_manager=db,
        cache=cache,
        lock_port=lock_port,
        trust_policy=TrustPolicy(mode="tofu", known_hosts_path=tmp_path / "known-mds.json"),
        monotonic_fn=rig.monotonic,
        now_fn=rig.now,
        sleep_fn=rig.sleep,
    )
    for dom in seeded:
        pinned = await amgmt.login_coordinator.resolve_pinned_target("DEFRNRAPFWMGMT1", dom.name)
        assert pinned.target_ip == dom.active_ip
        assert pinned.mds_ip == "10.198.33.10"

    # Verify DomainSyncCoordinator caps concurrency strictly at 2 across all 9 domains (NEVER 9!)
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,  # type: ignore[arg-type]
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    active_now = 0
    max_active = 0

    async def _handler(_probe: Any, _emit: Any) -> int:
        nonlocal active_now, max_active
        active_now += 1
        max_active = max(max_active, active_now)
        await asyncio.sleep(0.02)
        active_now -= 1
        return 1

    outcome = await coord.ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name="DEFRNRAPFWMGMT1",
        mode="force",
    )
    assert len(outcome.refreshed_domains) == 9
    assert max_active == 2

    # 2. SCN-SESS-020-3: Distinct resolved MDS member IPs retain parallel per-MDS-member concurrency
    multi_domains = [
        DomainInfo(
            mgmt_name="DEFRNRAPFWMGMT1", uid="m1-a", name="M1-A", active_ip="10.1.1.1", active_mds_ip="10.10.0.1"
        ),
        DomainInfo(
            mgmt_name="DEFRNRAPFWMGMT1", uid="m1-b", name="M1-B", active_ip="10.1.1.2", active_mds_ip="10.10.0.1"
        ),
        DomainInfo(
            mgmt_name="DEFRNRAPFWMGMT1", uid="m2-a", name="M2-A", active_ip="10.1.2.1", active_mds_ip="10.10.0.2"
        ),
        DomainInfo(
            mgmt_name="DEFRNRAPFWMGMT1", uid="m2-b", name="M2-B", active_ip="10.1.2.2", active_mds_ip="10.10.0.2"
        ),
    ]
    await cache.upsert_domains(multi_domains)
    for dom in multi_domains:
        pinned = await amgmt.login_coordinator.resolve_pinned_target("DEFRNRAPFWMGMT1", dom.name)
        assert pinned.mds_ip == dom.active_mds_ip

    per_mds_active: dict[str, int] = {"10.10.0.1": 0, "10.10.0.2": 0}
    per_mds_max: dict[str, int] = {"10.10.0.1": 0, "10.10.0.2": 0}
    global_active = 0
    global_max = 0

    async def _multi_handler(probe: Any, _emit: Any) -> int:
        nonlocal global_active, global_max
        mk = probe.domain.active_mds_ip
        per_mds_active[mk] += 1
        global_active += 1
        per_mds_max[mk] = max(per_mds_max[mk], per_mds_active[mk])
        global_max = max(global_max, global_active)
        await asyncio.sleep(0.03)
        per_mds_active[mk] -= 1
        global_active -= 1
        return 1

    multi_out = await coord.ensure(
        scope="objects",
        item_types=["host"],
        handler=_multi_handler,
        mgmt_name="DEFRNRAPFWMGMT1",
        domains=["M1-A", "M1-B", "M2-A", "M2-B"],
        mode="force",
    )
    assert len(multi_out.refreshed_domains) == 4
    assert per_mds_max["10.10.0.1"] <= 2
    assert per_mds_max["10.10.0.2"] <= 2
    assert global_max >= 3

    await amgmt.close(logout=False)
    await db.close()


@pytest.mark.spec("SCN-SESS-020-1")
@pytest.mark.asyncio
async def test_global_domain_resolves_mds_ip_from_show_mdss_domains_back_mapping() -> None:
    """Global domain inherits `mds_ip_by_domain` from `show-mdss` `domains[]` when `show-global-domain` lacks inline MDS IP."""
    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
    from arodonata.core.models.common import ApiCallResult
    from arodonata.core.services.domain_service import DomainService

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")

    class _GlobalBackMapApi:
        async def api_call(
            self,
            _mgmt: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **_kw: Any,
        ) -> ApiCallResult:
            if command == "show-domains":
                return ApiCallResult(
                    success=True,
                    data={
                        "total": 2,
                        "objects": [
                            {
                                "uid": "dom-a",
                                "name": "DomA",
                                "type": "domain",
                                "servers": [{"ipv4-address": "10.0.1.11", "active": True}],
                            },
                            {
                                "uid": "dom-b",
                                "name": "DomB",
                                "type": "domain",
                                "servers": [{"ipv4-address": "10.0.1.12", "active": True}],
                            },
                        ],
                    },
                )
            if command == "show-mdss":
                return ApiCallResult(
                    success=True,
                    data={
                        "objects": [
                            {
                                "uid": "mds-u-2",
                                "name": "mds-secondary",
                                "ipv4-address": "10.0.0.2",
                                "domains": [
                                    {"name": "Global", "uid": "dom-global"},
                                    {"name": "DomA", "uid": "dom-a"},
                                ],
                            }
                        ]
                    },
                )
            if command == "show-global-domain":
                return ApiCallResult(
                    success=True,
                    data={"uid": "dom-global", "name": "Global", "type": "global-domain", "servers": []},
                )
            return ApiCallResult(
                success=False,
                error_code="err_unexpected",
                error_message=f"unexpected {command} {payload}",
            )

    ds = DomainService(settings=settings, api=_GlobalBackMapApi(), cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
    domains = await ds.get_domains("mds1", cache_mode="force", include_global=True)
    by_name = {d.name: d for d in domains}
    assert by_name["DomA"].active_mds_ip == "10.0.0.2"
    assert by_name["Global"].active_mds_ip == "10.0.0.2"
    assert by_name["DomB"].active_mds_ip == "10.0.0.1"
    await db.close()


@pytest.mark.spec("SCN-SESS-020-2")
def test_preserve_cached_cma_fields_and_mcp_serialize_heal_legacy_poisoned_mds_ip() -> None:
    """`_preserve_cached_cma_fields` and MCP `_serialize_domain` discard poisoned `active_mds_ip == active_ip`."""
    from arodonata.core.services._domain_discovery import _preserve_cached_cma_fields
    from arodonata.mcp.tools._common import _serialize_domain

    # 1. Legacy poisoned cached row (servers present without inline MDS IP) heals to default_host on standard refresh
    poisoned_with_servers = DomainInfo(
        mgmt_name="mds1",
        uid="dom-1",
        name="APAC-01",
        active_ip="10.198.33.141",
        active_mds_ip="10.198.33.141",
        servers=[{"ipv4-address": "10.198.33.141", "active": True}],
    )
    standard_dom = DomainInfo(
        mgmt_name="mds1",
        uid="dom-1",
        name="APAC-01",
        active_ip="10.198.33.10",
        active_mds_ip="10.198.33.10",
        servers=[],
    )
    healed = _preserve_cached_cma_fields(standard_dom, poisoned_with_servers, default_host="10.198.33.10")
    assert healed.active_ip == "10.198.33.141"
    assert healed.active_mds_ip == "10.198.33.10"

    # 2. Server-less legacy poisoned cached row also heals to default_host
    poisoned_serverless = DomainInfo(
        mgmt_name="mds1",
        uid="dom-2",
        name="APAC-02",
        active_ip="10.198.33.142",
        active_mds_ip="10.198.33.142",
        servers=[],
    )
    healed_serverless = _preserve_cached_cma_fields(standard_dom, poisoned_serverless, default_host="10.198.33.10")
    assert healed_serverless.active_ip == "10.198.33.142"
    assert healed_serverless.active_mds_ip == "10.198.33.10"

    # 3. Legitimate cached secondary MDS IP is preserved on standard refresh; fresh direct MDS IP wins when prefer_new_mds=True
    legit_cached = DomainInfo(
        mgmt_name="mds1",
        uid="dom-3",
        name="EMEA-01",
        active_ip="10.198.33.143",
        active_mds_ip="10.10.0.2",
        servers=[{"ipv4-address": "10.198.33.143", "active": True}],
    )
    preserved = _preserve_cached_cma_fields(standard_dom, legit_cached, default_host="10.198.33.10")
    assert preserved.active_mds_ip == "10.10.0.2"

    fresh_dom = DomainInfo(
        mgmt_name="mds1",
        uid="dom-3",
        name="EMEA-01",
        active_ip="10.198.33.10",
        active_mds_ip="10.10.0.3",
        servers=[],
    )
    preferred = _preserve_cached_cma_fields(fresh_dom, legit_cached, default_host="10.198.33.10", prefer_new_mds=True)
    assert preferred.active_mds_ip == "10.10.0.3"

    # 4. MCP _serialize_domain normalizes poisoned cached active_mds_ip when default_host is provided
    mcp_healed = _serialize_domain(poisoned_with_servers, details_level="standard", default_host="10.198.33.10")
    assert mcp_healed["active_ip"] == "10.198.33.141"
    assert mcp_healed["active_mds_ip"] == "10.198.33.10"

    mcp_legit = _serialize_domain(legit_cached, details_level="standard", default_host="10.198.33.10")
    assert mcp_legit["active_mds_ip"] == "10.10.0.2"
