"""Tests for PeerAddressPolicy, PeerAddressBlockedError, SNI preservation, and top-level re-exports."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import ssl
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import arodonata
from arodonata import (
    ARODONATA_TABLE_NAMES,
    AMgmtClient,
    ArodonataClient,
    ArodonataSettings,
    ConfigurationError,
    PeerAddressBlockedError,
    PeerAddressPolicy,
    PeerIpValidator,
    ServerIdentityError,
    TaskWaiter,
    TransportError,
    TrustPolicy,
    TrustStore,
    extract_task_ids,
)
from arodonata.adapters.checkpoint import (
    ApiTransport,
    FingerprintTCPConnector,
    PooledSocketEntry,
    RawHttpResponse,
    VerifiedConnectionPool,
    compute_der_fingerprint,
)
from arodonata.adapters.checkpoint.peer_policy import normalize_peer_ip
from arodonata.client import PeerAddressPolicy as ClientPeerAddressPolicy
from arodonata.client import TrustPolicy as ClientTrustPolicy


def _make_self_signed_tls(tmp_path: Path, cn: str = "mds.corp.local") -> tuple[Path, Path, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(cn),
            x509.DNSName("alt.corp.local"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=5))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = tmp_path / f"{cn}.crt"
    key_pem = tmp_path / f"{cn}.key"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return cert_pem, key_pem, compute_der_fingerprint(der)


@pytest.mark.spec("SCN-CLIENT-026-1")
def test_top_level_downstream_reexports_and_backward_compatibility() -> None:
    expected = {
        "ARODONATA_TABLE_NAMES",
        "TaskWaiter",
        "extract_task_ids",
        "TrustPolicy",
        "TrustStore",
        "PeerAddressPolicy",
        "PeerIpValidator",
        "PeerAddressBlockedError",
    }
    assert expected.issubset(set(arodonata.__all__))
    assert isinstance(ARODONATA_TABLE_NAMES, frozenset)
    assert "arodonata_domains" in ARODONATA_TABLE_NAMES
    assert extract_task_ids({"task-id": "t-1"}) == ["t-1"]
    assert TrustPolicy is ClientTrustPolicy
    assert PeerAddressPolicy is ClientPeerAddressPolicy
    assert issubclass(PeerAddressBlockedError, ServerIdentityError)
    assert TaskWaiter is not None
    assert TrustStore is not None
    assert PeerIpValidator is not None


@pytest.mark.spec("SCN-TRANS-016-1")
def test_peer_address_policy_construction_normalization_immutability_and_hashability() -> None:
    # Invalid pinned_ips inputs fail closed with ConfigurationError
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(peer_ip_validator="not-callable")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips=["127.0.0.1"])  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips={"": ["10.0.0.1"]})
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips={"mds.local": "10.0.0.1"})  # type: ignore[dict-item]
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips={"mds.local": []})
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips={"mds.local": ["not-an-ip"]})
    with pytest.raises(ConfigurationError):
        PeerAddressPolicy(pinned_ips={"mds.local": ["2130706433"]})

    # IPv4-mapped IPv6 and scoped IPv6 normalize cleanly at construction & validation
    policy = PeerAddressPolicy(
        pinned_ips={
            "MDS.Corp.Local.": ["::ffff:10.20.30.40", "10.20.30.40", "fe80::1%eth0"],
        },
        require_pinned_hostnames=True,
    )
    assert policy.pinned_ips["mds.corp.local"] == ("10.20.30.40", "fe80::1")
    assert normalize_peer_ip("::ffff:127.0.0.1") == "127.0.0.1"
    assert normalize_peer_ip("[fe80::1%en0]") == "fe80::1"

    # Deep immutability & hashability
    with pytest.raises(AttributeError):
        policy.require_pinned_hostnames = False  # type: ignore[misc]
    with pytest.raises(TypeError):
        policy.pinned_ips["mds.corp.local"] = ("1.2.3.4",)  # type: ignore[index]
    policy_dup = PeerAddressPolicy(
        pinned_ips={"mds.corp.local": ["10.20.30.40", "fe80::1"]},
        require_pinned_hostnames=True,
    )
    assert policy == policy_dup
    assert hash(policy) == hash(policy_dup)
    assert {policy: "ok"}[policy_dup] == "ok"


@pytest.mark.spec("SCN-TRANS-016-1")
def test_peer_address_policy_validator_fail_closed_ipv4_mapped_and_cancelled_error() -> None:
    seen: list[tuple[str, str, int]] = []

    def _block_loopback_and_link_local(ip: str, host: str, port: int) -> bool:
        seen.append((ip, host, port))
        addr = ipaddress.ip_address(ip)
        return not (addr.is_loopback or addr.is_link_local)

    policy = PeerAddressPolicy(peer_ip_validator=_block_loopback_and_link_local)
    assert policy.validate_peer_ip("10.1.2.3", host="mds.local", port=443) == "10.1.2.3"
    assert seen[-1] == ("10.1.2.3", "mds.local", 443)

    # IPv4-mapped loopback & scoped link-local are unwrapped before validator runs
    with pytest.raises(PeerAddressBlockedError) as exc_info:
        policy.validate_peer_ip("::ffff:127.0.0.1", host="mds.local", port=443)
    assert exc_info.value.peer_ip == "127.0.0.1"
    assert seen[-1] == ("127.0.0.1", "mds.local", 443)

    with pytest.raises(PeerAddressBlockedError):
        policy.validate_peer_ip("fe80::1%eth0", host="mds.local", port=443)
    assert seen[-1] == ("fe80::1", "mds.local", 443)

    # Custom exception is wrapped into PeerAddressBlockedError with __cause__ & SID redaction
    class CustomSSRFError(RuntimeError):
        pass

    def _raise_custom(ip: str, host: str, port: int) -> None:
        raise CustomSSRFError("Blocked sid=SUPER_SECRET_SID_VALUE")

    wrap_policy = PeerAddressPolicy(peer_ip_validator=_raise_custom)
    with pytest.raises(PeerAddressBlockedError) as wrapped:
        wrap_policy.validate_peer_ip("169.254.169.254", host="mds.local", port=443)
    assert isinstance(wrapped.value.__cause__, CustomSSRFError)
    assert "SUPER_SECRET_SID_VALUE" not in str(wrapped.value)
    assert "CustomSSRFError" in str(wrapped.value)

    # asyncio.CancelledError propagates unmodified
    def _raise_cancel(ip: str, host: str, port: int) -> None:
        raise asyncio.CancelledError()

    cancel_policy = PeerAddressPolicy(peer_ip_validator=_raise_cancel)
    with pytest.raises(asyncio.CancelledError):
        cancel_policy.validate_peer_ip("10.1.2.3", host="mds.local", port=443)

    # Non-boolean falsy or unexpected non-True/non-None return values fail closed
    for bad_return in (0, "", [], "allow"):
        bad_policy = PeerAddressPolicy(peer_ip_validator=lambda _ip, _h, _p, rv=bad_return: rv)  # type: ignore[misc]
        with pytest.raises(PeerAddressBlockedError):
            bad_policy.validate_peer_ip("10.1.2.3", host="mds.local", port=443)
    none_policy = PeerAddressPolicy(peer_ip_validator=lambda _ip, _h, _p: None)
    assert none_policy.validate_peer_ip("10.1.2.3", host="mds.local", port=443) == "10.1.2.3"

    # require_pinned_ips blocks unpinned IP literals even without a peer_ip_validator
    strict_ip_policy = PeerAddressPolicy(
        pinned_ips={"mds.local": ["10.20.30.40"]},
        require_pinned_hostnames=True,
        require_pinned_ips=True,
    )
    assert strict_ip_policy.validate_peer_ip("10.20.30.40", host="10.20.30.40", port=443) == "10.20.30.40"
    with pytest.raises(PeerAddressBlockedError):
        strict_ip_policy.validate_peer_ip("169.254.169.254", host="169.254.169.254", port=443)


@pytest.mark.spec("SCN-TRANS-016-5", "SCN-CLIENT-026-2", "SCN-CLIENT-026-3")
async def test_policy_wiring_inheritance_and_conflict_detection() -> None:
    policy_a = PeerAddressPolicy(pinned_ips={"a.local": ["10.0.0.1"]}, require_pinned_hostnames=True)
    policy_b = PeerAddressPolicy(pinned_ips={"b.local": ["10.0.0.2"]}, require_pinned_hostnames=True)

    settings = ArodonataSettings(
        mgmt_names=["mds"],
        mgmt_servers=["a.local"],
        api_keys=["key"],
        tls_trust="lab-memory",
    )

    # Inherited from TrustPolicy into ArodonataClient -> AMgmtClient -> ApiTransport
    tp_a = TrustPolicy(mode="lab-memory", lab_env="1", peer_address_policy=policy_a)
    client_inherited = ArodonataClient(settings=settings, trust_policy=tp_a)
    assert client_inherited.amgmt is not None
    assert client_inherited.amgmt._transport.peer_address_policy == policy_a
    await client_inherited.close()

    # Passed directly to ArodonataClient propagates to TrustPolicy & ApiTransport
    tp_plain = TrustPolicy(mode="lab-memory", lab_env="1")
    client_direct = ArodonataClient(settings=settings, trust_policy=tp_plain, peer_address_policy=policy_a)
    assert client_direct.amgmt is not None
    assert client_direct.amgmt._transport.peer_address_policy == policy_a
    await client_direct.close()

    # Identical policies across TrustPolicy and client succeed
    client_same = ArodonataClient(settings=settings, trust_policy=tp_a, peer_address_policy=policy_a)
    await client_same.close()

    # Conflicting policies fail closed with ConfigurationError
    with pytest.raises(ConfigurationError):
        ApiTransport(settings=settings, trust_policy=tp_a, peer_address_policy=policy_b)
    with pytest.raises(ConfigurationError):
        AMgmtClient(settings=settings, trust_policy=tp_a, peer_address_policy=policy_b)
    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, trust_policy=tp_a, peer_address_policy=policy_b)

    # Explicit transport with differing policy also fails closed
    tr_a = ApiTransport(settings=settings, trust_policy=tp_a)
    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, transport=tr_a, peer_address_policy=policy_b)

    # Explicit transport with matching policy succeeds
    client_matching_tr = ArodonataClient(settings=settings, transport=tr_a, peer_address_policy=policy_a)
    assert client_matching_tr.amgmt is not None
    assert client_matching_tr.amgmt.peer_address_policy == policy_a
    await client_matching_tr.close()
    await tr_a.close()

    # Injected transport with NO policy must fail closed when client/AMgmtClient/TrustPolicy carries a policy
    tr_plain = ApiTransport(settings=settings, trust_policy=tp_plain)
    with pytest.raises(ConfigurationError):
        AMgmtClient(settings=settings, transport=tr_plain, peer_address_policy=policy_a)
    with pytest.raises(ConfigurationError):
        AMgmtClient(settings=settings, transport=tr_plain, trust_policy=tp_a)
    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, transport=tr_plain, peer_address_policy=policy_a)
    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, transport=tr_plain, trust_policy=tp_a)
    await tr_plain.close()

    # Injected custom api= without matching policy must also fail closed when peer_address_policy is requested
    from arodonata.testing import FileReplayApiMock

    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, api=FileReplayApiMock(), peer_address_policy=policy_a)
    with pytest.raises(ConfigurationError):
        ArodonataClient(settings=settings, api=FileReplayApiMock(), trust_policy=tp_a)

    # Injected AMgmtClient carrying the matching policy succeeds
    amgmt_a = AMgmtClient(settings=settings, trust_policy=tp_a)
    client_matching_api = ArodonataClient(settings=settings, api=amgmt_a, peer_address_policy=policy_a)
    assert client_matching_api.amgmt is amgmt_a
    await client_matching_api.close()
    await amgmt_a.close()


@pytest.mark.spec("SCN-TRANS-016-2", "SCN-TRANS-016-4")
async def test_real_tls_pinned_ips_sni_preservation_pool_isolation_and_redirects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cert_pem, key_pem, fp = _make_self_signed_tls(tmp_path, cn="mds.corp.local")
    seen_sni: list[str | None] = []
    request_count = 0

    def _on_sni(_ssl_sock: Any, server_name: str | None, _ctx: Any) -> None:
        seen_sni.append(server_name)

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
    ssl_ctx.sni_callback = _on_sni

    async def _handler(request: web.Request) -> web.Response:
        nonlocal request_count
        request_count += 1
        cmd = request.match_info["cmd"]
        if cmd == "show-redirect":
            return web.Response(status=302, headers={"Location": "https://evil.invalid/steal"}, text="redirect")
        return web.json_response({"command": cmd, "count": request_count})

    app = web.Application()
    app.router.add_post("/web_api/{cmd}", _handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    port = int(sockets[0].getsockname()[1])

    # Fail test if live system DNS getaddrinfo is ever invoked for pinned hostnames
    loop = asyncio.get_running_loop()

    async def _forbid_dns(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("System DNS getaddrinfo must not be called for pinned hostnames")

    monkeypatch.setattr(loop, "getaddrinfo", _forbid_dns)

    allow_connections = True

    def _dynamic_validator(peer_ip: str, host: str, p: int) -> bool:
        _ = (peer_ip, host, p)
        return allow_connections

    policy = PeerAddressPolicy(
        pinned_ips={
            "mds.corp.local": ["127.0.0.1"],
            "alt.corp.local": ["127.0.0.1"],
        },
        peer_ip_validator=_dynamic_validator,
        require_pinned_hostnames=True,
    )
    trust = TrustPolicy(
        mode="pinned",
        pinned_fingerprints={f"mds.corp.local:{port}": fp, f"alt.corp.local:{port}": fp},
        peer_address_policy=policy,
    )
    transport = ApiTransport(trust_policy=trust)

    try:
        # 1. Connect via pinned IP with tls_identity_host="mds.corp.local" -> preserves SNI & pools
        r1 = await transport.execute("127.0.0.1", "show-domains", {}, port=port, tls_identity_host="mds.corp.local")
        assert r1.success
        assert seen_sni == ["mds.corp.local"]
        assert transport.connection_pool.pooled_count("127.0.0.1", port, tls_sni_host="mds.corp.local") == 1

        # 2. Second call for same SNI reuses pooled socket (no new TLS handshake / SNI)
        r2 = await transport.execute("127.0.0.1", "show-domains", {}, port=port, tls_identity_host="mds.corp.local")
        assert r2.success
        assert seen_sni == ["mds.corp.local"]
        assert transport.connection_pool.reuse_count == 1

        # 3. Call for different pinned hostname on SAME IP opens a separate SNI socket (never reuses mds.corp.local socket)
        r3 = await transport.execute("127.0.0.1", "show-domains", {}, port=port, tls_identity_host="alt.corp.local")
        assert r3.success
        assert seen_sni == ["mds.corp.local", "alt.corp.local"]
        assert transport.connection_pool.pooled_count("127.0.0.1", port, tls_sni_host="alt.corp.local") == 1

        # 4. Direct call by hostname uses _resolve_host pinned_ips without DNS and sends SNI
        r4 = await transport.execute("mds.corp.local", "show-domains", {}, port=port)
        assert r4.success
        assert seen_sni[-1] == "mds.corp.local"

        # 5. Unpinned hostname fails closed before DNS or socket open
        with pytest.raises(PeerAddressBlockedError):
            await transport.execute("unpinned.corp.local", "show-domains", {}, port=port)

        # 6. Dynamic policy revocation blocks reuse of already-pooled socket and closes it
        allow_connections = False
        with pytest.raises(PeerAddressBlockedError):
            await transport.execute("127.0.0.1", "show-domains", {}, port=port, tls_identity_host="mds.corp.local")
        assert transport.connection_pool.pooled_count("127.0.0.1", port, tls_sni_host="mds.corp.local") == 0

        # 7. Re-enable and verify 3xx redirect rejection stays intact
        allow_connections = True
        with pytest.raises(TransportError, match="redirect"):
            await transport.execute("127.0.0.1", "show-redirect", {}, port=port, tls_identity_host="mds.corp.local")

        # 8. Legacy transport without PeerAddressPolicy does NOT transmit hostname SNI on IP-targeted calls (EA-T1)
        seen_sni.clear()
        legacy_trust = TrustPolicy(
            mode="pinned",
            pinned_fingerprints={f"mds.corp.local:{port}": fp},
        )
        legacy_transport = ApiTransport(trust_policy=legacy_trust)
        try:
            r_legacy = await legacy_transport.execute(
                "127.0.0.1",
                "show-domains",
                {},
                port=port,
                tls_identity_host="mds.corp.local",
            )
            assert r_legacy.success
            assert seen_sni == [None]
        finally:
            await legacy_transport.close()
    finally:
        await transport.close()
        await runner.cleanup()


@pytest.mark.spec("SCN-TRANS-016-4")
async def test_connector_post_connect_missing_or_blocked_peername_closes_transport() -> None:
    class _FakeTransport:
        def __init__(self, peername: Any) -> None:
            self._peername = peername
            self.closed = False

        def get_extra_info(self, name: str, default: Any = None) -> Any:
            if name == "peername":
                return self._peername
            return default

        def close(self) -> None:
            self.closed = True

    policy = PeerAddressPolicy(peer_ip_validator=lambda ip, _h, _p: ip != "169.254.169.254")
    trust = TrustPolicy(mode="lab-memory", lab_env="1", peer_address_policy=policy)
    pool = VerifiedConnectionPool()
    connector = FingerprintTCPConnector(trust_policy=trust, connection_pool=pool)

    class _FakeReq:
        class _Url:
            raw_host = "10.0.0.1"

        url = _Url()
        host = "10.0.0.1"
        port = 443

    try:
        # Case 1: missing peername closes transport and fails closed
        fake_transp_missing = _FakeTransport(None)

        async def _super_missing(*_args: Any, **_kwargs: Any) -> tuple[Any, Any]:
            return fake_transp_missing, object()

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("aiohttp.TCPConnector._create_direct_connection", _super_missing)
            with pytest.raises(PeerAddressBlockedError):
                await connector._create_direct_connection(_FakeReq(), [], None)  # type: ignore[arg-type]
        assert fake_transp_missing.closed is True

        # Case 2: peername resolves to blocked IP -> closes transport before TLS cert check
        fake_transp_blocked = _FakeTransport(("169.254.169.254", 443))

        async def _super_blocked(*_args: Any, **_kwargs: Any) -> tuple[Any, Any]:
            return fake_transp_blocked, object()

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("aiohttp.TCPConnector._create_direct_connection", _super_blocked)
            with pytest.raises(PeerAddressBlockedError):
                await connector._create_direct_connection(_FakeReq(), [], None)  # type: ignore[arg-type]
        assert fake_transp_blocked.closed is True
    finally:
        await connector.close()


@pytest.mark.spec("SCN-TRANS-016-3")
async def test_dynamic_cma_poisoned_ip_from_show_domains_blocked_without_retries() -> None:
    """When MDS show-domains returns a poisoned CMA active_ip (169.254.169.254), LoginCoordinator blocks with 0 retries."""
    calls: list[tuple[str, str]] = []
    dummy_der = b"fake-der-cert-for-poisoned-cma-test"

    def _validator(peer_ip: str, host: str, port: int) -> bool:
        _ = (host, port)
        addr = ipaddress.ip_address(peer_ip)
        return not (addr.is_loopback or addr.is_link_local)

    policy = PeerAddressPolicy(
        pinned_ips={"mds.corp.local": ["10.20.30.40"]},
        peer_ip_validator=_validator,
        require_pinned_hostnames=True,
    )
    settings = ArodonataSettings(
        mgmt_names=["mds"],
        mgmt_servers=["mds.corp.local"],
        api_keys=["secret-key"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        persist_sid_cache=False,
        readonly_transport_retries=3,
    )
    trust = TrustPolicy(mode="lab-memory", lab_env="1", peer_address_policy=policy)

    async def _sender(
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
        _ = (port, url, headers, body, connect_timeout, read_timeout, reused_entry)
        calls.append((host, command))
        if command == "login":
            return RawHttpResponse(status=200, body=b'{"sid":"sid-mds-ok-001","uid":"sess-1"}'), None
        if command == "show-domains":
            payload = (
                b'{"objects":[{"uid":"dom-poison-1","name":"PoisonCMA","domain-type":"domain",'
                b'"servers":[{"name":"cma-1","ipv4-address":"169.254.169.254","active":true}]}]}'
            )
            return RawHttpResponse(status=200, body=payload), None
        if command == "logout":
            return RawHttpResponse(status=200, body=b'{"message":"OK"}'), None
        return RawHttpResponse(status=200, body=b'{"objects":[]}'), None

    transport = ApiTransport(
        settings=settings,
        trust_policy=trust,
        peer_cert_getter=lambda _h, _p: dummy_der,
        request_sender=_sender,
    )
    client = ArodonataClient(settings=settings, transport=transport, trust_policy=trust)
    async with client:
        # 1. Discover domains on pinned MDS (connects to 10.20.30.40, never DNS)
        domains = await client.get_domains("mds")
        assert any(d.name == "PoisonCMA" and d.active_ip == "169.254.169.254" for d in domains)
        before_calls = list(calls)

        # 2. Attempting any API call on PoisonCMA must fail closed with PeerAddressBlockedError & ZERO retries
        with pytest.raises(PeerAddressBlockedError) as exc_info:
            await client.api_call("mds", "show-hosts", {}, domain="PoisonCMA")
        assert exc_info.value.peer_ip == "169.254.169.254"
        assert calls == before_calls  # zero transport calls attempted to poisoned IP!


@pytest.mark.spec("SCN-TRANS-018-3")
async def test_pr152_followups_pooled_missing_peername_duck_trust_and_custom_sender_unpinned(tmp_path: Path) -> None:
    """SCN-TRANS-018-3: Missing pooled peername, duck-typed TrustPolicy, custom-sender unpinned hostnames, and None-allow validator."""
    from unittest.mock import MagicMock

    import aiohttp
    from aiohttp.client_proto import ResponseHandler
    from aiohttp.client_reqrep import ClientRequest
    from yarl import URL

    from arodonata.adapters.checkpoint.connection_pool import PooledSocketEntry, VerifiedConnectionPool
    from arodonata.adapters.checkpoint.connector import FingerprintTCPConnector

    # 1. PeerAddressPolicy.has_ip_checks & PeerIpValidator None-as-allow contract
    pol_pin_only = PeerAddressPolicy(pinned_ips={"mds.corp.local": ["10.20.30.40"]}, require_pinned_hostnames=True)
    assert pol_pin_only.has_ip_checks is False
    pol_validator = PeerAddressPolicy(peer_ip_validator=lambda _ip, _h, _p: None)
    assert pol_validator.has_ip_checks is True
    assert pol_validator.validate_peer_ip("10.20.30.40", host="10.20.30.40", port=443) == "10.20.30.40"
    pol_req_ips = PeerAddressPolicy(pinned_ips={"mds.corp.local": ["10.20.30.40"]}, require_pinned_ips=True)
    assert pol_req_ips.has_ip_checks is True

    # 2. Pooled socket missing peername fails closed even when URL host is an IP literal (no URL host fallback)
    loop = asyncio.get_running_loop()
    der = b"pooled-missing-peername-der"
    import hashlib

    digest = hashlib.sha256(der).hexdigest().upper()
    fp = ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    trust = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.20.30.40:443={fp}",
        peer_address_policy=pol_validator,
    )
    pool = VerifiedConnectionPool()
    proto = ResponseHandler(loop)
    missing_peer_transp = MagicMock()
    missing_peer_transp.is_closing = MagicMock(return_value=False)
    missing_peer_transp.get_extra_info = MagicMock(return_value=None)
    proto.transport = missing_peer_transp
    proto.is_connected = MagicMock(return_value=True)  # type: ignore[method-assign]
    proto.close = MagicMock()  # type: ignore[method-assign]
    pooled = PooledSocketEntry(
        host="10.20.30.40", port=443, fingerprint=fp, protocol=proto, last_used_at=pool._monotonic()
    )
    assert pool.release_after_command(pooled, "show-hosts") is True
    connector = FingerprintTCPConnector(trust_policy=trust, connection_pool=pool)
    req = ClientRequest("POST", URL("https://10.20.30.40:443/web_api/show-hosts"), loop=loop)
    try:
        with pytest.raises(PeerAddressBlockedError, match="no verifiable peer IP"):
            await connector.connect(req, [], aiohttp.ClientTimeout(total=5.0))
        proto.close.assert_called_once()
    finally:
        await connector.close()

    # 3. Duck-typed TrustPolicy lacking peer_address_policy does not raise AttributeError in ApiTransport
    class _DuckTrustPolicy:
        mode = "lab-memory"

        async def verify_der_async(self, *_a: Any, **_kw: Any) -> str:
            return fp

        async def verify_fingerprint_async(self, *_a: Any, **_kw: Any) -> str:
            return fp

    sender_calls = 0

    async def _ok_sender(**_kw: Any) -> tuple[RawHttpResponse, None]:
        nonlocal sender_calls
        sender_calls += 1
        return RawHttpResponse(status=200, body=b'{"objects":[]}'), None

    duck_transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="lab-memory"),
        trust_policy=_DuckTrustPolicy(),  # type: ignore[arg-type]
        peer_address_policy=pol_validator,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=_ok_sender,
    )
    assert duck_transport.peer_address_policy is pol_validator
    res_ip = await duck_transport.execute("10.20.30.40", "show-hosts")
    assert res_ip.success is True and sender_calls == 1

    # 4. Unpinned non-IP hostname on custom request_sender fails closed when policy.has_ip_checks is True
    with pytest.raises(PeerAddressBlockedError, match="unpinned hostname"):
        await duck_transport.execute("unpinned.corp.local", "show-hosts")
    assert sender_calls == 1  # sender was never invoked!


@pytest.mark.spec("SCN-TRANS-016-1")
@pytest.mark.asyncio
async def test_direct_hostname_ip_pin_rejects_mitm_and_tofu_persists_dual_key() -> None:
    """DA-011: IP-keyed ARODONATA_TLS_FINGERPRINTS rejects MITM on direct hostname calls; TOFU persists dual keys."""
    from arodonata.adapters.checkpoint.tls import TrustPolicy, TrustStore, compute_der_fingerprint
    from arodonata.core.errors import CertificateMismatchError

    good_der = b"good-server-der-cert-da011"
    mitm_der = b"mitm-attacker-der-cert-da011"
    good_fp = compute_der_fingerprint(good_der)
    assert good_fp != compute_der_fingerprint(mitm_der)

    # 1. IP-keyed pin rejects MITM cert even when verified via direct hostname with normalized peer IP
    pinned_policy = TrustPolicy(
        mode="pinned",
        pinned_fingerprints={"10.20.30.40:443": good_fp},
        trust_store=TrustStore(),
    )
    with pytest.raises(CertificateMismatchError):
        await pinned_policy.verify_der_async(
            "10.20.30.40",
            443,
            mitm_der,
            identity_host="gw.corp.local",
        )
    # Matching cert succeeds under the IP pin
    assert (
        await pinned_policy.verify_der_async(
            "10.20.30.40",
            443,
            good_der,
            identity_host="gw.corp.local",
        )
        == good_fp
    )

    # 2. TOFU persists dual-key: both (ip, port) and (hostname, port)
    store = TrustStore()
    tofu_policy = TrustPolicy(mode="tofu", trust_store=store)
    fp = await tofu_policy.verify_der_async(
        "10.20.30.40",
        443,
        good_der,
        identity_host="gw.corp.local",
    )
    assert fp == good_fp
    ip_entry = store.get("10.20.30.40", 443)
    host_entry = store.get("gw.corp.local", 443)
    assert ip_entry is not None and ip_entry.fingerprint == good_fp
    assert host_entry is not None and host_entry.fingerprint == good_fp
