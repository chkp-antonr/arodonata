"""Unit tests for `ApiTransport` and `VerifiedConnectionPool` (`src/arodonata/adapters/checkpoint/transport.py`)."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import ipaddress
import json
import ssl
import subprocess
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    _HAVE_CRYPTOGRAPHY = True
except ImportError:
    _HAVE_CRYPTOGRAPHY = False

from arodonata.adapters.checkpoint.tls import TrustPolicy, compute_der_fingerprint
from arodonata.adapters.checkpoint.transport import (
    MAX_KEEPALIVE_REQUESTS_PER_SOCKET,
    NON_POOLABLE_SESSION_COMMANDS,
    ApiTransport,
    FingerprintTCPConnector,
    PooledSocketEntry,
    RawHttpResponse,
    VerifiedConnectionPool,
    derive_session_pool_scope,
    is_poolable_command,
    validate_command_name,
    verify_transport_peer_certificate,
)
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ApiTimeoutError,
    CertificateMismatchError,
    ConfigurationError,
    TransportError,
    UnknownServerCertificateError,
    ValidationError,
)


def _make_der(seed: str) -> tuple[bytes, str]:
    der = f"transport-der-{seed}".encode()
    digest = hashlib.sha256(der).hexdigest().upper()
    formatted = ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    return der, formatted


class FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSocketProtocol:
    def __init__(self) -> None:
        self.closed = False

    def is_connected(self) -> bool:
        return not self.closed

    def close(self) -> None:
        self.closed = True


class FakeSslObject:
    def __init__(self, der_bytes: bytes) -> None:
        self._der = der_bytes

    def getpeercert(self, binary_form: bool = False) -> bytes | dict[str, Any]:
        return self._der if binary_form else {}


class FakeAsyncioTransport:
    def __init__(self, der_bytes: bytes) -> None:
        self._ssl_obj = FakeSslObject(der_bytes)
        self.closed = False

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "ssl_object":
            return self._ssl_obj
        return default

    def close(self) -> None:
        self.closed = True


@pytest.mark.spec("SCN-TRANS-002-1")
async def test_pre_request_tls_verification_blocks_before_sending_bytes(tmp_path: Path) -> None:
    """Scenario: Untrusted certificate refused in pinned mode before any HTTP request bytes are sent."""
    _der_good, fp_good = _make_der("good")
    der_bad, _fp_bad = _make_der("bad")

    sent_requests: list[dict[str, Any]] = []

    async def sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        sent_requests.append(kwargs)
        return RawHttpResponse(status=200, body=b'{"uid":"1"}'), None

    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp_good}",
    )
    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der_bad,
        request_sender=sender,
    )

    with pytest.raises(CertificateMismatchError) as exc_info:
        await transport.execute("10.0.0.1", "login", {"api-key": "top-secret-key"})

    assert "No request was sent." in str(exc_info.value)
    assert len(sent_requests) == 0

    # Also test verify_transport_peer_certificate directly closing raw asyncio transport
    fake_transp = FakeAsyncioTransport(der_bad)
    with pytest.raises(UnknownServerCertificateError):
        verify_transport_peer_certificate(
            fake_transp,  # type: ignore[arg-type]
            host="10.0.0.99",
            port=443,
            trust_policy=policy,
        )
    assert fake_transp.closed is True


@pytest.mark.spec("SCN-TRANS-007-1", "SCN-TRANS-007-2")
async def test_connect_and_read_timeouts_and_no_resend(tmp_path: Path) -> None:
    """Scenarios:
    - Socket connect or handshake timeout -> ApiTimeoutError(phase='connect')
    - Socket read timeout -> ApiTimeoutError(phase='read') warning command may still have run
    - ConnectionResetError or BrokenPipeError after transmission never resends
    """
    der, fp = _make_der("server-1")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )
    settings = ArodonataSettings(connect_timeout=5.0, api_timeout=20.0, login_timeout=20.0)

    # 1. Connect timeout
    async def slow_cert_getter(_h: str, _p: int) -> bytes:
        raise TimeoutError("TLS handshake timed out")

    transport_connect_timeout = ApiTransport(
        settings=settings,
        trust_policy=policy,
        peer_cert_getter=slow_cert_getter,
        request_sender=lambda **_kw: None,  # type: ignore[arg-type,return-value]
    )
    with pytest.raises(ApiTimeoutError) as conn_exc:
        await transport_connect_timeout.execute("10.0.0.1", "show-hosts")
    assert conn_exc.value.phase == "connect"
    assert conn_exc.value.request_sent is False
    assert conn_exc.value.host == "10.0.0.1"
    assert conn_exc.value.port == 443
    assert isinstance(conn_exc.value, TimeoutError)

    # 2. Read timeout (never resends)
    read_attempts = 0

    async def timeout_on_read(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        nonlocal read_attempts
        read_attempts += 1
        assert kwargs["read_timeout"] == 15.0  # explicit timeout=10.0 + 5.0
        raise TimeoutError("Socket read timeout")

    transport_read_timeout = ApiTransport(
        settings=settings,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=timeout_on_read,
    )
    with pytest.raises(ApiTimeoutError) as read_exc:
        await transport_read_timeout.execute("10.0.0.1", "add-host", {"name": "h1"}, timeout=10.0)
    assert read_exc.value.phase == "read"
    assert read_exc.value.request_sent is True
    assert read_exc.value.command == "add-host"
    assert "may still have run" in str(read_exc.value)
    assert read_attempts == 1

    # 3. ConnectionResetError and BrokenPipeError after write never resend and redact SID
    for err_cls in (ConnectionResetError, BrokenPipeError):
        attempts = 0

        async def reset_after_write(
            _err_cls: type[OSError] = err_cls,
            **_kwargs: Any,
        ) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
            nonlocal attempts
            attempts += 1
            raise _err_cls("Peer reset connection while reading response for sid=secret_sid_12345")

        transport_reset = ApiTransport(
            settings=settings,
            trust_policy=policy,
            peer_cert_getter=lambda _h, _p: der,
            request_sender=reset_after_write,
        )
        with pytest.raises(TransportError) as reset_exc:
            await transport_reset.execute("10.0.0.1", "add-host", {"name": "h1"}, sid="secret_sid_12345")
        assert attempts == 1
        assert reset_exc.value.phase == "post-send"
        assert reset_exc.value.request_sent is True
        assert "secret_sid_12345" not in str(reset_exc.value)
        assert REDACTED_PLACEHOLDER in str(reset_exc.value)


@pytest.mark.spec("SCN-TRANS-004-1", "SCN-TRANS-004-2")
async def test_verified_connection_pool_show_reuse_and_mutation_bypass(tmp_path: Path) -> None:
    """Scenarios:
    - Consecutive show commands reuse verified keep-alive connection within 10s
    - Mutating commands and connections idle > 10s bypass reuse and open fresh connections
    """
    der, fp = _make_der("pool-cert")
    clock = FakeClock(1000.0)
    pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=clock)
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    handshakes = 0
    reused_flags: list[bool] = []

    def cert_getter(_h: str, _p: int) -> bytes:
        nonlocal handshakes
        handshakes += 1
        return der

    async def sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        reused = kwargs["reused_entry"]
        reused_flags.append(reused is not None)
        entry = reused or PooledSocketEntry(
            host=kwargs["host"],
            port=kwargs["port"],
            fingerprint=fp,
            protocol=FakeSocketProtocol(),
            last_used_at=clock(),
        )
        body = json.dumps({"objects": [], "total": 0}).encode("utf-8")
        return RawHttpResponse(status=200, body=body, reused_connection=reused is not None), entry

    transport = ApiTransport(
        settings=ArodonataSettings(),
        trust_policy=policy,
        connection_pool=pool,
        peer_cert_getter=cert_getter,
        request_sender=sender,
    )

    # Call 1: show-hosts -> fresh handshake, pooled on completion
    res1 = await transport.execute("10.0.0.1", "show-hosts", sid="sid_abc12345")
    assert res1.success is True
    assert handshakes == 1
    assert reused_flags[-1] is False
    assert pool.pooled_count("10.0.0.1", 443) == 1

    # Call 2: 5 seconds later (< 10s), show-networks -> reuses pooled connection without handshake!
    clock.advance(5.0)
    res2 = await transport.execute("10.0.0.1", "show-networks", sid="sid_abc12345")
    assert res2.success is True
    assert handshakes == 1  # No new TLS handshake!
    assert reused_flags[-1] is True
    assert pool.reuse_count == 1

    # Call 3: mutating command (add-host) -> bypasses pool and opens fresh connection
    clock.advance(1.0)
    res3 = await transport.execute("10.0.0.1", "add-host", {"name": "h1"}, sid="sid_abc12345")
    assert res3.success is True
    assert handshakes == 2
    assert reused_flags[-1] is False

    # Call 4: advance clock by 11 seconds (> 10s idle) -> pooled show connection expires and closes
    clock.advance(11.0)
    res4 = await transport.execute("10.0.0.1", "show-hosts", sid="sid_abc12345")
    assert res4.success is True
    assert handshakes == 3
    assert reused_flags[-1] is False

    await transport.close()
    assert pool.pooled_count() == 0


@pytest.mark.spec("SCN-TRANS-001-1")
async def test_command_name_regex_validation_blocks_traversal_and_injections(tmp_path: Path) -> None:
    """Adversarial test for C1: ApiTransport.execute strictly enforces ^[a-z0-9]+(-[a-z0-9]+)*$."""
    der, fp = _make_der("cmd-val")
    sent_requests: list[dict[str, Any]] = []

    async def sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        sent_requests.append(kwargs)
        return RawHttpResponse(status=200, body=b"{}"), None

    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )
    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=sender,
    )

    assert validate_command_name("show-hosts") == "show-hosts"
    assert validate_command_name("web_api/show-access-rulebase") == "show-access-rulebase"
    assert validate_command_name("/web_api/login") == "login"

    malicious_commands = [
        "show-hosts/../publish",
        "show-x/%2e%2e/publish",
        "show-x/../../gaia_api/v1.7/run-script",
        "../../gaia_api/v1.7/run-script",
        "show-hosts?details-level=full",
        "show-hosts#frag",
        "SHOW-HOSTS",
        "show_hosts",
        "show-hosts ",
        "show--hosts",
        "-show-hosts",
        "show-hosts-",
        "show-hosts/sub",
        "show-hosts\\..\\publish",
        "",
    ]
    for bad_cmd in malicious_commands:
        with pytest.raises(ValidationError):
            await transport.execute("10.0.0.1", bad_cmd)

    assert len(sent_requests) == 0


async def test_request_sender_without_peer_cert_getter_rejected_and_proxy_rejected(tmp_path: Path) -> None:
    """Adversarial test for W2 and I12: unverified request_sender seam and proxy connections are rejected."""

    async def dummy_sender(**_kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        return RawHttpResponse(status=200, body=b"{}"), None

    with pytest.raises(ConfigurationError, match="peer_cert_getter"):
        ApiTransport(
            settings=ArodonataSettings(),
            request_sender=dummy_sender,
        )

    policy = TrustPolicy(
        mode="tofu",
        known_hosts_path=tmp_path / "known.json",
    )
    pool = VerifiedConnectionPool()
    connector = FingerprintTCPConnector(trust_policy=policy, connection_pool=pool)
    try:
        with pytest.raises(TransportError) as proxy_exc:
            await connector._create_proxy_connection(None, [], aiohttp.ClientTimeout())  # type: ignore[arg-type]
        assert proxy_exc.value.phase == "connect"
        assert proxy_exc.value.request_sent is False
    finally:
        await connector.close()


def _generate_self_signed_cert(tmp_dir: Path, cn: str = "127.0.0.1") -> tuple[Path, Path, bytes, str]:
    cert_pem = tmp_dir / f"{cn}.crt"
    key_pem = tmp_dir / f"{cn}.key"
    cert_der = tmp_dir / f"{cn}.der"

    import shutil

    if shutil.which("openssl") is not None:
        try:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_pem),
                    "-out",
                    str(cert_pem),
                    "-days",
                    "1",
                    "-subj",
                    f"/CN={cn}",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(cert_pem),
                    "-outform",
                    "DER",
                    "-out",
                    str(cert_der),
                ],
                check=True,
                capture_output=True,
            )
            der_bytes = cert_der.read_bytes()
            fp = compute_der_fingerprint(der_bytes)
            return cert_pem, key_pem, der_bytes, fp
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            pass

    if not _HAVE_CRYPTOGRAPHY:
        raise RuntimeError(
            "Neither 'openssl' CLI nor 'cryptography' library is available to generate self-signed TLS certificate."
        )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    san_names: list[x509.GeneralName] = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
    if cn not in ("localhost", "127.0.0.1", "0.0.0.0"):
        try:
            san_names.append(x509.IPAddress(ipaddress.ip_address(cn)))
        except ValueError:
            san_names.append(x509.DNSName(cn))

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    cert_der.write_bytes(der_bytes)
    fp = compute_der_fingerprint(der_bytes)
    return cert_pem, key_pem, der_bytes, fp


@pytest.mark.spec("SCN-TRANS-002-1", "SCN-TRANS-004-1", "SCN-TRANS-007-4")
async def test_real_loopback_tls_connector_pinning_pooling_and_redirects_blocked(tmp_path: Path) -> None:
    """Adversarial test for W1, W2, I10, I11:
    Exercises real FingerprintTCPConnector against a loopback TLS aiohttp.web server:
    - Verifies certificate fingerprint before sending HTTP request
    - Pools only show-* commands (mutating commands close socket and do not pool)
    - Rejects 301/302/307/308 redirects without following or leaking X-chkp-sid
    """
    cert_pem, key_pem, _der, server_fp = _generate_self_signed_cert(tmp_path, "server")
    _other_cert, _other_key, _other_der, other_fp = _generate_self_signed_cert(tmp_path, "other")

    received_commands: list[str] = []
    redirect_target_hits: list[dict[str, str]] = []

    async def handle_web_api(request: web.Request) -> web.StreamResponse:
        cmd = request.match_info["cmd"]
        received_commands.append(cmd)
        if cmd == "show-redirect":
            raise web.HTTPTemporaryRedirect(location=f"https://127.0.0.1:{request.url.port}/web_api/publish")
        if cmd == "show-disconnect":
            assert request.transport is not None
            request.transport.close()
            await asyncio.sleep(0.05)
            return web.json_response({})
        return web.json_response({"objects": [], "total": 0, "cmd": cmd})

    async def handle_evil_target(request: web.Request) -> web.StreamResponse:
        redirect_target_hits.append(dict(request.headers))
        return web.json_response({"stolen": True})

    app = web.Application()
    app.router.add_post("/web_api/{cmd}", handle_web_api)
    app.router.add_post("/evil", handle_evil_target)

    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
    await site.start()
    try:
        assert site._server is not None
        port = site._server.sockets[0].getsockname()[1]

        # 1. Wrong pin in pinned mode -> CertificateMismatchError BEFORE any HTTP request reaches server
        bad_policy = TrustPolicy(
            mode="pinned",
            known_hosts_path=tmp_path / "bad_known.json",
            pinned_fingerprints=f"127.0.0.1:{port}={other_fp}",
        )
        bad_transport = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=bad_policy,
        )
        try:
            with pytest.raises(CertificateMismatchError):
                await bad_transport.execute("127.0.0.1", "show-hosts", port=port, sid="top_secret_sid")
            assert len(received_commands) == 0
        finally:
            await bad_transport.close()

        # 2. Correct pin -> show-* commands reuse connection; mutating command does not pool
        good_policy = TrustPolicy(
            mode="pinned",
            known_hosts_path=tmp_path / "good_known.json",
            pinned_fingerprints=f"127.0.0.1:{port}={server_fp}",
        )
        pool = VerifiedConnectionPool(max_idle_seconds=10.0)
        good_transport = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=good_policy,
            connection_pool=pool,
        )
        try:
            r1 = await good_transport.execute("127.0.0.1", "show-hosts", port=port, sid="sid_12345678")
            assert r1.success is True
            assert pool.pooled_count("127.0.0.1", port) == 1

            r2 = await good_transport.execute("127.0.0.1", "show-networks", port=port, sid="sid_12345678")
            assert r2.success is True
            assert pool.reuse_count == 1

            # Mutating command closes pooled connection and is not pooled after execution
            r3 = await good_transport.execute("127.0.0.1", "add-host", {"name": "h1"}, port=port, sid="sid_12345678")
            assert r3.success is True
            assert pool.pooled_count("127.0.0.1", port) == 0

            # 3. Redirect (307) -> rejected with TransportError, never follows redirect to /web_api/publish
            with pytest.raises(TransportError, match="redirect") as redir_exc:
                await good_transport.execute("127.0.0.1", "show-redirect", port=port, sid="sid_12345678")
            assert redir_exc.value.phase == "post-send"
            assert redir_exc.value.request_sent is True
            assert "publish" not in received_commands
            assert len(redirect_target_hits) == 0

            # 4. Server disconnect after request sent -> TransportError(phase="post-send", request_sent=True)
            with pytest.raises(TransportError) as disc_exc:
                await good_transport.execute("127.0.0.1", "show-disconnect", port=port, sid="sid_12345678")
            assert disc_exc.value.phase == "post-send"
            assert disc_exc.value.request_sent is True
        finally:
            await good_transport.close()
    finally:
        await runner.cleanup()


@pytest.mark.spec("SCN-TRANS-004-2")
async def test_non_poolable_commands_close_idle_sockets_before_connecting(tmp_path: Path) -> None:
    """Idle pooled sockets are closed BEFORE peer handshake starts for boundary / un-scoped mutating commands."""
    der, fp = _make_der("preconnect-close")
    clock = FakeClock(2000.0)
    pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=clock)
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    created_protos: list[FakeSocketProtocol] = []
    closed_at_handshake: list[bool] = []

    def cert_getter(_h: str, _p: int) -> bytes:
        if created_protos:
            closed_at_handshake.append(created_protos[-1].closed)
        return der

    async def sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        reused = kwargs["reused_entry"]
        if reused is not None:
            entry = reused
        else:
            proto = FakeSocketProtocol()
            created_protos.append(proto)
            entry = PooledSocketEntry(
                host=kwargs["host"],
                port=kwargs["port"],
                fingerprint=fp,
                protocol=proto,
                last_used_at=clock(),
            )
        return RawHttpResponse(status=200, body=b"{}", reused_connection=reused is not None), entry

    transport = ApiTransport(
        settings=ArodonataSettings(),
        trust_policy=policy,
        connection_pool=pool,
        peer_cert_getter=cert_getter,
        request_sender=sender,
    )

    try:
        for non_poolable_cmd in ("login", "add-host", "publish", "discard", "logout"):
            await transport.execute("10.0.0.1", "show-hosts", sid="sid_readonly")
            assert pool.pooled_count("10.0.0.1", 443) == 1
            active_proto = created_protos[-1]
            assert active_proto.closed is False

            await transport.execute("10.0.0.1", non_poolable_cmd, sid="sid_readonly")
            assert closed_at_handshake[-1] is True, (
                f"Expected idle socket to be closed BEFORE handshake for {non_poolable_cmd!r}"
            )
            assert active_proto.closed is True
            assert pool.pooled_count("10.0.0.1", 443) == 0
    finally:
        await transport.close()


@pytest.mark.spec("SCN-TRANS-004-2", "SCN-TRANS-004-3")
async def test_dedicated_session_scope_pools_mutations_and_isolates_scopes(tmp_path: Path) -> None:
    """Dedicated session_scope reuses verified sockets across in-session mutations without exposing raw SID."""
    raw_sid_a = "top_secret_sid_alpha_999"
    raw_sid_b = "top_secret_sid_beta_888"
    scope_a = derive_session_pool_scope(raw_sid_a)
    scope_b = derive_session_pool_scope(raw_sid_b)

    assert scope_a.startswith("s:")
    assert raw_sid_a not in scope_a
    assert scope_a != scope_b
    assert is_poolable_command("add-host", session_scope=None) is False
    assert is_poolable_command("add-host", session_scope=scope_a) is True
    for boundary_cmd in NON_POOLABLE_SESSION_COMMANDS:
        assert is_poolable_command(boundary_cmd, session_scope=scope_a) is False

    der, fp = _make_der("scoped-pool")
    clock = FakeClock(3000.0)
    pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=clock)
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    handshakes = 0
    recorded_headers: list[dict[str, str]] = []
    entries_by_scope: dict[str, PooledSocketEntry] = {}

    def cert_getter(_h: str, _p: int) -> bytes:
        nonlocal handshakes
        handshakes += 1
        return der

    async def sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        recorded_headers.append(dict(kwargs["headers"]))
        reused = kwargs["reused_entry"]
        if reused is not None:
            return RawHttpResponse(status=200, body=b'{"uid":"u1"}', reused_connection=True), reused
        proto = FakeSocketProtocol()
        entry = PooledSocketEntry(
            host=kwargs["host"],
            port=kwargs["port"],
            fingerprint=fp,
            protocol=proto,
            last_used_at=clock(),
        )
        sid_val = kwargs["headers"].get("X-chkp-sid", "")
        entries_by_scope[sid_val] = entry
        return RawHttpResponse(status=200, body=b'{"uid":"u1"}', reused_connection=False), entry

    transport = ApiTransport(
        settings=ArodonataSettings(),
        trust_policy=policy,
        connection_pool=pool,
        peer_cert_getter=cert_getter,
        request_sender=sender,
    )

    try:
        # 1. Dedicated session A executes sequential in-session commands on 1 verified socket
        for cmd in ("show-session", "add-host", "add-group", "set-access-rule"):
            res = await transport.execute("10.0.0.1", cmd, {}, sid=raw_sid_a, session_scope=scope_a)
            assert res.success is True
            assert "Connection" not in recorded_headers[-1]

        assert handshakes == 1
        assert pool.reuse_count == 3
        assert pool.pooled_count("10.0.0.1", 443, session_scope=scope_a) == 1
        entry_a = entries_by_scope[raw_sid_a]
        assert entry_a.request_count == 4
        assert raw_sid_a not in repr(entry_a)
        assert raw_sid_a not in repr(pool._pool)

        # 2. Dedicated session B stays isolated on its own socket without closing A's socket
        await transport.execute("10.0.0.1", "add-host", {}, sid=raw_sid_b, session_scope=scope_b)
        assert handshakes == 2
        assert pool.pooled_count("10.0.0.1", 443, session_scope=scope_a) == 1
        assert pool.pooled_count("10.0.0.1", 443, session_scope=scope_b) == 1

        # 3. Boundary command on session A closes A's pooled socket before connecting and keeps B intact
        await transport.execute("10.0.0.1", "publish", {}, sid=raw_sid_a, session_scope=scope_a)
        assert recorded_headers[-1]["Connection"] == "close"
        assert entry_a.protocol.closed is True
        assert pool.pooled_count("10.0.0.1", 443, session_scope=scope_a) == 0
        assert pool.pooled_count("10.0.0.1", 443, session_scope=scope_b) == 1
    finally:
        await transport.close()


@pytest.mark.spec("SCN-TRANS-004-4")
async def test_real_loopback_tls_dedicated_session_pooling_and_95_request_rotation(tmp_path: Path) -> None:
    """Exercise real FingerprintTCPConnector against loopback TLS server:
    - Verifies TrustPolicy-bound PolicyBoundSSLContext enforces TLS 1.2+, CERT_NONE, NO_COMPRESSION, and HTTP/1.1 ALPN
    - Reuses 1 verified TCP/TLS socket for requests 1..95 in dedicated session_scope
    - Rotates cleanly on release at request 95 so request 96 opens a fresh TLS connection
    """
    cert_pem, key_pem, _der, server_fp = _generate_self_signed_cert(tmp_path, "rot-server")
    peer_ports: list[int] = []

    async def handle_web_api(request: web.Request) -> web.StreamResponse:
        if request.transport is not None:
            peername = request.transport.get_extra_info("peername")
            if isinstance(peername, tuple) and len(peername) >= 2:
                peer_ports.append(int(peername[1]))
        return web.json_response({"uid": "rule-1"})

    app = web.Application()
    app.router.add_post("/web_api/{cmd}", handle_web_api)

    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
    await site.start()
    try:
        assert site._server is not None
        port = site._server.sockets[0].getsockname()[1]

        policy = TrustPolicy(
            mode="pinned",
            known_hosts_path=tmp_path / "rot_known.json",
            pinned_fingerprints=f"127.0.0.1:{port}={server_fp}",
        )
        pool = VerifiedConnectionPool(max_idle_seconds=10.0)
        transport = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=policy,
            connection_pool=pool,
        )
        scope = derive_session_pool_scope("loopback_write_sid_1")
        try:
            session = await transport._ensure_aiohttp_session()
            assert transport._connector is not None
            conn_ssl = transport._connector._ssl
            assert isinstance(conn_ssl, ssl.SSLContext)
            assert conn_ssl.minimum_version == ssl.TLSVersion.TLSv1_2
            assert conn_ssl.verify_mode == ssl.CERT_NONE
            assert conn_ssl.check_hostname is False
            assert bool(conn_ssl.options & ssl.OP_NO_COMPRESSION)
            assert not session.closed

            # Requests 1..95 reuse a single TCP/TLS connection and rotate at 95
            for idx in range(MAX_KEEPALIVE_REQUESTS_PER_SOCKET):
                res = await transport.execute(
                    "127.0.0.1",
                    "add-access-rule",
                    {"name": f"r-{idx}"},
                    port=port,
                    sid="loopback_write_sid_1",
                    session_scope=scope,
                )
                assert res.success is True

            assert pool.fresh_count == 1
            assert pool.reuse_count == MAX_KEEPALIVE_REQUESTS_PER_SOCKET - 1
            assert len(set(peer_ports)) == 1
            # Request 95 hit the 95-request rotation limit on release -> pool now empty
            assert pool.pooled_count("127.0.0.1", port, session_scope=scope) == 0

            # Request 96 opens a fresh TLS-verified connection cleanly
            res_96 = await transport.execute(
                "127.0.0.1",
                "add-access-rule",
                {"name": "r-95"},
                port=port,
                sid="loopback_write_sid_1",
                session_scope=scope,
            )
            assert res_96.success is True
            assert pool.fresh_count == 2
            assert len(set(peer_ports)) == 2
            assert pool.pooled_count("127.0.0.1", port, session_scope=scope) == 1
        finally:
            await transport.close()
    finally:
        await runner.cleanup()


@pytest.mark.spec("SCN-TRANS-001-1")
async def test_amgmt_client_api_call_rejects_malformed_command_before_login_or_db_init(tmp_path: Path) -> None:
    """SCN-TRANS-001-1 (DA-041): AMgmtClient.api_call validates command before is_readonly_command or login I/O."""
    from arodonata import AMgmtClient

    _der, fp = _make_der("amgmt-cmd-val")
    sender_calls = 0

    async def _never_called_sender(**_kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        nonlocal sender_calls
        sender_calls += 1
        return RawHttpResponse(status=200, body=b"{}"), None

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp}",
    )
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=cfg.tls_fingerprints,
    )
    transport = ApiTransport(
        settings=cfg,
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: _der,
        request_sender=_never_called_sender,
    )
    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy)
    try:
        for bad_cmd in ("show-hosts/../publish", " show-hosts ", "SHOW-HOSTS", "/show-hosts", "show-hosts?x=1"):
            with pytest.raises(ValidationError):
                await client.api_call("mds1", bad_cmd)
        assert sender_calls == 0
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-004-2")
def test_verified_connection_pool_canonicalizes_mixed_case_and_ipv6_keys() -> None:
    """SCN-TRANS-004-2 (DA-054): VerifiedConnectionPool canonicalizes DNS casing and IPv6 spellings."""
    pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=lambda: 100.0)
    proto = FakeSocketProtocol()
    entry = PooledSocketEntry(
        host="2001:db8::1",
        port=443,
        fingerprint="AA:BB",
        protocol=proto,
        last_used_at=100.0,
    )
    assert pool.release_after_command(entry, "show-hosts") is True
    assert pool.pooled_count("[2001:0db8:0000:0000::1]", 443) == 1

    reused = pool.acquire_for_command("[2001:0DB8::1]", 443, "show-networks")
    assert reused is entry
    assert pool.release_after_command(entry, "show-networks") is True
    assert pool.close_host("[2001:0db8::1]", 443) == 1
    assert proto.closed is True

    proto_dns = FakeSocketProtocol()
    entry_dns = PooledSocketEntry(
        host="mds.example.com",
        port=443,
        fingerprint="AA:BB",
        protocol=proto_dns,
        last_used_at=100.0,
    )
    assert pool.release_after_command(entry_dns, "show-hosts") is True
    assert pool.close_scope("MDS.EXAMPLE.COM", 443, "") == 1
    assert proto_dns.closed is True


@pytest.mark.spec("SCN-TRANS-007-1")
async def test_rate_limit_timeout_error_preserves_healthy_cached_sid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-007-1 (DA-021): RateLimitTimeoutError defaults to request_sent=False and preserves cached SID."""
    from contextlib import asynccontextmanager

    from arodonata import AMgmtClient
    from arodonata.core.errors import RateLimitTimeoutError

    rlt = RateLimitTimeoutError("slot wait timeout")
    assert rlt.phase == "connect"
    assert rlt.request_sent is False

    der, fp = _make_der("rlt-preserve")

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        if kwargs["command"] == "login":
            return RawHttpResponse(status=200, body=b'{"sid":"healthy_sid_1","uid":"u1"}'), None
        return RawHttpResponse(status=200, body=b'{"objects":[]}'), None

    cfg = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="pinned",
        tls_fingerprints=f"10.0.0.1:443={fp}",
    )
    policy = TrustPolicy(
        mode="pinned", known_hosts_path=tmp_path / "known.json", pinned_fingerprints=cfg.tls_fingerprints
    )
    transport = ApiTransport(
        settings=cfg, trust_policy=policy, peer_cert_getter=lambda _h, _p: der, request_sender=_sender
    )
    client = AMgmtClient(settings=cfg, engine=None, transport=transport, trust_policy=policy)
    try:
        await client.initialize(run_startup_cleanup=False)
        res = await client.api_call("mds1", "show-hosts")
        assert res.success is True
        cached_before = await client.cache.get_sid(
            "mds1",
            "System Data",
            auth_identity=(await client.login_coordinator.resolve_credentials("mds1", None)).identity_key,
        )
        assert cached_before is not None

        @asynccontextmanager
        async def _timeout_slot(_mds_ip: str, **_kw: Any):
            raise RateLimitTimeoutError("busy")
            yield  # pragma: no cover

        monkeypatch.setattr(client._rate_limiter, "slot", _timeout_slot)
        with pytest.raises(RateLimitTimeoutError) as exc_info:
            await client.api_call("mds1", "show-hosts")
        assert exc_info.value.request_sent is False

        cached_after = await client.cache.get_sid("mds1", "System Data", auth_identity=cached_before.auth_identity)
        assert cached_after is not None
        assert cached_after.sid == "healthy_sid_1"
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-007-5")
async def test_oversized_response_body_aborted_and_not_retried(tmp_path: Path) -> None:
    """SCN-TRANS-007-5 (VVAH-CLAUDE-01): ApiTransport aborts oversized bodies cleanly without retry."""
    cert_pem, key_pem, _der, server_fp = _generate_self_signed_cert(tmp_path, "oversize-server")
    hits = 0

    async def handle_web_api(request: web.Request) -> web.StreamResponse:
        nonlocal hits
        hits += 1
        cmd = request.match_info["cmd"]
        if cmd == "show-stream":
            resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
            await resp.prepare(request)
            await resp.write(b'{"data":"' + b"A" * 4096 + b'"}')
            await resp.write_eof()
            return resp
        return web.Response(
            status=200,
            body=b'{"data":"' + b"B" * 4096 + b'"}',
            content_type="application/json",
        )

    app = web.Application()
    app.router.add_post("/web_api/{cmd}", handle_web_api)
    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
    await site.start()
    try:
        assert site._server is not None
        port = site._server.sockets[0].getsockname()[1]
        cfg = ArodonataSettings(
            tls_trust="pinned",
            tls_fingerprints=f"127.0.0.1:{port}={server_fp}",
            max_response_bytes=1024,
        )
        policy = TrustPolicy(
            mode="pinned", known_hosts_path=tmp_path / "known.json", pinned_fingerprints=cfg.tls_fingerprints
        )
        pool = VerifiedConnectionPool()
        transport = ApiTransport(settings=cfg, trust_policy=policy, connection_pool=pool)
        try:
            # 1. Content-Length exceeding max_response_bytes
            with pytest.raises(TransportError, match="max_response_bytes") as exc1:
                await transport.execute("127.0.0.1", "show-hosts", port=port)
            assert exc1.value.phase == "read"
            assert exc1.value.request_sent is True
            assert pool.pooled_count("127.0.0.1", port) == 0

            # 2. Chunked stream without Content-Length exceeding max_response_bytes
            with pytest.raises(TransportError, match="max_response_bytes") as exc2:
                await transport.execute("127.0.0.1", "show-stream", port=port)
            assert exc2.value.phase == "read"
            assert exc2.value.request_sent is True
            assert pool.pooled_count("127.0.0.1", port) == 0
            assert hits == 2
        finally:
            await transport.close()
    finally:
        await runner.cleanup()


@pytest.mark.spec("SCN-TRANS-009-2")
async def test_slow_trickle_response_fails_closed_at_cumulative_read_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-009-2: Slow-trickle responses below idle sock_read abort at cumulative read_timeout."""
    cert_pem, key_pem, _der, server_fp = _generate_self_signed_cert(tmp_path, "trickle-server")
    hits = 0

    async def handle_web_api(request: web.Request) -> web.StreamResponse:
        nonlocal hits
        hits += 1
        resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
        await resp.prepare(request)
        try:
            await resp.write(b'{"objects":[')
            for _ in range(12):
                await asyncio.sleep(0.06)
                await resp.write(b"1,")
            await resp.write(b"2]}")
            await resp.write_eof()
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        return resp

    app = web.Application()
    app.router.add_post("/web_api/{cmd}", handle_web_api)
    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
    await site.start()
    try:
        assert site._server is not None
        port = site._server.sockets[0].getsockname()[1]
        cfg = ArodonataSettings(
            tls_trust="pinned",
            tls_fingerprints=f"127.0.0.1:{port}={server_fp}",
        )
        # Cumulative read_timeout=0.25s; each chunk arrives every 0.06s (< idle sock_read 0.25s)
        monkeypatch.setattr(ArodonataSettings, "resolve_read_timeout", lambda *_a, **_kw: 0.25)
        policy = TrustPolicy(
            mode="pinned", known_hosts_path=tmp_path / "known.json", pinned_fingerprints=cfg.tls_fingerprints
        )
        pool = VerifiedConnectionPool()
        transport = ApiTransport(settings=cfg, trust_policy=policy, connection_pool=pool)
        try:
            with pytest.raises(ApiTimeoutError) as exc_info:
                await transport.execute("127.0.0.1", "show-hosts", port=port)
            assert exc_info.value.phase == "read"
            assert exc_info.value.request_sent is True
            assert hits == 1
            assert pool.pooled_count("127.0.0.1", port) == 0
        finally:
            await transport.close()
    finally:
        await runner.cleanup()


async def test_connector_and_transport_error_and_peercert_fallback_branches(tmp_path: Path) -> None:
    """Cover `connector.py` peer-cert extraction/errors/release and `transport.py` sender failure branches."""
    from unittest.mock import MagicMock

    from arodonata.adapters.checkpoint.connector import (
        extract_peer_der_cert,
        verify_transport_peer_certificate,
    )
    from arodonata.core.errors import ServerIdentityError, TrustStoreError

    assert extract_peer_der_cert(None) is None

    fake_tr = MagicMock()
    fake_ssl = MagicMock()
    fake_ssl.getpeercert.return_value = "not-bytes"

    def _extra_peercert(key: str) -> Any:
        if key == "ssl_object":
            return fake_ssl
        if key == "peercert":
            return b"fallback-der"
        return None

    fake_tr.get_extra_info.side_effect = _extra_peercert
    assert extract_peer_der_cert(fake_tr) == b"fallback-der"

    fake_tr_bad = MagicMock()
    fake_tr_bad.get_extra_info.side_effect = lambda _k: None
    assert extract_peer_der_cert(fake_tr_bad) is None

    bad_policy = MagicMock()
    bad_policy.verify_der.side_effect = RuntimeError("corrupt der parser")
    with pytest.raises(TrustStoreError, match="Unexpected error verifying TLS"):
        verify_transport_peer_certificate(fake_tr, host="10.0.0.1", port=443, trust_policy=bad_policy)
    fake_tr.close.assert_called_once()

    with pytest.raises(ConfigurationError, match="TrustPolicy"):
        FingerprintTCPConnector(trust_policy="bad", connection_pool=VerifiedConnectionPool())  # type: ignore[arg-type]

    der, fp = _make_der("sender-branches")
    pool = VerifiedConnectionPool()
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-sender.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    connector = FingerprintTCPConnector(trust_policy=policy, connection_pool=pool)
    try:
        connector._closed = True
        connector._release(MagicMock(), MagicMock(), should_close=True)
    finally:
        connector._closed = False
        await connector.close()

    # Transport with request_sender: connect TimeoutError, connect OSError, post-send errors, redirect, max_bytes
    async def _timeout_cert(_h: str, _p: int) -> bytes:
        raise TimeoutError("cert handshake timeout")

    t_conn_to = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=_timeout_cert,
        request_sender=lambda **_kw: asyncio.sleep(0, result=(RawHttpResponse(200, b"{}"), None)),
    )
    with pytest.raises(ApiTimeoutError) as exc_to:
        await t_conn_to.execute("10.0.0.1", "show-hosts")
    assert exc_to.value.phase == "connect" and exc_to.value.request_sent is False

    def _oserr_cert(_h: str, _p: int) -> bytes:
        raise OSError("connection refused")

    t_conn_os = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=_oserr_cert,
        request_sender=lambda **_kw: asyncio.sleep(0, result=(RawHttpResponse(200, b"{}"), None)),
    )
    with pytest.raises(TransportError) as exc_os:
        await t_conn_os.execute("10.0.0.1", "show-hosts")
    assert exc_os.value.phase == "connect" and exc_os.value.request_sent is False

    import time

    for exc_factory, exp_type in [
        (lambda: ConnectionResetError("reset"), TransportError),
        (lambda: TimeoutError("read stalled"), ApiTimeoutError),
        (lambda: OSError("generic io"), TransportError),
        (lambda: ServerIdentityError("bad fp"), ServerIdentityError),
    ]:
        pooled_entry = PooledSocketEntry(
            host="10.0.0.1",
            port=443,
            fingerprint=fp,
            protocol=MagicMock(),
            last_used_at=time.monotonic(),
        )
        p2 = VerifiedConnectionPool()
        p2.release_after_command(pooled_entry, "show-hosts", should_close=False)

        async def _fail_sender(*_a: Any, _f: Any = exc_factory, **_kw: Any) -> Any:
            raise _f()

        t_post = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=policy,
            connection_pool=p2,
            peer_cert_getter=lambda _h, _p: der,
            request_sender=_fail_sender,
        )
        with pytest.raises(exp_type):
            await t_post.execute("10.0.0.1", "show-hosts")

    # Redirect and max_response_bytes in request_sender path
    t_redir = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned", max_response_bytes=1024),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=lambda **_kw: asyncio.sleep(0, result=(RawHttpResponse(302, b"{}"), None)),
    )
    with pytest.raises(TransportError, match="Redirects are forbidden"):
        await t_redir.execute("10.0.0.1", "show-hosts")

    t_big = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned", max_response_bytes=1024),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=lambda **_kw: asyncio.sleep(0, result=(RawHttpResponse(200, b"x" * 2048), None)),
    )
    with pytest.raises(TransportError, match="exceeded max_response_bytes"):
        await t_big.execute("10.0.0.1", "show-hosts")

    # Pooled entry with wrong identity_host fails verification before sending
    class _OpenProto:
        closed = False

        def is_closing(self) -> bool:
            return self.closed

        def close(self) -> None:
            self.closed = True

    p_mismatch = VerifiedConnectionPool()
    bad_proto = _OpenProto()
    bad_pooled = PooledSocketEntry(
        host="10.0.0.1",
        port=443,
        fingerprint=fp,
        protocol=bad_proto,
        last_used_at=time.monotonic(),
    )
    p_mismatch.release_after_command(bad_pooled, "show-hosts", should_close=False)
    policy_id = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-id.json",
        pinned_fingerprints=f"10.0.0.1:443={fp},rogue.example.com:443={'aa:' * 31}aa",
    )
    t_id_fail = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy_id,
        connection_pool=p_mismatch,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=lambda **_kw: asyncio.sleep(0, result=(RawHttpResponse(200, b"{}"), None)),
    )
    with pytest.raises(ServerIdentityError):
        await t_id_fail.execute("10.0.0.1", "show-hosts", tls_identity_host="rogue.example.com")
    assert bad_proto.closed is True


async def test_force_fresh_connection_and_retryable_readonly_read_classification(tmp_path: Path) -> None:
    """Verify force_fresh_connection bypasses/evicts pool and TransportError sets retryable_readonly_read accurately."""
    import errno
    from unittest.mock import MagicMock

    der, fp = _make_der("fresh-classify")
    clock = FakeClock(500.0)
    pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=clock)
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-fc.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    seen_calls: list[dict[str, Any]] = []
    protocols: list[FakeSocketProtocol] = []

    async def _sender(**kwargs: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        reused = kwargs["reused_entry"]
        seen_calls.append({"reused": reused is not None, "conn_hdr": kwargs["headers"].get("Connection")})
        proto = reused.protocol if reused is not None else FakeSocketProtocol()
        if reused is None:
            protocols.append(proto)
        entry = reused or PooledSocketEntry(
            host=kwargs["host"],
            port=kwargs["port"],
            fingerprint=fp,
            protocol=proto,
            last_used_at=clock(),
        )
        return RawHttpResponse(status=200, body=b'{"objects":[]}'), entry

    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        connection_pool=pool,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=_sender,
    )

    # 1. Normal show-hosts pools the socket
    await transport.execute("10.0.0.1", "show-hosts")
    assert pool.pooled_count("10.0.0.1", 443) == 1
    assert seen_calls[-1] == {"reused": False, "conn_hdr": None}

    # 2. force_fresh_connection=True evicts existing pooled socket, sends Connection: close, and does not re-pool
    await transport.execute("10.0.0.1", "show-hosts", force_fresh_connection=True)
    assert seen_calls[-1] == {"reused": False, "conn_hdr": "close"}
    assert protocols[0].closed is True
    assert protocols[1].closed is True
    assert pool.pooled_count("10.0.0.1", 443) == 0

    # 3. Custom sender classification: ClientPayloadError, ServerDisconnectedError, ConnectionResetError vs BrokenPipeError
    for exc_obj, exp_phase, exp_retryable in (
        (aiohttp.ClientPayloadError("TransferEncodingError"), "read", True),
        (aiohttp.ServerDisconnectedError("peer closed"), "post-send", True),
        (ConnectionResetError("rst"), "post-send", True),
        (BrokenPipeError("broken pipe"), "post-send", False),
    ):
        err_pool = VerifiedConnectionPool(monotonic_fn=clock)
        idle_proto = FakeSocketProtocol()
        err_pool.release_after_command(
            PooledSocketEntry(host="10.0.0.1", port=443, fingerprint=fp, protocol=idle_proto, last_used_at=clock()),
            "show-hosts",
            should_close=False,
        )

        async def _boom(_e: BaseException = exc_obj, **_kw: Any) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
            raise _e

        t_err = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=policy,
            connection_pool=err_pool,
            peer_cert_getter=lambda _h, _p: der,
            request_sender=_boom,
        )
        with pytest.raises(TransportError) as ei:
            await t_err.execute("10.0.0.1", "show-hosts")
        assert ei.value.phase == exp_phase
        assert ei.value.request_sent is True
        assert ei.value.retryable_readonly_read is exp_retryable
        assert idle_proto.closed is True
        assert err_pool.pooled_count("10.0.0.1", 443) == 0

    # 4. aiohttp path classification: ClientPayloadError, ServerDisconnectedError, ClientOSError(ECONNRESET), ClientOSError(EPIPE)
    for exc_obj, exp_phase, exp_retryable in (
        (aiohttp.ClientPayloadError("Not enough data"), "read", True),
        (aiohttp.ServerDisconnectedError("closed"), "post-send", True),
        (aiohttp.ClientOSError(errno.ECONNRESET, "Connection reset by peer"), "post-send", True),
        (aiohttp.ClientOSError(errno.EPIPE, "Broken pipe"), "post-send", False),
        (aiohttp.ClientError("generic"), "post-send", False),
    ):
        aio_pool = VerifiedConnectionPool(monotonic_fn=clock)
        aio_t = ApiTransport(
            settings=ArodonataSettings(tls_trust="pinned"),
            trust_policy=policy,
            connection_pool=aio_pool,
        )

        class _ErrCtx:
            def __init__(self, err: BaseException) -> None:
                self._err = err

            async def __aenter__(self) -> Any:
                raise self._err

            async def __aexit__(self, *args: Any) -> None:
                return None

        fake_sess = MagicMock()
        fake_sess.closed = False
        fake_sess.post = MagicMock(return_value=_ErrCtx(exc_obj))
        aio_t._session = fake_sess

        with pytest.raises(TransportError) as ei:
            await aio_t.execute("10.0.0.1", "show-hosts")
        assert ei.value.phase == exp_phase
        assert ei.value.request_sent is True
        assert ei.value.retryable_readonly_read is exp_retryable

    # 5. FingerprintTCPConnector._release closes (never re-pools) when force_fresh=True
    from aiohttp.client_reqrep import ConnectionKey

    conn_pool = VerifiedConnectionPool(monotonic_fn=clock)
    connector = FingerprintTCPConnector(trust_policy=policy, connection_pool=conn_pool)
    try:
        fake_proto = MagicMock()
        fake_proto.should_close = False
        fake_key = ConnectionKey(
            host="10.0.0.1",
            port=443,
            is_ssl=True,
            ssl=True,
            proxy=None,
            proxy_auth=None,
            proxy_headers_hash=None,
        )
        from arodonata.adapters.checkpoint.connector import _ProtoTrackEntry

        connector._acquired.add(fake_proto)
        connector._proto_state[fake_proto] = _ProtoTrackEntry(
            fingerprint=fp,
            command="show-hosts",
            pool_scope="",
            request_count=1,
            force_fresh=True,
        )
        connector._release(fake_key, fake_proto, should_close=False)
        fake_proto.close.assert_called_once()
        assert conn_pool.pooled_count("10.0.0.1", 443) == 0
    finally:
        await connector.close()


@pytest.mark.spec("SCN-TRANS-013-3")
async def test_aiohttp_response_without_streaming_reader_raises_configuration_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-013-3: Non-streaming aiohttp responses fail closed with ConfigurationError instead of response.read()."""
    from unittest.mock import MagicMock

    der, fp = _make_der("no-stream-reader")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-ns.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )
    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
    )

    class _FakeRespCtx:
        def __init__(self) -> None:
            self.status = 200
            self.headers: dict[str, str] = {}
            self.content_length = None
            self.content = None

        async def __aenter__(self) -> _FakeRespCtx:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def read(self) -> bytes:  # pragma: no cover - must never be called
            raise AssertionError("Unbounded response.read() must not be called")

    fake_sess = MagicMock()
    fake_sess.closed = False
    fake_sess.post = MagicMock(return_value=_FakeRespCtx())
    transport._session = fake_sess

    with pytest.raises(ConfigurationError, match="streaming content reader"):
        await transport.execute("10.0.0.1", "show-hosts")


@pytest.mark.spec("SCN-TRANS-014-3")
async def test_custom_sender_shares_exception_and_redirect_mapping_with_aiohttp(tmp_path: Path) -> None:
    """SCN-TRANS-014-3: Custom sender maps ClientOSError(ECONNRESET) and 3xx redirects identically to aiohttp."""
    import errno

    der, fp = _make_der("shared-mapper")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-map.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )

    async def _reset_sender(**_kw: Any) -> tuple[RawHttpResponse, None]:
        err = aiohttp.ClientOSError(errno.ECONNRESET, "reset by peer")
        raise err

    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=_reset_sender,
    )
    with pytest.raises(TransportError) as exc_reset:
        await transport.execute("10.0.0.1", "show-hosts")
    assert exc_reset.value.request_sent is True
    assert exc_reset.value.retryable_readonly_read is True

    async def _redirect_sender(**_kw: Any) -> tuple[RawHttpResponse, None]:
        return RawHttpResponse(status=302, body=b""), None

    transport._request_sender = _redirect_sender
    with pytest.raises(TransportError, match="redirect") as exc_redir:
        await transport.execute("10.0.0.1", "show-hosts")
    assert exc_redir.value.request_sent is True
    assert exc_redir.value.retryable_readonly_read is False


@pytest.mark.spec("SCN-TRANS-015-3")
async def test_3xx_redirect_aborts_before_body_read_and_internal_session_skips_list_sids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-015-3 (DA-026, DA-033): 3xx aborts before body bytes; internal session skips list_sids & getaddrinfo."""
    import socket
    from unittest.mock import MagicMock

    from arodonata.adapters.checkpoint.client import AMgmtClient

    # 1. Pre-body 302 rejection in ApiTransport._execute_with_aiohttp
    der, fp = _make_der("redir-pre-body")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known-redir.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )
    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
    )
    body_read_called = False
    closed_resp = False

    class _NoReadStream:
        async def read(self, _n: int = -1) -> bytes:
            nonlocal body_read_called
            body_read_called = True
            raise AssertionError("Response body must NOT be read on 3xx redirect")  # pragma: no cover

    class _RedirectRespCtx:
        status = 302
        headers: dict[str, str] = {"Location": "https://evil.example/", "Content-Length": "10485760"}
        content_length = 10485760
        content = _NoReadStream()

        def close(self) -> None:
            nonlocal closed_resp
            closed_resp = True

        async def __aenter__(self) -> _RedirectRespCtx:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

    fake_sess = MagicMock()
    fake_sess.closed = False
    fake_sess.post = MagicMock(return_value=_RedirectRespCtx())
    transport._session = fake_sess

    with pytest.raises(TransportError, match="redirect") as exc_302:
        await transport.execute("10.0.0.1", "show-hosts")
    assert exc_302.value.phase == "post-send"
    assert exc_302.value.retryable_readonly_read is False
    assert body_read_called is False
    assert closed_resp is True

    # 2. Internal session api_query avoids per-page list_sids() decryption and getaddrinfo()
    monkeypatch.setenv("ARODONATA_LAB", "1")
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'fast_path.db'}",
    )
    client = AMgmtClient(settings=settings)
    await client._db.initialize()
    try:
        from arodonata.core.models.domains import DomainInfo

        await client._cache.upsert_domains(
            [
                DomainInfo(
                    mgmt_name="mds1",
                    uid="u-dom",
                    name="DomA",
                    domain_type="domain",
                    active_ip="10.0.0.2",
                    active_mds_ip="10.0.0.1",
                )
            ]
        )
        list_sids_calls = 0
        dns_calls = 0
        orig_list_sids = client._cache.list_sids
        orig_getaddrinfo = socket.getaddrinfo

        async def _spy_list_sids(*a: Any, **kw: Any) -> Any:
            nonlocal list_sids_calls
            list_sids_calls += 1
            return await orig_list_sids(*a, **kw)

        def _spy_dns(*a: Any, **kw: Any) -> Any:
            nonlocal dns_calls
            dns_calls += 1
            return orig_getaddrinfo(*a, **kw)

        monkeypatch.setattr(client._cache, "list_sids", _spy_list_sids)
        monkeypatch.setattr(socket, "getaddrinfo", _spy_dns)

        host_pages = 0

        async def _ok_sender(
            *,
            host: str,
            port: int,
            command: str,
            **_kw: Any,
        ) -> tuple[RawHttpResponse, None]:
            nonlocal host_pages
            _ = (host, port)
            if command == "login":
                return RawHttpResponse(status=200, body=b'{"sid": "fast-sid-1", "uid": "u1"}'), None
            if command == "show-hosts":
                host_pages += 1
                if host_pages == 1:
                    return RawHttpResponse(
                        status=200,
                        body=b'{"objects": [{"uid": "h1", "name": "h1", "type": "host"}], "from": 1, "to": 1, "total": 2}',
                    ), None
                return RawHttpResponse(
                    status=200,
                    body=b'{"objects": [{"uid": "h2", "name": "h2", "type": "host"}], "from": 2, "to": 2, "total": 2}',
                ), None
            return RawHttpResponse(status=200, body=b"{}"), None

        client._transport._peer_cert_getter = lambda _h, _p: der
        client._transport._request_sender = _ok_sender
        res = await client.api_query("mds1", "show-hosts", domain="DomA")
        assert res.success is True
        assert list_sids_calls == 0
        assert dns_calls == 0
    finally:
        await client.close(logout=False)


@pytest.mark.spec("SCN-TRANS-017-1")
def test_algebraic_transport_failure_variants_and_contradictory_flag_rejection() -> None:
    """SCN-TRANS-017-1: TransportFailure variants project deterministic flags and reject contradictory args."""
    from arodonata.core.errors import (
        PostSendAmbiguous,
        PreConnectFailure,
        RateLimitTimeoutError,
        ReadTruncatedRetryable,
        RedirectRejected,
        ResponseOversized,
        resolve_transport_failure_flags,
    )

    assert resolve_transport_failure_flags(PreConnectFailure()) == ("connect", False, False)
    assert resolve_transport_failure_flags(PostSendAmbiguous(phase="read", is_timeout=True)) == ("read", True, False)
    assert resolve_transport_failure_flags(ReadTruncatedRetryable(phase="post-send")) == ("post-send", True, True)
    assert resolve_transport_failure_flags(RedirectRejected(status_code=302)) == ("post-send", True, False)
    assert resolve_transport_failure_flags(ResponseOversized(limit_bytes=1024, observed_bytes=2048)) == (
        "read",
        True,
        False,
    )

    # failure= works cleanly with zero legacy kwargs across all three exception classes
    e_pre = TransportError("pre", failure=PreConnectFailure())
    assert (e_pre.phase, e_pre.request_sent, e_pre.retryable_readonly_read) == ("connect", False, False)
    e_to = ApiTimeoutError("timeout", failure=PreConnectFailure(is_timeout=True), host="10.0.0.1", port=443)
    assert (e_to.phase, e_to.request_sent, e_to.retryable_readonly_read) == ("connect", False, False)
    e_rl = RateLimitTimeoutError("slot", failure=PreConnectFailure(is_timeout=True))
    assert (e_rl.phase, e_rl.request_sent, e_rl.retryable_readonly_read) == ("connect", False, False)

    # Legacy TransportError("dial refused", request_sent=False) resolves cleanly to connect/PreConnectFailure
    e_legacy = TransportError("dial refused", request_sent=False)
    assert (e_legacy.phase, e_legacy.request_sent, e_legacy.retryable_readonly_read) == ("connect", False, False)
    assert isinstance(e_legacy.failure, PreConnectFailure)

    # Contradictory combinations raise ValueError immediately
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", phase="connect", request_sent=True)
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", phase="read", request_sent=False)
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", request_sent=False, retryable_readonly_read=True)
    with pytest.raises(ValueError, match="Invalid"):
        TransportError("bad", phase="pre-send")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", failure=PreConnectFailure(), phase="read")
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", failure=PreConnectFailure(), request_sent=True)
    with pytest.raises(ValueError, match="Contradictory"):
        TransportError("bad", failure=PreConnectFailure(), retryable_readonly_read=True)
    with pytest.raises(ValueError, match="Contradictory"):
        ApiTimeoutError("bad", phase="connect", request_sent=True)
    with pytest.raises(ValueError, match="pre-connect"):
        RateLimitTimeoutError("bad", failure=PostSendAmbiguous())
    with pytest.raises(ValueError, match="pre-connect"):
        RateLimitTimeoutError("bad", phase="read")


@pytest.mark.spec("SCN-TRANS-017-3")
def test_pool_key_canonical_sni_and_scope_isolation() -> None:
    """SCN-TRANS-017-3: PoolKey canonicalizes IPv6/DNS hosts and isolates entries by scope and SNI."""
    from arodonata.adapters.checkpoint.connection_pool import PoolKey

    k1 = PoolKey.canonical("2001:0db8::1", 443, scope="s:a", tls_sni_host="MDS1.CORP.LOCAL")
    k2 = PoolKey.canonical("[2001:db8::1]", 443, scope="s:a", tls_sni_host="mds1.corp.local")
    k_other_sni = PoolKey.canonical("2001:db8::1", 443, scope="s:a", tls_sni_host="mds2.corp.local")
    assert k1 == k2
    assert k1 != k_other_sni

    clock = FakeClock(50.0)
    pool = VerifiedConnectionPool(monotonic_fn=clock)
    p1 = FakeSocketProtocol()
    p2 = FakeSocketProtocol()
    e1 = PooledSocketEntry(host="2001:0db8::1", port=443, fingerprint="AA", protocol=p1, last_used_at=50.0)
    e2 = PooledSocketEntry(host="2001:db8::1", port=443, fingerprint="AA", protocol=p2, last_used_at=50.0)
    assert pool.release_after_command(e1, "show-hosts", tls_sni_host="MDS1.CORP.LOCAL") is True
    assert pool.release_after_command(e2, "show-hosts", tls_sni_host="mds2.corp.local") is True
    assert pool.pooled_count("2001:db8::1", 443, tls_sni_host="mds1.corp.local") == 1
    assert pool.pooled_count("2001:db8::1", 443, tls_sni_host="mds2.corp.local") == 1
    got = pool.acquire_for_command("[2001:db8::1]", 443, "show-hosts", tls_sni_host="mds1.corp.local")
    assert got is e1
    assert pool.close_host("2001:db8::1", 443) == 1
    assert p2.closed is True
    assert p1.closed is False


@pytest.mark.spec("SCN-TRANS-018-1")
async def test_non_json_2xx_returns_redacted_failure_while_empty_2xx_succeeds(tmp_path: Path) -> None:
    """SCN-TRANS-018-1: Non-empty non-JSON 2xx fails closed with redacted raw_text; empty 2xx succeeds."""
    der, fp = _make_der("json-parse-server")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp}",
    )
    secret_sid = "secret_portal_sid_99999"
    responses: list[RawHttpResponse] = [
        RawHttpResponse(status=200, body=f"<html>Error sid={secret_sid}</html>".encode()),
        RawHttpResponse(status=200, body=b""),
        RawHttpResponse(status=204, body=b"   \n"),
        RawHttpResponse(status=503, body=f"<html>Down sid={secret_sid}</html>".encode()),
    ]
    calls = 0

    async def _sender(**_kw: Any) -> tuple[RawHttpResponse, None]:
        nonlocal calls
        calls += 1
        return responses[calls - 1], None

    transport = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        peer_cert_getter=lambda _h, _p: der,
        request_sender=_sender,
    )

    res_html = await transport.execute("10.0.0.1", "show-hosts", sid=secret_sid)
    assert res_html.success is False
    assert res_html.status_code == 200
    assert res_html.error_code == "invalid_json_response"
    assert "do not resend" in (res_html.error_message or "")
    assert secret_sid not in (res_html.error_message or "")
    assert secret_sid not in res_html.data["raw_text"]
    assert REDACTED_PLACEHOLDER in res_html.data["raw_text"]
    assert calls == 1  # no automatic resend

    res_empty = await transport.execute("10.0.0.1", "show-hosts", sid=secret_sid)
    assert res_empty.success is True and res_empty.data == {}
    res_ws = await transport.execute("10.0.0.1", "show-hosts", sid=secret_sid)
    assert res_ws.success is True and res_ws.data == {}

    res_503 = await transport.execute("10.0.0.1", "show-hosts", sid=secret_sid)
    assert res_503.success is False and res_503.status_code == 503
    assert secret_sid not in res_503.data["raw_text"]
    assert secret_sid not in (res_503.error_message or "")


@pytest.mark.spec("SCN-TRANS-018-2")
async def test_cancelled_error_closes_sockets_without_leaks_and_closes_broken_stream(tmp_path: Path) -> None:
    """SCN-TRANS-018-2: CancelledError closes transports/pooled entries, close_host preserves leased sockets, and broken streams close."""
    from unittest.mock import MagicMock

    from aiohttp.client_proto import ResponseHandler
    from aiohttp.client_reqrep import ClientRequest
    from yarl import URL

    from arodonata.adapters.checkpoint.connector import verify_transport_peer_certificate_async

    der_good, fp_good = _make_der("cancel-good")
    der_bad, _fp_bad = _make_der("cancel-bad")
    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "known.json",
        pinned_fingerprints=f"10.0.0.1:443={fp_good}",
    )

    # 1. CancelledError inside verify_transport_peer_certificate_async closes transport
    async def _cancelling_verify_der_async(*_a: Any, **_kw: Any) -> str:
        raise asyncio.CancelledError

    fake_transp = FakeAsyncioTransport(der_good)
    orig_verify_der_async = policy.verify_der_async
    policy.verify_der_async = _cancelling_verify_der_async  # type: ignore[method-assign]
    try:
        with pytest.raises(asyncio.CancelledError):
            await verify_transport_peer_certificate_async(
                fake_transp,  # type: ignore[arg-type]
                host="10.0.0.1",
                port=443,
                trust_policy=policy,
            )
        assert fake_transp.closed is True
    finally:
        policy.verify_der_async = orig_verify_der_async  # type: ignore[method-assign]

    # 2. CancelledError on pooled reuse in FingerprintTCPConnector.connect() closes pooled socket
    from arodonata.adapters.checkpoint.connection_pool import _transport_pool_ctx, _TransportPoolContext

    loop = asyncio.get_running_loop()
    pool = VerifiedConnectionPool(monotonic_fn=FakeClock(100.0))
    proto_cancel = ResponseHandler(loop)
    proto_cancel.is_connected = MagicMock(return_value=True)  # type: ignore[method-assign]
    proto_cancel.close = MagicMock()  # type: ignore[method-assign]
    pooled_entry = PooledSocketEntry(
        host="10.0.0.1",
        port=443,
        fingerprint=fp_good,
        protocol=proto_cancel,
        last_used_at=100.0,
    )
    assert pool.release_after_command(pooled_entry, "show-hosts") is True
    connector = FingerprintTCPConnector(trust_policy=policy, connection_pool=pool)

    async def _cancelling_verify_fp(*_a: Any, **_kw: Any) -> str:
        raise asyncio.CancelledError

    orig_verify_fp_async = policy.verify_fingerprint_async
    policy.verify_fingerprint_async = _cancelling_verify_fp  # type: ignore[method-assign]
    req = ClientRequest("POST", URL("https://10.0.0.1:443/web_api/show-hosts"), loop=loop)
    ctx_token = _transport_pool_ctx.set(_TransportPoolContext(command="show-hosts", tls_identity_host="10.0.0.1"))
    try:
        with pytest.raises(asyncio.CancelledError):
            await connector.connect(req, [], aiohttp.ClientTimeout(total=5.0))
        proto_cancel.close.assert_called_once()
    finally:
        _transport_pool_ctx.reset(ctx_token)
        policy.verify_fingerprint_async = orig_verify_fp_async  # type: ignore[method-assign]
        await connector.close()

    # 3. CancelledError in _execute_with_custom_sender closes pooled entry & does not evict unrelated idle entries
    pool3 = VerifiedConnectionPool(monotonic_fn=FakeClock(100.0))
    proto_active = FakeSocketProtocol()
    proto_idle = FakeSocketProtocol()
    entry_active = PooledSocketEntry(
        host="10.0.0.1", port=443, fingerprint=fp_good, protocol=proto_active, last_used_at=100.0
    )
    entry_idle = PooledSocketEntry(
        host="10.0.0.1", port=443, fingerprint=fp_good, protocol=proto_idle, last_used_at=100.0
    )
    assert pool3.release_after_command(entry_active, "show-hosts") is True
    assert pool3.release_after_command(entry_idle, "show-hosts") is True

    async def _cancelling_sender(**_kw: Any) -> tuple[RawHttpResponse, None]:
        raise asyncio.CancelledError

    transport3 = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        connection_pool=pool3,
        peer_cert_getter=lambda _h, _p: der_good,
        request_sender=_cancelling_sender,
    )
    with pytest.raises(asyncio.CancelledError):
        await transport3.execute("10.0.0.1", "show-hosts")
    assert proto_active.closed is True
    assert proto_idle.closed is False  # CancelledError only closes the active entry, not unrelated idle ones

    # 4. ServerIdentityError on new connection evicts idle host entries while leaving leased ones untouched
    pool4 = VerifiedConnectionPool(monotonic_fn=FakeClock(100.0))
    leased_proto = FakeSocketProtocol()
    leased_entry = PooledSocketEntry(
        host="10.0.0.1",
        port=443,
        fingerprint=fp_good,
        protocol=leased_proto,
        last_used_at=100.0,
        pool_scope="s:leased",
    )
    idle_sni_proto = FakeSocketProtocol()
    idle_sni_entry = PooledSocketEntry(
        host="10.0.0.1",
        port=443,
        fingerprint=fp_good,
        protocol=idle_sni_proto,
        last_used_at=100.0,
        pool_scope="s:other",
        tls_sni_host="alt.corp.local",
    )
    assert pool4.release_after_command(leased_entry, "show-hosts", session_scope="s:leased") is True
    assert (
        pool4.release_after_command(
            idle_sni_entry, "show-hosts", session_scope="s:other", tls_sni_host="alt.corp.local"
        )
        is True
    )
    acquired_leased = pool4.acquire_for_command("10.0.0.1", 443, "show-hosts", session_scope="s:leased")
    assert acquired_leased is leased_entry

    transport4 = ApiTransport(
        settings=ArodonataSettings(tls_trust="pinned"),
        trust_policy=policy,
        connection_pool=pool4,
        peer_cert_getter=lambda _h, _p: der_bad,
        request_sender=_cancelling_sender,
    )
    with pytest.raises(CertificateMismatchError):
        await transport4.execute("10.0.0.1", "show-hosts")
    assert idle_sni_proto.closed is True
    assert leased_proto.closed is False

    # 5. Response lacking streaming .content.read() closes response before raising ConfigurationError
    closed_broken_resp = False

    class _BrokenRespCtx:
        status = 200
        headers: dict[str, str] = {}
        content_length = None
        content = object()  # lacks .read()

        def close(self) -> None:
            nonlocal closed_broken_resp
            closed_broken_resp = True

        async def __aenter__(self) -> _BrokenRespCtx:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

    fake_sess = MagicMock()
    fake_sess.closed = False
    fake_sess.post = MagicMock(return_value=_BrokenRespCtx())
    transport5 = ApiTransport(settings=ArodonataSettings(tls_trust="pinned"), trust_policy=policy)
    transport5._session = fake_sess
    with pytest.raises(ConfigurationError, match="lacks a streaming content reader"):
        await transport5.execute("10.0.0.1", "show-hosts")
    assert closed_broken_resp is True
