"""Unit tests for optional AsyncSshGatewayCliAdapter (`arodonata[ssh]`) and host-key verifiers."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import asyncssh
import pytest

from arodonata import AsyncSshGatewayCliAdapter, GatewayCommandBundle, GatewayExecutionService
from arodonata.adapters.ssh.asyncssh_adapter import (
    KnownHostsSshVerifier,
    StrictSshHostKeyVerifier,
    TofuSshHostKeyVerifier,
    compute_ssh_host_key_fingerprint,
)
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import CertificateMismatchError, ServerIdentityError, UnknownServerCertificateError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator


@pytest.mark.spec("SCN-CLIENT-024-2")
def test_base_import_without_asyncssh_and_clear_importerror(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-CLIENT-024-2: Base `import arodonata` succeeds without asyncssh; constructing adapter instructs `arodonata[ssh]`."""
    # 1. Fresh Python process with asyncssh import blocked can import arodonata & construct settings
    probe_code = (
        "import sys\n"
        "sys.modules['asyncssh'] = None\n"
        "import arodonata\n"
        "assert arodonata.ArodonataSettings is not None\n"
        "from arodonata import AsyncSshGatewayCliAdapter\n"
        "try:\n"
        "    AsyncSshGatewayCliAdapter()\n"
        "except ImportError as exc:\n"
        "    assert 'arodonata[ssh]' in str(exc), str(exc)\n"
        "else:\n"
        "    raise AssertionError('Expected ImportError')\n"
    )
    proc = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr + proc.stdout

    # 2. Also verify in-process monkeypatch raises ImportError mentioning arodonata[ssh]
    monkeypatch.setitem(sys.modules, "asyncssh", None)
    with pytest.raises(ImportError, match=r"arodonata\[ssh\]"):
        AsyncSshGatewayCliAdapter()


@pytest.mark.spec("SCN-GWEXEC-007-1")
@pytest.mark.asyncio
async def test_ssh_pool_reuses_multiplexed_connection_evicts_idle_and_closes() -> None:
    """SCN-GWEXEC-007-1: Pool reuses single connection sequentially/concurrently, expires idle TTL, and closes cleanly."""
    now_clock = [100.0]
    created_conns: list[Any] = []

    class _FakeConn:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            self.run_calls: list[tuple[str, str]] = []

        def is_closed(self) -> bool:
            return self.closed

        async def run(self, cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
            self.run_calls.append((cmd, input))
            await asyncio.sleep(0.01)
            return SimpleNamespace(exit_status=0, stdout=f"conn-{self.idx}-ok\n", stderr="")

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    async def _connect_fn(host: str, **kwargs: Any) -> _FakeConn:
        _ = (host, kwargs)
        conn = _FakeConn(len(created_conns) + 1)
        created_conns.append(conn)
        return conn

    adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        idle_ttl=60.0,
        monotonic_fn=lambda: now_clock[0],
        connect_fn=_connect_fn,
    )
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-gw1",
        gateway_name="gw1",
        gateway_type="simple-gateway",
        node_uid="u-gw1",
        node_name="gw1",
        node_ipv4="192.0.2.10",
    )

    # Concurrent + sequential commands share connection #1
    r1, r2, r3 = await asyncio.gather(
        adapter.execute_command(target, "echo 1"),
        adapter.execute_command(target, "echo 2"),
        adapter.execute(target, "echo 3"),
    )
    assert r1.success and r2.success and r3.success
    assert len(created_conns) == 1
    assert len(created_conns[0].run_calls) == 3
    assert created_conns[0].run_calls[0][0] == "/bin/bash -s"

    # Idle TTL expiry creates connection #2 and closes connection #1
    now_clock[0] += 61.0
    r4 = await adapter.execute_command(target, "echo 4")
    assert r4.success and "conn-2-ok" in r4.stdout
    assert created_conns[0].closed is True
    assert len(created_conns) == 2

    await adapter.close()
    assert created_conns[1].closed is True


@pytest.mark.spec("SCN-GWEXEC-007-2")
@pytest.mark.asyncio
async def test_ssh_host_key_verification_fails_closed_without_cprid_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-GWEXEC-007-2: Host-key mismatch or unknown strict host raises ServerIdentityError without CPRID fallback."""
    key1 = asyncssh.generate_private_key("ssh-ed25519")
    key2 = asyncssh.generate_private_key("ssh-ed25519")
    raw1 = bytes(key1.export_public_key("openssh"))
    raw2 = bytes(key2.export_public_key("openssh"))
    fp1 = compute_ssh_host_key_fingerprint(raw1)
    fp2 = compute_ssh_host_key_fingerprint(raw2)
    assert fp1 != fp2

    kh_file = tmp_path / "ssh_known_hosts"

    # 1. TOFU records key1 on first contact, accepts key1, rejects altered key2
    tofu = TofuSshHostKeyVerifier(kh_file)
    tofu.verify("192.0.2.78", 22, "ssh-ed25519", fp1, raw1)
    tofu.verify("192.0.2.78", 22, "ssh-ed25519", fp1, raw1)
    with pytest.raises(CertificateMismatchError):
        tofu.verify("192.0.2.78", 22, "ssh-ed25519", fp2, raw2)

    # 2. KnownHosts accepts key1, rejects key2 and unknown host
    kh = KnownHostsSshVerifier(kh_file)
    kh.verify("192.0.2.78", 22, "ssh-ed25519", fp1, raw1)
    with pytest.raises(CertificateMismatchError):
        kh.verify("192.0.2.78", 22, "ssh-ed25519", fp2, raw2)
    with pytest.raises(UnknownServerCertificateError):
        kh.verify("192.0.2.99", 22, "ssh-ed25519", fp1, raw1)

    # 3. Strict rejects unknown host and accepts pinned fingerprint
    strict = StrictSshHostKeyVerifier(kh_file, pinned_fingerprints={"192.0.2.55:2222": fp1})
    strict.verify("192.0.2.55", 2222, "ssh-ed25519", fp1, raw1)
    with pytest.raises(CertificateMismatchError):
        strict.verify("192.0.2.55", 2222, "ssh-ed25519", fp2, raw2)
    with pytest.raises(UnknownServerCertificateError):
        strict.verify("192.0.2.88", 22, "ssh-ed25519", fp1, raw1)

    # 4. End-to-end with asyncssh.connect mocked to trigger validate_host_public_key and GatewayExecutionService
    async def _fake_asyncssh_connect(**kwargs: Any) -> Any:
        factory = kwargs["client_factory"]
        client = factory()
        allowed = client.validate_host_public_key("192.0.2.78", "192.0.2.78", 22, key2)
        if not allowed:
            raise asyncssh.HostKeyNotVerifiable("host key verification failed")
        raise AssertionError("Should not succeed on mismatched host key")  # pragma: no cover

    monkeypatch.setattr(asyncssh, "connect", _fake_asyncssh_connect)

    cprid_calls: list[str] = []

    class _SpyApi:
        async def api_call(self, _m: str, cmd: str, *a: Any, **kw: Any) -> ApiCallResult:
            _ = (a, kw)
            cprid_calls.append(cmd)
            return ApiCallResult(success=True, data={})

        async def api_query(self, *a: Any, **kw: Any) -> ApiQueryResult:
            _ = (a, kw)
            return ApiQueryResult(success=True, objects=[])

        async def create_dedicated_session(self, *a: Any, **kw: Any) -> tuple[str, str]:
            _ = (a, kw)
            return "sid", "10.0.0.1"

        async def logout_sid(self, *a: Any, **kw: Any) -> bool:
            _ = (a, kw)
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            _ = logout

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        gateway_ssh_host_key_policy="strict",
        gateway_ssh_known_hosts_path=str(kh_file),
    )
    adapter = AsyncSshGatewayCliAdapter(settings=settings)
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = _SpyApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        exec_svc = GatewayExecutionService(
            settings=settings,
            api=api,
            cache=cache,
            asset_service=asset_svc,
            gateway_cli=adapter,
        )
        await cache.replace_domain_assets(
            "mds1",
            "DomA",
            [
                Asset.from_cp_dict(
                    "mds1",
                    "DomA",
                    {"uid": "u1", "name": "exl-78", "type": "simple-gateway", "ipv4-address": "192.0.2.78"},
                )
            ],
        )
        with pytest.raises(ServerIdentityError):
            await exec_svc.collect_gateway_commands(
                GatewayCommandBundle(name="chk", commands={"v": "fw ver"}),
                mgmt_name="mds1",
                domains=["DomA"],
                fallback=True,
            )
        assert cprid_calls == []
    finally:
        await adapter.close()
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-007-3")
@pytest.mark.asyncio
async def test_broken_pooled_connection_evicts_and_retries_once_on_smo_failover() -> None:
    """SCN-GWEXEC-007-3: Stale pooled connection retries once for declarative bundles/ChannelOpenError, never ad-hoc post-dispatch."""
    conns: list[Any] = []
    secret_pw = "SshSecretPass!42"

    class _FailoverConn:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            self.calls = 0

        def is_closed(self) -> bool:
            return self.closed

        async def run(self, cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
            _ = (cmd, input)
            self.calls += 1
            if self.idx == 1 and self.calls == 2:
                raise BrokenPipeError("SMO VIP failed over; broken pipe")
            return SimpleNamespace(exit_status=0, stdout=f"member-ok-{self.idx}\n", stderr="")

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    async def _connect_fn(host: str, **kwargs: Any) -> _FailoverConn:
        _ = (host, kwargs)
        c = _FailoverConn(len(conns) + 1)
        conns.append(c)
        return c

    adapter = AsyncSshGatewayCliAdapter(username="admin", password=secret_pw, connect_fn=_connect_fn)
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-smo",
        gateway_name="sgsin-vsn8220-78",
        gateway_type="simple-gateway",
        node_uid="u-smo",
        node_name="sgsin-vsn8220-78",
        node_ipv4="192.0.2.78",
    )
    bundle = GatewayCommandBundle(name="failover-chk", commands={"v": "echo after-failover"})

    first = await adapter.execute(target, "echo warm", bundle=bundle)
    assert first.success and "member-ok-1" in first.stdout

    # Second call with declarative bundle reuses conn #1, hits BrokenPipeError, evicts conn #1, opens conn #2 and succeeds!
    second = await adapter.execute(target, "echo after-failover", bundle=bundle)
    assert second.success and "member-ok-2" in second.stdout
    assert conns[0].closed is True
    assert len(conns) == 2

    # Ad-hoc script (bundle=None) hitting post-dispatch BrokenPipeError MUST evict without re-executing!
    async def _adhoc_broken(cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
        _ = (cmd, input)
        raise BrokenPipeError("mid-stream disconnect")

    conns[1].run = _adhoc_broken  # type: ignore[method-assign]
    adhoc_res = await adapter.execute(target, "echo adhoc-once")
    assert adhoc_res.success is False
    assert conns[1].closed is True
    assert len(conns) == 2  # Never opened conn #3 for ad-hoc post-dispatch retry!

    # Pre-exec ChannelOpenError on reused connection retries once even for bundle=None
    pre_exec_calls = 0

    async def _pre_exec_conn_factory(host: str, **kwargs: Any) -> _FailoverConn:
        nonlocal pre_exec_calls
        _ = (host, kwargs)
        c = _FailoverConn(len(conns) + 1)
        conns.append(c)
        if pre_exec_calls == 0:
            orig_run = c.run

            async def _run_with_chan_err(cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
                nonlocal pre_exec_calls
                pre_exec_calls += 1
                if pre_exec_calls == 2:
                    raise asyncssh.ChannelOpenError(1, "open failed")
                return await orig_run(cmd, input=input)

            c.run = _run_with_chan_err  # type: ignore[method-assign]
        return c

    adapter._connect_fn = _pre_exec_conn_factory
    warm_adhoc = await adapter.execute(target, "echo warm-chan")
    assert warm_adhoc.success is True
    retry_chan = await adapter.execute(target, "echo retry-chan")
    assert retry_chan.success is True
    assert len(conns) == 4

    # Scrubbing check when even fresh retry fails on bundle
    fail_all = [False]

    async def _maybe_fail_connect(host: str, **kwargs: Any) -> _FailoverConn:
        c = await _connect_fn(host, **kwargs)
        if fail_all[0]:

            async def _broken(cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
                _ = (cmd, input)
                raise BrokenPipeError(f"rejected password={secret_pw}")

            c.run = _broken  # type: ignore[method-assign]
        return c

    adapter._connect_fn = _maybe_fail_connect
    fail_all[0] = True
    pooled_conn = conns[-1]
    pooled_conn.run = (await _maybe_fail_connect("192.0.2.78")).run  # type: ignore[method-assign]
    third = await adapter.execute(target, "echo fail", bundle=bundle)
    assert third.success is False
    assert secret_pw not in (third.error_message or "")
    assert secret_pw not in third.stderr
    await adapter.close()


def test_ssh_known_hosts_parsing_fingerprints_and_settings_edge_cases(tmp_path: Path) -> None:
    """Cover non-22 ports, malformed known_hosts lines, empty/bad keys, Strict verifier, and settings secrets."""
    from arodonata.adapters.ssh.asyncssh_adapter import (
        StrictSshHostKeyVerifier,
        _host_tokens,
        _is_stale_connection_error,
        _parse_known_hosts_entries,
        _primary_host_token,
        compute_ssh_host_key_fingerprint,
    )
    from arodonata.core.errors import TrustStoreError, UnknownServerCertificateError

    with pytest.raises(TrustStoreError):
        compute_ssh_host_key_fingerprint(b"")
    with pytest.raises(TrustStoreError):
        compute_ssh_host_key_fingerprint(b"ssh-ed25519 !!!invalid-base64!!!")

    assert _primary_host_token("10.0.0.1", 2222) == "[10.0.0.1]:2222"
    assert _host_tokens("10.0.0.1", 2222) == ("[10.0.0.1]:2222",)

    kh_file = tmp_path / "known_hosts"
    valid_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    kh_file.write_text(
        "\n".join(
            [
                "",
                "# comment",
                "@cert-authority * ssh-ed25519 " + valid_b64,
                "short line",
                "|1|hashed|host ssh-ed25519 " + valid_b64,
                "badhost ssh-ed25519 !!!invalid!!!",
                "[10.0.0.9]:2222 ssh-ed25519 " + valid_b64,
            ]
        ),  # intentionally no trailing newline
        encoding="utf-8",
    )
    entries = _parse_known_hosts_entries(kh_file)
    assert "[10.0.0.9]:2222" in entries
    assert _parse_known_hosts_entries(tmp_path / "nonexistent") == {}

    strict = StrictSshHostKeyVerifier(known_hosts_path=kh_file)
    with pytest.raises(UnknownServerCertificateError):
        strict.verify("10.0.0.99", 2222, "ssh-ed25519", "SHA256:unknown", b"raw")

    assert _is_stale_connection_error(OSError("reset"), None) is True
    assert _is_stale_connection_error(TimeoutError("tmo"), None) is False

    # Construct adapter from settings secrets and client_keys without calling connect()
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("dummy", encoding="utf-8")
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="127.0.0.1",
        api_key="k",
        gateway_ssh_username="admin",
        gateway_ssh_password="pw",
        gateway_ssh_passphrase="pp",
        gateway_ssh_key_path=str(key_file),
    )

    async def _noop_connect(*_a: Any, **_kw: Any) -> Any:
        return None

    adapter = AsyncSshGatewayCliAdapter(settings, connect_fn=_noop_connect)
    assert adapter._password == "pw"
    assert adapter._passphrase == "pp"
    assert adapter._client_keys == [str(key_file)]


@pytest.mark.asyncio
async def test_real_asyncssh_server_enforces_host_key_verification_and_tofu_lock_timeout(tmp_path: Path) -> None:
    """Verify real asyncssh handshake invokes validate_host_public_key and non-blocking TOFU lock times out."""
    import fcntl

    import asyncssh

    from arodonata.adapters.ssh.asyncssh_adapter import TofuSshHostKeyVerifier
    from arodonata.core.errors import CertificateMismatchError, TrustStoreError, UnknownServerCertificateError

    # 1. Verify TofuSshHostKeyVerifier uses non-blocking flock with timeout
    kh_lock_test = tmp_path / "tofu_lock_kh"
    lock_file = tmp_path / ".tofu_lock_kh.lock"
    fh = lock_file.open("a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        verifier_tmo = TofuSshHostKeyVerifier(kh_lock_test, lock_timeout=0.05)
        with pytest.raises(TrustStoreError, match="Timed out waiting for SSH known_hosts lock"):
            verifier_tmo.verify("10.0.0.5", 22, "ssh-ed25519", "SHA256:abc", b"raw-key")
    finally:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fh.close()

    # 2. Spin up real loopback asyncssh servers and connect via AsyncSshGatewayCliAdapter (no connect_fn mock!)
    key1 = asyncssh.generate_private_key("ssh-ed25519")
    key2 = asyncssh.generate_private_key("ssh-ed25519")

    class _TestSshServer(asyncssh.SSHServer):
        def begin_auth(self, username: str) -> bool:
            _ = username
            return True

        def password_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            return username == "admin" and password == "secret"

    async def _process_factory(process: asyncssh.SSHServerProcess[str]) -> None:
        await process.stdin.read()
        process.stdout.write("real-ssh-ok\n")
        process.exit(0)

    server1 = await asyncssh.create_server(
        _TestSshServer,
        "127.0.0.1",
        0,
        server_host_keys=[key1],
        process_factory=_process_factory,
    )
    port = int(server1.sockets[0].getsockname()[1])
    kh_path = tmp_path / "real_known_hosts"
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-real",
        gateway_name="real-gw",
        gateway_type="simple-gateway",
        node_uid="u-real",
        node_name="127.0.0.1",
        node_ipv4="127.0.0.1",
        ssh_port=port,
    )

    try:
        # Strict/pinned policy MUST reject unknown host (proves known_hosts=([], [], []) triggers hook!)
        pinned_adapter = AsyncSshGatewayCliAdapter(
            username="admin",
            password="secret",
            host_key_policy="pinned",
            known_hosts_path=kh_path,
        )
        try:
            with pytest.raises(UnknownServerCertificateError):
                await pinned_adapter.execute_command(target, "echo hi")
        finally:
            await pinned_adapter.close()

        # TOFU persists server1 key on first connect and succeeds on subsequent lock-free connect
        tofu_adapter = AsyncSshGatewayCliAdapter(
            username="admin",
            password="secret",
            host_key_policy="tofu",
            known_hosts_path=kh_path,
        )
        try:
            res1 = await tofu_adapter.execute_command(target, "echo hi")
            assert res1.success and "real-ssh-ok" in res1.stdout
            assert kh_path.is_file()
            res2 = await tofu_adapter.execute_command(target, "echo again")
            assert res2.success and "real-ssh-ok" in res2.stdout
        finally:
            await tofu_adapter.close()
    finally:
        server1.close()
        await server1.wait_closed()

    # Replace server with key2 on the same host/port -> MUST fail closed with CertificateMismatchError!
    server2 = await asyncssh.create_server(
        _TestSshServer,
        "127.0.0.1",
        port,
        server_host_keys=[key2],
        process_factory=_process_factory,
    )
    try:
        tofu_mismatch = AsyncSshGatewayCliAdapter(
            username="admin",
            password="secret",
            host_key_policy="tofu",
            known_hosts_path=kh_path,
        )
        try:
            with pytest.raises(CertificateMismatchError):
                await tofu_mismatch.execute_command(target, "echo mitm")
        finally:
            await tofu_mismatch.close()
    finally:
        server2.close()
        await server2.wait_closed()


@pytest.mark.spec("SCN-GWEXEC-008-4")
@pytest.mark.asyncio
async def test_ssh_adapter_closed_state_trust_store_symlink_and_mode_hygiene(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-GWEXEC-008-4 (DA-022, DA-029): Closed adapter fails closed, key extract raises TrustStoreError, symlink/perms rejected."""
    import os

    from arodonata.core.errors import TrustStoreError

    # 1. Symlinked known_hosts / lock path and unsafe directory permissions fail closed
    unsafe_dir = tmp_path / "open_ssh_dir"
    unsafe_dir.mkdir(mode=0o777)
    os.chmod(unsafe_dir, 0o777)
    kh_in_unsafe = unsafe_dir / "known_hosts"
    adapter_unsafe = AsyncSshGatewayCliAdapter(
        username="admin",
        password="secret",
        host_key_policy="tofu",
        known_hosts_path=kh_in_unsafe,
    )
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        node_uid="u-1",
        node_name="gw-1",
        node_ipv4="127.0.0.1",
        node_ssh_port=2222,
    )
    with pytest.raises(TrustStoreError):
        await adapter_unsafe.execute_command(target, "echo hi")
    await adapter_unsafe.close()

    # 2. Closed adapter rejects subsequent execute_command fail-closed
    safe_dir = tmp_path / "safe_ssh"
    safe_dir.mkdir(mode=0o700)
    kh_sym = safe_dir / "known_hosts"
    real_kh = tmp_path / "target_kh"
    real_kh.write_text("", encoding="utf-8")
    kh_sym.symlink_to(real_kh)
    sym_adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        password="secret",
        host_key_policy="strict",
        known_hosts_path=kh_sym,
    )
    with pytest.raises(TrustStoreError):
        await sym_adapter.execute_command(target, "echo hi")

    await sym_adapter.close()
    res_closed = await sym_adapter.execute_command(target, "echo hi")
    assert res_closed.success is False
    assert "closed" in (res_closed.error_message or "").lower()

    # 3. Corrupted server host key raises TrustStoreError instead of leaking raw parsing error
    kh_ok = safe_dir / "known_hosts_real"
    adapter_ok = AsyncSshGatewayCliAdapter(
        username="admin",
        password="secret",
        host_key_policy="tofu",
        known_hosts_path=kh_ok,
    )

    class _BadKey:
        def export_public_key(self, *_a: Any, **_kw: Any) -> bytes:
            raise ValueError("corrupted key bytes")

    async def _bad_connect(**kwargs: Any) -> Any:
        factory = kwargs["client_factory"]
        client = factory()
        client.validate_host_public_key("127.0.0.1", "127.0.0.1", 22, _BadKey())
        raise AssertionError("unreachable")  # pragma: no cover

    monkeypatch.setattr(asyncssh, "connect", _bad_connect)
    with pytest.raises(TrustStoreError):
        await adapter_ok.execute_command(target, "echo hi")
    await adapter_ok.close()


@pytest.mark.spec("SCN-GWEXEC-011-1", "SCN-GWEXEC-011-4", "SCN-GWEXEC-011-5")
@pytest.mark.asyncio
async def test_ssh_signal_exit_timeout_max_output_and_cancellation_safe_close() -> None:
    """SCN-GWEXEC-011-1/4/5: fail-closed signal/timeout, bounded cap, run-only refusal, cancel-safe close."""
    from arodonata.core.errors import ValidationError

    class _FakeConn:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.closed = False
            self.run_calls = 0

        def is_closed(self) -> bool:
            return self.closed

        async def run(self, cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
            _ = (cmd, input)
            self.run_calls += 1
            if self.mode == "signal":
                return SimpleNamespace(
                    exit_status=None, exit_signal=("TERM", False, "killed", ""), stdout="part", stderr=""
                )
            if self.mode == "timeout":
                await asyncio.sleep(0.2)
                return SimpleNamespace(exit_status=0, stdout="late", stderr="")
            if self.mode == "big":
                return SimpleNamespace(exit_status=0, stdout="X" * 200, stderr="")
            return SimpleNamespace(exit_status=0, stdout="ok", stderr="")

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            if self.mode == "slow_close":
                await asyncio.sleep(0.05)

    modes: list[str] = ["signal"]
    created: list[_FakeConn] = []

    async def _connect_fn(host: str, **kwargs: Any) -> _FakeConn:
        _ = (host, kwargs)
        c = _FakeConn(modes[0])
        created.append(c)
        return c

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-1",
        gateway_name="gw1",
        gateway_type="simple-gateway",
        node_uid="u-1",
        node_name="gw1",
        node_ipv4="192.0.2.10",
    )

    # 1. exit_status=None with exit_signal=("TERM", ...) fails closed with 128 + 15 = 143
    adapter_sig = AsyncSshGatewayCliAdapter(username="admin", connect_fn=_connect_fn)
    res_sig = await adapter_sig.execute(target, "echo hi")
    assert res_sig.success is False
    assert res_sig.error_code == "ssh_signal_terminated"
    assert res_sig.exit_code == 143
    assert "TERM" in (res_sig.error_message or "")
    await adapter_sig.close()

    # 2. TimeoutError -> error_code="ssh_timeout" with non-empty stderr/error_message
    modes[0] = "timeout"
    adapter_tmo = AsyncSshGatewayCliAdapter(username="admin", connect_fn=_connect_fn)
    res_tmo = await adapter_tmo.execute(target, "sleep 5", timeout=0.02)
    assert res_tmo.success is False
    assert res_tmo.error_code == "ssh_timeout"
    assert res_tmo.stderr.strip() != ""
    assert (res_tmo.error_message or "").strip() != ""
    await adapter_tmo.close()

    # 3a. SCN-GWEXEC-011-5: a run-only connection (no create_process) with max_output_bytes configured refuses
    #     the bounded work pre-dispatch fail-closed, without ever invoking conn.run (DA-013).
    modes[0] = "big"
    adapter_cap = AsyncSshGatewayCliAdapter(username="admin", max_output_bytes=32, connect_fn=_connect_fn)
    res_cap = await adapter_cap.execute(target, "cat big")
    assert res_cap.success is False
    assert res_cap.error_code == "ssh_bounded_streaming_unsupported"
    assert res_cap.dispatch_phase == "pre_dispatch"
    assert created[-1].run_calls == 0
    assert res_cap.stdout == ""
    assert (res_cap.error_message or "").strip() != ""

    # 3b. The same run-only connection without a configured cap still executes via conn.run.
    adapter_nocap = AsyncSshGatewayCliAdapter(username="admin", connect_fn=_connect_fn)
    res_big_free = await adapter_nocap.execute(target, "cat big")
    assert res_big_free.success is True
    assert res_big_free.stdout == "X" * 200
    await adapter_nocap.close()

    # 3c. create_process connections still fail closed on the byte cap even if a sibling stream stalls open.

    class _HangingStderrStream:
        async def read(self, _n: int) -> str:
            await asyncio.sleep(10)
            return ""

    class _OverflowStdoutStream:
        async def read(self, _n: int) -> str:
            return "X" * 128

    class _StallProc:
        def __init__(self) -> None:
            self.stdin = SimpleNamespace(write=lambda _s: None, write_eof=lambda: None)
            self.stdout = _OverflowStdoutStream()
            self.stderr = _HangingStderrStream()
            self.exit_status = None
            self.closed = False

        async def wait(self) -> None:
            await asyncio.sleep(10)

        def close(self) -> None:
            self.closed = True

    stall_proc = _StallProc()

    async def _stall_conn_fn(*_a: Any, **_kw: Any) -> SimpleNamespace:
        return SimpleNamespace(
            is_closed=lambda: False,
            create_process=lambda _cmd: asyncio.sleep(0, result=stall_proc),
            close=lambda: None,
            wait_closed=lambda: asyncio.sleep(0),
        )

    adapter_stall = AsyncSshGatewayCliAdapter(username="admin", max_output_bytes=16, connect_fn=_stall_conn_fn)
    res_stall = await asyncio.wait_for(adapter_stall.execute(target, "yes", timeout=2.0), timeout=0.5)
    assert res_stall.success is False
    assert res_stall.error_code == "ssh_output_limit_exceeded"
    assert stall_proc.closed is True
    await adapter_stall.close()

    # 3d. The cap also fails closed when both stream readers complete in the same wait batch (empty `pending`):
    #     the truncation return must not sit inside `if pending:` or the result would fall through to success.

    class _ClosedStderrStream:
        async def read(self, _n: int) -> str:
            return ""

    class _BothDoneProc:
        def __init__(self) -> None:
            self.stdin = SimpleNamespace(write=lambda _s: None, write_eof=lambda: None)
            self.stdout = _OverflowStdoutStream()
            self.stderr = _ClosedStderrStream()
            self.exit_status = 0
            self.closed = False

        async def wait(self) -> None:
            await asyncio.sleep(0)

        def close(self) -> None:
            self.closed = True

    both_proc = _BothDoneProc()

    async def _both_conn_fn(*_a: Any, **_kw: Any) -> SimpleNamespace:
        return SimpleNamespace(
            is_closed=lambda: False,
            create_process=lambda _cmd: asyncio.sleep(0, result=both_proc),
            close=lambda: None,
            wait_closed=lambda: asyncio.sleep(0),
        )

    adapter_both = AsyncSshGatewayCliAdapter(username="admin", max_output_bytes=16, connect_fn=_both_conn_fn)
    res_both = await asyncio.wait_for(adapter_both.execute(target, "yes", timeout=2.0), timeout=1.0)
    assert res_both.success is False
    assert res_both.error_code == "ssh_output_limit_exceeded"
    assert res_both.dispatch_phase == "post_dispatch"
    assert res_both.exit_code == 1
    assert "max_output_bytes=16" in (res_both.error_message or "")
    await adapter_both.close()
    await adapter_cap.close()

    # 4. Constructor & execute validation checks (bool/bounds/NUL)
    with pytest.raises(ValidationError):
        AsyncSshGatewayCliAdapter(port=True, connect_fn=_connect_fn)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AsyncSshGatewayCliAdapter(connect_timeout=float("nan"), connect_fn=_connect_fn)
    with pytest.raises(ValidationError):
        AsyncSshGatewayCliAdapter(max_output_bytes=0, connect_fn=_connect_fn)
    with pytest.raises(ValidationError):
        await adapter_cap.execute(target, "echo hi", allow_stale_retry="yes")  # type: ignore[arg-type]

    # 5. Cancellation-safe close() closes ALL pooled connections before propagating CancelledError
    modes[0] = "slow_close"
    c1, c2 = _FakeConn("slow_close"), _FakeConn("slow_close")

    async def _two_conns(host: str, **kwargs: Any) -> _FakeConn:
        _ = kwargs
        return c1 if host == "192.0.2.11" else c2

    adapter_close = AsyncSshGatewayCliAdapter(username="admin", connect_fn=_two_conns)
    t1 = target.model_copy(update={"node_ipv4": "192.0.2.11"})
    t2 = target.model_copy(update={"node_ipv4": "192.0.2.12"})
    await adapter_close.execute(t1, "echo 1")
    await adapter_close.execute(t2, "echo 2")

    close_task = asyncio.create_task(adapter_close.close())
    await asyncio.sleep(0.01)
    close_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await close_task
    assert c1.closed is True and c2.closed is True


@pytest.mark.spec("SCN-GWEXEC-011-2", "SCN-GWEXEC-011-3")
@pytest.mark.asyncio
async def test_ssh_peer_address_policy_loopback_logical_host_and_tofu_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-GWEXEC-011-2/3: PeerAddressPolicy pins IP while recording logical host in known_hosts; multi-host TOFU overlaps."""
    from arodonata import PeerAddressBlockedError, PeerAddressPolicy
    from arodonata.core.errors import TrustStoreError

    key1 = asyncssh.generate_private_key("ssh-ed25519")

    class _LoopbackSshServer(asyncssh.SSHServer):
        def begin_auth(self, username: str) -> bool:
            _ = username
            return True

        def password_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            return username == "admin" and password == "secret"

    async def _process_factory(process: asyncssh.SSHServerProcess[str]) -> None:
        await process.stdin.read()
        process.stdout.write("pinned-ok\n")
        process.exit(0)

    server = await asyncssh.create_server(
        _LoopbackSshServer,
        "127.0.0.1",
        0,
        server_host_keys=[key1],
        process_factory=_process_factory,
    )
    port = int(server.sockets[0].getsockname()[1])
    kh_path = tmp_path / "pinned_known_hosts"
    policy = PeerAddressPolicy(
        pinned_ips={"gw-pinned.corp": ["127.0.0.1"]},
        require_pinned_hostnames=True,
    )
    adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        password="secret",
        host_key_policy="tofu",
        known_hosts_path=kh_path,
        peer_address_policy=policy,
    )
    try:
        # 1. Allowed pinned hostname connects to 127.0.0.1 but stores logical hostname in known_hosts
        t_ok = GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="DomA",
            gateway_uid="u-pin",
            gateway_name="gw-pinned.corp",
            gateway_type="simple-gateway",
            node_uid="u-pin",
            node_name="gw-pinned.corp",
            ssh_port=port,
        )
        res = await adapter.execute(t_ok, "echo hi")
        assert res.success and "pinned-ok" in res.stdout
        kh_text = kh_path.read_text(encoding="utf-8")
        assert f"[gw-pinned.corp]:{port}" in kh_text
        assert f"[127.0.0.1]:{port}" not in kh_text

        # 2. Unpinned / blocked hostname fails closed with PeerAddressBlockedError
        t_evil = t_ok.model_copy(update={"node_name": "evil.corp", "gateway_uid": "u-evil"})
        with pytest.raises(PeerAddressBlockedError):
            await adapter.execute(t_evil, "echo blocked")

        # 3. Distinct hosts under TOFU overlap concurrently without serializing behind one known_hosts lock
        in_flight = 0
        max_in_flight = 0
        orig_connect = asyncssh.connect

        async def _overlapping_connect(**kwargs: Any) -> Any:
            nonlocal in_flight, max_in_flight
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            await asyncio.sleep(0.03)
            try:
                return await orig_connect(**kwargs)
            finally:
                in_flight -= 1

        monkeypatch.setattr(asyncssh, "connect", _overlapping_connect)
        kh_multi = tmp_path / "multi_known_hosts"
        multi_policy = PeerAddressPolicy(
            pinned_ips={"host-a.corp": ["127.0.0.1"], "host-b.corp": ["127.0.0.1"]},
            require_pinned_hostnames=True,
        )
        multi_adapter = AsyncSshGatewayCliAdapter(
            username="admin",
            password="secret",
            host_key_policy="tofu",
            known_hosts_path=kh_multi,
            peer_address_policy=multi_policy,
        )
        try:
            r_a, r_b = await asyncio.gather(
                multi_adapter.execute(
                    t_ok.model_copy(update={"node_name": "host-a.corp", "gateway_uid": "a"}), "echo a"
                ),
                multi_adapter.execute(
                    t_ok.model_copy(update={"node_name": "host-b.corp", "gateway_uid": "b"}), "echo b"
                ),
            )
            assert r_a.success and r_b.success
            assert max_in_flight == 2
        finally:
            await multi_adapter.close()
    finally:
        await adapter.close()
        server.close()
        await server.wait_closed()

    # 4. StrictSshHostKeyVerifier rejects broken symlinks and host/key_type newline injection
    broken_sym = tmp_path / "broken_kh"
    broken_sym.symlink_to(tmp_path / "does_not_exist")
    strict_sym = StrictSshHostKeyVerifier(broken_sym)
    with pytest.raises(TrustStoreError):
        strict_sym.verify("10.0.0.1", 22, "ssh-ed25519", "SHA256:abc", b"raw")

    tofu_inj = TofuSshHostKeyVerifier(tmp_path / "inj_kh")
    with pytest.raises(TrustStoreError):
        tofu_inj.verify("10.0.0.1\nevil.com", 22, "ssh-ed25519", "SHA256:abc", b"raw")
    with pytest.raises(TrustStoreError):
        tofu_inj.verify("10.0.0.1", 22, "ssh-ed25519\nevil", "SHA256:abc", b"raw")


@pytest.mark.spec("SCN-GWEXEC-007-3")
@pytest.mark.asyncio
async def test_stale_retry_reconnect_and_post_dispatch_channel_open_phase_classification() -> None:
    """SCN-GWEXEC-007-3 (DA-031): stale-retry reconnect preserves pre_dispatch + connect_timeout; post-dispatch retry never flips to pre_dispatch."""
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-retry",
        gateway_name="retry-gw",
        gateway_type="simple-gateway",
        node_uid="u-retry",
        node_name="retry-gw",
        node_ipv4="192.0.2.55",
    )

    # Direction 1: reused conn raises pre-exec ChannelOpenError; reconnect fails (fresh_entry is None) with TimeoutError
    class _FirstOkThenChannelOpenConn:
        def __init__(self) -> None:
            self.calls = 0

        def is_closed(self) -> bool:
            return False

        async def run(self, command: str, *, input: str | None = None) -> SimpleNamespace:
            _ = (command, input)
            self.calls += 1
            if self.calls == 1:
                return SimpleNamespace(stdout="warmed\n", stderr="", exit_status=0, exit_signal=None)
            raise asyncssh.ChannelOpenError(1, "channel open refused")

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    connect_count = 0

    async def _connect_then_timeout(*_a: Any, **_kw: Any) -> _FirstOkThenChannelOpenConn:
        nonlocal connect_count
        connect_count += 1
        if connect_count == 1:
            return _FirstOkThenChannelOpenConn()
        raise TimeoutError()

    adapter_pre = AsyncSshGatewayCliAdapter(
        username="admin",
        connect_timeout=7.5,
        connect_fn=_connect_then_timeout,
    )
    try:
        warm = await adapter_pre.execute(target, "echo warm", timeout=42.0)
        assert warm.success is True
        res_reconnect = await adapter_pre.execute(target, "echo probe", timeout=42.0)
        assert res_reconnect.success is False
        assert res_reconnect.error_code == "ssh_timeout"
        assert res_reconnect.dispatch_phase == "pre_dispatch"
        assert "7.5s" in (res_reconnect.stderr or "")
        assert "42s" not in (res_reconnect.stderr or "")
    finally:
        await adapter_pre.close()

    # Direction 2: reused conn raises post-dispatch BrokenPipeError with allow_stale_retry=True;
    # fresh conn raises ChannelOpenError -> must remain post_dispatch (never flipped to pre_dispatch)
    class _BrokenThenChannelOpenConn:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.calls = 0

        def is_closed(self) -> bool:
            return False

        async def run(self, command: str, *, input: str | None = None) -> SimpleNamespace:
            _ = (command, input)
            self.calls += 1
            if self.mode == "first":
                if self.calls == 1:
                    return SimpleNamespace(stdout="warmed\n", stderr="", exit_status=0, exit_signal=None)
                raise BrokenPipeError("peer reset mid-stream")
            raise asyncssh.ChannelOpenError(1, "fresh channel open refused")

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    conn_idx = 0

    async def _connect_post_then_chan(*_a: Any, **_kw: Any) -> _BrokenThenChannelOpenConn:
        nonlocal conn_idx
        conn_idx += 1
        return _BrokenThenChannelOpenConn("first" if conn_idx == 1 else "second")

    adapter_post = AsyncSshGatewayCliAdapter(
        username="admin",
        connect_timeout=5.0,
        connect_fn=_connect_post_then_chan,
    )
    try:
        assert (await adapter_post.execute(target, "echo warm", timeout=30.0)).success is True
        res_post = await adapter_post.execute(target, "echo retry", timeout=30.0, allow_stale_retry=True)
        assert res_post.success is False
        assert res_post.dispatch_phase == "post_dispatch"
    finally:
        await adapter_post.close()
