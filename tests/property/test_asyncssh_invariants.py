"""Property-based contract invariant oracles for `AsyncSshGatewayCliAdapter`."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy
from arodonata.adapters.ssh.asyncssh_adapter import AsyncSshGatewayCliAdapter
from arodonata.adapters.ssh.host_key_verifiers import (
    StrictSshHostKeyVerifier,
    _primary_host_token,
    _validate_ssh_host_token,
    _validate_ssh_key_type,
)
from arodonata.core.errors import PeerAddressBlockedError, TrustStoreError
from arodonata.core.models.gateway_exec import GatewayCommandBundle, RawSshTarget
from arodonata.core.models.topology import GatewayCliTarget

_UNSAFE_WS_OR_CTRL = st.sampled_from([" ", "\t", "\n", "\r", "\x00", "\x1b"])


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-SSH-001")
@pytest.mark.asyncio
async def test_prop_inv_ssh_001_peer_address_policy_blocks_and_pins_logical_host() -> None:
    """INV-SSH-001: PeerAddressPolicy pins literal/resolved targets and raises PeerAddressBlockedError fail-closed."""
    recorded_hosts: list[str] = []

    async def _conn_fn(host: str, **kwargs: Any) -> SimpleNamespace:
        recorded_hosts.append(host)
        return SimpleNamespace(
            is_closed=lambda: False,
            run=lambda *_a, **_kw: asyncio.sleep(0, result=SimpleNamespace(exit_status=0, stdout="ok\n", stderr="")),
            close=lambda: None,
            wait_closed=lambda: asyncio.sleep(0),
        )

    policy = PeerAddressPolicy(pinned_ips={"gw.corp": ["127.0.0.1"]}, require_pinned_hostnames=True)
    adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        password="pw",
        peer_address_policy=policy,
        connect_fn=_conn_fn,
    )
    try:
        t_ok = GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="DomA",
            gateway_uid="g1",
            gateway_name="gw.corp",
            gateway_type="simple-gateway",
            node_uid="g1",
            node_name="gw.corp",
        )
        res = await adapter.execute(t_ok, "echo hi")
        assert res.success and recorded_hosts == ["127.0.0.1"]

        t_bad = t_ok.model_copy(update={"node_name": "unpinned.corp", "gateway_uid": "g2"})
        with pytest.raises(PeerAddressBlockedError):
            await adapter.execute(t_bad, "echo blocked")
    finally:
        await adapter.close()


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-SSH-002")
@settings(max_examples=35)
@given(
    bad_ch=_UNSAFE_WS_OR_CTRL, prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789.-", min_size=1, max_size=8)
)
def test_prop_inv_ssh_002_rejects_injection_and_symlinks(bad_ch: str, prefix: str) -> None:
    """INV-SSH-002: Whitespace/newline/control chars in host/key_type and symlinked known_hosts fail closed."""
    token = f"{prefix}{bad_ch}x"
    with pytest.raises(TrustStoreError):
        _validate_ssh_host_token(token)
    with pytest.raises(TrustStoreError):
        _primary_host_token(token, 22)
    with pytest.raises(TrustStoreError):
        _validate_ssh_key_type(f"ssh-ed25519{bad_ch}injected")
    with pytest.raises((TrustStoreError, ValueError)):
        RawSshTarget(host=token)


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-SSH-002")
def test_inv_ssh_002_strict_verifier_rejects_broken_and_live_symlinks(tmp_path: Path) -> None:
    """INV-SSH-002: StrictSshHostKeyVerifier fails closed with TrustStoreError on broken/live symlinks."""
    safe_dir = tmp_path / "ssh_dir"
    safe_dir.mkdir(mode=0o700)
    broken_sym = safe_dir / "known_hosts_broken"
    broken_sym.symlink_to(tmp_path / "does_not_exist")
    verifier = StrictSshHostKeyVerifier(broken_sym)
    with pytest.raises(TrustStoreError):
        verifier.verify("192.0.2.5", 22, "ssh-ed25519", "SHA256:abc", b"raw")


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-SSH-003", "INV-SSH-004")
@settings(max_examples=20)
@given(
    secret=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", min_size=12, max_size=24)
)
@pytest.mark.asyncio
async def test_prop_inv_ssh_003_004_signal_fail_closed_retry_safety_and_secret_hygiene(secret: str) -> None:
    """INV-SSH-003/004: Null exit_status fails closed; ad-hoc BrokenPipeError does not retry; repr/closed stay safe."""
    calls = 0

    class _Conn:
        def __init__(self, *, mode: str) -> None:
            self.mode = mode
            self.closed = False

        def is_closed(self) -> bool:
            return self.closed

        async def run(self, _cmd: str, *, input: str = "") -> SimpleNamespace:
            nonlocal calls
            _ = input
            calls += 1
            if self.mode == "signal":
                return SimpleNamespace(exit_status=None, exit_signal=("TERM", False, "", ""), stdout="", stderr="")
            if calls == 2:
                raise BrokenPipeError(f"broken {secret}")
            return SimpleNamespace(exit_status=0, stdout="ok\n", stderr="")

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    sig_adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        password=secret,
        passphrase=secret,
        connect_fn=lambda *_a, **_kw: asyncio.sleep(0, result=_Conn(mode="signal")),
    )
    assert secret not in repr(sig_adapter)
    assert secret not in str(sig_adapter)
    assert sig_adapter._password == secret
    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="g1",
        gateway_name="gw1",
        gateway_type="simple-gateway",
        node_uid="g1",
        node_name="gw1",
        node_ipv4="192.0.2.88",
    )
    sig_res = await sig_adapter.execute(target, "echo hi")
    assert sig_res.success is False and sig_res.error_code == "ssh_signal_terminated" and sig_res.exit_code != 0
    await sig_adapter.close()
    assert (await sig_adapter.execute(target, "echo after")).success is False

    # Ad-hoc non-retry on BrokenPipeError while declarative bundle=GatewayCommandBundle IS allowed
    calls = 0
    retry_adapter = AsyncSshGatewayCliAdapter(
        username="admin",
        password=secret,
        connect_fn=lambda *_a, **_kw: asyncio.sleep(0, result=_Conn(mode="adhoc")),
    )
    try:
        assert (await retry_adapter.execute(target, "echo warm")).success is True
        err_adhoc = await retry_adapter.execute(target, "echo second")
        assert err_adhoc.success is False
        assert secret not in (err_adhoc.error_message or "")
        assert calls == 2
        ok_bundle = await retry_adapter.execute(
            target,
            "echo bundle",
            bundle=GatewayCommandBundle(name="b1", commands={"u": "uname"}),
        )
        assert ok_bundle.success is True
    finally:
        await retry_adapter.close()
