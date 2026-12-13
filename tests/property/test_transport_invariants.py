"""Property-based fault-injection invariants for `ApiTransport` (`INV-TRANS-001..004`)."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

import aiohttp
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.adapters.checkpoint.connection_pool import (
    PooledSocketEntry,
    VerifiedConnectionPool,
    derive_session_pool_scope,
)
from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import ApiTransport, RawHttpResponse
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import (
    ApiTimeoutError,
    PeerAddressBlockedError,
    PostSendAmbiguous,
    PreConnectFailure,
    ReadTruncatedRetryable,
    RedirectRejected,
    ResponseOversized,
    TransportError,
)
from tests.property.strategies import run_async_isolated

_READONLY_CMDS = ("show-hosts", "show-networks", "show-domains")
_MUTATING_CMDS = ("add-host", "set-host", "delete-host", "publish", "install-policy", "run-script")
_FAULT_KINDS = (
    "ok_json",
    "ok_empty",
    "ok_html_200",
    "ok_non_utf8_200",
    "redir_301",
    "redir_302",
    "redir_303",
    "redir_307",
    "redir_308",
    "http_400",
    "http_500",
    "http_502",
    "http_503",
    "http_504",
    "connect_refused",
    "read_timeout",
    "conn_reset",
    "server_disconnected",
    "broken_pipe",
    "payload_truncated",
    "oversized_body",
    "cancelled",
)


class _TrackedProtocol:
    """In-memory protocol double tracking open/close lifecycle without OS sockets."""

    def __init__(self) -> None:
        self.closed = False

    def is_connected(self) -> bool:
        return not self.closed

    def close(self) -> None:
        self.closed = True


def _make_der_and_fp(seed: str) -> tuple[bytes, str]:
    der = f"prop-transport-der-{seed}".encode()
    digest = hashlib.sha256(der).hexdigest().upper()
    return der, ":".join(digest[i : i + 2] for i in range(0, 64, 2))


@pytest.mark.property
@pytest.mark.spec("SCN-TRANS-019-3")
@pytest.mark.invariant("INV-TRANS-001", "INV-TRANS-002", "INV-TRANS-004")
@given(
    steps=st.lists(
        st.tuples(
            st.sampled_from(_READONLY_CMDS + _MUTATING_CMDS),
            st.sampled_from(_FAULT_KINDS),
        ),
        min_size=1,
        max_size=10,
    ),
    secret_sid=st.text(
        alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
        min_size=12,
        max_size=24,
    ),
)
def test_transport_no_resend_redirects_and_sid_hygiene_property(
    steps: list[tuple[str, str]],
    secret_sid: str,
) -> None:
    """INV-TRANS-001/002/004: ApiTransport never resends, rejects 3xx fail-closed, closes sockets, and redacts SIDs."""

    async def _run() -> None:
        der, fp = _make_der_and_fp("prop-1")
        now_box = [100.0]
        pool = VerifiedConnectionPool(max_idle_seconds=10.0, monotonic_fn=lambda: now_box[0])
        policy = TrustPolicy(
            mode="lab-memory",
            lab_env="1",
            pinned_fingerprints=f"10.0.0.1:443={fp}",
        )
        settings = ArodonataSettings(
            tls_trust="lab-memory",
            max_response_bytes=1024,
            readonly_transport_retries=2,
        )

        tracked_protos: list[_TrackedProtocol] = []
        current_fault = "ok_json"
        connect_refused = False
        sender_invocations = 0

        def _cert_getter(_h: str, _p: int) -> bytes:
            if connect_refused:
                raise ConnectionRefusedError(f"Refused sid={secret_sid}")
            return der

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
            nonlocal sender_invocations
            _ = (url, headers, body, connect_timeout, read_timeout)
            sender_invocations += 1
            entry = reused_entry
            if entry is None:
                proto = _TrackedProtocol()
                tracked_protos.append(proto)
                entry = PooledSocketEntry(
                    host=host,
                    port=port,
                    fingerprint=fp,
                    protocol=proto,
                    last_used_at=now_box[0],
                )
            try:
                match current_fault:
                    case "ok_json":
                        return RawHttpResponse(status=200, body=b'{"objects":[]}'), entry
                    case "ok_empty":
                        return RawHttpResponse(status=200, body=b"  \n"), entry
                    case "ok_html_200":
                        return RawHttpResponse(status=200, body=f"<html>Portal sid={secret_sid}</html>".encode()), entry
                    case "ok_non_utf8_200":
                        return RawHttpResponse(
                            status=200, body=b"\xff\xfe<html sid=" + secret_sid.encode() + b">"
                        ), entry
                    case "redir_301" | "redir_302" | "redir_303" | "redir_307" | "redir_308":
                        code = int(current_fault.split("_")[1])
                        return RawHttpResponse(
                            status=code,
                            body=b"",
                            headers={"Location": "https://evil.example/steal"},
                        ), entry
                    case "http_400":
                        return RawHttpResponse(
                            status=400,
                            body=f'{{"code":"err_bad","message":"fail sid={secret_sid}"}}'.encode(),
                        ), entry
                    case "http_500" | "http_502" | "http_503" | "http_504":
                        code = int(current_fault.split("_")[1])
                        return RawHttpResponse(
                            status=code, body=f"<html>HTTP {code} sid={secret_sid}</html>".encode()
                        ), entry
                    case "read_timeout":
                        raise TimeoutError(f"read timeout sid={secret_sid}")
                    case "conn_reset":
                        raise ConnectionResetError(f"reset sid={secret_sid}")
                    case "server_disconnected":
                        raise aiohttp.ServerDisconnectedError(f"disc sid={secret_sid}")
                    case "broken_pipe":
                        raise BrokenPipeError(f"pipe sid={secret_sid}")
                    case "payload_truncated":
                        raise aiohttp.ClientPayloadError(f"truncated sid={secret_sid}")
                    case "oversized_body":
                        return RawHttpResponse(status=200, body=b"x" * 2048), entry
                    case "cancelled":
                        raise asyncio.CancelledError
                    case _:
                        raise AssertionError(f"Unexpected fault kind {current_fault!r}")
            except BaseException:
                # For newly opened (non-reused) sockets, the sender owns cleanup if it raises before returning;
                # for reused_entry != None, ApiTransport owns closing pooled_entry on any error/cancellation.
                if reused_entry is None:
                    entry.close()
                raise

        transport = ApiTransport(
            settings=settings,
            trust_policy=policy,
            connection_pool=pool,
            peer_cert_getter=_cert_getter,
            request_sender=_sender,
        )

        try:
            for cmd, fault in steps:
                current_fault = fault
                connect_refused = fault == "connect_refused"
                if connect_refused:
                    # Expire any idle keep-alive entry in VerifiedConnectionPool (> max_idle_seconds=10.0)
                    # so connect_refused deterministically reaches _cert_getter -> PreConnectFailure.
                    now_box[0] += 11.0
                before_calls = sender_invocations

                if fault == "cancelled":
                    with pytest.raises(asyncio.CancelledError):
                        await transport.execute("10.0.0.1", cmd, sid=secret_sid)
                    assert sender_invocations - before_calls <= 1
                    continue

                if fault in (
                    "ok_json",
                    "ok_empty",
                    "ok_html_200",
                    "ok_non_utf8_200",
                    "http_400",
                    "http_500",
                    "http_502",
                    "http_503",
                    "http_504",
                ):
                    res = await transport.execute("10.0.0.1", cmd, sid=secret_sid)
                    assert sender_invocations - before_calls == 1
                    if fault in ("ok_json", "ok_empty"):
                        assert res.success is True
                    elif fault in ("ok_html_200", "ok_non_utf8_200"):
                        assert res.success is False
                        assert res.error_code == "invalid_json_response"
                        assert secret_sid not in res.data.get("raw_text", "")
                    else:
                        assert res.success is False
                        assert secret_sid not in res.data.get("raw_text", "")
                    assert secret_sid not in (res.error_message or "")
                    continue

                with pytest.raises(TransportError) as exc_info:
                    await transport.execute("10.0.0.1", cmd, sid=secret_sid)

                err = exc_info.value
                assert secret_sid not in str(err)
                assert sender_invocations - before_calls <= 1

                if fault == "connect_refused":
                    assert sender_invocations - before_calls == 0
                    assert isinstance(err.failure, PreConnectFailure)
                    assert err.request_sent is False
                elif fault == "read_timeout":
                    assert isinstance(err, ApiTimeoutError)
                    assert isinstance(err.failure, PostSendAmbiguous)
                    assert err.request_sent is True and err.retryable_readonly_read is False
                elif fault.startswith("redir_"):
                    assert isinstance(err.failure, RedirectRejected)
                    assert err.request_sent is True and err.retryable_readonly_read is False
                elif fault == "oversized_body":
                    assert isinstance(err.failure, ResponseOversized)
                    assert err.request_sent is True and err.retryable_readonly_read is False
                elif fault == "broken_pipe":
                    assert isinstance(err.failure, PostSendAmbiguous)
                    assert err.request_sent is True and err.retryable_readonly_read is False
                elif fault in ("conn_reset", "server_disconnected", "payload_truncated"):
                    assert isinstance(err.failure, ReadTruncatedRetryable)
                    assert err.request_sent is True and err.retryable_readonly_read is True
        finally:
            await transport.close()

        assert pool.pooled_count() == 0
        assert all(p.closed for p in tracked_protos)

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-TRANS-019-3")
@pytest.mark.invariant("INV-TRANS-001")
@settings(max_examples=10)
@given(
    cmd=st.sampled_from(_MUTATING_CMDS),
    fault=st.sampled_from(
        ("conn_reset", "server_disconnected", "payload_truncated", "read_timeout", "broken_pipe", "redir_302")
    ),
)
def test_amgmt_mutating_commands_never_resend_after_post_send_property(
    cmd: str,
    fault: str,
) -> None:
    """INV-TRANS-001 / ADR-001 / EA-002: AMgmtClient executes mutating commands <= 1 time even on retryable faults."""

    async def _run() -> None:
        der, fp = _make_der_and_fp("prop-mut-amgmt")
        policy = TrustPolicy(
            mode="lab-memory",
            lab_env="1",
            pinned_fingerprints=f"10.0.0.1:443={fp}",
        )
        mut_calls = 0

        async def _sender(**kw: Any) -> tuple[RawHttpResponse, None]:
            nonlocal mut_calls
            if kw.get("command") == "login":
                return RawHttpResponse(status=200, body=b'{"sid":"sid-mut-1","uid":"u1"}'), None
            mut_calls += 1
            if fault == "conn_reset":
                raise ConnectionResetError("reset after write")
            if fault == "server_disconnected":
                raise aiohttp.ServerDisconnectedError("disc after write")
            if fault == "payload_truncated":
                raise aiohttp.ClientPayloadError("truncated")
            if fault == "read_timeout":
                raise TimeoutError("read timeout")
            if fault == "broken_pipe":
                raise BrokenPipeError("broken pipe")
            return RawHttpResponse(status=302, body=b"", headers={"Location": "https://evil.example"}), None

        mut_settings = ArodonataSettings(
            mgmt_name="mds",
            mgmt_ip="10.0.0.1",
            api_key="k",
            tls_trust="lab-memory",
            database_url="sqlite+aiosqlite:///:memory:",
            persist_sid_cache=False,
            readonly_transport_retries=2,
        )
        mut_transport = ApiTransport(
            settings=mut_settings,
            trust_policy=policy,
            peer_cert_getter=lambda _h, _p: der,
            request_sender=_sender,
        )
        client = AMgmtClient(settings=mut_settings, transport=mut_transport, trust_policy=policy)
        await client.initialize(run_startup_cleanup=False)
        try:
            with pytest.raises(TransportError):
                await client.api_call("mds", cmd, {"name": "h1"}, sid="dedicated-write-sid-1")
        finally:
            await client.close(logout=False)
        assert mut_calls == 1

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-TRANS-019-3")
@pytest.mark.invariant("INV-TRANS-003", "INV-TRANS-004")
@given(
    ops=st.lists(
        st.tuples(
            st.sampled_from(("mds-a.corp.local", "mds-b.corp.local")),
            st.sampled_from(("", "sid-alpha", "sid-beta")),
            st.sampled_from(("show-hosts", "add-host")),
            st.booleans(),
        ),
        min_size=1,
        max_size=10,
    )
)
def test_transport_peer_policy_and_sni_pool_isolation_property(
    ops: list[tuple[str, str, str, bool]],
) -> None:
    """INV-TRANS-003/004: PoolKey isolates by (scope, tls_sni_host) and PeerAddressPolicy fails closed on block."""

    async def _run() -> None:
        der, fp = _make_der_and_fp("prop-sni")
        blocked_flag = False

        def _validator(peer_ip: str, _host: str, _port: int) -> bool:
            if blocked_flag and peer_ip == "10.20.30.40":
                return False
            return True

        peer_policy = PeerAddressPolicy(
            pinned_ips={
                "mds-a.corp.local": ["10.20.30.40"],
                "mds-b.corp.local": ["10.20.30.40"],
            },
            peer_ip_validator=_validator,
            require_pinned_hostnames=True,
        )
        trust = TrustPolicy(
            mode="lab-memory",
            lab_env="1",
            pinned_fingerprints=f"10.20.30.40:443={fp}",
            peer_address_policy=peer_policy,
        )
        pool = VerifiedConnectionPool(max_idle_seconds=10.0)
        protos: list[_TrackedProtocol] = []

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
            _ = (command, url, headers, body, connect_timeout, read_timeout)
            entry = reused_entry
            if entry is None:
                proto = _TrackedProtocol()
                protos.append(proto)
                entry = PooledSocketEntry(
                    host=host, port=port, fingerprint=fp, protocol=proto, last_used_at=pool._monotonic()
                )
            return RawHttpResponse(status=200, body=b'{"objects":[]}'), entry

        transport = ApiTransport(
            settings=ArodonataSettings(tls_trust="lab-memory"),
            trust_policy=trust,
            connection_pool=pool,
            peer_cert_getter=lambda _h, _p: der,
            request_sender=_sender,
        )
        try:
            for sni_host, scope_raw, cmd, should_block in ops:
                blocked_flag = should_block
                scope = derive_session_pool_scope(scope_raw) if scope_raw else None
                if should_block:
                    with pytest.raises(PeerAddressBlockedError):
                        await transport.execute(
                            "10.20.30.40",
                            cmd,
                            session_scope=scope,
                            tls_identity_host=sni_host,
                        )
                    continue

                res = await transport.execute(
                    "10.20.30.40",
                    cmd,
                    session_scope=scope,
                    tls_identity_host=sni_host,
                )
                assert res.success is True
                # Verify every currently pooled entry matches its exact SNI key
                for key, queue in pool._pool.items():
                    for item in queue:
                        assert key.tls_sni_host == item.tls_sni_host
                        assert key.scope == item.pool_scope

            # Unpinned hostname must fail closed under custom sender + has_ip_checks=True
            blocked_flag = False
            with pytest.raises(PeerAddressBlockedError):
                await transport.execute("evil-unpinned.corp.local", "show-hosts")
        finally:
            await transport.close()

        assert pool.pooled_count() == 0
        assert all(p.closed for p in protos)

    run_async_isolated(_run)
