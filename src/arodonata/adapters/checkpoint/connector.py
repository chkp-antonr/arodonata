"""Custom `aiohttp.TCPConnector` enforcing pre-request TLS fingerprint pinning and pool scoping."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import weakref
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import aiohttp
from aiohttp.abc import ResolveResult
from aiohttp.client_proto import ResponseHandler
from aiohttp.client_reqrep import ClientRequest, ConnectionKey
from aiohttp.connector import Connection
from aiohttp.tracing import Trace

from arodonata.adapters.checkpoint.connection_pool import (
    PooledSocketEntry,
    VerifiedConnectionPool,
    _transport_pool_ctx,
    is_poolable_command,
)
from arodonata.adapters.checkpoint.peer_policy import (
    PeerAddressPolicy,
    is_normalized_ip_literal,
    normalize_peer_ip,
    resolve_peer_address_policy,
)
from arodonata.adapters.checkpoint.tls import (
    TrustPolicy,
    create_verified_ssl_context,
)
from arodonata.core.errors import (
    ConfigurationError,
    PeerAddressBlockedError,
    PreConnectFailure,
    ServerIdentityError,
    TransportError,
    TrustStoreError,
)


def extract_peer_der_cert(transport: asyncio.BaseTransport | None) -> bytes | None:
    """Extract binary DER peer certificate from an `asyncio` SSL transport."""
    if transport is None:
        return None
    ssl_obj = transport.get_extra_info("ssl_object")
    if ssl_obj is not None and hasattr(ssl_obj, "getpeercert"):
        der = ssl_obj.getpeercert(binary_form=True)
        if isinstance(der, bytes):
            return der
    peercert = transport.get_extra_info("peercert")
    if isinstance(peercert, bytes):
        return peercert
    return None


def verify_transport_peer_certificate(
    transport: asyncio.BaseTransport | None,
    *,
    host: str,
    port: int,
    trust_policy: TrustPolicy,
    identity_host: str | None = None,
) -> str:
    """Verify the peer certificate on `transport` immediately after TLS handshake.

    If verification fails, closes `transport` immediately before any HTTP bytes are written
    and propagates `ServerIdentityError`.
    """
    der_cert = extract_peer_der_cert(transport)
    try:
        return trust_policy.verify_der(host, port, der_cert, identity_host=identity_host)
    except ServerIdentityError:
        if transport is not None:
            transport.close()
        raise
    except Exception as exc:
        if transport is not None:
            transport.close()
        raise TrustStoreError(
            f"Unexpected error verifying TLS certificate for {host}:{port}: {exc}. No request was sent."
        ) from exc
    except BaseException:
        if transport is not None:
            transport.close()
        raise


async def verify_transport_peer_certificate_async(
    transport: asyncio.BaseTransport | None,
    *,
    host: str,
    port: int,
    trust_policy: TrustPolicy,
    identity_host: str | None = None,
) -> str:
    """Verify the peer certificate on `transport` off the event loop before any HTTP bytes are written."""
    der_cert = extract_peer_der_cert(transport)
    try:
        return await trust_policy.verify_der_async(host, port, der_cert, identity_host=identity_host)
    except ServerIdentityError:
        if transport is not None:
            transport.close()
        raise
    except Exception as exc:
        if transport is not None:
            transport.close()
        raise TrustStoreError(
            f"Unexpected error verifying TLS certificate for {host}:{port}: {exc}. No request was sent."
        ) from exc
    except BaseException:
        if transport is not None:
            transport.close()
        raise


@dataclass
class _ProtoTrackEntry:
    """Tracks per-protocol TLS fingerprint, last command, session scope, SNI host, request count, and fresh-socket flag."""

    fingerprint: str
    command: str = ""
    pool_scope: str = ""
    request_count: int = 1
    force_fresh: bool = False
    tls_sni_host: str = ""


class FingerprintTCPConnector(aiohttp.TCPConnector):
    """Custom `aiohttp.TCPConnector` that verifies peer SHA-256 certificate fingerprints
    immediately after the TLS handshake, enforces `PeerAddressPolicy`, and delegates
    keep-alive reuse to `VerifiedConnectionPool`.
    """

    def __init__(
        self,
        *,
        trust_policy: TrustPolicy,
        connection_pool: VerifiedConnectionPool,
        peer_address_policy: PeerAddressPolicy | None = None,
        ssl_context: ssl.SSLContext | None = None,
        **kwargs: Any,
    ) -> None:
        if not isinstance(trust_policy, TrustPolicy):
            raise ConfigurationError("FingerprintTCPConnector requires a valid TrustPolicy instance.")
        eff_peer_policy = resolve_peer_address_policy(trust_policy.peer_address_policy, peer_address_policy)
        if ssl_context is None:
            ssl_context = create_verified_ssl_context(trust_policy)
        if eff_peer_policy is not None:
            kwargs["use_dns_cache"] = False
        super().__init__(ssl=ssl_context, keepalive_timeout=connection_pool.max_idle_seconds, **kwargs)
        self._trust_policy = trust_policy
        self._connection_pool = connection_pool
        self._peer_address_policy = eff_peer_policy
        self._proto_fingerprints: weakref.WeakKeyDictionary[ResponseHandler, str] = weakref.WeakKeyDictionary()
        self._proto_state: weakref.WeakKeyDictionary[ResponseHandler, _ProtoTrackEntry] = weakref.WeakKeyDictionary()

    async def _resolve_host(
        self,
        host: str,
        port: int,
        traces: Sequence[Trace] | None = None,
    ) -> list[ResolveResult]:
        """Resolve `host` honoring `PeerAddressPolicy.pinned_ips` and enforcing pre-connect peer validation."""
        policy = self._peer_address_policy
        if policy is None:
            return await super()._resolve_host(host, port, traces=traces)

        call_ctx = _transport_pool_ctx.get()
        logical_host = call_ctx.tls_identity_host if (call_ctx is not None and call_ctx.tls_identity_host) else host
        pinned = policy.check_hostname_pin_requirement(host, port=port)
        if pinned is not None:
            results: list[ResolveResult] = []
            for ip_str in pinned:
                canon_ip = policy.validate_peer_ip(ip_str, host=logical_host, port=port)
                family = socket.AF_INET6 if ipaddress.ip_address(canon_ip).version == 6 else socket.AF_INET
                results.append(
                    {
                        "hostname": host,
                        "host": canon_ip,
                        "port": port,
                        "family": family,
                        "proto": 0,
                        "flags": socket.AI_NUMERICHOST,
                    }
                )
            return results

        resolved = await super()._resolve_host(host, port, traces=traces)
        validated: list[ResolveResult] = []
        for entry in resolved:
            canon_ip = policy.validate_peer_ip(str(entry["host"]), host=logical_host, port=port)
            updated = dict(entry)
            updated["host"] = canon_ip
            validated.append(updated)  # type: ignore[arg-type]
        return validated

    async def _create_proxy_connection(
        self,
        _req: ClientRequest,
        _traces: list[Trace],
        _timeout: aiohttp.ClientTimeout,
    ) -> tuple[asyncio.Transport, ResponseHandler]:
        """Reject HTTP proxy connections explicitly so TLS fingerprint pinning can never be bypassed."""
        raise TransportError(
            "HTTP proxy connections are forbidden with pre-request TLS fingerprint verification. No request was sent.",
            failure=PreConnectFailure(),
        )

    async def _create_direct_connection(
        self,
        req: ClientRequest,
        traces: list[Trace],
        timeout: aiohttp.ClientTimeout,
        *,
        client_error: type[Exception] = aiohttp.ClientConnectorError,
    ) -> tuple[asyncio.Transport, ResponseHandler]:
        transp, proto = await super()._create_direct_connection(
            req,
            traces,
            timeout,
            client_error=client_error,
        )
        host = req.url.raw_host or req.host
        port = req.port or 443
        call_ctx = _transport_pool_ctx.get()
        identity_host = call_ctx.tls_identity_host if call_ctx is not None else None
        sni_host = call_ctx.tls_sni_host if call_ctx is not None else ""
        try:
            peername = transp.get_extra_info("peername")
            peer_ip = (
                peername[0]
                if isinstance(peername, tuple) and peername and isinstance(peername[0], str) and peername[0]
                else ""
            )
            if self._peer_address_policy is not None:
                logical_host = identity_host or host
                if not peer_ip:
                    raise PeerAddressBlockedError(
                        f"Connected transport for {logical_host}:{port} did not report a peer address. No request was sent.",
                        host=logical_host,
                        port=port,
                    )
                self._peer_address_policy.validate_peer_ip(peer_ip, host=logical_host, port=port)
            canon_peer_ip = normalize_peer_ip(peer_ip) if peer_ip else None
            verify_host = host
            verify_identity_host = identity_host
            if canon_peer_ip and not is_normalized_ip_literal(host):
                verify_host = canon_peer_ip
                verify_identity_host = identity_host or host
            fp = await verify_transport_peer_certificate_async(
                transp,
                host=verify_host,
                port=port,
                trust_policy=self._trust_policy,
                identity_host=verify_identity_host,
            )
        except BaseException:
            transp.close()
            raise
        self._proto_fingerprints[proto] = fp
        self._proto_state[proto] = _ProtoTrackEntry(fingerprint=fp, request_count=1, tls_sni_host=sni_host)
        return transp, proto

    async def connect(
        self,
        req: ClientRequest,
        traces: list[Trace],
        timeout: aiohttp.ClientTimeout,
    ) -> Connection:
        call_ctx = _transport_pool_ctx.get()
        command = (
            call_ctx.command if call_ctx is not None else (req.url.path.rsplit("/", 1)[-1] if req.url.path else "")
        )
        session_scope = call_ctx.session_scope if call_ctx is not None else ""
        identity_host = call_ctx.tls_identity_host if call_ctx is not None else None
        sni_host = call_ctx.tls_sni_host if call_ctx is not None else ""
        force_fresh = call_ctx.force_fresh if call_ctx is not None else False
        host = req.url.raw_host or req.host
        port = req.port or 443
        key: ConnectionKey = req.connection_key

        self._connection_pool.evict_expired()
        pooled = self._connection_pool.acquire_for_command(
            host,
            port,
            command,
            session_scope=session_scope or None,
            force_fresh=force_fresh,
            tls_sni_host=sni_host,
        )
        if pooled is not None and isinstance(pooled.protocol, ResponseHandler):
            pooled_transp = getattr(pooled.protocol, "transport", None)
            peername = pooled_transp.get_extra_info("peername") if pooled_transp is not None else None
            peer_ip = (
                peername[0]
                if isinstance(peername, tuple) and peername and isinstance(peername[0], str) and peername[0]
                else ""
            )
            if self._peer_address_policy is not None:
                logical_host = identity_host or host
                try:
                    if not peer_ip:
                        raise PeerAddressBlockedError(
                            f"Pooled connection for {logical_host}:{port} has no verifiable peer IP. No request was sent.",
                            host=logical_host,
                            port=port,
                        )
                    self._peer_address_policy.validate_peer_ip(peer_ip, host=logical_host, port=port)
                except BaseException:
                    pooled.close()
                    raise
            canon_peer_ip = normalize_peer_ip(peer_ip) if peer_ip else None
            reuse_verify_host = host
            reuse_identity_host = identity_host
            if canon_peer_ip and not is_normalized_ip_literal(host):
                reuse_verify_host = canon_peer_ip
                reuse_identity_host = identity_host or host
            if reuse_identity_host is not None:
                try:
                    await self._trust_policy.verify_fingerprint_async(
                        reuse_verify_host,
                        port,
                        pooled.fingerprint,
                        identity_host=reuse_identity_host,
                    )
                except ServerIdentityError:
                    pooled.close()
                    self._connection_pool.close_host(host, port)
                    raise
                except BaseException:
                    pooled.close()
                    raise
            proto = pooled.protocol
            self._proto_state[proto] = _ProtoTrackEntry(
                fingerprint=pooled.fingerprint,
                command=command,
                pool_scope=pooled.pool_scope,
                request_count=pooled.request_count,
                tls_sni_host=sni_host,
            )
            self._acquired.add(proto)
            if self._limit_per_host:
                self._acquired_per_host[key].add(proto)
            if call_ctx is not None and call_ctx.on_connected is not None:
                call_ctx.on_connected()
            return Connection(self, key, proto, self._loop)

        # Ensure aiohttp's internal `_conns` does not hand back a connection when `VerifiedConnectionPool`
        # declined reuse (e.g. non-pooled command, different scope, different SNI, or expired idle time)
        if key in self._conns:
            while self._conns[key]:
                old_proto, _ = self._conns[key].popleft()
                old_proto.close()
            del self._conns[key]

        conn = await super().connect(req, traces, timeout)
        if conn.protocol is not None:
            existing = self._proto_state.get(conn.protocol)
            req_count = existing.request_count if existing is not None else 1
            fp = existing.fingerprint if existing is not None else self._proto_fingerprints.get(conn.protocol, "")
            self._proto_state[conn.protocol] = _ProtoTrackEntry(
                fingerprint=fp,
                command=command,
                pool_scope=session_scope,
                request_count=req_count,
                force_fresh=force_fresh,
                tls_sni_host=sni_host,
            )
        if call_ctx is not None and call_ctx.on_connected is not None:
            call_ctx.on_connected()
        return conn

    def _release(
        self,
        key: ConnectionKey,
        protocol: ResponseHandler,
        *,
        should_close: bool = False,
    ) -> None:
        if self._closed:
            return
        self._release_acquired(key, protocol)
        state = self._proto_state.pop(protocol, None)
        fp = state.fingerprint if state is not None else self._proto_fingerprints.get(protocol, "")
        command = state.command if state is not None else ""
        pool_scope = state.pool_scope if state is not None else ""
        req_count = state.request_count if state is not None else 1
        force_fresh = state.force_fresh if state is not None else False
        tls_sni_host = state.tls_sni_host if state is not None else ""
        entry = PooledSocketEntry(
            host=key.host,
            port=key.port or 443,
            fingerprint=fp,
            protocol=protocol,
            last_used_at=self._connection_pool._monotonic(),
            request_count=req_count,
            pool_scope=pool_scope,
            tls_sni_host=tls_sni_host,
        )
        if (
            should_close
            or self._force_close
            or protocol.should_close
            or force_fresh
            or not is_poolable_command(command, session_scope=pool_scope or None)
        ):
            entry.close()
            self._proto_fingerprints.pop(protocol, None)
            return
        kept = self._connection_pool.release_after_command(
            entry,
            command,
            should_close=False,
            session_scope=pool_scope,
            tls_sni_host=tls_sni_host,
        )
        if not kept:
            self._proto_fingerprints.pop(protocol, None)


__all__ = [
    "FingerprintTCPConnector",
    "_ProtoTrackEntry",
    "extract_peer_der_cert",
    "verify_transport_peer_certificate",
]
