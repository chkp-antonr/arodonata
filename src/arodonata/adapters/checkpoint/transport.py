"""Native `aiohttp` Check Point Web API transport and backward-compatible transport exports.

Enforces pre-request SHA-256 certificate fingerprint verification immediately after
the TLS handshake, separate socket connect/read timeouts, strict prohibition of
silent request re-transmission after socket write, and 10-second idle keep-alive
pooling restricted to read-only `show-*` and session-scoped commands.
"""

from __future__ import annotations

import asyncio
import errno
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import aiohttp

from arodonata.adapters.checkpoint.connection_pool import (
    KEEPALIVE_IDLE_LIMIT_SECONDS,
    MAX_KEEPALIVE_REQUESTS_PER_SOCKET,
    NON_POOLABLE_SESSION_COMMANDS,
    PooledSocketEntry,
    PoolKey,
    VerifiedConnectionPool,
    _transport_pool_ctx,
    _TransportPoolContext,
    derive_session_pool_scope,
    is_poolable_command,
    is_readonly_poolable_command,
)
from arodonata.adapters.checkpoint.connector import (
    FingerprintTCPConnector,
    extract_peer_der_cert,
    verify_transport_peer_certificate,
)
from arodonata.adapters.checkpoint.peer_policy import (
    PeerAddressPolicy,
    is_normalized_ip_literal,
    resolve_peer_address_policy,
)
from arodonata.adapters.checkpoint.tls import TrustPolicy, format_host_attr_for_url
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import (
    ApiTimeoutError,
    ConfigurationError,
    PeerAddressBlockedError,
    PostSendAmbiguous,
    PreConnectFailure,
    ReadTruncatedRetryable,
    RedirectRejected,
    ResponseOversized,
    ServerIdentityError,
    TransportError,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.primitives import canonicalize_host, validate_command_name
from arodonata.core.telemetry import span_attrs, traced


@dataclass
class RawHttpResponse:
    """Low-level HTTP response returned by a request executor."""

    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)
    reused_connection: bool = False


class RequestSenderProtocol(Protocol):
    """Injectable low-level connection/request hook for deterministic unit testing."""

    async def __call__(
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
    ) -> tuple[RawHttpResponse, PooledSocketEntry | None]: ...


def _parse_cp_json_response(
    status_code: int,
    raw_body: bytes,
    *,
    known_sids: Sequence[str] | None = None,
) -> ApiCallResult:
    """Parse a Check Point Web API HTTP status and JSON body into `ApiCallResult`."""
    text = raw_body.decode("utf-8", errors="replace").strip()
    data: dict[str, Any] = {}
    if text:
        try:
            parsed = json.loads(text)
            data = parsed if isinstance(parsed, dict) else {"result": parsed}
        except json.JSONDecodeError:
            safe_raw = redact_sid(text, known_sids=known_sids)
            if 200 <= status_code < 300:
                preview = safe_raw[:200]
                return ApiCallResult(
                    success=False,
                    status_code=status_code,
                    data={"raw_text": safe_raw},
                    error_code="invalid_json_response",
                    error_message=redact_sid(
                        f"HTTP {status_code} response body was not valid JSON: {preview}. "
                        "Request was sent; the command may have executed on the server – do not resend.",
                        known_sids=known_sids,
                    ),
                )
            data = {"raw_text": safe_raw}

    success = 200 <= status_code < 300
    error_message: str | None = None
    error_code: str | None = None
    task_id: str | None = None

    if "task-id" in data and isinstance(data["task-id"], str):
        task_id = data["task-id"]
    elif "tasks" in data and isinstance(data["tasks"], list) and data["tasks"]:
        first_task = data["tasks"][0]
        if isinstance(first_task, dict) and isinstance(first_task.get("task-id"), str):
            task_id = first_task["task-id"]

    if not success:
        error_code = str(data.get("code") or f"http_{status_code}")
        msg = data.get("message") or data.get("error") or data.get("raw_text") or f"HTTP {status_code}"
        errors_list = data.get("errors") or data.get("blocking-errors")
        if isinstance(errors_list, list) and errors_list:
            details = "; ".join(
                str(item.get("message") or item) if isinstance(item, dict) else str(item) for item in errors_list
            )
            error_message = f"{msg} ({details})"
        else:
            error_message = str(msg)
        error_message = redact_sid(error_message, known_sids=known_sids)

    return ApiCallResult(
        success=success,
        status_code=status_code,
        data=data,
        error_message=error_message,
        error_code=error_code,
        task_id=task_id,
    )


class ApiTransport:
    """Native `aiohttp` transport for Check Point Management Web API (`/web_api/<command>`).

    Invariants:
    - Verifies peer SHA-256 certificate fingerprint via `TrustPolicy` immediately after
      the TLS handshake and BEFORE sending any HTTP headers (`X-chkp-sid`), credentials,
      or command payload bytes.
    - Enforces separate `connect_timeout` (`phase="connect"`) and socket `read_timeout`
      (`phase="read"`).
    - NEVER automatically re-sends a request after request bytes have been written to
      the socket (on read timeout, `ConnectionResetError`, or `BrokenPipeError`).
    - Reuses verified keep-alive connections via `VerifiedConnectionPool` (up to 10s idle
      and `< 95` requests) for read-only `show-*` commands and scoped dedicated-session
      commands while closing idle sockets before non-pooled boundary/mutating commands.
    """

    def __init__(
        self,
        settings: ArodonataSettings | None = None,
        *,
        trust_policy: TrustPolicy | None = None,
        peer_address_policy: PeerAddressPolicy | None = None,
        connection_pool: VerifiedConnectionPool | None = None,
        peer_cert_getter: Callable[[str, int], bytes | Awaitable[bytes | None] | None] | None = None,
        request_sender: RequestSenderProtocol | None = None,
    ) -> None:
        self._settings = settings or ArodonataSettings()
        self._max_response_bytes = max(1024, int(getattr(self._settings, "max_response_bytes", 67_108_864)))
        if trust_policy is not None:
            self._peer_address_policy = resolve_peer_address_policy(
                getattr(trust_policy, "peer_address_policy", None),
                peer_address_policy,
            )
            self._trust_policy = trust_policy
        else:
            self._peer_address_policy = resolve_peer_address_policy(peer_address_policy)
            self._trust_policy = TrustPolicy.from_settings(
                self._settings,
                peer_address_policy=self._peer_address_policy,
            )
        self._pool = connection_pool or VerifiedConnectionPool(
            max_idle_seconds=KEEPALIVE_IDLE_LIMIT_SECONDS,
        )
        self._peer_cert_getter = peer_cert_getter
        self._request_sender = request_sender
        if self._request_sender is not None and self._peer_cert_getter is None:
            raise ConfigurationError(
                "ApiTransport requires 'peer_cert_getter' whenever a custom 'request_sender' is provided "
                "so pre-request TLS certificate verification is never bypassed."
            )
        self._connector: FingerprintTCPConnector | None = None
        self._session: aiohttp.ClientSession | None = None

    @property
    def settings(self) -> ArodonataSettings:
        """Active `ArodonataSettings`."""
        return self._settings

    @property
    def trust_policy(self) -> TrustPolicy:
        """Active `TrustPolicy`."""
        return self._trust_policy

    @property
    def peer_address_policy(self) -> PeerAddressPolicy | None:
        """Active `PeerAddressPolicy`, if configured."""
        return self._peer_address_policy

    @property
    def connection_pool(self) -> VerifiedConnectionPool:
        """Active `VerifiedConnectionPool`."""
        return self._pool

    async def _ensure_aiohttp_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._connector = FingerprintTCPConnector(
                trust_policy=self._trust_policy,
                connection_pool=self._pool,
                peer_address_policy=self._peer_address_policy,
            )
            self._session = aiohttp.ClientSession(connector=self._connector, trust_env=False)
        return self._session

    @traced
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
        """Execute `POST https://<host>:<port>/web_api/<command>` with pre-request TLS verification."""
        clean_cmd = validate_command_name(command)
        eff_scope = session_scope or ""

        connect_timeout = float(self._settings.connect_timeout)
        read_timeout = self._settings.resolve_read_timeout(timeout)
        span_attrs(
            cp_host=host,
            cp_port=port,
            cp_command=clean_cmd,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )

        url_host = format_host_attr_for_url(host)
        url = f"https://{url_host}:{port}/web_api/{clean_cmd}"
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "arodonata/2.0",
        }
        if sid:
            headers["X-chkp-sid"] = sid
        if force_fresh_connection or not is_poolable_command(clean_cmd, session_scope=eff_scope or None):
            headers["Connection"] = "close"

        body_bytes = json.dumps(payload or {}, separators=(",", ":")).encode("utf-8")
        known_sids = (sid,) if sid else None

        if self._request_sender is not None:
            return await self._execute_with_custom_sender(
                host=host,
                port=port,
                command=clean_cmd,
                url=url,
                headers=headers,
                body_bytes=body_bytes,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                known_sids=known_sids,
                session_scope=eff_scope,
                tls_identity_host=tls_identity_host,
                force_fresh_connection=force_fresh_connection,
            )

        return await self._execute_with_aiohttp(
            host=host,
            port=port,
            command=clean_cmd,
            url=url,
            headers=headers,
            body_bytes=body_bytes,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            known_sids=known_sids,
            session_scope=eff_scope,
            tls_identity_host=tls_identity_host,
            force_fresh_connection=force_fresh_connection,
        )

    async def _execute_with_custom_sender(
        self,
        *,
        host: str,
        port: int,
        command: str,
        url: str,
        headers: dict[str, str],
        body_bytes: bytes,
        connect_timeout: float,
        read_timeout: float,
        known_sids: tuple[str, ...] | None,
        session_scope: str = "",
        tls_identity_host: str | None = None,
        force_fresh_connection: bool = False,
    ) -> ApiCallResult:
        """Execute request through the injected `request_sender` while enforcing all pool/TLS/timeout rules."""
        assert self._request_sender is not None
        sni_host = self._resolve_sni_host(host, tls_identity_host) if self._peer_address_policy is not None else None
        if self._peer_address_policy is not None:
            logical_host = tls_identity_host or host
            pinned = self._peer_address_policy.check_hostname_pin_requirement(
                host,
                port=port,
                known_sids=known_sids,
            )
            if pinned is not None:
                for cand_ip in pinned:
                    self._peer_address_policy.validate_peer_ip(
                        cand_ip,
                        host=logical_host,
                        port=port,
                        known_sids=known_sids,
                    )
            elif is_normalized_ip_literal(host):
                self._peer_address_policy.validate_peer_ip(
                    host,
                    host=logical_host,
                    port=port,
                    known_sids=known_sids,
                )
            elif self._peer_address_policy.has_ip_checks:
                raise PeerAddressBlockedError(
                    f"Refusing unpinned hostname {host!r} on custom request_sender under PeerAddressPolicy "
                    "with IP-level checks because custom senders bypass OS peer-IP resolution. No request was sent.",
                    host=logical_host,
                    port=port,
                    known_sids=known_sids,
                )

        pooled_entry = self._pool.acquire_for_command(
            host,
            port,
            command,
            session_scope=session_scope or None,
            force_fresh=force_fresh_connection,
            tls_sni_host=sni_host or "",
        )

        # Step 1: If no pooled connection was reused, perform pre-request TLS verification
        # BEFORE any request headers or bytes can be sent.
        verify_host = host
        verify_identity_host = tls_identity_host
        if self._peer_address_policy is not None and not is_normalized_ip_literal(host):
            pinned_ips = self._peer_address_policy.pinned_ips.get(host.strip().lower().rstrip("."))
            if pinned_ips and len(pinned_ips) == 1:
                verify_host = pinned_ips[0]
                verify_identity_host = tls_identity_host or host
        verified_fp = pooled_entry.fingerprint if pooled_entry is not None else ""
        if pooled_entry is not None and verify_identity_host is not None:
            try:
                await self._trust_policy.verify_fingerprint_async(
                    verify_host,
                    port,
                    pooled_entry.fingerprint,
                    identity_host=verify_identity_host,
                )
            except ServerIdentityError:
                pooled_entry.close()
                self._pool.close_host(host, port)
                raise
            except BaseException:
                pooled_entry.close()
                raise
        if pooled_entry is None:
            if self._peer_cert_getter is None:
                raise ConfigurationError("ApiTransport requires 'peer_cert_getter' whenever 'request_sender' is used.")
            try:
                maybe_coro = self._peer_cert_getter(host, port)
                der_cert = await asyncio.wait_for(
                    maybe_coro if asyncio.iscoroutine(maybe_coro) else asyncio.sleep(0, result=maybe_coro),
                    timeout=connect_timeout,
                )
            except TimeoutError as exc:
                raise ApiTimeoutError(
                    f"TCP/TLS connection to {host}:{port} timed out after {connect_timeout}s during 'connect' phase.",
                    failure=PreConnectFailure(is_timeout=True),
                    host=host,
                    port=port,
                    command=command,
                    known_sids=known_sids,
                ) from exc
            except OSError as exc:
                raise TransportError(
                    f"Failed to connect to {host}:{port} for {command!r}: {redact_sid(str(exc), known_sids)}",
                    failure=PreConnectFailure(),
                    known_sids=known_sids,
                ) from exc
            try:
                verified_fp = await self._trust_policy.verify_der_async(
                    verify_host,
                    port,
                    der_cert,
                    identity_host=verify_identity_host,
                )
            except ServerIdentityError:
                self._pool.close_host(host, port)
                raise

        # Step 2: Send request and await response WITHOUT any retry after write
        try:
            raw_resp, new_entry = await self._request_sender(
                host=host,
                port=port,
                command=command,
                url=url,
                headers=headers,
                body=body_bytes,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                reused_entry=pooled_entry,
            )
        except ServerIdentityError:
            if pooled_entry is not None:
                pooled_entry.close()
            self._pool.close_host(host, port)
            raise
        except Exception as exc:
            if pooled_entry is not None:
                pooled_entry.close()
            mapped = self._map_transport_exception(
                exc,
                host=host,
                port=port,
                command=command,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                known_sids=known_sids,
            )
            if mapped is exc:
                raise
            raise mapped from exc
        except BaseException:
            if pooled_entry is not None:
                pooled_entry.close()
            raise

        if 300 <= raw_resp.status < 400:
            if pooled_entry is not None:
                pooled_entry.close()
            if new_entry is not None:
                new_entry.close()
            self._pool.close_host(host, port)
            raise TransportError(
                f"Unexpected HTTP redirect (status {raw_resp.status}) from {host}:{port} on {command!r}. "
                "Redirects are forbidden.",
                failure=RedirectRejected(status_code=raw_resp.status),
                known_sids=known_sids,
            )

        if len(raw_resp.body) > self._max_response_bytes:
            if pooled_entry is not None:
                pooled_entry.close()
            if new_entry is not None:
                new_entry.close()
            self._pool.close_host(host, port)
            raise TransportError(
                f"HTTP response body from {host}:{port} on {command!r} exceeded max_response_bytes "
                f"({self._max_response_bytes} bytes). Socket closed without automatic retry.",
                failure=ResponseOversized(limit_bytes=self._max_response_bytes, observed_bytes=len(raw_resp.body)),
                known_sids=known_sids,
            )

        active_entry = new_entry or pooled_entry
        if active_entry is None:
            active_entry = PooledSocketEntry(
                host=host,
                port=port,
                fingerprint=verified_fp,
                protocol=object(),
                last_used_at=self._pool._monotonic(),
                pool_scope=session_scope,
                tls_sni_host=sni_host or "",
            )
        should_close = force_fresh_connection or raw_resp.headers.get("Connection", "").lower() == "close"
        self._pool.release_after_command(
            active_entry,
            command,
            should_close=should_close,
            session_scope=session_scope,
            tls_sni_host=sni_host or "",
        )
        return _parse_cp_json_response(raw_resp.status, raw_resp.body, known_sids=known_sids)

    def _map_transport_exception(
        self,
        exc: Exception,
        *,
        host: str,
        port: int,
        command: str,
        connect_timeout: float,
        read_timeout: float,
        known_sids: tuple[str, ...] | None,
    ) -> Exception:
        """Map raw socket/aiohttp exceptions consistently across aiohttp and custom-sender paths."""
        if isinstance(exc, (ServerIdentityError, ApiTimeoutError, TransportError, ConfigurationError)):
            return exc
        if isinstance(exc, aiohttp.ConnectionTimeoutError):
            return ApiTimeoutError(
                f"TCP/TLS connection to {host}:{port} timed out after {connect_timeout}s during 'connect' phase.",
                failure=PreConnectFailure(is_timeout=True),
                host=host,
                port=port,
                command=command,
                known_sids=known_sids,
            )
        if isinstance(exc, (aiohttp.SocketTimeoutError, aiohttp.ServerTimeoutError, TimeoutError)):
            self._pool.close_host(host, port)
            return ApiTimeoutError(
                f"Socket read timed out after {read_timeout}s waiting for {command!r} from {host}:{port}. "
                "Warning: the command may still have run on the server; request was NOT re-sent.",
                failure=PostSendAmbiguous(phase="read", is_timeout=True),
                host=host,
                port=port,
                command=command,
                known_sids=known_sids,
            )
        if isinstance(exc, aiohttp.ClientConnectorError):
            os_err = getattr(exc, "os_error", None)
            if isinstance(os_err, ServerIdentityError):
                return os_err
            if isinstance(os_err, TimeoutError):
                return ApiTimeoutError(
                    f"TCP/TLS connection to {host}:{port} timed out after {connect_timeout}s during 'connect' phase.",
                    failure=PreConnectFailure(is_timeout=True),
                    host=host,
                    port=port,
                    command=command,
                    known_sids=known_sids,
                )
            return TransportError(
                f"Failed to connect to {host}:{port} for {command!r}: {redact_sid(str(exc), known_sids)}",
                failure=PreConnectFailure(),
                known_sids=known_sids,
            )
        if isinstance(exc, aiohttp.ClientPayloadError):
            self._pool.close_host(host, port)
            return TransportError(
                f"HTTP response payload truncated on {host}:{port} during {command!r}: "
                f"{redact_sid(str(exc), known_sids)}. Request was NOT re-sent.",
                failure=ReadTruncatedRetryable(phase="read"),
                known_sids=known_sids,
            )
        if isinstance(exc, (ConnectionResetError, aiohttp.ServerDisconnectedError)):
            self._pool.close_host(host, port)
            return TransportError(
                f"Connection reset or closed by peer {host}:{port} during {command!r}: "
                f"{redact_sid(str(exc), known_sids)}. Request was NOT re-sent.",
                failure=ReadTruncatedRetryable(phase="post-send"),
                known_sids=known_sids,
            )
        if isinstance(exc, (BrokenPipeError, aiohttp.ClientOSError)):
            self._pool.close_host(host, port)
            is_conn_reset = isinstance(exc, aiohttp.ClientOSError) and (
                getattr(exc, "errno", None) == errno.ECONNRESET or isinstance(exc.__cause__, ConnectionResetError)
            )
            failure: ReadTruncatedRetryable | PostSendAmbiguous = (
                ReadTruncatedRetryable(phase="post-send") if is_conn_reset else PostSendAmbiguous(phase="post-send")
            )
            return TransportError(
                f"Connection reset or closed by peer {host}:{port} during {command!r}: "
                f"{redact_sid(str(exc), known_sids)}. Request was NOT re-sent.",
                failure=failure,
                known_sids=known_sids,
            )
        if isinstance(exc, (aiohttp.ClientError, OSError)):
            self._pool.close_host(host, port)
            return TransportError(
                f"HTTP transport error on {host}:{port} during {command!r}: {redact_sid(str(exc), known_sids)}",
                failure=PostSendAmbiguous(phase="post-send"),
                known_sids=known_sids,
            )
        return exc

    def _abort_oversize_response(
        self,
        *,
        response: Any,
        host: str,
        port: int,
        known_sids: tuple[str, ...] | None,
        message: str,
        observed_bytes: int | None = None,
    ) -> TransportError:
        """Close response and host socket and return a fail-closed `TransportError` for oversized payloads."""
        close_resp = getattr(response, "close", None)
        if callable(close_resp):
            close_resp()
        self._pool.close_host(host, port)
        return TransportError(
            message,
            failure=ResponseOversized(limit_bytes=self._max_response_bytes, observed_bytes=observed_bytes),
            known_sids=known_sids,
        )

    @staticmethod
    def _resolve_sni_host(host: str, tls_identity_host: str | None) -> str | None:
        """Return canonical non-IP hostname to transmit in TLS SNI (`server_hostname`), or `None`."""
        if tls_identity_host and tls_identity_host.strip() and not is_normalized_ip_literal(tls_identity_host):
            return canonicalize_host(tls_identity_host)
        if host and host.strip() and not is_normalized_ip_literal(host):
            return canonicalize_host(host)
        return None

    async def _execute_with_aiohttp(
        self,
        *,
        host: str,
        port: int,
        command: str,
        url: str,
        headers: dict[str, str],
        body_bytes: bytes,
        connect_timeout: float,
        read_timeout: float,
        known_sids: tuple[str, ...] | None,
        session_scope: str = "",
        tls_identity_host: str | None = None,
        force_fresh_connection: bool = False,
    ) -> ApiCallResult:
        session = await self._ensure_aiohttp_session()
        client_timeout = aiohttp.ClientTimeout(
            total=None,
            connect=connect_timeout,
            sock_connect=connect_timeout,
            sock_read=read_timeout,
        )
        sni_host = self._resolve_sni_host(host, tls_identity_host) if self._peer_address_policy is not None else None

        loop = asyncio.get_running_loop()
        pool_ctx_token: Any = None
        try:
            async with asyncio.timeout(None) as read_deadline:

                def _arm_read_deadline() -> None:
                    if read_deadline.when() is None:
                        read_deadline.reschedule(loop.time() + read_timeout)

                pool_ctx_token = _transport_pool_ctx.set(
                    _TransportPoolContext(
                        command=command,
                        session_scope=session_scope,
                        tls_identity_host=tls_identity_host,
                        on_connected=_arm_read_deadline,
                        force_fresh=force_fresh_connection,
                        tls_sni_host=sni_host or "",
                    )
                )
                post_kwargs: dict[str, Any] = {
                    "data": body_bytes,
                    "headers": headers,
                    "timeout": client_timeout,
                    "allow_redirects": False,
                }
                if sni_host is not None:
                    post_kwargs["server_hostname"] = sni_host
                async with session.post(url, **post_kwargs) as response:
                    _arm_read_deadline()
                    status_code = response.status
                    if 300 <= status_code < 400:
                        response.close()
                        self._pool.close_host(host, port)
                        raise TransportError(
                            f"Unexpected HTTP redirect (status {status_code}) from {host}:{port} on {command!r}. "
                            "Redirects are forbidden.",
                            failure=RedirectRejected(status_code=status_code),
                            known_sids=known_sids,
                        )
                    conn_header = response.headers.get("Connection", "")
                    limit = self._max_response_bytes
                    declared_len = getattr(response, "content_length", None)
                    if declared_len is None:
                        raw_cl = response.headers.get("Content-Length")
                        if isinstance(raw_cl, str) and raw_cl.strip().isdigit():
                            declared_len = int(raw_cl.strip())
                    if declared_len is not None and declared_len > limit:
                        raise self._abort_oversize_response(
                            response=response,
                            host=host,
                            port=port,
                            known_sids=known_sids,
                            observed_bytes=declared_len,
                            message=(
                                f"HTTP response Content-Length ({declared_len} bytes) from {host}:{port} on "
                                f"{command!r} exceeds max_response_bytes ({limit} bytes). Request was NOT re-sent."
                            ),
                        )

                    stream = getattr(response, "content", None)
                    if stream is None or not callable(getattr(stream, "read", None)):
                        close_resp = getattr(response, "close", None)
                        if callable(close_resp):
                            close_resp()
                        raise ConfigurationError(
                            f"HTTP response object for {command!r} on {host}:{port} lacks a streaming content reader."
                        )
                    chunks: list[bytes] = []
                    total_bytes = 0
                    while True:
                        chunk = await stream.read(min(65536, (limit + 1) - total_bytes))
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > limit:
                            raise self._abort_oversize_response(
                                response=response,
                                host=host,
                                port=port,
                                known_sids=known_sids,
                                observed_bytes=total_bytes,
                                message=(
                                    f"HTTP response body from {host}:{port} on {command!r} exceeded max_response_bytes "
                                    f"({limit} bytes). Request was NOT re-sent."
                                ),
                            )
                        chunks.append(chunk)
                    raw_body = b"".join(chunks)
        except Exception as exc:
            mapped = self._map_transport_exception(
                exc,
                host=host,
                port=port,
                command=command,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                known_sids=known_sids,
            )
            if mapped is exc:
                raise
            raise mapped from exc
        finally:
            if pool_ctx_token is not None:
                _transport_pool_ctx.reset(pool_ctx_token)

        if force_fresh_connection:
            self._pool.close_scope(host, port, session_scope)
        elif not is_poolable_command(command, session_scope=session_scope or None):
            if session_scope:
                self._pool.close_scope(host, port, session_scope)
            self._pool.close_scope(host, port, "")
        elif conn_header.lower() == "close":
            self._pool.close_scope(host, port, session_scope)

        return _parse_cp_json_response(status_code, raw_body, known_sids=known_sids)

    @traced
    async def close(self) -> None:
        """Close all pooled connections and the underlying `aiohttp.ClientSession`."""
        self._pool.close_all()
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None
        self._connector = None


__all__ = [
    "KEEPALIVE_IDLE_LIMIT_SECONDS",
    "MAX_KEEPALIVE_REQUESTS_PER_SOCKET",
    "NON_POOLABLE_SESSION_COMMANDS",
    "ApiTransport",
    "FingerprintTCPConnector",
    "PoolKey",
    "PooledSocketEntry",
    "RawHttpResponse",
    "RequestSenderProtocol",
    "VerifiedConnectionPool",
    "derive_session_pool_scope",
    "extract_peer_der_cert",
    "is_poolable_command",
    "is_readonly_poolable_command",
    "validate_command_name",
    "verify_transport_peer_certificate",
]
