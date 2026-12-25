"""Pooled, multiplexed `asyncssh` gateway CLI adapter (`arodonata[ssh]`)."""

from __future__ import annotations

import asyncio
import os
import socket
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from weakref import WeakKeyDictionary

from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy, is_normalized_ip_literal
from arodonata.adapters.ssh._helpers import (
    PooledSshEntry as _PooledSshEntry,
)
from arodonata.adapters.ssh._helpers import (
    SshLoopState as _SshLoopState,
)
from arodonata.adapters.ssh._helpers import (
    extract_key_material as _extract_key_material,
)
from arodonata.adapters.ssh._helpers import (
    is_pre_exec_channel_error as _is_pre_exec_channel_error,
)
from arodonata.adapters.ssh._helpers import (
    is_stale_connection_error as _is_stale_connection_error,
)
from arodonata.adapters.ssh._helpers import (
    read_bounded_stream as _read_bounded_stream,
)
from arodonata.adapters.ssh._helpers import (
    require_asyncssh as _require_asyncssh,
)
from arodonata.adapters.ssh._helpers import (
    signal_exit_code as _signal_exit_code,
)
from arodonata.adapters.ssh._helpers import (
    validate_port as _validate_port,
)
from arodonata.adapters.ssh._helpers import (
    validate_positive_float as _validate_positive_float,
)
from arodonata.adapters.ssh.host_key_verifiers import (
    KnownHostsSshVerifier,
    StrictSshHostKeyVerifier,
    TofuSshHostKeyVerifier,
    _append_known_host_atomic,
    _build_default_verifier,
    _host_tokens,
    _lookup_known_host_records,
    _parse_known_hosts_entries,
    _primary_host_token,
    _validate_ssh_host_token,
    compute_ssh_host_key_fingerprint,
)
from arodonata.core.config import DEFAULT_SSH_KNOWN_HOSTS_PATH, ArodonataSettings, SshHostKeyPolicy
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import (
    ConfigurationError,
    PeerAddressBlockedError,
    ServerIdentityError,
    TrustStoreError,
    ValidationError,
    redact_sid,
)
from arodonata.core.models.gateway_exec import GatewayCommandBundle
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import SshHostKeyVerifier

if TYPE_CHECKING:
    import asyncssh


class AsyncSshGatewayCliAdapter:
    """Pooled, multiplexed `asyncssh` adapter implementing `GatewayCliPort` and `GatewayTransportPort`."""

    def __init__(
        self,
        settings: ArodonataSettings | None = None,
        *,
        username: str | None = None,
        password: str | None = None,
        client_keys: Sequence[str] | None = None,
        passphrase: str | None = None,
        port: int | None = None,
        connect_timeout: float | None = None,
        idle_ttl: float | None = None,
        host_key_policy: SshHostKeyPolicy | None = None,
        known_hosts_path: str | Path | None = None,
        host_key_verifier: SshHostKeyVerifier | None = None,
        peer_address_policy: PeerAddressPolicy | None = None,
        max_output_bytes: int | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        connect_fn: Callable[..., Awaitable[Any]] | None = None,
    ) -> None:
        self._ssh_mod = _require_asyncssh() if connect_fn is None else None
        self._connect_fn = connect_fn
        self._settings = settings
        self._username = username if username is not None else (settings.gateway_ssh_username if settings else None)
        if password is not None:
            self._password: str | None = password
        elif settings is not None and settings.gateway_ssh_password is not None:
            self._password = settings.gateway_ssh_password.get_secret_value()
        else:
            self._password = None

        if passphrase is not None:
            self._passphrase: str | None = passphrase
        elif settings is not None and settings.gateway_ssh_passphrase is not None:
            self._passphrase = settings.gateway_ssh_passphrase.get_secret_value()
        else:
            self._passphrase = None

        if client_keys is not None:
            self._client_keys: list[str] | None = list(client_keys)
        elif settings is not None and settings.gateway_ssh_key_path:
            self._client_keys = [settings.gateway_ssh_key_path]
        else:
            self._client_keys = None

        raw_port = port if port is not None else (settings.gateway_ssh_port if settings else 22)
        self._port = _validate_port(raw_port, label="AsyncSshGatewayCliAdapter.port")
        raw_ctmo = (
            connect_timeout
            if connect_timeout is not None
            else (settings.gateway_ssh_connect_timeout if settings else 10.0)
        )
        self._connect_timeout = _validate_positive_float(
            raw_ctmo, label="AsyncSshGatewayCliAdapter.connect_timeout", allow_zero=False
        )
        raw_ttl = idle_ttl if idle_ttl is not None else (settings.gateway_ssh_pool_idle_ttl if settings else 300.0)
        self._idle_ttl = _validate_positive_float(raw_ttl, label="AsyncSshGatewayCliAdapter.idle_ttl", allow_zero=True)

        if max_output_bytes is not None and (
            isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0
        ):
            raise ValidationError(
                f"AsyncSshGatewayCliAdapter.max_output_bytes must be a positive integer (got {max_output_bytes!r})."
            )
        self._max_output_bytes = max_output_bytes

        if peer_address_policy is not None and not isinstance(peer_address_policy, PeerAddressPolicy):
            raise ConfigurationError(f"Expected PeerAddressPolicy or None, got {type(peer_address_policy).__name__}.")
        self._peer_address_policy = peer_address_policy

        eff_policy: SshHostKeyPolicy = (
            host_key_policy
            if host_key_policy is not None
            else (settings.gateway_ssh_host_key_policy if settings else "known_hosts")
        )
        eff_kh_path = (
            known_hosts_path
            if known_hosts_path is not None
            else (settings.gateway_ssh_known_hosts_path if settings else DEFAULT_SSH_KNOWN_HOSTS_PATH)
        )
        self._verifier: SshHostKeyVerifier = (
            host_key_verifier if host_key_verifier is not None else _build_default_verifier(eff_policy, eff_kh_path)
        )
        self._monotonic = monotonic_fn
        self._pool: dict[tuple[str, int, str], _PooledSshEntry] = {}
        self._loop_states: WeakKeyDictionary[asyncio.AbstractEventLoop, _SshLoopState] = WeakKeyDictionary()
        self._fallback_state = _SshLoopState()
        self._closed = False

    def __repr__(self) -> str:
        return (
            f"AsyncSshGatewayCliAdapter(port={self._port}, username={self._username!r}, "
            f"has_password={self._password is not None}, has_passphrase={self._passphrase is not None}, "
            f"closed={self._closed})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def _state(self) -> _SshLoopState:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover
            return self._fallback_state
        st = self._loop_states.get(loop)
        if st is None:
            st = _SshLoopState()
            self._loop_states[loop] = st
        return st

    @property
    def name(self) -> str:
        """Transport name (`'ssh'`)."""
        return "ssh"

    def supports_target(self, target: GatewayCliTarget) -> bool:
        """Return `True` when `target` provides a reachable IPv4 address or node hostname."""
        return bool((target.node_ipv4 or target.node_name or "").strip())

    def _known_secrets(self) -> list[str] | None:
        secrets = [s for s in (self._password, self._passphrase) if s]
        return secrets or None

    def _scrub_text(self, text: str) -> str:
        if not text:
            return text
        return redact_sid(text, known_sids=self._known_secrets())

    def _resolve_target_endpoint(self, target: GatewayCliTarget) -> tuple[str, int, str]:
        raw_host = (target.node_ipv4 or target.node_name or "").strip()
        try:
            host = _validate_ssh_host_token(raw_host)
        except TrustStoreError as exc:
            raise ValidationError(str(exc)) from exc
        port = (
            _validate_port(target.ssh_port, label="GatewayCliTarget.ssh_port")
            if target.ssh_port is not None
            else self._port
        )
        username = (self._username or os.environ.get("USER") or "admin").strip()
        return host, port, username

    async def _resolve_connect_host(self, host: str, port: int) -> str:
        policy = self._peer_address_policy
        if policy is None:
            return host
        if is_normalized_ip_literal(host):
            return policy.validate_peer_ip(host, host=host, port=port)
        pinned = policy.check_hostname_pin_requirement(host, port=port)
        if pinned is not None:
            validated = [policy.validate_peer_ip(cand, host=host, port=port) for cand in pinned]
            return validated[0]

        loop = asyncio.get_running_loop()
        candidates: dict[str, None] = {}
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                timeout=self._connect_timeout,
            )
            for info in infos:
                sockaddr = info[4]
                if isinstance(sockaddr, tuple) and sockaddr and isinstance(sockaddr[0], str):
                    candidates[sockaddr[0]] = None
        except TimeoutError:
            raise
        except Exception as exc:
            raise PeerAddressBlockedError(
                f"Failed to resolve SSH hostname {host!r}:{port} under PeerAddressPolicy: {exc}",
                host=host,
                port=port,
            ) from exc

        if not candidates:
            raise PeerAddressBlockedError(
                f"SSH hostname {host!r}:{port} resolved to no addresses under PeerAddressPolicy.",
                host=host,
                port=port,
            )
        validated_ips = [policy.validate_peer_ip(cand, host=host, port=port) for cand in candidates]
        return validated_ips[0]

    async def _close_conn(self, conn: Any) -> None:
        close_fn = getattr(conn, "close", None)
        if callable(close_fn):
            res = close_fn()
            if hasattr(res, "__await__"):
                await shielded_best_effort(res)
        wait_closed = getattr(conn, "wait_closed", None)
        if callable(wait_closed):
            await shielded_best_effort(wait_closed())

    async def _open_connection_unlocked(self, host: str, port: int, username: str) -> Any:
        verifier = self._verifier
        if isinstance(verifier, (KnownHostsSshVerifier, StrictSshHostKeyVerifier)) and verifier._path is not None:
            _parse_known_hosts_entries(verifier._path)
        connect_host = await self._resolve_connect_host(host, port)
        if self._connect_fn is not None:
            return await asyncio.wait_for(
                self._connect_fn(
                    connect_host,
                    port=port,
                    username=username,
                    password=self._password,
                    client_keys=self._client_keys,
                    passphrase=self._passphrase,
                    verifier=verifier,
                    logical_host=host,
                )
                if connect_host != host
                else self._connect_fn(
                    host,
                    port=port,
                    username=username,
                    password=self._password,
                    client_keys=self._client_keys,
                    passphrase=self._passphrase,
                    verifier=verifier,
                ),
                timeout=self._connect_timeout,
            )

        ssh_mod = self._ssh_mod or _require_asyncssh()
        base_client_cls: type[asyncssh.SSHClient] = ssh_mod.SSHClient
        identity_error: list[ServerIdentityError] = []
        logical_host = host
        logical_port = port

        class _VerifyingSshClient(base_client_cls):  # type: ignore[valid-type, misc]
            def validate_host_public_key(self, c_host: str, addr: str, c_port: int, key: Any) -> bool:
                _ = (c_host, addr, c_port)
                try:
                    key_type, fp, raw_bytes = _extract_key_material(key)
                    verifier.verify(logical_host, logical_port, key_type, fp, raw_bytes)
                except ServerIdentityError as exc:
                    identity_error.append(exc)
                    return False
                except Exception as exc:
                    identity_error.append(
                        TrustStoreError(f"SSH host-key extraction failed for {logical_host}:{logical_port}: {exc}")
                    )
                    return False
                return True

        # Pass `([], [], [])` so asyncssh initializes `_trusted_host_keys = set()`
        # and ALWAYS invokes `_VerifyingSshClient.validate_host_public_key` (`known_hosts=None` bypasses it).
        connect_kwargs: dict[str, Any] = {
            "host": connect_host,
            "port": port,
            "username": username,
            "known_hosts": ([], [], []),
            "config": None,
            "client_factory": _VerifyingSshClient,
        }
        if self._password is not None:
            connect_kwargs["password"] = self._password
        if self._client_keys is not None:
            connect_kwargs["client_keys"] = self._client_keys
        if self._passphrase is not None:
            connect_kwargs["passphrase"] = self._passphrase

        try:
            return await asyncio.wait_for(ssh_mod.connect(**connect_kwargs), timeout=self._connect_timeout)
        except Exception as exc:
            if identity_error:
                raise identity_error[0] from exc
            host_key_verif_cls = getattr(ssh_mod, "HostKeyNotVerifiable", None)
            if isinstance(host_key_verif_cls, type) and isinstance(exc, host_key_verif_cls):
                raise ServerIdentityError(f"SSH host key could not be verified for {host}:{port}: {exc}") from exc
            raise

    async def _open_connection(self, host: str, port: int, username: str) -> Any:
        verifier = self._verifier
        if isinstance(verifier, TofuSshHostKeyVerifier):
            entries = _parse_known_hosts_entries(verifier._path)
            if not _lookup_known_host_records(entries, host, port):
                resolved_path = verifier._path.resolve() if verifier._path.parent.exists() else verifier._path
                tofu_lock = self._state().tofu_locks.setdefault((resolved_path, host, port), asyncio.Lock())
                async with tofu_lock:
                    return await self._open_connection_unlocked(host, port, username)
        return await self._open_connection_unlocked(host, port, username)

    async def _acquire_entry(self, key: tuple[str, int, str]) -> tuple[_PooledSshEntry, bool]:
        if self._closed:
            raise RuntimeError("AsyncSshGatewayCliAdapter is closed.")
        lock = self._state().connect_locks.setdefault(key, asyncio.Lock())
        async with lock:
            if self._closed:
                raise RuntimeError("AsyncSshGatewayCliAdapter is closed.")
            entry = self._pool.get(key)
            now = self._monotonic()
            if entry is not None:
                is_closed = bool(getattr(entry.conn, "is_closed", lambda: False)())
                expired = self._idle_ttl > 0 and (now - entry.last_used) > self._idle_ttl
                if not is_closed and not expired:
                    entry.last_used = now
                    return entry, True
                self._pool.pop(key, None)
                await self._close_conn(entry.conn)

            conn = await self._open_connection(key[0], key[1], key[2])
            if self._closed:
                await self._close_conn(conn)
                raise RuntimeError("AsyncSshGatewayCliAdapter closed during connect.")
            new_entry = _PooledSshEntry(conn=conn, last_used=self._monotonic())
            self._pool[key] = new_entry
            return new_entry, False

    async def _evict_entry(self, key: tuple[str, int, str], entry: _PooledSshEntry) -> None:
        lock = self._state().connect_locks.setdefault(key, asyncio.Lock())
        async with lock:
            if self._pool.get(key) is entry:
                self._pool.pop(key, None)
            await self._close_conn(entry.conn)

    async def _run_bounded_process(self, conn: Any, script: str, timeout: float) -> GatewayCliResult:
        limit = self._max_output_bytes
        assert limit is not None
        out_task: asyncio.Task[tuple[str, bool]] | None = None
        err_task: asyncio.Task[tuple[str, bool]] | None = None
        proc: Any = None
        try:
            async with asyncio.timeout(timeout):
                proc = await conn.create_process("/bin/bash -s")
                proc.stdin.write(script)
                proc.stdin.write_eof()
                remaining = [limit]
                out_task = asyncio.create_task(_read_bounded_stream(proc.stdout, remaining))
                err_task = asyncio.create_task(_read_bounded_stream(proc.stderr, remaining))
                pending: set[asyncio.Task[tuple[str, bool]]] = {out_task, err_task}
                raw_out, raw_err = "", ""
                truncated = False
                while pending:
                    done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        text, is_trunc = await task
                        if task is out_task:
                            raw_out = text
                        else:
                            raw_err = text
                        if is_trunc:
                            truncated = True
                    if truncated:
                        for sib in pending:
                            sib.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                        msg = f"SSH command output exceeded max_output_bytes={limit}."
                        return GatewayCliResult(
                            success=False,
                            stdout=self._scrub_text(raw_out),
                            stderr=self._scrub_text(raw_err) or msg,
                            exit_code=1,
                            executor="ssh",
                            error_code="ssh_output_limit_exceeded",
                            error_message=msg,
                            dispatch_phase="post_dispatch",
                        )
                await proc.wait()
                return self._build_process_result(proc, raw_out, raw_err)
        finally:
            active: list[asyncio.Task[tuple[str, bool]]] = []
            for reader in (out_task, err_task):
                if reader is not None and not reader.done():
                    reader.cancel()
                    active.append(reader)
            if active:
                await asyncio.gather(*active, return_exceptions=True)
            if proc is not None:
                close_fn = getattr(proc, "close", None)
                if callable(close_fn):
                    close_fn()

    def _build_process_result(self, proc: Any, raw_out: str, raw_err: str) -> GatewayCliResult:
        stdout = self._scrub_text(raw_out)
        stderr = self._scrub_text(raw_err)
        rc = proc.exit_status if hasattr(proc, "exit_status") else getattr(proc, "returncode", 0)
        if rc is None:
            sig_code, sig_name = _signal_exit_code(getattr(proc, "exit_signal", None))
            sig_msg = f"SSH command terminated by signal {sig_name} without exit status."
            return GatewayCliResult(
                success=False,
                stdout=stdout,
                stderr=stderr or sig_msg,
                exit_code=sig_code,
                executor="ssh",
                error_code="ssh_signal_terminated",
                error_message=sig_msg if not stderr else f"{sig_msg} {stderr.strip()}",
                dispatch_phase="post_dispatch",
            )
        eff_rc = int(rc)
        ok = eff_rc == 0
        err_msg = None if ok else (stderr.strip() or f"SSH command exited with code {eff_rc}")
        return GatewayCliResult(
            success=ok,
            stdout=stdout,
            stderr=stderr,
            exit_code=eff_rc,
            executor="ssh",
            error_message=err_msg,
            dispatch_phase="post_dispatch",
        )

    async def _run_on_entry(self, entry: _PooledSshEntry, script: str, timeout: float) -> GatewayCliResult:
        if self._max_output_bytes is not None:
            if not callable(getattr(entry.conn, "create_process", None)):
                # DA-013 / INV-SSH-003: `run()` exposes no incremental read seam (EA-031), so a run-only
                # connection cannot guarantee bounded capture. Fail closed pre-dispatch instead of buffering
                # the full remote output and checking afterwards.
                msg = (
                    f"SSH connection exposes no create_process(); bounded output capture for "
                    f"max_output_bytes={self._max_output_bytes} cannot be guaranteed. The script was not dispatched."
                )
                return GatewayCliResult(
                    success=False,
                    stderr=msg,
                    exit_code=1,
                    executor="ssh",
                    error_code="ssh_bounded_streaming_unsupported",
                    error_message=msg,
                    dispatch_phase="pre_dispatch",
                )
            res = await self._run_bounded_process(entry.conn, script, timeout)
            entry.last_used = self._monotonic()
            return res

        proc = await asyncio.wait_for(entry.conn.run("/bin/bash -s", input=script), timeout=timeout)
        entry.last_used = self._monotonic()
        raw_out = str(getattr(proc, "stdout", "") or "")
        raw_err = str(getattr(proc, "stderr", "") or "")
        return self._build_process_result(proc, raw_out, raw_err)

    def _should_retry_stale(
        self,
        exc: BaseException,
        *,
        is_reused: bool,
        allow_stale_retry: bool | None,
        bundle: GatewayCommandBundle | None,
    ) -> bool:
        if not is_reused:
            return False
        if allow_stale_retry is False:
            return False
        if allow_stale_retry is True:
            return _is_stale_connection_error(exc, self._ssh_mod)
        return _is_pre_exec_channel_error(exc, self._ssh_mod) or (
            bundle is not None and _is_stale_connection_error(exc, self._ssh_mod)
        )

    def _format_failure_result(
        self, exc: BaseException, *, timeout: float, pre_dispatch: bool = False
    ) -> GatewayCliResult:
        phase: Literal["pre_dispatch", "post_dispatch"] = "pre_dispatch" if pre_dispatch else "post_dispatch"
        if isinstance(exc, TimeoutError):
            msg = f"SSH execution timed out after {timeout:g}s."
            return GatewayCliResult(
                success=False,
                stderr=msg,
                exit_code=1,
                executor="ssh",
                error_code="ssh_timeout",
                error_message=msg,
                dispatch_phase=phase,
            )
        msg = self._scrub_text(str(exc)) or f"SSH execution failed ({type(exc).__name__})"
        return GatewayCliResult(
            success=False,
            stderr=msg,
            exit_code=1,
            executor="ssh",
            error_message=msg,
            dispatch_phase=phase,
        )

    async def execute(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float = 30.0,
        bundle: GatewayCommandBundle | None = None,
        repository_script_name: str | None = None,
        allow_stale_retry: bool | None = None,
    ) -> GatewayCliResult:
        """Execute `script` on `target` via `/bin/bash -s` using the multiplexed SSH connection pool."""
        _ = repository_script_name
        eff_timeout = _validate_positive_float(timeout, label="AsyncSshGatewayCliAdapter.execute.timeout")
        if allow_stale_retry is not None and not isinstance(allow_stale_retry, bool):
            raise ValidationError(
                f"AsyncSshGatewayCliAdapter.execute.allow_stale_retry must be bool or None (got {allow_stale_retry!r})."
            )
        if not isinstance(script, str) or "\x00" in script:
            raise ValidationError("SSH script must be a string without NUL bytes.")
        if not self.supports_target(target):
            return GatewayCliResult(
                success=False,
                exit_code=1,
                executor="ssh",
                error_code="missing_ssh_host",
                error_message=f"Target {target.gateway_name!r} has no IPv4 address or hostname.",
                dispatch_phase="pre_dispatch",
            )

        host, port, username = self._resolve_target_endpoint(target)
        key = (host, port, username)

        try:
            entry, is_reused = await self._acquire_entry(key)
        except ServerIdentityError:
            raise
        except Exception as exc:
            # Connection acquisition failed; the script was never dispatched (DA-005 pre-dispatch class).
            return self._format_failure_result(exc, timeout=self._connect_timeout, pre_dispatch=True)

        try:
            return await self._run_on_entry(entry, script, eff_timeout)
        except ServerIdentityError:
            await self._evict_entry(key, entry)
            raise
        except Exception as exc:
            first_pre_dispatch = _is_pre_exec_channel_error(exc, self._ssh_mod)
            if self._should_retry_stale(
                exc,
                is_reused=is_reused,
                allow_stale_retry=allow_stale_retry,
                bundle=bundle,
            ):
                await self._evict_entry(key, entry)
                fresh_entry: _PooledSshEntry | None = None
                try:
                    fresh_entry, _ = await self._acquire_entry(key)
                    return await self._run_on_entry(fresh_entry, script, eff_timeout)
                except ServerIdentityError:
                    if fresh_entry is not None:
                        await self._evict_entry(key, fresh_entry)
                    raise
                except Exception as retry_exc:
                    if fresh_entry is None:
                        return self._format_failure_result(
                            retry_exc,
                            timeout=self._connect_timeout,
                            pre_dispatch=first_pre_dispatch,
                        )
                    if isinstance(retry_exc, TimeoutError) or _is_stale_connection_error(retry_exc, self._ssh_mod):
                        await self._evict_entry(key, fresh_entry)
                    return self._format_failure_result(
                        retry_exc,
                        timeout=eff_timeout,
                        pre_dispatch=(first_pre_dispatch and _is_pre_exec_channel_error(retry_exc, self._ssh_mod)),
                    )

            if isinstance(exc, TimeoutError) or _is_stale_connection_error(exc, self._ssh_mod):
                await self._evict_entry(key, entry)
            return self._format_failure_result(
                exc,
                timeout=eff_timeout,
                pre_dispatch=first_pre_dispatch,
            )

    async def execute_command(
        self,
        target: GatewayCliTarget,
        command: str,
        *,
        timeout: float = 30.0,
    ) -> GatewayCliResult:
        """`GatewayCliPort` entrypoint executing `command` on `target`."""
        return await self.execute(target, command, timeout=timeout)

    async def close(self) -> None:
        """Close all pooled SSH connections deterministically, completing cleanup before propagating `CancelledError`."""
        self._closed = True
        pending_cancel: asyncio.CancelledError | None = None
        state = self._state()
        for key, lock in list(state.connect_locks.items()):
            try:
                async with lock:
                    entry = self._pool.pop(key, None)
                    if entry is not None:
                        await self._close_conn(entry.conn)
            except asyncio.CancelledError as exc:
                if pending_cancel is None:
                    pending_cancel = exc
                entry = self._pool.pop(key, None)
                if entry is not None:
                    try:
                        await self._close_conn(entry.conn)
                    except asyncio.CancelledError as inner_exc:
                        if pending_cancel is None:
                            pending_cancel = inner_exc
        remaining = list(self._pool.values())
        self._pool.clear()
        for entry in remaining:
            try:
                await self._close_conn(entry.conn)
            except asyncio.CancelledError as exc:
                if pending_cancel is None:
                    pending_cancel = exc
        if pending_cancel is not None:
            raise pending_cancel


__all__ = [
    "AsyncSshGatewayCliAdapter",
    "KnownHostsSshVerifier",
    "StrictSshHostKeyVerifier",
    "TofuSshHostKeyVerifier",
    "_append_known_host_atomic",
    "_host_tokens",
    "_is_stale_connection_error",
    "_parse_known_hosts_entries",
    "_primary_host_token",
    "compute_ssh_host_key_fingerprint",
]
