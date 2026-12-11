"""Pooled, multiplexed `asyncssh` gateway CLI adapter and host-key verifiers (`arodonata[ssh]`)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib
import os
import stat
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if sys.platform != "win32":
    import fcntl

from arodonata.core.config import DEFAULT_SSH_KNOWN_HOSTS_PATH, ArodonataSettings, SshHostKeyPolicy
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import (
    CertificateMismatchError,
    ServerIdentityError,
    TrustStoreError,
    UnknownServerCertificateError,
    redact_sid,
)
from arodonata.core.models.gateway_exec import GatewayCommandBundle
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import SshHostKeyVerifier

if TYPE_CHECKING:
    import asyncssh


def _require_asyncssh() -> Any:
    """Import `asyncssh` lazily, raising a clear `ImportError` when `arodonata[ssh]` is absent."""
    try:
        mod = importlib.import_module("asyncssh")
    except ImportError as exc:
        raise ImportError(
            "AsyncSshGatewayCliAdapter requires optional SSH dependencies. "
            "Install them with `pip install 'arodonata[ssh]'`."
        ) from exc
    if mod is None:
        raise ImportError(
            "AsyncSshGatewayCliAdapter requires optional SSH dependencies. "
            "Install them with `pip install 'arodonata[ssh]'`."
        )
    return mod


def compute_ssh_host_key_fingerprint(raw_key: bytes) -> str:
    """Compute canonical OpenSSH `SHA256:<b64>` fingerprint from raw key bytes or OpenSSH public-key bytes."""
    if not raw_key:
        raise TrustStoreError("SSH server presented an empty host key.")
    wire_bytes = raw_key
    if raw_key.startswith((b"ssh-", b"ecdsa-", b"sk-")):
        parts = raw_key.strip().split()
        if len(parts) >= 2:
            try:
                wire_bytes = base64.b64decode(parts[1], validate=True)
            except Exception as exc:
                raise TrustStoreError(f"Invalid OpenSSH host key encoding: {exc}") from exc
    digest = hashlib.sha256(wire_bytes).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _normalize_ssh_fingerprint(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise TrustStoreError("SSH host key fingerprint cannot be blank.")
    if cleaned.lower().startswith("sha256:"):
        return "SHA256:" + cleaned[7:].strip().rstrip("=")
    return "SHA256:" + cleaned.rstrip("=")


def _host_tokens(host: str, port: int) -> tuple[str, ...]:
    clean_host = host.strip()
    bracketed = f"[{clean_host}]:{port}"
    if port == 22:
        return (clean_host, bracketed)
    return (bracketed,)


def _primary_host_token(host: str, port: int) -> str:
    clean_host = host.strip()
    return clean_host if port == 22 else f"[{clean_host}]:{port}"


def _validate_ssh_parent_dir_security(parent: Path) -> None:
    """Verify SSH trust-store parent directory is not a symlink, owned safely, and not non-sticky writable."""
    if not os.path.lexists(parent):
        return
    try:
        st = os.lstat(parent)
    except OSError as exc:
        raise TrustStoreError(f"Failed to stat SSH known_hosts directory {str(parent)!r}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise TrustStoreError(f"Unsafe symlink SSH known_hosts directory {str(parent)!r}: symlinks are forbidden.")
    if not stat.S_ISDIR(st.st_mode):
        raise TrustStoreError(f"Unsafe SSH known_hosts directory {str(parent)!r}: expected directory.")
    if hasattr(os, "geteuid"):
        euid = os.geteuid()
        if st.st_uid not in (euid, 0):
            raise TrustStoreError(
                f"Unsafe ownership on SSH known_hosts directory {str(parent)!r}: owned by uid {st.st_uid}, expected {euid}."
            )
    if os.name != "nt":
        mode = stat.S_IMODE(st.st_mode)
        is_sticky = bool(mode & stat.S_ISVTX)
        if (mode & (stat.S_IWGRP | stat.S_IWOTH)) and not is_sticky:
            raise TrustStoreError(
                f"Unsafe permissions {oct(mode)} on SSH known_hosts directory {str(parent)!r}: "
                "non-sticky group or world write permissions are forbidden (expected 0700)."
            )


def _ensure_ssh_parent_dir(parent: Path) -> None:
    """Create missing SSH trust-store directories with `0700` after validating the nearest existing ancestor."""
    _validate_ssh_parent_dir_security(parent)
    if not os.path.lexists(parent):
        missing_parents: list[Path] = []
        cur = parent
        while not os.path.lexists(cur) and cur != cur.parent:
            missing_parents.append(cur)
            cur = cur.parent
        _validate_ssh_parent_dir_security(cur)
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt" and hasattr(os, "chmod"):
            for created_dir in missing_parents:
                os.chmod(created_dir, 0o700)
    _validate_ssh_parent_dir_security(parent)


def _validate_ssh_file_security(path: Path, *, label: str = "SSH known_hosts file") -> None:
    """Verify symlink refusal, ownership, and safe permissions on `path` and its parent directory."""
    _validate_ssh_parent_dir_security(path.parent)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise TrustStoreError(f"Failed to stat {label} at {str(path)!r}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise TrustStoreError(f"Unsafe symlink {label} at {str(path)!r}: symlinks are forbidden.")
    if not stat.S_ISREG(st.st_mode):
        raise TrustStoreError(f"Unsafe {label} at {str(path)!r}: expected regular file.")
    if hasattr(os, "geteuid"):
        euid = os.geteuid()
        if st.st_uid not in (euid, 0):
            raise TrustStoreError(
                f"Unsafe ownership on {label} {str(path)!r}: owned by uid {st.st_uid}, expected {euid}."
            )
    if os.name != "nt":
        mode = stat.S_IMODE(st.st_mode)
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise TrustStoreError(
                f"Unsafe permissions {oct(mode)} on {label} {str(path)!r}: "
                "group or world write permissions are forbidden (expected 0600)."
            )


def _parse_known_hosts_entries(path: Path) -> dict[str, list[tuple[str, str]]]:
    """Parse an OpenSSH `known_hosts` file into `host_token -> [(key_type, sha256_fingerprint)]`."""
    entries: dict[str, list[tuple[str, str]]] = {}
    _validate_ssh_parent_dir_security(path.parent)
    if not os.path.lexists(path):
        return entries
    _validate_ssh_file_security(path)
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TrustStoreError(f"Unable to read SSH known_hosts file {path}: {exc}") from exc

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("@"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        hosts_field, key_type, b64_blob = parts[0], parts[1], parts[2]
        if hosts_field.startswith("|"):
            continue
        try:
            wire_bytes = base64.b64decode(b64_blob, validate=True)
        except Exception:
            continue
        fp = compute_ssh_host_key_fingerprint(wire_bytes)
        for token in hosts_field.split(","):
            tok = token.strip()
            if tok:
                entries.setdefault(tok, []).append((key_type, fp))
    return entries


def _lookup_known_host_records(
    entries: Mapping[str, list[tuple[str, str]]],
    host: str,
    port: int,
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for tok in _host_tokens(host, port):
        found.extend(entries.get(tok, ()))
    return found


def _append_known_host_atomic(path: Path, host: str, port: int, key_type: str, raw_key: bytes) -> None:
    """Append a first-seen SSH host key to `known_hosts` atomically with `0600` permissions."""
    wire_bytes = raw_key
    if raw_key.startswith((b"ssh-", b"ecdsa-", b"sk-")):
        parts = raw_key.strip().split()
        if len(parts) >= 2:
            wire_bytes = base64.b64decode(parts[1])
    b64_key = base64.b64encode(wire_bytes).decode("ascii")
    entry_line = f"{_primary_host_token(host, port)} {key_type} {b64_key}\n"

    try:
        _ensure_ssh_parent_dir(path.parent)
        if os.path.lexists(path):
            _validate_ssh_file_security(path)
            existing = path.read_text(encoding="utf-8")
        else:
            existing = ""
        if existing and not existing.endswith("\n"):
            existing += "\n"
        new_content = existing + entry_line

        fd, tmp_name = tempfile.mkstemp(prefix=".ssh_known_hosts_", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(new_content)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        except BaseException:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise TrustStoreError(f"Failed writing SSH known_hosts file {path}: {exc}") from exc


class KnownHostsSshVerifier:
    """Fail-closed SSH host-key verifier requiring the host key to match an OpenSSH `known_hosts` file."""

    def __init__(self, known_hosts_path: str | Path = DEFAULT_SSH_KNOWN_HOSTS_PATH) -> None:
        self._path = Path(known_hosts_path).expanduser()

    def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
        _ = raw_key
        entries = _parse_known_hosts_entries(self._path)
        records = _lookup_known_host_records(entries, host, port)
        if not records:
            raise UnknownServerCertificateError(f"SSH host {host}:{port} is not present in known_hosts ({self._path}).")
        norm_fp = _normalize_ssh_fingerprint(fingerprint)
        if (key_type, norm_fp) not in records:
            raise CertificateMismatchError(
                f"SSH host key mismatch for {host}:{port} ({key_type} {norm_fp}) against {self._path}."
            )


class TofuSshHostKeyVerifier:
    """Trust-On-First-Use SSH host-key verifier persisting keys to `known_hosts` and failing closed on drift."""

    def __init__(
        self,
        known_hosts_path: str | Path = DEFAULT_SSH_KNOWN_HOSTS_PATH,
        *,
        lock_timeout: float = 5.0,
    ) -> None:
        self._path = Path(known_hosts_path).expanduser()
        self._lock_timeout = max(0.05, float(lock_timeout))

    def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
        norm_fp = _normalize_ssh_fingerprint(fingerprint)

        # Lock-free fast path for already-known hosts (writer replaces `known_hosts` atomically).
        fast_entries = _parse_known_hosts_entries(self._path)
        fast_records = _lookup_known_host_records(fast_entries, host, port)
        if fast_records:
            if (key_type, norm_fp) not in fast_records:
                raise CertificateMismatchError(
                    f"SSH host key changed for {host}:{port} ({key_type} {norm_fp}); expected one of {fast_records}."
                )
            return

        lock_path = self._path.parent / f".{self._path.name}.lock"
        _ensure_ssh_parent_dir(self._path.parent)

        lock_fh = None
        try:
            if os.path.lexists(lock_path):
                _validate_ssh_file_security(lock_path, label="SSH known_hosts lock")
            if sys.platform != "win32":
                open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                lock_fd = os.open(str(lock_path), open_flags, 0o600)
                lock_fh = os.fdopen(lock_fd, "r+", encoding="utf-8")
                deadline = time.monotonic() + self._lock_timeout
                while True:
                    try:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError as exc:
                        if time.monotonic() >= deadline:
                            raise TrustStoreError(f"Timed out waiting for SSH known_hosts lock ({lock_path}).") from exc
                        time.sleep(0.01)

            entries = _parse_known_hosts_entries(self._path)
            records = _lookup_known_host_records(entries, host, port)
            if not records:
                _append_known_host_atomic(self._path, host, port, key_type, raw_key)
                return
            if (key_type, norm_fp) not in records:
                raise CertificateMismatchError(
                    f"SSH host key changed for {host}:{port} ({key_type} {norm_fp}); expected one of {records}."
                )
        finally:
            if lock_fh is not None:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_fh.close()


class StrictSshHostKeyVerifier:
    """Strict pinned/known_hosts SSH verifier failing closed on unknown hosts or key mismatches."""

    def __init__(
        self,
        known_hosts_path: str | Path | None = DEFAULT_SSH_KNOWN_HOSTS_PATH,
        *,
        pinned_fingerprints: Mapping[str, str] | None = None,
    ) -> None:
        self._path = Path(known_hosts_path).expanduser() if known_hosts_path else None
        self._pinned: dict[str, str] = {}
        if pinned_fingerprints:
            for k, v in pinned_fingerprints.items():
                self._pinned[k.strip()] = _normalize_ssh_fingerprint(v)

    def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
        _ = raw_key
        norm_fp = _normalize_ssh_fingerprint(fingerprint)
        for cand in (f"{host}:{port}", f"[{host}]:{port}", host):
            expected = self._pinned.get(cand)
            if expected is not None:
                if expected != norm_fp:
                    raise CertificateMismatchError(
                        f"SSH pinned fingerprint mismatch for {host}:{port}: got {norm_fp}, expected {expected}."
                    )
                return

        if self._path is not None and self._path.is_file():
            entries = _parse_known_hosts_entries(self._path)
            records = _lookup_known_host_records(entries, host, port)
            if records:
                if (key_type, norm_fp) not in records:
                    raise CertificateMismatchError(
                        f"SSH host key mismatch for {host}:{port} ({key_type} {norm_fp}) against {self._path}."
                    )
                return

        raise UnknownServerCertificateError(f"Strict SSH host-key verification rejected unknown host {host}:{port}.")


def _build_default_verifier(
    policy: SshHostKeyPolicy,
    known_hosts_path: str | Path,
) -> SshHostKeyVerifier:
    if policy == "tofu":
        return TofuSshHostKeyVerifier(known_hosts_path)
    if policy == "strict":
        return StrictSshHostKeyVerifier(known_hosts_path)
    return KnownHostsSshVerifier(known_hosts_path)


def _extract_key_material(key: Any) -> tuple[str, str, bytes]:
    key_type = str(key.get_algorithm()) if hasattr(key, "get_algorithm") else "unknown"
    raw_bytes = bytes(key.export_public_key("openssh")) if hasattr(key, "export_public_key") else b""
    if hasattr(key, "get_fingerprint"):
        fp = str(key.get_fingerprint("sha256"))
    else:
        fp = compute_ssh_host_key_fingerprint(raw_bytes)
    return key_type, fp, raw_bytes


def _is_stale_connection_error(exc: BaseException, ssh_mod: Any | None) -> bool:
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, EOFError)):
        return True
    if isinstance(exc, OSError) and not isinstance(exc, TimeoutError):
        return True
    if ssh_mod is not None:
        ssh_errs = tuple(
            cls
            for cls in (
                getattr(ssh_mod, "DisconnectError", None),
                getattr(ssh_mod, "ConnectionLost", None),
                getattr(ssh_mod, "ChannelOpenError", None),
            )
            if isinstance(cls, type)
        )
        if ssh_errs and isinstance(exc, ssh_errs):
            return True
    return False


@dataclass(slots=True)
class _PooledSshEntry:
    conn: Any
    last_used: float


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

        self._port = int(port) if port is not None else (int(settings.gateway_ssh_port) if settings else 22)
        self._connect_timeout = (
            float(connect_timeout)
            if connect_timeout is not None
            else (float(settings.gateway_ssh_connect_timeout) if settings else 10.0)
        )
        self._idle_ttl = (
            float(idle_ttl)
            if idle_ttl is not None
            else (float(settings.gateway_ssh_pool_idle_ttl) if settings else 300.0)
        )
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
        self._connect_locks: dict[tuple[str, int, str], asyncio.Lock] = {}
        self._closed = False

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
        host = (target.node_ipv4 or target.node_name or "").strip()
        port = int(target.ssh_port) if target.ssh_port is not None else self._port
        username = (self._username or os.environ.get("USER") or "admin").strip()
        return host, port, username

    async def _close_conn(self, conn: Any) -> None:
        close_fn = getattr(conn, "close", None)
        if callable(close_fn):
            res = close_fn()
            if hasattr(res, "__await__"):
                await shielded_best_effort(res)
        wait_closed = getattr(conn, "wait_closed", None)
        if callable(wait_closed):
            await shielded_best_effort(wait_closed())

    async def _open_connection(self, host: str, port: int, username: str) -> Any:
        verifier = self._verifier
        if self._connect_fn is not None:
            return await asyncio.wait_for(
                self._connect_fn(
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

        class _VerifyingSshClient(base_client_cls):  # type: ignore[valid-type, misc]
            def validate_host_public_key(self, c_host: str, addr: str, c_port: int, key: Any) -> bool:
                _ = (c_host, addr, c_port)
                try:
                    key_type, fp, raw_bytes = _extract_key_material(key)
                    verifier.verify(host, port, key_type, fp, raw_bytes)
                except ServerIdentityError as exc:
                    identity_error.append(exc)
                    return False
                except Exception as exc:
                    identity_error.append(TrustStoreError(f"SSH host-key extraction failed for {host}:{port}: {exc}"))
                    return False
                return True

        # Pass `([], [], [])` so asyncssh initializes `_trusted_host_keys = set()`
        # and ALWAYS invokes `_VerifyingSshClient.validate_host_public_key` (`known_hosts=None` bypasses it).
        connect_kwargs: dict[str, Any] = {
            "host": host,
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

    async def _acquire_entry(self, key: tuple[str, int, str]) -> tuple[_PooledSshEntry, bool]:
        if self._closed:
            raise RuntimeError("AsyncSshGatewayCliAdapter is closed.")
        lock = self._connect_locks.setdefault(key, asyncio.Lock())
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
        lock = self._connect_locks.setdefault(key, asyncio.Lock())
        async with lock:
            if self._pool.get(key) is entry:
                self._pool.pop(key, None)
            await self._close_conn(entry.conn)

    async def _run_on_entry(self, entry: _PooledSshEntry, script: str, timeout: float) -> GatewayCliResult:
        proc = await asyncio.wait_for(entry.conn.run("/bin/bash -s", input=script), timeout=timeout)
        entry.last_used = self._monotonic()
        rc = getattr(proc, "exit_status", getattr(proc, "returncode", 0))
        eff_rc = 0 if rc is None else int(rc)
        stdout = self._scrub_text(str(getattr(proc, "stdout", "") or ""))
        stderr = self._scrub_text(str(getattr(proc, "stderr", "") or ""))
        ok = eff_rc == 0
        err_msg = None if ok else (stderr.strip() or f"SSH command exited with code {eff_rc}")
        return GatewayCliResult(
            success=ok,
            stdout=stdout,
            stderr=stderr,
            exit_code=eff_rc,
            executor="ssh",
            error_message=err_msg,
        )

    async def execute(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float = 30.0,
        bundle: GatewayCommandBundle | None = None,
        repository_script_name: str | None = None,
    ) -> GatewayCliResult:
        """Execute `script` on `target` via `/bin/bash -s` using the multiplexed SSH connection pool."""
        _ = (bundle, repository_script_name)
        if not self.supports_target(target):
            return GatewayCliResult(
                success=False,
                exit_code=1,
                executor="ssh",
                error_code="missing_ssh_host",
                error_message=f"Target {target.gateway_name!r} has no IPv4 address or hostname.",
            )

        host, port, username = self._resolve_target_endpoint(target)
        key = (host, port, username)

        try:
            entry, is_reused = await self._acquire_entry(key)
        except ServerIdentityError:
            raise
        except Exception as exc:
            msg = self._scrub_text(str(exc))
            return GatewayCliResult(
                success=False,
                stderr=msg,
                exit_code=1,
                executor="ssh",
                error_message=msg,
            )

        try:
            return await self._run_on_entry(entry, script, timeout)
        except ServerIdentityError:
            await self._evict_entry(key, entry)
            raise
        except Exception as exc:
            if is_reused and _is_stale_connection_error(exc, self._ssh_mod):
                await self._evict_entry(key, entry)
                fresh_entry: _PooledSshEntry | None = None
                try:
                    fresh_entry, _ = await self._acquire_entry(key)
                    return await self._run_on_entry(fresh_entry, script, timeout)
                except ServerIdentityError:
                    if fresh_entry is not None:
                        await self._evict_entry(key, fresh_entry)
                    raise
                except Exception as retry_exc:
                    if fresh_entry is not None and _is_stale_connection_error(retry_exc, self._ssh_mod):
                        await self._evict_entry(key, fresh_entry)
                    msg = self._scrub_text(str(retry_exc))
                    return GatewayCliResult(
                        success=False,
                        stderr=msg,
                        exit_code=1,
                        executor="ssh",
                        error_message=msg,
                    )

            if _is_stale_connection_error(exc, self._ssh_mod):
                await self._evict_entry(key, entry)
            msg = self._scrub_text(str(exc))
            return GatewayCliResult(
                success=False,
                stderr=msg,
                exit_code=1,
                executor="ssh",
                error_message=msg,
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
        """Close all pooled SSH connections deterministically, synchronizing with in-flight connects."""
        self._closed = True
        for key, lock in list(self._connect_locks.items()):
            async with lock:
                entry = self._pool.pop(key, None)
                if entry is not None:
                    await self._close_conn(entry.conn)
        remaining = list(self._pool.values())
        self._pool.clear()
        for entry in remaining:
            await self._close_conn(entry.conn)


__all__ = [
    "AsyncSshGatewayCliAdapter",
    "KnownHostsSshVerifier",
    "StrictSshHostKeyVerifier",
    "TofuSshHostKeyVerifier",
    "compute_ssh_host_key_fingerprint",
]
