"""SSH host-key fingerprint helpers, POSIX trust-store security checks, and host-key verifiers."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path

if sys.platform != "win32":
    import fcntl

from arodonata.core.config import DEFAULT_SSH_KNOWN_HOSTS_PATH, SshHostKeyPolicy
from arodonata.core.errors import (
    CertificateMismatchError,
    TrustStoreError,
    UnknownServerCertificateError,
)
from arodonata.core.ports import SshHostKeyVerifier


def _validate_ssh_host_token(host: str) -> str:
    """Validate an SSH host token against whitespace, comma, NUL, and control-char injection."""
    if not isinstance(host, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise TrustStoreError(f"Unsafe SSH host token {host!r}: control characters are forbidden.")
    cleaned = host.strip()
    if not cleaned or any(ch.isspace() or ch == "," for ch in cleaned):
        raise TrustStoreError(f"Unsafe SSH host token {host!r}: whitespace and commas are forbidden.")
    return cleaned


def _validate_ssh_key_type(key_type: str) -> str:
    """Validate an SSH key algorithm token against whitespace, NUL, and control-char injection."""
    if not isinstance(key_type, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in key_type):
        raise TrustStoreError(f"Unsafe SSH key_type {key_type!r}: control characters are forbidden.")
    cleaned = key_type.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise TrustStoreError(f"Unsafe SSH key_type {key_type!r}: whitespace is forbidden.")
    return cleaned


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
    clean_host = _validate_ssh_host_token(host)
    bracketed = f"[{clean_host}]:{port}"
    if port == 22:
        return (clean_host, bracketed)
    return (bracketed,)


def _primary_host_token(host: str, port: int) -> str:
    clean_host = _validate_ssh_host_token(host)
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
        try:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name != "nt" and hasattr(os, "chmod"):
                for created_dir in missing_parents:
                    os.chmod(created_dir, 0o700)
        except OSError as exc:
            raise TrustStoreError(f"Failed creating SSH known_hosts directory {str(parent)!r}: {exc}") from exc
    _validate_ssh_parent_dir_security(parent)


def _validate_ssh_stat_security(st: os.stat_result, path: Path, *, label: str = "SSH known_hosts file") -> None:
    """Validate ownership, regular-file status, and safe mode on an already-stat'd or opened file."""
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


def _validate_ssh_file_security(path: Path, *, label: str = "SSH known_hosts file") -> None:
    """Verify symlink refusal, ownership, and safe permissions on `path` and its parent directory."""
    _validate_ssh_parent_dir_security(path.parent)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise TrustStoreError(f"Failed to stat {label} at {str(path)!r}: {exc}") from exc
    _validate_ssh_stat_security(st, path, label=label)


def _open_and_read_known_hosts_safe(path: Path) -> str | None:
    """Open `path` with `O_NOFOLLOW`, validate `os.fstat(fd)` without TOCTOU, and return text or `None` if absent."""
    _validate_ssh_parent_dir_security(path.parent)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except FileNotFoundError as exc:
        if os.path.lexists(path):
            raise TrustStoreError(f"Unsafe broken symlink SSH known_hosts file at {str(path)!r}.") from exc
        return None
    except OSError as exc:
        if os.path.islink(path):
            raise TrustStoreError(
                f"Unsafe symlink SSH known_hosts file at {str(path)!r}: symlinks are forbidden."
            ) from exc
        raise TrustStoreError(f"Unable to read SSH known_hosts file {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        _validate_ssh_stat_security(st, path, label="SSH known_hosts file")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read()
    except TrustStoreError:
        raise
    except OSError as exc:
        raise TrustStoreError(f"Unable to read SSH known_hosts file {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_known_hosts_text(content: str) -> dict[str, list[tuple[str, str]]]:
    """Parse OpenSSH `known_hosts` text into `host_token -> [(key_type, sha256_fingerprint)]`."""
    entries: dict[str, list[tuple[str, str]]] = {}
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


def _parse_known_hosts_entries(path: Path) -> dict[str, list[tuple[str, str]]]:
    """Parse an OpenSSH `known_hosts` file safely via `O_NOFOLLOW` + `os.fstat(fd)`."""
    content = _open_and_read_known_hosts_safe(path)
    if content is None:
        return {}
    return _parse_known_hosts_text(content)


def _lookup_known_host_records(
    entries: Mapping[str, list[tuple[str, str]]],
    host: str,
    port: int,
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for tok in _host_tokens(host, port):
        found.extend(entries.get(tok, ()))
    return found


def _append_known_host_atomic(
    path: Path,
    host: str,
    port: int,
    key_type: str,
    raw_key: bytes,
    *,
    existing_content: str | None = None,
) -> None:
    """Append a first-seen SSH host key to `known_hosts` atomically with `0600` permissions."""
    clean_host = _validate_ssh_host_token(host)
    clean_key_type = _validate_ssh_key_type(key_type)
    wire_bytes = raw_key
    if raw_key.startswith((b"ssh-", b"ecdsa-", b"sk-")):
        parts = raw_key.strip().split()
        if len(parts) >= 2:
            wire_bytes = base64.b64decode(parts[1])
    b64_key = base64.b64encode(wire_bytes).decode("ascii")
    entry_line = f"{_primary_host_token(clean_host, port)} {clean_key_type} {b64_key}\n"

    try:
        _ensure_ssh_parent_dir(path.parent)
        existing = existing_content if existing_content is not None else (_open_and_read_known_hosts_safe(path) or "")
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
    except TrustStoreError:
        raise
    except OSError as exc:
        raise TrustStoreError(f"Failed writing SSH known_hosts file {path}: {exc}") from exc


class KnownHostsSshVerifier:
    """Fail-closed SSH host-key verifier requiring the host key to match an OpenSSH `known_hosts` file."""

    def __init__(self, known_hosts_path: str | Path = DEFAULT_SSH_KNOWN_HOSTS_PATH) -> None:
        self._path = Path(known_hosts_path).expanduser()

    def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
        _ = raw_key
        clean_host = _validate_ssh_host_token(host)
        clean_key_type = _validate_ssh_key_type(key_type)
        entries = _parse_known_hosts_entries(self._path)
        records = _lookup_known_host_records(entries, clean_host, port)
        if not records:
            raise UnknownServerCertificateError(
                f"SSH host {clean_host}:{port} is not present in known_hosts ({self._path})."
            )
        norm_fp = _normalize_ssh_fingerprint(fingerprint)
        if (clean_key_type, norm_fp) not in records:
            raise CertificateMismatchError(
                f"SSH host key mismatch for {clean_host}:{port} ({clean_key_type} {norm_fp}) against {self._path}."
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
        clean_host = _validate_ssh_host_token(host)
        clean_key_type = _validate_ssh_key_type(key_type)
        norm_fp = _normalize_ssh_fingerprint(fingerprint)

        # Lock-free fast path for already-known hosts (writer replaces `known_hosts` atomically).
        fast_entries = _parse_known_hosts_entries(self._path)
        fast_records = _lookup_known_host_records(fast_entries, clean_host, port)
        if fast_records:
            if (clean_key_type, norm_fp) not in fast_records:
                raise CertificateMismatchError(
                    f"SSH host key changed for {clean_host}:{port} ({clean_key_type} {norm_fp}); "
                    f"expected one of {fast_records}."
                )
            return

        lock_path = self._path.parent / f".{self._path.name}.lock"
        _ensure_ssh_parent_dir(self._path.parent)

        lock_fd = -1
        lock_fh = None
        try:
            if os.path.lexists(lock_path):
                _validate_ssh_file_security(lock_path, label="SSH known_hosts lock")
            if sys.platform != "win32":
                open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                try:
                    lock_fd = os.open(str(lock_path), open_flags, 0o600)
                    _validate_ssh_stat_security(os.fstat(lock_fd), lock_path, label="SSH known_hosts lock")
                    lock_fh = os.fdopen(lock_fd, "r+", encoding="utf-8")
                    lock_fd = -1
                except OSError as exc:
                    if lock_fd >= 0:
                        os.close(lock_fd)
                        lock_fd = -1
                    raise TrustStoreError(f"Failed to open SSH known_hosts lock {lock_path}: {exc}") from exc

                deadline = time.monotonic() + self._lock_timeout
                while True:
                    try:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError as exc:
                        if time.monotonic() >= deadline:
                            raise TrustStoreError(f"Timed out waiting for SSH known_hosts lock ({lock_path}).") from exc
                        time.sleep(0.01)
                    except OSError as exc:
                        raise TrustStoreError(f"Failed locking SSH known_hosts lock ({lock_path}): {exc}") from exc

            # Double-check under flock so concurrent writes from other hosts/processes are never lost or duplicated.
            locked_content = _open_and_read_known_hosts_safe(self._path) or ""
            entries = _parse_known_hosts_text(locked_content)
            records = _lookup_known_host_records(entries, clean_host, port)
            if not records:
                _append_known_host_atomic(
                    self._path,
                    clean_host,
                    port,
                    clean_key_type,
                    raw_key,
                    existing_content=locked_content,
                )
                return
            if (clean_key_type, norm_fp) not in records:
                raise CertificateMismatchError(
                    f"SSH host key changed for {clean_host}:{port} ({clean_key_type} {norm_fp}); "
                    f"expected one of {records}."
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
        clean_host = _validate_ssh_host_token(host)
        clean_key_type = _validate_ssh_key_type(key_type)
        norm_fp = _normalize_ssh_fingerprint(fingerprint)
        for cand in (f"{clean_host}:{port}", f"[{clean_host}]:{port}", clean_host):
            expected = self._pinned.get(cand)
            if expected is not None:
                if expected != norm_fp:
                    raise CertificateMismatchError(
                        f"SSH pinned fingerprint mismatch for {clean_host}:{port}: got {norm_fp}, expected {expected}."
                    )
                return

        if self._path is not None:
            entries = _parse_known_hosts_entries(self._path)
            records = _lookup_known_host_records(entries, clean_host, port)
            if records:
                if (clean_key_type, norm_fp) not in records:
                    raise CertificateMismatchError(
                        f"SSH host key mismatch for {clean_host}:{port} ({clean_key_type} {norm_fp}) against {self._path}."
                    )
                return

        raise UnknownServerCertificateError(
            f"Strict SSH host-key verification rejected unknown host {clean_host}:{port}."
        )


def _build_default_verifier(
    policy: SshHostKeyPolicy,
    known_hosts_path: str | Path,
) -> SshHostKeyVerifier:
    if policy == "tofu":
        return TofuSshHostKeyVerifier(known_hosts_path)
    if policy == "strict":
        return StrictSshHostKeyVerifier(known_hosts_path)
    return KnownHostsSshVerifier(known_hosts_path)


__all__ = [
    "KnownHostsSshVerifier",
    "StrictSshHostKeyVerifier",
    "TofuSshHostKeyVerifier",
    "_append_known_host_atomic",
    "_build_default_verifier",
    "_ensure_ssh_parent_dir",
    "_host_tokens",
    "_lookup_known_host_records",
    "_normalize_ssh_fingerprint",
    "_parse_known_hosts_entries",
    "_parse_known_hosts_text",
    "_primary_host_token",
    "_validate_ssh_file_security",
    "_validate_ssh_host_token",
    "_validate_ssh_key_type",
    "_validate_ssh_parent_dir_security",
    "compute_ssh_host_key_fingerprint",
]
