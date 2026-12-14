"""Internal validation, asyncssh inspection, and stream helpers for the SSH adapter."""

from __future__ import annotations

import asyncio
import importlib
import math
import signal
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arodonata.adapters.ssh.host_key_verifiers import compute_ssh_host_key_fingerprint
from arodonata.core.errors import ValidationError


@dataclass(slots=True)
class PooledSshEntry:
    """Pooled SSH connection handle and last-used monotonic timestamp."""

    conn: Any
    last_used: float


@dataclass(slots=True)
class SshLoopState:
    """Per-event-loop connect and TOFU serialization locks."""

    connect_locks: dict[tuple[str, int, str], asyncio.Lock] = field(default_factory=dict)
    tofu_locks: dict[tuple[Path, str, int], asyncio.Lock] = field(default_factory=dict)


def require_asyncssh() -> Any:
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


def validate_port(value: Any, *, label: str) -> int:
    """Validate TCP port integer in `[1, 65535]`, rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
        raise ValidationError(f"{label} must be an integer between 1 and 65535 (got {value!r}).")
    return value


def validate_positive_float(value: Any, *, label: str, allow_zero: bool = False) -> float:
    """Validate finite numeric timeout/TTL value, rejecting booleans, NaN, and Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{label} must be a finite number (got {value!r}).")
    fval = float(value)
    if math.isnan(fval) or math.isinf(fval):
        raise ValidationError(f"{label} must be finite (got {value!r}).")
    if allow_zero:
        if fval < 0:
            raise ValidationError(f"{label} must be >= 0 (got {value!r}).")
    elif fval <= 0:
        raise ValidationError(f"{label} must be > 0 (got {value!r}).")
    return fval


def extract_key_material(key: Any) -> tuple[str, str, bytes]:
    """Extract `(key_type, sha256_fingerprint, openssh_public_key_bytes)` from an `asyncssh` host key."""
    key_type = str(key.get_algorithm()) if hasattr(key, "get_algorithm") else "unknown"
    raw_bytes = bytes(key.export_public_key("openssh")) if hasattr(key, "export_public_key") else b""
    fp = (
        str(key.get_fingerprint("sha256"))
        if hasattr(key, "get_fingerprint")
        else compute_ssh_host_key_fingerprint(raw_bytes)
    )
    return key_type, fp, raw_bytes


def is_pre_exec_channel_error(exc: BaseException, ssh_mod: Any | None) -> bool:
    """Return True when `exc` is an `asyncssh.ChannelOpenError` before remote command execution."""
    mod = ssh_mod if ssh_mod is not None else sys.modules.get("asyncssh")
    if mod is not None:
        chan_err = getattr(mod, "ChannelOpenError", None)
        if isinstance(chan_err, type) and isinstance(exc, chan_err):
            return True
    return type(exc).__module__.startswith("asyncssh") and type(exc).__name__ == "ChannelOpenError"


def is_stale_connection_error(exc: BaseException, ssh_mod: Any | None) -> bool:
    """Return True for broken/stale SSH transport or channel errors safe to evict from the pool."""
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, EOFError)):
        return True
    if isinstance(exc, OSError) and not isinstance(exc, TimeoutError):
        return True
    mod = ssh_mod if ssh_mod is not None else sys.modules.get("asyncssh")
    if mod is not None:
        ssh_errs = tuple(
            cls
            for cls in (
                getattr(mod, "DisconnectError", None),
                getattr(mod, "ConnectionLost", None),
                getattr(mod, "ChannelOpenError", None),
            )
            if isinstance(cls, type)
        )
        if ssh_errs and isinstance(exc, ssh_errs):
            return True
    return type(exc).__module__.startswith("asyncssh") and type(exc).__name__ in {
        "DisconnectError",
        "ConnectionLost",
        "ChannelOpenError",
    }


def signal_exit_code(exit_signal: Any) -> tuple[int, str]:
    """Map an `asyncssh` `exit_signal` value to `(128 + signum, signal_name)` fail-closed."""
    raw_name = ""
    if isinstance(exit_signal, (tuple, list)) and exit_signal:
        raw_name = str(exit_signal[0] or "").strip()
    elif isinstance(exit_signal, str):
        raw_name = exit_signal.strip()
    if not raw_name:
        return 1, "unknown"
    upper = raw_name.upper()
    sig_key = upper if upper.startswith("SIG") else f"SIG{upper}"
    sig_obj = signal.Signals.__members__.get(sig_key)
    code = (128 + int(sig_obj.value)) if sig_obj is not None else 1
    return code, raw_name


async def read_bounded_stream(stream: Any, remaining: list[int]) -> tuple[str, bool]:
    """Read text chunks from an async stream enforcing the shared `remaining[0]` byte budget."""
    chunks: list[str] = []
    while True:
        chunk = await stream.read(min(4096, max(1, remaining[0] + 1)))
        if not chunk:
            return "".join(chunks), False
        text = chunk.decode("utf-8", errors="replace") if isinstance(chunk, (bytes, bytearray)) else str(chunk)
        nbytes = len(chunk) if isinstance(chunk, (bytes, bytearray)) else len(text.encode("utf-8"))
        if nbytes > remaining[0]:
            if remaining[0] > 0:
                chunks.append(text.encode("utf-8")[: remaining[0]].decode("utf-8", errors="ignore"))
                remaining[0] = 0
            return "".join(chunks), True
        remaining[0] -= nbytes
        chunks.append(text)
