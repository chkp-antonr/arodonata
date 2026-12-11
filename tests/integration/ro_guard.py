"""Read-only lab transport allowlist guard for live Check Point integration runs."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from arodonata import ArodonataClient

READ_ONLY_EXACT_COMMANDS: frozenset[str] = frozenset({"login", "logout", "keepalive", "where-used"})


class ReadOnlyLabViolationError(AssertionError):
    """Raised when a test or fixture attempts a non-read-only API call under ``ARODONATA_LAB_READ_ONLY=true``."""


def normalize_api_command(command: str) -> str:
    """Normalize a Check Point API command name (strip whitespace, leading slash, and ``web_api/`` prefix)."""
    cmd = command.strip().lstrip("/")
    if cmd.lower().startswith("web_api/"):
        cmd = cmd[len("web_api/") :]
    return cmd.strip().lower()


def is_allowed_readonly_command(command: str, *, allow_ro_cprid: bool = False) -> bool:
    """Return ``True`` only for explicitly allowlisted read-only Check Point Web API commands."""
    cmd = normalize_api_command(command)
    if not cmd:
        return False
    if cmd in READ_ONLY_EXACT_COMMANDS or cmd.startswith("show-"):
        return True
    return allow_ro_cprid and cmd == "run-script"


class ReadOnlyTransportGuard:
    """Callable wrapper around ``ApiTransport.execute`` that blocks mutating commands before network I/O."""

    def __init__(
        self,
        inner_execute: Callable[..., Awaitable[Any]],
        *,
        allow_ro_cprid: bool = False,
    ) -> None:
        self._inner_execute = inner_execute
        self.allow_ro_cprid = allow_ro_cprid

    async def __call__(self, server_ip: str, command: str, *args: Any, **kwargs: Any) -> Any:
        if not is_allowed_readonly_command(command, allow_ro_cprid=self.allow_ro_cprid):
            raise ReadOnlyLabViolationError(
                f"Blocked non-read-only Check Point API command {command!r} in read-only lab mode "
                f"(allow_ro_cprid={self.allow_ro_cprid})"
            )
        return await self._inner_execute(server_ip, command, *args, **kwargs)


def install_readonly_transport_guard(
    client: ArodonataClient,
    *,
    allow_ro_cprid: bool = False,
) -> None:
    """Wrap ``client.amgmt.transport.execute`` with ``ReadOnlyTransportGuard`` (idempotent)."""
    amgmt = getattr(client, "amgmt", None)
    if amgmt is None:
        return
    transport = getattr(amgmt, "transport", None)
    if transport is None:
        return
    current_exec = getattr(transport, "execute", None)
    if current_exec is None or isinstance(current_exec, ReadOnlyTransportGuard):
        return
    transport.execute = ReadOnlyTransportGuard(current_exec, allow_ro_cprid=allow_ro_cprid)
