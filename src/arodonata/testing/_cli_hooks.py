"""Unified SSH and CPRID CLI command hooks, runtime overrides, and deterministic resolver."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from ._overlays import resolve_legacy_cli_fixture, resolve_m2_cli_fixture

if TYPE_CHECKING:
    from ._replay_cli import FileReplayCliMock

CliOverrideKey = tuple[str, int | None, str | None, str | None]


@dataclass(frozen=True, slots=True)
class CliCallContext:
    """Immutable context passed to unified SSH and CPRID CLI command handlers."""

    node_name: str
    command: str
    transport: Literal["ssh", "cprid"]
    vsid: int | None = None
    vs_name: str | None = None
    sgm_id: str | None = None
    command_key: str | None = None
    script_type: str | None = None
    script_name: str | None = None
    args: str = ""
    domain: str | None = None


@dataclass(frozen=True, slots=True)
class CliHookResult:
    """Structured result returned by CLI command hooks and runtime overrides."""

    stdout: str
    stderr: str = ""
    exit_code: int = 0


CliCommandHandler = Callable[[CliCallContext], CliHookResult | str | None]
CliPredicate = Callable[[CliCallContext], bool]


@dataclass(frozen=True, slots=True)
class CliCommandOverride:
    """Runtime CLI command override keyed by `(node_name, vsid, sgm_id, command_key)`."""

    node_name: str
    stdout: str
    stderr: str = ""
    exit_code: int = 0
    vsid: int | None = None
    sgm_id: str | None = None
    command_key: str | None = None


@dataclass(frozen=True, slots=True)
class RegisteredCliHook:
    """Registered CLI command hook with optional node, command-key, and predicate filters."""

    handler: CliCommandHandler
    command_key: str | None = None
    node_name: str | None = None
    predicate: CliPredicate | None = None


def match_runtime_cli_override(
    overrides: Mapping[CliOverrideKey, CliCommandOverride],
    ctx: CliCallContext,
) -> CliHookResult | None:
    """Match runtime `cli-override` in deterministic specificity order."""
    if not overrides:
        return None
    node = ctx.node_name
    vsid = int(ctx.vsid) if ctx.vsid is not None else None
    sgm = ctx.sgm_id
    key = ctx.command_key
    candidates: list[CliOverrideKey] = [
        (node, vsid, sgm, key),
        (node, None, sgm, key),
        (node, vsid, None, key),
        (node, None, None, key),
        (node, vsid, sgm, None),
        (node, vsid, None, None),
        (node, None, sgm, None),
        (node, None, None, None),
    ]
    seen: set[CliOverrideKey] = set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        hit = overrides.get(cand)
        if hit is not None:
            return CliHookResult(stdout=hit.stdout, stderr=hit.stderr, exit_code=hit.exit_code)
    return None


def invoke_cli_hooks(
    hooks: Sequence[RegisteredCliHook],
    ctx: CliCallContext,
) -> CliHookResult | None:
    """Invoke registered CLI command hooks in LIFO order; returning `None` falls through."""
    for entry in reversed(hooks):
        if entry.node_name is not None and entry.node_name != ctx.node_name:
            continue
        if entry.command_key is not None and entry.command_key != ctx.command_key:
            continue
        if entry.predicate is not None and not entry.predicate(ctx):
            continue
        out = entry.handler(ctx)
        if out is None:
            continue
        if isinstance(out, CliHookResult):
            return out
        if isinstance(out, str):
            return CliHookResult(stdout=out)
        raise TypeError(f"CLI command handler must return CliHookResult, str, or None, got {type(out).__name__}.")
    return None


def resolve_cli_command_output(
    cli_mock: FileReplayCliMock,
    ctx: CliCallContext,
    *,
    legacy_fallback: Callable[[], CliHookResult | None] | None = None,
    include_disk_fixtures: bool = True,
) -> CliHookResult | None:
    """Resolve CLI/CPRID output with exact precedence.

    Precedence:
    1. Runtime `cli-override` (`cli_mock._command_overrides`)
    2. Registered CLI command hooks (`cli_mock._command_handlers`, LIFO)
    3. Legacy memory overrides (`legacy_fallback` or `set_cli_stdout`)
    4. M2 command-keyed disk fixtures (`overlays` -> `base`)
    5. Legacy `<node>__vs_<vsid>.txt` / `<node>__vs_none.txt` disk fixtures
    """
    runtime_hit = match_runtime_cli_override(cli_mock._command_overrides, ctx)
    if runtime_hit is not None:
        return runtime_hit

    hook_hit = invoke_cli_hooks(cli_mock._command_handlers, ctx)
    if hook_hit is not None:
        return hook_hit

    if legacy_fallback is not None:
        legacy_hit = legacy_fallback()
        if legacy_hit is not None:
            return legacy_hit
    else:
        eff_vsid = int(ctx.vsid) if ctx.vsid is not None else 0
        mem_override = cli_mock._cli_overrides.get((ctx.node_name, eff_vsid))
        if mem_override is not None:
            return CliHookResult(stdout=mem_override)

    if not include_disk_fixtures:
        return None

    if ctx.command_key:
        m2_out = resolve_m2_cli_fixture(
            cli_mock._cli_dirs,
            node_name=ctx.node_name,
            command_key=ctx.command_key,
            vsid=ctx.vsid,
            sgm_id=ctx.sgm_id,
        )
        if m2_out is not None:
            return CliHookResult(stdout=m2_out)

    eff_vsid = int(ctx.vsid) if ctx.vsid is not None else 0
    legacy_disk = resolve_legacy_cli_fixture(
        cli_mock._cli_dirs,
        node_name=ctx.node_name,
        vsid=eff_vsid,
    )
    if legacy_disk is not None:
        return CliHookResult(stdout=legacy_disk)
    return None


__all__ = [
    "CliCallContext",
    "CliCommandHandler",
    "CliCommandOverride",
    "CliHookResult",
    "CliOverrideKey",
    "CliPredicate",
    "RegisteredCliHook",
    "invoke_cli_hooks",
    "match_runtime_cli_override",
    "resolve_cli_command_output",
]
