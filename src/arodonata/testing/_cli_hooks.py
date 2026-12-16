"""Unified SSH and CPRID CLI command hooks, runtime overrides, and deterministic resolver."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from ._cli_builtin_fixtures import infer_command_key, is_route_collection_script, render_builtin_cli_command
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
    include_builtin_fixtures: bool = True,
    include_legacy_disk_fixtures: bool = True,
    skip_tiers_1_2: bool = False,
) -> CliHookResult | None:
    """Resolve CLI/CPRID output with exact 6-tier precedence.

    Precedence:
    1. Runtime `cli-override` (`cli_mock._command_overrides`)
    2. Registered CLI command hooks (`cli_mock._command_handlers`, LIFO)
    3. Legacy memory overrides (`legacy_fallback` or `set_cli_stdout`)
    4. M2 command-keyed disk fixtures (`overlays` -> `base`)
    5. Built-in standard Check Point CLI responder (`_cli_builtin_fixtures.py`)
    6. Legacy `<node>__vs_<vsid>.txt` / `<node>__vs_none.txt` disk fixtures
    """
    eff_ctx = ctx
    if eff_ctx.command_key is None:
        inferred = infer_command_key(eff_ctx.command)
        if inferred is not None:
            eff_ctx = CliCallContext(
                node_name=eff_ctx.node_name,
                command=eff_ctx.command,
                transport=eff_ctx.transport,
                vsid=eff_ctx.vsid,
                vs_name=eff_ctx.vs_name,
                sgm_id=eff_ctx.sgm_id,
                command_key=inferred,
                script_type=eff_ctx.script_type,
                script_name=eff_ctx.script_name,
                args=eff_ctx.args,
                domain=eff_ctx.domain,
            )

    if not skip_tiers_1_2:
        runtime_hit = match_runtime_cli_override(cli_mock._command_overrides, eff_ctx)
        if runtime_hit is not None:
            return runtime_hit

        hook_hit = invoke_cli_hooks(cli_mock._command_handlers, eff_ctx)
        if hook_hit is not None:
            return hook_hit

    eff_vsid = int(eff_ctx.vsid) if eff_ctx.vsid is not None else 0
    if legacy_fallback is not None:
        legacy_hit = legacy_fallback()
        if legacy_hit is not None:
            return legacy_hit
    else:
        mem_override = cli_mock._cli_overrides.get((eff_ctx.node_name, eff_vsid))
        if mem_override is not None:
            return CliHookResult(stdout=mem_override)

    if include_disk_fixtures and eff_ctx.command_key:
        m2_out = resolve_m2_cli_fixture(
            cli_mock._cli_dirs,
            node_name=eff_ctx.node_name,
            command_key=eff_ctx.command_key,
            vsid=eff_ctx.vsid,
            sgm_id=eff_ctx.sgm_id,
        )
        if m2_out is not None:
            return CliHookResult(stdout=m2_out)

    if include_builtin_fixtures and not is_route_collection_script(eff_ctx.command):
        meta = cli_mock.get_gateway_metadata(eff_ctx.node_name)
        builtin_hit = render_builtin_cli_command(
            eff_ctx.node_name,
            command=eff_ctx.command,
            command_key=eff_ctx.command_key,
            vsid=eff_ctx.vsid,
            vs_name=eff_ctx.vs_name,
            sgm_id=eff_ctx.sgm_id,
            metadata=meta,
        )
        if builtin_hit is not None:
            b_stdout, b_stderr, b_rc = builtin_hit
            return CliHookResult(stdout=b_stdout, stderr=b_stderr, exit_code=b_rc)

    if include_disk_fixtures and include_legacy_disk_fixtures:
        legacy_disk = resolve_legacy_cli_fixture(
            cli_mock._cli_dirs,
            node_name=eff_ctx.node_name,
            vsid=eff_vsid,
        )
        if legacy_disk is not None:
            return CliHookResult(stdout=legacy_disk)
    return None


def format_sgm_entries(entries: Sequence[tuple[int, str, str, str, int]]) -> list[str]:
    """Format legacy per-SGM `(vsid, vs_name, key, stdout, rc)` tuples into wire markers."""
    by_vs: dict[tuple[int, str], list[tuple[str, str, int]]] = defaultdict(list)
    for vsid, vs_name, key, stdout, rc in entries:
        eff_name = vs_name or (f"VS_{vsid}" if vsid > 0 else "VS0")
        by_vs[(vsid, eff_name)].append((key, stdout, rc))
    lines: list[str] = []
    for (vsid, vs_name), cmds in by_vs.items():
        if vsid >= 0:
            lines.append(f"===ARODONATA_VS_START vsid={vsid} name={vs_name}===")
        for key, stdout, rc in cmds:
            lines.append(f"===ARODONATA_CMD_START {key}===")
            if stdout:
                lines.extend(stdout.rstrip("\n").splitlines())
            lines.append(f"===ARODONATA_CMD_END {key} rc={rc}===")
        if vsid >= 0:
            lines.append("===ARODONATA_VS_END===")
    return lines


def render_legacy_sgm_overrides(by_sgm: Mapping[str, Sequence[tuple[int, str, str, str, int]]]) -> str:
    """Render Tier 3 legacy `_sgm_command_overrides` into a `GatewayCommandBundle` envelope."""
    lines: list[str] = ["===ARODONATA_EXEC_BUNDLE_START==="]
    gexec_sgms: list[tuple[str, Sequence[tuple[int, str, str, str, int]]]] = []
    for cur_sgm, entries in by_sgm.items():
        if cur_sgm in ("local", "global"):
            lines.append(f"===ARODONATA_SGM_START id={cur_sgm}===")
            lines.extend(format_sgm_entries(entries))
            lines.append("===ARODONATA_SGM_END===")
        else:
            gexec_sgms.append((cur_sgm, entries))
    if gexec_sgms:
        lines.append("===ARODONATA_GEXEC_START===")
        for cur_sgm, entries in gexec_sgms:
            for inner_line in format_sgm_entries(entries):
                lines.append(f"[{cur_sgm}] {inner_line}")
        lines.append("===ARODONATA_GEXEC_END===")
    lines.append("===ARODONATA_EXEC_BUNDLE_END===")
    return "\n".join(lines) + "\n"


__all__ = [
    "CliCallContext",
    "CliCommandHandler",
    "CliCommandOverride",
    "CliHookResult",
    "CliOverrideKey",
    "CliPredicate",
    "RegisteredCliHook",
    "format_sgm_entries",
    "invoke_cli_hooks",
    "match_runtime_cli_override",
    "render_legacy_sgm_overrides",
    "resolve_cli_command_output",
]
