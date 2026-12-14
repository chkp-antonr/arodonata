"""Deterministic zero-argument bash compiler for `GatewayCommandBundle` and ad-hoc VS-wrapped scripts."""

from __future__ import annotations

import base64
import shlex
from collections.abc import Sequence

from arodonata.core.errors import ValidationError
from arodonata.core.models.gateway_exec import (
    GatewayCommand,
    GatewayCommandBundle,
    SgmScope,
    VsScope,
    _validate_vs_scope,
)
from arodonata.core.services.gateway_exec._gaia_snippets import (
    profile_source_snippet,
    validate_vs_token,
    vs_context_verify_snippet,
    vsenv_restore_trap_snippet,
    vsid_lookup_awk_expr,
    vsx_l3_enum_awk_snippet,
)

EXEC_BUNDLE_START_MARKER = "===ARODONATA_EXEC_BUNDLE_START==="
EXEC_BUNDLE_END_MARKER = "===ARODONATA_EXEC_BUNDLE_END==="
GEXEC_START_MARKER = "===ARODONATA_GEXEC_START==="
GEXEC_END_MARKER = "===ARODONATA_GEXEC_END==="
GEXEC_ERROR_PREFIX = "===ARODONATA_GEXEC_ERROR "
SGM_START_PREFIX = "===ARODONATA_SGM_START "
SGM_END_MARKER = "===ARODONATA_SGM_END==="
VS_START_PREFIX = "===ARODONATA_VS_START "
VS_END_MARKER = "===ARODONATA_VS_END==="
VS_ERROR_PREFIX = "===ARODONATA_VS_ERROR "
CMD_START_PREFIX = "===ARODONATA_CMD_START "
CMD_END_PREFIX = "===ARODONATA_CMD_END "
DEFAULT_GEXEC_TIMEOUT = 30
MAX_GEXEC_INNER_BYTES = 65536


def _profile_source_snippet(*, include_vsenv: bool = True, indent: str = "") -> str:
    return profile_source_snippet(include_vsenv=include_vsenv, indent=indent)


def _vsenv_restore_trap_snippet(*, indent: str = "") -> str:
    return vsenv_restore_trap_snippet(indent=indent)


def _emit_single_command_snippet(
    key: str,
    cmd: GatewayCommand,
    *,
    force_gclish: bool = False,
    indent: str = "",
) -> str:
    quoted_cmd = shlex.quote(cmd.command)
    parts = [f'{indent}echo "{CMD_START_PREFIX}{key}==="\n', f"{indent}_rc=0\n"]
    if force_gclish or cmd.shell == "gclish":
        parts.append(
            f"{indent}if command -v gclish >/dev/null 2>&1; then\n"
            f"{indent}  gclish -c {quoted_cmd} </dev/null || _rc=$?\n"
            f"{indent}else\n"
            f"{indent}  clish -c {quoted_cmd} </dev/null || _rc=$?\n"
            f"{indent}fi\n"
        )
    elif cmd.shell == "clish":
        parts.append(f"{indent}clish -c {quoted_cmd} </dev/null || _rc=$?\n")
    else:
        parts.append(f"{indent}bash -c {quoted_cmd} </dev/null || _rc=$?\n")
    parts.append(f'{indent}printf "\\n%s\\n" "{CMD_END_PREFIX}{key} rc=${{_rc}}==="\n')
    return "".join(parts)


def _emit_commands_block(commands: Sequence[tuple[str, GatewayCommand]], *, indent: str = "") -> str:
    return "".join(_emit_single_command_snippet(key, cmd, indent=indent) for key, cmd in commands)


def _emit_vsx_enum_snippet(*, indent: str = "") -> str:
    return vsx_l3_enum_awk_snippet(out_var="_vs_list", flag_var="_is_vsx", indent=indent)


def _emit_vs_verify_and_run(
    body_block: str,
    *,
    vsid_expr: str,
    vsname_expr: str,
    indent: str = "",
    fail_var: str | None = None,
) -> str:
    fail_assign_vsenv = f"{indent}  {fail_var}=1\n" if fail_var else ""
    fail_assign_ctx = f"{indent}      {fail_var}=1\n" if fail_var else ""
    return (
        f'{indent}echo "{VS_START_PREFIX}vsid={vsid_expr} name={vsname_expr}==="\n'
        + vs_context_verify_snippet(
            body_block,
            vsid_expr=vsid_expr,
            on_vsenv_fail=(
                f'{indent}  echo "{VS_ERROR_PREFIX}vsid={vsid_expr} name={vsname_expr} error=vsenv {vsid_expr} failed==="\n'
                + fail_assign_vsenv
            ),
            on_ctx_fail=(
                f'{indent}      echo "{VS_ERROR_PREFIX}vsid={vsid_expr} name={vsname_expr} error=context not switched (FWDIR=$FWDIR)==="\n'
                + fail_assign_ctx
            ),
            indent=indent,
        )
        + f'{indent}echo "{VS_END_MARKER}"\n'
    )


def _emit_explicit_vs_list_block(
    items: Sequence[int | str],
    body_fn: str,
    *,
    indent: str = "",
    fail_var: str | None = None,
) -> str:
    parts: list[str] = [_vsenv_restore_trap_snippet(indent=indent)]
    reindented_body = "\n".join(f"{indent}    {ln}" if ln else "" for ln in body_fn.splitlines()) + "\n"
    fail_resolve = f"{indent}    {fail_var}=1\n" if fail_var else ""
    for item in items:
        if isinstance(item, int):
            if item == 0:
                parts.append(
                    f"{indent}if command -v vsenv >/dev/null 2>&1; then vsenv 0 >/dev/null 2>&1 </dev/null || true; fi\n"
                    f'{indent}echo "{VS_START_PREFIX}vsid=0 name=VS0==="\n'
                    + "\n".join(f"{indent}{ln}" if ln else "" for ln in body_fn.splitlines())
                    + "\n"
                    f'{indent}echo "{VS_END_MARKER}"\n'
                )
            elif item == 500:
                continue
            else:
                parts.append(
                    f"{indent}_vid={item}\n"
                    f'{indent}_vname="VS_{item}"\n'
                    + _emit_vs_verify_and_run(
                        reindented_body,
                        vsid_expr="$_vid",
                        vsname_expr="$_vname",
                        indent=indent,
                        fail_var=fail_var,
                    )
                )
            continue

        clean_name = validate_vs_token(str(item), label="vs_scope")
        if clean_name.upper() == "VS0" or clean_name == "0":
            parts.append(
                f"{indent}if command -v vsenv >/dev/null 2>&1; then vsenv 0 >/dev/null 2>&1 </dev/null || true; fi\n"
                f'{indent}echo "{VS_START_PREFIX}vsid=0 name=VS0==="\n'
                + "\n".join(f"{indent}{ln}" if ln else "" for ln in body_fn.splitlines())
                + "\n"
                f'{indent}echo "{VS_END_MARKER}"\n'
            )
            continue

        quoted_name = shlex.quote(clean_name)
        parts.append(
            f"{indent}_target_vs={quoted_name}\n"
            + vsid_lookup_awk_expr(target_var="_target_vs", out_var="_vid", indent=indent)
            + f'{indent}case "$_vid" in\n'
            f'{indent}  ""|0|500|*[!0-9]*)\n'
            f'{indent}    echo "{VS_START_PREFIX}vsid=-1 name=$_target_vs==="\n'
            f'{indent}    echo "{VS_ERROR_PREFIX}vsid=-1 name=$_target_vs error=unable to resolve vsid for $_target_vs==="\n'
            f"{fail_resolve}"
            f'{indent}    echo "{VS_END_MARKER}"\n'
            f"{indent}    ;;\n"
            f"{indent}  *)\n"
            + _emit_vs_verify_and_run(
                "\n".join(f"{indent}      {ln}" if ln else "" for ln in body_fn.splitlines()) + "\n",
                vsid_expr="$_vid",
                vsname_expr="$_target_vs",
                indent=f"{indent}    ",
                fail_var=fail_var,
            )
            + f"{indent}    ;;\n"
            f"{indent}esac\n"
        )
    return "".join(parts)


def _emit_vs_scope_block(
    body_block: str,
    vs_scope: VsScope | list[int | str],
    *,
    indent: str = "",
    fail_var: str | None = None,
) -> str:
    if vs_scope == "vs0":
        return (
            f"{indent}if command -v vsenv >/dev/null 2>&1; then vsenv 0 >/dev/null 2>&1 </dev/null || true; fi\n"
            f'{indent}echo "{VS_START_PREFIX}vsid=0 name=VS0==="\n'
            + "\n".join(f"{indent}{ln}" if ln else "" for ln in body_block.splitlines())
            + "\n"
            f'{indent}echo "{VS_END_MARKER}"\n'
        )

    if isinstance(vs_scope, list):
        return _emit_explicit_vs_list_block(vs_scope, body_block, indent=indent, fail_var=fail_var)

    vs0_part = (
        f"{indent}  if command -v vsenv >/dev/null 2>&1; then vsenv 0 >/dev/null 2>&1 </dev/null || true; fi\n"
        f'{indent}  echo "{VS_START_PREFIX}vsid=0 name=VS0==="\n'
        + "\n".join(f"{indent}  {ln}" if ln else "" for ln in body_block.splitlines())
        + "\n"
        f'{indent}  echo "{VS_END_MARKER}"\n'
    )
    loop_body = "\n".join(f"{indent}        {ln}" if ln else "" for ln in body_block.splitlines()) + "\n"
    vs_loop = (
        _vsenv_restore_trap_snippet(indent=f"{indent}  ")
        + (vs0_part if vs_scope == "all" else "")
        + f"{indent}  while IFS=\"$(printf '\\t')\" read -r vid vname; do\n"
        f'{indent}    [ -n "$vid" ] || continue\n'
        + _emit_vs_verify_and_run(
            loop_body, vsid_expr="$vid", vsname_expr="$vname", indent=f"{indent}    ", fail_var=fail_var
        )
        + f"{indent}  done <<__ARODONATA_VS_LIST__\n"
        f"$_vs_list\n"
        f"__ARODONATA_VS_LIST__\n"
    )
    non_vsx_part = (
        f'{indent}  echo "{VS_START_PREFIX}vsid=0 name=VS0==="\n'
        + "\n".join(f"{indent}  {ln}" if ln else "" for ln in body_block.splitlines())
        + "\n"
        f'{indent}  echo "{VS_END_MARKER}"\n'
    )
    return (
        _emit_vsx_enum_snippet(indent=indent)
        + f'{indent}if [ "$_is_vsx" -eq 1 ]; then\n'
        + vs_loop
        + f"{indent}else\n"
        + non_vsx_part
        + f"{indent}fi\n"
    )


def _group_by_vs_scope(commands: Sequence[tuple[str, GatewayCommand]], bundle: GatewayCommandBundle) -> str:
    groups: list[tuple[VsScope | list[int | str], list[tuple[str, GatewayCommand]]]] = []
    for key, cmd in commands:
        eff_vs = cmd.vs_scope if "vs_scope" in cmd.model_fields_set else bundle.vs_scope
        if groups and groups[-1][0] == eff_vs:
            groups[-1][1].append((key, cmd))
        else:
            groups.append((eff_vs, [(key, cmd)]))

    parts: list[str] = []
    for eff_vs, group_cmds in groups:
        body = _emit_commands_block(group_cmds)
        parts.append(_emit_vs_scope_block(body, eff_vs))
    return "".join(parts)


def compile_gateway_command_bundle(
    bundle: GatewayCommandBundle,
    *,
    gexec_timeout: int | None = None,
    max_gexec_inner_bytes: int = MAX_GEXEC_INNER_BYTES,
) -> str:
    """Compile a `GatewayCommandBundle` into a deterministic, zero-argument, self-detecting bash script."""
    bundle._validate_definition()
    if gexec_timeout is not None and (isinstance(gexec_timeout, bool) or not isinstance(gexec_timeout, int)):
        raise ValidationError(f"gexec_timeout must be an integer between 5 and 600 seconds (got {gexec_timeout!r}).")
    default_tmo = DEFAULT_GEXEC_TIMEOUT if gexec_timeout is None else gexec_timeout
    if not (5 <= default_tmo <= 600):
        raise ValidationError(f"gexec_timeout must be between 5 and 600 seconds (got {default_tmo!r}).")
    if (
        isinstance(max_gexec_inner_bytes, bool)
        or not isinstance(max_gexec_inner_bytes, int)
        or max_gexec_inner_bytes <= 0
    ):
        raise ValidationError(f"max_gexec_inner_bytes must be a positive integer (got {max_gexec_inner_bytes!r}).")

    global_cmds: list[tuple[str, GatewayCommand]] = []
    local_cmds: list[tuple[str, GatewayCommand]] = []
    all_sgms_groups: list[tuple[bool, int, list[tuple[str, GatewayCommand]]]] = []

    for key, cmd in bundle.commands.items():
        eff_sgm: SgmScope = cmd.sgm_scope if "sgm_scope" in cmd.model_fields_set else bundle.sgm_scope
        if cmd.shell == "gexec":
            eff_sgm = "all_sgms"
        elif cmd.shell == "gclish" and eff_sgm == "local":
            eff_sgm = "global"

        if eff_sgm == "global":
            global_cmds.append((key, cmd))
        elif eff_sgm == "local":
            local_cmds.append((key, cmd))
        else:
            eff_down = (
                cmd.include_down_sgms if "include_down_sgms" in cmd.model_fields_set else bundle.include_down_sgms
            )
            eff_tmo = (
                cmd.gexec_timeout
                if ("gexec_timeout" in cmd.model_fields_set and cmd.gexec_timeout is not None)
                else (bundle.gexec_timeout if bundle.gexec_timeout is not None else default_tmo)
            )
            if all_sgms_groups and all_sgms_groups[-1][0] == eff_down and all_sgms_groups[-1][1] == eff_tmo:
                all_sgms_groups[-1][2].append((key, cmd))
            else:
                all_sgms_groups.append((eff_down, eff_tmo, [(key, cmd)]))

    sections: list[str] = [
        "#!/bin/bash\n",
        _profile_source_snippet(include_vsenv=True),
        f'echo "{EXEC_BUNDLE_START_MARKER}"\n',
    ]

    if global_cmds:
        sections.append(f'echo "{SGM_START_PREFIX}id=global==="\n')
        for key, cmd in global_cmds:
            sections.append(_emit_single_command_snippet(key, cmd, force_gclish=True))
        sections.append(f'echo "{SGM_END_MARKER}"\n')

    if local_cmds:
        sections.append(f'echo "{SGM_START_PREFIX}id=local==="\n')
        sections.append(_group_by_vs_scope(local_cmds, bundle))
        sections.append(f'echo "{SGM_END_MARKER}"\n')

    for eff_down, eff_tmo, group_cmds in all_sgms_groups:
        inner_script = _profile_source_snippet(include_vsenv=True) + _group_by_vs_scope(group_cmds, bundle)
        inner_bytes = inner_script.encode("utf-8")
        if len(inner_bytes) > max_gexec_inner_bytes:
            raise ValidationError(
                f"Compiled inner gexec script for bundle {bundle.name!r} is {len(inner_bytes)} bytes, "
                f"exceeding max_gexec_inner_bytes={max_gexec_inner_bytes}."
            )
        b64_payload = base64.b64encode(inner_bytes).decode("ascii")
        flags = "-a " if eff_down else ""
        sections.append(
            "if command -v gexec >/dev/null 2>&1; then\n"
            f'  echo "{GEXEC_START_MARKER}"\n'
            "  _gexec_rc=0\n"
            f'  gexec {flags}-x {eff_tmo} -c "echo {b64_payload} | base64 -d | bash" </dev/null || _gexec_rc=$?\n'
            '  if [ "$_gexec_rc" -ne 0 ]; then\n'
            f'    echo "{GEXEC_ERROR_PREFIX}rc=${{_gexec_rc}}==="\n'
            "  fi\n"
            f'  echo "{GEXEC_END_MARKER}"\n'
            "else\n"
            f'  echo "{SGM_START_PREFIX}id=local==="\n'
            "  _local_rc=0\n"
            f"  echo {b64_payload} | base64 -d | bash || _local_rc=$?\n"
            '  if [ "$_local_rc" -ne 0 ]; then\n'
            f'    echo "{VS_ERROR_PREFIX}vsid=0 name=local error=local bundle script exited with rc=${{_local_rc}}==="\n'
            "  fi\n"
            f'  echo "{SGM_END_MARKER}"\n'
            "fi\n"
        )

    sections.append(f'echo "{EXEC_BUNDLE_END_MARKER}"\n')
    return "".join(sections)


def compile_adhoc_vs_wrapped_script(
    script: str,
    *,
    vs_scope: VsScope | list[int | str] = "auto",
    vsid: int | None = None,
    vs_name: str | None = None,
) -> str:
    """Wrap an ad-hoc bash script in `CP.sh`/`vsenv.sh` VS context switching without Script Repository writes."""
    if not isinstance(script, str) or not script or not script.strip():
        raise ValidationError("script must not be blank.")
    if "\x00" in script:
        raise ValidationError("script must not contain NUL bytes.")
    if vsid is not None:
        if isinstance(vsid, bool) or not isinstance(vsid, int):
            raise ValidationError(f"vsid must be a non-negative integer != 500 (got {vsid!r}).")
        if vsid < 0 or vsid == 500:
            raise ValidationError(f"vsid must be >= 0 and != 500 (got {vsid!r}).")
    _validate_vs_scope(vs_scope, label="vs_scope")

    quoted_body = shlex.quote(script)
    run_line = (
        "_inner_rc=0\n"
        f"bash -c {quoted_body} </dev/null || _inner_rc=$?\n"
        'if [ "$_inner_rc" -ne 0 ]; then\n'
        '  _adhoc_rc="$_inner_rc"\n'
        "fi\n"
    )

    header = _profile_source_snippet(include_vsenv=True) + "_adhoc_rc=0\n"
    footer = 'exit "${_adhoc_rc:-0}"\n'

    if vsid is not None and vsid > 0:
        eff_vsid = vsid
        body = (
            _vsenv_restore_trap_snippet()
            + f"vsid={eff_vsid}\n"
            + _emit_vs_verify_and_run(
                f"    {run_line}", vsid_expr="$vsid", vsname_expr=f"VS_{eff_vsid}", fail_var="_adhoc_rc"
            )
        )
        return header + body + footer

    if vs_name is not None:
        safe_name = validate_vs_token(vs_name, label="vs_name")
        return header + _emit_explicit_vs_list_block([safe_name], run_line, fail_var="_adhoc_rc") + footer

    return header + _emit_vs_scope_block(run_line, vs_scope, fail_var="_adhoc_rc") + footer


__all__ = [
    "CMD_END_PREFIX",
    "CMD_START_PREFIX",
    "DEFAULT_GEXEC_TIMEOUT",
    "EXEC_BUNDLE_END_MARKER",
    "EXEC_BUNDLE_START_MARKER",
    "GEXEC_END_MARKER",
    "GEXEC_ERROR_PREFIX",
    "GEXEC_START_MARKER",
    "MAX_GEXEC_INNER_BYTES",
    "SGM_END_MARKER",
    "SGM_START_PREFIX",
    "VS_END_MARKER",
    "VS_ERROR_PREFIX",
    "VS_START_PREFIX",
    "compile_adhoc_vs_wrapped_script",
    "compile_gateway_command_bundle",
]
