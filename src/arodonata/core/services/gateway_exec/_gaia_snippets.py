"""Shared Gaia OS bash snippet builders and VS token validation for `gateway_exec` and `topology`."""

from __future__ import annotations

from arodonata.core.errors import ValidationError
from arodonata.core.models.gateway_exec import _UNSAFE_VS_TOKEN_RE


def validate_vs_token(name: str, *, label: str = "vs_name") -> str:
    """Validate that a Virtual System name/token is non-blank and free of shell metacharacters."""
    cleaned = str(name).strip()
    if not cleaned or _UNSAFE_VS_TOKEN_RE.search(cleaned):
        raise ValidationError(f"{label} contains blank or shell-unsafe VS name {name!r}.")
    return cleaned


def profile_source_snippet(*, include_vsenv: bool = True, indent: str = "") -> str:
    """Source Gaia profile scripts when readable so non-login SSH shells initialize Check Point tooling."""
    lines = [f"{indent}[ -r /etc/profile.d/CP.sh ] && . /etc/profile.d/CP.sh >/dev/null 2>&1 || true\n"]
    if include_vsenv:
        lines.append(f"{indent}[ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1 || true\n")
    return "".join(lines)


def vsenv_restore_trap_snippet(*, indent: str = "") -> str:
    """Restore VS 0 network namespace on script exit."""
    return f"{indent}trap 'vsenv 0 >/dev/null 2>&1 </dev/null || true' EXIT\n"


def vsx_l3_enum_awk_snippet(
    *,
    out_var: str = "_vs_list",
    flag_var: str = "_is_vsx",
    indent: str = "",
) -> str:
    """Return a shell snippet enumerating non-switch L3 Virtual Systems via `vsx stat -l`."""
    return (
        f"{indent}{flag_var}=0\n"
        f'{indent}{out_var}=""\n'
        f"{indent}if command -v vsx >/dev/null 2>&1 && command -v vsenv >/dev/null 2>&1; then\n"
        f"{indent}  {out_var}=$(vsx stat -l </dev/null 2>/dev/null | awk '\n"
        "function flush() {\n"
        '  if (vid != "" && (vid + 0) > 0 && (vid + 0) != 500 && index(tolower(vtype), "switch") == 0) {\n'
        '    if (vname == "") vname = "VS_" vid;\n'
        '    print vid "\\t" vname;\n'
        "  }\n"
        '  vid = ""; vname = ""; vtype = "";\n'
        "}\n"
        "/^VSID:[ \\t]*/ { flush(); vid = $2; next }\n"
        '/^Name:[ \\t]*/ { sub(/^Name:[ \\t]*/, ""); sub(/[ \\t\\r]+$/, ""); vname = $0; next }\n'
        '/^Type:[ \\t]*/ { sub(/^Type:[ \\t]*/, ""); vtype = $0; next }\n'
        "END { flush() }')\n"
        f'{indent}  if [ -n "${out_var}" ]; then\n'
        f"{indent}    {flag_var}=1\n"
        f"{indent}  fi\n"
        f"{indent}fi\n"
    )


def vsid_lookup_awk_expr(*, target_var: str = "vs_name", out_var: str = "vsid", indent: str = "") -> str:
    """Return the `vsx stat -l` AWK assignment resolving `target_var` into `out_var`."""
    return (
        f'{indent}{out_var}=$(vsx stat -l </dev/null 2>/dev/null | awk -v target="${target_var}" '
        '\'/^VSID:/ {id=$2} /^Name:[ \\t]*/ {sub(/^Name:[ \\t]*/, ""); sub(/[ \\t\\r]+$/, ""); '
        "if ($0 == target) {print id; exit}}')\n"
    )


def vs_context_verify_snippet(
    body_block: str,
    *,
    vsid_expr: str,
    on_vsenv_fail: str,
    on_ctx_fail: str,
    indent: str = "",
) -> str:
    """Switch into `vsid_expr` via `vsenv`, verify `$FWDIR` contains `CTX%05d`, and run `body_block`."""
    return (
        f'{indent}ctx=$(printf "CTX%05d" "{vsid_expr}")\n'
        f'{indent}if ! vsenv "{vsid_expr}" >/dev/null 2>&1 </dev/null; then\n'
        f"{on_vsenv_fail}"
        f"{indent}else\n"
        f'{indent}  case "$FWDIR" in\n'
        f'{indent}    *"$ctx"*)\n'
        f"{body_block}"
        f"{indent}      ;;\n"
        f"{indent}    *)\n"
        f"{on_ctx_fail}"
        f"{indent}      ;;\n"
        f"{indent}  esac\n"
        f"{indent}fi\n"
    )


__all__ = [
    "profile_source_snippet",
    "validate_vs_token",
    "vs_context_verify_snippet",
    "vsenv_restore_trap_snippet",
    "vsid_lookup_awk_expr",
    "vsx_l3_enum_awk_snippet",
]
