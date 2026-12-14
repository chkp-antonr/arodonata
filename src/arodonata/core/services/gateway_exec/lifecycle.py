"""Fixed zero-argument bundle Script Repository lifecycle and offline `mgmt_cli` bootstrap generators."""

from __future__ import annotations

import base64
import shlex
from collections.abc import Mapping, Sequence

from arodonata.core.errors import ValidationError
from arodonata.core.models.gateway_exec import GatewayCommandBundle
from arodonata.core.models.scripts import EnsureRepositoryScriptResult, RepositoryScriptStatus
from arodonata.core.services.gateway_exec.compiler import compile_gateway_command_bundle
from arodonata.core.services.script_service import ScriptRepositoryService


def _validate_safe_cli_token(value: str, *, label: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"{label} contains forbidden control characters or newlines.")
    return value


def _resolve_bundle_script_name(bundle: GatewayCommandBundle, script_name: str | None) -> str:
    eff = (script_name if script_name is not None else bundle.name).strip()
    if not eff:
        raise ValidationError("script_name must not be blank.")
    return _validate_safe_cli_token(eff, label="script_name")


def _format_domain_flag(domain: str) -> str:
    cleaned = domain.strip()
    if not cleaned or cleaned == "SMC User":
        return ""
    return f" -d {shlex.quote(cleaned)}"


async def check_command_bundle_script(
    script_service: ScriptRepositoryService,
    mgmt_name: str,
    bundle: GatewayCommandBundle,
    *,
    domain: str | None = None,
    script_name: str | None = None,
    gexec_timeout: int | None = None,
) -> RepositoryScriptStatus:
    """Check strictly read-only whether the compiled zero-arg bundle script exists and matches in `domain`."""
    eff_name = _resolve_bundle_script_name(bundle, script_name)
    expected_body = compile_gateway_command_bundle(bundle, gexec_timeout=gexec_timeout)
    return await script_service.check_repository_script(
        mgmt_name,
        eff_name,
        domain=domain,
        expected_body=expected_body,
    )


async def ensure_command_bundle_script(
    script_service: ScriptRepositoryService,
    mgmt_name: str,
    bundle: GatewayCommandBundle,
    *,
    domain: str | None = None,
    script_name: str | None = None,
    comments: str | None = None,
    color: str | None = None,
    tags: Sequence[str] | None = None,
    gexec_timeout: int | None = None,
) -> EnsureRepositoryScriptResult:
    """Idempotently provision or update the compiled zero-arg bundle script in `domain` under RW credentials."""
    eff_name = _resolve_bundle_script_name(bundle, script_name)
    compiled_body = compile_gateway_command_bundle(bundle, gexec_timeout=gexec_timeout)
    eff_comments = comments if comments is not None else (bundle.description or f"Arodonata bundle: {eff_name}")
    return await script_service.ensure_repository_script(
        mgmt_name,
        eff_name,
        compiled_body,
        domain=domain,
        comments=eff_comments,
        color=color,
        tags=tags,
    )


async def delete_command_bundle_script(
    script_service: ScriptRepositoryService,
    mgmt_name: str,
    bundle_or_name: GatewayCommandBundle | str,
    *,
    domain: str | None = None,
) -> bool:
    """Delete a provisioned bundle repository script from `domain`."""
    eff_name = bundle_or_name.name if isinstance(bundle_or_name, GatewayCommandBundle) else str(bundle_or_name).strip()
    if not eff_name:
        raise ValidationError("bundle_or_name must not be blank.")
    return await script_service.delete_repository_script(mgmt_name, eff_name, domain=domain)


def build_mgmt_cli_bootstrap_script(
    bundle: GatewayCommandBundle,
    domain_statuses: Sequence[RepositoryScriptStatus] | Mapping[str, str],
    *,
    script_name: str | None = None,
    comments: str | None = None,
    gexec_timeout: int | None = None,
) -> str:
    """Generate an offline `mgmt_cli -r true` shell script provisioning missing/outdated domains."""
    eff_name = _resolve_bundle_script_name(bundle, script_name)
    compiled_body = compile_gateway_command_bundle(bundle, gexec_timeout=gexec_timeout)
    b64_body = base64.b64encode(compiled_body.encode("utf-8")).decode("ascii")
    if comments is not None:
        _validate_safe_cli_token(comments, label="comments")

    pending: list[tuple[str, str]] = []
    if isinstance(domain_statuses, Mapping):
        for dom_name, raw_state in domain_statuses.items():
            _validate_safe_cli_token(dom_name, label="domain")
            state = str(raw_state).strip().lower()
            if state in ("ok", "unchanged"):
                continue
            if state not in ("missing", "outdated"):
                raise ValidationError(
                    f"Unsupported domain status {raw_state!r} for {dom_name!r}; expected 'missing', 'outdated', or 'ok'."
                )
            pending.append((dom_name, state))
    else:
        for st in domain_statuses:
            _validate_safe_cli_token(st.mgmt_name, label="mgmt_name")
            _validate_safe_cli_token(st.domain_name, label="domain")
            if st.exists and st.matches_expected:
                continue
            if st.exists:
                pending.append((st.domain_name, "outdated"))
            elif st.error_code in (None, "repository_script_not_found", "generic_err_object_not_found"):
                pending.append((st.domain_name, "missing"))
            else:
                raise ValidationError(
                    f"Cannot build mgmt_cli bootstrap script for {st.mgmt_name}/{st.domain_name}: "
                    f"status check failed ({st.error_code}): {st.error or 'unknown error'}"
                )

    lines = [
        "#!/bin/bash",
        "set -euo pipefail",
        f"# Offline bootstrap for bundle {shlex.quote(eff_name)}",
    ]
    if not pending:
        lines.append("# All target domains already match.")
        return "\n".join(lines) + "\n"

    quoted_name = shlex.quote(eff_name)
    quoted_b64 = shlex.quote(b64_body)
    comments_part = f" comments {shlex.quote(comments)}" if comments is not None else ""
    for dom_name, state in pending:
        dom_flag = _format_domain_flag(dom_name)
        cmd = "add-repository-script" if state == "missing" else "set-repository-script"
        lines.append(
            f"mgmt_cli -r true{dom_flag} {cmd} name {quoted_name} script-body-base64 {quoted_b64}{comments_part}"
        )
    return "\n".join(lines) + "\n"


def build_mgmt_cli_cleanup_script(
    bundle_or_name: GatewayCommandBundle | str,
    domains: Sequence[str],
    *,
    script_name: str | None = None,
) -> str:
    """Generate an offline `mgmt_cli -r true` shell script deleting a bundle repository script across `domains`."""
    raw_name = bundle_or_name.name if isinstance(bundle_or_name, GatewayCommandBundle) else str(bundle_or_name)
    eff_name = (script_name if script_name is not None else raw_name).strip()
    if not eff_name:
        raise ValidationError("script_name must not be blank.")
    _validate_safe_cli_token(eff_name, label="script_name")

    quoted_name = shlex.quote(eff_name)
    lines = [
        "#!/bin/bash",
        "set -euo pipefail",
        f"# Offline cleanup for bundle {quoted_name}",
    ]
    for dom_name in domains:
        _validate_safe_cli_token(dom_name, label="domain")
        dom_flag = _format_domain_flag(dom_name)
        lines.append(f"mgmt_cli -r true{dom_flag} delete-repository-script name {quoted_name}")
    return "\n".join(lines) + "\n"


__all__ = [
    "build_mgmt_cli_bootstrap_script",
    "build_mgmt_cli_cleanup_script",
    "check_command_bundle_script",
    "delete_command_bundle_script",
    "ensure_command_bundle_script",
]
