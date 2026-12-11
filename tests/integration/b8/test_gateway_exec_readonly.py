"""Bucket 8 — Read-only unified gateway execution over pooled SSH and CPRID."""

from __future__ import annotations

import os

import pytest

from arodonata import (
    ArodonataClient,
    GatewayCommand,
    GatewayCommandBundle,
    RepositoryScriptError,
    RepositoryScriptExecutionOutcome,
    RepositoryScriptPermissionError,
)
from tests.integration.b8.helpers import build_ssh_adapter_or_none, select_target_gateways
from tests.integration.lab_env import allow_ro_cprid

pytestmark = [pytest.mark.read_only, pytest.mark.gwexec]

_RO_INSPECTION_BUNDLE = GatewayCommandBundle(
    name="arodonata-ro-smoke-v1",
    description="Strictly read-only gateway OS identity probe",
    commands={
        "uname": GatewayCommand(command="uname -a", shell="bash"),
    },
    vs_scope="vs0",
)


def _is_unsupported_repository_script_api(message: str | None) -> bool:
    low = (message or "").lower()
    if "generic_err_command_not_found" in low or "command_not_found" in low or "not recognized" in low:
        return True
    return "command" in low and "not found" in low


@pytest.mark.spec("SCN-ITEST-031-2")
async def test_gateway_command_bundle_over_ssh(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Execute a read-only ``GatewayCommandBundle`` via pooled ``AsyncSshGatewayCliAdapter``."""
    ssh_adapter = build_ssh_adapter_or_none(apikey_client.settings)
    if ssh_adapter is None:
        pytest.skip("ARODONATA_GATEWAY_SSH_USERNAME and SSH key/password not configured")

    await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="smart")
    target_gws = await select_target_gateways(apikey_client, mgmt_name, all_domains)
    if not target_gws:
        pytest.skip("Lab has no target gateways for SSH execution")

    try:
        outcome = await apikey_client.collect_gateway_commands(
            _RO_INSPECTION_BUNDLE,
            mgmt_name=mgmt_name,
            domains=all_domains,
            gateways=target_gws,
            transports=["ssh"],
            fallback=False,
            gateway_cli=ssh_adapter,
            dedupe_sgms=True,
            timeout=60.0,
        )
    finally:
        await ssh_adapter.close()

    assert outcome.total_targets >= 1
    assert outcome.succeeded_targets >= 1, f"SSH command bundle failed: {outcome.nodes}"
    succeeded_nodes = [n for n in outcome.nodes if n.success]
    assert any(
        vs_res.commands.get("uname") and vs_res.commands["uname"].stdout.strip()
        for node in succeeded_nodes
        for sgm in node.sgms.values()
        for vs_res in sgm.vs_results.values()
    )


@pytest.mark.spec("SCN-ITEST-031-2")
async def test_gateway_command_bundle_over_cprid_onetime(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Execute a read-only ``GatewayCommandBundle`` via CPRID ``one_time`` ``run-script``."""
    if not allow_ro_cprid():
        pytest.skip("ARODONATA_LAB_ALLOW_RO_CPRID is not enabled")

    await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="smart")
    target_gws = await select_target_gateways(apikey_client, mgmt_name, all_domains)
    if not target_gws:
        pytest.skip("Lab has no target gateways for CPRID execution")

    outcome = await apikey_client.collect_gateway_commands(
        _RO_INSPECTION_BUNDLE,
        mgmt_name=mgmt_name,
        domains=all_domains,
        gateways=target_gws,
        transports=["cprid"],
        fallback=False,
        cprid_script_mode="one_time",
        dedupe_sgms=True,
        timeout=90.0,
    )
    assert outcome.total_targets >= 1
    assert outcome.succeeded_targets >= 1, f"CPRID command bundle failed: {outcome.nodes}"
    succeeded_nodes = [n for n in outcome.nodes if n.success]
    assert any(
        vs_res.commands.get("uname") and vs_res.commands["uname"].stdout.strip()
        for node in succeeded_nodes
        for sgm in node.sgms.values()
        for vs_res in sgm.vs_results.values()
    )


@pytest.mark.spec("SCN-ITEST-031-3")
async def test_preprovisioned_repository_script_readonly(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Verify pre-provisioned repository script execution runs read-only when present and skips when absent."""
    if not allow_ro_cprid():
        pytest.skip("ARODONATA_LAB_ALLOW_RO_CPRID is not enabled")

    script_name = os.environ.get("ARODONATA_LAB_RO_REPO_SCRIPT", "").strip() or "arodonata-collect-routes-v1"
    target_domain = all_domains[0]

    try:
        status = await apikey_client.check_repository_script(
            mgmt_name,
            script_name,
            domain=target_domain,
        )
    except RepositoryScriptError as exc:
        if _is_unsupported_repository_script_api(str(exc)):
            pytest.skip(f"Check Point Script Repository API not available on {mgmt_name}: {exc}")
        raise

    if not status.exists:
        if _is_unsupported_repository_script_api(status.error):
            pytest.skip(f"Check Point Script Repository API not available on {mgmt_name}: {status.error}")
        pytest.skip(
            f"Repository script {script_name!r} is not pre-provisioned in {target_domain!r}; "
            "provision offline via build_mgmt_cli_bootstrap_script() before enabling repository-script RO checks."
        )

    assets = await apikey_client.get_gateways(
        mgmt_name=mgmt_name,
        domain=target_domain,
        cache_mode="smart",
    )
    communicating = [
        a
        for a in assets
        if a.is_execution_target
        and a.asset_role not in {"management_server", "mds", "log_server"}
        and (a.sic_status or "").strip().lower() == "communicating"
    ]
    standalone = [a for a in communicating if a.asset_role in {"gateway", "vsx_gateway"}]
    target_gw = (standalone[0] if standalone else communicating[0]).name if communicating else None
    if target_gw is None:
        pytest.skip(f"No communicating gateway execution target found in {target_domain!r}")

    try:
        outcome = await apikey_client.run_repository_script(
            mgmt_name,
            script_name,
            [target_gw],
            domain=target_domain,
        )
    except RepositoryScriptPermissionError as exc:
        pytest.skip(f"API key lacks repository-script execution permission on {mgmt_name}: {exc}")

    assert isinstance(outcome, RepositoryScriptExecutionOutcome)
    assert outcome.script_ref == script_name
