"""Bucket 8 — Read-only gateway inventory, Asset classification, and policy-tolerant smoke."""

from __future__ import annotations

import os
from typing import get_args

import pytest
from arlogi import get_logger

from arodonata import ArodonataClient
from arodonata.core.models.assets import AssetPlatform, AssetRole
from tests.integration.b8.manifest import (
    load_inventory_expectations,
    validate_inventory_expectations,
)
from tests.integration.lab_env import REPO_ROOT

logger = get_logger(__name__)

pytestmark = [pytest.mark.read_only, pytest.mark.inventory]

_VALID_ROLES: frozenset[str] = frozenset(get_args(AssetRole))
_VALID_PLATFORMS: frozenset[str] = frozenset(get_args(AssetPlatform))


@pytest.mark.spec("SCN-ITEST-030-1")
async def test_refresh_assets_and_classification_invariants(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Verify ``refresh_assets`` classification, target flags, ClusterXL/VSX linking, and query consistency."""
    outcome = await apikey_client.refresh_assets(
        mgmt_name=mgmt_name,
        domains=all_domains,
        mode="force",
    )
    assert not outcome.failed_domains, f"Asset refresh failed: {outcome.failed_domains}"

    all_assets = await apikey_client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    scoped_assets = [a for a in all_assets if a.domain_name in set(all_domains)]
    assert scoped_assets, f"Expected at least 1 gateway/server asset across domains {all_domains}"

    by_uid = {a.uid: a for a in scoped_assets}
    for asset in scoped_assets:
        logger.info(
            "b8_inventory_asset",
            domain=asset.domain_name,
            name=asset.name,
            cp_type=asset.type,
            role=asset.asset_role,
            platform=asset.platform_family,
            policy_target=asset.is_policy_target,
            exec_target=asset.is_execution_target,
            parent=asset.parent_name,
        )
        assert asset.uid and asset.name
        assert asset.asset_role in _VALID_ROLES
        assert asset.platform_family in _VALID_PLATFORMS

        if asset.asset_role in {"virtual_switch", "log_server"}:
            assert asset.is_policy_target is False, (
                f"{asset.name} ({asset.asset_role}) must not be marked is_policy_target=True"
            )

        if asset.asset_role in {"cluster_member", "vsx_cluster_member"}:
            assert asset.parent_uid, f"Cluster member {asset.name} is missing parent_uid"
            parent = by_uid.get(asset.parent_uid)
            if parent is not None:
                if parent.hardware:
                    assert asset.hardware, f"Member {asset.name} did not inherit hardware from {parent.name}"
                if parent.os_name:
                    assert asset.os_name, f"Member {asset.name} did not inherit os_name from {parent.name}"

        if asset.asset_role == "virtual_system" and asset.parent_uid:
            parent = by_uid.get(asset.parent_uid)
            if parent is not None:
                assert asset.uid in parent.virtual_system_uids, (
                    f"VS {asset.name} ({asset.uid}) missing from parent {parent.name} virtual_system_uids"
                )

    policy_targets = await apikey_client.get_gateways(
        mgmt_name=mgmt_name,
        roles=["gateway", "cluster", "virtual_system"],
        cache_mode="cache",
    )
    scoped_policy_uids = {a.uid for a in policy_targets if a.domain_name in set(all_domains)}
    expected_policy_uids = {a.uid for a in scoped_assets if a.asset_role in {"gateway", "cluster", "virtual_system"}}
    assert scoped_policy_uids == expected_policy_uids

    grouped = await apikey_client.query_objects(
        mgmt_name=mgmt_name,
        domains=all_domains,
        group_by=["role", "platform"],
        aggregate="count",
        cache_mode="cache",
    )
    assert grouped["total"] == len(scoped_assets)


@pytest.mark.spec("SCN-ITEST-030-2")
async def test_optional_lab_inventory_manifest(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Validate stable gateway fleet expectations when ``ARODONATA_LAB_INVENTORY_EXPECTATIONS`` is set."""
    raw_manifest = os.environ.get("ARODONATA_LAB_INVENTORY_EXPECTATIONS", "").strip()
    if not raw_manifest:
        pytest.skip("ARODONATA_LAB_INVENTORY_EXPECTATIONS not configured")

    manifest_path = REPO_ROOT / raw_manifest if not os.path.isabs(raw_manifest) else raw_manifest
    expectations = load_inventory_expectations(manifest_path)

    outcome = await apikey_client.refresh_assets(
        mgmt_name=mgmt_name,
        domains=all_domains,
        mode="smart",
    )
    assert not outcome.failed_domains, f"Asset refresh failed: {outcome.failed_domains}"

    assets = await apikey_client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    scoped_assets = [a for a in assets if a.domain_name in set(all_domains)]
    mismatches = validate_inventory_expectations(scoped_assets, expectations)
    assert not mismatches, "Inventory expectations mismatch:\n" + "\n".join(mismatches)


@pytest.mark.spec("SCN-ITEST-030-3")
async def test_policy_tolerant_cache_smoke(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Verify object, service, and rulebase cache refreshes complete cleanly without fixed count assumptions."""
    obj_out = await apikey_client.refresh_objects(mgmt_name=mgmt_name, domains=all_domains, mode="force")
    assert not obj_out.failed_domains, f"Object refresh failed: {obj_out.failed_domains}"

    svc_out = await apikey_client.refresh_services(mgmt_name=mgmt_name, domains=all_domains, mode="force")
    assert not svc_out.failed_domains, f"Service refresh failed: {svc_out.failed_domains}"

    rb_out = await apikey_client.refresh_rulebases(mgmt_name=mgmt_name, domains=all_domains, mode="force")
    assert not rb_out.failed_domains, f"Rulebase refresh failed: {rb_out.failed_domains}"

    for dom in all_domains:
        hosts = await apikey_client.get_hosts(mgmt_name=mgmt_name, domain=dom, cache_mode="cache")
        networks = await apikey_client.get_networks(mgmt_name=mgmt_name, domain=dom, cache_mode="cache")
        services = await apikey_client.get_services(
            mgmt_name=mgmt_name,
            domain=dom,
            types=["icmp6", "tcp"],
            cache_mode="cache",
        )
        pkgs = await apikey_client.get_policy_packages(mgmt_name, dom, cache_mode="cache")
        assert isinstance(hosts, list)
        assert isinstance(networks, list)
        assert isinstance(services, list)
        assert isinstance(pkgs, list)

    status = await apikey_client.get_cache_status(mgmt_name=mgmt_name)
    assert status["entries"]
