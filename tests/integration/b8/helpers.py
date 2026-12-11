"""Shared helpers for Bucket 8 read-only topology and gateway execution tests."""

from __future__ import annotations

from collections.abc import Sequence

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.ssh import AsyncSshGatewayCliAdapter
from arodonata.core.models.assets import Asset
from tests.integration.lab_env import configured_test_gateways


def build_ssh_adapter_or_none(settings: ArodonataSettings) -> AsyncSshGatewayCliAdapter | None:
    """Construct ``AsyncSshGatewayCliAdapter`` when SSH gateway credentials are configured."""
    username = (settings.gateway_ssh_username or "").strip()
    if not username:
        return None
    has_auth = bool(settings.gateway_ssh_key_path or settings.gateway_ssh_password)
    if not has_auth:
        return None
    return AsyncSshGatewayCliAdapter(settings=settings)


async def select_target_gateways(
    client: ArodonataClient,
    mgmt_name: str,
    domains: Sequence[str],
    *,
    max_auto: int = 3,
) -> list[str] | None:
    """Resolve target gateway names from ``ARODONATA_TEST_GATEWAYS`` or cached policy/execution assets."""
    explicit = configured_test_gateways()
    if explicit is not None:
        return explicit

    assets: list[Asset] = await client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    domain_set = set(domains)
    candidates = [
        a.name
        for a in assets
        if a.domain_name in domain_set
        and a.asset_role in {"gateway", "cluster", "vsx_gateway", "vsx_cluster", "virtual_system"}
        and a.is_policy_target
    ]
    if not candidates:
        candidates = [
            a.name
            for a in assets
            if a.domain_name in domain_set
            and a.is_execution_target
            and a.asset_role not in {"management_server", "mds", "log_server"}
        ]
    if not candidates:
        return None
    # Deduplicate preserving order and bound fan-out when ARODONATA_TEST_GATEWAYS is unset.
    unique = list(dict.fromkeys(candidates))
    return unique[:max_auto]
