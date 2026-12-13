"""Tests for `find_affected_gateways(..., min_internal_prefix_len=...)` (`SCN-TOPO-036-1`, `SCN-TOPO-036-2`)."""

from __future__ import annotations

import ipaddress

import pytest

from arodonata import (
    STATIC_TOPOLOGY_SOURCES,
    ArodonataClient,
    ArodonataSettings,
    Asset,
    GatewayTopologyEntry,
    ValidationError,
)
from arodonata.testing import FileReplayApiMock


def _ip_int(addr: str) -> int:
    return int(ipaddress.IPv4Address(addr))


@pytest.mark.spec("SCN-TOPO-036-1", "SCN-TOPO-036-2")
async def test_find_affected_gateways_min_internal_prefix_len_filters_broad_cidr_and_ranges_preserves_external() -> (
    None
):
    settings = ArodonataSettings(
        mgmt_names=["mds"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    mock = FileReplayApiMock()
    async with ArodonataClient(settings=settings, api=mock) as client:
        gw_broad_cidr = Asset(
            id="mds:Branch:gw-broad-cidr",
            mgmt_name="mds",
            domain_name="Branch",
            uid="gw-broad-cidr",
            name="gw-broad-cidr",
            type="simple-gateway",
            is_policy_target=True,
        )
        gw_broad_range = Asset(
            id="mds:Branch:gw-broad-range",
            mgmt_name="mds",
            domain_name="Branch",
            uid="gw-broad-range",
            name="gw-broad-range",
            type="simple-gateway",
            is_policy_target=True,
        )
        gw_specific = Asset(
            id="mds:Branch:gw-specific",
            mgmt_name="mds",
            domain_name="Branch",
            uid="gw-specific",
            name="gw-specific",
            type="simple-gateway",
            is_policy_target=True,
        )
        await client.cache.upsert_assets([gw_broad_cidr, gw_broad_range, gw_specific])

        entries = [
            # Broad internal /8 CIDR + external 0.0.0.0/0
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-broad-cidr",
                gateway_name="gw-broad-cidr",
                gateway_type="simple-gateway",
                interface_name="eth1",
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range="10.0.0.0/8",
                ip_first_int=_ip_int("10.0.0.0"),
                ip_last_int=_ip_int("10.255.255.255"),
                prefix_len=8,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-broad-cidr",
                gateway_name="gw-broad-cidr",
                gateway_type="simple-gateway",
                interface_name="eth0",
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="0.0.0.0/0",
                ip_first_int=_ip_int("0.0.0.0"),
                ip_last_int=_ip_int("255.255.255.255"),
                prefix_len=0,
            ),
            # Broad internal non-CIDR range (prefix_len defaults to 32!) + external 0.0.0.0/0
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-broad-range",
                gateway_name="gw-broad-range",
                gateway_type="simple-gateway",
                interface_name="eth1",
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range="10.0.0.0-10.255.255.255",
                ip_first_int=_ip_int("10.0.0.0"),
                ip_last_int=_ip_int("10.255.255.255"),
            ),
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-broad-range",
                gateway_name="gw-broad-range",
                gateway_type="simple-gateway",
                interface_name="eth0",
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="0.0.0.0/0",
                ip_first_int=_ip_int("0.0.0.0"),
                ip_last_int=_ip_int("255.255.255.255"),
                prefix_len=0,
            ),
            # Specific internal /24 subnet + external 0.0.0.0/0
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-specific",
                gateway_name="gw-specific",
                gateway_type="simple-gateway",
                interface_name="eth1",
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range="10.20.30.0/24",
                ip_first_int=_ip_int("10.20.30.0"),
                ip_last_int=_ip_int("10.20.30.255"),
                prefix_len=24,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="gw-specific",
                gateway_name="gw-specific",
                gateway_type="simple-gateway",
                interface_name="eth0",
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="0.0.0.0/0",
                ip_first_int=_ip_int("0.0.0.0"),
                ip_last_int=_ip_int("255.255.255.255"),
                prefix_len=0,
            ),
        ]
        await client.cache.replace_domain_topology("mds", "Branch", entries)

        # Default (min_internal_prefix_len=None) returns all 3 gateways
        all_candidates = await client.find_affected_gateways(
            "10.20.30.5",
            "198.51.100.10",
            mgmt_name="mds",
            domain="Branch",
            source_types=sorted(STATIC_TOPOLOGY_SOURCES),
            include_annotations=False,
            include_policy_inferred=False,
            cache_mode="cache",
        )
        assert {c.gateway_name for c in all_candidates} == {"gw-broad-cidr", "gw-broad-range", "gw-specific"}

        # With min_internal_prefix_len=16: both 10.0.0.0/8 CIDR and 10.0.0.0-10.255.255.255 range are excluded,
        # while gw-specific's 10.20.30.0/24 AND external 0.0.0.0/0 remain eligible!
        filtered = await client.find_affected_gateways(
            "10.20.30.5",
            "198.51.100.10",
            mgmt_name="mds",
            domain="Branch",
            source_types=sorted(STATIC_TOPOLOGY_SOURCES),
            include_annotations=False,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert [c.gateway_name for c in filtered] == ["gw-specific"]

        # Invalid min_internal_prefix_len values fail closed with ValidationError
        for bad_val in (-1, 33, True, False, "16"):
            with pytest.raises(ValidationError):
                await client.find_affected_gateways(
                    "10.20.30.5",
                    "198.51.100.10",
                    mgmt_name="mds",
                    domain="Branch",
                    min_internal_prefix_len=bad_val,  # type: ignore[arg-type]
                    cache_mode="cache",
                )
