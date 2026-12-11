"""Bucket 8 — Read-only dual-stack topology extraction, candidate matching, and live route collection."""

from __future__ import annotations

import ipaddress

import pytest
from arlogi import get_logger

from arodonata import ArodonataClient
from arodonata.core.models.topology import GatewayTopologyEntry
from tests.integration.b8.helpers import build_ssh_adapter_or_none, select_target_gateways
from tests.integration.lab_env import allow_ro_cprid

logger = get_logger(__name__)

pytestmark = [pytest.mark.read_only, pytest.mark.topology]

_NOISE_EXACT_INTERFACES: frozenset[str] = frozenset({"lo", "sync", "br500"})
_NOISE_PREFIXES: tuple[str, ...] = ("cpfifo_", "wrpj")


def _sample_ip_from_cidr_or_range(spec: str) -> str | None:
    text = spec.strip()
    if not text:
        return None
    if "-" in text and "/" not in text:
        first = text.split("-", 1)[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return None
    if net.num_addresses <= 2:
        return str(net.network_address)
    return str(net.network_address + 1)


_PREFERRED_ROUTE_SOURCES: tuple[str, ...] = (
    "interface_connected",
    "connected_route",
    "interface_specific",
    "gaia_static_route",
    "clish_route",
    "bgp_route",
    "ospf_route",
    "vpn_domain",
    "vs_static_route",
)


def _pick_distinct_interface_pair(
    entries: list[GatewayTopologyEntry],
    *,
    ip_version: int,
) -> tuple[str, str, str, str] | None:
    """Return ``(domain_name, gateway_uid, src_ip, dst_ip)`` for two distinct interfaces of a gateway."""
    source_rank = {src: idx for idx, src in enumerate(_PREFERRED_ROUTE_SOURCES)}
    by_gateway: dict[str, list[GatewayTopologyEntry]] = {}
    for entry in entries:
        if entry.ip_version != ip_version:
            continue
        if entry.source_type not in source_rank:
            continue
        by_gateway.setdefault(entry.gateway_uid, []).append(entry)

    for gw_uid, gw_entries in by_gateway.items():
        ordered = sorted(gw_entries, key=lambda item: source_rank[item.source_type])
        seen_ifaces: dict[str, tuple[str, str]] = {}
        for item in ordered:
            if item.interface_name in seen_ifaces:
                continue
            sample = _sample_ip_from_cidr_or_range(item.cidr_or_range)
            if sample is not None:
                seen_ifaces[item.interface_name] = (sample, item.domain_name)
            if len(seen_ifaces) >= 2:
                vals = list(seen_ifaces.values())
                src_ip, dom = vals[0]
                dst_ip, _ = vals[1]
                if src_ip != dst_ip:
                    return dom, gw_uid, src_ip, dst_ip
    return None


@pytest.mark.spec("SCN-ITEST-031-1")
async def test_dual_stack_interface_topology_and_dynamic_flow_matching(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Verify dual-stack topology extraction, noise exclusions, and dynamic ``find_affected_gateways``."""
    asset_out = await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="smart")
    assert not asset_out.failed_domains, f"Asset refresh failed: {asset_out.failed_domains}"

    topo_out = await apikey_client.refresh_topology(
        mgmt_name=mgmt_name,
        domains=all_domains,
        collect_routes=False,
        mode="force",
    )
    assert not topo_out.failed_domains, f"Topology refresh failed: {topo_out.failed_domains}"

    assets = await apikey_client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    virtual_switch_uids = {
        a.uid for a in assets if a.domain_name in set(all_domains) and a.asset_role == "virtual_switch"
    }

    entries = await apikey_client.get_gateway_topology(mgmt_name=mgmt_name, cache_mode="cache")
    scoped_entries = [e for e in entries if e.domain_name in set(all_domains)]
    assert scoped_entries, f"Expected cached topology entries across domains {all_domains}"

    for entry in scoped_entries:
        assert entry.ip_version in (4, 6)
        assert 0 <= entry.ip_first_int <= entry.ip_last_int
        assert not entry.cidr_or_range.lower().startswith("fe80:"), (
            f"Link-local IPv6 entry leaked into topology: {entry}"
        )
        iface_low = entry.interface_name.strip().lower()
        assert iface_low not in _NOISE_EXACT_INTERFACES, f"Noise interface leaked into topology: {entry}"
        assert not iface_low.startswith(_NOISE_PREFIXES), f"Noise interface leaked into topology: {entry}"
        assert entry.gateway_uid not in virtual_switch_uids, f"Virtual switch {entry.gateway_name} leaked into topology"

    has_static_pair = any(
        _pick_distinct_interface_pair(scoped_entries, ip_version=ip_ver) is not None for ip_ver in (4, 6)
    )
    if not has_static_pair:
        # Labs with ``behind_mode='not defined'`` on internal interfaces rely on live routes for multi-interface IPs.
        ssh_adapter = build_ssh_adapter_or_none(apikey_client.settings)
        target_gws = await select_target_gateways(apikey_client, mgmt_name, all_domains)
        if ssh_adapter is not None:
            try:
                await apikey_client.collect_gateway_routes(
                    mgmt_name=mgmt_name,
                    domains=all_domains,
                    gateways=target_gws,
                    gateway_cli=ssh_adapter,
                    fallback_to_cprid=False,
                    timeout=60.0,
                )
            finally:
                await ssh_adapter.close()
        elif allow_ro_cprid():
            await apikey_client.collect_gateway_routes(
                mgmt_name=mgmt_name,
                domains=all_domains,
                gateways=target_gws,
                gateway_cli=None,
                fallback_to_cprid=True,
                cprid_script_mode="one_time",
                timeout=90.0,
            )
        entries = await apikey_client.get_gateway_topology(mgmt_name=mgmt_name, cache_mode="cache")
        scoped_entries = [e for e in entries if e.domain_name in set(all_domains)]

    matched_any = False
    for ip_ver in (4, 6):
        pair = _pick_distinct_interface_pair(scoped_entries, ip_version=ip_ver)
        if pair is None:
            continue
        dom, gw_uid, src_ip, dst_ip = pair
        candidates = await apikey_client.find_affected_gateways(
            src_ip,
            dst_ip,
            mgmt_name=mgmt_name,
            domain=dom,
            cache_mode="cache",
        )
        candidate_uids = {c.gateway_uid for c in candidates}
        assert gw_uid in candidate_uids, (
            f"Expected gateway {gw_uid} to match IPv{ip_ver} flow {src_ip} -> {dst_ip}, got {candidate_uids}"
        )
        matched_any = True
        logger.info(
            "b8_topology_dynamic_match",
            ip_version=ip_ver,
            domain=dom,
            gateway_uid=gw_uid,
            src_ip=src_ip,
            dst_ip=dst_ip,
            candidates=len(candidates),
        )

    assert matched_any, "Expected at least one gateway with >= 2 distinct IPv4 or IPv6 interfaces for flow match"

    diags = await apikey_client.get_topology_diagnostics(mgmt_name=mgmt_name, cache_mode="cache")
    assert isinstance(diags, list)


@pytest.mark.spec("SCN-ITEST-031-2")
async def test_live_route_collection_over_ssh_and_cprid(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """Verify read-only ``collect_gateway_routes`` over pooled SSH and/or CPRID ``one_time`` ``run-script``."""
    await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="smart")
    await apikey_client.refresh_topology(
        mgmt_name=mgmt_name,
        domains=all_domains,
        collect_routes=False,
        mode="smart",
    )

    target_gws = await select_target_gateways(apikey_client, mgmt_name, all_domains)
    if not target_gws:
        pytest.skip("Lab has no target gateways for live route collection")

    ssh_adapter = build_ssh_adapter_or_none(apikey_client.settings)
    cprid_enabled = allow_ro_cprid()
    if ssh_adapter is None and not cprid_enabled:
        pytest.skip("Neither gateway SSH credentials nor ARODONATA_LAB_ALLOW_RO_CPRID=true are configured")

    ran_transport = False
    if ssh_adapter is not None:
        try:
            ssh_out = await apikey_client.collect_gateway_routes(
                mgmt_name=mgmt_name,
                domains=all_domains,
                gateways=target_gws,
                gateway_cli=ssh_adapter,
                fallback_to_cprid=False,
                timeout=60.0,
            )
            assert ssh_out.total_gateways >= 1
            assert ssh_out.succeeded_gateways >= 1, f"SSH route collection failed: {ssh_out.gateways}"
            ran_transport = True
        finally:
            await ssh_adapter.close()

    if cprid_enabled:
        cprid_out = await apikey_client.collect_gateway_routes(
            mgmt_name=mgmt_name,
            domains=all_domains,
            gateways=target_gws,
            gateway_cli=None,
            fallback_to_cprid=True,
            cprid_script_mode="one_time",
            timeout=90.0,
        )
        assert cprid_out.total_gateways >= 1
        assert cprid_out.succeeded_gateways >= 1, f"CPRID route collection failed: {cprid_out.gateways}"
        ran_transport = True

    assert ran_transport

    entries = await apikey_client.get_gateway_topology(mgmt_name=mgmt_name, cache_mode="cache")
    for entry in entries:
        if entry.domain_name in set(all_domains):
            assert not entry.cidr_or_range.lower().startswith("fe80:"), (
                f"Link-local IPv6 route leaked after route collection: {entry}"
            )

    recon = await apikey_client.reconcile_gateway_topology(
        mgmt_name=mgmt_name,
        domain=all_domains[0],
        collect_routes=False,
        cache_mode="cache",
    )
    assert recon.domain_name == all_domains[0]
