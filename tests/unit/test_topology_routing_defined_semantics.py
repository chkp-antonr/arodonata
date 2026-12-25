"""Unit tests for routing-defined reconciliation semantics and hybrid static+live prediction.

Covers `SCN-TOPO-044-1`, `SCN-TOPO-044-2`, `SCN-TOPO-045-1`, `SCN-TOPO-045-2`, `SCN-CLIENT-009-3`,
and `INV-TOPO-007`.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.core.errors import ValidationError
from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.topology import (
    STATIC_TOPOLOGY_SOURCES,
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyDiscrepancy,
    TopologyNetworkExclusion,
    TopologyReconciliationReport,
    TopologySourceType,
    TopologyZone,
)
from arodonata.core.services.topology._shared import (
    _is_routing_defined_behind_mode,
    _is_routing_defined_interface,
    _NormalizedInterface,
)
from arodonata.testing import FileReplayApiMock


def _make_settings() -> ArodonataSettings:
    return ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["test-key"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )


def _make_if_dict(
    name: str,
    *,
    ipv4: str | None = None,
    mask_len: int | None = None,
    is_external: bool = False,
    behind_mode: str = "",
) -> dict[str, Any]:
    topo: dict[str, Any] = {"leads-to-internet": is_external}
    if behind_mode:
        topo["ip-address-behind-this-interface"] = behind_mode
    res: dict[str, Any] = {
        "interface-name": name,
        "topology": "external" if is_external else "internal",
        "topology-settings": topo,
    }
    if ipv4 is not None:
        res["ipv4-address"] = ipv4
    if mask_len is not None:
        res["ipv4-mask-length"] = mask_len
    return res


def _make_entry(
    *,
    mgmt_name: str = "mds1",
    domain_name: str = "Corp",
    gw_uid: str = "gw-1",
    gw_name: str = "gw-1",
    if_name: str,
    cidr: str,
    source_type: TopologySourceType,
    zone: TopologyZone = "internal",
    source_ref: str = "",
) -> GatewayTopologyEntry:
    net = ipaddress.ip_network(cidr, strict=False)
    ip_ver = 6 if net.version == 6 else 4
    return GatewayTopologyEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        gateway_uid=gw_uid,
        gateway_name=gw_name,
        gateway_type="simple-gateway",
        interface_name=if_name,
        ip_version=ip_ver,  # type: ignore[arg-type]
        topology_zone=zone,
        anti_spoofing_mode="prevent",
        source_type=source_type,
        source_ref=source_ref or source_type,
        cidr_or_range=str(net),
        ip_first_int=int(net.network_address),
        ip_last_int=int(net.broadcast_address),
        prefix_len=net.prefixlen,
    )


def _make_norm_if(name: str, *, is_external: bool = False, behind_mode: str = "") -> _NormalizedInterface:
    return _NormalizedInterface(
        interface_name=name,
        ipv4_address=None,
        mask_length=None,
        is_external=is_external,
        leads_to_dmz=False,
        behind_mode=behind_mode,
        specific_network_ref=None,
        specific_network_uid=None,
        specific_inline_cidr=None,
        has_explicit_topology=True,
    )


@pytest.mark.spec("SCN-TOPO-044-1")
@pytest.mark.invariant("INV-TOPO-007")
def test_routing_defined_mode_and_interface_helpers() -> None:
    """Shared helpers strictly accept non-external routing-defined modes and reject undefined/empty/external."""
    for valid_mode in (
        "network defined by routing",
        "Network Defined By Routing",
        "defined by routes",
        " Defined By Routes ",
        "routes",
        "route",
        " Routes ",
    ):
        assert _is_routing_defined_behind_mode(valid_mode) is True

    for invalid_mode in (
        None,
        "",
        "   ",
        "not defined",
        "Not Defined",
        "not defined (routing)",
        "specific",
        "network defined by the interface ip and net mask",
        "connected",
    ):
        assert _is_routing_defined_behind_mode(invalid_mode) is False

    assert _is_routing_defined_interface(None) is False
    assert (
        _is_routing_defined_interface(_make_norm_if("eth0", is_external=True, behind_mode="network defined by routing"))
        is False
    )
    assert _is_routing_defined_interface(_make_norm_if("eth1", is_external=False, behind_mode="not defined")) is False
    assert (
        _is_routing_defined_interface(_make_norm_if("eth2", is_external=False, behind_mode="defined by routes")) is True
    )


@pytest.mark.spec("SCN-TOPO-044-1")
@pytest.mark.spec("SCN-TOPO-044-2")
@pytest.mark.invariant("INV-TOPO-007")
async def test_reconciler_routing_defined_split_diagnostics_and_actionable_helpers() -> None:
    """Reconciler splits routing-defined vs undefined/empty/missing/external and exposes non-breaking actionable helpers."""
    async with ArodonataClient(settings=_make_settings(), api=FileReplayApiMock()) as client:
        gw = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-recon",
            name="gw-recon",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth1", behind_mode="network defined by routing"),
                _make_if_dict("eth2", behind_mode="defined by routes"),
                _make_if_dict("eth3", behind_mode="not defined"),
                _make_if_dict("eth4", behind_mode=""),
                # eth5 intentionally omitted from SmartConsole interfaces (nif is None)
                _make_if_dict("eth6", is_external=True, behind_mode="network defined by routing"),
                _make_if_dict("eth7", behind_mode="defined by routes"),  # no routes -> diagnostic check
            ],
        )
        await client.cache.upsert_assets([gw])

        # Diagnostics: eth7 ("defined by routes" without routes) emits routing_defined_without_routes
        diags = await client.get_topology_diagnostics(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        diag_by_if = {d.interface_name: d.code for d in diags}
        assert diag_by_if.get("eth7") == "routing_defined_without_routes"

        entries = [
            _make_entry(
                gw_uid="gw-recon", gw_name="gw-recon", if_name="eth1", cidr="10.1.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-recon", gw_name="gw-recon", if_name="eth2", cidr="10.2.0.0/24", source_type="ospf_route"
            ),
            _make_entry(
                gw_uid="gw-recon", gw_name="gw-recon", if_name="eth3", cidr="10.3.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-recon", gw_name="gw-recon", if_name="eth4", cidr="10.4.0.0/24", source_type="ospf_route"
            ),
            _make_entry(
                gw_uid="gw-recon",
                gw_name="gw-recon",
                if_name="eth5",
                cidr="10.5.0.0/24",
                source_type="gaia_static_route",
            ),
            # De-masked: the external-interface live route genuinely carries topology_zone="external"
            # (REQ-TOPO-044: non-default external routes must still emit missing_in_topology).
            _make_entry(
                gw_uid="gw-recon",
                gw_name="gw-recon",
                if_name="eth6",
                cidr="10.6.0.0/24",
                source_type="bgp_route",
                zone="external",
            ),
            # Full-span default route on the external interface stays skipped in Phase 3
            # (Phase 1 owns default-route comparison); it must add no discrepancy here.
            _make_entry(
                gw_uid="gw-recon",
                gw_name="gw-recon",
                if_name="eth6",
                cidr="0.0.0.0/0",
                source_type="bgp_route",
                zone="external",
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", entries)

        report = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        by_if = {d.interface_name: d for d in report.discrepancies}

        # Routing-defined non-external interfaces -> resolved_by_routing (info, not actionable)
        for routed_if in ("eth1", "eth2"):
            assert by_if[routed_if].discrepancy_type == "resolved_by_routing"
            assert by_if[routed_if].severity == "info"
            assert by_if[routed_if].is_actionable is False

        # not defined, empty, missing, and external -> missing_in_topology (warning, actionable)
        for missing_if in ("eth3", "eth4", "eth5", "eth6"):
            assert by_if[missing_if].discrepancy_type == "missing_in_topology"
            assert by_if[missing_if].severity == "warning"
            assert by_if[missing_if].is_actionable is True

        # Variant A: resolved_by_routing stays inside report.discrepancies; actionable helpers filter them out
        assert len(report.discrepancies) == 6
        assert {d.interface_name for d in report.actionable_discrepancies} == {"eth3", "eth4", "eth5", "eth6"}
        assert report.active_discrepancies_count == 4

        # Pydantic model_dump() and JSON schemas remain completely unchanged
        sample_disc = report.discrepancies[0]
        assert "is_actionable" not in sample_disc.model_dump()
        assert "is_actionable" not in TopologyDiscrepancy.model_json_schema()["properties"]
        assert "actionable_discrepancies" not in report.model_dump()
        assert "active_discrepancies_count" not in report.model_dump()
        report_schema_props = TopologyReconciliationReport.model_json_schema()["properties"]
        assert "actionable_discrepancies" not in report_schema_props
        assert "active_discrepancies_count" not in report_schema_props

        # Suppression via annotation disposition and trust_static_topology=False
        await client.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-recon",
                    gateway_name="gw-recon",
                    interface_name="eth3",
                    cidr_or_range="10.3.0.0/24",
                    disposition="confirmed",
                ),
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-recon",
                    gateway_name="gw-recon",
                    interface_name="eth4",
                    cidr_or_range="*",
                    trust_static_topology=False,
                ),
            ]
        )
        report_suppressed = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        by_if_sup = {d.interface_name: d for d in report_suppressed.discrepancies}
        for sup_if in ("eth3", "eth4"):
            assert by_if_sup[sup_if].discrepancy_type == "missing_in_topology"
            assert by_if_sup[sup_if].severity == "info"
            assert by_if_sup[sup_if].suppressed_by_annotation is True
            assert by_if_sup[sup_if].is_actionable is False
        assert {d.interface_name for d in report_suppressed.actionable_discrepancies} == {"eth5", "eth6"}
        assert report_suppressed.active_discrepancies_count == 2


@pytest.mark.spec("SCN-TOPO-044-2")
async def test_external_static_full_span_covers_non_external_routes_on_same_interface() -> None:
    """A full-span external static entry suppresses every Phase 3 route check on its interface, internal-zone routes included."""
    async with ArodonataClient(settings=_make_settings(), api=FileReplayApiMock()) as client:
        gw = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-ext-static",
            name="gw-ext-static",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                # External interface without a routing-defined behind-mode: without static
                # coverage its routes would emit missing_in_topology (warning).
                _make_if_dict("eth1", is_external=True),
                _make_if_dict("eth2"),
            ],
        )
        await client.cache.upsert_assets([gw])

        entries = [
            # The extractor emits this full-span external_interface entry for every
            # is_external interface; the reconciler's coverage index includes it.
            _make_entry(
                gw_uid="gw-ext-static",
                gw_name="gw-ext-static",
                if_name="eth1",
                cidr="0.0.0.0/0",
                source_type="external_interface",
                zone="external",
                source_ref="leads-to-internet",
            ),
            # Internal-zone live route on the external interface: covered by the full-span
            # static above, so no Phase 3 discrepancy (coverage is interface-wide).
            _make_entry(
                gw_uid="gw-ext-static",
                gw_name="gw-ext-static",
                if_name="eth1",
                cidr="10.9.0.0/24",
                source_type="bgp_route",
            ),
            # Control: the same route shape on an interface without static coverage still warns.
            _make_entry(
                gw_uid="gw-ext-static",
                gw_name="gw-ext-static",
                if_name="eth2",
                cidr="10.10.0.0/24",
                source_type="bgp_route",
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", entries)

        report = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        by_if = {d.interface_name: d for d in report.discrepancies}
        assert "eth1" not in by_if
        assert by_if["eth2"].discrepancy_type == "missing_in_topology"
        assert by_if["eth2"].severity == "warning"


@pytest.mark.spec("SCN-TOPO-045-1")
@pytest.mark.spec("SCN-CLIENT-009-3")
@pytest.mark.invariant("INV-TOPO-007")
async def test_hybrid_find_affected_gateways_4tuple_scoping_and_default_false() -> None:
    """Default False stays static-only; True includes cached live routes strictly on non-external routing-defined interfaces scoped by 4-tuple."""
    async with ArodonataClient(settings=_make_settings(), api=FileReplayApiMock()) as client:
        gw_main = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-main",
            name="gw-main",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth1", ipv4="10.1.0.1", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth2", behind_mode="network defined by routing"),
                _make_if_dict("eth3", behind_mode="defined by routes"),
                _make_if_dict("eth4", behind_mode="not defined"),
                _make_if_dict("eth5", behind_mode=""),
                _make_if_dict("eth6", behind_mode="network defined by the interface ip and net mask"),
                _make_if_dict("eth7", is_external=True, behind_mode="network defined by routing"),
            ],
        )
        # Same interface name `eth2` on another gateway in Corp (not routing-defined) and another domain (not routing-defined)
        gw_other = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-other",
            name="gw-other",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth1", ipv4="10.1.0.2", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth2", behind_mode="not defined"),
            ],
        )
        gw_other_dom = Asset(
            mgmt_name="mds1",
            domain_name="Branch",
            uid="gw-main",  # same UID, different domain
            name="gw-branch",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth1", ipv4="10.1.0.3", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth2", behind_mode="specific"),
            ],
        )
        await client.cache.upsert_assets([gw_main, gw_other, gw_other_dom])

        corp_entries = [
            # Static source subnet on gw-main eth1 (v4 + v6)
            _make_entry(
                gw_uid="gw-main",
                gw_name="gw-main",
                if_name="eth1",
                cidr="10.1.0.0/24",
                source_type="interface_specific",
            ),
            _make_entry(
                gw_uid="gw-main",
                gw_name="gw-main",
                if_name="eth1",
                cidr="2001:db8:1::/64",
                source_type="interface_specific",
            ),
            # Live routes on routing-defined eth2 & eth3 (connected_route, ospf_route, bgp_route, gaia_static_route, v4 + v6)
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth2", cidr="10.20.0.0/24", source_type="connected_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth2", cidr="10.21.0.0/24", source_type="ospf_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth2", cidr="2001:db8:20::/64", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-main",
                gw_name="gw-main",
                if_name="eth3",
                cidr="10.22.0.0/24",
                source_type="gaia_static_route",
            ),
            # Live routes on disallowed interfaces of gw-main (must NEVER be included)
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth1", cidr="10.31.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth4", cidr="10.34.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth5", cidr="10.35.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth6", cidr="10.36.0.0/24", source_type="bgp_route"
            ),
            _make_entry(
                gw_uid="gw-main", gw_name="gw-main", if_name="eth7", cidr="10.37.0.0/24", source_type="bgp_route"
            ),
            # gw-other in Corp with same-named eth2 ("not defined")
            _make_entry(
                gw_uid="gw-other",
                gw_name="gw-other",
                if_name="eth1",
                cidr="10.1.0.0/24",
                source_type="interface_specific",
            ),
            _make_entry(
                gw_uid="gw-other", gw_name="gw-other", if_name="eth2", cidr="10.20.0.0/24", source_type="bgp_route"
            ),
        ]
        branch_entries = [
            _make_entry(
                domain_name="Branch",
                gw_uid="gw-main",
                gw_name="gw-branch",
                if_name="eth1",
                cidr="10.1.0.0/24",
                source_type="interface_specific",
            ),
            _make_entry(
                domain_name="Branch",
                gw_uid="gw-main",
                gw_name="gw-branch",
                if_name="eth2",
                cidr="10.20.0.0/24",
                source_type="bgp_route",
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", corp_entries)
        await client.cache.replace_domain_topology("mds1", "Branch", branch_entries)

        # 1. Default False preserves static-only behavior
        cands_default = await client.find_affected_gateways(
            "10.1.0.10",
            "10.20.0.10",
            mgmt_name="mds1",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_policy_inferred=False,
            cache_mode="cache",
        )
        assert cands_default == []

        # 2. True includes all LIVE_ROUTE_SOURCES on routing-defined eth2/eth3 strictly on gw-main in Corp
        for dst_ip in ("10.20.0.10", "10.21.0.10", "10.22.0.10"):
            cands = await client.find_affected_gateways(
                "10.1.0.10",
                dst_ip,
                mgmt_name="mds1",
                source_types=STATIC_TOPOLOGY_SOURCES,
                include_routing_defined_live_routes=True,
                include_policy_inferred=False,
                cache_mode="cache",
            )
            assert [(c.domain_name, c.gateway_name) for c in cands] == [("Corp", "gw-main")]

        # IPv6 routing-defined live route
        cands_v6 = await client.find_affected_gateways(
            "2001:db8:1::10",
            "2001:db8:20::10",
            mgmt_name="mds1",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            cache_mode="cache",
        )
        assert [(c.domain_name, c.gateway_name) for c in cands_v6] == [("Corp", "gw-main")]

        # 3. Live routes on specific/not defined/empty/connected/external remain excluded
        for blocked_dst in ("10.31.0.10", "10.34.0.10", "10.35.0.10", "10.36.0.10", "10.37.0.10"):
            blocked_cands = await client.find_affected_gateways(
                "10.1.0.10",
                blocked_dst,
                mgmt_name="mds1",
                source_types=STATIC_TOPOLOGY_SOURCES,
                include_routing_defined_live_routes=True,
                include_policy_inferred=False,
                cache_mode="cache",
            )
            assert blocked_cands == [], f"Expected {blocked_dst} to be excluded"


@pytest.mark.spec("SCN-TOPO-045-2")
@pytest.mark.spec("SCN-CLIENT-009-3")
@pytest.mark.invariant("INV-TOPO-007")
async def test_hybrid_exclusions_prefix_caps_scoring_lpm_external_tiebreak_and_validation() -> None:
    """Hybrid mode honors exclusions, prefix caps, annotations, standby, zero static penalty, LPM, external fallback, tie-break, zero API/CLI calls, and bool validation."""
    mock_api = FileReplayApiMock()
    cli_calls: list[Any] = []

    async def _cli_spy(*args: Any, **kwargs: Any) -> Any:
        cli_calls.append((args, kwargs))
        raise AssertionError("CLI must never be called by find_affected_gateways")

    async with ArodonataClient(settings=_make_settings(), api=mock_api, gateway_cli=_cli_spy) as client:
        # Fail-closed validation on non-bool include_routing_defined_live_routes
        for bad_val in (1, 0, "true", None):
            with pytest.raises(ValidationError):
                await client.find_affected_gateways(
                    "10.1.0.10",
                    "10.2.0.10",
                    include_routing_defined_live_routes=bad_val,  # type: ignore[arg-type]
                    cache_mode="cache",
                )
            with pytest.raises(ValidationError):
                await client.topology_service.find_affected_gateways(
                    "10.1.0.10",
                    "10.2.0.10",
                    include_routing_defined_live_routes=bad_val,  # type: ignore[arg-type]
                    cache_mode="cache",
                )

        gw_a = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-a",
            name="gw-a",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth0", ipv4="198.51.100.1", mask_len=24, is_external=True),
                _make_if_dict("eth1", ipv4="10.10.1.1", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth2", behind_mode="network defined by routing"),
            ],
        )
        gw_no_static_ext = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-no-ext",
            name="gw-no-ext",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth1", ipv4="10.90.1.1", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth2", behind_mode="network defined by routing"),
            ],
        )
        await client.cache.upsert_assets([gw_a, gw_no_static_ext])

        entries = [
            # gw-a static external + static specific /24
            _make_entry(
                gw_uid="gw-a",
                gw_name="gw-a",
                if_name="eth0",
                cidr="0.0.0.0/0",
                source_type="external_interface",
                zone="external",
            ),
            _make_entry(
                gw_uid="gw-a", gw_name="gw-a", if_name="eth1", cidr="10.10.1.0/24", source_type="interface_specific"
            ),
            _make_entry(
                gw_uid="gw-a", gw_name="gw-a", if_name="eth1", cidr="2001:db8:10::/64", source_type="interface_specific"
            ),
            # gw-a routing-defined eth2: broad BGP /16 overlapping static /24, /8 supernet, /32 v6 supernet, /64 v6,
            # default excluded 192.0.2.0/24, gateway-excluded 10.77.0.0/24, drifted route, standby route, tie-break pair, live 0.0.0.0/0
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.10.0.0/16", source_type="bgp_route"),
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.0.0.0/8", source_type="bgp_route"),
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="2001:db8::/32", source_type="bgp_route"),
            _make_entry(
                gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="2001:db8:20::/64", source_type="ospf_route"
            ),
            _make_entry(
                gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="192.0.2.0/24", source_type="connected_route"
            ),
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.77.0.0/24", source_type="ospf_route"),
            _make_entry(
                gw_uid="gw-a",
                gw_name="gw-a",
                if_name="eth2",
                cidr="10.60.0.0/24",
                source_type="bgp_route",
                source_ref="gw-a:eth2;members:node1;drift:1/2",
            ),
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.61.0.0/24", source_type="ospf_route"),
            # Same CIDR on eth2 with ospf_route inserted before connected_route -> connected_route must win deterministically
            _make_entry(gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.62.0.0/24", source_type="ospf_route"),
            _make_entry(
                gw_uid="gw-a", gw_name="gw-a", if_name="eth2", cidr="10.62.0.0/24", source_type="connected_route"
            ),
            _make_entry(
                gw_uid="gw-a",
                gw_name="gw-a",
                if_name="eth2",
                cidr="0.0.0.0/0",
                source_type="bgp_route",
                zone="external",
            ),
            # gw-no-ext: static eth1 + routing-defined live 0.0.0.0/0 on eth2 (no static external_interface)
            _make_entry(
                gw_uid="gw-no-ext",
                gw_name="gw-no-ext",
                if_name="eth1",
                cidr="10.90.1.0/24",
                source_type="interface_specific",
            ),
            _make_entry(
                gw_uid="gw-no-ext",
                gw_name="gw-no-ext",
                if_name="eth2",
                cidr="0.0.0.0/0",
                source_type="gaia_static_route",
                zone="external",
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", entries)

        # Custom gateway exclusion + standby/manual annotations
        await client.upsert_topology_network_exclusions(
            [
                TopologyNetworkExclusion(
                    scope="gateway",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-a",
                    gateway_name="gw-a",
                    cidr_or_range="10.77.0.0/24",
                )
            ]
        )
        await client.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-a",
                    gateway_name="gw-a",
                    interface_name="eth2",
                    cidr_or_range="10.61.0.0/24",
                    disposition="standby_dynamic",
                ),
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-a",
                    gateway_name="gw-a",
                    interface_name="eth2",
                    cidr_or_range="10.88.0.0/24",
                    disposition="manual",
                ),
            ]
        )

        # Mark domain fresh so cache_mode="smart" also triggers zero MDSM/CLI calls
        now_naive = datetime.now(UTC).replace(tzinfo=None)
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", name="Corp", uid="dom-corp")])
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="topology",
                item_type="all",
                status="ok",
                synced_at=now_naive,
            )
        )
        api_calls_before = len(mock_api.call_log)

        # 1. Pure LPM: narrower static /24 (eth1) beats broader routing-defined BGP /16 (eth2),
        #    and sibling static eth1 receives ZERO false conflict_missing_in_live_routes penalty
        lpm_cands = await client.find_affected_gateways(
            "10.10.1.50",
            "10.62.0.50",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert len(lpm_cands) == 1
        flow = lpm_cands[0].matched_flows[0]
        assert flow.src_interface == "eth1"
        assert flow.dst_interface == "eth2"
        # Deterministic connected_route > ospf_route tie-break on 10.62.0.0/24
        assert flow.dst_source_type == "connected_route"
        # Zero false conflict_missing_in_live_routes penalty on static eth1
        assert all(d.code != "conflict_missing_in_live_routes" for d in flow.confidence_factors)
        assert not any("missing from live routing table" in w for w in flow.warnings)

        # 2. Cluster member drift on routing-defined live route still scores normally
        drift_cands = await client.find_affected_gateways(
            "10.10.1.50",
            "10.60.0.50",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert len(drift_cands) == 1
        assert any(d.code == "conflict_cluster_member_drift" for d in drift_cands[0].confidence_factors)

        # 3. Exclusions (default 192.0.2.0/24 & gateway 10.77.0.0/24) are honored on routing-defined live routes
        for excl_ip in ("192.0.2.10", "10.77.0.10"):
            excl_cands = await client.find_affected_gateways(
                "10.10.1.50",
                excl_ip,
                mgmt_name="mds1",
                domain="Corp",
                source_types=STATIC_TOPOLOGY_SOURCES,
                include_routing_defined_live_routes=True,
                include_policy_inferred=False,
                min_internal_prefix_len=16,
                cache_mode="cache",
            )
            # Only external fallback (eth0) may match, never internal eth2
            actual_dsts = [
                (c.gateway_name, f.dst_interface, f.dst_matched_cidr, f.dst_source_type)
                for c in excl_cands
                for f in c.matched_flows
            ]
            assert all(dst_if != "eth2" for _, dst_if, _, _ in actual_dsts), f"{excl_ip}: {actual_dsts}"

        # 4. min_internal_prefix_len=16 filters /8 BGP route; min_internal_ipv6_prefix_len=48 filters /32 v6 route
        v4_supernet_cands = await client.find_affected_gateways(
            "10.10.1.50",
            "10.250.0.10",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert all(f.dst_interface == "eth0" for c in v4_supernet_cands for f in c.matched_flows)

        v6_supernet_cands = await client.find_affected_gateways(
            "2001:db8:10::1",
            "2001:db8:ff::1",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_ipv6_prefix_len=48,
            cache_mode="cache",
        )
        assert v6_supernet_cands == []

        v6_ok_cands = await client.find_affected_gateways(
            "2001:db8:10::1",
            "2001:db8:20::1",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_ipv6_prefix_len=48,
            cache_mode="cache",
        )
        assert [c.gateway_name for c in v6_ok_cands] == ["gw-a"]

        # 5. Static external_interface (eth0) beats routing-defined live 0.0.0.0/0 (eth2) on gw-a,
        #    while gw-no-ext falls back to routing-defined live 0.0.0.0/0 (eth2)
        ext_a = await client.find_affected_gateways(
            "10.10.1.50",
            "8.8.8.8",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert len(ext_a) == 1
        assert ext_a[0].matched_flows[0].dst_interface == "eth0"

        ext_no_static = await client.find_affected_gateways(
            "10.90.1.50",
            "8.8.8.8",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert len(ext_no_static) == 1
        assert ext_no_static[0].gateway_name == "gw-no-ext"
        assert ext_no_static[0].matched_flows[0].dst_interface == "eth2"

        # 6. include_standby=False, min_confidence, include_annotations=False, and manual exclusion when "manual" not in source_types
        standby_excl = await client.find_affected_gateways(
            "10.10.1.50",
            "10.61.0.10",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_standby=False,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert standby_excl == []

        standby_no_ann = await client.find_affected_gateways(
            "10.10.1.50",
            "10.61.0.10",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_annotations=False,
            include_standby=False,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert [c.gateway_name for c in standby_no_ann] == ["gw-a"]

        high_conf = await client.find_affected_gateways(
            "10.10.1.50",
            "10.62.0.50",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            min_confidence=0.95,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert high_conf == []

        manual_excluded = await client.find_affected_gateways(
            "10.10.1.50",
            "10.88.0.10",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_annotations=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="cache",
        )
        assert all(f.dst_source_type != "manual" for c in manual_excluded for f in c.matched_flows)

        # 7. cache_mode="cache" executes zero API/CLI calls; cache_mode="smart" executes zero extra API/CLI calls vs False
        assert len(mock_api.call_log) == api_calls_before
        assert cli_calls == []

        calls_before_false = len(mock_api.call_log)
        await client.find_affected_gateways(
            "10.10.1.50",
            "10.62.0.50",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=False,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="smart",
            cache_ttl=3600.0,
        )
        smart_calls_false = len(mock_api.call_log) - calls_before_false

        calls_before_true = len(mock_api.call_log)
        smart_cands = await client.find_affected_gateways(
            "10.10.1.50",
            "10.62.0.50",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            min_internal_prefix_len=16,
            cache_mode="smart",
            cache_ttl=3600.0,
        )
        smart_calls_true = len(mock_api.call_log) - calls_before_true
        assert [c.gateway_name for c in smart_cands] == ["gw-a"]
        assert smart_calls_true <= smart_calls_false
        assert all(c["command"] != "run-script" for c in mock_api.call_log[calls_before_true:])
        assert cli_calls == []


@pytest.mark.spec("SCN-TOPO-045-2")
@pytest.mark.invariant("INV-TOPO-007")
async def test_hybrid_same_interface_narrower_static_beats_broader_live_route() -> None:
    """SCN-TOPO-045-2 (DA-035): under prefer_live_tier=False, a narrower static /24 beats a broader live /16 on the SAME interface."""
    mock_api = FileReplayApiMock()
    async with ArodonataClient(settings=_make_settings(), api=mock_api) as client:
        gw = Asset(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-same-if",
            name="gw-same-if",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                _make_if_dict("eth0", ipv4="10.1.0.1", mask_len=24, behind_mode="specific"),
                _make_if_dict("eth1", behind_mode="network defined by routing"),
                _make_if_dict("eth2", behind_mode="specific"),
            ],
        )
        await client.cache.upsert_assets([gw])
        entries = [
            _make_entry(
                gw_uid="gw-same-if",
                gw_name="gw-same-if",
                if_name="eth0",
                cidr="10.1.0.0/24",
                source_type="interface_specific",
            ),
            # eth1 carries BOTH a narrower static /24 AND a broader live /16
            _make_entry(
                gw_uid="gw-same-if",
                gw_name="gw-same-if",
                if_name="eth1",
                cidr="10.10.1.0/24",
                source_type="vs_static_route",
            ),
            _make_entry(
                gw_uid="gw-same-if",
                gw_name="gw-same-if",
                if_name="eth1",
                cidr="10.10.0.0/16",
                source_type="bgp_route",
            ),
            # eth2 carries an intermediate /20 static route
            _make_entry(
                gw_uid="gw-same-if",
                gw_name="gw-same-if",
                if_name="eth2",
                cidr="10.10.0.0/20",
                source_type="interface_specific",
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", entries)

        cands = await client.find_affected_gateways(
            "10.1.0.10",
            "10.10.1.5",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_routing_defined_live_routes=True,
            include_policy_inferred=False,
            cache_mode="cache",
        )
        assert len(cands) == 1
        assert cands[0].matched_flows
        assert cands[0].matched_flows[0].dst_interface == "eth1"
        assert cands[0].matched_flows[0].dst_matched_cidr == "10.10.1.0/24"


@pytest.mark.spec("SCN-TOPO-045-1")
@pytest.mark.invariant("INV-TOPO-007")
@pytest.mark.parametrize(
    ("behind_mode", "expected_missing_routes"),
    [
        ("network defined by routing", True),
        ("defined by routes", True),
        ("routes", True),
        ("route", True),
        ("network defined by the interface ip and net mask", False),
        ("specific", False),
        ("not defined", True),
        ("", True),
    ],
)
def test_policy_rules_routing_behind_mode_uses_canonical_helper(
    behind_mode: str,
    expected_missing_routes: bool,
) -> None:
    """SCN-TOPO-045-1 (DA-035): policy_rules._is_one_arm_or_incomplete_topology_gateway uses canonical _is_routing_defined_behind_mode()."""
    from arodonata.core.services.topology.policy_rules import _is_one_arm_or_incomplete_topology_gateway

    gw = Asset(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="gw-pr",
        name="gw-pr",
        type="simple-gateway",
        is_policy_target=True,
        interfaces=[
            _make_if_dict("eth0", ipv4="198.51.100.1", mask_len=24, is_external=True),
            _make_if_dict("eth1", ipv4="10.1.0.1", mask_len=24, behind_mode=behind_mode),
        ],
    )
    entries = [
        _make_entry(
            gw_uid="gw-pr",
            gw_name="gw-pr",
            if_name="eth0",
            cidr="0.0.0.0/0",
            source_type="external_interface",
            zone="external",
        ),
        _make_entry(
            gw_uid="gw-pr",
            gw_name="gw-pr",
            if_name="eth1",
            cidr="10.1.0.0/24",
            source_type="interface_connected",
            zone="internal",
        ),
    ]
    assert _is_one_arm_or_incomplete_topology_gateway(gw, entries) is expected_missing_routes
