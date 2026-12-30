"""Unit and scenario verification tests for Wave 3 topology hardening and IPv6 contracts (`SCN-TOPO-037`..`SCN-TOPO-039`)."""

from __future__ import annotations

import ipaddress
from typing import Any, Literal

import pytest
from pydantic import ValidationError as PydanticValidationError

from arodonata import (
    DEFAULT_TOPOLOGY_EXCLUDED_CIDRS,
    STATIC_TOPOLOGY_SOURCES,
    AddressFamily,
    AddressSpan,
    AnnotationDispositionKind,
    AntiSpoofingKind,
    ArodonataClient,
    ArodonataSettings,
    Asset,
    DiagnosticCodeKind,
    DiscrepancyKind,
    ExclusionScopeKind,
    FlowMatchKind,
    GatewayTopologyEntry,
    IPInterval,
    TopologyAnnotation,
    TopologyNetworkExclusion,
    TopologySourceKind,
    TopologyZoneKind,
    ValidationError,
    build_default_topology_network_exclusions,
)
from arodonata.core.config import TopologyConfidenceWeights
from arodonata.core.events import DomainSyncFailedEvent, SyncCompletedEvent
from arodonata.core.models.topology import (
    AnnotationDisposition,
    AntiSpoofingMode,
    FlowMatchType,
    TopologyDiagnosticCode,
    TopologyDiscrepancyType,
    TopologyExclusionScope,
    TopologySourceType,
    TopologyZone,
)
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT, strip_ipv6_scope
from arodonata.core.services.topology._shared import _ResolvedEndpointInterval
from arodonata.core.services.topology.normalizer import _normalize_interface
from arodonata.core.services.topology.objects import _unpack_topology_raw_object
from arodonata.core.services.topology.route_parsers import (
    parse_clish_show_route,
    parse_combined_cli_routes_with_status,
    parse_ip_route_show,
    routes_to_topology_entries,
)
from arodonata.core.services.topology.scoring import (
    _index_annotations_for_gateway,
    _locate_intervals_on_gateway,
    _lookup_topology_annotation,
)
from arodonata.testing import FileReplayApiMock


@pytest.mark.spec("SCN-TOPO-037-1")
def test_address_span_and_topology_enums_compatibility() -> None:
    """SCN-TOPO-037-1: AddressSpan enforces algebraic bounds and enums stay 100% compatible with Literal aliases."""
    assert IPInterval is AddressSpan
    assert AddressFamily.IPV4 == 4 and AddressFamily.IPV6 == 6

    v4_sub = AddressSpan(ip_version=4, lo=0x0A000000, hi=0x0A0000FF, prefix_len=24)
    v4_host = AddressSpan(ip_version=4, lo=0x0A000001, hi=0x0A000001, prefix_len=32)
    v6_def = AddressSpan(ip_version=6, lo=0, hi=MAX_IPV6_INT, prefix_len=0)
    assert v4_sub.contains(v4_host) is True
    assert v4_host.contains(v4_sub) is False
    assert v4_sub.overlaps(v4_host) is True
    assert v4_sub.span_len() == 256
    assert v4_sub.is_default_route() is False
    assert v6_def.is_default_route() is True
    assert v4_sub.overlaps(v6_def) is False

    for bad_kwargs in (
        {"ip_version": True, "lo": 0, "hi": 1, "prefix_len": 32},
        {"ip_version": 4, "lo": False, "hi": 1, "prefix_len": 32},
        {"ip_version": 4, "lo": 0, "hi": True, "prefix_len": 32},
        {"ip_version": 4, "lo": 0, "hi": 1, "prefix_len": True},
        {"ip_version": 5, "lo": 0, "hi": 1, "prefix_len": 32},
        {"ip_version": 4, "lo": -1, "hi": 1, "prefix_len": 32},
        {"ip_version": 4, "lo": 10, "hi": 5, "prefix_len": 32},
        {"ip_version": 4, "lo": 0, "hi": MAX_IPV4_INT + 1, "prefix_len": 32},
        {"ip_version": 4, "lo": 0, "hi": 1, "prefix_len": 33},
        {"ip_version": 6, "lo": 0, "hi": 1, "prefix_len": 129},
    ):
        with pytest.raises(ValidationError):
            AddressSpan(**bad_kwargs)  # type: ignore[arg-type]

    # Enum compatibility with Literal aliases & STATIC_TOPOLOGY_SOURCES
    from typing import get_args

    assert {m.value for m in TopologySourceKind} == set(get_args(TopologySourceType))
    assert {m.value for m in TopologyZoneKind} == set(get_args(TopologyZone))
    assert {m.value for m in AntiSpoofingKind} == set(get_args(AntiSpoofingMode))
    assert {m.value for m in FlowMatchKind} == set(get_args(FlowMatchType))
    assert {m.value for m in AnnotationDispositionKind} == set(get_args(AnnotationDisposition))
    assert {m.value for m in ExclusionScopeKind} == set(get_args(TopologyExclusionScope))
    assert {m.value for m in DiagnosticCodeKind} == set(get_args(TopologyDiagnosticCode))
    assert {m.value for m in DiscrepancyKind} == set(get_args(TopologyDiscrepancyType))
    assert sorted(STATIC_TOPOLOGY_SOURCES) == [
        "external_interface",
        "interface_connected",
        "interface_specific",
        "vpn_domain",
        "vs_static_route",
    ]


@pytest.mark.spec("SCN-TOPO-037-2")
def test_gateway_topology_entry_prefix_derivation_and_strict_validation() -> None:
    """SCN-TOPO-037-2: GatewayTopologyEntry derives IPv6/range prefix_len and rejects bool, inverted, or AF-mismatched bounds."""
    net6 = ipaddress.IPv6Network("2001:db8:1::/64")
    e6 = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth1",
        interface_ipv6="fe80::1%eth1",
        source_type="interface_specific",
        cidr_or_range="2001:db8:1::/64",
        ip_first_int=int(net6.network_address),
        ip_last_int=int(net6.broadcast_address),
    )
    assert e6.ip_version == 6
    assert e6.prefix_len == 64
    assert e6.interface_ipv6 == "fe80::1"

    host6 = int(ipaddress.IPv6Address("2001:db8::42"))
    e6_host = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth1",
        ip_version=6,
        source_type="interface_specific",
        cidr_or_range="2001:db8::42/128",
        ip_first_int=host6,
        ip_last_int=host6,
    )
    assert e6_host.prefix_len == 128

    for bad_overrides in (
        {"ip_first_int": True},
        {"ip_last_int": False},
        {"prefix_len": True},
        {"interface_mask_length": True},
        {"interface_ipv6_mask_length": False},
        {"ip_first_int": 100, "ip_last_int": 50},
        {
            "ip_version": 4,
            "cidr_or_range": "2001:db8::/64",
            "ip_first_int": int(net6.network_address),
            "ip_last_int": int(net6.broadcast_address),
            "prefix_len": 64,
        },
        {
            "ip_version": 6,
            "cidr_or_range": "10.0.0.0/24",
            "ip_first_int": 0x0A000000,
            "ip_last_int": 0x0A0000FF,
            "prefix_len": 24,
        },
        {"ip_version": 4, "prefix_len": 33},
        {
            "ip_version": 6,
            "cidr_or_range": "2001:db8::/64",
            "ip_first_int": int(net6.network_address),
            "ip_last_int": int(net6.broadcast_address),
            "prefix_len": 129,
        },
    ):
        base: dict[str, Any] = {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "gateway_uid": "gw-1",
            "gateway_name": "gw-1",
            "gateway_type": "simple-gateway",
            "interface_name": "eth1",
            "source_type": "interface_specific",
            "cidr_or_range": "10.0.0.0/24",
            "ip_first_int": 0x0A000000,
            "ip_last_int": 0x0A0000FF,
        }
        base.update(bad_overrides)
        with pytest.raises((ValueError, PydanticValidationError)):
            GatewayTopologyEntry(**base)


@pytest.mark.spec("SCN-TOPO-037-3", "SCN-TOPO-027-1")
def test_annotations_and_exclusions_canonicalize_ipv6_and_preserve_default_count() -> None:
    """SCN-TOPO-037-3: IPv6 CIDRs/ranges canonicalize across annotations/exclusions/lookups while DEFAULT_TOPOLOGY_EXCLUDED_CIDRS stays 1."""
    assert len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1
    assert len(build_default_topology_network_exclusions()) == 1
    assert strip_ipv6_scope("fe80::1%eth0/64") == "fe80::1/64"

    ann = TopologyAnnotation(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        interface_name="eth1",
        cidr_or_range="2001:0db8:0000::/32",
        disposition="confirmed",
    )
    assert ann.cidr_or_range == "2001:db8::/32"
    _, _, by_if_cidr, by_wild = _index_annotations_for_gateway([ann])
    assert _lookup_topology_annotation("eth1", "2001:db8::/32", by_if_cidr, by_wild) is ann
    assert _lookup_topology_annotation("eth1", "2001:0db8::/32%eth1", by_if_cidr, by_wild) is ann

    exc = TopologyNetworkExclusion(
        scope="global",
        cidr_or_range="fe80:0000::1%eth0-fe80:0000::ff%eth0",
    )
    assert exc.ip_version == 6
    assert exc.cidr_or_range == "fe80::1-fe80::ff"


@pytest.mark.spec("SCN-TOPO-038-1")
def test_one_arm_af_isolation_and_ecmp_cidr_vs_range_self_match() -> None:
    """SCN-TOPO-038-1: One-arm inference isolates IPv4/IPv6 and ECMP self-match suppresses CIDR vs range ties."""
    from arodonata.core.services.topology._shared import _ExpandedPolicyRule
    from arodonata.core.services.topology.flow_matching import (
        _infer_one_arm_policy_flows,
        _match_l3_cross_interface_flows,
    )

    ep_v4_1 = _ResolvedEndpointInterval(
        query_raw="10.0.0.10",
        cidr_or_range="10.0.0.10/32",
        ip_first_int=0x0A00000A,
        ip_last_int=0x0A00000A,
        ip_version=4,
    )
    ep_v4_2 = _ResolvedEndpointInterval(
        query_raw="10.0.0.20",
        cidr_or_range="10.0.0.20/32",
        ip_first_int=0x0A000014,
        ip_last_int=0x0A000014,
        ip_version=4,
    )
    ep_v6 = _ResolvedEndpointInterval(
        query_raw="2001:db8::10",
        cidr_or_range="2001:db8::10/128",
        ip_first_int=int(ipaddress.IPv6Address("2001:db8::10")),
        ip_last_int=int(ipaddress.IPv6Address("2001:db8::10")),
        ip_version=6,
    )
    rule = _ExpandedPolicyRule(
        rule_kind="access",
        rule_uid="r-cross",
        rule_label="Cross",
        package_names=("Std",),
        install_on_tokens=frozenset({"gw-1"}),
        is_gateway_specific_target=True,
        source_intervals=(ep_v4_1,),
        destination_intervals=(ep_v6,),
    )
    assert (
        _infer_one_arm_policy_flows(
            first_entry=None,
            gw_norm_ifs=None,
            external_if_names={"eth0"},
            src_intervals=[ep_v4_1],
            dst_intervals=[ep_v6],
            gw_rules=[rule],
            gw_name="gw-1",
            weights=TopologyConfidenceWeights(),
            min_confidence=0.0,
            seen_flow_keys=set(),
            match_types_seen=[],
        )
        == []
    )

    # ECMP tie mixing CIDR 10.0.0.0/24 (eth1) and range 10.0.0.0-10.0.0.255 (eth2)
    e_cidr = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth1",
        ip_version=4,
        topology_zone="internal",
        source_type="interface_specific",
        cidr_or_range="10.0.0.0/24",
        ip_first_int=0x0A000000,
        ip_last_int=0x0A0000FF,
        prefix_len=24,
    )
    e_range = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth2",
        ip_version=4,
        topology_zone="internal",
        source_type="interface_specific",
        cidr_or_range="10.0.0.0-10.0.0.255",
        ip_first_int=0x0A000000,
        ip_last_int=0x0A0000FF,
    )
    flows = _match_l3_cross_interface_flows(
        src_intervals=[ep_v4_1],
        dst_intervals=[ep_v4_2],
        gw_entries=[e_cidr, e_range],
        external_if_names=set(),
        has_live_routes=False,
        ann_by_if_cidr={},
        weights=TopologyConfidenceWeights(),
        gw_trust_static=True,
        if_trust_static={},
        internal_live=[],
        internal_static=[e_cidr, e_range],
        include_standby=True,
        seen_flow_keys=set(),
    )
    assert flows == []


@pytest.mark.spec("SCN-TOPO-038-2", "SCN-TOPO-038-3")
async def test_min_internal_ipv6_prefix_len_symmetric_ecmp_and_multi_external_fallback() -> None:
    """SCN-TOPO-038-2 / SCN-TOPO-038-3: min_internal_ipv6_prefix_len filters broad IPv6 supernets and ECMP/external ties remain symmetric."""
    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    async with ArodonataClient(settings=settings, api=FileReplayApiMock()) as client:
        gw_broad = Asset(
            id="mds1:Corp:gw-broad",
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-broad",
            name="gw-broad",
            type="simple-gateway",
            is_policy_target=True,
        )
        gw_spec = Asset(
            id="mds1:Corp:gw-spec",
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-spec",
            name="gw-spec",
            type="simple-gateway",
            is_policy_target=True,
        )
        await client.cache.upsert_assets([gw_broad, gw_spec])

        n48 = ipaddress.IPv6Network("2001:db8:1::/48")
        n64 = ipaddress.IPv6Network("2001:db8:1:2::/64")
        entries = [
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-broad",
                gateway_name="gw-broad",
                gateway_type="simple-gateway",
                interface_name="eth1",
                ip_version=6,
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range=str(n48),
                ip_first_int=int(n48.network_address),
                ip_last_int=int(n48.broadcast_address),
                prefix_len=48,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-broad",
                gateway_name="gw-broad",
                gateway_type="simple-gateway",
                interface_name="eth0",
                ip_version=6,
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="::/0",
                ip_first_int=0,
                ip_last_int=MAX_IPV6_INT,
                prefix_len=0,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-spec",
                gateway_name="gw-spec",
                gateway_type="simple-gateway",
                interface_name="eth1",
                ip_version=6,
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range=str(n64),
                ip_first_int=int(n64.network_address),
                ip_last_int=int(n64.broadcast_address),
                prefix_len=64,
            ),
            # Static tie on eth2 for ECMP symmetry + dual external eth0 & eth3
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-spec",
                gateway_name="gw-spec",
                gateway_type="simple-gateway",
                interface_name="eth2",
                ip_version=6,
                topology_zone="internal",
                source_type="interface_specific",
                cidr_or_range=str(n64),
                ip_first_int=int(n64.network_address),
                ip_last_int=int(n64.broadcast_address),
                prefix_len=64,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-spec",
                gateway_name="gw-spec",
                gateway_type="simple-gateway",
                interface_name="eth0",
                ip_version=6,
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="::/0",
                ip_first_int=0,
                ip_last_int=MAX_IPV6_INT,
                prefix_len=0,
            ),
            GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-spec",
                gateway_name="gw-spec",
                gateway_type="simple-gateway",
                interface_name="eth3",
                ip_version=6,
                topology_zone="external",
                source_type="external_interface",
                cidr_or_range="::/0",
                ip_first_int=0,
                ip_last_int=MAX_IPV6_INT,
                prefix_len=0,
            ),
        ]
        await client.cache.replace_domain_topology("mds1", "Corp", entries)

        cands = await client.find_affected_gateways(
            "2001:db8:1:2::10",
            "2001:db8:ffff::10",
            mgmt_name="mds1",
            domain="Corp",
            source_types=sorted(STATIC_TOPOLOGY_SOURCES),
            include_annotations=False,
            include_policy_inferred=False,
            min_internal_ipv6_prefix_len=64,
            cache_mode="cache",
        )
        assert [c.gateway_name for c in cands] == ["gw-spec"]
        flow_pairs = {(f.src_interface, f.dst_interface) for f in cands[0].matched_flows}
        assert flow_pairs == {("eth1", "eth0"), ("eth1", "eth3"), ("eth2", "eth0"), ("eth2", "eth3")}

        # Direct scoring check: symmetric static ECMP & multi-external fallback
        ep_internal = _ResolvedEndpointInterval(
            query_raw="2001:db8:1:2::10",
            cidr_or_range="2001:db8:1:2::10/128",
            ip_first_int=int(ipaddress.IPv6Address("2001:db8:1:2::10")),
            ip_last_int=int(ipaddress.IPv6Address("2001:db8:1:2::10")),
            ip_version=6,
        )
        spec_entries = [e for e in entries if e.gateway_uid == "gw-spec"]
        located_int = _locate_intervals_on_gateway(
            ep_internal, spec_entries, external_if_names={"eth0", "eth3"}, weights=TopologyConfidenceWeights()
        )
        assert [m.interface_name for m in located_int] == ["eth1", "eth2"]

        # Fail-closed finite range validation on min_confidence and cache_ttl (SCN-TOPO-038-2)
        for bad_conf in (-0.1, 1.1, float("nan"), float("inf"), True):
            with pytest.raises(ValidationError):
                await client.find_affected_gateways("10.0.0.1", "10.0.0.2", min_confidence=bad_conf, cache_mode="cache")
        for bad_ttl in (-1.0, float("nan"), float("inf"), True):
            with pytest.raises(ValidationError):
                await client.find_affected_gateways("10.0.0.1", "10.0.0.2", cache_ttl=bad_ttl, cache_mode="cache")


@pytest.mark.spec("SCN-TOPO-039-1")
async def test_ea_026_normalization_dual_stack_inline_and_unroutable_ipv6_filtering() -> None:
    """SCN-TOPO-039-1 / EA-026: Normalize %scope, prefix-length6/ipv6-prefix-length, dual-stack inline specific-network, and filter unroutable IPv6."""
    nif = _normalize_interface(
        {
            "name": "eth1",
            "ipv6-address": "2001:0db8:1::1%eth1/64",
            "topology": {
                "ip-address-behind-this-interface": "specific",
                "specific-network": {
                    "uid": "grp-dual",
                    "name": "DualSpec",
                    "subnet4": "10.10.0.0",
                    "mask-length4": 24,
                    "subnet6": "2001:0db8:10::",
                    "prefix-length6": 64,
                },
            },
        }
    )
    assert nif is not None
    assert nif.ipv6_address == "2001:db8:1::1"
    assert nif.ipv6_mask_length == 64
    assert set(nif.specific_inline_cidrs) == {"10.10.0.0/24", "2001:db8:10::/64"}

    nif_alt = _normalize_interface({"name": "eth2", "ipv6_address": "fe80::1%eth2", "ipv6-prefix-length": 64})
    assert nif_alt is not None and nif_alt.ipv6_address == "fe80::1" and nif_alt.ipv6_mask_length == 64

    hydrated, incomplete = _unpack_topology_raw_object(
        "mds1",
        "Corp",
        {
            "uid": "grp-1",
            "name": "grp-1",
            "type": "group",
            "members": [
                {"uid": "m1", "name": "m1", "type": "network", "subnet6": "2001:db8:2::", "ipv6_prefix_length": 64},
                {
                    "uid": "m2",
                    "name": "m2",
                    "type": "address-range",
                    "ipv6_address_first": "2001:db8:3::1",
                    "ipv6_address_last": "2001:db8:3::10",
                },
            ],
        },
    )
    assert incomplete == []
    assert {o.uid for o in hydrated} == {"grp-1", "m1", "m2"}

    # Full extraction drops fe80::/10, ff00::/8, ::1/128 while preserving dual-stack inline 10.10.0.0/24 + 2001:db8:10::/64 and ::/0
    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    async with ArodonataClient(settings=settings, api=FileReplayApiMock()) as client:
        gw = Asset(
            id="mds1:Corp:gw-1",
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-1",
            name="gw-1",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                {
                    "name": "eth1",
                    "ipv6-address": "2001:db8:1::1%eth1/64",
                    "topology": {
                        "ip-address-behind-this-interface": "specific",
                        "specific-network": {
                            "uid": "grp-dual",
                            "name": "DualSpec",
                            "subnet4": "10.10.0.0",
                            "mask-length4": 24,
                            "subnet6": "2001:0db8:10::",
                            "prefix-length6": 64,
                        },
                    },
                },
                {
                    "name": "eth2",
                    "ipv6-address": "fe80::1%eth2",
                    "ipv6-mask-length": 64,
                    "topology": {
                        "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                    },
                },
                {
                    "name": "eth0",
                    "ipv6-address": "2001:db8:fe::1",
                    "ipv6-mask-length": 64,
                    "topology": {"leads-to-internet": True},
                },
            ],
        )
        entries, _ = await client._topology_service._extract_domain_topology_entries(
            mgmt_name="mds1",
            domain_name="Corp",
            assets=[gw],
            objects=[],
            allow_live_detail=False,
        )
        cidrs = {e.cidr_or_range for e in entries}
        assert "10.10.0.0/24" in cidrs
        assert "2001:db8:10::/64" in cidrs
        assert "::/0" in cidrs
        assert "fe80::/64" not in cidrs


@pytest.mark.spec("SCN-TOPO-039-2")
def test_ea_027_cli_ipv6_default_routes_per_af_quotas_and_metadata() -> None:
    """SCN-TOPO-039-2 / EA-027: Bare :: -> ::/0, default dev eth0 honors default_ip_version, per-AF max_routes, and interface_ipv6."""
    ip6_out = "\n".join(
        [
            ":: via 2001:db8::fe dev eth0 proto static",
            "default dev eth0 proto static",
            "fe80::/64 dev eth1 proto kernel",
            "ff00::/8 dev eth1 proto kernel",
            "::1 dev lo proto kernel",
            "2001:db8:20::/64 dev eth1 proto bgp",
        ]
    )
    parsed_ip6 = parse_ip_route_show(ip6_out, default_ip_version=6)
    assert [(str(r.destination), str(r.nexthop) if r.nexthop else None) for r in parsed_ip6] == [
        ("::/0", "2001:db8::fe"),
        ("::/0", None),
        ("2001:db8:20::/64", None),
    ]

    clish6_out = "\n".join(
        [
            "S :: via 2001:db8::fe, eth0",
            "S default via 2001:db8::fe, eth0",
            "B 2001:db8:30::/48 via 2001:db8::2, eth2",
        ]
    )
    parsed_clish6 = parse_clish_show_route(clish6_out, default_ip_version=6)
    assert [str(r.destination) for r in parsed_clish6] == ["::/0", "::/0", "2001:db8:30::/48"]

    # Combined unframed stdout: 10 IPv4 routes followed by 2 IPv6 routes, max_routes=2
    combined_unframed = "\n".join(
        [*(f"10.0.{i}.0/24 dev eth1 proto static" for i in range(10)), "2001:db8:40::/64 dev eth1 proto static"]
    )
    routes, truncated = parse_combined_cli_routes_with_status(combined_unframed, max_routes=2)
    assert truncated is True
    assert len([r for r in routes if r.ip_version == 4]) == 2
    assert [str(r.destination) for r in routes if r.ip_version == 6] == ["2001:db8:40::/64"]

    gw = Asset(mgmt_name="mds1", domain_name="Corp", uid="gw-1", name="gw-1", type="simple-gateway")
    topo_rows, _, _ = routes_to_topology_entries(
        gateway_asset=gw,
        parsed_routes_by_node={"n1": routes},
        interface_meta={"eth1": ("10.0.0.1", 24, False, "prevent", False, "2001:db8:40::1", 64)},
        installed_access_policy=None,
        policy_packages=[],
    )
    v6_rows = [e for e in topo_rows if e.ip_version == 6]
    assert len(v6_rows) == 1
    assert v6_rows[0].interface_ipv4 is None
    assert v6_rows[0].interface_mask_length is None
    assert v6_rows[0].interface_ipv6 == "2001:db8:40::1"
    assert v6_rows[0].interface_ipv6_mask_length == 64


@pytest.mark.spec("SCN-TOPO-039-3")
async def test_per_af_reconciliation_and_full_refresh_collect_routes_failure_propagation() -> None:
    """SCN-TOPO-039-3: Per-AF reconciler avoids false IPv6 stale alerts on IPv4-only routes and full refresh surfaces failed_gateways > 0."""
    gw_raw: dict[str, Any] = {
        "uid": "gw-1",
        "name": "gw-1",
        "type": "simple-gateway",
        "ipv4-address": "10.1.0.1",
        "policy": {"access-policy-installed": True},
        "interfaces": [
            {
                "name": "eth1",
                "ipv4-address": "10.1.0.1",
                "ipv4-mask-length": 24,
                "ipv6-address": "2001:db8:1::1",
                "ipv6-mask-length": 64,
                "topology": {"ip-address-behind-this-interface": "network defined by the interface ip and net mask"},
            }
        ],
    }
    api_mock = FileReplayApiMock()
    api_mock.register_command_override(
        "show-domains", lambda _ctx: {"objects": [{"uid": "d1", "name": "Corp"}], "total": 1}
    )
    api_mock.register_command_override("show-session", lambda _ctx: {"changes": 0})
    api_mock.register_command_override("show-gateways-and-servers", lambda _ctx: {"objects": [gw_raw], "total": 1})
    api_mock.register_command_override("show-objects", lambda _ctx: {"objects": [], "total": 0})
    api_mock.register_command_override("show-packages", lambda _ctx: {"objects": [], "total": 0})

    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        gw = Asset(
            id="mds1:Corp:gw-1",
            mgmt_name="mds1",
            domain_name="Corp",
            uid="gw-1",
            name="gw-1",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                {
                    "name": "eth1",
                    "ipv4-address": "10.1.0.1",
                    "ipv4-mask-length": 24,
                    "ipv6-address": "2001:db8:1::1",
                    "ipv6-mask-length": 64,
                    "topology": {
                        "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                    },
                }
            ],
        )
        await client.cache.upsert_assets([gw])
        net6 = ipaddress.IPv6Network("2001:db8:1::/64")
        await client.cache.replace_domain_topology(
            "mds1",
            "Corp",
            [
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-1",
                    gateway_name="gw-1",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    ip_version=4,
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range="10.1.0.0/24",
                    ip_first_int=0x0A010000,
                    ip_last_int=0x0A0100FF,
                    prefix_len=24,
                ),
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-1",
                    gateway_name="gw-1",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    ip_version=6,
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range=str(net6),
                    ip_first_int=int(net6.network_address),
                    ip_last_int=int(net6.broadcast_address),
                    prefix_len=64,
                ),
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-1",
                    gateway_name="gw-1",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    ip_version=4,
                    topology_zone="internal",
                    source_type="connected_route",
                    cidr_or_range="10.1.0.0/24",
                    ip_first_int=0x0A010000,
                    ip_last_int=0x0A0100FF,
                    prefix_len=24,
                ),
            ],
        )
        report = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        assert [d for d in report.discrepancies if d.discrepancy_type == "stale_in_topology"] == []

        # Full refresh_topology(collect_routes=True) with failing gateway CLI surfaces failed_domains and moves domain out of refreshed_domains
        async def _failing_cli(_target: Any, _cmd: str, _timeout: float) -> Any:
            from arodonata import GatewayCliResult

            return GatewayCliResult(
                success=False,
                exit_code=1,
                error_code="ssh_failed",
                error_message="SSH failed with X-chkp-sid: canary-sid-refresh-1234",
            )

        client._topology_service.set_gateway_cli(_failing_cli)
        outcome = await client.refresh_topology(
            mgmt_name="mds1",
            domains=["Corp"],
            collect_routes=True,
            mode="force",
        )
        assert "mds1:Corp" in outcome.failed_domains
        assert "mds1:Corp" not in outcome.refreshed_domains
        assert "canary-sid-refresh-1234" not in outcome.failed_domains["mds1:Corp"]

        events = []
        async for ev in client.stream_refresh_topology(
            mgmt_name="mds1",
            domains=["Corp"],
            collect_routes=True,
            mode="force",
        ):
            events.append(ev)
        assert any(isinstance(ev, DomainSyncFailedEvent) and ev.domain == "Corp" for ev in events)
        completed = [ev for ev in events if isinstance(ev, SyncCompletedEvent)][-1]
        assert "mds1:Corp" in completed.details["failed_domains"]
        assert "mds1:Corp" not in completed.details["refreshed_domains"]


@pytest.mark.spec("SCN-TOPO-037-2", "SCN-TOPO-037-3")
async def test_legacy_ipv6_row_upgrade_and_corrupted_exclusion_fails_closed() -> None:
    """SCN-TOPO-037-2/3: Legacy IPv6 rows recorded with ip_version=4 auto-upgrade on read, while corrupted exclusions fail closed."""
    from arodonata.adapters.storage.database import DatabaseManager
    from arodonata.adapters.storage.tables import GatewayTopologyRecord, TopologyNetworkExclusionRecord

    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    async with ArodonataClient(settings=settings, api=FileReplayApiMock()) as client:
        db = client.cache._db  # type: ignore[attr-defined]
        assert isinstance(db, DatabaseManager)
        net6 = ipaddress.IPv6Network("2001:db8:cafe::/64")
        async with db.session() as session:
            session.add(
                GatewayTopologyRecord(
                    id="mds1:Corp:gw-legacy:eth1:interface_specific:2001:db8:cafe::/64",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-legacy",
                    gateway_asset_id="mds1:Corp:gw-legacy",
                    gateway_uid="gw-legacy",
                    gateway_name="gw-legacy",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    ip_version=4,  # Legacy default on pre-IPv6 row holding IPv6 bounds
                    topology_zone="internal",
                    leads_to_dmz=False,
                    anti_spoofing_mode="unknown",
                    source_type="interface_specific",
                    source_ref="legacy",
                    cidr_or_range=str(net6),
                    ip_first_hex=f"{int(net6.network_address):032x}",
                    ip_last_hex=f"{int(net6.broadcast_address):032x}",
                    ip_first_int=None,
                    ip_last_int=None,
                    prefix_len=32,
                )
            )
            await session.commit()

        loaded = await client.cache.get_gateway_topology("mds1", "Corp", gateway_uids=["gw-legacy"])
        assert len(loaded) == 1
        assert loaded[0].ip_version == 6
        assert loaded[0].prefix_len == 64

        async with db.session() as session:
            session.add(
                TopologyNetworkExclusionRecord(
                    id="corrupt-exclusion",
                    scope="global",
                    mgmt_name="*",
                    domain_name="*",
                    gateway_uid="*",
                    gateway_name="*",
                    cidr_or_range="not-a-valid-cidr",
                    ip_version=4,
                    ip_first_hex="0" * 32,
                    ip_last_hex="0" * 32,
                    enabled=True,
                )
            )
            await session.commit()

        with pytest.raises((ValueError, PydanticValidationError)):
            await client.cache.get_topology_network_exclusions()


def _af_gwe(
    *,
    if_name: str,
    cidr: str,
    source_type: str,
    ip_version: Literal[4, 6],
    gateway_uid: str = "gw-dual",
    zone: str = "internal",
) -> GatewayTopologyEntry:
    """Build a minimal internal/external `GatewayTopologyEntry` for cross-AF scoring tests."""
    net = ipaddress.ip_network(cidr)
    return GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid=gateway_uid,
        gateway_name=gateway_uid,
        gateway_type="simple-gateway",
        interface_name=if_name,
        ip_version=ip_version,
        topology_zone=zone,  # type: ignore[arg-type]
        source_type=source_type,  # type: ignore[arg-type]
        cidr_or_range=cidr,
        ip_first_int=int(net.network_address),
        ip_last_int=int(net.broadcast_address),
        prefix_len=net.prefixlen,
    )


@pytest.mark.spec("SCN-TOPO-032-4")
def test_cross_af_live_routes_never_penalize_opposite_family_static_scoring() -> None:
    """SCN-TOPO-032-4 (DA-003): IPv4-only live routes never penalize IPv6 static scoring and vice versa."""
    v4_static = _af_gwe(if_name="eth1", cidr="10.10.0.0/24", source_type="interface_connected", ip_version=4)
    v4_live_other = _af_gwe(if_name="eth9", cidr="10.10.0.0/24", source_type="connected_route", ip_version=4)
    v6_static = _af_gwe(if_name="eth1", cidr="2001:db8:1::/48", source_type="interface_connected", ip_version=6)
    v6_live_other = _af_gwe(if_name="eth9", cidr="2001:db8:1::/48", source_type="connected_route", ip_version=6)

    ep_v4 = _ResolvedEndpointInterval(
        query_raw="10.10.0.10",
        cidr_or_range="10.10.0.10/32",
        ip_first_int=int(ipaddress.IPv4Address("10.10.0.10")),
        ip_last_int=int(ipaddress.IPv4Address("10.10.0.10")),
        ip_version=4,
    )
    ep_v6 = _ResolvedEndpointInterval(
        query_raw="2001:db8:1::10",
        cidr_or_range="2001:db8:1::10/128",
        ip_first_int=int(ipaddress.IPv6Address("2001:db8:1::10")),
        ip_last_int=int(ipaddress.IPv6Address("2001:db8:1::10")),
        ip_version=6,
    )

    # IPv6 query against a gateway whose only live routes are IPv4: identical scoring with or
    # without the cross-AF `has_live_routes=True` flag, and never `conflict_*` penalized.
    base_v6 = _locate_intervals_on_gateway(ep_v6, [v4_static, v4_live_other, v6_static], set(), has_live_routes=False)
    polluted_v6 = _locate_intervals_on_gateway(
        ep_v6, [v4_static, v4_live_other, v6_static], set(), has_live_routes=True
    )
    assert base_v6 and polluted_v6
    assert [(m.interface_name, m.confidence, [d.code for d in m.confidence_factors]) for m in polluted_v6] == [
        (m.interface_name, m.confidence, [d.code for d in m.confidence_factors]) for m in base_v6
    ]
    assert all(not any(d.code.startswith("conflict_") for d in m.confidence_factors) for m in polluted_v6), (
        "IPv4-only live routes must not emit conflict deltas on IPv6 static matches"
    )

    # Mirror: IPv4 query against a gateway whose only live routes are IPv6.
    base_v4 = _locate_intervals_on_gateway(ep_v4, [v6_static, v6_live_other, v4_static], set(), has_live_routes=False)
    polluted_v4 = _locate_intervals_on_gateway(
        ep_v4, [v6_static, v6_live_other, v4_static], set(), has_live_routes=True
    )
    assert base_v4 and polluted_v4
    assert [(m.interface_name, m.confidence) for m in polluted_v4] == [
        (m.interface_name, m.confidence) for m in base_v4
    ]
    assert all(not any(d.code.startswith("conflict_") for d in m.confidence_factors) for m in polluted_v4)

    # Same-AF live routes on a foreign interface still fail closed with the conflict delta.
    confirmed_v6 = _locate_intervals_on_gateway(ep_v6, [v6_static, v6_live_other], set(), has_live_routes=True)
    assert confirmed_v6
    assert any(d.code.startswith("conflict_") for m in confirmed_v6 for d in m.confidence_factors), (
        "same-AF live-route conflicts must still be penalized"
    )


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-032-4")
def test_prop_ipv4_only_live_routes_never_change_ipv6_query_confidence() -> None:
    """SCN-TOPO-032-4 (DA-003, property): any IPv4-only live-route mix never perturbs IPv6 query confidence."""
    from hypothesis import given, settings
    from hypothesis import strategies as st

    live_sources = st.sampled_from(["connected_route", "gaia_static_route", "clish_route", "bgp_route", "ospf_route"])
    v6_static = _af_gwe(if_name="eth1", cidr="2001:db8:1::/48", source_type="interface_connected", ip_version=6)
    ep_v6 = _ResolvedEndpointInterval(
        query_raw="2001:db8:1::20",
        cidr_or_range="2001:db8:1::20/128",
        ip_first_int=int(ipaddress.IPv6Address("2001:db8:1::20")),
        ip_last_int=int(ipaddress.IPv6Address("2001:db8:1::20")),
        ip_version=6,
    )
    baseline = _locate_intervals_on_gateway(ep_v6, [v6_static], set(), has_live_routes=False)
    assert baseline

    @settings(max_examples=30)
    @given(
        n_live=st.integers(min_value=1, max_value=3),
        live_ifs=st.lists(
            st.sampled_from(["eth1", "eth2", "eth9"]),
            min_size=3,
            max_size=3,
        ),
        live_source=live_sources,
        flag=st.booleans(),
    )
    def _check(n_live: int, live_ifs: list[str], live_source: str, flag: bool) -> None:
        v4_live = [
            _af_gwe(if_name=live_ifs[i % len(live_ifs)], cidr=f"10.{i}.0.0/24", source_type=live_source, ip_version=4)
            for i in range(n_live)
        ]
        matches = _locate_intervals_on_gateway(ep_v6, [v6_static, *v4_live], set(), has_live_routes=flag)
        assert [(m.interface_name, m.confidence, [d.code for d in m.confidence_factors]) for m in matches] == [
            (m.interface_name, m.confidence, [d.code for d in m.confidence_factors]) for m in baseline
        ]


@pytest.mark.spec("SCN-TOPO-032-4")
@pytest.mark.asyncio
async def test_export_topology_prefixes_keeps_conflict_penalties_address_family_isolated() -> None:
    """SCN-TOPO-032-4 (DA-003): `export_topology_prefixes()` penalizes only the family that has live routes."""
    from unittest.mock import AsyncMock

    from arodonata.core.services.topology.scoring import export_topology_prefixes

    entries = [
        _af_gwe(if_name="eth1", cidr="10.10.0.0/24", source_type="interface_connected", ip_version=4),
        _af_gwe(if_name="eth9", cidr="10.10.0.0/24", source_type="connected_route", ip_version=4),
        _af_gwe(if_name="eth1", cidr="2001:db8:1::/48", source_type="interface_connected", ip_version=6),
        _af_gwe(
            if_name="eth1",
            cidr="2001:db8:9::/48",
            source_type="interface_connected",
            ip_version=6,
            gateway_uid="gw-v6live",
        ),
        _af_gwe(
            if_name="eth9",
            cidr="2001:db8:9::/48",
            source_type="connected_route",
            ip_version=6,
            gateway_uid="gw-v6live",
        ),
    ]

    class _AfCache:
        async def get_gateway_topology(self, **_kwargs: Any) -> list[GatewayTopologyEntry]:
            return list(entries)

        async def get_topology_annotations(self, **_kwargs: Any) -> list[Any]:
            return []

    exported = await export_topology_prefixes(
        cache=_AfCache(),  # type: ignore[arg-type]
        weights=TopologyConfidenceWeights(),
        refresh_topology_fn=AsyncMock(),
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    by_key = {(p.gateway_uid, p.ip_version): p for p in exported}

    v6_prefix = by_key[("gw-dual", 6)]
    assert not any(d.code.startswith("conflict_") for d in v6_prefix.confidence_factors), (
        "IPv4-only live routes must not penalize the exported IPv6 prefix"
    )
    v4_prefix = by_key[("gw-dual", 4)]
    assert any(d.code.startswith("conflict_") for d in v4_prefix.confidence_factors), (
        "same-AF live-route divergence must still penalize the exported IPv4 prefix"
    )
    v6live_prefix = by_key[("gw-v6live", 6)]
    assert any(d.code.startswith("conflict_") for d in v6live_prefix.confidence_factors), (
        "IPv6-only live routes must penalize the diverging IPv6 prefix on the second gateway"
    )


@pytest.mark.spec("SCN-TOPO-032-5")
def test_expand_cp_object_preserves_integer_zero_ipv6_prefix_lengths() -> None:
    """SCN-TOPO-032-5 (DA-028 / EA-026): `::/0` encoded with integer 0 prefix lengths is never dropped."""
    from arodonata.core.services.topology.objects import _expand_cp_object, _index_objects

    for key in ("prefix-length6", "prefix_length6", "ipv6-prefix-length", "ipv6_prefix_length", "mask-length6"):
        raw = {"uid": f"n6-{key}", "name": f"Net_v6_any_{key}", "type": "network", "subnet6": "::", key: 0}
        unpacked, incomplete = _unpack_topology_raw_object("mds1", "Corp", raw)
        assert incomplete == []
        obj_by_uid, obj_by_name = _index_objects(unpacked, domain_name="Corp")
        expanded = _expand_cp_object(unpacked[0], obj_by_uid=obj_by_uid, obj_by_name=obj_by_name)
        assert [row[0] for row in expanded] == ["::/0"], f"{key}=0 must expand to ::/0"

    # Sibling non-zero values keep working and None/blank still drops the interval.
    raw_ok = {"uid": "n6-64", "name": "Net_v6_64", "type": "network", "subnet6": "2001:db8::", "prefix-length6": 64}
    unpacked_ok, _ = _unpack_topology_raw_object("mds1", "Corp", raw_ok)
    expanded_ok = _expand_cp_object(unpacked_ok[0], obj_by_uid={unpacked_ok[0].uid: unpacked_ok[0]}, obj_by_name={})
    assert [row[0] for row in expanded_ok] == ["2001:db8::/64"]

    raw_drop = {"uid": "n6-none", "name": "Net_v6_none", "type": "network", "subnet6": "2001:db8::"}
    unpacked_drop, _ = _unpack_topology_raw_object("mds1", "Corp", raw_drop)
    assert _expand_cp_object(unpacked_drop[0], obj_by_uid={}, obj_by_name={}) == []
