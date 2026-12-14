"""Hypothesis property invariants and exact 64-address point-set oracles for `TopologyService` (`INV-TOPO-001`..`INV-TOPO-005`)."""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any, Literal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select

from arodonata import (
    AddressFamily,
    AddressSpan,
    ArodonataClient,
    ArodonataSettings,
    Asset,
    GatewayCliResult,
    GatewayRouteCollectionStatus,
    GatewayTopologyEntry,
    IPInterval,
    TopologyAnnotation,
    TopologyNetworkExclusion,
    ValidationError,
)
from arodonata.adapters.storage.cache import SqlCacheAdapter
from arodonata.adapters.storage.database import DatabaseManager
from arodonata.adapters.storage.tables import (
    GatewayTopologyRecord,
    TopologyAnnotationRecord,
)
from arodonata.core.config import TopologyConfidenceWeights
from arodonata.core.models.objects import CPObject
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT, parse_ip_interval
from arodonata.core.services.topology._shared import _ExpandedPolicyRule, _ResolvedEndpointInterval
from arodonata.core.services.topology.diagnostics import (
    delete_topology_annotations,
    delete_topology_network_exclusions,
)
from arodonata.core.services.topology.flow_matching import _infer_one_arm_policy_flows
from arodonata.core.services.topology.objects import _expand_cp_object, _subtract_int_intervals
from arodonata.core.services.topology.route_parsers import (
    parse_clish_show_route,
    parse_combined_cli_routes_with_status,
    parse_ip_route_show,
    parse_vsx_bundle_output,
    routes_to_topology_entries,
)
from arodonata.core.services.topology.scoring import _is_range_covered_by_intervals, _locate_intervals_on_gateway
from arodonata.testing import FileReplayApiMock
from tests.property.strategies import run_async_isolated

_V4_BASE = int(ipaddress.IPv4Address("10.0.0.0"))  # 10.0.0.0/26 -> offsets 0..63
_V6_BASE = int(ipaddress.IPv6Address("2001:db8::"))  # 2001:db8::/122 -> offsets 0..63
_SPACE_SIZE = 64
CANARY_SID = "canary-sid-topo-8a7b6c5d"


def _fmt_addr(ver: Literal[4, 6], val: int) -> str:
    if ver == 4:
        return str(ipaddress.IPv4Address(val))
    return ipaddress.IPv6Address(val).compressed


def _make_entry(
    *,
    gw_uid: str = "gw-prop",
    gw_name: str = "gw-prop",
    if_name: str,
    ip_version: Literal[4, 6],
    lo: int,
    hi: int,
    prefix_len: int | None = None,
    cidr_or_range: str | None = None,
    zone: Literal["internal", "external"] = "internal",
    source_type: Any = "interface_specific",
) -> GatewayTopologyEntry:
    max_bits = 128 if ip_version == 6 else 32
    if cidr_or_range is None:
        if lo == hi:
            cidr_or_range = f"{_fmt_addr(ip_version, lo)}/{max_bits}"
        else:
            cidr_or_range = f"{_fmt_addr(ip_version, lo)}-{_fmt_addr(ip_version, hi)}"
    kwargs: dict[str, Any] = {
        "mgmt_name": "mds1",
        "domain_name": "Corp",
        "gateway_uid": gw_uid,
        "gateway_name": gw_name,
        "gateway_type": "simple-gateway",
        "interface_name": if_name,
        "ip_version": ip_version,
        "topology_zone": zone,
        "source_type": source_type,
        "source_ref": "prop",
        "cidr_or_range": cidr_or_range,
        "ip_first_int": lo,
        "ip_last_int": hi,
    }
    if prefix_len is not None:
        kwargs["prefix_len"] = prefix_len
    return GatewayTopologyEntry(**kwargs)


# ---------------------------------------------------------------------------
# INV-TOPO-001: AddressSpan Algebra, Dual-Stack AF Isolation, & One-Arm Policy
# ---------------------------------------------------------------------------


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-1")
@pytest.mark.invariant("INV-TOPO-001")
@settings(max_examples=60, deadline=None)
@given(
    ver=st.sampled_from([4, 6]),
    a_off=st.integers(min_value=0, max_value=63),
    b_off=st.integers(min_value=0, max_value=63),
    c_off=st.integers(min_value=0, max_value=63),
    d_off=st.integers(min_value=0, max_value=63),
)
def test_address_span_algebra_and_cross_family_isolation(
    ver: Literal[4, 6],
    a_off: int,
    b_off: int,
    c_off: int,
    d_off: int,
) -> None:
    """INV-TOPO-001: AddressSpan operations match exact integer intervals and never mix address families."""
    assert IPInterval is AddressSpan
    base = _V6_BASE if ver == 6 else _V4_BASE
    other_ver: Literal[4, 6] = 4 if ver == 6 else 6
    other_base = _V4_BASE if ver == 6 else _V6_BASE
    max_bits = 128 if ver == 6 else 32
    lo1, hi1 = base + min(a_off, b_off), base + max(a_off, b_off)
    lo2, hi2 = base + min(c_off, d_off), base + max(c_off, d_off)

    s1 = AddressSpan(ip_version=ver, lo=lo1, hi=hi1, prefix_len=max_bits)
    s2 = AddressSpan(ip_version=ver, lo=lo2, hi=hi2, prefix_len=max_bits)
    s_other = AddressSpan(
        ip_version=other_ver, lo=other_base, hi=other_base + 1, prefix_len=31 if other_ver == 4 else 127
    )

    p1 = set(range(lo1, hi1 + 1))
    p2 = set(range(lo2, hi2 + 1))
    assert s1.span_len() == len(p1)
    assert s1.contains(s2) == p2.issubset(p1)
    assert s1.overlaps(s2) == bool(p1 & p2)
    assert s1.contains(s_other) is False
    assert s1.overlaps(s_other) is False
    assert AddressSpan(
        ip_version=ver, lo=0, hi=MAX_IPV6_INT if ver == 6 else MAX_IPV4_INT, prefix_len=0
    ).is_default_route()


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-1")
@pytest.mark.invariant("INV-TOPO-001")
@settings(max_examples=12, deadline=None)
@given(
    v4_sub=st.integers(min_value=1, max_value=10),
    v6_sub=st.integers(min_value=1, max_value=10),
    min_v4=st.one_of(st.none(), st.integers(min_value=0, max_value=32)),
    min_v6=st.one_of(st.none(), st.integers(min_value=0, max_value=128)),
    use_range_tie=st.booleans(),
)
def test_dual_stack_find_affected_gateways_and_one_arm_af_isolation(
    v4_sub: int,
    v6_sub: int,
    min_v4: int | None,
    min_v6: int | None,
    use_range_tie: bool,
) -> None:
    """INV-TOPO-001: find_affected_gateways & one-arm policy inference never emit cross-AF, self, or external->external flows."""

    async def _run() -> None:
        settings_obj = ArodonataSettings(
            mgmt_names=["mds1"],
            mgmt_servers=["127.0.0.1"],
            api_keys=["k"],
            tls_trust="lab-memory",
            database_url="sqlite+aiosqlite:///:memory:",
        )
        async with ArodonataClient(settings=settings_obj, api=FileReplayApiMock()) as client:
            gw_l3 = Asset(
                id="mds1:Corp:gw-l3",
                mgmt_name="mds1",
                domain_name="Corp",
                uid="gw-l3",
                name="gw-l3",
                type="simple-gateway",
                is_policy_target=True,
            )
            await client.cache.upsert_assets([gw_l3])

            # Dual-stack L3 gateway with tied ECMP internal CIDR/range and external 0.0.0.0/0 + ::/0
            v4_cidr_a = f"10.{v4_sub}.0.0/24"
            v4_net_a = ipaddress.IPv4Network(v4_cidr_a)
            v4_range_or_cidr = (
                f"{v4_net_a.network_address}-{v4_net_a.broadcast_address}" if use_range_tie else v4_cidr_a
            )
            v4_dst_net = ipaddress.IPv4Network(f"10.{v4_sub + 20}.0.0/24")
            v6_net_a = ipaddress.IPv6Network(f"2001:db8:{v6_sub:x}::/64")
            v6_dst_net = ipaddress.IPv6Network(f"2001:db8:{(v6_sub + 20):x}::/64")

            entries = [
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth1",
                    ip_version=4,
                    lo=int(v4_net_a.network_address),
                    hi=int(v4_net_a.broadcast_address),
                    prefix_len=24,
                    cidr_or_range=v4_cidr_a,
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth2",
                    ip_version=4,
                    lo=int(v4_net_a.network_address),
                    hi=int(v4_net_a.broadcast_address),
                    cidr_or_range=v4_range_or_cidr,
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth3",
                    ip_version=4,
                    lo=int(v4_dst_net.network_address),
                    hi=int(v4_dst_net.broadcast_address),
                    prefix_len=24,
                    cidr_or_range=str(v4_dst_net),
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth0",
                    ip_version=4,
                    lo=0,
                    hi=MAX_IPV4_INT,
                    prefix_len=0,
                    cidr_or_range="0.0.0.0/0",
                    zone="external",
                    source_type="external_interface",
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth1",
                    ip_version=6,
                    lo=int(v6_net_a.network_address),
                    hi=int(v6_net_a.broadcast_address),
                    prefix_len=64,
                    cidr_or_range=str(v6_net_a),
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth3",
                    ip_version=6,
                    lo=int(v6_dst_net.network_address),
                    hi=int(v6_dst_net.broadcast_address),
                    prefix_len=64,
                    cidr_or_range=str(v6_dst_net),
                ),
                _make_entry(
                    gw_uid="gw-l3",
                    gw_name="gw-l3",
                    if_name="eth0",
                    ip_version=6,
                    lo=0,
                    hi=MAX_IPV6_INT,
                    prefix_len=0,
                    cidr_or_range="::/0",
                    zone="external",
                    source_type="external_interface",
                ),
            ]
            await client.cache.replace_domain_topology("mds1", "Corp", entries)

            # Query crossing dual-stack internal + external addresses
            cands = await client.find_affected_gateways(
                sources=[f"10.{v4_sub}.0.10", f"2001:db8:{v6_sub:x}::10"],
                destinations=[
                    f"10.{v4_sub}.0.20",
                    f"10.{v4_sub + 20}.0.20",
                    f"2001:db8:{(v6_sub + 20):x}::20",
                    "198.51.100.5",
                    "2001:db8:ffff::5",
                ],
                mgmt_name="mds1",
                domain="Corp",
                include_annotations=False,
                include_policy_inferred=False,
                min_internal_prefix_len=min_v4,
                min_internal_ipv6_prefix_len=min_v6,
                cache_mode="cache",
            )
            for cand in cands:
                for flow in cand.matched_flows:
                    s_iv = parse_ip_interval(flow.source_cidr_or_range)
                    d_iv = parse_ip_interval(flow.destination_cidr_or_range)
                    assert s_iv is not None and d_iv is not None
                    assert s_iv.ip_version == d_iv.ip_version
                    if flow.match_type != "policy_inferred":
                        assert flow.src_interface != flow.dst_interface
                        assert not (flow.src_topology_zone == "external" and flow.dst_topology_zone == "external")
                        assert not (
                            flow.src_interface in {"eth1", "eth2"}
                            and flow.dst_interface in {"eth1", "eth2"}
                            and flow.source_query == f"10.{v4_sub}.0.10"
                            and flow.destination_query == f"10.{v4_sub}.0.20"
                        )

    run_async_isolated(_run)

    # Direct check on _infer_one_arm_policy_flows cross-AF isolation
    ep_v4 = _ResolvedEndpointInterval(
        query_raw="10.0.0.1",
        cidr_or_range="10.0.0.1/32",
        ip_first_int=int(ipaddress.IPv4Address("10.0.0.1")),
        ip_last_int=int(ipaddress.IPv4Address("10.0.0.1")),
        ip_version=4,
    )
    ep_v6 = _ResolvedEndpointInterval(
        query_raw="2001:db8::1",
        cidr_or_range="2001:db8::1/128",
        ip_first_int=int(ipaddress.IPv6Address("2001:db8::1")),
        ip_last_int=int(ipaddress.IPv6Address("2001:db8::1")),
        ip_version=6,
    )
    rule = _ExpandedPolicyRule(
        rule_kind="access",
        rule_uid="r1",
        rule_label="R1",
        package_names=("Standard",),
        install_on_tokens=frozenset({"gw-1"}),
        is_gateway_specific_target=True,
        source_intervals=(ep_v4,),
        destination_intervals=(ep_v6,),
    )
    inferred = _infer_one_arm_policy_flows(
        first_entry=None,
        gw_norm_ifs=None,
        external_if_names={"eth0"},
        src_intervals=[ep_v4],
        dst_intervals=[ep_v6],
        gw_rules=[rule],
        gw_name="gw-1",
        weights=TopologyConfidenceWeights(),
        min_confidence=0.0,
        seen_flow_keys=set(),
        match_types_seen=[],
    )
    assert inferred == []


# ---------------------------------------------------------------------------
# INV-TOPO-002: Exact 64-Address Brute-Force Point-Set Oracle (/26 & /122)
# ---------------------------------------------------------------------------


_INTERVAL_OFFSETS_ST = st.lists(
    st.tuples(st.integers(min_value=0, max_value=63), st.integers(min_value=0, max_value=63)),
    min_size=0,
    max_size=8,
)


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-1")
@pytest.mark.invariant("INV-TOPO-002")
@settings(max_examples=80, deadline=None)
@given(
    ver=st.sampled_from([4, 6]),
    inc_pairs=_INTERVAL_OFFSETS_ST,
    exc_pairs=_INTERVAL_OFFSETS_ST,
    q_a=st.integers(min_value=0, max_value=63),
    q_b=st.integers(min_value=0, max_value=63),
)
def test_exact_64_address_point_set_oracle(
    ver: Literal[4, 6],
    inc_pairs: list[tuple[int, int]],
    exc_pairs: list[tuple[int, int]],
    q_a: int,
    q_b: int,
) -> None:
    """INV-TOPO-002: _is_range_covered_by_intervals, _subtract_int_intervals, group-with-exclusion, and LPM match a 64-address point-set oracle."""
    base = _V6_BASE if ver == 6 else _V4_BASE
    includes = [(base + min(a, b), base + max(a, b)) for a, b in inc_pairs]
    excludes = [(base + min(a, b), base + max(a, b)) for a, b in exc_pairs]
    q_lo, q_hi = base + min(q_a, q_b), base + max(q_a, q_b)

    inc_pts: set[int] = set()
    for lo, hi in includes:
        inc_pts.update(range(lo, hi + 1))

    exc_pts: set[int] = set()
    for lo, hi in excludes:
        exc_pts.update(range(lo, hi + 1))

    q_pts = set(range(q_lo, q_hi + 1))

    # 1. Union coverage oracle
    assert _is_range_covered_by_intervals(q_lo, q_hi, includes) == q_pts.issubset(inc_pts)

    # 2. Interval subtraction oracle
    diff_intervals = _subtract_int_intervals(includes, excludes)
    diff_pts: set[int] = set()
    for idx, (d_lo, d_hi) in enumerate(diff_intervals):
        assert d_lo <= d_hi
        if idx > 0:
            assert d_lo > diff_intervals[idx - 1][1] + 1  # Strictly disjoint and non-adjacent
        diff_pts.update(range(d_lo, d_hi + 1))
    assert diff_pts == (inc_pts - exc_pts)

    # 3. group-with-exclusion expansion oracle via CPObject
    obj_by_uid: dict[str, CPObject] = {}
    obj_by_name: dict[str, CPObject] = {}
    inc_member_dicts: list[dict[str, Any]] = []
    for i, (lo, hi) in enumerate(includes):
        uid = f"inc-{i}"
        if ver == 4:
            obj = CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid=uid,
                name=uid,
                type="address-range",
                ipv4_address_first=_fmt_addr(4, lo),
                ipv4_address_last=_fmt_addr(4, hi),
            )
        else:
            obj = CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid=uid,
                name=uid,
                type="address-range",
                ipv6_address_first=_fmt_addr(6, lo),
                ipv6_address_last=_fmt_addr(6, hi),
            )
        obj_by_uid[uid] = obj
        obj_by_name[uid] = obj
        inc_member_dicts.append({"uid": uid, "name": uid})

    exc_member_dicts: list[dict[str, Any]] = []
    for i, (lo, hi) in enumerate(excludes):
        uid = f"exc-{i}"
        if ver == 4:
            obj = CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid=uid,
                name=uid,
                type="address-range",
                ipv4_address_first=_fmt_addr(4, lo),
                ipv4_address_last=_fmt_addr(4, hi),
            )
        else:
            obj = CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid=uid,
                name=uid,
                type="address-range",
                ipv6_address_first=_fmt_addr(6, lo),
                ipv6_address_last=_fmt_addr(6, hi),
            )
        obj_by_uid[uid] = obj
        obj_by_name[uid] = obj
        exc_member_dicts.append({"uid": uid, "name": uid})

    gwe = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="gwe-1",
        name="gwe-1",
        type="group-with-exclusion",
        raw_data={"include": inc_member_dicts, "except": exc_member_dicts},
    )
    expanded = _expand_cp_object(gwe, obj_by_uid=obj_by_uid, obj_by_name=obj_by_name)
    gwe_pts: set[int] = set()
    for _, lo, hi, _, _ in expanded:
        gwe_pts.update(range(lo, hi + 1))
    assert gwe_pts == (inc_pts - exc_pts)


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-1")
@pytest.mark.invariant("INV-TOPO-002")
@settings(max_examples=40, deadline=None)
@given(
    ver=st.sampled_from([4, 6]),
    block_shift=st.integers(min_value=0, max_value=3),
    host_off=st.integers(min_value=0, max_value=15),
)
def test_cidr_vs_range_equivalence_in_locate_intervals_on_gateway(
    ver: Literal[4, 6],
    block_shift: int,
    host_off: int,
) -> None:
    """INV-TOPO-002: CIDR and equivalent lo-hi range produce identical interface ranking in _locate_intervals_on_gateway."""
    base = _V6_BASE if ver == 6 else _V4_BASE
    max_bits = 128 if ver == 6 else 32
    sub_lo = base + block_shift * 16
    sub_hi = sub_lo + 15
    sub_plen = max_bits - 4
    cidr_str = f"{_fmt_addr(ver, sub_lo)}/{sub_plen}"
    range_str = f"{_fmt_addr(ver, sub_lo)}-{_fmt_addr(ver, sub_hi)}"
    q_ip = sub_lo + host_off
    ep = _ResolvedEndpointInterval(
        query_raw=_fmt_addr(ver, q_ip),
        cidr_or_range=f"{_fmt_addr(ver, q_ip)}/{max_bits}",
        ip_first_int=q_ip,
        ip_last_int=q_ip,
        ip_version=ver,
    )
    weights = TopologyConfidenceWeights()
    e_cidr = _make_entry(
        if_name="eth1",
        ip_version=ver,
        lo=sub_lo,
        hi=sub_hi,
        prefix_len=sub_plen,
        cidr_or_range=cidr_str,
    )
    e_range = _make_entry(
        if_name="eth1",
        ip_version=ver,
        lo=sub_lo,
        hi=sub_hi,
        cidr_or_range=range_str,
    )
    res_cidr = _locate_intervals_on_gateway(ep, [e_cidr], external_if_names=set(), weights=weights)
    res_range = _locate_intervals_on_gateway(ep, [e_range], external_if_names=set(), weights=weights)
    assert len(res_cidr) == len(res_range) == 1
    assert res_cidr[0].interface_name == res_range[0].interface_name == "eth1"
    assert res_cidr[0].confidence == res_range[0].confidence
    assert res_cidr[0].matched_lo == res_range[0].matched_lo == sub_lo
    assert res_cidr[0].matched_hi == res_range[0].matched_hi == sub_hi


# ---------------------------------------------------------------------------
# INV-TOPO-003: 128-Bit SQLite Round-Trip, Canonicalization, & Legacy Resilience
# ---------------------------------------------------------------------------


_BOUNDARY_V6_CASES = [
    ("::/0", 0, MAX_IPV6_INT, 0, "external"),
    ("::1/128", 1, 1, 128, "internal"),
    (
        "fe80::1-fe80::ff",
        int(ipaddress.IPv6Address("fe80::1")),
        int(ipaddress.IPv6Address("fe80::ff")),
        120,
        "internal",
    ),
    ("8000::/1", 1 << 127, MAX_IPV6_INT, 1, "internal"),  # > 2^63 - 1
    ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", MAX_IPV6_INT, MAX_IPV6_INT, 128, "internal"),
]


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-2")
@pytest.mark.invariant("INV-TOPO-003")
@settings(max_examples=10, deadline=None)
@given(
    case=st.sampled_from(_BOUNDARY_V6_CASES),
    high_64=st.integers(min_value=(1 << 63), max_value=(1 << 64) - 1),
)
def test_128bit_sqlite_round_trip_canonicalization_and_legacy_resilience(
    case: tuple[str, int, int, int, Literal["internal", "external"]],
    high_64: int,
) -> None:
    """INV-TOPO-003: 128-bit IPv6 (> 2^63-1) persists losslessly with ip_first_int=NULL, canonicalizes IDs, and handles legacy rows."""

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        try:
            cache = SqlCacheAdapter(db)
            cidr_raw, lo, hi, plen, zone = case
            dyn_v6 = (high_64 << 64) | 0x1234
            entries = [
                _make_entry(
                    gw_uid="gw-v6",
                    gw_name="gw-v6",
                    if_name="eth0",
                    ip_version=6,
                    lo=lo,
                    hi=hi,
                    prefix_len=plen,
                    cidr_or_range=cidr_raw,
                    zone=zone,
                ),
                _make_entry(
                    gw_uid="gw-v6",
                    gw_name="gw-v6",
                    if_name="eth1",
                    ip_version=6,
                    lo=dyn_v6,
                    hi=dyn_v6,
                    cidr_or_range=f"{ipaddress.IPv6Address(dyn_v6).compressed}/128",
                ),
            ]
            await cache.replace_domain_topology("mds1", "Corp", entries)

            loaded = await cache.get_gateway_topology("mds1", "Corp")
            assert [
                (e.interface_name, e.cidr_or_range, e.ip_first_int, e.ip_last_int, e.prefix_len) for e in loaded
            ] == sorted(
                [(e.interface_name, e.cidr_or_range, e.ip_first_int, e.ip_last_int, e.prefix_len) for e in entries],
                key=lambda x: (x[0], f"{x[2]:032x}"),
            )

            # Verify raw DB column ip_first_int is NULL for IPv6
            async with db.session() as session:
                raw_rows = (await session.execute(select(GatewayTopologyRecord))).scalars().all()
                assert all(r.ip_first_int is None and r.ip_last_int is None for r in raw_rows)

                # Simulate legacy IPv6 row written with default prefix_len=32 (not a /32 span) + corrupted lo > hi row
                legacy_row = next(r for r in raw_rows if r.interface_name == "eth1")
                legacy_row.prefix_len = 32
                bad_row = GatewayTopologyRecord(
                    id=f"bad-{uuid.uuid4().hex}",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-v6",
                    gateway_asset_id="mds1:Corp:gw-v6",
                    gateway_uid="gw-v6",
                    gateway_name="gw-v6",
                    gateway_type="simple-gateway",
                    interface_name="eth2",
                    ip_version=6,
                    topology_zone="internal",
                    leads_to_dmz=False,
                    anti_spoofing_mode="unknown",
                    source_type="interface_specific",
                    source_ref="legacy",
                    cidr_or_range="2001:db8::/64",
                    ip_first_hex=f"{(1 << 127):032x}",
                    ip_last_hex=f"{1:032x}",  # lo > hi corrupted
                    ip_first_int=None,
                    ip_last_int=None,
                    prefix_len=64,
                )
                session.add(bad_row)
                await session.commit()

            reloaded = await cache.get_gateway_topology("mds1", "Corp")
            assert len(reloaded) == 2
            dyn_reloaded = [e for e in reloaded if e.interface_name == "eth1"][0]
            assert dyn_reloaded.prefix_len == 128

            # Legacy non-canonical annotation ID deduplicated on upsert
            async with db.session() as session:
                session.add(
                    TopologyAnnotationRecord(
                        id="mds1:Corp:gw-v6:eth1:2001:0db8::/32",
                        mgmt_name="mds1",
                        domain_name="Corp",
                        gateway_uid="gw-v6",
                        gateway_name="gw-v6",
                        interface_name="eth1",
                        cidr_or_range="2001:0db8::/32",
                        disposition="confirmed",
                    )
                )
                await session.commit()

            canon_ann = TopologyAnnotation(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-v6",
                gateway_name="gw-v6",
                interface_name="eth1",
                cidr_or_range="2001:0db8::/32%eth1",
                disposition="confirmed",
            )
            assert canon_ann.cidr_or_range == "2001:db8::/32"
            await cache.upsert_topology_annotations([canon_ann])
            anns = await cache.get_topology_annotations("mds1", "Corp", gateway_uids=["gw-v6"])
            assert len(anns) == 1
            assert anns[0].id == canon_ann.id

            canon_exc = TopologyNetworkExclusion(
                scope="global",
                cidr_or_range="2001:0db8:1::/48%eth0",
            )
            assert canon_exc.cidr_or_range == "2001:db8:1::/48"
            assert canon_exc.ip_version == AddressFamily.IPV6
        finally:
            await db.close()

    run_async_isolated(_run)


# ---------------------------------------------------------------------------
# INV-TOPO-004: Route Parser Fuzzing, Per-AF Quotas, & Metadata Isolation
# ---------------------------------------------------------------------------


_CLI_FRAGMENTS_ST = st.lists(
    st.sampled_from(
        [
            "default via 192.0.2.1 dev eth0 proto static",
            "default dev eth0 proto static",
            ":: via 2001:db8::fe dev eth0 proto static",
            "default via 2001:db8::fe dev eth0 proto static",
            "10.1.0.0/24 dev eth1 proto kernel scope link",
            "2001:db8:10::/64 dev eth1 proto kernel",
            "fe80::1%eth0/64 dev eth1 proto kernel",
            "ff00::/8 dev eth1 proto kernel",
            "::1 dev lo proto kernel",
            "1_01: S 2001:db8:20::/48 via 2001:db8::2, eth2",
            "C 10.2.0.0/24 is directly connected, eth2",
            "S :: via 2001:db8::1, eth0",
            "GARBAGE_UNPARSEABLE_TOKEN %%% ???",
            "===ARODONATA_VS_START vsid=1 name=VS1===",
            "===ARODONATA_VS_END===",
        ]
    ),
    min_size=0,
    max_size=25,
)


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-2")
@pytest.mark.invariant("INV-TOPO-004")
@settings(max_examples=50, deadline=None)
@given(
    lines=_CLI_FRAGMENTS_ST,
    noise_text=st.text(min_size=0, max_size=80),
    v4_count=st.integers(min_value=0, max_value=15),
    v6_count=st.integers(min_value=1, max_value=8),
    max_routes=st.integers(min_value=1, max_value=6),
)
def test_route_parsers_fuzz_per_af_quotas_and_metadata_isolation(
    lines: list[str],
    noise_text: str,
    v4_count: int,
    v6_count: int,
    max_routes: int,
) -> None:
    """INV-TOPO-004: CLI parsers handle arbitrary/malformed lines without raising, isolate AF quotas, and keep interface_ipv6 clean."""
    blob = "\n".join([*lines, noise_text])
    assert isinstance(parse_ip_route_show(blob), list)
    assert isinstance(parse_clish_show_route(blob), list)
    assert isinstance(parse_vsx_bundle_output(blob), list)
    combined_blob, _ = parse_combined_cli_routes_with_status(blob, max_routes=max_routes)
    assert isinstance(combined_blob, list)

    # Independent per-AF quota: overflowing IPv4 must NOT starve IPv6 routes
    v4_lines = [f"10.100.{i}.0/24 dev eth1 proto static" for i in range(v4_count)]
    v6_lines = [f"2001:db8:a{i:x}::/64 dev eth1 proto static" for i in range(v6_count)]
    framed = (
        "===ARODONATA_IP_ROUTE_START===\n"
        + "\n".join(v4_lines)
        + "\n===ARODONATA_IP_ROUTE_END===\n"
        + "===ARODONATA_IP6_ROUTE_START===\n"
        + "\n".join(v6_lines)
        + "\n===ARODONATA_IP6_ROUTE_END===\n"
    )
    parsed, truncated = parse_combined_cli_routes_with_status(framed, max_routes=max_routes)
    parsed_v4 = [r for r in parsed if r.ip_version == 4]
    parsed_v6 = [r for r in parsed if r.ip_version == 6]
    assert len(parsed_v4) == min(v4_count, max_routes)
    assert len(parsed_v6) == min(v6_count, max_routes)
    assert truncated == (v4_count > max_routes or v6_count > max_routes)

    gw = Asset(mgmt_name="mds1", domain_name="Corp", uid="gw-1", name="gw-1", type="simple-gateway")
    entries, _, _ = routes_to_topology_entries(
        gateway_asset=gw,
        parsed_routes_by_node={"node1": parsed},
        interface_meta={"eth1": ("10.100.0.1", 24, False, "prevent", False, "2001:db8:a0::1", 64)},
        installed_access_policy=None,
        policy_packages=[],
    )
    for e in entries:
        if e.ip_version == 6:
            assert e.interface_ipv4 is None
            assert e.interface_mask_length is None
            assert e.interface_ipv6 == "2001:db8:a0::1"
            assert e.interface_ipv6_mask_length == 64
        else:
            assert e.interface_ipv4 == "10.100.0.1"
            assert e.interface_ipv6 is None


# ---------------------------------------------------------------------------
# INV-TOPO-005: SID Redaction, Bool/Bounds Validation, & Unfiltered Delete Guard
# ---------------------------------------------------------------------------


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-040-2")
@pytest.mark.invariant("INV-TOPO-005")
@settings(max_examples=12, deadline=None)
@given(
    bad_v4=st.one_of(st.booleans(), st.integers(max_value=-1), st.integers(min_value=33, max_value=200)),
    bad_v6=st.one_of(st.booleans(), st.integers(max_value=-1), st.integers(min_value=129, max_value=300)),
    bad_bool=st.booleans(),
    prefix_text=st.text(min_size=0, max_size=20),
)
def test_sid_redaction_bounds_validation_and_unfiltered_delete_guards(
    bad_v4: Any,
    bad_v6: Any,
    bad_bool: bool,
    prefix_text: str,
) -> None:
    """INV-TOPO-005: CLI models scrub SIDs, filter bounds/AddressSpan reject bool/out-of-range, and unfiltered deletes fail closed."""
    cli_res = GatewayCliResult(
        success=False,
        stdout=f"{prefix_text} X-chkp-sid: {CANARY_SID}",
        stderr=f"sid={CANARY_SID}",
        error_message=f'"x-chkp-sid": "{CANARY_SID}"',
        bundle_stdout=f"Authorization: Bearer {CANARY_SID}",
    )
    assert CANARY_SID not in cli_res.stdout
    assert CANARY_SID not in cli_res.stderr
    assert CANARY_SID not in (cli_res.error_message or "")
    assert CANARY_SID not in (cli_res.bundle_stdout or "")

    gw_status = GatewayRouteCollectionStatus(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        success=False,
        warnings=[f"sid={CANARY_SID}"],
        error=f"X-chkp-sid={CANARY_SID}",
    )
    assert all(CANARY_SID not in w for w in gw_status.warnings)
    assert CANARY_SID not in (gw_status.error or "")

    with pytest.raises(ValidationError):
        AddressSpan(ip_version=4, lo=bad_bool, hi=10, prefix_len=32)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AddressSpan(ip_version=4, lo=10, hi=5, prefix_len=32)

    async def _run_guards() -> None:
        settings_obj = ArodonataSettings(
            mgmt_names=["mds1"],
            mgmt_servers=["127.0.0.1"],
            api_keys=["k"],
            tls_trust="lab-memory",
            database_url="sqlite+aiosqlite:///:memory:",
        )
        async with ArodonataClient(settings=settings_obj, api=FileReplayApiMock()) as client:
            for kwargs in (
                {"min_internal_prefix_len": bad_v4},
                {"min_internal_ipv6_prefix_len": bad_v6},
                {"min_confidence": bad_bool},
                {"min_confidence": -0.1},
                {"min_confidence": 1.1},
                {"min_confidence": float("nan")},
                {"cache_ttl": bad_bool},
                {"cache_ttl": -1.0},
                {"cache_ttl": float("inf")},
            ):
                with pytest.raises(ValidationError):
                    await client.find_affected_gateways("10.0.0.1", "10.0.0.2", cache_mode="cache", **kwargs)
            with pytest.raises(ValidationError):
                await delete_topology_annotations(client.cache)  # type: ignore[arg-type]
            with pytest.raises(ValidationError):
                await delete_topology_network_exclusions(client.cache)  # type: ignore[arg-type]

    run_async_isolated(_run_guards)
