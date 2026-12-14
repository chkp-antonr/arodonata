"""Hypothesis equivalence property tests for `MergedIntervalIndex`, `ContainingIntervalIndex`, and indexed reconciliation (`SCN-TOPO-041-1`)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from types import SimpleNamespace
from typing import Literal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arodonata.core.config import TopologyConfidenceWeights
from arodonata.core.models.assets import Asset
from arodonata.core.models.topology import GatewayTopologyEntry
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT
from arodonata.core.services.topology._interval_index import ContainingIntervalIndex, MergedIntervalIndex
from arodonata.core.services.topology.reconciler import (
    _reconcile_routes_against_static,
    _reconcile_static_against_routes,
)
from arodonata.core.services.topology.scoring import _is_range_covered_by_intervals

_IF_CHOICES = ("eth1", "eth2", "eth3", "vpn-domain")
_SRC_CHOICES = ("gaia_static_route", "bgp_route", "ospf_route", "connected_route")


def _fmt(ver: Literal[4, 6], val: int) -> str:
    return str(ipaddress.IPv4Address(val)) if ver == 4 else ipaddress.IPv6Address(val).compressed


def _entry(
    *,
    if_name: str,
    ver: Literal[4, 6],
    lo: int,
    hi: int,
    source_type: str = "interface_specific",
    cidr: str | None = None,
) -> GatewayTopologyEntry:
    max_bits = 128 if ver == 6 else 32
    label = cidr or (f"{_fmt(ver, lo)}/{max_bits}" if lo == hi else f"{_fmt(ver, lo)}-{_fmt(ver, hi)}")
    return GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name=if_name,
        ip_version=ver,
        topology_zone="internal",
        source_type=source_type,  # type: ignore[arg-type]
        cidr_or_range=label,
        ip_first_int=lo,
        ip_last_int=hi,
    )


@st.composite
def _af_interval_st(draw: st.DrawFn, ver: Literal[4, 6]) -> tuple[int, int]:
    max_ip = MAX_IPV4_INT if ver == 4 else MAX_IPV6_INT
    kind = draw(st.integers(min_value=0, max_value=4))
    if kind == 0:
        return 0, max_ip  # /0
    if kind == 1:
        pt = draw(st.integers(min_value=0, max_value=max_ip))
        return pt, pt  # /32 or /128
    if kind == 2:
        # Adjacent /25 halves inside 10.0.x.0/24 or /121 halves in 2001:db8::/120
        base = draw(st.integers(min_value=0, max_value=3)) * 256
        offset = int(ipaddress.IPv4Address("10.0.0.0")) if ver == 4 else int(ipaddress.IPv6Address("2001:db8::"))
        half = draw(st.integers(min_value=0, max_value=1))
        lo = offset + base + half * 128
        return lo, lo + 127
    a = draw(st.integers(min_value=0, max_value=max_ip))
    b = draw(st.integers(min_value=0, max_value=max_ip))
    return (a, b) if a <= b else (b, a)


@pytest.mark.spec("SCN-TOPO-041-1")
@given(
    v4_raw=st.lists(_af_interval_st(4), max_size=20),
    v6_raw=st.lists(_af_interval_st(6), max_size=20),
    q4=_af_interval_st(4),
    q6=_af_interval_st(6),
)
@settings(max_examples=75, deadline=None)
def test_merged_interval_index_matches_oracles_for_ipv4_and_ipv6(
    v4_raw: list[tuple[int, int]],
    v6_raw: list[tuple[int, int]],
    q4: tuple[int, int],
    q6: tuple[int, int],
) -> None:
    """`MergedIntervalIndex.covers` and `overlaps` match `_is_range_covered_by_intervals` and brute-force across AFs."""
    idx = MergedIntervalIndex.from_intervals(v4_raw, v6_raw)

    assert idx.covers(4, q4[0], q4[1]) == _is_range_covered_by_intervals(q4[0], q4[1], v4_raw)
    assert idx.covers(6, q6[0], q6[1]) == _is_range_covered_by_intervals(q6[0], q6[1], v6_raw)
    assert idx.overlaps(4, q4[0], q4[1]) == any(lo <= q4[1] and q4[0] <= hi for lo, hi in v4_raw)
    assert idx.overlaps(6, q6[0], q6[1]) == any(lo <= q6[1] and q6[0] <= hi for lo, hi in v6_raw)

    # Inverted query and unsupported AF fail closed cleanly
    assert idx.covers(4, 20, 10) is False
    assert idx.overlaps(6, 20, 10) is False
    assert idx.covers(5, q4[0], q4[1]) is False
    assert idx.overlaps(5, q4[0], q4[1]) is False


@pytest.mark.spec("SCN-TOPO-041-1")
def test_interval_index_builders_reject_none_and_inverted_bounds() -> None:
    """Index builders raise `ValueError` on `None` or inverted bounds and ignore unsupported `ip_version`."""
    with pytest.raises(ValueError, match="integers"):
        MergedIntervalIndex.from_intervals([(None, 10)], [])
    with pytest.raises(ValueError, match="lo <= hi"):
        MergedIntervalIndex.from_intervals([(20, 10)], [])

    bad_entry = _entry(if_name="eth1", ver=4, lo=10, hi=20).model_copy(update={"ip_first_int": 30})
    with pytest.raises(ValueError, match="lo <= hi"):
        MergedIntervalIndex.from_entries([bad_entry])
    with pytest.raises(ValueError, match="lo <= hi"):
        ContainingIntervalIndex.from_grouped_entries({"eth1": [bad_entry]})

    weird_af = _entry(if_name="eth1", ver=4, lo=10, hi=20).model_copy(update={"ip_version": 5})
    assert MergedIntervalIndex.from_entries([weird_af]).covers(4, 10, 20) is False
    assert ContainingIntervalIndex.from_grouped_entries({"eth1": [weird_af]}).query_containing(4, 10, 20) == []


@pytest.mark.spec("SCN-TOPO-041-1")
@given(
    routes_spec=st.lists(
        st.tuples(
            st.sampled_from(["eth1", "eth2", "eth3"]),
            st.sampled_from([4, 6]),
            st.integers(min_value=0, max_value=2),
        ),
        max_size=24,
    ),
    data=st.data(),
)
@settings(max_examples=60, deadline=None)
def test_containing_interval_index_matches_linear_scan_and_order(
    routes_spec: list[tuple[str, int, int]],
    data: st.DataObject,
) -> None:
    """`ContainingIntervalIndex` returns identical matches in exact `route_by_if` traversal order."""
    route_by_if: dict[str, list[GatewayTopologyEntry]] = defaultdict(list)
    for if_name, ver_int, src_idx in routes_spec:
        ver: Literal[4, 6] = 4 if ver_int == 4 else 6
        lo, hi = data.draw(_af_interval_st(ver))
        route_by_if[if_name].append(_entry(if_name=if_name, ver=ver, lo=lo, hi=hi, source_type=_SRC_CHOICES[src_idx]))

    c_idx = ContainingIntervalIndex.from_grouped_entries(route_by_if)
    for ver in (4, 6):
        q_lo, q_hi = data.draw(_af_interval_st(ver))
        for exclude_if in ("eth1", "eth2", "eth3"):
            got = c_idx.query_containing(ver, q_lo, q_hi, exclude_interface=exclude_if)
            expected: list[GatewayTopologyEntry] = []
            for other_if, r_list in route_by_if.items():
                if other_if == exclude_if:
                    continue
                for r_entry in r_list:
                    if r_entry.ip_version == ver and r_entry.ip_first_int <= q_lo and q_hi <= r_entry.ip_last_int:
                        expected.append(r_entry)
            assert [id(e) for e in got] == [id(e) for e in expected]


@pytest.mark.spec("SCN-TOPO-041-1")
@given(
    static_raw=st.lists(
        st.tuples(st.sampled_from(_IF_CHOICES), st.sampled_from([4, 6])),
        max_size=15,
    ),
    route_raw=st.lists(
        st.tuples(st.sampled_from(["eth1", "eth2", "eth3"]), st.sampled_from([4, 6]), st.sampled_from(_SRC_CHOICES)),
        max_size=20,
    ),
    data=st.data(),
)
@settings(max_examples=50, deadline=None)
def test_reconcile_phases_2_and_3_match_linear_reference(
    static_raw: list[tuple[str, int]],
    route_raw: list[tuple[str, int, str]],
    data: st.DataObject,
) -> None:
    """Indexed `_reconcile_static_against_routes` and `_reconcile_routes_against_static` match brute-force oracles."""
    gw = Asset(mgmt_name="mds1", domain_name="Corp", uid="gw-1", name="gw-1", type="simple-gateway")
    weights = TopologyConfidenceWeights()

    static_internal: list[GatewayTopologyEntry] = []
    for if_name, ver_int in static_raw:
        ver: Literal[4, 6] = 4 if ver_int == 4 else 6
        lo, hi = data.draw(_af_interval_st(ver))
        static_internal.append(_entry(if_name=if_name, ver=ver, lo=lo, hi=hi, source_type="interface_specific"))

    route_internal: list[GatewayTopologyEntry] = []
    route_by_if: dict[str, list[GatewayTopologyEntry]] = defaultdict(list)
    for if_name, ver_int, src_type in route_raw:
        ver = 4 if ver_int == 4 else 6
        lo, hi = data.draw(_af_interval_st(ver))
        e = _entry(if_name=if_name, ver=ver, lo=lo, hi=hi, source_type=src_type)
        route_internal.append(e)
        route_by_if[if_name].append(e)

    # Brute-force Phase 2 oracle
    exp_p2: list[tuple[str, str, str, str | None, list[str]]] = []
    exp_mismatched: set[tuple[str, str]] = set()
    seen_s: set[tuple[str, str]] = set()
    for se in static_internal:
        pk = (se.interface_name, se.cidr_or_range)
        if pk in seen_s:
            continue
        seen_s.add(pk)
        same_if = (
            [r for r in route_internal if r.ip_version == se.ip_version]
            if se.interface_name == "vpn-domain"
            else [r for r in route_by_if.get(se.interface_name, []) if r.ip_version == se.ip_version]
        )
        if _is_range_covered_by_intervals(
            se.ip_first_int, se.ip_last_int, [(r.ip_first_int, r.ip_last_int) for r in same_if]
        ):
            continue
        other_matches: list[GatewayTopologyEntry] = []
        if se.interface_name != "vpn-domain":
            for oif, r_list in route_by_if.items():
                if oif == se.interface_name:
                    continue
                for r in r_list:
                    if (
                        r.ip_version == se.ip_version
                        and r.ip_first_int <= se.ip_first_int
                        and se.ip_last_int <= r.ip_last_int
                    ):
                        other_matches.append(r)
        if other_matches:
            rif = other_matches[0].interface_name
            exp_mismatched.add((rif, se.cidr_or_range))
            exp_p2.append(
                (
                    "interface_mismatch",
                    se.interface_name,
                    se.cidr_or_range,
                    rif,
                    sorted({m.source_type for m in other_matches}),
                )
            )
        else:
            exp_p2.append(("stale_in_topology", se.interface_name, se.cidr_or_range, None, []))

    got_p2, got_mismatched = _reconcile_static_against_routes(
        gw,
        static_internal=static_internal,
        route_internal=route_internal,
        route_by_if=route_by_if,
        ann_by_if_cidr={},
        ann_by_if_wildcard={},
        gw_trust_static=None,
        if_trust_static={},
        weights=weights,
    )
    assert got_mismatched == exp_mismatched
    assert [
        (d.discrepancy_type, d.interface_name, d.cidr_or_range, d.routed_interface_name, d.route_sources)
        for d in got_p2
    ] == exp_p2

    # Phase 3 comparison
    static_by_if: dict[str, list[GatewayTopologyEntry]] = defaultdict(list)
    for se in static_internal:
        static_by_if[se.interface_name].append(se)
    norm_ifs = {if_n: SimpleNamespace(behind_mode="specific") for if_n in ("eth1", "eth2", "eth3")}
    got_p3 = _reconcile_routes_against_static(
        gw,
        route_entries=route_internal,
        static_by_if=static_by_if,
        norm_ifs_by_name=norm_ifs,  # type: ignore[arg-type]
        mismatched_routed_if_cidrs=got_mismatched,
        ann_by_if_cidr={},
        ann_by_if_wildcard={},
        gw_trust_static=None,
        if_trust_static={},
        weights=weights,
    )
    exp_p3: list[tuple[str, str, str]] = []
    seen_r: set[tuple[str, str]] = set()
    for re_entry in route_internal:
        rp = (re_entry.interface_name, re_entry.cidr_or_range)
        if rp in seen_r:
            continue
        seen_r.add(rp)
        same_s = [s for s in static_by_if.get(re_entry.interface_name, []) if s.ip_version == re_entry.ip_version]
        if _is_range_covered_by_intervals(
            re_entry.ip_first_int, re_entry.ip_last_int, [(s.ip_first_int, s.ip_last_int) for s in same_s]
        ):
            continue
        if rp in exp_mismatched:
            continue
        exp_p3.append(("missing_in_topology", re_entry.interface_name, re_entry.cidr_or_range))
    assert [(d.discrepancy_type, d.interface_name, d.cidr_or_range) for d in got_p3] == exp_p3
