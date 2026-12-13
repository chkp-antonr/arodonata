"""Hypothesis property oracle for local rulebase filtering, IP ADT, Any/NAT semantics, and spoofing resistance (`INV-RULE-002`)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    NatRuleEntry,
    RulebasePackageLayerEntry,
)
from arodonata.core.models.sentinels import ANY_UID
from arodonata.rulebase.filter import (
    IpAddressQuery,
    IpCidrQuery,
    IpRangeQuery,
    _parse_filter_tokens,
    _parse_ip_query,
    filter_numbered_rulebase,
    format_rules_model_friendly,
    rule_matches_filter,
)
from arodonata.rulebase.models import NumberedRule
from arodonata.rulebase.numbering import number_package_rulebase


@pytest.mark.property
@pytest.mark.invariant("INV-RULE-002")
@pytest.mark.spec("SCN-RULE-018-2", "SCN-RULE-019-3", "SCN-RULE-020-2")
@given(
    v4_host_octet=st.integers(min_value=2, max_value=250).filter(lambda x: x not in (1, 10)),
    v6_tail=st.integers(min_value=2, max_value=250),
    use_implicit_empty_any=st.booleans(),
    src_negate=st.booleans(),
    filter_query=st.sampled_from(
        (
            "10.0.0.1",
            "src:10.0.0.1",
            "dst:10.0.0.10",
            "10.0.0.1 - 10.0.0.5",
            "2001:db8::/32",
            "[2001:db8::]/32",
            "src:2001:db8::1",
            "src:Any",
            "dst:Any",
            "svc:Any",
            "allow",
        )
    ),
)
def test_filter_oracle_parity_af_isolation_and_spoof_resistance(
    v4_host_octet: int,
    v6_tail: int,
    use_implicit_empty_any: bool,
    src_negate: bool,
    filter_query: str,
) -> None:
    """INV-RULE-002: filter_numbered_rulebase == rule_matches_filter, IPv4/IPv6 isolated, zero 10.0.0.1 vs 10.0.0.10 spoofs."""
    # Graph with cyclic nested group, IPv4 host, IPv4 range, IPv6 host, plus 10.0.0.10 & spoofed-name "10.0.0.1" (IP 10.0.0.2)
    objects = [
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-target",
            name="Host_10.0.0.1",
            type="host",
            ipv4_address="10.0.0.1",
            raw_data={"uid": "o-target", "name": "Host_10.0.0.1", "type": "host", "ipv4-address": "10.0.0.1"},
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-decoy-10",
            name="Host_10.0.0.10",
            type="host",
            ipv4_address="10.0.0.10",
            raw_data={"uid": "o-decoy-10", "name": "Host_10.0.0.10", "type": "host", "ipv4-address": "10.0.0.10"},
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-spoof-name",
            name="10.0.0.1",
            type="host",
            ipv4_address="10.0.0.2",
            raw_data={"uid": "o-spoof-name", "name": "10.0.0.1", "type": "host", "ipv4-address": "10.0.0.2"},
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-v4-dyn",
            name=f"Dyn_{v4_host_octet}",
            type="host",
            ipv4_address=f"10.1.0.{v4_host_octet}",
            raw_data={
                "uid": "o-v4-dyn",
                "name": f"Dyn_{v4_host_octet}",
                "type": "host",
                "ipv4-address": f"10.1.0.{v4_host_octet}",
            },
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-v6",
            name="Host_v6",
            type="host",
            ipv6_address=f"2001:db8::{v6_tail}",
            raw_data={
                "uid": "o-v6",
                "name": "Host_v6",
                "type": "host",
                "ipv6-address": f"2001:db8::{v6_tail}",
            },
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="o-v6-exact",
            name="Host_v6_exact",
            type="host",
            ipv6_address="2001:db8::1",
            raw_data={
                "uid": "o-v6-exact",
                "name": "Host_v6_exact",
                "type": "host",
                "ipv6-address": "2001:db8::1",
            },
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="g-a",
            name="GrpA",
            type="group",
            members=["o-target", "g-b"],
            raw_data={"uid": "g-a", "name": "GrpA", "type": "group", "members": ["o-target", "g-b"]},
        ),
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="g-b",
            name="GrpB",
            type="group",
            members=["g-a", "o-v6-exact"],
            raw_data={"uid": "g-b", "name": "GrpB", "type": "group", "members": ["g-a", "o-v6-exact"]},
        ),
    ]

    any_cell = [] if use_implicit_empty_any else [ANY_UID]
    access_rules = [
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l-1",
            layer_name="Network",
            uid="r-decoy-only",
            name="Allow 10.0.0.10",
            position=1,
            source=["o-decoy-10"],
            destination=["o-spoof-name"],
            service=any_cell,
            source_negate=src_negate,
            action="Accept",
            comments="contains 10.0.0.10",
        ),
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l-1",
            layer_name="Network",
            uid="r-group-match",
            name="Allow Group",
            position=2,
            source=["g-a"],
            destination=["o-v4-dyn"],
            service=["Any"],
            action="Accept",
        ),
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l-1",
            layer_name="Network",
            uid="r-any-cells",
            name="Allow Any Cells",
            position=3,
            source=any_cell,
            destination=any_cell,
            service=any_cell,
            action="Accept",
        ),
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l-1",
            layer_name="Network",
            uid="r-v6-only",
            name="Allow V6",
            position=4,
            source=["o-v6"],
            destination=["10.0.0.10"],
            service=["Any"],
            action="Accept",
        ),
    ]

    nat_rules = [
        NatRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-1",
            package_name="Standard",
            uid="r-nat-1",
            name="NAT 10.0.0.1",
            position=1,
            original_source="o-target",
            original_destination="10.0.0.10",
            original_service="Any",
            translated_source="o-v4-dyn",
            translated_destination="Original",
            translated_service="Original",
        )
    ]

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-1",
                layer_name="Network",
                position=1,
                raw_data={"uid": "pkg-1", "name": "Standard", "nat-policy": True},
            )
        ],
        access_rules=access_rules,
        nat_rules=nat_rules,
    )

    parsed_tokens = _parse_filter_tokens(filter_query)
    for rb_type in ("access", "nat"):
        pkg_rb = number_package_rulebase(snap, "Standard", rulebase_type=rb_type)
        filtered = filter_numbered_rulebase(
            pkg_rb,
            filter_query=filter_query,
            objects=objects,
            services=[],
        )
        oracle_matched_uids = [
            r.uid for r in pkg_rb.flat_rules if rule_matches_filter(r, parsed_tokens, objects=objects, services=[])
        ]
        assert [r.uid for r in filtered.rules] == oracle_matched_uids

    # Zero substring or spoofed-name false positives on 10.0.0.1 queries
    pkg_access = number_package_rulebase(snap, "Standard", rulebase_type="access")
    by_uid = {r.uid: r for r in pkg_access.flat_rules}
    for q in ("10.0.0.1", "src:10.0.0.1", "dst:10.0.0.1"):
        q_toks = _parse_filter_tokens(q)
        assert not rule_matches_filter(by_uid["r-decoy-only"], q_toks, objects=objects)
        # SmartConsole Any cell does not match arbitrary IP queries
        assert not rule_matches_filter(by_uid["r-any-cells"], q_toks, objects=objects)

    # Explicit Any query matches normalized empty/ANY_UID cells
    assert rule_matches_filter(by_uid["r-any-cells"], _parse_filter_tokens("src:Any"), objects=objects)
    assert rule_matches_filter(by_uid["r-any-cells"], _parse_filter_tokens("dst:Any"), objects=objects)
    assert rule_matches_filter(by_uid["r-any-cells"], _parse_filter_tokens("svc:Any"), objects=objects)

    # Bracketed IPv6 & IPv6 CIDR equivalence
    assert _parse_ip_query("[2001:db8::]/32") == _parse_ip_query("2001:db8::/32")
    assert isinstance(_parse_ip_query("2001:db8::1"), IpAddressQuery)
    assert isinstance(_parse_ip_query("[2001:db8::]/32"), IpCidrQuery)
    assert isinstance(_parse_ip_query("10.0.0.10 - 10.0.0.1"), IpRangeQuery)
    assert rule_matches_filter(by_uid["r-v6-only"], _parse_filter_tokens("[2001:db8::]/32"), objects=objects)

    # Strict IPv4/IPv6 isolation: an IPv4 CIDR/range must not match pure IPv6 rules
    assert not rule_matches_filter(
        NumberedRule.from_access_entry(access_rules[3], rule_number="4"),
        _parse_filter_tokens("src:10.0.0.1"),
        objects=objects,
    )

    # Verify model_friendly renders NOT (...) cleanly when negated
    if src_negate:
        rendered = format_rules_model_friendly("Standard", "access", [by_uid["r-decoy-only"]])
        assert "NOT (" in rendered
