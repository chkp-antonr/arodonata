"""Unit tests for local IPv6 and ICMP/ICMPv6 rulebase filtering (`arodonata.rulebase.filter`)."""

from __future__ import annotations

import pytest

from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.rulebase.filter import _parse_filter_tokens, filter_numbered_rulebase, rule_matches_filter
from arodonata.rulebase.models import NumberedRule, PackageRulebase


def _make_sample_rulebase() -> tuple[PackageRulebase, PackageRulebase, list[CPObject], list[CPService]]:
    objects = [
        CPObject(
            uid="u-h4",
            name="Host_v4",
            type="host",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.0.0.1",
        ),
        CPObject(
            uid="u-h6",
            name="Host_v6",
            type="host",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv6_address="2001:db8::1",
        ),
        CPObject(
            uid="u-hds",
            name="Host_DS",
            type="host",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.0.0.5",
            ipv6_address="2001:db8::5",
        ),
        CPObject(
            uid="u-n6",
            name="Net_v6",
            type="network",
            mgmt_name="mds1",
            domain_name="Corp",
            subnet6="2001:db8:1::",
            mask_length6=48,
        ),
        CPObject(
            uid="u-n96",
            name="Net_v6_96",
            type="network",
            mgmt_name="mds1",
            domain_name="Corp",
            subnet6="::",
            mask_length6=96,
        ),
        CPObject(
            uid="u-r6",
            name="Rng_v6",
            type="address-range",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv6_address_first="2001:db8:2::10",
            ipv6_address_last="2001:db8:2::20",
        ),
        CPObject(
            uid="u-grp-child",
            name="Grp_Child6",
            type="group",
            mgmt_name="mds1",
            domain_name="Corp",
            members=["u-hds"],
        ),
        CPObject(
            uid="u-grp-parent",
            name="Grp_Parent6",
            type="group",
            mgmt_name="mds1",
            domain_name="Corp",
            members=["u-grp-child"],
        ),
    ]
    services = [
        CPService(
            uid="u-icmp4",
            name="ICMP_8_0",
            type="service-icmp",
            mgmt_name="mds1",
            domain_name="Corp",
            icmp_type=8,
            icmp_code=0,
        ),
        CPService(
            uid="u-icmp6",
            name="ICMP6_128_0",
            type="service-icmp6",
            mgmt_name="mds1",
            domain_name="Corp",
            icmp_type=128,
            icmp_code=0,
        ),
        CPService(
            uid="u-icmp6-135",
            name="ICMP6_135",
            type="service-icmp6",
            mgmt_name="mds1",
            domain_name="Corp",
            icmp_type=135,
        ),
        CPService(
            uid="u-sg-icmp6",
            name="SG_ICMP6",
            type="service-group",
            mgmt_name="mds1",
            domain_name="Corp",
            members=["u-icmp6"],
        ),
        CPService(
            uid="u-sg-icmp4",
            name="SG_ICMP4",
            type="service-group",
            mgmt_name="mds1",
            domain_name="Corp",
            members=["u-icmp4"],
        ),
    ]

    access_rules = [
        NumberedRule(
            uid="r-v4",
            name="Allow v4",
            rule_number="1",
            position=1,
            rulebase_type="access",
            source=["Host_v4"],
            destination=["Any"],
            service=["ICMP_8_0"],
            action="Accept",
        ),
        NumberedRule(
            uid="r-v6-host",
            name="Allow v6 host",
            rule_number="2",
            position=2,
            rulebase_type="access",
            source=["Host_v6"],
            destination=["Net_v6"],
            service=["ICMP6_128_0"],
            action="Accept",
        ),
        NumberedRule(
            uid="r-v6-grp",
            name="Allow v6 parent grp",
            rule_number="3",
            position=3,
            rulebase_type="access",
            source=["Grp_Parent6"],
            destination=["Rng_v6"],
            service=["SG_ICMP6"],
            action="Accept",
        ),
        NumberedRule(
            uid="r-v6-96",
            name="Allow v6 ::/96",
            rule_number="4",
            position=4,
            rulebase_type="access",
            source=["Net_v6_96"],
            destination=["Any"],
            service=["SG_ICMP4"],
            action="Accept",
        ),
        NumberedRule(
            uid="r-v6-135",
            name="Allow ND",
            rule_number="5",
            position=5,
            rulebase_type="access",
            source=["Host_v6"],
            destination=["Any"],
            service=["ICMP6_135"],
            action="Accept",
        ),
    ]
    nat_rules = [
        NumberedRule(
            uid="nr-64",
            name="NAT64",
            rule_number="1",
            position=1,
            rulebase_type="nat",
            method="nat64",
            original_source="Host_v6",
            original_destination="Net_v6",
            original_service="ICMP6_128_0",
            translated_source="Host_v4",
            translated_destination="Original",
            translated_service="Original",
        )
    ]

    access_pkg = PackageRulebase(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        rulebase_type="access",
        rules=access_rules,
        flat_rules=access_rules,
    )
    nat_pkg = PackageRulebase(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        rulebase_type="nat",
        rules=nat_rules,
        flat_rules=nat_rules,
    )
    return access_pkg, nat_pkg, objects, services


@pytest.mark.spec("SCN-RULE-014-1")
def test_rulebase_filter_ipv6_objects_transitive_groups_nat_and_af_isolation() -> None:
    """SCN-RULE-014-1: Local rulebase filter matches IPv6 hosts, subnets, ranges, dual-stack parent groups, and NAT cells with strict AF isolation."""
    access_pkg, nat_pkg, objects, services = _make_sample_rulebase()

    # Qualified src with compressed IPv6
    res_src = filter_numbered_rulebase(access_pkg, filter_query="src:2001:db8::1", objects=objects, services=services)
    assert [r.uid for r in res_src.rules] == ["r-v6-host", "r-v6-135"]

    # Qualified dst with IPv6 CIDR matching Net_v6 and Rng_v6
    res_dst = filter_numbered_rulebase(access_pkg, filter_query="dst:2001:db8::/32", objects=objects, services=services)
    assert [r.uid for r in res_dst.rules] == ["r-v6-host", "r-v6-grp"]

    # Expanded IPv6 matches compressed host
    assert (
        rule_matches_filter(
            access_pkg.flat_rules[1],
            _parse_filter_tokens("2001:0db8:0000::1"),
            objects=objects,
            services=services,
        )
        is True
    )

    # Unqualified IPv6 matches dual-stack host inside transitive parent group
    res_unq = filter_numbered_rulebase(access_pkg, filter_query="2001:db8::5", objects=objects, services=services)
    assert [r.uid for r in res_unq.rules] == ["r-v6-grp"]

    # NAT original/translated cells match IPv6 and IPv4 separately
    nat_v6 = filter_numbered_rulebase(nat_pkg, filter_query="dst:2001:db8:1::/48", objects=objects, services=services)
    assert [r.uid for r in nat_v6.rules] == ["nr-64"]
    nat_v4 = filter_numbered_rulebase(nat_pkg, filter_query="src:10.0.0.1", objects=objects, services=services)
    assert [r.uid for r in nat_v4.rules] == ["nr-64"]

    # Strict AF isolation: 10.0.0.1 must NEVER match ::/96 rule r-v6-96, and 2001:db8::1 must NEVER match IPv4 r-v4
    res_af_v4 = filter_numbered_rulebase(access_pkg, filter_query="10.0.0.1", objects=objects, services=services)
    assert [r.uid for r in res_af_v4.rules] == ["r-v4"]


@pytest.mark.spec("SCN-RULE-014-2")
def test_rulebase_filter_icmp_and_icmp6_protocol_and_type_tokens() -> None:
    """SCN-RULE-014-2: Local rulebase filter matches service-icmp and service-icmp6 by protocol and type without cross-matching."""
    access_pkg, _, objects, services = _make_sample_rulebase()

    res_icmp6 = filter_numbered_rulebase(access_pkg, filter_query="svc:icmp6", objects=objects, services=services)
    assert [r.uid for r in res_icmp6.rules] == ["r-v6-host", "r-v6-grp", "r-v6-135"]

    res_icmpv6 = filter_numbered_rulebase(access_pkg, filter_query="svc:icmpv6", objects=objects, services=services)
    assert [r.uid for r in res_icmpv6.rules] == ["r-v6-host", "r-v6-grp", "r-v6-135"]

    res_icmp6_128 = filter_numbered_rulebase(
        access_pkg, filter_query="svc:icmp6/128", objects=objects, services=services
    )
    assert [r.uid for r in res_icmp6_128.rules] == ["r-v6-host", "r-v6-grp"]

    res_icmp_8 = filter_numbered_rulebase(access_pkg, filter_query="svc:icmp/8", objects=objects, services=services)
    assert [r.uid for r in res_icmp_8.rules] == ["r-v4", "r-v6-96"]

    # Ensure svc:icmp NEVER cross-matches service-icmp6 even when service name starts with ICMP6_
    res_icmp_only = filter_numbered_rulebase(access_pkg, filter_query="svc:icmp", objects=objects, services=services)
    assert [r.uid for r in res_icmp_only.rules] == ["r-v4", "r-v6-96"]

    # Unqualified icmp6/128 also resolves via service catalog
    res_unq_icmp6 = filter_numbered_rulebase(access_pkg, filter_query="icmp6/128", objects=objects, services=services)
    assert [r.uid for r in res_unq_icmp6.rules] == ["r-v6-host", "r-v6-grp"]


@pytest.mark.spec("SCN-RULE-016-2")
def test_cpcrud_export_rejects_missing_nat_package_and_skips_or_rejects_placeholder() -> None:
    """SCN-RULE-016-2: rule_to_cpcrud_operation rejects empty NAT package & place-holder rules; filter skips place-holders."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.rulebase import AccessRuleEntry, NatRuleEntry
    from arodonata.rulebase.filter import filter_numbered_rulebase, rule_to_cpcrud_operation
    from arodonata.rulebase.models import NumberedLayerRulebase, NumberedRule

    missing_pkg_nat = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="",
        package_name="",
        uid="nat-missing-pkg",
        position=1,
    )
    with pytest.raises(ValidationError, match="package metadata"):
        rule_to_cpcrud_operation(missing_pkg_nat)

    ph_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Global",
        layer_uid="l-glob",
        layer_name="GlobalNet",
        uid="r-ph",
        rule_type="place-holder",
        name="Global Placeholder",
        position=1,
    )
    with pytest.raises(ValidationError, match="placeholder"):
        rule_to_cpcrud_operation(ph_rule)

    numbered_ph = NumberedRule.from_access_entry(ph_rule, rule_number="1")
    numbered_ok = NumberedRule(
        uid="r-real",
        name="AllowHTTP",
        rule_number="2",
        position=2,
        rulebase_type="access",
        layer_uid="l-glob",
        layer_name="GlobalNet",
        action="Accept",
    )
    rb = NumberedLayerRulebase(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-glob",
        layer_name="GlobalNet",
        rulebase_type="access",
        rules=[numbered_ph, numbered_ok],
        flat_rules=[numbered_ph, numbered_ok],
    )
    filtered = filter_numbered_rulebase(rb, output_format="cpcrud")
    assert len(filtered.raw_items) == 1
    assert filtered.raw_items[0]["uid"] == "r-real"


@pytest.mark.spec("SCN-RULE-017-2")
def test_non_nat_cpcrud_export_requires_non_empty_layer_metadata() -> None:
    """SCN-RULE-017-2 (DA-028): rule_to_cpcrud_operation rejects non-NAT rules with blank/missing layer instead of defaulting to Network."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.rulebase import AccessRuleEntry
    from arodonata.rulebase.filter import rule_to_cpcrud_operation

    blank_layer_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="   ",
        layer_name="",
        uid="r-no-layer",
        name="OrphanAccessRule",
        position=1,
    )
    with pytest.raises(ValidationError, match="layer metadata"):
        rule_to_cpcrud_operation(blank_layer_rule, layer="  ")

    op = rule_to_cpcrud_operation(blank_layer_rule, layer="  DMZ_Layer  ")
    assert op["layer"] == "DMZ_Layer"


@pytest.mark.spec("SCN-RULE-017-3")
def test_nat_uid_filtering_without_catalog_matches_original_and_translated_raw_fields() -> None:
    """SCN-RULE-017-3 (DA-039): _rule_ref_values inspects original-* and translated-* strings & dicts on NAT raw_data."""
    from arodonata.rulebase.filter import _parse_filter_tokens, filter_numbered_rulebase, rule_matches_filter
    from arodonata.rulebase.models import NumberedRule, PackageRulebase

    nat_rule = NumberedRule(
        uid="nat-uid-1",
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Std",
        rulebase_type="nat",
        rule_number="1",
        position=1,
        method="hide",
        raw_data={
            "uid": "nat-uid-1",
            "original-source": {"uid": "uid-orig-src-999", "name": "Net_Internal"},
            "translated-source": "uid-xlate-src-777",
            "original-destination": "Any",
            "translated-destination": [{"uid": "uid-xlate-dst-888", "name": "Host_DMZ"}],
            "original-service": {"uid": "uid-orig-svc-555", "name": "HTTPS"},
            "translated-service": "Original",
        },
    )
    pkg = PackageRulebase(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Std",
        rulebase_type="nat",
        flat_rules=[nat_rule],
    )
    # Without object/service catalogs (objects=[], services=[]), UID tokens must match original-* and translated-*
    for q in ("src:uid-orig-src-999", "src:uid-xlate-src-777", "dst:uid-xlate-dst-888", "svc:uid-orig-svc-555"):
        res = filter_numbered_rulebase(pkg, filter_query=q)
        assert [r.uid for r in res.rules] == ["nat-uid-1"], f"failed for {q}"
        assert rule_matches_filter(nat_rule, _parse_filter_tokens(q)) is True
