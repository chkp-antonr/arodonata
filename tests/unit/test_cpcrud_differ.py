"""Unit tests for incremental list-cell diffs and safety guards (`src/arodonata/cpcrud/differ.py`)."""

from __future__ import annotations

import asyncio

import pytest

from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    ThreatRuleEntry,
)
from arodonata.cpcrud.differ import DiffSafetyError, compute_object_diff, compute_rule_diff
from arodonata.cpcrud.rule_identity import NAT_ANY_OBJECT_UID


@pytest.mark.spec("SCN-CPCRUD-007-1", "SCN-CPCRUD-007-2")
def test_compute_object_diff_application_site_incremental_url_list_and_empty_guard() -> None:
    """`application-site.url-list` computes merged post-delta payloads and blocks empty removal without signature."""
    site = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "site-1",
            "name": "Site__chinacloudapi.cn",
            "type": "application-site",
            "primary-category": "Custom_Application_Site",
            "url-list": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"],
            "urls-defined-as-regular-expression": True,
        },
    )

    diffs, payload = compute_object_diff(
        {
            "type": "application-site",
            "name": "Site__chinacloudapi.cn",
            "url-list": {"add": [r"\.partner\.cn"], "remove": [r"\/chinacloudapi\.cn"]},
        },
        site,
    )
    assert payload == {"url-list": [r"\.chinacloudapi\.cn", r"\.partner\.cn"]}
    assert diffs["url-list"].old_value == [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"]
    assert diffs["url-list"].new_value == [r"\.chinacloudapi\.cn", r"\.partner\.cn"]
    assert diffs["url-list"].added_items == [r"\.partner\.cn"]
    assert diffs["url-list"].removed_items == [r"\/chinacloudapi\.cn"]

    # Idempotent add (already present) and remove (not present) -> empty diff
    idem_diffs, idem_payload = compute_object_diff(
        {
            "type": "application-site",
            "name": "Site__chinacloudapi.cn",
            "url-list": {"add": [r"\/chinacloudapi\.cn"], "remove": ["nonexistent.example"]},
        },
        site,
    )
    assert idem_diffs == {}
    assert idem_payload == {}

    # Removing every remaining URL without application-signature fails closed
    with pytest.raises(DiffSafetyError, match="empty url-list"):
        compute_object_diff(
            {
                "type": "application-site",
                "name": "Site__chinacloudapi.cn",
                "url-list": {"remove": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"]},
            },
            site,
        )

    # Emptying url-list is permitted when application-signature is supplied
    sig_diffs, sig_payload = compute_object_diff(
        {
            "type": "application-site",
            "name": "Site__chinacloudapi.cn",
            "url-list": {"remove": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"]},
            "application-signature": "http-header:X-Partner",
        },
        site,
    )
    assert sig_payload["url-list"] == []
    assert sig_payload["application-signature"] == "http-header:X-Partner"
    assert sig_diffs["url-list"].removed_items == [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"]


def test_compute_rule_diff_incremental_cells_and_name_resolutions() -> None:
    """Rule list cells support `{add, remove}` across Access, HTTPS, Threat, and NAT rules with `name_resolutions`."""
    access_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-1",
        name="Allow App",
        position=1,
        source=["Host_10.0.0.5"],
        destination=["Net_10.2.0.0_16"],
        service=["TCP_80"],
        install_on=["fw-1"],
        raw_data={
            "source": ["uid-h5"],
            "destination": ["uid-net2"],
            "service": ["uid-tcp80"],
            "install-on": ["uid-fw1"],
        },
    )
    obj_dict = {
        "uid-h5": {"name": "Host_10.0.0.5"},
        "uid-net2": {"name": "Net_10.2.0.0_16"},
        "uid-tcp80": {"name": "TCP_80"},
        "uid-fw1": {"name": "fw-1"},
    }

    diffs, payload = compute_rule_diff(
        {
            "source": {"add": ["Requested_New_Host"], "remove": ["Host_10.0.0.5"]},
            "service": {"add": ["TCP_8443"]},
            "install-on": {"add": ["fw-2"]},
        },
        access_rule,
        rulebase_type="access",
        obj_dict=obj_dict,
        name_resolutions={"Requested_New_Host": "Host_10.1.1.1"},
    )

    assert payload == {
        "source": {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]},
        "service": {"add": ["TCP_8443"]},
        "install-on": {"add": ["fw-2"]},
    }
    assert diffs["source"].old_value == ["Host_10.0.0.5"]
    assert diffs["source"].new_value == {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}
    assert diffs["source"].added_items == ["Host_10.1.1.1"]
    assert diffs["source"].removed_items == ["Host_10.0.0.5"]
    assert diffs["service"].added_items == ["TCP_8443"]
    assert diffs["install-on"].added_items == ["fw-2"]

    # Idempotent delta yields no diff
    idem_diffs, idem_payload = compute_rule_diff(
        {
            "source": {"add": ["Host_10.0.0.5"], "remove": ["Missing_Obj"]},
        },
        access_rule,
        rulebase_type="access",
        obj_dict=obj_dict,
    )
    assert idem_diffs == {}
    assert idem_payload == {}

    # HTTPS site-category and Threat protected-scope
    https_rule = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-h",
        layer_name="HTTPS",
        uid="hr-1",
        name="Inspect",
        position=1,
        site_category=["Social Networking"],
    )
    h_diffs, h_payload = compute_rule_diff(
        {"site-category": {"add": ["Finance"], "remove": ["Social Networking"]}},
        https_rule,
        rulebase_type="https",
    )
    assert h_payload == {"site-category": {"add": ["Finance"], "remove": ["Social Networking"]}}
    assert h_diffs["site-category"].added_items == ["Finance"]
    assert h_diffs["site-category"].removed_items == ["Social Networking"]

    threat_rule = ThreatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-t",
        layer_name="Threat",
        uid="tr-1",
        name="Protect",
        position=1,
        protected_scope=["Net_10.3.0.0_16"],
    )
    t_diffs, t_payload = compute_rule_diff(
        {"protected_scope": {"add": ["Net_10.4.0.0_16"]}},
        threat_rule,
        rulebase_type="threat",
    )
    assert t_payload == {"protected-scope": {"add": ["Net_10.4.0.0_16"]}}
    assert t_diffs["protected-scope"].added_items == ["Net_10.4.0.0_16"]

    nat_rule = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        uid="nr-1",
        position=1,
        install_on=["gw-1"],
    )
    n_diffs, n_payload = compute_rule_diff(
        {"install_on": {"add": ["gw-2"]}},
        nat_rule,
        rulebase_type="nat",
    )
    assert n_payload == {"install-on": {"add": ["gw-2"]}}
    assert n_diffs["install-on"].added_items == ["gw-2"]


@pytest.mark.spec("SCN-CPCRUD-009-2", "SCN-CPCRUD-009-3", "SCN-CPCRUD-009-4")
def test_compute_rule_diff_anti_any_widening_and_any_collision_guards() -> None:
    """Removing every item raises `DiffSafetyError`; adding to `"Any"` requires explicit `"remove": ["Any"]`."""
    rule_with_specifics = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-spec",
        name="Specific",
        position=1,
        source=["Host_10.1.1.1"],
        destination=["Any"],
        service=["TCP_443"],
        raw_data={"destination": [NAT_ANY_OBJECT_UID]},
    )

    # 1. Emptying source via remove -> DiffSafetyError
    with pytest.raises(DiffSafetyError, match="widens to 'Any'"):
        compute_rule_diff(
            {"source": {"remove": ["Host_10.1.1.1"]}},
            rule_with_specifics,
            rulebase_type="access",
        )

    # 2. Adding to destination when it is "Any" without removing "Any" -> DiffSafetyError
    with pytest.raises(DiffSafetyError, match="include 'Any' in 'remove'"):
        compute_rule_diff(
            {"destination": {"add": ["Net_10.2.0.0_16"]}},
            rule_with_specifics,
            rulebase_type="access",
        )

    # Explicitly removing "Any" while adding a specific object succeeds cleanly (stripping "Any" on wire)
    diffs, payload = compute_rule_diff(
        {"destination": {"add": ["Net_10.2.0.0_16"], "remove": ["Any"]}},
        rule_with_specifics,
        rulebase_type="access",
    )
    assert payload == {"destination": {"add": ["Net_10.2.0.0_16"]}}
    assert diffs["destination"].added_items == ["Net_10.2.0.0_16"]
    assert diffs["destination"].removed_items == ["Any"]

    # Adding "Any" via incremental delta is rejected
    with pytest.raises(DiffSafetyError, match="Cannot include 'Any' in incremental 'add'"):
        compute_rule_diff(
            {"source": {"add": ["Any"]}},
            rule_with_specifics,
            rulebase_type="access",
        )

    # 4. Anti-Any-widening also applies to Threat protected-scope and HTTPS site-category
    with pytest.raises(DiffSafetyError, match="widens to 'Any'"):
        compute_rule_diff(
            {"protected-scope": {"remove": ["Net_Scope"]}},
            ThreatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="lyr-t",
                layer_name="Threat",
                uid="tr-1",
                position=1,
                protected_scope=["Net_Scope"],
            ),
            rulebase_type="threat",
        )
    with pytest.raises(DiffSafetyError, match="widens to 'Any'"):
        compute_rule_diff(
            {"site-category": {"remove": ["Social Networking"]}},
            HttpsRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="lyr-h",
                layer_name="HTTPS",
                uid="hr-1",
                position=1,
                site_category=["Social Networking"],
            ),
            rulebase_type="https",
        )


def test_compute_url_list_case_folding_and_mixed_uid_group_members() -> None:
    """Non-regex `url-list` matches case-insensitively and mixed UID/name `group.members` preserves kept names."""
    static_site = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "site-static-1",
            "name": "Site_Static",
            "type": "application-site",
            "primary-category": "Custom_Application_Site",
            "url-list": ["HTTPS://Partner.Example.com", "https://keep.example.com"],
            "urls-defined-as-regular-expression": False,
        },
    )
    idem_diffs, idem_payload = compute_object_diff(
        {
            "type": "application-site",
            "name": "Site_Static",
            "url-list": ["https://partner.example.com", "https://keep.example.com"],
        },
        static_site,
    )
    assert idem_diffs == {}
    assert idem_payload == {}

    rem_diffs, rem_payload = compute_object_diff(
        {"type": "application-site", "name": "Site_Static", "url-list": {"remove": ["https://partner.example.com"]}},
        static_site,
    )
    assert rem_payload == {"url-list": ["https://keep.example.com"]}
    assert rem_diffs["url-list"].removed_items == ["HTTPS://Partner.Example.com"]

    grp = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "grp-mixed",
            "name": "grpMixed",
            "type": "group",
            "members": [
                {"uid": "u-host-1", "name": "Host_1"},
                {"uid": "u-host-2", "name": "Host_2"},
            ],
        },
    )
    grp_diffs, _ = compute_object_diff(
        {"type": "group", "name": "grpMixed", "members": ["u-host-1", "Host_3"]},
        grp,
    )
    assert grp_diffs["members"].added_items == ["Host_3"]
    assert grp_diffs["members"].removed_items == ["Host_2"]


@pytest.mark.spec("SCN-CPCRUD-014-1")
def test_track_wire_encoding_and_subfield_diffs() -> None:
    """SCN-CPCRUD-014-1: Access rules encode track as object with sub-fields; HTTPS/Threat encode as string."""
    from arodonata.core.models.rulebase import AccessRuleEntry, NatRuleEntry
    from arodonata.cpcrud._planner_helpers import _build_add_rule_payload, _build_prior_rule_state

    # 1. Access rule add payload coerces string track -> {"type": "Log"} while HTTPS/Threat coerce dict -> "Log"
    acc_add = _build_add_rule_payload(
        rb_type="access",
        spec={"layer": "Network", "source": ["Any"], "destination": ["Any"], "service": ["Any"], "track": "Log"},
        layer="Network",
        package="Standard",
        position="top",
    )
    assert acc_add["track"] == {"type": "Log"}

    https_add = _build_add_rule_payload(
        rb_type="https",
        spec={
            "layer": "HTTPS",
            "source": ["Any"],
            "destination": ["Any"],
            "service": ["Any"],
            "track": {"type": "Log"},
        },
        layer="HTTPS",
        package="Standard",
        position="top",
    )
    assert https_add["track"] == "Log"

    threat_add = _build_add_rule_payload(
        rb_type="threat",
        spec={"layer": "Threat", "track": {"type": "Detailed Log"}},
        layer="Threat",
        package="Standard",
        position="top",
    )
    assert threat_add["track"] == "Detailed Log"

    # 2. Access rule TrackSettingsForRequest sub-field diff (accounting=True) and prior_state preservation
    existing_acc = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-1",
        position=1,
        track="Log",
        raw_data={"track": {"type": {"name": "Log"}, "accounting": False, "per-session": False}},
    )
    acc_diffs, acc_upd = compute_rule_diff(
        {"track": {"type": "Log", "accounting": True}},
        existing_acc,
        rulebase_type="access",
    )
    assert "track" in acc_diffs
    assert acc_upd["track"] == {"type": "Log", "accounting": True}

    prior = _build_prior_rule_state(existing_acc, rulebase_type="access", layer="Network", package="Standard")
    assert isinstance(prior["track"], dict)
    assert prior["track"]["accounting"] is False

    # 3. HTTPS rule track diff emits plain string wire value
    existing_https = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-h",
        layer_name="HTTPS",
        uid="hr-1",
        position=1,
        track="None",
    )
    https_diffs, https_upd = compute_rule_diff(
        {"track": {"type": "Log"}},
        existing_https,
        rulebase_type="https",
    )
    assert "track" in https_diffs
    assert https_upd["track"] == "Log"

    # 4. NAT diff and existing_nat_traffic_tuple honor raw_data['_resolved_objects'] (DA-056)
    from arodonata.cpcrud.rule_identity import existing_nat_traffic_tuple

    nat_rule = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        uid="nr-1",
        position=1,
        method="hide",
        original_source="uid-host-1",
        raw_data={
            "method": "hide",
            "original-source": "uid-host-1",
            "_resolved_objects": {"uid-host-1": {"uid": "uid-host-1", "name": "Host_A"}},
        },
    )
    nat_diffs, _ = compute_rule_diff({"original-source": "Host_A"}, nat_rule, rulebase_type="nat")
    assert nat_diffs == {}
    assert existing_nat_traffic_tuple(nat_rule)[0] == "Host_A"


@pytest.mark.spec("SCN-CPCRUD-014-2")
def test_fail_closed_rule_defaults_match_across_add_and_identity() -> None:
    """SCN-CPCRUD-014-2: Omitted rule actions default fail-closed per rulebase type identically in add and matching."""
    from arodonata.cpcrud._planner_helpers import _build_add_rule_payload
    from arodonata.cpcrud.rule_identity import desired_access_traffic_tuple

    for rb_type, expected in (("access", "Drop"), ("https", "Inspect"), ("threat", "Optimized")):
        spec = {"action": "present", "source": ["Any"], "destination": ["Any"], "service": ["Any"]}
        add_payload = _build_add_rule_payload(
            rb_type=rb_type,  # type: ignore[arg-type]
            spec=spec,
            layer="L1",
            package="P1",
            position="top",
        )
        assert add_payload["action"] == expected
        assert desired_access_traffic_tuple(spec, rulebase_type=rb_type)[3] == expected


def test_groups_diff_and_blank_rule_item_safety() -> None:
    """DA-024/DA-026: Diff `groups` on host/service updates, reject blank rule items, preserve unset rule cols."""
    from arodonata.core.models.services import CPService
    from arodonata.cpcrud.differ import (
        DiffSafetyError,
        compute_object_diff,
        compute_rule_diff,
        compute_service_diff,
    )

    host = CPObject(
        id="mds1:Corp:h1",
        object_id="mds1:Corp:h1",
        uid="h1",
        name="H1",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
        ipv4_address="10.0.0.1",
        raw_data={"groups": [{"uid": "g1", "name": "OldGroup"}]},
    )
    h_diffs, h_payload = compute_object_diff({"groups": ["NewGroup"]}, host)
    assert "groups" in h_diffs
    assert h_payload["groups"] == ["NewGroup"]

    svc = CPService(
        id="mds1:Corp:s1",
        service_id="mds1:Corp:s1",
        uid="s1",
        name="S1",
        type="service-tcp",
        mgmt_name="mds1",
        domain_name="Corp",
        port="80",
        raw_data={"groups": [{"uid": "sg1", "name": "OldSvcGroup"}]},
    )
    s_diffs, s_payload = compute_service_diff({"groups": ["NewSvcGroup"]}, svc)
    assert "groups" in s_diffs
    assert s_payload["groups"] == ["NewSvcGroup"]

    rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_name="Standard",
        package_uid="p1",
        layer_name="Network",
        layer_uid="l1",
        uid="r1",
        rule_number="1",
        name="R1",
        action="Accept",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
        install_on=[],
    )
    with pytest.raises(DiffSafetyError):
        compute_rule_diff({"source": ["  ", "H1"]}, rule, rulebase_type="access")
    with pytest.raises(DiffSafetyError):
        compute_rule_diff({"source": {"add": [""]}}, rule, rulebase_type="access")

    r_diffs, _ = compute_rule_diff({"install-on": ["Policy Targets"]}, rule, rulebase_type="access")
    assert "install-on" in r_diffs


@pytest.mark.spec("SCN-CPCRUD-018-1")
def test_differ_preserves_zero_protocol_and_dereferences_access_inline_layer() -> None:
    """DA-045 & DA-047: Differentiate service-other ip_protocol=0 cleanly and dereference AccessRuleEntry inline-layer UID/dict."""
    from arodonata.core.models.rulebase import AccessRuleEntry
    from arodonata.core.models.services import CPService
    from arodonata.cpcrud.differ import compute_rule_diff, compute_service_diff

    svc = CPService.from_cp_dict(
        "mds1",
        "Corp",
        {"uid": "s-hop", "name": "hopopt", "type": "service-other", "ip-protocol": 0},
    )
    assert svc.protocol == "0"
    diffs_same, _ = compute_service_diff({"type": "service-other", "name": "hopopt", "ip_protocol": 0}, svc)
    assert diffs_same == {}

    diffs_zero, payload_zero = compute_service_diff(
        {"type": "service-other", "name": "hopopt-update", "ip_protocol": 0},
        CPService(
            mgmt_name="mds1", domain_name="Corp", uid="s2", name="hopopt-update", type="service-other", protocol="6"
        ),
    )
    assert "protocol" in diffs_zero
    assert payload_zero["ip-protocol"] == 0

    rule_uid_inline = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-1",
        layer_name="Network",
        uid="r-inline",
        name="Inline rule",
        inline_layer_uid="il-uid-1",
        raw_data={"inline-layer": {"uid": "il-uid-1", "name": "SubPolicy"}},
    )
    diffs_inline, _ = compute_rule_diff(
        {"type": "access-rule", "name": "Inline rule", "inline_layer": "SubPolicy"},
        rule_uid_inline,
        rulebase_type="access",
        obj_dict={"il-uid-1": {"uid": "il-uid-1", "name": "SubPolicy"}},
    )
    assert diffs_inline == {}

    diffs_clear, payload_clear = compute_rule_diff(
        {"type": "access-rule", "name": "Inline rule", "inline_layer": ""},
        rule_uid_inline,
        rulebase_type="access",
        obj_dict={"il-uid-1": {"uid": "il-uid-1", "name": "SubPolicy"}},
    )
    assert "inline-layer" in diffs_clear
    assert payload_clear["inline-layer"] == ""


@pytest.mark.spec("SCN-CPCRUD-024-1")
def test_compute_object_diff_dns_domain_none_is_sub_domain_produces_no_spurious_diff() -> None:
    """`dns-domain` with `existing.is_sub_domain is None` emits no false `is-sub-domain` diff."""
    existing_none = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="dd-none",
        name=".baidu.com",
        type="dns-domain",
        is_sub_domain=None,
    )
    diffs_none_t, payload_none_t = compute_object_diff(
        {"type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
        existing_none,
    )
    assert diffs_none_t == {}
    assert payload_none_t == {}

    diffs_none_f, payload_none_f = compute_object_diff(
        {"type": "dns-domain", "name": ".baidu.com", "is-sub-domain": False},
        existing_none,
    )
    assert diffs_none_f == {}
    assert payload_none_f == {}

    # Explicit boolean False -> True still produces an accurate diff
    existing_false = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="dd-false",
        name=".baidu.com",
        type="dns-domain",
        is_sub_domain=False,
    )
    diffs_false, payload_false = compute_object_diff(
        {"type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
        existing_false,
    )
    assert "is-sub-domain" in diffs_false
    assert diffs_false["is-sub-domain"].old_value is False
    assert diffs_false["is-sub-domain"].new_value is True
    assert payload_false == {"is-sub-domain": True}

    # Raw-data boolean fallback is respected when model field is None
    existing_raw_false = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="dd-raw",
        name=".baidu.com",
        type="dns-domain",
        is_sub_domain=None,
        raw_data={"is-sub-domain": False},
    )
    diffs_raw, payload_raw = compute_object_diff(
        {"type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
        existing_raw_false,
    )
    assert "is-sub-domain" in diffs_raw
    assert payload_raw == {"is-sub-domain": True}


@pytest.mark.spec("SCN-CPCRUD-027-1", "SCN-CPCRUD-027-2")
def test_compute_object_diff_ipv6_rfc5952_and_generic_routing() -> None:
    """SCN-CPCRUD-027-1 & SCN-CPCRUD-027-2: Differ handles IPv6/dual-stack networks/ranges, generic fields, and RFC-5952 normalization."""
    from arodonata.core.errors import ValidationError

    host6 = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="h6-1",
        name="Host6",
        type="host",
        ipv6_address="2001:db8::1",
    )
    # Expanded lowercase/uppercase notation matches stored RFC-5952 compressed form with zero diff
    diffs_h6_same, payload_h6_same = compute_object_diff(
        {"type": "host", "name": "Host6", "ip-address": "2001:0DB8:0000:0000:0000:0000:0000:0001"},
        host6,
    )
    assert diffs_h6_same == {}
    assert payload_h6_same == {}

    net6 = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="n6-1",
        name="Net6",
        type="network",
        subnet6="2001:db8::",
        mask_length6=32,
    )
    diffs_n6_same, payload_n6_same = compute_object_diff(
        {"type": "network", "name": "Net6", "subnet": "2001:0DB8::", "mask-length": 32},
        net6,
    )
    assert diffs_n6_same == {}
    assert payload_n6_same == {}

    diffs_n6_chg, payload_n6_chg = compute_object_diff(
        {"type": "network", "name": "Net6", "subnet6": "2001:0DB8:1::", "mask-length6": 64},
        net6,
    )
    assert set(diffs_n6_chg.keys()) == {"subnet6", "mask-length6"}
    assert payload_n6_chg == {"subnet6": "2001:db8:1::", "mask-length6": 64}

    with pytest.raises(ValidationError, match="mask_length6"):
        compute_object_diff({"type": "network", "name": "Net6", "subnet6": "2001:db8::", "mask-length6": 129}, net6)

    rng6 = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="r6-1",
        name="Range6",
        type="address-range",
        ipv6_address_first="2001:db8::1",
        ipv6_address_last="2001:db8::ff",
    )
    diffs_r6_same, payload_r6_same = compute_object_diff(
        {
            "type": "address-range",
            "name": "Range6",
            "ip-address-first": "2001:0DB8::1",
            "ip-address-last": "2001:0db8::00ff",
        },
        rng6,
    )
    assert diffs_r6_same == {}
    assert payload_r6_same == {}

    diffs_r6_chg, payload_r6_chg = compute_object_diff(
        {"type": "address-range", "name": "Range6", "ipv6-address-last": "2001:0db8::01ff"},
        rng6,
    )
    assert set(diffs_r6_chg.keys()) == {"ipv6-address-last"}
    assert payload_r6_chg == {"ipv6-address-last": "2001:db8::1ff"}


@pytest.mark.spec("SCN-CPCRUD-034-4")
def test_compute_object_diff_url_list_rejects_contradictory_and_blank_entries() -> None:
    """SCN-CPCRUD-034-4 (DA-022): Contradictory or blank `url-list` deltas fail closed in the differ."""
    site = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "site-blank",
            "name": "Site_Blank",
            "type": "application-site",
            "url-list": ["keep.example.com"],
            "urls-defined-as-regular-expression": False,
        },
    )

    with pytest.raises(DiffSafetyError, match="both 'add' and 'remove'"):
        compute_object_diff(
            {
                "type": "application-site",
                "name": "Site_Blank",
                "url-list": {"add": ["dup.example"], "remove": ["dup.example"]},
            },
            site,
        )

    with pytest.raises(DiffSafetyError, match="blank entry"):
        compute_object_diff(
            {"type": "application-site", "name": "Site_Blank", "url-list": {"add": ["  "]}},
            site,
        )

    with pytest.raises(DiffSafetyError, match="blank entry"):
        compute_object_diff(
            {"type": "application-site", "name": "Site_Blank", "url-list": {"remove": ["new.example", ""]}},
            site,
        )

    with pytest.raises(DiffSafetyError, match="blank entry"):
        compute_object_diff(
            {"type": "application-site", "name": "Site_Blank", "url-list": ["keep.example.com", " "]},
            site,
        )


@pytest.mark.spec("SCN-CPCRUD-034-4")
def test_bool_port_and_protocol_rejected_across_differ_planner_and_payload_builder() -> None:
    """SCN-CPCRUD-034-4 (DA-022): `port=True` / `ip-protocol=True` raise `ValidationError` even with schema validation off."""
    from unittest.mock import AsyncMock

    from arodonata.core.errors import ValidationError
    from arodonata.core.models.services import CPService
    from arodonata.cpcrud._planner_entity_steps import plan_service_step
    from arodonata.cpcrud._planner_helpers import _build_add_service_payload
    from arodonata.cpcrud.differ import compute_service_diff
    from arodonata.cpcrud.models import ConflictPolicy, NamingPrefixes

    existing = CPService.from_cp_dict(
        "mds1", "Corp", {"uid": "s-80", "name": "TCP_80", "type": "service-tcp", "port": "80", "protocol": "6"}
    )
    with pytest.raises(ValidationError, match="must not be a bool"):
        compute_service_diff({"type": "service-tcp", "name": "TCP_80", "port": True}, existing)
    with pytest.raises(ValidationError, match="must not be a bool"):
        compute_service_diff({"type": "service-tcp", "name": "TCP_80", "protocol": True}, existing)

    with pytest.raises(ValidationError, match="must not be a bool"):
        _build_add_service_payload("service-tcp", "TCP_True", {"port": True, "protocol": 6})
    with pytest.raises(ValidationError, match="must not be a bool"):
        _build_add_service_payload("service-other", "Other_X", {"ip-protocol": True})

    with pytest.raises(ValidationError, match="must not be a bool"):
        asyncio.run(
            plan_service_step(
                action_id="svc-bool",
                mgmt_name="mds1",
                domain_name="Corp",
                spec={"type": "service-tcp", "name": "TCP_True", "port": True},
                policy=ConflictPolicy(),
                prefixes=NamingPrefixes(),
                reader=None,  # type: ignore[arg-type]
                res_map={},
                collect_known_sids=AsyncMock(return_value=[]),
            )
        )
