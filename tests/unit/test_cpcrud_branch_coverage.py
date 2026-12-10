"""Targeted branch coverage unit tests for CPCRUD helpers, differ, inverse, and state reader."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.core.errors import ValidationError
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import AccessRuleEntry, HttpsRuleEntry, NatRuleEntry, ThreatRuleEntry
from arodonata.core.models.services import CPService
from arodonata.cpcrud._executor_helpers import (
    _extract_published_session_uid,
    _fold_retry_report,
    _select_staged_eviction_key,
)
from arodonata.cpcrud._planner_diff import (
    _apply_groups_overlay_update,
    _apply_object_update_to_model,
    _compute_post_update_members,
)
from arodonata.cpcrud._planner_helpers import (
    _build_prior_object_state,
    _build_prior_rule_state,
    _build_prior_service_state,
    _entity_wire_identity,
    _extract_group_references,
    _extract_parent_group_references,
    _extract_raw_group_names,
    _extract_rule_references,
    _resolve_rulebase_type,
)
from arodonata.cpcrud._planner_rule_steps import _apply_update_to_virtual_rule
from arodonata.cpcrud._state_reader_common import _apply_fetched_entity_overlay, normalize_mask_length
from arodonata.cpcrud._state_reader_constants import _sync_state_matches_stamp, match_deleted_entity_overlay
from arodonata.cpcrud.differ import compute_object_diff, parse_existing_member_entries
from arodonata.cpcrud.inverse import _invert_single_action, build_inverse_template
from arodonata.cpcrud.models import (
    ActionResult,
    ApplyReport,
    DomainStamp,
    FieldChange,
    Outcome,
    Plan,
    PlannedAction,
    StagedSessionInfo,
)
from arodonata.cpcrud.state_reader import HybridStateReader


def test_planner_helpers_references_and_prior_states() -> None:
    """Cover `_planner_helpers` wire selectors, ref extractors, and prior-state builders."""
    planned_host = CPObject(mgmt_name="mds1", domain_name="Corp", uid="planned:host:1", name="h-virt", type="host")
    assert _entity_wire_identity(planned_host) == {"name": "h-virt"}

    with pytest.raises(ValidationError, match="Unsupported CPCRUD rule type"):
        _resolve_rulebase_type({"type": "bogus-rule"})
    assert _resolve_rulebase_type({"type": "https"}) == ("https", "https-rule")
    assert _resolve_rulebase_type({"type": "threat-rule"}) == ("threat", "threat-rule")

    rule_refs = _extract_rule_references(
        {
            "source": "h-single",
            "destination": ["h-list"],
            "service": {"add": ["svc-1"]},
            "original-source": "nat-src",
        }
    )
    assert {"h-single", "h-list", "svc-1", "nat-src"}.issubset(rule_refs)
    assert _extract_group_references({"members": {"add": ["m1"], "remove": ["m2"]}}) == {"m1", "m2"}
    assert _extract_parent_group_references({"groups": ["g1"]}) == {"g1"}
    assert _extract_parent_group_references({"groups": {"add": ["g2"], "remove": ["g3"]}}) == {"g2", "g3"}

    assert _extract_raw_group_names(None) == []
    assert _extract_raw_group_names({"groups": []}) == []
    assert _extract_raw_group_names({"groups": [{"name": "g1"}, {"uid": "u2"}, "g3"]}) == ["g1", "u2", "g3"]

    app_site = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="app-1",
        name="MyApp",
        type="application-site",
        color="blue",
        tags=["t1"],
        primary_category="Custom",
        url_list=["example.com"],
        urls_defined_as_regular_expression=False,
        description="desc",
        nat_settings={"auto-rule": False},
        raw_data={
            "application-signature": "sig-abc",
            "additional-categories": ["CatA"],
            "groups": [{"name": "ParentG"}],
        },
    )
    app_prior = _build_prior_object_state(app_site)
    assert app_prior["application-signature"] == "sig-abc"
    assert app_prior["additional-categories"] == ["CatA"]
    assert app_prior["groups"] == ["ParentG"]
    assert app_prior["nat-settings"] == {"auto-rule": False}

    dns_dom = CPObject(
        mgmt_name="mds1", domain_name="Corp", uid="d-1", name=".example.com", type="dns-domain", is_sub_domain=True
    )
    assert _build_prior_object_state(dns_dom)["is-sub-domain"] is True

    host_v6 = CPObject(
        mgmt_name="mds1", domain_name="Corp", uid="h-v6", name="hv6", type="host", ipv6_address="2001:db8::1"
    )
    assert _build_prior_object_state(host_v6)["ipv6-address"] == "2001:db8::1"

    svc_icmp = CPService(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="s-icmp",
        name="icmp-custom",
        type="service-icmp",
        color="green",
        tags=["tag"],
        port="0",
        protocol="icmp",
        icmp_type=3,
        icmp_code=1,
        session_timeout=60,
        match_for_any=True,
        raw_data={"groups": ["SvcParent"]},
    )
    svc_prior = _build_prior_service_state(svc_icmp)
    assert svc_prior["icmp-type"] == 3 and svc_prior["icmp-code"] == 1 and svc_prior["groups"] == ["SvcParent"]

    svc_grp = CPService(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="sg-1",
        name="sg",
        type="service-group",
        members=["s1"],
    )
    assert _build_prior_service_state(svc_grp)["members"] == ["s1"]

    obj_dict = {"act-1": {"name": "Accept"}, "trk-1": {"name": "Detailed Log"}, "lyr-inline": {"name": "SubLyr"}}
    acc_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l1",
        layer_name="Network",
        uid="r1",
        name="Acc",
        position=0,
        action="act-1",
        inline_layer_uid="lyr-inline",
        raw_data={"track": {"type": "trk-1"}, "install-on": ["gw-1"]},
    )
    acc_prior = _build_prior_rule_state(
        acc_rule, rulebase_type="access", layer="Network", package="Standard", obj_dict=obj_dict
    )
    assert acc_prior["rule_action"] == "Accept"
    assert acc_prior["track"] == {"type": "Detailed Log"}
    assert acc_prior["inline-layer"] == "SubLyr"
    assert acc_prior["package"] == "Standard"

    https_rule = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lh1",
        layer_name="HTTPS",
        uid="rh1",
        name="Https1",
        position=1,
        site_category=["Finance"],
        certificate="RootCA",
        track="trk-1",
    )
    https_prior = _build_prior_rule_state(
        https_rule, rulebase_type="https", layer="HTTPS", package=None, obj_dict=obj_dict
    )
    assert https_prior["site-category"] == ["Finance"] and https_prior["certificate"] == "RootCA"
    assert https_prior["track"] == "Detailed Log"

    threat_rule = ThreatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lt1",
        layer_name="Threat",
        uid="rt1",
        name="Threat1",
        position=1,
        protected_scope=["DMZ"],
    )
    threat_prior = _build_prior_rule_state(threat_rule, rulebase_type="threat", layer="Threat", package=None)
    assert threat_prior["protected-scope"] == ["DMZ"]

    nat_rule = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="p1",
        package_name="Standard",
        uid="rn1",
        name="Nat1",
        position=1,
        install_on=["gw-1"],
    )
    assert _build_prior_rule_state(nat_rule, rulebase_type="nat", layer=None, package="Standard")["install-on"] == [
        "gw-1"
    ]


def test_planner_diff_and_rule_updates_and_object_differ() -> None:
    """Cover `_planner_diff`, `_apply_rule_update_to_model`, `parse_existing_member_entries`, and `compute_object_diff`."""
    # parse_existing_member_entries permutations
    parsed = parse_existing_member_entries(
        ["fallback"],
        {"members": [{"uid": "u1"}, {"name": "n2"}, {}, "s3"]},
    )
    assert parsed == [{"uid": "u1"}, {"name": "n2"}, {"name": "s3"}]
    assert parse_existing_member_entries(["f1"], {"members": []}) == []

    # _compute_post_update_members list & dict modes
    m_list, _ = _compute_post_update_members(
        [], {"members": [{"uid": "u1", "name": "n1"}]}, {}, {"members": ["n1", "", "new_m", "n1"]}
    )
    assert m_list == ["u1", "new_m"]

    m_dict, _ = _compute_post_update_members(
        [],
        {"members": [{"uid": "u1", "name": "n1"}, {"uid": "u2", "name": "n2"}]},
        {"members": FieldChange(field="members", removed_items=["n1"], added_items=["u2", "n3", ""])},
        {"members": {"add": ["n3"], "remove": ["n1"]}},
    )
    assert m_dict == ["u2", "n3"]

    assert _apply_groups_overlay_update({}, {}, {}) is None
    assert _apply_groups_overlay_update({}, {}, {"groups": ["G1"]}) == ["G1"]
    assert _apply_groups_overlay_update({"groups": [{"name": "G1"}]}, {}, {"groups": {"add": ["G2"]}}) == ["G1", "G2"]
    assert _apply_groups_overlay_update({}, {}, {"groups": 123}) is None

    # compute_object_diff across host(ipv6), address-range, dns-domain, application-site
    hv6 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="h6", name="h6", type="host", ipv6_address="2001:db8::1")
    diffs_h6, upd_h6 = compute_object_diff({"new-name": "h6_new", "ipv6-address": "2001:db8::2"}, hv6)
    assert "name" in diffs_h6 and upd_h6["ipv6-address"] == "2001:db8::2"
    hv6_upd = _apply_object_update_to_model(hv6, diffs_h6, upd_h6)
    assert hv6_upd.name == "h6_new" and hv6_upd.ipv6_address == "2001:db8::2"

    rng = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="r1",
        name="rng",
        type="address-range",
        ipv4_address_first="10.0.0.1",
        ipv4_address_last="10.0.0.5",
    )
    diffs_r, upd_r = compute_object_diff({"ipv4-address-first": "10.0.0.2", "ipv4-address-last": "10.0.0.9"}, rng)
    assert set(diffs_r) == {"ipv4-address-first", "ipv4-address-last"}
    assert upd_r["ipv4-address-last"] == "10.0.0.9"

    ddom = CPObject(
        mgmt_name="mds1", domain_name="Corp", uid="d1", name=".ex.com", type="dns-domain", is_sub_domain=False
    )
    diffs_d, upd_d = compute_object_diff({"is-sub-domain": True}, ddom)
    assert "is-sub-domain" in diffs_d and upd_d["is-sub-domain"] is True

    app = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="a1",
        name="App",
        type="application-site",
        primary_category="OldCat",
        url_list=["a.com"],
        urls_defined_as_regular_expression=False,
        description="old",
        raw_data={"application-signature": "sig1", "additional-categories": ["C1"]},
    )
    diffs_a, upd_a = compute_object_diff(
        {
            "primary-category": "NewCat",
            "url-list": ["b.com"],
            "urls-defined-as-regular-expression": True,
            "description": "new",
            "application-signature": "sig2",
            "additional-categories": ["C2"],
        },
        app,
    )
    assert {"primary-category", "url-list", "description", "application-signature", "additional-categories"}.issubset(
        diffs_a
    )
    app_upd = _apply_object_update_to_model(app, diffs_a, upd_a)
    assert app_upd.description == "new" and app_upd.raw_data["application-signature"] == "sig2"

    # _apply_update_to_virtual_rule for NAT, Access, HTTPS, Threat
    nat_r = NatRuleEntry(
        mgmt_name="mds1", domain_name="Corp", package_uid="p1", package_name="Std", uid="nr1", name="Nat"
    )
    nat_upd = _apply_update_to_virtual_rule(
        nat_r,
        {
            "method": "static",
            "original-source": "h1",
            "install-on": ["gw1"],
            "comments": "c",
            "enabled": False,
            "track": "None",
        },
    )
    assert isinstance(nat_upd, NatRuleEntry) and nat_upd.original_source == "h1" and nat_upd.install_on == ["gw1"]

    acc_r = AccessRuleEntry(
        mgmt_name="mds1", domain_name="Corp", layer_uid="l1", layer_name="Net", uid="ar1", name="Acc"
    )
    acc_upd = _apply_update_to_virtual_rule(
        acc_r,
        {"new-name": "Acc2", "action": "Drop", "source-negate": True, "inline-layer": "Sub", "track": {"type": "Log"}},
    )
    assert isinstance(acc_upd, AccessRuleEntry) and acc_upd.source_negate is True and acc_upd.inline_layer_name == "Sub"

    hr = HttpsRuleEntry(mgmt_name="mds1", domain_name="Corp", layer_uid="lh", layer_name="H", uid="hr1", name="H1")
    hr_upd = _apply_update_to_virtual_rule(hr, {"site-category": ["News"], "certificate": "Cert1"})
    assert isinstance(hr_upd, HttpsRuleEntry) and hr_upd.certificate == "Cert1"

    tr = ThreatRuleEntry(mgmt_name="mds1", domain_name="Corp", layer_uid="lt", layer_name="T", uid="tr1", name="T1")
    tr_upd = _apply_update_to_virtual_rule(tr, {"protected-scope": ["DMZ"]})
    assert isinstance(tr_upd, ThreatRuleEntry) and tr_upd.protected_scope == ["DMZ"]


def test_inverse_and_executor_helpers_edge_branches() -> None:
    """Cover `inverse.py` and `_executor_helpers.py` edge branches."""
    # Failed / skipped / unknown type / empty prior state
    act_create = PlannedAction(
        action_id="a1",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="add",
        object_type="host",
        name="h1",
        outcome=Outcome.CREATE,
    )
    assert (
        _invert_single_action(
            act_create,
            ActionResult(
                action_id="a1",
                mgmt_name="mds1",
                operation="add",
                object_type="host",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                success=False,
            ),
            report_supplied=True,
        )
        is None
    )
    assert (
        _invert_single_action(
            act_create,
            ActionResult(
                action_id="a1",
                mgmt_name="mds1",
                operation="add",
                object_type="host",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                success=True,
            ),
            report_supplied=True,
        )
        is None
    )

    act_unk = PlannedAction(
        action_id="a2",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="unknown-type",
        name="x",
        outcome=Outcome.UPDATE,
        prior_state={"name": "x"},
    )
    assert _invert_single_action(act_unk) is None

    act_no_prior = PlannedAction(
        action_id="a3",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="host",
        name="h",
        outcome=Outcome.UPDATE,
    )
    assert _invert_single_action(act_no_prior) is None

    # Entity update + delete restoring empty groups/tags/description/additional-categories + renamed rollback
    act_app_upd = PlannedAction(
        action_id="a4",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="application-site",
        name="AppNew",
        resolved_name="AppNew",
        outcome=Outcome.UPDATE,
        diffs={"description": FieldChange(field="description", old_value=None, new_value="d")},
        payload={"groups": ["g1"], "tags": ["t1"], "additional-categories": ["c1"]},
        prior_state={"uid": "u-app", "name": "AppOld"},
    )
    res_app = _invert_single_action(act_app_upd)
    assert res_app is not None and res_app[1]["new-name"] == "AppOld" and res_app[1]["description"] == ""

    # Delete rule rollback with out-of-range position -> "bottom", named update rollback
    act_rule_del = PlannedAction(
        action_id="a5",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="delete",
        object_type="nat-rule",
        name="NR",
        package="Std",
        outcome=Outcome.DELETE,
        prior_state={"name": "NR", "position": "custom", "method": "hide"},
    )
    act_rule_upd = PlannedAction(
        action_id="a6",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="access-rule",
        name="AROld",
        layer="Network",
        outcome=Outcome.UPDATE,
        payload={"new-name": "ARNew"},
        prior_state={"uid": "ur-1", "name": "AROld", "comments": "prev"},
    )
    inv_tmpl = build_inverse_template(Plan(mgmt_name="mds1", domain_name="Corp", actions=[act_rule_del, act_rule_upd]))
    assert "rules" not in inv_tmpl
    assert inv_tmpl["operations"][0]["new-name"] == "AROld"
    assert inv_tmpl["operations"][1]["position"] == "bottom"

    # _executor_helpers: task-details published uid formats, retry fold, and eviction returns None when all single-owner
    assert (
        _extract_published_session_uid({"tasks": ["bad", {"task-details": ["bad", {"revision": "rev-1"}]}]}) == "rev-1"
    )
    assert _extract_published_session_uid({"tasks": [{"task-details": [{"revision": {"uid": "rev-2"}}]}]}) == "rev-2"
    assert (
        _extract_published_session_uid({"tasks": [{"task-details": [{"publishResponse": {"uid": "rev-3"}}]}]})
        == "rev-3"
    )
    assert _extract_published_session_uid({"tasks": [{"task-details": [{"session-uid": "rev-4"}]}]}) == "rev-4"
    assert _extract_published_session_uid({"tasks": [{"task-details": [{}]}]}) is None

    cum = ApplyReport(
        plan_id="p",
        mgmt_name="mds1",
        domain_name="Corp",
        results=[
            ActionResult(
                action_id="a1",
                mgmt_name="mds1",
                operation="add",
                object_type="host",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                success=False,
            )
        ],
    )
    retry_rep = ApplyReport(
        plan_id="p",
        mgmt_name="mds1",
        domain_name="Corp",
        results=[
            ActionResult(
                action_id="a1",
                mgmt_name="mds1",
                operation="add",
                object_type="host",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                success=True,
            )
        ],
        published_domains=["Corp"],
        stale_domains=["DMZ"],
    )
    _fold_retry_report(cum, retry_rep)
    assert cum.results[0].success is True and cum.published_domains == ["Corp"] and cum.stale_domains == ["DMZ"]

    reg: OrderedDict[tuple[str, str, str], StagedSessionInfo] = OrderedDict()
    reg[("mds1", "Corp", "s1")] = StagedSessionInfo(
        mgmt_name="mds1", server_ip="10.0.0.1", domain_name="Corp", session_uid="s1", owner_key="u1"
    )
    reg[("mds1", "DMZ", "s2")] = StagedSessionInfo(
        mgmt_name="mds1", server_ip="10.0.0.1", domain_name="DMZ", session_uid="s2", owner_key="u2"
    )
    assert _select_staged_eviction_key(reg, "u3") is None


@pytest.mark.asyncio
async def test_state_reader_constants_common_and_dot_domain_fallback() -> None:
    """Cover `_state_reader_constants.py` and `_state_reader_common.py` edge branches."""
    with pytest.raises(ValidationError, match="Invalid IPv4 mask_length4"):
        normalize_mask_length("invalid", strict=True)
    with pytest.raises(ValidationError, match="Invalid IPv4 subnet_mask"):
        normalize_mask_length(None, "255.0.255.0", strict=True)

    # match_deleted_entity_overlay
    assert (
        match_deleted_entity_overlay(
            uid="u1",
            name=None,
            entity_type=None,
            virt_objects={"uid:u1": object()},
            virt_services={},
            del_objects=set(),
            del_services=set(),
            rule_buckets=[],
        )
        is False
    )
    assert (
        match_deleted_entity_overlay(
            uid=None,
            name=None,
            entity_type=None,
            virt_objects={},
            virt_services={},
            del_objects=set(),
            del_services=set(),
            rule_buckets=[],
        )
        is False
    )
    assert (
        match_deleted_entity_overlay(
            uid=None,
            name="h1",
            entity_type=None,
            virt_objects={},
            virt_services={},
            del_objects={"name:host:h1"},
            del_services=set(),
            rule_buckets=[],
        )
        is True
    )
    assert (
        match_deleted_entity_overlay(
            uid=None,
            name="r1",
            entity_type=None,
            virt_objects={},
            virt_services={},
            del_objects=set(),
            del_services=set(),
            rule_buckets=[({"name:r1"}, {})],
        )
        is True
    )

    # _sync_state_matches_stamp branches
    dt = datetime(2026, 11, 28, 12, 0, 0)
    assert _sync_state_matches_stamp(None, None) is False
    st_ok = DomainSyncState(
        mgmt_name="mds1",
        domain_name="Corp",
        scope="objects",
        status="ok",
        last_session_uid="s1",
        last_published_at=dt,
    )
    assert _sync_state_matches_stamp(st_ok, DomainStamp(mgmt_name="mds1", readable=False)) is False
    assert (
        _sync_state_matches_stamp(st_ok, DomainStamp(mgmt_name="mds1", readable=True, last_session_uid="s2")) is False
    )
    assert (
        _sync_state_matches_stamp(
            st_ok, DomainStamp(mgmt_name="mds1", readable=True, last_session_uid=None, last_published_at=dt)
        )
        is False
    )
    assert (
        _sync_state_matches_stamp(
            st_ok,
            DomainStamp(
                mgmt_name="mds1",
                readable=True,
                last_session_uid="s1",
                last_published_at=datetime(2026, 11, 28, 12, 5, 0),
            ),
        )
        is False
    )
    assert (
        _sync_state_matches_stamp(
            st_ok, DomainStamp(mgmt_name="mds1", readable=True, last_session_uid="s1", last_published_at=None)
        )
        is False
    )
    st_no_meta = DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", status="ok")
    assert _sync_state_matches_stamp(st_no_meta, DomainStamp(mgmt_name="mds1", readable=True)) is False

    # _apply_fetched_entity_overlay
    assert _apply_fetched_entity_overlay("host", None, set(), {}) is None
    h = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u1", name="h1", type="host")
    assert _apply_fetched_entity_overlay("host", h, {"uid:u1"}, {}) is None
    h_virt = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u1", name="h1-new", type="host")
    assert _apply_fetched_entity_overlay("host", h, set(), {"uid:u1": h_virt}) is h_virt
    assert _apply_fetched_entity_overlay("host", h, {"name:host:h1"}, {}) is None
    assert _apply_fetched_entity_overlay("host", h, set(), {"name:host:h1": h_virt}) is h_virt

    # HybridStateReader._get_entity_by_name dot-domain fallback (cache fresh and live paths)
    reader = HybridStateReader(
        api=MagicMock(),
        cache=MagicMock(),
        domain_stamps={"mds1:Corp": DomainStamp(mgmt_name="mds1", readable=True, last_session_uid="s1")},
    )
    reader.is_slice_cache_fresh = AsyncMock(return_value=True)  # type: ignore[method-assign]
    dot_dom = CPObject(mgmt_name="mds1", domain_name="Corp", uid="dd-1", name=".corp.local", type="dns-domain")
    res_dot = await reader._get_entity_by_name(
        "mds1",
        "Corp",
        "dns-domain",
        "corp.local",
        valid_types=frozenset({"dns-domain"}),
        invalid_type_label="object",
        scope="objects",
        deleted_store={},
        virtual_store={},
        cache_fetch_by_names=AsyncMock(return_value=[dot_dom]),
        parser=lambda d: CPObject.from_cp_dict("mds1", "Corp", d),
        allow_dot_domain_fallback=True,
    )
    assert res_dot is not None and res_dot.name == ".corp.local"

    # Live path dot-domain fallback
    reader.is_slice_cache_fresh = AsyncMock(return_value=False)  # type: ignore[method-assign]
    api_calls: list[Any] = []

    async def _fake_live(_mgmt: str, _dom: str, _et: str, payload: dict[str, Any], _lbl: str) -> dict[str, Any] | None:
        api_calls.append(payload["name"])
        if payload["name"] == ".corp.local":
            return {"uid": "dd-live", "name": ".corp.local", "type": "dns-domain", "is-sub-domain": True}
        return None

    reader._live_single_lookup = _fake_live  # type: ignore[method-assign]
    res_live = await reader._get_entity_by_name(
        "mds1",
        "Corp",
        "dns-domain",
        "corp.local",
        valid_types=frozenset({"dns-domain"}),
        invalid_type_label="object",
        scope="objects",
        deleted_store={},
        virtual_store={},
        cache_fetch_by_names=AsyncMock(return_value=[]),
        parser=lambda d: CPObject.from_cp_dict("mds1", "Corp", d),
        allow_dot_domain_fallback=True,
    )
    assert api_calls == ["corp.local", ".corp.local"]
    assert res_live is not None and res_live.is_sub_domain is True
