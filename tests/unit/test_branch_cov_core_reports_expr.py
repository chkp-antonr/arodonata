"""Branch coverage uplift tests for core models/context/config, reports, and CPCRUD expressions (Batch A)."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from arodonata.core.config import ArodonataSettings, NamingPrefixes, _split_csv, parse_host_port
from arodonata.core.context import SessionOverlay
from arodonata.core.errors import ChangeReportInputError, ConfigurationError, ValidationError
from arodonata.core.models.domains import parse_domain_entry
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.cpcrud.expressions import (
    _looks_like_app_site_url_or_domain,
    expand_group_expression,
    parse_app_site_expression,
    parse_service_expression,
)
from arodonata.cpcrud.models import FieldChange, Outcome, PlannedAction
from arodonata.reports._collector_diffs import (
    _extract_field_diffs,
    _extract_ref_list,
    _extract_ref_str_or_uid,
    _harvest_uid_names_recursive,
    _is_system_maintenance_object,
)
from arodonata.reports.models import (
    ChangeReport,
    OwnedSession,
    RenderedReportBundle,
    SessionScope,
)
from arodonata.reports.plan_report import (
    _action_to_rule_entry,
    _as_str_list,
    _convert_field_change,
    _merge_action_state,
    _rulebase_type_from_action,
)


def test_parse_domain_entry_all_server_and_global_branches() -> None:
    """Cover `parse_domain_entry` across active/standby servers, string/dict MDS lookup, global fallback, and timestamps."""
    ts = datetime(2026, 11, 28, 12, 0, 0)
    # Active server with dict MDS resolving mds_ip_by_name + standby server
    info1 = parse_domain_entry(
        "mds1",
        {
            "uid": "dom-1",
            "name": "Corp",
            "servers": [
                {"ipv4-address": "10.0.1.1", "active": True, "multi-domain-server": {"name": "mds-node-1"}},
                {"ipv6-address": "2001:db8::2", "active": False, "multi-domain-server-ip": "10.0.0.2"},
                "ignored-non-dict",
            ],
        },
        mds_ip_by_name={"mds-node-1": "10.0.0.1"},
        now_fn=lambda: ts,
    )
    assert info1.active_ip == "10.0.1.1"
    assert info1.active_mds_ip == "10.0.0.1"
    assert info1.standby_ips == ["2001:db8::2"]
    assert info1.updated_at == ts

    # Inactive server list fallback + string mds_obj lookup
    info2 = parse_domain_entry(
        "mds1",
        {
            "name": "Global",
            "servers": [{"ipv4-address": "10.0.2.1", "active": False, "multi-domain-server": "mds-str"}],
        },
        mds_ip_by_name={"mds-str": "10.0.0.9"},
        fallback_uid=True,
    )
    assert info2.is_global is True
    assert info2.uid == "domain:mds1:Global"
    assert info2.active_ip == "10.0.2.1"
    assert info2.active_mds_ip == "10.0.0.9"

    # Global domain without active_ip derives from active-mds-ip; no servers falls back to default_host
    info3 = parse_domain_entry(
        "mds1",
        {"name": "Global", "type": "global-domain", "active-mds-ip": "10.0.0.5"},
    )
    assert info3.active_ip == "10.0.0.5"

    info4 = parse_domain_entry(
        "mds1",
        {
            "name": "FirstDictMds",
            "servers": [{"ipv4-address": "10.0.3.1", "active": False, "multi-domain-server": {"ip": "10.0.0.8"}}],
        },
        default_host="10.0.0.1",
    )
    assert info4.active_mds_ip == "10.0.0.8"

    info5 = parse_domain_entry("mds1", {"name": "EmptySrvs"}, default_host="10.0.0.1")
    assert info5.active_ip == "10.0.0.1" and info5.active_mds_ip == "10.0.0.1"


def test_write_session_overlay_and_config_helpers() -> None:
    """Cover `WriteSessionOverlay` service/object delete/apply branches and `core.config` parsers."""
    ov = SessionOverlay(mgmt_name="mds1", domain_name="Corp")
    h1 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u-h1", name="h1", type="host")
    h2 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u-h2", name="h2", type="host")
    h1_upd = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u-h1", name="h1", type="host", comments="edited")
    h_new_uid = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u-h1-new", name="h1", type="host")

    ov.record_object_upsert(h1)
    ov.record_object_delete(uid="u-h1")
    assert ov.lookup_object_by_uid("u-h1") == (True, None)

    ov.record_object_upsert(h2)
    ov.record_object_delete(name="h2")
    assert ov.lookup_object_by_uid("u-h2") == (True, None)

    ov.record_object_upsert(h1_upd)
    assert ov.lookup_object_by_uid("u-h1") == (True, h1_upd)
    assert ov.lookup_object_by_uid("missing") == (False, None)
    assert ov.apply_to_single_object(h2) is None
    assert ov.apply_to_single_object(h1) == h1_upd
    # Same (type, name) but different uid in overlay -> suppressed by apply_to_single_object
    ov2 = SessionOverlay(mgmt_name="mds1", domain_name="Corp")
    ov2.record_object_upsert(h_new_uid)
    assert ov2.apply_to_single_object(h1) is None

    merged_objs = ov.apply_to_objects([h1, h2], types=["host"])
    assert [o.uid for o in merged_objs] == ["u-h1"]

    s1 = CPService(mgmt_name="mds1", domain_name="Corp", uid="u-s1", name="svc1", type="service-tcp", port="80")
    s2 = CPService(mgmt_name="mds1", domain_name="Corp", uid="u-s2", name="svc2", type="service-udp", port="53")
    s1_dup = CPService(mgmt_name="mds1", domain_name="Corp", uid="u-s1b", name="svc1", type="service-tcp", port="81")

    ov.record_service_upsert(s1)
    ov.record_service_upsert(s1_dup)
    assert "u-s1" not in ov._upserted_services
    ov.record_service_delete(uid="u-s1b")
    ov.record_service_upsert(s2)
    ov.record_service_delete(name="svc2")
    ov.record_service_delete(name="svc-typed", svc_type="service-tcp")
    s3 = CPService(mgmt_name="mds1", domain_name="Corp", uid="u-s3", name="svc3", type="service-tcp", port="443")
    ov.record_service_upsert(s3)
    assert ov.apply_to_services([s1, s2], types=["service-tcp"]) == [s3]
    assert ov.apply_to_services([s2], types=["service-tcp"]) == [s3]

    # _split_csv branches
    assert _split_csv(None) == []
    assert _split_csv("   ") == []
    assert _split_csv('["a", "b"]') == ["a", "b"]
    assert _split_csv("[not-json") == ["[not-json"]
    assert _split_csv(("x", "", "y")) == ["x", "y"]

    # parse_host_port branches
    assert parse_host_port("   ", default_port=8443) == ("", 8443)
    assert parse_host_port("[2001:0db8::1]") == ("2001:db8::1", 443)
    assert parse_host_port("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert parse_host_port("[custom-name]:444") == ("custom-name", 444)
    assert parse_host_port("2001:0db8::2") == ("2001:db8::2", 443)
    assert parse_host_port("mgmt.example.com:8443") == ("mgmt.example.com", 8443)
    for bad_hp in ("[2001:db8::1", "[2001:db8::1]:99999", "[2001:db8::1]bad", "host:99999", "a:b:c"):
        with pytest.raises(ConfigurationError):
            parse_host_port(bad_hp)

    # NamingPrefixes validation & weight alias sync
    s_np_none = ArodonataSettings(cpcrud_naming_prefixes=None)
    assert isinstance(s_np_none.cpcrud_naming_prefixes, NamingPrefixes)
    s_np_json = ArodonataSettings(cpcrud_naming_prefixes=json.dumps({"host": "H_"}))
    assert s_np_json.cpcrud_naming_prefixes.host == "H_"
    with pytest.raises(ConfigurationError):
        ArodonataSettings(cpcrud_naming_prefixes="{bad")
    with pytest.raises(ConfigurationError):
        ArodonataSettings(cpcrud_naming_prefixes="[1, 2]")


def test_reports_models_diffs_and_plan_report_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover `reports.models`, `reports._collector_diffs`, and `reports.plan_report` missed branches."""
    scope_single = SessionScope(
        mgmt_name="mds1",
        domain="Corp",
        session_uids=["su-1"],
        owned_sessions=OwnedSession(sid="sid-1", mgmt_name="mds1", domain="corp"),
    )
    assert scope_single.resolve_owned_session("su-1") is not None

    scope_mismatch = SessionScope(
        mgmt_name="mds1",
        domain="Corp",
        session_uids=["su-1"],
        owned_sessions=OwnedSession(sid="sid-2", mgmt_name="other", domain="Corp", session_uid="su-1"),
    )
    assert scope_mismatch.resolve_owned_session("su-1") is None

    scope_dict = SessionScope(
        mgmt_name="mds1",
        domain="Corp",
        session_uids=["su-1"],
        owned_sessions={"*": OwnedSession(sid="sid-3", mgmt_name="mds1", domain="Corp")},
    )
    assert scope_dict.resolve_owned_session("su-1") is not None

    scope_list = SessionScope(
        mgmt_name="mds1",
        domain="Corp",
        session_uids=["su-1"],
        owned_sessions=[OwnedSession(sid="sid-4", mgmt_name="mds1", domain="DMZ", session_uid="su-1")],
    )
    assert scope_list.resolve_owned_session("su-1") is None

    with pytest.raises(ChangeReportInputError):
        SessionScope(mgmt_name="   ", session_uids=["su-1"])
    with pytest.raises(ChangeReportInputError):
        SessionScope(mgmt_name="mds1", session_uids=["   "])

    rendered = RenderedReportBundle(
        report=ChangeReport(report_id="r-1"),
        html=b"<html></html>",
        markdown="# Report",
        json_text="{}",
    )
    assert rendered["html"] == b"<html></html>"
    assert rendered["md"] == "# Report"
    assert rendered["json"] == "{}"
    assert (
        "html" in rendered
        and "markdown" in rendered
        and "json" in rendered
        and "xml" not in rendered
        and 123 not in rendered
    )  # type: ignore[operator]
    with pytest.raises(KeyError):
        _ = rendered["xml"]

    # _collector_diffs helpers
    known: dict[str, str] = {}
    bare: set[str] = set()
    uid1 = "11111111-1111-1111-1111-111111111111"
    uid2 = "22222222-2222-2222-2222-222222222222"
    assert _extract_ref_str_or_uid(None, known, bare) is None
    assert _extract_ref_str_or_uid({"uid": uid1, "name": "Host1"}, known, bare) == "Host1"
    assert _extract_ref_str_or_uid({"uid": uid1}, known, bare) == "Host1"
    assert _extract_ref_str_or_uid({"uid": uid2}, known, bare) == uid2 and uid2 in bare
    assert _extract_ref_str_or_uid({}, known, bare) is None
    assert _extract_ref_str_or_uid("   ", known, bare) is None
    assert _extract_ref_str_or_uid(uid1, known, bare) == "Host1"
    assert _extract_ref_str_or_uid(77, known, bare) == "77"
    assert _extract_ref_list("literal", known, bare) == ["literal"]

    diffs = _extract_field_diffs(
        {
            "field-changes": [
                "skip-non-dict",
                {"field-name": "members", "old-value": ["a"], "new-value": ["a", "b"], "added-items": ["b"]},
            ]
        },
        known,
        bare,
    )
    assert len(diffs) == 1 and diffs[0].new_value == ["a", "b"]
    _harvest_uid_names_recursive([{"uid": uid2, "name": "Obj2", "nested": {"x": 1}}], known)
    assert known[uid2] == "Obj2"

    assert _is_system_maintenance_object({}, {}, {}, op="deleted") is False
    assert (
        _is_system_maintenance_object(
            {"meta-info": {"last-modifier": "System"}},
            {"name": "bg", "type": "CpmiCore"},
            {},
            op="modified",
            session_user_name="admin",
        )
        is True
    )

    # plan_report helpers
    fc_delta = _convert_field_change(
        FieldChange(field="members", old_value=["a"], new_value={"add": ["b"], "remove": ["a"]})
    )
    assert fc_delta.new_value == ["b"]
    fc_list = _convert_field_change(FieldChange(field="tags", old_value=["t1"], new_value=["t2"]))
    assert fc_list.added_items == ["t2"] and fc_list.removed_items == ["t1"]

    assert _as_str_list(None) == []
    assert _as_str_list({"add": ["x"]}) == ["x"]
    assert _as_str_list({"remove": ["y"]}) == []
    assert _as_str_list("single") == ["single"]

    for rtype, exp in [
        ("nat-rule", "nat"),
        ("https-rule", "https"),
        ("threat-rule", "threat"),
        ("access-rule", "access"),
    ]:
        act = PlannedAction(
            action_id="a", mgmt_name="m", operation="add", object_type=rtype, name="r", outcome=Outcome.CREATE
        )
        assert _rulebase_type_from_action(act) == exp

    act_rule = PlannedAction(
        action_id="ar-1",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="access-rule",
        name="Allow",
        layer="Network",
        outcome=Outcome.UPDATE,
        prior_state={"rule_action": "Accept", "source": ["Any"], "position": 2},
        desired_spec={"action": "set", "source": {"add": ["h1"], "remove": ["Any"]}, "rule_number": "2"},
    )
    entry = _action_to_rule_entry(
        act_rule, [_convert_field_change(FieldChange(field="source", old_value=["Any"], new_value=["h1"]))]
    )
    assert entry.action == "Accept" and entry.rule_number == "2" and entry.source == ["h1"]
    assert _merge_action_state(act_rule, {})["source"] == ["h1"]


def test_cpcrud_expressions_error_and_nested_branches() -> None:
    """Cover error validation and nested expression edge cases in `cpcrud.expressions`."""
    for bad_app in (
        123,
        "   ",
        "InvalidNoParens",
        "Bad Name(a.com)",
        "EmptyArgs()",
        "Mix(*a.com, b.com)",
        "BadUrl(a b.com)",
        "EmptyItem(a.com, )",
    ):
        with pytest.raises(ValidationError):
            parse_app_site_expression(bad_app)  # type: ignore[arg-type]

    app_plain = parse_app_site_expression("CustomSite(example.com, example.org)")
    assert app_plain["urls-defined-as-regular-expression"] is False

    for bad_svc in (123, "   ", "tcp/99999", "tcp/90-80", "tcp/abc", "ICMP_bad", "icmp/999", "icmp/8/999", "unknown"):
        with pytest.raises(ValidationError):
            parse_service_expression(bad_svc)  # type: ignore[arg-type]

    assert parse_service_expression("443/tcp")["type"] == "service-tcp"
    assert parse_service_expression("53/udp")["type"] == "service-udp"
    assert parse_service_expression("UDP_53")["type"] == "service-udp"

    assert _looks_like_app_site_url_or_domain("Host_1.1.1.1", NamingPrefixes()) is False
    assert _looks_like_app_site_url_or_domain("https://example.com", NamingPrefixes()) is True

    objs, grp = expand_group_expression("OuterGrp(NestedSite(*.foo.com, *.bar.com), NestedGrp(10.0.0.1), RawExisting)")
    assert "RawExisting" in grp["members"] and any(o["type"] == "application-site" for o in objs)

    for bad_grp in (
        123,
        "NoParens",
        "Bad Name(10.0.0.1)",
        "Empty()",
        "Unbal((10.0.0.1)",
        "Unbal2(10.0.0.1))",
        "EmptyMem(10.0.0.1, )",
        "BadInner(foo(bar)",
    ):
        with pytest.raises(ValidationError):
            expand_group_expression(bad_grp)  # type: ignore[arg-type]
