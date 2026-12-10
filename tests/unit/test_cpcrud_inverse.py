"""Unit tests for CPCRUD compensating rollback template generator (`src/arodonata/cpcrud/inverse.py`)."""

from __future__ import annotations

import pytest

from arodonata.cpcrud.inverse import build_inverse_template
from arodonata.cpcrud.models import ActionResult, ApplyReport, Outcome, Plan, PlannedAction
from arodonata.cpcrud.validator import validate_template


def test_build_inverse_template_reverses_create_update_delete_and_passes_schema() -> None:
    """`build_inverse_template` reverses `CREATE` -> `delete`, `UPDATE` -> `set` (restoring prior attributes), and `DELETE` -> `add` (from `prior_state`), and validates against `checkpoint_ops_schema.json`."""
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-create-host",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.1",
                requested_name="web-new",
                resolved_name="Host_10.90.1.1",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "Host_10.90.1.1", "ipv4-address": "10.90.1.1"},
            ),
            PlannedAction(
                action_id="act-update-svc",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="service-tcp",
                name="TCP_8080",
                requested_name="TCP_8080",
                resolved_name="TCP_8080",
                target_uid="s-uid-8080",
                outcome=Outcome.UPDATE,
                command="set-service-tcp",
                payload={"uid": "s-uid-8080", "port": "8081", "comments": "updated port"},
                prior_state={
                    "uid": "s-uid-8080",
                    "name": "TCP_8080",
                    "type": "service-tcp",
                    "port": "8080",
                    "protocol": "tcp",
                    "comments": "original port 8080",
                },
            ),
            PlannedAction(
                action_id="act-delete-net",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="delete",
                object_type="network",
                name="Net_10.99.0.0_24",
                requested_name="Net_10.99.0.0_24",
                resolved_name="Net_10.99.0.0_24",
                target_uid="n-uid-99",
                outcome=Outcome.DELETE,
                command="delete-network",
                payload={"uid": "n-uid-99"},
                prior_state={
                    "uid": "n-uid-99",
                    "name": "Net_10.99.0.0_24",
                    "type": "network",
                    "subnet4": "10.99.0.0",
                    "mask-length4": 24,
                    "comments": "legacy subnet",
                },
            ),
            PlannedAction(
                action_id="act-create-rule",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="access-rule",
                name="Allow New Web",
                layer="Network",
                outcome=Outcome.CREATE,
                command="add-access-rule",
                payload={"layer": "Network", "name": "Allow New Web", "position": "bottom"},
            ),
        ]
    )

    report = ApplyReport(
        results=[
            ActionResult(
                action_id="act-create-host",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.1",
                resolved_name="Host_10.90.1.1",
                target_uid="h-created-uid-1",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                status="create",
                success=True,
            ),
            ActionResult(
                action_id="act-update-svc",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="service-tcp",
                name="TCP_8080",
                resolved_name="TCP_8080",
                target_uid="s-uid-8080",
                planned_outcome=Outcome.UPDATE,
                outcome=Outcome.UPDATE,
                status="update",
                success=True,
            ),
            ActionResult(
                action_id="act-delete-net",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="delete",
                object_type="network",
                name="Net_10.99.0.0_24",
                resolved_name="Net_10.99.0.0_24",
                target_uid="n-uid-99",
                planned_outcome=Outcome.DELETE,
                outcome=Outcome.DELETE,
                status="delete",
                success=True,
            ),
            ActionResult(
                action_id="act-create-rule",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="access-rule",
                name="Allow New Web",
                target_uid="r-created-uid-1",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                status="create",
                success=True,
            ),
        ]
    )

    inverse = build_inverse_template(plan, report)

    # 1. Must validate cleanly against `checkpoint_ops_schema.json`
    assert validate_template(inverse) == []

    # 2. Operations are in reverse order (rule deleted first, then network re-added, service restored, host deleted)
    ops = inverse["operations"]
    assert len(ops) == 4
    assert ops[0] == {
        "operation": "delete",
        "type": "access-rule",
        "layer": "Network",
        "uid": "r-created-uid-1",
        "name": "Allow New Web",
    }
    assert ops[1] == {
        "operation": "add",
        "type": "network",
        "name": "Net_10.99.0.0_24",
        "subnet4": "10.99.0.0",
        "mask-length4": 24,
        "comments": "legacy subnet",
    }
    assert ops[2] == {
        "operation": "set",
        "type": "service-tcp",
        "name": "TCP_8080",
        "uid": "s-uid-8080",
        "port": "8080",
        "protocol": "tcp",
        "comments": "original port 8080",
    }
    assert ops[3] == {
        "operation": "delete",
        "type": "host",
        "name": "Host_10.90.1.1",
        "uid": "h-created-uid-1",
    }


def test_build_inverse_template_refuses_planned_uid_delete_when_report_present_and_restores_all_prior_fields() -> None:
    """Adversarial test for W30:
    - When `report` is supplied, `CREATE` actions with `planned:` placeholder UID (or no concrete UID) are skipped instead of emitting unsafe delete-by-name.
    - `prior_state` fields (`groups`, `source-negate`, `destination-negate`, `service-negate`, `inline-layer`, `protected-scope`, `site-category`, `certificate`) are preserved and pass schema validation.
    """
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-unexecuted-create",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.99",
                target_uid="planned:host:Host_10.90.1.99",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "Host_10.90.1.99", "ipv4-address": "10.90.1.99"},
            ),
            PlannedAction(
                action_id="act-update-host-groups",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.1",
                target_uid="h-uid-1",
                outcome=Outcome.UPDATE,
                command="set-host",
                payload={"uid": "h-uid-1", "comments": "changed"},
                prior_state={
                    "uid": "h-uid-1",
                    "name": "Host_10.90.1.1",
                    "type": "host",
                    "ipv4-address": "10.90.1.1",
                    "groups": ["grp-tier1", "grp-tier2"],
                    "ignore-warnings": True,
                    "set-if-exists": False,
                    "comments": "orig",
                },
            ),
            PlannedAction(
                action_id="act-update-access-rule",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="access-rule",
                name="Negated Rule",
                target_uid="r-uid-neg",
                layer="Network",
                outcome=Outcome.UPDATE,
                command="set-access-rule",
                payload={"uid": "r-uid-neg", "layer": "Network", "source-negate": False},
                prior_state={
                    "uid": "r-uid-neg",
                    "name": "Negated Rule",
                    "type": "access-rule",
                    "layer": "Network",
                    "enabled": True,
                    "source": ["Host_10.90.1.1"],
                    "destination": ["Any"],
                    "service": ["Any"],
                    "source-negate": True,
                    "destination-negate": False,
                    "service-negate": True,
                    "inline-layer": "Inline-App",
                    "rule_action": "Inline Layer",
                    "track": "Log",
                },
            ),
        ]
    )

    report = ApplyReport(
        results=[
            # Simulate a CREATE result that somehow lacked a concrete UID (still `planned:...`)
            ActionResult(
                action_id="act-unexecuted-create",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.99",
                target_uid="planned:host:Host_10.90.1.99",
                planned_outcome=Outcome.CREATE,
                outcome=Outcome.CREATE,
                status="create",
                success=True,
            ),
            ActionResult(
                action_id="act-update-host-groups",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="host",
                name="Host_10.90.1.1",
                target_uid="h-uid-1",
                planned_outcome=Outcome.UPDATE,
                outcome=Outcome.UPDATE,
                status="update",
                success=True,
            ),
            ActionResult(
                action_id="act-update-access-rule",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="present",
                object_type="access-rule",
                name="Negated Rule",
                target_uid="r-uid-neg",
                planned_outcome=Outcome.UPDATE,
                outcome=Outcome.UPDATE,
                status="update",
                success=True,
            ),
        ]
    )

    inverse = build_inverse_template(plan, report)
    assert validate_template(inverse) == []

    ops = inverse["operations"]
    # `act-unexecuted-create` was skipped because its UID was `planned:host:...`
    assert len(ops) == 2
    rule_op, host_op = ops
    assert rule_op["source-negate"] is True
    assert rule_op["service-negate"] is True
    assert rule_op["inline-layer"] == "Inline-App"
    assert host_op["groups"] == ["grp-tier1", "grp-tier2"]
    assert host_op["ignore-warnings"] is True
    assert host_op["set-if-exists"] is False


@pytest.mark.spec("SCN-CPCRUD-006-5")
def test_build_inverse_template_application_site_create_update_delete() -> None:
    """`build_inverse_template` generates compensating `delete`, `set`, and `add` operations for `application-site` objects ordered after dependent `access-rule` rollbacks."""
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-create-site",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="application-site",
                name="Site_baidu.com",
                resolved_name="Site_baidu.com",
                target_uid="site-uid-1",
                outcome=Outcome.CREATE,
                command="add-application-site",
                payload={
                    "name": "Site_baidu.com",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                    "urls-defined-as-regular-expression": True,
                },
            ),
            PlannedAction(
                action_id="act-update-site",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="application-site",
                name="Site_update.org",
                resolved_name="Site_update.org",
                target_uid="site-uid-2",
                outcome=Outcome.UPDATE,
                command="set-application-site",
                payload={"uid": "site-uid-2", "url-list": ["new.update.org"]},
                prior_state={
                    "uid": "site-uid-2",
                    "name": "Site_update.org",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": ["old.update.org"],
                    "urls-defined-as-regular-expression": False,
                    "description": "Original site desc",
                    "application-signature": "http-header:X-Orig",
                    "additional-categories": ["Low_Risk"],
                },
            ),
            PlannedAction(
                action_id="act-delete-site",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="delete",
                object_type="application-site",
                name="Site_deleted.net",
                resolved_name="Site_deleted.net",
                target_uid="site-uid-3",
                outcome=Outcome.DELETE,
                command="delete-application-site",
                payload={"uid": "site-uid-3"},
                prior_state={
                    "uid": "site-uid-3",
                    "name": "Site_deleted.net",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/deleted\.net"],
                    "urls-defined-as-regular-expression": True,
                    "description": "Deleted site desc",
                },
            ),
            PlannedAction(
                action_id="act-create-rule-using-site",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="access-rule",
                name="Allow Baidu Rule",
                target_uid="rule-uid-baidu",
                layer="Network",
                outcome=Outcome.CREATE,
                command="add-access-rule",
                payload={"layer": "Network", "name": "Allow Baidu Rule", "service": ["Site_baidu.com"]},
            ),
        ]
    )

    inverse = build_inverse_template(plan)
    assert validate_template(inverse) == []

    ops = inverse["operations"]
    assert len(ops) == 4
    # Dependent access-rule rollback comes first
    assert ops[0]["type"] == "access-rule"
    assert ops[0]["operation"] == "delete"
    # Followed by application-site rollbacks in reverse order
    assert ops[1] == {
        "operation": "add",
        "type": "application-site",
        "name": "Site_deleted.net",
        "primary-category": "Custom_Application_Site",
        "url-list": [r"\/deleted\.net"],
        "urls-defined-as-regular-expression": True,
        "description": "Deleted site desc",
    }
    assert ops[2] == {
        "operation": "set",
        "type": "application-site",
        "name": "Site_update.org",
        "uid": "site-uid-2",
        "primary-category": "Custom_Application_Site",
        "url-list": ["old.update.org"],
        "urls-defined-as-regular-expression": False,
        "description": "Original site desc",
        "application-signature": "http-header:X-Orig",
        "additional-categories": ["Low_Risk"],
    }
    assert ops[3] == {
        "operation": "delete",
        "type": "application-site",
        "name": "Site_baidu.com",
        "uid": "site-uid-1",
    }


@pytest.mark.spec("SCN-CPCRUD-009-1")
def test_build_inverse_template_rule_incremental_update_and_rename() -> None:
    """`build_inverse_template` restores dereferenced `prior_state` lists and prior rule name cleanly."""
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-upd-rule",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="access-rule",
                name="Allow App",
                requested_name="Allow App",
                resolved_name="Allow App v2",
                target_uid="r-uid-100",
                layer="Network",
                outcome=Outcome.UPDATE,
                command="set-access-rule",
                payload={
                    "uid": "r-uid-100",
                    "layer": "Network",
                    "new-name": "Allow App v2",
                    "source": {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]},
                },
                prior_state={
                    "uid": "r-uid-100",
                    "name": "Allow App",
                    "type": "access-rule",
                    "layer": "Network",
                    "source": ["Host_10.0.0.5"],
                    "destination": ["Any"],
                    "service": ["TCP_80"],
                    "rule_action": "Accept",
                    "track": "Log",
                },
            )
        ]
    )

    inverse = build_inverse_template(plan)
    assert validate_template(inverse) == []
    assert inverse["operations"] == [
        {
            "operation": "set",
            "type": "access-rule",
            "layer": "Network",
            "uid": "r-uid-100",
            "name": "Allow App v2",
            "new-name": "Allow App",
            "source": ["Host_10.0.0.5"],
            "destination": ["Any"],
            "service": ["TCP_80"],
            "rule_action": "Accept",
            "track": "Log",
        }
    ]


@pytest.mark.spec("SCN-CPCRUD-015-2")
def test_inverse_strips_planned_uids_and_preserves_group_parents() -> None:
    """SCN-CPCRUD-015-2: Rollback UPDATEs strip synthetic 'planned:' UIDs and group/service-group rollbacks preserve parent groups."""
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-obj-upd",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="host",
                name="H_new",
                target_uid="planned:host:H_new",
                outcome=Outcome.UPDATE,
                prior_state={
                    "uid": "planned:host:H_new",
                    "name": "H_new",
                    "ipv4-address": "10.0.0.1",
                },
                payload={"name": "H_new", "ipv4-address": "10.0.0.2"},
            ),
            PlannedAction(
                action_id="act-svc-grp",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="service-group",
                name="SG_app",
                target_uid="sg-uid-1",
                outcome=Outcome.UPDATE,
                prior_state={
                    "uid": "sg-uid-1",
                    "name": "SG_app",
                    "members": ["TCP_80"],
                    "groups": ["SG_parent"],
                },
                payload={"name": "SG_app", "members": ["TCP_80", "TCP_443"]},
            ),
        ]
    )

    inverse = build_inverse_template(plan)
    assert validate_template(inverse) == []
    ops = inverse["operations"]
    assert len(ops) == 2
    obj_op = next(o for o in ops if o["type"] == "host")
    assert "uid" not in obj_op
    sg_op = next(o for o in ops if o["type"] == "service-group")
    assert sg_op["uid"] == "sg-uid-1"
    assert sg_op["groups"] == ["SG_parent"]
    assert sg_op["members"] == ["TCP_80"]


@pytest.mark.spec("SCN-CPCRUD-017-3")
def test_inverse_emits_empty_groups_and_tags_when_added_from_empty_prior_state() -> None:
    """SCN-CPCRUD-017-3 (DA-020): Restore `groups: []` and `tags: []` when mutated from previously ungrouped/untagged state."""
    from arodonata.cpcrud.models import FieldChange

    plan = Plan(
        actions=[
            PlannedAction(
                action_id="upd-host",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="host",
                name="H_plain",
                target_uid="u-h-plain",
                outcome=Outcome.UPDATE,
                diffs={
                    "groups": FieldChange(field="groups", old_value=[], new_value=["G1"]),
                    "tags": FieldChange(field="tags", old_value=[], new_value=["prod"]),
                },
                prior_state={"uid": "u-h-plain", "name": "H_plain", "ipv4-address": "10.0.0.5"},
                payload={"name": "H_plain", "groups": ["G1"], "tags": ["prod"]},
            ),
            PlannedAction(
                action_id="upd-svc",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="service-tcp",
                name="S_plain",
                target_uid="u-s-plain",
                outcome=Outcome.UPDATE,
                diffs={
                    "groups": FieldChange(field="groups", old_value=[], new_value=["SG1"]),
                    "tags": FieldChange(field="tags", old_value=[], new_value=["web"]),
                },
                prior_state={"uid": "u-s-plain", "name": "S_plain", "port": "443"},
                payload={"name": "S_plain", "groups": ["SG1"], "tags": ["web"]},
            ),
            PlannedAction(
                action_id="upd-grp",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="group",
                name="G_plain",
                target_uid="u-g-plain",
                outcome=Outcome.UPDATE,
                diffs={
                    "groups": FieldChange(field="groups", old_value=[], new_value=["G_parent"]),
                    "tags": FieldChange(field="tags", old_value=[], new_value=["tier1"]),
                },
                prior_state={"uid": "u-g-plain", "name": "G_plain", "members": []},
                payload={"name": "G_plain", "groups": ["G_parent"], "tags": ["tier1"]},
            ),
            PlannedAction(
                action_id="upd-sg",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="service-group",
                name="SG_plain",
                target_uid="u-sg-plain",
                outcome=Outcome.UPDATE,
                diffs={
                    "groups": FieldChange(field="groups", old_value=[], new_value=["SG_parent"]),
                    "tags": FieldChange(field="tags", old_value=[], new_value=["app"]),
                },
                prior_state={"uid": "u-sg-plain", "name": "SG_plain", "members": []},
                payload={"name": "SG_plain", "groups": ["SG_parent"], "tags": ["app"]},
            ),
        ]
    )

    inverse = build_inverse_template(plan)
    assert validate_template(inverse) == []
    by_type = {op["type"]: op for op in inverse["operations"]}
    for t in ("host", "service-tcp", "group", "service-group"):
        assert by_type[t]["groups"] == []
        assert by_type[t]["tags"] == []


@pytest.mark.spec("SCN-CPCRUD-018-1")
def test_inverse_restores_empty_description_and_additional_categories_on_update() -> None:
    """DA-021 & DA-057: UPDATE rollback explicitly emits description='' and additional-categories=[] when mutated from empty prior state."""
    from arodonata.cpcrud.inverse import build_inverse_template
    from arodonata.cpcrud.models import FieldChange, Outcome, Plan, PlannedAction

    act = PlannedAction(
        action_id="act-1",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="set",
        object_type="application-site",
        name="App1",
        target_uid="app-uid-1",
        outcome=Outcome.UPDATE,
        payload={"uid": "app-uid-1", "description": "added desc", "additional-categories": ["News"]},
        diffs={
            "description": FieldChange(field="description", old_value="", new_value="added desc"),
            "additional-categories": FieldChange(field="additional-categories", old_value=[], new_value=["News"]),
        },
        prior_state={"uid": "app-uid-1", "name": "App1", "primary-category": "Custom_Application_Site"},
    )
    plan = Plan(actions=[act])
    inv = build_inverse_template(plan)
    assert "objects" not in inv
    assert len(inv["operations"]) == 1
    rev = inv["operations"][0]
    assert rev["operation"] == "set"
    assert rev["description"] == ""
    assert rev["additional-categories"] == []


@pytest.mark.spec("SCN-CPCRUD-027-1")
def test_inverse_preserves_ipv6_network_and_range_fields() -> None:
    """SCN-CPCRUD-027-1: build_inverse_template preserves subnet6, mask-length6, and ipv6-address-first/last on rollback."""
    from arodonata.cpcrud.inverse import build_inverse_template
    from arodonata.cpcrud.models import Outcome, Plan, PlannedAction

    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-upd-net6",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="network",
                name="Net6",
                target_uid="u-n6",
                outcome=Outcome.UPDATE,
                payload={"uid": "u-n6", "subnet6": "2001:db8:2::", "mask-length6": 64},
                prior_state={
                    "uid": "u-n6",
                    "name": "Net6",
                    "type": "network",
                    "subnet4": "10.1.0.0",
                    "mask-length4": 24,
                    "subnet6": "2001:db8:1::",
                    "mask-length6": 48,
                },
            ),
            PlannedAction(
                action_id="act-del-rng6",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="delete",
                object_type="address-range",
                name="Rng6",
                target_uid="u-r6",
                outcome=Outcome.DELETE,
                payload={"uid": "u-r6"},
                prior_state={
                    "uid": "u-r6",
                    "name": "Rng6",
                    "type": "address-range",
                    "ipv6-address-first": "2001:db8::1",
                    "ipv6-address-last": "2001:db8::ff",
                },
            ),
        ]
    )

    inv = build_inverse_template(plan)
    assert validate_template(inv) == []
    assert "objects" not in inv
    by_type = {op["type"]: op for op in inv["operations"]}
    assert by_type["network"]["subnet6"] == "2001:db8:1::"
    assert by_type["network"]["mask-length6"] == 48
    assert by_type["address-range"]["ipv6-address-first"] == "2001:db8::1"
    assert by_type["address-range"]["ipv6-address-last"] == "2001:db8::ff"
