"""Unit tests for human-readable composite identifiers on CPObject, GroupMembershipNode, CPService, and Asset."""

from __future__ import annotations

import pytest

from arodonata.core.models import Asset, CPObject, CPService, GroupMembershipNode, normalize_object_type


@pytest.mark.spec("SCN-CACHE-002-3")
def test_cp_object_and_group_membership_node_composite_ids() -> None:
    """Verify CPObject and GroupMembershipNode auto-populate id and object_id."""
    obj = CPObject(uid="u-1", name="hWebHost", type="host", mgmt_name="mds", domain_name="General")
    assert obj.id == "mds:General:u-1"
    assert obj.object_id == "mds:General:hWebHost"

    node = GroupMembershipNode(
        uid="g-1",
        name="grp-web",
        mgmt_name="mds",
        domain_name="General",
        depth=1,
        parent_uids=["g-parent"],
        parent_object_ids=["mds:General:grp-parent"],
    )
    assert node.id == "mds:General:g-1"
    assert node.object_id == "mds:General:grp-web"
    assert node.parent_object_ids == ["mds:General:grp-parent"]


def test_cp_service_and_asset_composite_ids() -> None:
    """Verify CPService and Asset auto-populate service_id, asset_id, parent_id, and parent_asset_id."""
    svc = CPService.from_cp_dict(
        "mds",
        "General",
        {"uid": "s-1", "name": "tcp-443", "type": "service-tcp", "port": "443"},
    )
    assert svc.id == "mds:General:s-1"
    assert svc.service_id == "mds:General:tcp-443"

    member = Asset(
        uid="m-1",
        name="gw-node-1",
        type="cluster-member",
        mgmt_name="mds",
        domain_name="General",
        parent_uid="c-1",
        parent_name="gw-cluster",
    )
    assert member.id == "mds:General:m-1"
    assert member.asset_id == "mds:General:gw-node-1"
    assert member.parent_id == "mds:General:c-1"
    assert member.parent_asset_id == "mds:General:gw-cluster"


@pytest.mark.spec("SCN-CACHE-006-1")
def test_cp_object_application_site_hydration_and_aliases() -> None:
    """Verify application-site type aliases and CPObject.from_cp_dict hydration."""
    assert normalize_object_type("app-site") == "application-site"
    assert normalize_object_type("application_site") == "application-site"
    assert normalize_object_type("application-site") == "application-site"

    site = CPObject.from_cp_dict(
        "mds",
        "General",
        {
            "uid": "site-1",
            "name": "Site_baidu.com",
            "type": "application-site",
            "primary-category": "Custom_Application_Site",
            "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
            "urls-defined-as-regular-expression": True,
            "description": "Baidu regex site",
            "comments": "Managed by automation",
        },
    )
    assert site.type == "application-site"
    assert site.primary_category == "Custom_Application_Site"
    assert site.url_list == [r"\/baidu\.com", r"\.baidu\.com"]
    assert site.urls_defined_as_regular_expression is True
    assert site.description == "Baidu regex site"
    assert site.comments == "Managed by automation"


@pytest.mark.spec("SCN-CACHE-013-2")
def test_zero_mask_length_preserved_across_cpobject_and_topology_normalizer() -> None:
    """SCN-CACHE-013-2 (DA-023): Preserve `mask-length4 == 0` (`0.0.0.0/0`) and interface prefix length `0`."""
    from arodonata.core.services.topology.normalizer import _normalize_interface

    net_hyphen = CPObject.from_cp_dict(
        "mds",
        "General",
        {"uid": "net-any", "name": "NetAny", "type": "network", "subnet4": "0.0.0.0", "mask-length4": 0},
    )
    assert net_hyphen.mask_length4 == 0

    net_snake = CPObject.from_cp_dict(
        "mds",
        "General",
        {"uid": "net-any-2", "name": "NetAny2", "type": "network", "subnet4": "0.0.0.0", "mask_length4": 0},
    )
    assert net_snake.mask_length4 == 0

    norm_if = _normalize_interface({"name": "eth0", "ipv4-address": "0.0.0.0", "ipv4-mask-length": 0})
    assert norm_if is not None
    assert norm_if.mask_length == 0


def test_sentinel_normalizers_cover_all_input_shapes() -> None:
    """Verify `normalize_nat_original_sentinel` and `normalize_any_sentinel` across dicts, strings, obj_dict, and non-strings."""
    from arodonata.core.models.sentinels import (
        NAT_ANY_OBJECT_UID,
        NAT_ORIGINAL_OBJECT_UID,
        normalize_any_sentinel,
        normalize_nat_original_sentinel,
    )

    obj_dict = {
        "u-orig": {"uid": "u-orig", "name": "Original"},
        "u-any": {"uid": "u-any", "name": "Any"},
        "u-host": {"uid": "u-host", "name": "h-web"},
        "u-blank": {"uid": "u-blank", "name": ""},
    }

    assert normalize_nat_original_sentinel(None, obj_dict) == "Original"
    assert normalize_nat_original_sentinel("", obj_dict) == "Original"
    assert normalize_nat_original_sentinel({"uid": NAT_ORIGINAL_OBJECT_UID}, obj_dict) == "Original"
    assert normalize_nat_original_sentinel({"name": "original"}, obj_dict) == "Original"
    assert normalize_nat_original_sentinel({"uid": "u-host", "name": "h-direct"}, obj_dict) == "h-direct"
    assert normalize_nat_original_sentinel({"uid": "u-orig"}, obj_dict) == "Original"
    assert normalize_nat_original_sentinel({"uid": "u-host"}, obj_dict) == "h-web"
    assert normalize_nat_original_sentinel({"uid": "u-blank"}, obj_dict) == "u-blank"
    assert normalize_nat_original_sentinel({}, obj_dict) == "Original"
    assert normalize_nat_original_sentinel("u-orig", obj_dict) == "Original"
    assert normalize_nat_original_sentinel("u-host", obj_dict) == "h-web"
    assert normalize_nat_original_sentinel("u-blank", obj_dict) == "u-blank"
    assert normalize_nat_original_sentinel("literal-host", obj_dict) == "literal-host"
    assert normalize_nat_original_sentinel(42, obj_dict) == "42"

    assert normalize_any_sentinel(None, obj_dict) == "Any"
    assert normalize_any_sentinel("", obj_dict) == "Any"
    assert normalize_any_sentinel({"uid": NAT_ANY_OBJECT_UID}, obj_dict) == "Any"
    assert normalize_any_sentinel({"name": "any"}, obj_dict) == "Any"
    assert normalize_any_sentinel({"uid": NAT_ORIGINAL_OBJECT_UID}, obj_dict) == "Original"
    assert normalize_any_sentinel({"name": "original"}, obj_dict) == "Original"
    assert normalize_any_sentinel({"uid": "u-host", "name": "h-direct"}, obj_dict) == "h-direct"
    assert normalize_any_sentinel({"uid": "u-any"}, obj_dict) == "Any"
    assert normalize_any_sentinel({"uid": "u-orig"}, obj_dict) == "Original"
    assert normalize_any_sentinel({"uid": "u-orig"}, {"u-orig": {"uid": "u-orig", "name": "h-real"}}) == "h-real"
    assert normalize_any_sentinel({"uid": "u-blank"}, obj_dict) == "u-blank"
    assert normalize_any_sentinel({}, obj_dict) == "Any"
    assert normalize_any_sentinel("original", obj_dict) == "Original"
    assert normalize_any_sentinel("u-any", obj_dict) == "Any"
    assert normalize_any_sentinel("u-orig", obj_dict) == "Original"
    assert normalize_any_sentinel("u-host", obj_dict) == "h-web"
    assert normalize_any_sentinel("u-blank", obj_dict) == "u-blank"
    assert normalize_any_sentinel("literal-host", obj_dict) == "literal-host"
    assert normalize_any_sentinel(123, obj_dict) == "123"
