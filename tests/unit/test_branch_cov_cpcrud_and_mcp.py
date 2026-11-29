"""Branch coverage tests for `cpcrud` (`state_reader`, `differ`, `_planner_helpers`) and `mcp.tools.cpcrud`."""

from __future__ import annotations

from collections import OrderedDict
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import UserContext, user_context
from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.rulebase import AccessRuleEntry, HttpsRuleEntry, NatRuleEntry
from arodonata.core.ports import ApiCallResult
from arodonata.cpcrud._planner_helpers import (
    _append_common_create_metadata,
    _build_add_object_payload,
    _build_add_rule_payload,
    _extract_add_url_list,
)
from arodonata.cpcrud._state_reader_constants import StateLookupError
from arodonata.cpcrud.differ import (
    DiffSafetyError,
    _compute_common_metadata_diff,
    _compute_url_list_diff,
    _diff_access_rule_specifics,
    _diff_https_and_threat_specifics,
    _diff_nat_rule,
    validate_non_blank_rule_items,
)
from arodonata.cpcrud.models import FieldChange, Plan, StagedSessionInfo
from arodonata.cpcrud.state_reader import HybridStateReader
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.mcp.tools._common import MAX_STORED_PLANS
from arodonata.mcp.tools.cpcrud import _select_store_eviction_key, register_cpcrud_tools
from arodonata.rulebase.pager import PagedRulebaseResult


def _make_reader(api: Any = None) -> HybridStateReader:
    return HybridStateReader(
        api=api or MagicMock(),
        cache=MagicMock(),
    )


@pytest.mark.asyncio
async def test_state_reader_virtual_rules_and_where_used() -> None:
    """Cover `_apply_virtual_rules` anchors/deletions and `fetch_where_used` error branches."""
    reader = _make_reader()
    r1 = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="r-1",
        name="R1",
        layer_uid="L1",
        layer_name="Net",
        section_name="SecA",
    )
    r2 = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="r-2",
        name="R2",
        layer_uid="L1",
        layer_name="Net",
        section_name="SecA",
    )
    r_clean = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="r-clean",
        name="Cleanup rule",
        layer_uid="L1",
        layer_name="Net",
        section_name="SecA",
        action="Drop",
    )

    rb_key = ("mds1", "Corp", "access", "L1")
    reader._deleted_rules[rb_key] = {"uid:r-1", "name:DelMe"}
    reader._virtual_rules[rb_key] = {
        "name:R2": r2.model_copy(update={"comments": "edited"}),
        "uid:v-above": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-above", name="VAbove", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-below": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-below", name="VBelow", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-bottom": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-bottom", name="VBot", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-top-sec": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-top-sec", name="VTopS", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-top-str": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-top-str", name="VTop", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-del": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-del", name="DelMe", layer_uid="L1", layer_name="Net"
        ),
        "uid:v-implicit": AccessRuleEntry(
            mgmt_name="mds1", domain_name="Corp", uid="v-implicit", name="VImp", layer_uid="L1", layer_name="Net"
        ),
    }
    reader._virtual_rule_anchors[rb_key] = {
        "uid:v-above": {"above": "R2"},
        "uid:v-below": {"below": "R2"},
        "uid:v-bottom": {"bottom": "SecA"},
        "uid:v-top-sec": {"top": "MissingSec"},
        "uid:v-top-str": "top",
    }
    paged = PagedRulebaseResult(
        mgmt_name="mds1",
        domain_name="Corp",
        rulebase_type="access",
        layer_uid="L1",
        layer_name="Net",
        access_rules=[r1, r2, r_clean],
    )
    merged = reader._apply_virtual_rules(
        paged, mgmt_name="mds1", domain_name="Corp", rulebase_type="access", target_key="L1"
    )
    uids = [r.uid for r in merged.access_rules]
    assert "r-1" not in uids and "v-del" not in uids
    assert "v-above" in uids and "v-below" in uids and uids[-1] == "r-clean"

    # check_where_used branches
    with pytest.raises(StateLookupError, match="requires either"):
        await reader.check_where_used("mds1", "Corp")

    api_id_err = MagicMock()
    api_id_err.api_call = AsyncMock(side_effect=ServerIdentityError("bad pin"))
    with pytest.raises(ServerIdentityError):
        await _make_reader(api_id_err).check_where_used("mds1", "Corp", uid="u1")

    api_exc = MagicMock()
    api_exc.api_call = AsyncMock(side_effect=RuntimeError("boom"))
    with pytest.raises(StateLookupError, match="boom"):
        await _make_reader(api_exc).check_where_used("mds1", "Corp", name="h1")

    api_fail = MagicMock()
    api_fail.api_call = AsyncMock(return_value=ApiCallResult(success=False, status_code=500, error_message="fail"))
    with pytest.raises(StateLookupError, match="fail"):
        await _make_reader(api_fail).check_where_used("mds1", "Corp", name="h1")


def test_differ_and_planner_helpers_branches() -> None:
    """Cover `cpcrud/differ.py` and `cpcrud/_planner_helpers.py` delta, NAT, HTTPS, Threat, and add payload branches."""
    diffs: dict[str, FieldChange] = {}
    upd: dict[str, Any] = {}
    _compute_url_list_diff(
        "SiteA", "ignored-non-list", ["a.com"], is_regex=False, has_signature=False, diffs=diffs, update_payload=upd
    )
    assert diffs == {}
    _compute_url_list_diff(
        "SiteA",
        {"add": ["b.com"], "remove": ["a.com"]},
        ["a.com"],
        is_regex=False,
        has_signature=False,
        diffs=diffs,
        update_payload=upd,
    )
    assert diffs["url-list"].new_value == ["b.com"]
    with pytest.raises(DiffSafetyError):
        _compute_url_list_diff(
            "SiteA", {"remove": ["a.com"]}, ["a.com"], is_regex=False, has_signature=False, diffs={}, update_payload={}
        )

    with pytest.raises(DiffSafetyError):
        validate_non_blank_rule_items("source", "   ")
    with pytest.raises(DiffSafetyError):
        validate_non_blank_rule_items("destination", ["a", ""])

    meta_diffs: dict[str, FieldChange] = {}
    meta_upd: dict[str, Any] = {}
    _compute_common_metadata_diff(
        {"comments": "new", "color": "blue", "tags": ["t2", "t1"]},
        existing_comments="old",
        existing_color="red",
        existing_tags=["t1"],
        diffs=meta_diffs,
        update_payload=meta_upd,
    )
    assert {"comments", "color", "tags"} <= set(meta_diffs.keys())

    nat_rule = NatRuleEntry(
        mgmt_name="mds1", domain_name="Corp", uid="n1", package_uid="p1", package_name="Std", method="static"
    )
    nat_diffs: dict[str, FieldChange] = {}
    _diff_nat_rule(
        {"method": "hide"}, nat_rule, {}, eff_obj_dict={}, name_resolutions=None, diffs=nat_diffs, update_payload={}
    )
    assert nat_diffs["method"].new_value == "hide"

    acc_rule = AccessRuleEntry(
        mgmt_name="mds1", domain_name="Corp", uid="a1", layer_uid="L1", layer_name="Net", inline_layer_uid="il-uid"
    )
    acc_diffs: dict[str, FieldChange] = {}
    _diff_access_rule_specifics(
        {"source_negate": True, "inline_layer": "NewLayer"},
        acc_rule,
        {"inline-layer": {"name": "OldLayer"}},
        eff_obj_dict={"il-uid": {"name": "OldLayer"}},
        diffs=acc_diffs,
        update_payload={},
    )
    assert acc_diffs["source-negate"].new_value is True and acc_diffs["inline-layer"].new_value == "NewLayer"

    https_rule = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="h1",
        layer_uid="hl1",
        layer_name="HTTPS",
        site_category=["News"],
        certificate="CertA",
    )
    ht_diffs: dict[str, FieldChange] = {}
    _diff_https_and_threat_specifics(
        {"site_category": ["Finance"], "certificate": "CertB"},
        https_rule,
        {},
        eff_obj_dict={},
        name_resolutions=None,
        diffs=ht_diffs,
        update_payload={},
    )
    assert ht_diffs["certificate"].new_value == "CertB"

    # _planner_helpers
    assert _extract_add_url_list({"url-list": {"add": ["foo.com", "foo.com"]}}) == ["foo.com"]
    assert _extract_add_url_list({}) == []

    create_payload: dict[str, Any] = {}
    _append_common_create_metadata(
        create_payload,
        {
            "comments": "c",
            "color": "green",
            "tags": ["t"],
            "groups": ["g"],
            "ignore_warnings": True,
            "set_if_exists": False,
        },
    )
    assert create_payload["ignore-warnings"] is True and create_payload["set-if-exists"] is False

    assert (
        _build_add_object_payload("host", "H1", {"ipv4_address": "10.0.0.1", "ipv6_address": "::1"})["ipv6-address"]
        == "::1"
    )
    assert _build_add_object_payload("network", "N1", {"subnet4": "10.0.0.0", "mask_length4": 24})["mask-length4"] == 24
    assert (
        _build_add_object_payload(
            "address-range", "R1", {"ipv4_address_first": "10.0.0.1", "ipv4_address_last": "10.0.0.5"}
        )["ipv4-address-last"]
        == "10.0.0.5"
    )
    assert _build_add_object_payload("dns-domain", ".ex.com", {"is_sub_domain": True})["is-sub-domain"] is True

    assert (
        _build_add_rule_payload(
            rb_type="nat",
            spec={"original_source": "Any", "translated_source": "Original"},
            layer="",
            package="Std",
            position="bottom",
        )["package"]
        == "Std"
    )
    https_p = _build_add_rule_payload(
        rb_type="https",
        spec={"action": "Inspect", "site_category": ["Any"], "certificate": "C1"},
        layer="L",
        package="P",
        position="top",
    )
    assert https_p["certificate"] == "C1"
    threat_p = _build_add_rule_payload(
        rb_type="threat",
        spec={"action": "Prevent", "protected_scope": ["All_Internet"]},
        layer="L",
        package="P",
        position="top",
    )
    assert threat_p["protected-scope"] == ["All_Internet"]
    with pytest.raises(DiffSafetyError):
        _build_add_rule_payload(
            rb_type="access", spec={"source": {"add": ["h1"]}}, layer="L", package="P", position="top"
        )


@pytest.mark.asyncio
async def test_mcp_cpcrud_tools_store_validation_and_error_branches() -> None:
    """Cover `_select_store_eviction_key`, plan verification/tamper rejection, and staged session guards."""
    store: OrderedDict[str, str] = OrderedDict([("k1", "p1"), ("k2", "p2"), ("k3", "p2")])
    assert _select_store_eviction_key(
        store, "owner", lambda k: "peer" if k == "k1" else "greedy", allow_single_peer_fallback=False
    ) in ("k2", "k3")
    assert (
        _select_store_eviction_key(
            OrderedDict([("k1", "v")]), "owner", lambda _k: "peer", allow_single_peer_fallback=False
        )
        is None
    )

    fake_server = MagicMock()
    tools: dict[str, Any] = {}

    def _capture_tool(*, name: str, **_kw: Any) -> Any:
        def _dec(fn: Any) -> Any:
            tools[name] = fn
            return fn

        return _dec

    fake_server.tool = _capture_tool

    client = MagicMock()
    client.settings = ArodonataSettings(mgmt_names=["mds1"], mgmt_servers=["10.0.0.1"], api_keys=["k1"])
    client.cache = MagicMock()
    client.cache.list_sids = AsyncMock(return_value=[])
    client.get_active_dedicated_sids = MagicMock(return_value=[])
    client.cpcrud = MagicMock()
    client.cpcrud.plan = AsyncMock(return_value=Plan(plan_hash="abc"))
    client.cpcrud.discard_staged_session = AsyncMock(return_value=ApiCallResult(success=True, status_code=200, data={}))

    register_cpcrud_tools(fake_server, lambda: client, ArodonataMCPSettings(cpcrud=True))

    with user_context(UserContext(user_id="alice")):
        assert (await tools["cpcrud_apply"](retry_remaining=4)).is_error is True
        assert (await tools["cpcrud_apply"](plan=None, plan_id=None)).is_error is True
        assert (await tools["cpcrud_apply"](plan={"plan_id": "p1"}, plan_id="p2")).is_error is True
        assert (await tools["cpcrud_apply"](plan={"plan_hash": "x"})).is_error is True
        assert (
            await tools["cpcrud_apply"](plan={"plan_id": "p1", "plan_hash": "x", "plan_signature": "bad"})
        ).is_error is True

        # Missing ApplyReport for cpcrud_inverse
        plan_res = await tools["cpcrud_plan"](template={})
        import json

        signed_plan = json.loads(plan_res.content[0].text)
        assert (await tools["cpcrud_inverse"](plan_id=signed_plan["plan_id"])).is_error is True

        # Apply storing staged sessions & triggering eviction beyond MAX_STORED_PLANS
        first_rep = MagicMock()
        first_rep.staged_sessions = [
            StagedSessionInfo(
                mgmt_name="mds1", domain_name="DomFirst", session_uid="su-first", sid="sid-first", server_ip="10.0.0.1"
            )
        ]
        first_rep.model_dump = MagicMock(return_value={"succeeded": 1, "staged_sessions": []})
        client.cpcrud.apply = AsyncMock(return_value=first_rep)
        res0 = await tools["cpcrud_apply"](plan=signed_plan, no_publish=True, keep_session=True)
        assert res0.is_error is False

        staged = [
            StagedSessionInfo(
                mgmt_name="mds1", domain_name=f"Dom{i}", session_uid=f"su-{i}", sid=f"sid-{i}", server_ip="10.0.0.1"
            )
            for i in range(MAX_STORED_PLANS)
        ]
        apply_report = MagicMock()
        apply_report.staged_sessions = staged
        apply_report.model_dump = MagicMock(return_value={"succeeded": 1, "staged_sessions": []})
        client.cpcrud.apply = AsyncMock(return_value=apply_report)
        res = await tools["cpcrud_apply"](plan=signed_plan, no_publish=True, keep_session=True)
        assert res.is_error is False

        oversized_rep = MagicMock()
        oversized_rep.staged_sessions = staged + [
            StagedSessionInfo(
                mgmt_name="mds1", domain_name="DomOver", session_uid="su-over", sid="sid-over", server_ip="10.0.0.1"
            )
        ]
        oversized_rep.model_dump = MagicMock(return_value={"succeeded": 1, "staged_sessions": []})
        client.cpcrud.apply = AsyncMock(return_value=oversized_rep)
        res_over = await tools["cpcrud_apply"](plan=signed_plan, no_publish=True, keep_session=True)
        assert res_over.is_error is True
