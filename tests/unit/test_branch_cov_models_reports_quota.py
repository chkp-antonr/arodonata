"""Branch coverage tests for `core.models.{common,scripts}`, `mcp.quota`, `response_classifiers`, `reports`, and `rule_identity`."""

from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest

from arodonata.adapters.checkpoint.response_classifiers import (
    is_failover_or_unreachable_result,
    is_invalid_credentials_result,
    is_login_throttled_result,
    is_max_sessions_exceeded_result,
    is_transient_revision_lock_result,
)
from arodonata.core.models.common import (
    ApiCallResult,
    expand_asset_type,
    normalize_any_type,
    normalize_asset_type,
    normalize_service_type,
    parse_cp_publish_timestamp,
    partition_entity_types,
)
from arodonata.core.models.rulebase import HttpsRuleEntry, NatRuleEntry, ThreatRuleEntry
from arodonata.core.models.scripts import (
    RepositoryScript,
    _decode_repository_script_body,
    decode_base64_task_message,
)
from arodonata.cpcrud.rule_identity import (
    encode_track_for_rulebase,
    existing_access_traffic_tuple,
    match_rule,
    normalize_track_dict,
)
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.reports._object_summary import (
    format_plain_object_summary,
    parse_object_summary_clauses,
    render_object_details_with_diffs,
)
from arodonata.reports._renderer_formatting import (
    _MD_FMT,
    _extract_added_removed,
    _parse_bool_diff_val,
    _render_enabled_cell,
    _render_list_cell,
    _render_scalar_cell,
    render_safe_inline_markdown_html,
    render_safe_inline_markdown_md,
)
from arodonata.reports.models import FieldDiff, ObjectChangeEntry


def test_models_common_and_scripts_and_classifiers_branches() -> None:
    """Cover missed branches in `core.models.common`, `core.models.scripts`, and `response_classifiers`."""
    assert normalize_service_type("group") == "service-group"
    assert normalize_asset_type("gateway") == "simple-gateway"
    assert expand_asset_type("") == ()
    assert "simple-gateway" in expand_asset_type("CpmiGatewayPlain")
    assert expand_asset_type("custom-unknown") == ("custom-unknown",)
    assert normalize_any_type("range") == "address-range"

    part = partition_entity_types(["group", "group", "host", "host", "tcp", "tcp"], group_as_service=True)
    assert part.service_types == ["service-group", "service-tcp"] and part.object_types == ["host"]

    dt_utc = datetime(2026, 1, 2, tzinfo=UTC)
    assert parse_cp_publish_timestamp(dt_utc) == datetime(2026, 1, 2)
    assert parse_cp_publish_timestamp({"iso-8601": "bad", "posix": 1700000000}) == datetime(2023, 11, 14, 22, 13, 20)
    assert parse_cp_publish_timestamp({"iso-8601": "bad"}) is None
    assert parse_cp_publish_timestamp(1700000000) == datetime(2023, 11, 14, 22, 13, 20)
    assert parse_cp_publish_timestamp("2026-01-01T00:00:00Z") == datetime(2026, 1, 1)
    assert parse_cp_publish_timestamp("   ") is None
    assert parse_cp_publish_timestamp(object()) is None

    # scripts
    assert decode_base64_task_message("") == ""
    assert decode_base64_task_message("===ARODONATA_X===") == "===ARODONATA_X==="
    assert decode_base64_task_message("AAAA").strip() != "bogus"
    no_tok = base64.b64encode(b"plainword").decode()
    assert _decode_repository_script_body(no_tok) == no_tok

    rs1 = RepositoryScript.from_cp_dict("mds1", "Corp", {"name": "s1", "domain": "DMZ", "script-body": ""})
    assert rs1.domain_name == "DMZ" and rs1.script_body == ""
    rs2 = RepositoryScript.from_cp_dict(
        "mds1", "Corp", {"name": "s2", "script-body-base64": "A", "tags": "tag1"}, fallback_body="fb"
    )
    assert rs2.script_body == "fb" and rs2.tags == ["tag1"]
    rs3 = RepositoryScript.from_cp_dict("mds1", "Corp", {"name": "s3", "script_body": "echo hi", "tags": ["", "t2"]})
    assert rs3.script_body == "echo hi" and rs3.tags == ["t2"]

    # response_classifiers success=True early returns
    ok_res = ApiCallResult(success=True, status_code=200, data={})
    assert is_login_throttled_result(ok_res) is False
    assert is_transient_revision_lock_result(ok_res) is False
    assert is_invalid_credentials_result(ok_res) is False
    assert is_max_sessions_exceeded_result(ok_res) is False
    assert is_failover_or_unreachable_result(ok_res) is False


def test_mcp_quota_reports_and_rule_identity_branches() -> None:
    """Cover missed branches in `mcp.quota`, `reports._renderer_formatting`, `_object_summary`, and `rule_identity`."""
    for bad_kw in (
        {"rate_limit_per_minute": -1},
        {"live_rate_limit_per_minute": -1},
        {"window_seconds": 0},
        {"max_tracked_clients": 0},
    ):
        with pytest.raises(ValueError):
            MCPToolQuotaManager(**bad_kw)  # type: ignore[arg-type]

    clock = [100.0]
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=0,
        live_rate_limit_per_minute=2,
        window_seconds=10.0,
        monotonic_fn=lambda: clock[0],
        max_tracked_clients=1,
    )
    assert qm.window_seconds == 10.0
    dec1 = qm.check_and_consume("c1", is_live=True)
    assert dec1.allowed is True and dec1.remaining == 1
    assert qm.check_and_consume_live_only("c1", cost=1).allowed is True
    assert qm.check_and_consume_live_only("c1", cost=1).allowed is False
    clock[0] = 120.0
    assert qm.live_bucket_count("c1") == 0
    assert qm.check_and_consume_live_only("c1", cost=1).allowed is True
    qm.rollback_consumed("unknown", general=1, live=1)
    qm.rollback_consumed("c1", general=2, live=5)
    assert qm.check_and_consume("c2", is_live=True).allowed is True

    qm_unlim = MCPToolQuotaManager(live_rate_limit_per_minute=0)
    assert qm_unlim.check_and_consume_live_only("c1").limit == 0

    # reports._renderer_formatting
    assert render_safe_inline_markdown_html("") == ""
    assert "&lt;" not in render_safe_inline_markdown_html(
        "*italic* ![img](https://x) [bad](javascript:alert(1))"
    ) or "<em>" in render_safe_inline_markdown_html("*italic* ![img](https://x) [bad](javascript:alert(1))")
    assert render_safe_inline_markdown_md("") == ""
    assert "!" in render_safe_inline_markdown_md("![img](https://x)")
    assert _parse_bool_diff_val(1, default=False) is True
    assert _parse_bool_diff_val("true", default=False) is True
    assert _parse_bool_diff_val("false", default=True) is False
    assert _parse_bool_diff_val("unknown", default=True) is True
    assert _extract_added_removed(FieldDiff(field_name="m", old_value=["a", "b"], new_value=["b", "c"])) == (
        ["a"],
        ["c"],
    )
    assert _extract_added_removed(FieldDiff(field_name="x", old_value="1", new_value="2")) is None
    assert (
        _render_enabled_cell(True, FieldDiff(field_name="enabled", old_value=True, new_value=True), _MD_FMT)[1] is False
    )
    assert "[-old]" in _render_scalar_cell("", FieldDiff(field_name="x", old_value="old", new_value=""), _MD_FMT)[0]
    assert (
        _render_scalar_cell("same", FieldDiff(field_name="x", old_value="same", new_value="same"), _MD_FMT)[1] is True
    )
    list_s, _ = _render_list_cell(
        ["a"], FieldDiff(field_name="s", old_value="old", new_value="a"), _MD_FMT, negate=True
    )
    assert list_s.startswith("NOT (")

    # reports._object_summary
    assert "255.255.255.0" in format_plain_object_summary({"subnet4": "10.0.0.0", "subnet-mask": "255.255.255.0"})
    assert "subnet4=10.0.0.0," in format_plain_object_summary({"subnet4": "10.0.0.0", "comments": "c"})
    assert "range6=::1-::2" in format_plain_object_summary(
        {"subnet6": "2001:db8::", "ipv6-address-first": "::1", "ipv6-address-last": "::2"}
    )

    parsed = parse_object_summary_clauses(
        ObjectChangeEntry(
            uid="o1",
            summary="raw_note, subnet4=10.0.0.0/255.255.255.0, subnet6=2001:db8::/64, range=1.1.1.1-1.1.1.5, range6=::1-::5, members=[a, b]",
        )
    )
    assert (
        parsed["subnet-mask"] == "255.255.255.0" and parsed["mask-length6"] == "64" and parsed["members"] == ["a", "b"]
    )

    details_rendered = render_object_details_with_diffs(
        ObjectChangeEntry(
            uid="o2",
            operation="modified",
            summary="raw_note, subnet4=10.0.0.0, subnet6=2001:db8::, range6=::1-::5",
            field_diffs=[
                FieldDiff(field_name="subnet-mask", old_value="255.255.0.0", new_value="255.255.255.0"),
                FieldDiff(field_name="mask-length6", old_value=48, new_value=64),
                FieldDiff(
                    field_name="tags", old_value=["t1"], new_value=["t2"], added_items=["t2"], removed_items=["t1"]
                ),
                FieldDiff(field_name="color", old_value="red", new_value="blue"),
            ],
        ),
        render_scalar=lambda v, d: _render_scalar_cell(v, d, _MD_FMT)[0],
        render_list=lambda xs, d: _render_list_cell(xs, d, _MD_FMT)[0],
        esc=str,
    )
    assert "raw_note" in details_rendered and "color" in details_rendered

    # cpcrud.rule_identity
    assert encode_track_for_rulebase(123, "access") == {"type": "123"}
    assert normalize_track_dict(None) == {}
    assert normalize_track_dict("uid-t", {"uid-t": {"name": "Log"}}) == {"type": "log"}
    assert normalize_track_dict("") == {}
    assert normalize_track_dict(
        {"type": {"uid": "uid-t"}, "none_f": None, "acc": True}, {"uid-t": {"name": "Detailed Log"}}
    ) == {
        "type": "detailed log",
        "acc": True,
    }
    assert normalize_track_dict(123) == {"type": "123"}

    https_tup = existing_access_traffic_tuple(
        HttpsRuleEntry(mgmt_name="m", domain_name="d", uid="h1", layer_uid="hl1", layer_name="HTTPS")
    )
    threat_tup = existing_access_traffic_tuple(
        ThreatRuleEntry(mgmt_name="m", domain_name="d", uid="t1", layer_uid="tl1", layer_name="Threat")
    )
    assert https_tup[3] == "Inspect" and threat_tup[3] == "Optimized"

    assert match_rule({"uid": "missing"}, [], rulebase_type="access") is None
    assert match_rule({"rule_number": "99"}, [], rulebase_type="access") is None
    assert (
        match_rule(
            {"name": "WantNat", "original_source": "h1"},
            [
                NatRuleEntry(
                    mgmt_name="m", domain_name="d", uid="planned:1", package_uid="p1", package_name="Std", name="Other"
                )
            ],
            rulebase_type="nat",
        )
        is None
    )
