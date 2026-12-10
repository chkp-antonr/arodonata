"""Branch coverage uplift tests for rulebase numbering, api_reference, route_parsers, task_waiter, pager, and TLS (Batch B)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from arodonata.adapters.checkpoint.pager import (
    _extract_page_items,
    _get_item_identity,
    _unpack_task_details_page,
)
from arodonata.adapters.checkpoint.task_waiter import (
    TaskWaiter,
    _extract_task_error_summary,
    extract_task_ids,
)
from arodonata.adapters.checkpoint.tls import TrustStore, parse_tls_fingerprints
from arodonata.api_reference.engine import ApiReferenceEngine
from arodonata.core.errors import (
    ConfigurationError,
    ServerIdentityError,
    TaskPollError,
    TaskTimeoutError,
    TrustStoreError,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    HttpsRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
    ThreatRuleEntry,
)
from arodonata.core.services.topology.route_parsers import (
    VS_END_MARKER,
    VSX_BUNDLE_END_MARKER,
    VSX_BUNDLE_START_MARKER,
    decode_cprid_task_output,
    parse_clish_show_route,
    parse_ip_route_show,
    parse_vsx_bundle_output,
)
from arodonata.rulebase.models import NumberedRule
from arodonata.rulebase.numbering import _build_sections_for_layer, _SnapshotNumberingIndex


def test_numbering_find_layer_entry_and_build_sections_fallbacks() -> None:
    """Cover `_SnapshotNumberingIndex.find_layer` fallback paths across package_layers/rules/CI and `_build_sections_for_layer`."""
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-main", name="MainNet", rulebase_type="access"
            )
        ],
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="p1",
                package_name="Std",
                rulebase_type="access",
                layer_uid="l-pkg",
                layer_name="PkgFallback",
            )
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-acc-only",
                layer_name="AccOnly",
                uid="r-a",
                name="R1",
            )
        ],
        https_rules=[
            HttpsRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-https-only",
                layer_name="HttpsOnly",
                uid="r-h",
                name="H1",
            )
        ],
        threat_rules=[
            ThreatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-threat-only",
                layer_name="ThreatOnly",
                uid="r-t",
                name="T1",
            )
        ],
    )
    idx = _SnapshotNumberingIndex.from_snapshot(snap)
    assert idx.find_layer("   ") is None
    assert idx.find_layer("mainnet", rulebase_type="threat") is None
    pkg_res = idx.find_layer("pkgfallback")
    assert pkg_res is not None and pkg_res.uid == "l-pkg"
    acc_res = idx.find_layer("AccOnly")
    assert acc_res is not None and acc_res.uid == "l-acc-only"
    https_res = idx.find_layer("httpsonly")
    assert https_res is not None and https_res.rulebase_type == "https"
    threat_res = idx.find_layer("threatonly")
    assert threat_res is not None and threat_res.rulebase_type == "threat"
    assert idx.find_layer("unknown-layer") is None

    top_rules = [
        NumberedRule(uid="r1", name="One", rule_number="1", position=1, section_uid="sec-b"),
        NumberedRule(uid="r2", name="Two", rule_number="2", position=2),
    ]
    secs = _build_sections_for_layer(
        [
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l1",
                layer_name="Net",
                rulebase_type="access",
                uid="sec-a",
                name="A",
                position=1,
                rule_uids=["r1"],
            ),
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l1",
                layer_name="Net",
                rulebase_type="access",
                uid="sec-b",
                name="B",
                position=2,
            ),
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l1",
                layer_name="Net",
                rulebase_type="access",
                uid="sec-c",
                name="C",
                position=3,
                from_rule=2,
                to_rule=2,
            ),
        ],
        top_rules,
    )
    assert [len(s.rules) for s in secs] == [1, 1, 1]


def test_api_reference_validation_types_enums_and_labels() -> None:
    """Cover `ApiReferenceEngine` enum, list-enum, primitive types, and type-label formatting branches."""
    eng = ApiReferenceEngine({})
    issues: list[Any] = []

    enum_list_def = {
        "types": [
            {
                "kind": "list",
                "element_type": {"kind": "enum", "enum_ref": "TrackEnum", "valid_values": ["Log", "None"]},
            }
        ]
    }
    eng._validate_field_value("track-list", ["Log", "Bogus"], enum_list_def, issues)
    assert issues and issues[-1].code == "invalid_enum_value"

    # Mixed enum + free primitive string suppresses strict enum rejection
    mixed_def = {
        "types": [
            {"kind": "enum", "valid_values": ["Accept"]},
            {"kind": "primitive", "primitive": "string"},
        ]
    }
    issues_mixed: list[Any] = []
    eng._validate_field_value("action", "CustomAction", mixed_def, issues_mixed)
    assert issues_mixed == []

    # Type mismatch exercises _format_type_label across list/object/enum/primitive
    complex_def = {
        "types": [
            {"kind": "object", "object_ref": "HostSpec"},
            {"kind": "list", "element_type": None},
            {"kind": "enum", "valid_values": ["a"]},
            {"kind": "primitive", "primitive": "integer"},
            {"kind": "primitive", "primitive": "boolean"},
            {"kind": "primitive", "primitive": "number"},
        ]
    }
    issues_type: list[Any] = []
    eng._validate_field_value("complex", True, complex_def, issues_type)
    assert issues_type == []  # bool matches boolean primitive
    eng._validate_field_value("complex", 1.5, complex_def, issues_type)
    assert issues_type == []  # float matches number
    eng._validate_field_value("complex", object(), complex_def, issues_type)
    assert issues_type and issues_type[0].code == "invalid_type"
    assert "list[any]" in issues_type[0].message and "object(HostSpec)" in issues_type[0].message


def test_route_parsers_vsx_decode_ip_and_clish_branches() -> None:
    """Cover `route_parsers.py` bundle boundaries, base64 task decode, multi-nexthop ip route, and clish continuations."""
    assert parse_vsx_bundle_output("no markers") == []
    bundle_txt = "\n".join(
        [
            "preamble ignored",
            VSX_BUNDLE_START_MARKER,
            "===ARODONATA_VS_START vsid=1 name=VS_One===",
            "===ARODONATA_VS_ERROR vsid=1 name=VS_One error=route failed===",
            "default via 10.0.0.1 dev eth0",
            "===ARODONATA_VS_START vsid=2 name=VS_Two===",
            "10.2.0.0/24 dev eth1",
            VS_END_MARKER,
            "===ARODONATA_VS_START vsid=3 name=VS_Three===",
            VSX_BUNDLE_END_MARKER,
        ]
    )
    slices = parse_vsx_bundle_output(bundle_txt)
    assert len(slices) == 3 and slices[0].error == "route failed" and slices[1].vs_name == "VS_Two"

    b64_msg = base64.b64encode(b"line1").decode()
    b64_err = base64.b64encode(b"err1").decode()
    ok, out, err = decode_cprid_task_output(
        {
            "tasks": [
                {
                    "status": "failed",
                    "task-details": ["skip", {"responseMessage": b64_msg, "responseError": b64_err}],
                },
                {
                    "status": "succeeded",
                    "task-details": [{"statusDescription": "Done OK"}],
                },
            ]
        }
    )
    assert ok is False and "line1" in out and "Done OK" in out and err == "err1"
    assert decode_cprid_task_output("not-a-dict") == (False, "", "Empty task response payload")  # type: ignore[arg-type]

    ok2, out2, _ = decode_cprid_task_output({"status": "succeeded", "responseMessage": b64_msg})
    assert ok2 is True and out2 == "line1"

    # ip -4 route show: multi-line ECMP nexthop, inline ECMP, link scope, invalid nexthop, loopback skipped
    ip_out = "\n".join(
        [
            "# comment skipped",
            "broadcast 127.0.0.1 dev lo",
            "127.0.0.0/8 dev lo",
            "224.0.0.0/4 dev eth0",
            "default",
            "    nexthop via 10.0.0.1 dev eth0",
            "    nexthop via bad-ip dev eth1",
            "192.168.10.0/24 proto kernel scope link dev eth2 extra",
            "10.99.99.5 dev eth3",
        ]
    )
    ip_routes = parse_ip_route_show(ip_out)
    assert any(r.interface_name == "eth0" and str(r.destination) == "0.0.0.0/0" for r in ip_routes)
    assert any(r.interface_name == "eth2" and r.source_type == "connected_route" for r in ip_routes)
    assert any(r.interface_name == "eth3" and str(r.destination) == "10.99.99.5/32" for r in ip_routes)

    # clish show route continuations, loopback skip, invalid IP skip
    clish_out = "\n".join(
        [
            "Codes: C - Connected",
            "C 127.0.0.1/32 is directly connected, lo",
            "S bad-prefix via 10.0.0.1, eth0",
            "O E2 10.5.0.0/16 via 10.0.0.2, eth0",
            "    via 999.0.0.1, eth1,",
            "    via 10.0.0.3, eth2,",
        ]
    )
    clish_routes = parse_clish_show_route(clish_out)
    assert len(clish_routes) == 3 and {r.interface_name for r in clish_routes} == {"eth0", "eth1", "eth2"}


@pytest.mark.asyncio
async def test_task_waiter_pager_and_tls_helpers(tmp_path: Path) -> None:
    """Cover `task_waiter`, `pager` helpers, and `tls` store security/parse branches."""
    assert extract_task_ids("bad") == []  # type: ignore[arg-type]
    assert extract_task_ids({"task-id": "t-1", "tasks": [{"task-id": "t-2"}, "t-3", {"task-id": "t-1"}]}) == [
        "t-1",
        "t-2",
        "t-3",
    ]
    assert _extract_task_error_summary(
        [
            {"task-name": "JobA", "status": "failed", "task-details": [{"fault-message": "disk full"}]},
            {"task-id": "t-2", "status": "failed", "comments": "user aborted"},
            {"status": "partially succeeded"},
        ]
    )
    assert _extract_task_error_summary([]) == "Server task did not succeed."

    clock = [0.0]

    async def fake_sleep(sec: float) -> None:
        clock[0] += sec

    waiter = TaskWaiter(
        initial_delay=0.01,
        backoff_factor=1.5,
        task_timeout=0.5,
        max_consecutive_errors=2,
        monotonic_fn=lambda: clock[0],
        sleep_fn=fake_sleep,
    )
    empty_res = await waiter.wait_for_tasks([], lambda _p: _const_ok())
    assert empty_res.success is True

    # progress < 100 then terminal failed
    calls = 0

    async def poll_prog_then_fail(_p: dict[str, Any]) -> ApiCallResult:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ApiCallResult(
                success=True, status_code=200, data={"tasks": [{"status": "unknown", "progress-percentage": 50}]}
            )
        return ApiCallResult(success=True, status_code=200, data={"tasks": [{"status": "failed", "comments": "boom"}]})

    res_fail = await waiter.wait_for_tasks("t-1", poll_prog_then_fail, timeout=5.0)
    assert res_fail.success is False and res_fail.error_code == "task_failed"

    # Transport / ServerIdentityError / consecutive failure poll exhaustion / TaskTimeoutError
    async def poll_id_err(_p: dict[str, Any]) -> ApiCallResult:
        raise ServerIdentityError("pin mismatch")

    with pytest.raises(ServerIdentityError):
        await waiter.wait_for_tasks("t-id", poll_id_err)

    async def poll_empty_tasks(_p: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, status_code=200, data={"tasks": []})

    with pytest.raises(TaskPollError, match="empty or malformed"):
        await waiter.wait_for_tasks("t-empty", poll_empty_tasks, timeout=5.0)

    clock2 = [0.0]

    async def sleep_past(_sec: float) -> None:
        clock2[0] += 10.0

    waiter_to = TaskWaiter(monotonic_fn=lambda: clock2[0], sleep_fn=sleep_past)
    with pytest.raises(TaskTimeoutError):
        await waiter_to.wait_for_tasks("t-to", _const_ok, timeout=0.1)

    # pager helper functions
    assert _unpack_task_details_page({"tasks": []}) == {"tasks": []}
    assert _unpack_task_details_page({"tasks": [{"task-details": [{"response": {"objects": []}}]}]}) == {"objects": []}
    assert _unpack_task_details_page({"tasks": [{"task-details": [{"objects": [{"uid": "1"}]}]}]}) == {
        "objects": [{"uid": "1"}]
    }
    assert _extract_page_items({"total": 1, "custom-list": [{"uid": "u1"}], "errors": [{"x": 1}]}) == [{"uid": "u1"}]
    assert _extract_page_items({}) == []
    assert _get_item_identity({"id": "id-1"}, 0) == "id-1"
    assert _get_item_identity({"type": "host", "name": "h1"}, 0) == "host:h1"
    assert _get_item_identity({}, 3) == "__idx_3"

    # tls parsing & KnownHostsStore file security errors
    fp_hex = "aa:" * 31 + "aa"
    assert parse_tls_fingerprints(None) == {}
    assert parse_tls_fingerprints("   ") == {}
    assert parse_tls_fingerprints(f"{fp_hex}")["*:0"]
    with pytest.raises(ConfigurationError):
        parse_tls_fingerprints("{bad-json}")

    bad_format = tmp_path / "bad_fmt.json"
    bad_format.write_text("[1, 2, 3]", encoding="utf-8")
    os.chmod(bad_format, 0o600)
    with pytest.raises(TrustStoreError, match="expected JSON object"):
        TrustStore(bad_format).load()

    bad_fp_file = tmp_path / "bad_fp.json"
    bad_fp_file.write_text(json.dumps({"hosts": {"10.0.0.1:443": "not-hex"}}), encoding="utf-8")
    os.chmod(bad_fp_file, 0o600)
    with pytest.raises(TrustStoreError, match="Corrupted fingerprint"):
        TrustStore(bad_fp_file).load()

    secure_dir = tmp_path / "secure_tls"
    secure_dir.mkdir()
    os.chmod(secure_dir, 0o700)
    perm_bad_file = secure_dir / "perm_bad.json"
    perm_bad_file.write_text("{}", encoding="utf-8")
    os.chmod(perm_bad_file, 0o644)
    orig_lstat = os.lstat
    real_st = orig_lstat(perm_bad_file)
    FakeStat = type("FakeStat", (), {"st_mode": 0o100666, "st_uid": real_st.st_uid})

    def _lstat_side_effect(p: Any) -> Any:
        if Path(p) == perm_bad_file:
            return FakeStat()
        return orig_lstat(p)

    with pytest.raises(TrustStoreError, match="Unsafe permissions"):
        with patch("arodonata.adapters.checkpoint.tls.os.lstat", side_effect=_lstat_side_effect):
            TrustStore(perm_bad_file)._validate_file_security()


async def _const_ok() -> ApiCallResult:
    return ApiCallResult(success=True, status_code=200, data={})
