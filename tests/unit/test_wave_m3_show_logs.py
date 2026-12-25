"""Wave M3 tests: stateful `show-logs` emulator, dataset v1.5.6 log fixtures, overlays, and HTTPS seam."""

from __future__ import annotations

import json
import ssl
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from arodonata.testing._cli_builtin_fixtures import GatewayFixtureMetadata, render_builtin_cli_command
from arodonata.testing._dataset_common import POLICY_GW_TYPES, USER_DOMAINS
from arodonata.testing._dataset_logs import PQC_ACTIVE_DOMAINS
from arodonata.testing._replay_log_filter import LogFilterSyntaxError, compile_log_filter, matches_log_filter
from arodonata.testing._replay_logs import MAX_LOG_CURSORS
from arodonata.testing.dataset_generator import DATASET_VERSION, ensure_enterprise_raw_dataset
from arodonata.testing.mock_server import CheckPointReplayHttpServer
from arodonata.testing.profiles import STANDALONE_SMS
from arodonata.testing.replay_mock import FileReplayApiMock


def _make_mock(*, api_version: str = "v2.2", **kwargs: Any) -> FileReplayApiMock:
    return FileReplayApiMock(
        ensure_enterprise_raw_dataset(),
        api_version=api_version,
        enforce_api_contract=True,
        **kwargs,
    )


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-060-1")
async def test_show_logs_strict_new_query_validation_and_version_gating() -> None:
    """`show-logs` strictly validates nested `new-query` fields across `v1.9`..`v2.2`."""
    for legacy_ver in ("v1.9", "v2"):
        mock = _make_mock(api_version=legacy_ver)
        sid, _ = await mock.create_dedicated_session("mds", domain="Branch")

        # v2.1+ keys and type="all" fail closed on v1.9 / v2
        for bad_nq in (
            {"unknown-key": 1},
            {"returned-fields": ["blade"]},
            {"show-total-record-count": True},
            {"group": {"field": "blade"}},
            {"sort": [{"field": "orig", "order": "asc"}]},
            {"type": "all"},
            {"time-frame": "all"},
            {"time-frame": "custom"},
            {"time-frame": "custom", "custom-start": "2026-12-16T10:00:00Z", "custom-end": "2026-12-15T10:00:00Z"},
            {"custom-start": "not-a-date"},
            {"max-logs-per-request": 0},
            {"max-logs-per-request": 101},
            {"max-logs-per-request": True},
            {"log-servers": ["all", "br-spb-gw-01"]},
            {"top": {"field": "invalid_field", "count": 5}},
            {"top": {"field": "blades", "count": 51}},
            {"top": {"field": "blades", "count": True}},
        ):
            res = await mock.api_call("mds", "show-logs", {"new-query": bad_nq}, domain="Branch", sid=sid)
            assert not res.success, f"Expected failure on {legacy_ver} for {bad_nq}"
            assert res.status_code == 400

        # Non-mapping new-query fails closed
        res_nm = await mock.api_call("mds", "show-logs", {"new-query": "bad"}, domain="Branch", sid=sid)
        assert not res_nm.success and res_nm.status_code == 400

    # v2.1 and v2.2 accept v2.1+ fields and type="all"
    for modern_ver in ("v2.1", "v2.2"):
        mock = _make_mock(api_version=modern_ver)
        sid, _ = await mock.create_dedicated_session("mds", domain="Branch")
        res = await mock.api_call(
            "mds",
            "show-logs",
            {
                "new-query": {
                    "type": "all",
                    "time-frame": "all-time",
                    "max-logs-per-request": "5",
                    "returned-fields": ["blade", "action"],
                    "show-total-record-count": True,
                    "sort": [{"field": "id", "order": "asc"}],
                    "group": {},
                }
            },
            domain="Branch",
            sid=sid,
        )
        assert res.success, res.error_message
        assert res.data["logs-count"] == 5
        assert all(set(item.keys()) <= {"id", "blade", "action"} for item in res.data["logs"])


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-060-2")
async def test_show_logs_safe_filter_parser_valid_and_malformed() -> None:
    """Recursive-descent filter parser evaluates SmartConsole queries and fails closed on syntax errors."""
    mock = _make_mock(api_version="v2.2")
    sid, _ = await mock.create_dedicated_session("mds", domain="Branch")

    res_https = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": 'blade:"HTTPS Inspection" AND NOT type:Control', "time-frame": "all-time"}},
        domain="Branch",
        sid=sid,
    )
    assert res_https.success
    assert res_https.data["total"] == 11
    assert all(e["blade"] == "HTTPS Inspection" and e["type"] != "Control" for e in res_https.data["logs"])

    # Wildcard, OR, implicit AND, free-text, and parentheses
    res_wc = await mock.api_call(
        "mds",
        "show-logs",
        {
            "new-query": {
                "filter": "(blade:Firewall OR blade:IPS) action:Drop",
                "time-frame": "all-time",
            }
        },
        domain="Branch",
        sid=sid,
    )
    assert res_wc.success and res_wc.data["total"] >= 2
    assert all(e["blade"] in ("Firewall", "IPS") and e["action"] == "Drop" for e in res_wc.data["logs"])

    res_star = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": "resource:*.finserv.example", "time-frame": "all-time"}},
        domain="Branch",
        sid=sid,
    )
    assert res_star.success and res_star.data["total"] == 2

    # Direct parser unit checks for malformed syntax & hard bounds
    for bad_expr in (
        "(blade:Firewall",
        "blade:Firewall)",
        "()",
        'blade:"unterminated',
        "blade:Firewall AND",
        "OR blade:Firewall",
        "NOT",
        "blade:",
        ":value",
        " ".join(["blade:Firewall"] * 260),
        "(" * 20 + "blade:Firewall" + ")" * 20,
    ):
        with pytest.raises(LogFilterSyntaxError):
            compile_log_filter(bad_expr)
        res_bad = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": bad_expr, "time-frame": "all-time"}},
            domain="Branch",
            sid=sid,
        )
        assert not res_bad.success and res_bad.status_code == 400
        assert res_bad.error_code == "generic_err_invalid_parameter"

    # Free-text matching check
    compiled_ft = compile_log_filter("X25519MLKEM768")
    assert matches_log_filter({"client_to_gateway_group": "X25519MLKEM768"}, compiled_ft)
    assert not matches_log_filter({"client_to_gateway_group": "X25519"}, compiled_ft)


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-060-3")
async def test_show_logs_cursor_pagination_isolation_freezing_and_lru() -> None:
    """Two-phase `new-query` -> `query-id` pagination enforces freezing, domain isolation, exhaustion, and LRU."""
    mock = _make_mock(api_version="v2.2")
    sid_br, _ = await mock.create_dedicated_session("mds", domain="Branch")
    sid_reg, _ = await mock.create_dedicated_session("mds", domain="Regional")
    sid_sys, _ = await mock.create_dedicated_session("mds", domain="System Data")

    p1 = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "max-logs-per-request": 10}},
        domain="Branch",
        sid=sid_br,
    )
    assert p1.success
    assert p1.data["from"] == 1 and p1.data["to"] == 10 and p1.data["total"] == 27
    qid = p1.data["query-id"]

    # Seed a new log mid-pagination: frozen cursor MUST NOT see it
    mock.seed_logs(
        "Branch",
        [
            {
                "id": "log-mid-seed-001",
                "relative_age_seconds": 1,
                "orig": "br-spb-gw-01",
                "blade": "Firewall",
                "type": "Log",
            }
        ],
    )

    # Cross-domain query-id fails closed with 404 (CMA <-> CMA and CMA <-> System Data)
    cross_cma = await mock.api_call("mds", "show-logs", {"query-id": qid}, domain="Regional", sid=sid_reg)
    assert not cross_cma.success and cross_cma.status_code == 404
    cross_sys = await mock.api_call("mds", "show-logs", {"query-id": qid}, domain="System Data", sid=sid_sys)
    assert not cross_sys.success and cross_sys.status_code == 404

    # Blank query-id -> 400; unknown query-id -> 404
    blank = await mock.api_call("mds", "show-logs", {"query-id": "   "}, domain="Branch", sid=sid_br)
    assert not blank.success and blank.status_code == 400
    unknown = await mock.api_call("mds", "show-logs", {"query-id": "log-q-999999"}, domain="Branch", sid=sid_br)
    assert not unknown.success and unknown.status_code == 404

    # Paginate to completion and exhaustion
    p2 = await mock.api_call("mds", "show-logs", {"query-id": qid}, domain="Branch", sid=sid_br)
    assert p2.success and p2.data["from"] == 11 and p2.data["to"] == 20
    p3 = await mock.api_call("mds", "show-logs", {"query-id": qid}, domain="Branch", sid=sid_br)
    assert p3.success and p3.data["from"] == 21 and p3.data["to"] == 27 and p3.data["logs-count"] == 7
    p4 = await mock.api_call("mds", "show-logs", {"query-id": qid}, domain="Branch", sid=sid_br)
    assert p4.success and p4.data["from"] == 0 and p4.data["to"] == 0 and p4.data["logs"] == []

    all_ids = [row["id"] for page in (p1, p2, p3) for row in page.data["logs"]]
    assert len(all_ids) == 27 and "log-mid-seed-001" not in all_ids

    # System Data aggregates all user domains (176 total + 1 seeded = 177 with type="all")
    sys_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"type": "all", "time-frame": "all-time", "max-logs-per-request": 5}},
        domain="System Data",
        sid=sid_sys,
    )
    assert sys_res.success and sys_res.data["total"] == 177

    # Standalone SMS maps to backing_domain (Branch)
    sms_mock = _make_mock(profile=STANDALONE_SMS)
    sms_sid, _ = await sms_mock.create_dedicated_session("sms")
    sms_res = await sms_mock.api_call(
        "sms",
        "show-logs",
        {"new-query": {"time-frame": "all-time"}},
        sid=sms_sid,
    )
    assert sms_res.success and sms_res.data["total"] == 27

    # LRU eviction beyond MAX_LOG_CURSORS (256)
    lru_mock = _make_mock(api_version="v2.2")
    lru_sid, _ = await lru_mock.create_dedicated_session("mds", domain="Regional")
    first_res = await lru_mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "max-logs-per-request": 1}},
        domain="Regional",
        sid=lru_sid,
    )
    first_qid = first_res.data["query-id"]
    for _ in range(MAX_LOG_CURSORS):
        await lru_mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"time-frame": "all-time", "max-logs-per-request": 1}},
            domain="Regional",
            sid=lru_sid,
        )
    evicted = await lru_mock.api_call("mds", "show-logs", {"query-id": first_qid}, domain="Regional", sid=lru_sid)
    assert not evicted.success and evicted.status_code == 404


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-060-4")
async def test_show_logs_top_aggregation_returned_fields_log_servers_and_type() -> None:
    """`top`, `returned-fields`, `log-servers`, and `type` return deterministic results."""
    mock = _make_mock(api_version="v2.2")
    sid, _ = await mock.create_dedicated_session("mds", domain="Branch")

    top_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "top": {"field": "blades", "count": 3}}},
        domain="Branch",
        sid=sid,
    )
    assert top_res.success
    assert top_res.data["total"] == 27
    top_rows = top_res.data["top-results"]
    assert len(top_rows) == 3
    assert top_rows[0]["value"] == "HTTPS Inspection" and top_rows[0]["count"] == 12

    audit_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "type": "audit"}},
        domain="Branch",
        sid=sid,
    )
    assert audit_res.success and audit_res.data["total"] == 2
    assert all(e["type"] == "Audit" for e in audit_res.data["logs"])

    # Empty returned-fields returns full entries
    full_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "returned-fields": [], "max-logs-per-request": 2}},
        domain="Branch",
        sid=sid,
    )
    assert full_res.success and all("blade" in e and "orig" in e for e in full_res.data["logs"])

    # log-servers filter
    gw_name = full_res.data["logs"][0]["orig"]
    srv_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"time-frame": "all-time", "log-servers": [gw_name]}},
        domain="Branch",
        sid=sid,
    )
    assert srv_res.success and srv_res.data["total"] >= 1
    assert all(e["orig"] == gw_name for e in srv_res.data["logs"])


@pytest.mark.spec("SCN-ITEST-061-1")
def test_dataset_v150_log_counts_and_gateway_rule_cross_references() -> None:
    """Dataset v1.5.6 preserves legacy + M2 + HTTPS + Audit counts and adds 20 canonical VPN IKE logs."""
    root = ensure_enterprise_raw_dataset()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == DATASET_VERSION == "1.5.6"
    counts = manifest["counts"]
    assert counts["total_logs"] == 176
    assert counts["total_https_inspection_logs"] == 48
    assert counts["total_audit_logs"] == 18
    assert counts["total_vpn_ike_logs"] == 20

    for dom in USER_DOMAINS:
        gws_doc = json.loads((root / "domains" / dom / "show-gateways-and-servers.json").read_text(encoding="utf-8"))
        policy_gws = {
            str(g["name"])
            for g in gws_doc["objects"]
            if str(g.get("type") or "") in POLICY_GW_TYPES and not bool(g.get("isBridge"))
        }
        # ClusterXL Active-Up exception (EA-049): blade:"VPN" IKE records of a policy cluster
        # carry the active cluster-member hostname instead of the parent cluster object name.
        cluster_active_members: set[str] = set()
        for g in gws_doc["objects"]:
            if str(g.get("type") or "") not in ("CpmiGatewayCluster", "simple-cluster"):
                continue
            members = g.get("cluster-members") or g.get("cluster-member-names") or []
            if isinstance(members, list) and members:
                first = members[0]
                member_name = str(first.get("name") or "").strip() if isinstance(first, dict) else str(first).strip()
                if member_name:
                    cluster_active_members.add(member_name)
        logs_doc = json.loads((root / "logs" / f"{dom}.json").read_text(encoding="utf-8"))
        for entry in logs_doc["logs"]:
            assert "relative_age_seconds" in entry and "time" not in entry
            allowed_origs = policy_gws | (cluster_active_members if entry.get("blade") == "VPN" else set())
            assert entry["orig"] in allowed_origs
            assert entry["orig"] != "dc-pod-vsw207"
            assert entry["rule_uid"].startswith(f"uid-arule-{dom.lower()}-")
        if dom == "Perimeter":
            vpn_origs = {e["orig"] for e in logs_doc["logs"] if e.get("blade") == "VPN"}
            assert "perim-edge-1a" in vpn_origs
            assert "perim-edge-cluster" not in vpn_origs


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-061-2")
async def test_builtin_https_inspection_logs_cover_all_pqc_postures_and_control_filter() -> None:
    """PQC-active domains expose all 4 dual-leg postures, Bypass, TLS failure, and Control filtering."""
    mock = _make_mock(api_version="v2.2")
    for dom in PQC_ACTIVE_DOMAINS:
        sid, _ = await mock.create_dedicated_session("mds", domain=dom)
        all_https = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": 'blade:"HTTPS Inspection"', "time-frame": "all-time"}},
            domain=dom,
            sid=sid,
        )
        no_ctrl = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": 'blade:"HTTPS Inspection" AND NOT type:Control', "time-frame": "all-time"}},
            domain=dom,
            sid=sid,
        )
        assert all_https.data["total"] == 12
        assert no_ctrl.data["total"] == 11

        entries = no_ctrl.data["logs"]
        inspect_entries = [
            e for e in entries if e.get("https_inspection_action") == "Inspect" and "failure_details" not in e
        ]
        kex_pairs = {(e["client_to_gateway_group"], e["gateway_to_server_group"]) for e in inspect_entries}
        assert ("X25519MLKEM768", "X25519MLKEM768") in kex_pairs
        assert ("X25519", "X25519MLKEM768") in kex_pairs
        assert ("X25519MLKEM768", "X25519") in kex_pairs
        assert ("X25519", "X25519") in kex_pairs
        assert ("secp256r1", "secp256r1") in kex_pairs

        bypass_entries = [e for e in entries if e.get("https_inspection_action") == "Bypass"]
        assert len(bypass_entries) == 2
        assert all(
            e["HTTPS_inspection_rule_name"] == f"{dom}_HTTPS_Bypass_Financial" and e.get("bypass_reason")
            for e in bypass_entries
        )
        fail_entries = [e for e in entries if e.get("failure_details")]
        assert len(fail_entries) == 1


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-061-3")
async def test_relative_age_materialization_across_all_time_frames() -> None:
    """Relative-age timestamps materialize cleanly across all rolling-window and custom time frames."""
    mock = _make_mock(api_version="v2.2")
    mock.set_log_reference_time(datetime(2026, 12, 16, 15, 0, 0, tzinfo=UTC))
    sid, _ = await mock.create_dedicated_session("mds", domain="Branch")

    for tf in (
        "last-hour",
        "today",
        "last-24-hours",
        "yesterday",
        "this-week",
        "last-7-days",
        "this-month",
        "last-30-days",
        "all-time",
    ):
        res = await mock.api_call("mds", "show-logs", {"new-query": {"time-frame": tf}}, domain="Branch", sid=sid)
        assert res.success, f"time-frame {tf} failed: {res.error_message}"
        assert res.data["total"] >= 1, f"Expected non-empty slice for {tf}"
        for row in res.data["logs"]:
            assert "relative_age_seconds" not in row
            assert isinstance(row["time"], dict)
            assert row["time"]["iso-8601"].endswith("Z")
            assert isinstance(row["time"]["posix"], int)

    custom_res = await mock.api_call(
        "mds",
        "show-logs",
        {
            "new-query": {
                "time-frame": "custom",
                "custom-start": "2026-12-10T00:00:00Z",
                "custom-end": "2026-12-16T15:00:00Z",
            }
        },
        domain="Branch",
        sid=sid,
    )
    assert custom_res.success and custom_res.data["total"] >= 1


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-062-1")
async def test_layered_logs_overlays_replace_all_json_and_explicit_time(tmp_path: Path) -> None:
    """Layered `logs/` overlays support list upsert, `__replace__`, `all.json`, and explicit timestamps."""
    ov1 = tmp_path / "ov1"
    (ov1 / "logs").mkdir(parents=True)
    explicit_time = {"iso-8601": "2026-12-16T14:30:00Z", "posix": 1797431400000}
    (ov1 / "logs" / "Branch.json").write_text(
        json.dumps(
            [
                {
                    "id": "log-ov-branch-1",
                    "time": explicit_time,
                    "orig": "br-spb-gw-01",
                    "blade": "Firewall",
                    "type": "Log",
                    "action": "Accept",
                }
            ]
        ),
        encoding="utf-8",
    )
    (ov1 / "logs" / "Regional.json").write_text(
        json.dumps(
            {
                "__replace__": True,
                "logs": [
                    {
                        "id": "log-ov-reg-only",
                        "relative_age_seconds": 30,
                        "orig": "reg-nw-cluster",
                        "blade": "Firewall",
                        "type": "Log",
                        "action": "Drop",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (ov1 / "logs" / "all.json").write_text(
        json.dumps(
            [
                {
                    "id": "log-ov-routed",
                    "domain": "Transit",
                    "relative_age_seconds": 60,
                    "orig": "ix-transit-gw-01",
                    "blade": "Firewall",
                    "type": "Log",
                },
                {
                    "id": "log-ov-broadcast",
                    "relative_age_seconds": 90,
                    "orig": "shared-log-gw",
                    "blade": "Firewall",
                    "type": "Log",
                },
            ]
        ),
        encoding="utf-8",
    )

    mock = _make_mock(overlay_dirs=[ov1])
    mock.set_log_reference_time("2026-12-16T15:00:00Z")
    sid_br, _ = await mock.create_dedicated_session("mds", domain="Branch")
    sid_reg, _ = await mock.create_dedicated_session("mds", domain="Regional")
    sid_tr, _ = await mock.create_dedicated_session("mds", domain="Transit")

    res_br = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": "id:log-ov-branch-1", "time-frame": "last-hour"}},
        domain="Branch",
        sid=sid_br,
    )
    assert res_br.success and res_br.data["total"] == 1
    assert res_br.data["logs"][0]["time"] == explicit_time

    res_reg = await mock.api_call(
        "mds", "show-logs", {"new-query": {"time-frame": "all-time"}}, domain="Regional", sid=sid_reg
    )
    assert res_reg.success and res_reg.data["total"] == 1
    assert res_reg.data["logs"][0]["id"] == "log-ov-reg-only"

    res_tr = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": "id:log-ov-routed OR id:log-ov-broadcast", "time-frame": "all-time"}},
        domain="Transit",
        sid=sid_tr,
    )
    assert res_tr.success and res_tr.data["total"] == 2

    bad_ov = tmp_path / "bad_ov"
    (bad_ov / "logs").mkdir(parents=True)
    (bad_ov / "logs" / "all.json").write_text(
        json.dumps([{"id": "bad-1", "domain": "../evil", "relative_age_seconds": 10}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        _make_mock(overlay_dirs=[bad_ov])


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-062-2", "SCN-ITEST-062-3")
async def test_seed_logs_testing_endpoint_snapshot_reset_legacy_subclass_and_https_seam() -> None:
    """`seed_logs`, `POST /__testing__/seed`, snapshot/restore/reset, legacy subclass, and HTTPS seam work end-to-end."""

    # Legacy subclass skipping super().__init__() remains safe via _log_state = None
    class _LegacySubMock(FileReplayApiMock):
        def __init__(self) -> None:
            pass

    legacy = _LegacySubMock()
    assert legacy._log_state is None

    mock = _make_mock(api_version="v2.2")
    snap = mock.snapshot_state()
    mock.set_log_reference_time("2026-12-16T15:00:00Z")
    mock.seed_logs(
        "Branch",
        [{"orig": "br-spb-gw-01", "blade": "Firewall", "type": "Log", "action": "Drop", "relative_age_seconds": 10}],
        replace=True,
    )
    sid, _ = await mock.create_dedicated_session("mds", domain="Branch")
    seeded_res = await mock.api_call(
        "mds", "show-logs", {"new-query": {"time-frame": "all-time"}}, domain="Branch", sid=sid
    )
    assert seeded_res.success and seeded_res.data["total"] == 1

    # Snapshot restore reverts logs, cursors, and reference_time
    mock.restore_state(snap)
    sid2, _ = await mock.create_dedicated_session("mds", domain="Branch")
    restored_res = await mock.api_call(
        "mds", "show-logs", {"new-query": {"time-frame": "all-time"}}, domain="Branch", sid=sid2
    )
    assert restored_res.success and restored_res.data["total"] == 27

    # restore_state with legacy snapshot (log_state=None) resets cleanly
    snap.log_state = None
    mock.seed_logs(
        "Branch", [{"id": "log-temp-1", "orig": "br-spb-gw-01", "blade": "Firewall", "type": "Log"}], replace=True
    )
    mock.restore_state(snap)
    sid3, _ = await mock.create_dedicated_session("mds", domain="Branch")
    assert (
        await mock.api_call("mds", "show-logs", {"new-query": {"time-frame": "all-time"}}, domain="Branch", sid=sid3)
    ).data["total"] == 27

    # reset() reverts to clean baseline
    mock.seed_logs(
        "Branch", [{"id": "log-temp-2", "orig": "br-spb-gw-01", "blade": "Firewall", "type": "Log"}], replace=True
    )
    mock.reset()
    sid4, _ = await mock.create_dedicated_session("mds", domain="Branch")
    assert (
        await mock.api_call("mds", "show-logs", {"new-query": {"time-frame": "all-time"}}, domain="Branch", sid=sid4)
    ).data["total"] == 27

    # Real HTTPS seam through CheckPointReplayHttpServer
    token = "wave-m3-secret-token"
    async with CheckPointReplayHttpServer(
        api_mock=mock,
        enable_test_control=True,
        test_control_token=token,
    ) as srv:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_ctx)) as http:
            root_url = srv.base_url.removesuffix("/web_api")
            # Unauthorized /__testing__/seed -> 401
            async with http.post(f"{root_url}/__testing__/seed", json={"domain": "Branch", "logs": []}) as r401:
                assert r401.status == 401

            headers = {"X-Arodonata-Test-Token": token}
            # System Data rejected -> 400
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={"domain": "System Data", "logs": []},
            ) as r400:
                assert r400.status == 400

            # Authorized log + reference_time seeding -> 200
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={
                    "domain": "Branch",
                    "replace": False,
                    "reference_time": "2026-12-16T15:00:00Z",
                    "logs": [
                        {
                            "id": "log-https-seam-001",
                            "relative_age_seconds": 5,
                            "orig": "br-spb-gw-01",
                            "blade": "HTTPS Inspection",
                            "type": "Log",
                            "action": "Accept",
                        }
                    ],
                },
            ) as r200:
                assert r200.status == 200
                body = await r200.json()
                assert body["seeded_count"] == 1 and body["reference_time"] == "2026-12-16T15:00:00Z"

            # Real /web_api/login + /web_api/show-logs (new-query -> query-id)
            async with http.post(
                f"{srv.base_url}/login",
                json={"api-key": "dummy-key", "domain": "Branch"},
            ) as r_login:
                assert r_login.status == 200
                http_sid = (await r_login.json())["sid"]

            api_headers = {"X-chkp-sid": http_sid}
            async with http.post(
                f"{srv.base_url}/show-logs",
                headers=api_headers,
                json={
                    "new-query": {
                        "filter": 'blade:"HTTPS Inspection" AND NOT type:Control',
                        "time-frame": "all-time",
                        "max-logs-per-request": 5,
                    }
                },
            ) as r_p1:
                assert r_p1.status == 200
                p1_json = await r_p1.json()
                assert p1_json["total"] == 12 and p1_json["logs-count"] == 5
                assert p1_json["logs"][0]["id"] == "log-https-seam-001"
                http_qid = p1_json["query-id"]

            async with http.post(
                f"{srv.base_url}/show-logs",
                headers=api_headers,
                json={"query-id": http_qid},
            ) as r_p2:
                assert r_p2.status == 200
                p2_json = await r_p2.json()
                assert p2_json["from"] == 6 and p2_json["to"] == 10


@pytest.mark.asyncio
@pytest.mark.spec("SCN-ITEST-061-4")
async def test_builtin_vpn_ike_logs_pqc_and_classical_correlation_and_https_seam() -> None:
    """PQC-active domains expose 5 canonical R82.20 `blade:"VPN"` IKE logs each with ClusterXL Active-Up
    `orig` fidelity (EA-049), `blade:"IPsec VPN"` returns 0, and the built-in `vpn tu tlist` SPIs align."""
    mock = _make_mock(api_version="v2.2")
    total_vpn_ike = 0
    domain_octets = {"Branch": 10, "Perimeter": 40, "DC_Pod": 70, "Partner_DMZ": 90}
    legacy_keys = {"ike_methods", "ike_phase", "ike_version", "message"}

    for dom_idx, dom in enumerate(PQC_ACTIVE_DOMAINS, start=1):
        sid, _ = await mock.create_dedicated_session("mds", domain=dom)
        vpn_res = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": 'blade:"VPN"', "time-frame": "all-time"}},
            domain=dom,
            sid=sid,
        )
        assert vpn_res.success and vpn_res.data["total"] == 5
        total_vpn_ike += vpn_res.data["total"]

        expected_peer_ip = f"198.51.101.{10 + dom_idx}"
        expected_peer_gw = f"Peer_{dom}_External_GW_01"
        expected_ike_ids = f"<10.{domain_octets[dom]}.0.0/24><198.51.101.0/24>"

        # Canonical R82.20 schema checks on every blade:"VPN" record
        by_tunnel: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in vpn_res.data["logs"]:
            assert row["vpn_feature_name"] == "IKE"
            assert row["action"] == "Key Install"
            assert row["scheme"] == "IKEv2 [UDP (IPv4)]"
            assert row["peer_gateway"] == expected_peer_ip
            assert row["peer_gateway_attr"] == [{"isCHKPObject": "true", "resolved": expected_peer_gw}]
            assert isinstance(row["methods"], list) and all(isinstance(m, str) for m in row["methods"])
            assert legacy_keys.isdisjoint(row.keys())
            by_tunnel.setdefault((row["orig"], row["cookiei"]), []).append(row)
        assert len(by_tunnel) == 2

        pqc_group = next(rows for rows in by_tunnel.values() if len(rows) == 3)
        cls_group = next(rows for rows in by_tunnel.values() if len(rows) == 2)

        pqc_init = next(r for r in pqc_group if "IKE_SA_INIT" in r["description"])
        pqc_inter = next(r for r in pqc_group if "IKE_INTERMEDIATE" in r["description"])
        pqc_auth = next(r for r in pqc_group if "Auth exchange completed" in r["description"])

        assert "cookier" not in pqc_init and "ike_ids" not in pqc_init
        assert pqc_init["methods"] == ["ENC: AES-256.", "INTEG: HMAC-SHA2-256.", "KE: Group 14 (2048 bit)."]
        assert pqc_inter["cookier"] == pqc_auth["cookier"]
        assert pqc_inter["methods"] == ["AKE1: ML-KEM 1024."]
        assert pqc_auth["srckeyid"].startswith("0x") and pqc_auth["dstkeyid"].startswith("0x")
        assert pqc_auth["ike_ids"] == expected_ike_ids
        assert pqc_auth["community"] == f"VPN_Meshed_{dom}_PQC"
        assert pqc_auth["methods"] == ["ENC: AES-256.", "INTEG: HMAC-SHA2-256."]

        cls_init = next(r for r in cls_group if "IKE_SA_INIT" in r["description"])
        cls_auth = next(r for r in cls_group if "Auth exchange completed" in r["description"])
        assert "cookier" not in cls_init and "ike_ids" not in cls_init
        assert cls_init["methods"] == ["ENC: AES-256.", "INTEG: HMAC-SHA2-384.", "KE: Group 19 (256 bit ECP)."]
        assert "cookier" in cls_auth and cls_auth["ike_ids"] == expected_ike_ids
        assert cls_auth["srckeyid"].startswith("0x") and cls_auth["dstkeyid"].startswith("0x")
        assert cls_auth["community"] == f"VPN_Star_{dom}_Hub"
        assert cls_auth["methods"] == ["ENC: AES-256.", "INTEG: HMAC-SHA2-384."]

        # SPI correlation with the built-in `vpn tu tlist` responder for this domain (EA-049)
        assert pqc_auth["srckeyid"] == f"0x{dom_idx:02x}11aa01"
        assert pqc_auth["dstkeyid"] == f"0x{dom_idx:02x}22bb01"
        tlist_meta = GatewayFixtureMetadata(node_name=f"{dom.lower()}-gw-tlist", domain=dom, version="R82.20")
        tlist_hit = render_builtin_cli_command(
            tlist_meta.node_name,
            command="vpn tu tlist",
            command_key="vpn_tu_tlist",
            metadata=tlist_meta,
        )
        assert tlist_hit is not None
        tlist_out, _tlist_err, tlist_rc = tlist_hit
        assert tlist_rc == 0
        assert pqc_auth["srckeyid"] in tlist_out and pqc_auth["dstkeyid"] in tlist_out
        assert cls_auth["srckeyid"] in tlist_out and cls_auth["dstkeyid"] in tlist_out

        # ClusterXL Active-Up orig fidelity (EA-049): the Perimeter ClusterXL PQC logs attribute to the
        # active member `perim-edge-1a`; the parent cluster object name never appears as `orig`.
        if dom == "Perimeter":
            assert {r["orig"] for r in pqc_group} == {"perim-edge-1a"}
            assert all(r["orig"] != "perim-edge-cluster" for r in vpn_res.data["logs"])

        # Explicit field filters (cookiei, srckeyid, methods wildcard & exact, peer_gateway IP, peer_gateway_attr)
        for flt, expected_total in (
            (f"cookiei:{pqc_init['cookiei']}", 3),
            (f"srckeyid:{pqc_auth['srckeyid']}", 1),
            ('methods:"*ML-KEM*"', 1),
            ('methods:"AKE1: ML-KEM 1024."', 1),
            (f'peer_gateway_attr:"{expected_peer_gw}"', 5),
            (f"peer_gateway:{expected_peer_ip}", 5),
            ('"ML-KEM 1024"', 1),
            (f'"{expected_peer_gw}"', 5),
        ):
            q_res = await mock.api_call(
                "mds",
                "show-logs",
                {"new-query": {"filter": flt, "time-frame": "all-time"}},
                domain=dom,
                sid=sid,
            )
            assert q_res.success and q_res.data["total"] == expected_total, f"{dom} filter {flt!r} -> {q_res.data}"

        # blade:"IPsec VPN" returns 0; blade:"VPN-1 & FireWall-1" remains intact (2 Encrypt/Decrypt)
        ipsec_res = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": 'blade:"IPsec VPN"', "time-frame": "all-time"}},
            domain=dom,
            sid=sid,
        )
        assert ipsec_res.success and ipsec_res.data["total"] == 0

        fw_vpn_res = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": 'blade:"VPN-1 & FireWall-1"', "time-frame": "all-time"}},
            domain=dom,
            sid=sid,
        )
        assert fw_vpn_res.success and fw_vpn_res.data["total"] == 2
        assert {e["action"] for e in fw_vpn_res.data["logs"]} == {"Encrypt", "Decrypt"}

    assert total_vpn_ike == 20

    # Deeply nested Mapping fails closed without RecursionError
    deep: Any = "needle"
    for _ in range(25):
        deep = {"k": deep}
    assert not matches_log_filter({"peer_gateway_attr": deep}, compile_log_filter('peer_gateway_attr:"needle"'))

    # Non-PQC domain has 0 blade:"VPN" IKE records
    sid_reg, _ = await mock.create_dedicated_session("mds", domain="Regional")
    reg_vpn = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": 'blade:"VPN"', "time-frame": "all-time"}},
        domain="Regional",
        sid=sid_reg,
    )
    assert reg_vpn.success and reg_vpn.data["total"] == 0

    # Real HTTPS seam verification
    async with CheckPointReplayHttpServer(api_mock=_make_mock(api_version="v2.2")) as srv:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_ctx)) as http:
            async with http.post(f"{srv.base_url}/login", json={"api-key": "dummy-key", "domain": "Branch"}) as r_login:
                assert r_login.status == 200
                http_sid = (await r_login.json())["sid"]
            api_headers = {"X-chkp-sid": http_sid}
            async with http.post(
                f"{srv.base_url}/show-logs",
                headers=api_headers,
                json={"new-query": {"filter": 'blade:"VPN"', "time-frame": "all-time"}},
            ) as r_vpn:
                assert r_vpn.status == 200
                assert (await r_vpn.json())["total"] == 5
            async with http.post(
                f"{srv.base_url}/show-logs",
                headers=api_headers,
                json={"new-query": {"filter": 'blade:"IPsec VPN"', "time-frame": "all-time"}},
            ) as r_ipsec:
                assert r_ipsec.status == 200
                assert (await r_ipsec.json())["total"] == 0
            async with http.post(
                f"{srv.base_url}/show-logs",
                headers=api_headers,
                json={"new-query": {"filter": '"ML-KEM 1024"', "time-frame": "all-time"}},
            ) as r_ft:
                assert r_ft.status == 200
                assert (await r_ft.json())["total"] == 1
            # ClusterXL Active-Up orig fidelity through the authenticated HTTPS seam (EA-049)
            async with http.post(
                f"{srv.base_url}/login", json={"api-key": "dummy-key", "domain": "Perimeter"}
            ) as r_login_p:
                assert r_login_p.status == 200
                http_sid_p = (await r_login_p.json())["sid"]
            async with http.post(
                f"{srv.base_url}/show-logs",
                headers={"X-chkp-sid": http_sid_p},
                json={"new-query": {"filter": 'blade:"VPN"', "time-frame": "all-time"}},
            ) as r_vpn_p:
                assert r_vpn_p.status == 200
                p_json = await r_vpn_p.json()
                assert p_json["total"] == 5
                assert {e["orig"] for e in p_json["logs"]} == {"perim-edge-1a", "perim-dmz-gw-01"}
                assert all(e["orig"] != "perim-edge-cluster" for e in p_json["logs"])


@pytest.mark.spec("SCN-ITEST-061-2")
async def test_show_logs_spaced_and_tab_filters_and_fail_closed_dangling_colon() -> None:
    """SCN-ITEST-061-2 (DA-026): spaced/tabbed `field: value` queries match canonical fixtures; dangling `field:` fails closed."""
    from arodonata.testing._replay_log_filter import LogFilterSyntaxError, compile_log_filter

    mock = _make_mock(api_version="v2.2")
    sid, _ = await mock.create_dedicated_session("mds", domain="Branch")

    # All documented spaced and tab-separated queries must succeed and match deterministic fixture counts
    for flt, min_expected in (
        ('blade:"HTTPS Inspection" AND NOT type:Control', 1),
        ('client_to_gateway_group: "X25519MLKEM768"', 1),
        ('gateway_to_server_group: "X25519MLKEM768"', 1),
        ('https_inspection_action: "Bypass"', 1),
        ('action: "Drop" AND blade:"HTTPS Inspection"', 1),
        ('action: "Reject"', 1),
        ('action: "Accept" AND blade:"HTTPS Inspection"', 1),
        ('blade:\t"HTTPS Inspection"', 1),
    ):
        res = await mock.api_call(
            "mds",
            "show-logs",
            {"new-query": {"filter": flt, "time-frame": "all-time"}},
            domain="Branch",
            sid=sid,
        )
        assert res.success, f"Filter failed: {flt!r} -> {res}"
        assert res.data["total"] >= min_expected, f"Filter returned 0: {flt!r}"

    # Verify Bypass record carries canonical type="Session" + https_inspection_action="Bypass"
    bypass_res = await mock.api_call(
        "mds",
        "show-logs",
        {"new-query": {"filter": 'https_inspection_action: "Bypass"', "time-frame": "all-time"}},
        domain="Branch",
        sid=sid,
    )
    assert bypass_res.success and bypass_res.data["logs"]
    assert all(
        row.get("type") == "Session" and row.get("https_inspection_action") == "Bypass"
        for row in bypass_res.data["logs"]
    )

    # Dangling `field:` before EOF, `)`, newline, case-insensitive boolean operators, or next `other:` must fail closed
    for bad_expr in (
        "action:",
        "action:   ",
        "(action: )",
        "action:\nAccept",
        "action: AND blade:VPN",
        "action: and blade:VPN",
        "action: or blade:VPN",
        "action: not blade:VPN",
        "action: blade:VPN",
    ):
        with pytest.raises(LogFilterSyntaxError):
            compile_log_filter(bad_expr)
