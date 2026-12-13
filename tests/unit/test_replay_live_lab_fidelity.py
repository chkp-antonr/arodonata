"""Unit tests verifying live-lab replay dataset fidelity and Example 03 domain normalization (`REQ-ITEST-028`)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from arodonata.core.models.assets import Asset, classify_asset_platform, classify_asset_role
from arodonata.core.services.topology.route_parsers import parse_combined_cli_routes_with_status
from arodonata.testing.dataset_generator import ensure_enterprise_raw_dataset
from arodonata.testing.replay_mock import FileReplayApiMock, FileReplayCliMock


@pytest.mark.spec("SCN-ITEST-028-1")
def test_scn_itest_028_1_live_lab_platform_shapes_in_replay_dataset() -> None:
    """SCN-ITEST-028-1: Replay dataset covers ElasticXL, VSNext VGW, vs_slot_obj, Virtual Switch, DLS, CPVersion, and Sync."""
    root = ensure_enterprise_raw_dataset()

    # 1. show-mdss exposes nested CPVersion dicts
    mdss_payload = json.loads((root / "mds" / "show-mdss.json").read_text(encoding="utf-8"))
    for mds_raw in mdss_payload["objects"]:
        assert isinstance(mds_raw["version"], dict)
        assert mds_raw["version"]["type"] == "CPVersion"
        parsed_mds = Asset.from_cp_dict("mds", "System Data", mds_raw)
        assert parsed_mds.version == "R82.20"

    # 2. DC_Pod: ElasticXL simple-gateway, unlinked VSNext VGW, and Virtual Switch
    dc_pod_gws = json.loads(
        (root / "domains" / "DC_Pod" / "show-gateways-and-servers.json").read_text(encoding="utf-8")
    )["objects"]
    dc_pod_by_name = {obj["name"]: obj for obj in dc_pod_gws}

    exl_smo = Asset.from_cp_dict("mds", "DC_Pod", dc_pod_by_name["dc-pod-exl-smo-01"])
    assert exl_smo.type == "simple-gateway"
    assert exl_smo.hardware == "ElasticXL"
    assert classify_asset_platform(exl_smo) == "elasticxl"

    vgw_exl = Asset.from_cp_dict("mds", "DC_Pod", dc_pod_by_name["dc-pod-vgw-exl-01"])
    assert vgw_exl.type == "simple-gateway"
    assert vgw_exl.hardware == "Open server"
    assert vgw_exl.parent_uid is None and vgw_exl.parent_asset_id is None

    vsw207 = Asset.from_cp_dict("mds", "DC_Pod", dc_pod_by_name["dc-pod-vsw207"])
    assert classify_asset_role(vsw207) == "virtual_switch"
    assert vsw207.is_policy_target is False

    # 3. DC_Spine: Domain Log Server (*_dls), cross-domain vs_slot_obj, member-only ClusterXL Sync
    dc_spine_gws = json.loads(
        (root / "domains" / "DC_Spine" / "show-gateways-and-servers.json").read_text(encoding="utf-8")
    )["objects"]
    dc_spine_by_name = {obj["name"]: obj for obj in dc_spine_gws}

    dls = Asset.from_cp_dict("mds", "DC_Spine", dc_spine_by_name["dc-spine-dls"])
    assert classify_asset_role(dls) == "log_server"
    assert dls.is_policy_target is False

    slot_obj = dc_spine_by_name["dc-vsx-chassis-01_db-seg-vs-vault-01"]
    assert slot_obj["type"] == "vs_slot_obj"
    assert slot_obj["vsid"] == 51
    assert slot_obj["target-domain"] == "DB_Seg"

    cluster_obj = dc_spine_by_name["dc-spine-core-cluster"]
    m1_obj = dc_spine_by_name["dc-spine-core-1a"]
    m2_obj = dc_spine_by_name["dc-spine-core-1b"]
    assert all("Sync" not in str(i.get("name") or "") for i in cluster_obj.get("interfaces", []))
    assert any(i.get("name") == "eth3-Sync" for i in m1_obj.get("interfaces", []))
    assert any(i.get("name") == "eth3-Sync" for i in m2_obj.get("interfaces", []))


@pytest.mark.spec("SCN-ITEST-028-2")
@pytest.mark.asyncio
async def test_scn_itest_028_2_realistic_cli_and_show_global_domain_selector() -> None:
    """SCN-ITEST-028-2: FileReplayApiMock rejects `{}` show-global-domain and CLI fixtures model R81.20/R82+/IPv6/VSID 500."""
    root = ensure_enterprise_raw_dataset()
    cli_mock = FileReplayCliMock(root)
    api_mock = FileReplayApiMock(root, cli_mock=cli_mock)

    # 1. show-global-domain requires explicit name/uid selector
    bad_global = await api_mock.api_call("mds", "show-global-domain", {})
    assert not bad_global.success
    assert bad_global.status_code == 400
    assert bad_global.error_code == "generic_err_missing_required_parameters"

    ok_global = await api_mock.api_call("mds", "show-global-domain", {"name": "Global", "details-level": "full"})
    assert ok_global.success
    assert ok_global.data["name"] == "Global"

    # 2. VSID 500 Virtual Switch is present in vsx stat -l but excluded from list_virtual_systems()
    stat_text = (root / "cli" / "dc-pod-vsx-local-01__vsx_stat_l.txt").read_text(encoding="utf-8")
    assert "VSID:            500" in stat_text
    vs_list = cli_mock.list_virtual_systems("dc-pod-vsx-local-01")
    assert all(vsid != 500 for vsid, _ in vs_list)

    # 3. ElasticXL SMO fixture emits R82+ cost None, proto 7, IPv6, and wrapped IPv6 BGP peer
    exl_raw = cli_mock.get_raw_cli_stdout("dc-pod-exl-smo-01", None)
    assert exl_raw is not None
    assert "cost None" in exl_raw and "proto 7" in exl_raw
    exl_routes, _ = parse_combined_cli_routes_with_status(exl_raw)
    assert any(
        r.ip_version == 6 and str(r.destination) == "2001:db8:242::/48" and r.source_type == "bgp_route"
        for r in exl_routes
    )

    # 4. VSNext VGW fixture emits R81.20 via 0.0.0.0 -> nexthop=None and proto 7
    vgw_raw = cli_mock.get_raw_cli_stdout("dc-pod-vgw-exl-01", None)
    assert vgw_raw is not None
    assert "via 0.0.0.0" in vgw_raw and "proto 7" in vgw_raw
    vgw_routes, _ = parse_combined_cli_routes_with_status(vgw_raw)
    assert any(str(r.destination) == "0.0.0.0/0" and r.nexthop is None for r in vgw_routes)

    # 5. VSX VS 1 kernel noise (wrpj0, br500, cpfifo_0, 192.168.196.0/28, fd9a::1ffe::/112) is filtered out
    vs1_raw = cli_mock.get_raw_cli_stdout("dc-pod-vsx-local-01", 1)
    assert vs1_raw is not None
    assert "192.168.196.0/28" in vs1_raw and "fd9a:1234:5678:1ffe::/112" in vs1_raw
    vs1_routes, _ = parse_combined_cli_routes_with_status(vs1_raw)
    assert not any(
        str(r.destination) in ("192.168.196.0/28", "10.199.0.0/24", "192.0.2.0/30", "fd9a:1234:5678:1ffe::/112")
        for r in vs1_routes
    )


@pytest.mark.spec("SCN-ITEST-028-3")
@pytest.mark.asyncio
async def test_scn_itest_028_3_example_03_normalizes_empty_domain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SCN-ITEST-028-3: examples/03_gateway_relationships.py normalizes EXAMPLE_DOMAIN='' to None."""
    ex_path = Path(__file__).resolve().parents[2] / "examples" / "03_gateway_relationships.py"
    spec = importlib.util.spec_from_file_location("arodonata_example_03", ex_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.chdir(tmp_path)
    spec.loader.exec_module(mod)

    observed_domains: list[str | None] = []

    class _FakeClient:
        def __init__(self, *, settings: Any) -> None:
            _ = settings

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get_gateways(self, *, domain: str | None = None, cache_mode: str = "smart") -> list[Asset]:
            _ = cache_mode
            observed_domains.append(domain)
            return []

    monkeypatch.setattr(mod, "ArodonataSettings", lambda: object())
    monkeypatch.setattr(mod, "ArodonataClient", _FakeClient)

    for raw_env in ("", "   "):
        monkeypatch.setenv("EXAMPLE_DOMAIN", raw_env)
        await mod.main()

    assert observed_domains == [None, None]
