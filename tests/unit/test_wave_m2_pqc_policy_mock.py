"""Unit and HTTPS seam tests for Wave M2 Dataset v1.4.0 and PQC/HTTPS/VPN/CA Management API emulation."""

from __future__ import annotations

import json
from pathlib import Path

import aiohttp
import pytest

from arodonata.testing import FileReplayApiMock
from arodonata.testing.dataset_generator import DATASET_VERSION, ensure_enterprise_raw_dataset
from arodonata.testing.mock_server import CheckPointReplayHttpServer


@pytest.mark.spec("SCN-ITEST-059-1")
def test_dataset_v140_pqc_counts_and_non_collision_invariants() -> None:
    """Dataset v1.4.0 preserves all 9 legacy counts, adds PQC/HTTPS/VPN/CA counts, and avoids collisions."""
    root = ensure_enterprise_raw_dataset()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == DATASET_VERSION == "1.5.5"
    counts = manifest["counts"]

    assert counts["total_domains"] == 10
    assert counts["user_domains"] == 9
    assert counts["total_assets"] == 346
    assert counts["policy_enforcing_gateways"] == 317
    assert counts["total_network_objects"] == 2951
    assert counts["total_service_objects"] == 210
    assert counts["total_access_rules"] == 1050
    assert counts["total_nat_rules"] == 120
    assert counts["total_cli_targets"] == 327

    for key in (
        "total_https_layers",
        "total_https_rules",
        "total_multiple_key_exchanges",
        "total_vpn_communities_meshed",
        "total_vpn_communities_star",
        "total_vpn_communities_remote_access",
        "total_trusted_cas",
        "total_external_trusted_cas",
        "total_opsec_trusted_cas",
        "total_interoperable_devices",
    ):
        assert counts[key] > 0, f"Expected positive count for {key}"

    # No collision with "Branch_HTTPS"
    br_https = json.loads((root / "domains" / "Branch" / "show-https-layers.json").read_text(encoding="utf-8"))
    names = {layer["name"] for layer in br_https["https-layers"]}
    assert "Branch_Standard_Pkg HTTPS" in names
    assert "Branch_HTTPS" not in names

    # uid-perimeter-bulk-host-001 must NOT be referenced in Perimeter HTTPS rulebase
    perim_rb_text = (root / "domains" / "Perimeter" / "show-https-rulebase.json").read_text(encoding="utf-8")
    assert "uid-perimeter-bulk-host-001" not in perim_rb_text


@pytest.mark.spec("SCN-ITEST-059-2")
@pytest.mark.asyncio
async def test_all_pqc_https_vpn_ca_plural_and_singular_commands() -> None:
    """All 11 plural/rulebase and 7 singular PQC/HTTPS/VPN/CA/Interoperable commands work under contract enforcement."""
    api = FileReplayApiMock(api_version="v2.2", enforce_api_contract=True)
    sid, _ = await api.create_dedicated_session("mds", "Branch")

    # 1. Plural listings with pagination, details-level, and filter
    plural_cmds = (
        ("show-https-layers", "https-layers"),
        ("show-multiple-key-exchanges-objects", "objects"),
        ("show-vpn-communities-meshed", "objects"),
        ("show-vpn-communities-star", "objects"),
        ("show-vpn-communities-remote-access", "objects"),
        ("show-trusted-cas", "objects"),
        ("show-external-trusted-cas", "objects"),
        ("show-opsec-trusted-cas", "objects"),
        ("show-interoperable-devices", "objects"),
    )
    for cmd, col_key in plural_cmds:
        res_full = await api.api_call("mds", cmd, {"details-level": "full", "limit": 10}, domain="Branch", sid=sid)
        assert res_full.success, f"{cmd} failed: {res_full.error_message}"
        assert res_full.data["total"] >= 1
        assert len(res_full.data[col_key]) >= 1

        res_uid = await api.api_call(
            "mds", cmd, {"details-level": "uid", "limit": 1, "offset": 0}, domain="Branch", sid=sid
        )
        assert res_uid.success
        assert list(res_uid.data[col_key][0].keys()) == ["uid"]

    # Filter substring matching
    mke_filtered = await api.api_call(
        "mds",
        "show-multiple-key-exchanges-objects",
        {"filter": "MLKEM768", "details-level": "full"},
        domain="Branch",
        sid=sid,
    )
    assert mke_filtered.success and mke_filtered.data["total"] == 1
    assert mke_filtered.data["objects"][0]["additional-key-exchange-1-methods"] == "kyber-768"

    # 2. HTTPS layer & rulebase (with filter)
    lyr = await api.api_call(
        "mds",
        "show-https-layer",
        {"name": "Branch_Standard_Pkg HTTPS", "details-level": "full"},
        domain="Branch",
        sid=sid,
    )
    assert lyr.success and lyr.data["name"] == "Branch_Standard_Pkg HTTPS"

    rb = await api.api_call(
        "mds", "show-https-rulebase", {"name": "Branch_Standard_Pkg HTTPS", "limit": 20}, domain="Branch", sid=sid
    )
    assert rb.success and rb.data["total"] == 2

    rb_bypass = await api.api_call(
        "mds",
        "show-https-rulebase",
        {"name": "Branch_Standard_Pkg HTTPS", "filter": "Bypass"},
        domain="Branch",
        sid=sid,
    )
    assert rb_bypass.success and rb_bypass.data["total"] == 1

    # 3. All 7 singular commands (hit + 404 miss)
    singular_cases = (
        ("show-multiple-key-exchanges", "MKE_Branch_Hybrid_DH14_MLKEM768"),
        ("show-vpn-community-meshed", "VPN_Meshed_Branch_PQC"),
        ("show-vpn-community-star", "VPN_Star_Branch_Hub"),
        ("show-vpn-community-remote-access", "VPN_RemoteAccess_Branch"),
        ("show-external-trusted-ca", "ExtCA_Branch_Partner_Root"),
        ("show-opsec-trusted-ca", "OPSEC_CA_Branch_SIEM"),
        ("show-interoperable-device", "Peer_Branch_External_GW_01"),
    )
    for cmd, name in singular_cases:
        hit = await api.api_call("mds", cmd, {"name": name, "details-level": "full"}, domain="Branch", sid=sid)
        assert hit.success, f"{cmd} hit failed: {hit.error_message}"
        assert hit.data["name"] == name

        miss = await api.api_call("mds", cmd, {"name": "does-not-exist-xyz"}, domain="Branch", sid=sid)
        assert not miss.success and miss.status_code == 404
        assert miss.error_code == "generic_err_object_not_found"


@pytest.mark.spec("SCN-ITEST-059-3")
@pytest.mark.asyncio
async def test_v19_vs_v22_contract_gating_for_pqc_and_ca_commands() -> None:
    """`ApiContractChecker` rejects `v2+`-only PQC/CA commands on `v1.9` and serves them on `v2.2`."""
    api_v19 = FileReplayApiMock(api_version="v1.9", enforce_api_contract=True)
    sid19, _ = await api_v19.create_dedicated_session("mds", "Branch")

    v2_only_cmds = (
        ("show-multiple-key-exchanges-objects", {}),
        ("show-multiple-key-exchanges", {"name": "MKE_Branch_Hybrid_DH14_MLKEM768"}),
        ("show-trusted-cas", {}),
        ("show-external-trusted-cas", {}),
        ("show-opsec-trusted-cas", {}),
    )
    for cmd, payload in v2_only_cmds:
        res = await api_v19.api_call("mds", cmd, payload, domain="Branch", sid=sid19)
        assert not res.success, f"Expected {cmd} to be rejected on v1.9"

    # v1.9 still serves HTTPS and VPN community commands cleanly
    vpn_res = await api_v19.api_call("mds", "show-vpn-communities-meshed", {}, domain="Branch", sid=sid19)
    assert vpn_res.success and vpn_res.data["total"] >= 1


@pytest.mark.spec("SCN-ITEST-059-4")
@pytest.mark.asyncio
async def test_https_vpn_where_used_delete_blocking_seeding_and_https_seam(tmp_path: Path) -> None:
    """HTTPS rules and VPN communities integrate with `where-used`, delete blocking, overlays, seeding, and snapshot/reset."""
    api = FileReplayApiMock(api_version="v2.2", enforce_api_contract=True)
    sid, _ = await api.create_dedicated_session("mds", "Branch")

    # 1. Trusted CA referenced in HTTPS rulebase `certificate` appears in where-used
    wu_ca = await api.api_call("mds", "where-used", {"uid": "uid-tca-branch-https-inspect"}, domain="Branch", sid=sid)
    assert wu_ca.success
    assert len(wu_ca.data["used-directly"]["https-rules"]) >= 1
    assert "certificate" in wu_ca.data["used-directly"]["https-rules"][0]["rule-columns"]

    # 2. Multiple Key Exchanges object referenced in Meshed VPN community appears in where-used
    wu_mke = await api.api_call("mds", "where-used", {"uid": "uid-mke-branch-pqc768"}, domain="Branch", sid=sid)
    assert wu_mke.success
    used_obj_uids = {o["uid"] for o in wu_mke.data["used-directly"]["objects"]}
    assert "uid-vpn-meshed-branch-pqc" in used_obj_uids

    # 3. Host referenced in HTTPS rule blocks deletion
    del_host = await api.api_call("mds", "delete-host", {"uid": "uid-br-host-srv-002"}, domain="Branch", sid=sid)
    assert not del_host.success
    assert del_host.error_code == "generic_err_object_cannot_be_deleted"

    # 4. seed_domain_object supports show-https-layers and PQC collections + snapshot/restore isolation
    snap = api.snapshot_state()
    api.seed_domain_object(
        "Branch",
        "show-https-layers",
        {"uid": "uid-https-seeded-01", "name": "Seeded_HTTPS_Layer", "type": "https-layer"},
    )
    seeded = await api.api_call("mds", "show-https-layer", {"name": "Seeded_HTTPS_Layer"}, domain="Branch")
    assert seeded.success and seeded.data["uid"] == "uid-https-seeded-01"

    api.restore_state(snap)
    sid2, _ = await api.create_dedicated_session("mds", "Branch")
    after_restore = await api.api_call(
        "mds", "show-https-layer", {"name": "Seeded_HTTPS_Layer"}, domain="Branch", sid=sid2
    )
    assert not after_restore.success and after_restore.status_code == 404

    # 5. HTTPS seam verification via CheckPointReplayHttpServer
    server = CheckPointReplayHttpServer(api_mock=FileReplayApiMock(api_version="v2.2"))
    await server.start()
    try:
        base_url = f"https://{server.host}:{server.port}"
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
            async with session.post(
                f"{base_url}/web_api/login", json={"user": "admin", "password": "pw", "domain": "Branch"}
            ) as r:
                http_sid = (await r.json())["sid"]
            async with session.post(
                f"{base_url}/web_api/show-multiple-key-exchanges-objects",
                json={"details-level": "full"},
                headers={"X-chkp-sid": http_sid},
            ) as r:
                assert r.status == 200
                data = await r.json()
                assert data["total"] == 3
    finally:
        await server.stop()


@pytest.mark.spec("SCN-ITEST-059-5")
@pytest.mark.asyncio
async def test_r8220_vpn_community_remote_access_nested_encryption_and_star_stale_mke() -> None:
    """`vpn-community-remote-access` nests `"encryption"` and even-domain `vpn-community-star` keeps stale MKE."""
    api = FileReplayApiMock(api_version="v2.2", enforce_api_contract=True)

    # 1. vpn-community-remote-access nests encryption-method / ike-phase-1 / ike-phase-2 under "encryption"
    sid_br, _ = await api.create_dedicated_session("mds", "Branch")
    ra = await api.api_call(
        "mds",
        "show-vpn-community-remote-access",
        {"name": "VPN_RemoteAccess_Branch", "details-level": "full"},
        domain="Branch",
        sid=sid_br,
    )
    assert ra.success
    assert "encryption-method" not in ra.data
    assert "encryption-suite" not in ra.data
    enc = ra.data["encryption"]
    assert enc["encryption-method"] == "ikev2 only"
    assert enc["ike-phase-1"]["encryption-algorithm"] == "aes-256"
    assert enc["ike-phase-1"]["diffie-hellman-group"] == "group-14"
    assert enc["ike-phase-2"]["ike-p2-use-pfs"] is True

    # Filter on nested encryption-method still matches
    ra_filt = await api.api_call(
        "mds",
        "show-vpn-communities-remote-access",
        {"filter": "ikev2", "details-level": "full"},
        domain="Branch",
        sid=sid_br,
    )
    assert ra_filt.success and ra_filt.data["total"] == 1

    # 2. vpn-community-star on even domains (Perimeter, Partner_DMZ) has use-multiple-key-exchanges=False + populated MKE
    for dom in ("Perimeter", "Partner_DMZ"):
        sid, _ = await api.create_dedicated_session("mds", dom)
        star = await api.api_call(
            "mds",
            "show-vpn-community-star",
            {"name": f"VPN_Star_{dom}_Hub", "details-level": "full"},
            domain=dom,
            sid=sid,
        )
        assert star.success
        p1 = star.data["ike-phase-1"]
        assert p1["use-multiple-key-exchanges"] is False
        assert p1["multiple-key-exchanges"]["uid"] == f"uid-mke-{dom.lower()}-pqc1024"

        # where-used gates on use-multiple-key-exchanges is True: the additive meshed PQC_Ready community
        # references uid-mke-<dom>-pqc1024 actively, while the star hub keeps it stale (not referenced).
        wu = await api.api_call("mds", "where-used", {"uid": f"uid-mke-{dom.lower()}-pqc1024"}, domain=dom, sid=sid)
        assert wu.success
        used_uids = {o["uid"] for o in wu.data["used-directly"]["objects"]}
        assert f"uid-vpn-star-{dom.lower()}-hub" not in used_uids
        assert f"uid-vpn-meshed-{dom.lower()}-pqc-ready" in used_uids

    # 3. Odd domains (Branch, DC_Pod) have use-multiple-key-exchanges=True + populated MKE
    for dom in ("Branch", "DC_Pod"):
        sid, _ = await api.create_dedicated_session("mds", dom)
        star = await api.api_call(
            "mds",
            "show-vpn-community-star",
            {"name": f"VPN_Star_{dom}_Hub", "details-level": "full"},
            domain=dom,
            sid=sid,
        )
        assert star.success
        p1 = star.data["ike-phase-1"]
        assert p1["use-multiple-key-exchanges"] is True
        assert p1["multiple-key-exchanges"]["uid"] == f"uid-mke-{dom.lower()}-pqc1024"

    # 4. Real HTTPS seam verification
    server = CheckPointReplayHttpServer(api_mock=FileReplayApiMock(api_version="v2.2", enforce_api_contract=True))
    await server.start()
    try:
        base_url = f"https://{server.host}:{server.port}"
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
            async with session.post(
                f"{base_url}/web_api/login", json={"user": "admin", "password": "pw", "domain": "Perimeter"}
            ) as r:
                http_sid = (await r.json())["sid"]
            headers = {"X-chkp-sid": http_sid}
            async with session.post(
                f"{base_url}/web_api/show-vpn-community-remote-access",
                json={"name": "VPN_RemoteAccess_Perimeter", "details-level": "full"},
                headers=headers,
            ) as r_ra:
                assert r_ra.status == 200
                ra_body = await r_ra.json()
                assert ra_body["encryption"]["encryption-method"] == "ikev2 only"
            async with session.post(
                f"{base_url}/web_api/show-vpn-community-star",
                json={"name": "VPN_Star_Perimeter_Hub", "details-level": "full"},
                headers=headers,
            ) as r_st:
                assert r_st.status == 200
                st_body = await r_st.json()
                assert st_body["ike-phase-1"]["use-multiple-key-exchanges"] is False
                assert st_body["ike-phase-1"]["multiple-key-exchanges"]["uid"] == "uid-mke-perimeter-pqc1024"
    finally:
        await server.stop()


@pytest.mark.spec("SCN-ITEST-059-6")
@pytest.mark.asyncio
async def test_pqc_vpn_classification_spectrum_additive_communities() -> None:
    """Dataset v1.5.5 adds 7 additive VPN communities covering the full PQC classification spectrum."""
    root = ensure_enterprise_raw_dataset()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == DATASET_VERSION == "1.5.5"
    counts = manifest["counts"]

    # 1. Manifest totals: 9 meshed (4 original + 4 PQC_Ready + 1 unused legacy), 6 star, 4 remote access.
    assert counts["total_vpn_communities_meshed"] == 9
    assert counts["total_vpn_communities_star"] == 6
    assert counts["total_vpn_communities_remote_access"] == 4

    # Fixture ground truth for the 7 additive communities.
    meshed_ready_specs = (
        (
            "Branch",
            "uid-vpn-meshed-branch-pqc-ready",
            "VPN_Meshed_Branch_PQC_Ready",
            ["uid-branch-gw-004", "uid-branch-gw-006"],
            "uid-mke-branch-pqc1024",
        ),
        (
            "Perimeter",
            "uid-vpn-meshed-perimeter-pqc-ready",
            "VPN_Meshed_Perimeter_PQC_Ready",
            ["uid-perim-dmz-02", "uid-perim-dmz-04"],
            "uid-mke-perimeter-pqc1024",
        ),
        (
            "DC_Pod",
            "uid-vpn-meshed-dc_pod-pqc-ready",
            "VPN_Meshed_DC_Pod_PQC_Ready",
            ["uid-dc-pod-vm-gw-03", "uid-dc-pod-maestro-sg-04"],
            "uid-mke-dc_pod-pqc1024",
        ),
        (
            "Partner_DMZ",
            "uid-vpn-meshed-partner_dmz-pqc-ready",
            "VPN_Meshed_Partner_DMZ_PQC_Ready",
            ["uid-part-onearm-03", "uid-part-onearm-04"],
            "uid-mke-partner_dmz-pqc1024",
        ),
    )
    meshed_fixture: dict[str, dict[str, dict]] = {}
    star_fixture: dict[str, dict[str, dict]] = {}
    for dom in ("Branch", "Perimeter", "DC_Pod", "Partner_DMZ"):
        meshed_payload = json.loads(
            (root / "domains" / dom / "show-vpn-communities-meshed.json").read_text(encoding="utf-8")
        )
        star_payload = json.loads(
            (root / "domains" / dom / "show-vpn-communities-star.json").read_text(encoding="utf-8")
        )
        meshed_fixture[dom] = {o["uid"]: o for o in meshed_payload["objects"]}
        star_fixture[dom] = {o["uid"]: o for o in star_payload["objects"]}

    # 2. Exact fixture shapes on disk for the 4 PQC_Ready meshed communities.
    for dom, uid, name, gw_uids, mke_uid in meshed_ready_specs:
        comm = meshed_fixture[dom][uid]
        assert comm["name"] == name
        assert comm["type"] == "vpn-community-meshed"
        assert [g["uid"] for g in comm["gateways"]] == gw_uids
        assert all(g["type"] != "interoperable-device" for g in comm["gateways"])
        p1 = comm["ike-phase-1"]
        assert p1["encryption-algorithm"] == "aes-256"
        assert p1["data-integrity"] == "sha384"
        assert p1["diffie-hellman-group"] == "group-20"
        assert p1["use-multiple-key-exchanges"] is True
        assert p1["multiple-key-exchanges"]["uid"] == mke_uid
        p2 = comm["ike-phase-2"]
        assert p2["use-multiple-key-exchanges"] is True
        assert p2["multiple-key-exchanges"]["uid"] == mke_uid
        assert comm["tunnel-granularity"] == "per-subnet"

    # 3. QSKE-disabled star: use-multiple-key-exchanges False and multiple-key-exchanges key absent.
    qske = star_fixture["Perimeter"]["uid-vpn-star-perimeter-qske-off"]
    assert qske["name"] == "VPN_Star_Perimeter_QSKE_Off"
    assert [g["uid"] for g in qske["center-gateways"]] == ["uid-perim-dmz-05"]
    assert [g["uid"] for g in qske["satellite-gateways"]] == ["uid-perim-dmz-04"]
    qske_p1 = qske["ike-phase-1"]
    assert qske_p1["encryption-algorithm"] == "aes-256"
    assert qske_p1["data-integrity"] == "sha384"
    assert qske_p1["diffie-hellman-group"] == "group-19"
    assert qske_p1["use-multiple-key-exchanges"] is False
    assert "multiple-key-exchanges" not in qske_p1

    # 4. R82 Kyber-draft star: both MKE keys absent, group-19, no MKE configured.
    kyber = star_fixture["Branch"]["uid-vpn-star-branch-kyber-draft"]
    assert kyber["name"] == "VPN_Star_Branch_Kyber_Draft"
    assert [g["uid"] for g in kyber["center-gateways"]] == ["uid-branch-gw-002"]
    assert [g["uid"] for g in kyber["satellite-gateways"]] == ["uid-branch-gw-003"]
    kyber_p1 = kyber["ike-phase-1"]
    assert kyber_p1["encryption-algorithm"] == "aes-256"
    assert kyber_p1["data-integrity"] == "sha256"
    assert kyber_p1["diffie-hellman-group"] == "group-19"
    assert "use-multiple-key-exchanges" not in kyber_p1
    assert "multiple-key-exchanges" not in kyber_p1

    # 5. Unused legacy meshed: explicit empty gateways list + 3DES/SHA1/group-2 + IKEv1 hygiene blockers.
    legacy = meshed_fixture["DC_Pod"]["uid-vpn-meshed-dc_pod-unused-legacy"]
    assert legacy["name"] == "VPN_Meshed_DC_Pod_Unused_Legacy"
    assert legacy["gateways"] == []
    assert legacy["encryption-method"] == "prefer ikev2 but support ikev1"
    legacy_p1 = legacy["ike-phase-1"]
    assert legacy_p1["encryption-algorithm"] == "3des"
    assert legacy_p1["data-integrity"] == "sha1"
    assert legacy_p1["diffie-hellman-group"] == "group-2"
    assert legacy["tunnel-granularity"] == "per-subnet"

    # 6. All 12 original communities remain unmodified (byte-for-byte shape stability).
    original_meshed = {
        "Branch": "VPN_Meshed_Branch_PQC",
        "Perimeter": "VPN_Meshed_Perimeter_PQC",
        "DC_Pod": "VPN_Meshed_DC_Pod_PQC",
        "Partner_DMZ": "VPN_Meshed_Partner_DMZ_PQC",
    }
    original_star = {
        "Branch": "VPN_Star_Branch_Hub",
        "Perimeter": "VPN_Star_Perimeter_Hub",
        "DC_Pod": "VPN_Star_DC_Pod_Hub",
        "Partner_DMZ": "VPN_Star_Partner_DMZ_Hub",
    }
    for dom in ("Branch", "Perimeter", "DC_Pod", "Partner_DMZ"):
        assert meshed_fixture[dom]["uid-vpn-meshed-" + dom.lower() + "-pqc"]["name"] == original_meshed[dom]
        assert star_fixture[dom]["uid-vpn-star-" + dom.lower() + "-hub"]["name"] == original_star[dom]
        p1 = meshed_fixture[dom]["uid-vpn-meshed-" + dom.lower() + "-pqc"]["ike-phase-1"]
        assert p1["diffie-hellman-group"] == "group-14"
        assert p1["multiple-key-exchanges"]["uid"] == f"uid-mke-{dom.lower()}-pqc768"

    # 7. Singular lookups under contract enforcement on v2.2 for all 7 new communities.
    api = FileReplayApiMock(api_version="v2.2", enforce_api_contract=True)
    for dom, uid, name, _gw_uids, _mke_uid in meshed_ready_specs:
        sid, _ = await api.create_dedicated_session("mds", dom)
        hit = await api.api_call(
            "mds", "show-vpn-community-meshed", {"name": name, "details-level": "full"}, domain=dom, sid=sid
        )
        assert hit.success, f"{name} lookup failed: {hit.error_message}"
        assert hit.data["uid"] == uid
        by_uid = await api.api_call("mds", "show-vpn-community-meshed", {"uid": uid}, domain=dom, sid=sid)
        assert by_uid.success and by_uid.data["name"] == name

    sid_br, _ = await api.create_dedicated_session("mds", "Branch")
    hit = await api.api_call(
        "mds",
        "show-vpn-community-star",
        {"name": "VPN_Star_Branch_Kyber_Draft", "details-level": "full"},
        domain="Branch",
        sid=sid_br,
    )
    assert hit.success and hit.data["uid"] == "uid-vpn-star-branch-kyber-draft"
    assert "multiple-key-exchanges" not in hit.data["ike-phase-1"]

    sid_per, _ = await api.create_dedicated_session("mds", "Perimeter")
    hit = await api.api_call(
        "mds",
        "show-vpn-community-star",
        {"name": "VPN_Star_Perimeter_QSKE_Off", "details-level": "full"},
        domain="Perimeter",
        sid=sid_per,
    )
    assert hit.success and hit.data["uid"] == "uid-vpn-star-perimeter-qske-off"
    assert hit.data["ike-phase-1"]["use-multiple-key-exchanges"] is False
    assert "multiple-key-exchanges" not in hit.data["ike-phase-1"]

    sid_dc, _ = await api.create_dedicated_session("mds", "DC_Pod")
    hit = await api.api_call(
        "mds",
        "show-vpn-community-meshed",
        {"name": "VPN_Meshed_DC_Pod_Unused_Legacy", "details-level": "full"},
        domain="DC_Pod",
        sid=sid_dc,
    )
    assert hit.success and hit.data["uid"] == "uid-vpn-meshed-dc_pod-unused-legacy"
    assert hit.data["gateways"] == []

    # 8. where-used: new communities appear for member gateways and MKE objects; unused legacy stays safe.
    sid_br2, _ = await api.create_dedicated_session("mds", "Branch")
    wu_gw = await api.api_call("mds", "where-used", {"uid": "uid-branch-gw-004"}, domain="Branch", sid=sid_br2)
    assert wu_gw.success
    assert "uid-vpn-meshed-branch-pqc-ready" in {o["uid"] for o in wu_gw.data["used-directly"]["objects"]}

    wu_mke = await api.api_call("mds", "where-used", {"uid": "uid-mke-branch-pqc1024"}, domain="Branch", sid=sid_br2)
    assert wu_mke.success
    assert "uid-vpn-meshed-branch-pqc-ready" in {o["uid"] for o in wu_mke.data["used-directly"]["objects"]}
    assert "uid-vpn-star-branch-hub" in {o["uid"] for o in wu_mke.data["used-directly"]["objects"]}

    # Even-domain star hubs keep their MKE stale while the new meshed community references it actively.
    for dom in ("Perimeter", "Partner_DMZ"):
        sid, _ = await api.create_dedicated_session("mds", dom)
        wu = await api.api_call("mds", "where-used", {"uid": f"uid-mke-{dom.lower()}-pqc1024"}, domain=dom, sid=sid)
        assert wu.success
        used_uids = {o["uid"] for o in wu.data["used-directly"]["objects"]}
        assert f"uid-vpn-star-{dom.lower()}-hub" not in used_uids
        assert f"uid-vpn-meshed-{dom.lower()}-pqc-ready" in used_uids

    # Empty-gateways unused legacy references nothing: member gateway and MKE lookups stay clean.
    wu_legacy_gw = await api.api_call("mds", "where-used", {"uid": "uid-dc-pod-vm-gw-03"}, domain="DC_Pod", sid=sid_dc)
    assert wu_legacy_gw.success
    assert "uid-vpn-meshed-dc_pod-unused-legacy" not in {
        o["uid"] for o in wu_legacy_gw.data["used-directly"]["objects"]
    }
    wu_legacy_mke = await api.api_call(
        "mds", "where-used", {"uid": "uid-mke-dc_pod-pqc1024"}, domain="DC_Pod", sid=sid_dc
    )
    assert wu_legacy_mke.success
    used_uids = {o["uid"] for o in wu_legacy_mke.data["used-directly"]["objects"]}
    assert "uid-vpn-meshed-dc_pod-pqc-ready" in used_uids
    assert "uid-vpn-meshed-dc_pod-unused-legacy" not in used_uids
