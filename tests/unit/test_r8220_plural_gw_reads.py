"""Tests for paginated plural `show-simple-gateways` and `show-simple-clusters` in `FileReplayApiMock`."""

from __future__ import annotations

import json
from pathlib import Path

import aiohttp
import pytest

from arodonata.testing import CheckPointReplayHttpServer, FileReplayApiMock
from arodonata.testing.dataset_generator import ensure_enterprise_raw_dataset


@pytest.mark.spec("SCN-ITEST-063-1")
@pytest.mark.asyncio
async def test_plural_gateway_and_cluster_reads_pagination_filter_order_and_empty_domain() -> None:
    """Plural gateway/cluster reads honor pagination, filter, order, details-level, and empty Global domain."""
    for api_ver in ("v1.9", "v2.2"):
        mock = FileReplayApiMock(ensure_enterprise_raw_dataset(), api_version=api_ver, enforce_api_contract=True)
        async with CheckPointReplayHttpServer(api_mock=mock) as server:
            async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
                login_resp = await session.post(
                    f"{server.base_url}/login",
                    json={"user": "admin", "password": "pw", "domain": "Branch"},
                )
                assert login_resp.status == 200
                sid = (await login_resp.json())["sid"]
                headers = {"X-chkp-sid": sid}

                # Pagination + details-level=uid
                r1 = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"limit": 2, "offset": 0, "details-level": "uid"},
                    headers=headers,
                )
                p1 = await r1.json()
                assert r1.status == 200
                assert p1["from"] == 1
                assert p1["to"] <= 2
                assert p1["total"] >= 2
                assert all(set(o.keys()) == {"uid"} for o in p1["objects"])

                # details-level=standard, non-zero offset, and full clusters with filter/order
                r_std = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"limit": 1, "offset": 1, "details-level": "standard"},
                    headers=headers,
                )
                p_std = await r_std.json()
                assert r_std.status == 200 and len(p_std["objects"]) == 1 and p_std["from"] == 2
                r_full = await session.post(
                    f"{server.base_url}/show-simple-clusters",
                    json={"limit": 5, "details-level": "full", "order": [{"ASC": "name"}]},
                    headers=headers,
                )
                p_full = await r_full.json()
                assert r_full.status == 200 and p_full["total"] >= 1
                if p_full["objects"]:
                    c_name = p_full["objects"][0]["name"]
                    r_cflt = await session.post(
                        f"{server.base_url}/show-simple-clusters",
                        json={"filter": c_name},
                        headers=headers,
                    )
                    assert r_cflt.status == 200 and any(o["name"] == c_name for o in (await r_cflt.json())["objects"])

                # order ASC / DESC by name
                r_asc = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"order": [{"ASC": "name"}], "limit": 50},
                    headers=headers,
                )
                r_desc = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"order": [{"DESC": "name"}], "limit": 50},
                    headers=headers,
                )
                assert r_asc.status == 200 and r_desc.status == 200
                asc_names = [o["name"] for o in (await r_asc.json())["objects"]]
                desc_names = [o["name"] for o in (await r_desc.json())["objects"]]
                assert asc_names == sorted(asc_names, key=str.lower)
                assert desc_names == sorted(desc_names, key=str.lower, reverse=True)

                # Malformed order returns 400
                r_bad = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"order": [{"ASC": "uid"}]},
                    headers=headers,
                )
                assert r_bad.status == 400

                # Empty domain (Global) returns 200 with empty objects
                glob_login = await session.post(
                    f"{server.base_url}/login",
                    json={"user": "admin", "password": "pw", "domain": "Global"},
                )
                glob_sid = (await glob_login.json())["sid"]
                r_glob = await session.post(
                    f"{server.base_url}/show-simple-gateways",
                    json={"limit": 10},
                    headers={"X-chkp-sid": glob_sid},
                )
                assert r_glob.status == 200
                assert (await r_glob.json()) == {"objects": [], "from": 0, "to": 0, "total": 0}


@pytest.mark.spec("SCN-ITEST-063-2")
@pytest.mark.asyncio
async def test_plural_gateway_reads_overlay_seed_patch_and_https_seam(tmp_path: Path) -> None:
    """Plural reads reflect overlay_dirs, seed_domain_object, and patch_gateway_attributes over HTTPS."""
    overlay_dir = tmp_path / "overlay"
    branch_dir = overlay_dir / "domains" / "Branch"
    branch_dir.mkdir(parents=True)
    (branch_dir / "show-simple-gateways.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "uid": "uid-overlay-gw-01",
                        "name": "overlay-gw-01",
                        "type": "simple-gateway",
                        "tags": [{"name": "tag-r8220", "uid": "uid-tag-r8220"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    mock = FileReplayApiMock(
        ensure_enterprise_raw_dataset(),
        overlay_dirs=[overlay_dir],
        api_version="v2.2",
        enforce_api_contract=True,
    )
    mock.seed_domain_object(
        "Branch",
        "show-simple-gateways",
        {"uid": "uid-seeded-gw-01", "name": "seeded-gw-01", "type": "simple-gateway"},
    )

    async with CheckPointReplayHttpServer(api_mock=mock) as server:
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
            login_resp = await session.post(
                f"{server.base_url}/login",
                json={"user": "admin", "password": "pw", "domain": "Branch"},
            )
            sid = (await login_resp.json())["sid"]
            headers = {"X-chkp-sid": sid}

            # Patch an existing gateway in Branch
            r_init = await session.post(
                f"{server.base_url}/show-simple-gateways",
                json={"limit": 50},
                headers=headers,
            )
            init_objs = (await r_init.json())["objects"]
            target_uid = next(o["uid"] for o in init_objs if o["uid"] not in ("uid-overlay-gw-01", "uid-seeded-gw-01"))
            mock.patch_gateway_attributes("Branch", target_uid, {"comments": "patched-r8220"})

            # Filter by tag name
            tag_resp = await session.post(
                f"{server.base_url}/show-simple-gateways",
                json={"filter": "tag-r8220"},
                headers=headers,
            )
            tag_data = await tag_resp.json()
            assert tag_resp.status == 200
            assert [o["uid"] for o in tag_data["objects"]] == ["uid-overlay-gw-01"]

            # Seeded + patched objects visible
            all_resp = await session.post(
                f"{server.base_url}/show-simple-gateways",
                json={"limit": 100, "details-level": "full"},
                headers=headers,
            )
            all_data = await all_resp.json()
            by_uid = {o["uid"]: o for o in all_data["objects"]}
            assert "uid-seeded-gw-01" in by_uid
            assert by_uid[target_uid]["comments"] == "patched-r8220"
