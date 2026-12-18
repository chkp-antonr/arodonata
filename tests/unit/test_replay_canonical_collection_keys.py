"""Wave M4 tests: canonical collection-key resolution, split-brain prevention, and backward compatibility."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from arodonata.testing import FileReplayApiMock


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


@pytest.mark.spec("SCN-ITEST-064-1")
@pytest.mark.asyncio
async def test_canonical_key_priority_serves_packages_and_access_layers_with_empty_domain_fallbacks(
    tmp_path: Path,
) -> None:
    """Show-packages and show-access-layers use canonical keys; empty overlay domains return empty collections."""
    ov_dir = tmp_path / "overlay"
    _write_json(
        ov_dir / "domains" / "EmptyDom" / "show-hosts.json",
        {"objects": [], "from": 0, "to": 0, "total": 0},
    )

    mock = FileReplayApiMock(overlay_dirs=[ov_dir])
    sid, _ = await mock.create_dedicated_session("mds", "Branch")

    pkg_res = await mock.api_call("mds", "show-packages", {}, domain="Branch", sid=sid)
    assert pkg_res.success is True
    assert "packages" in pkg_res.data
    assert "objects" not in pkg_res.data
    assert isinstance(pkg_res.data["packages"], list)

    lyr_res = await mock.api_call("mds", "show-access-layers", {}, domain="Branch", sid=sid)
    assert lyr_res.success is True
    assert "access-layers" in lyr_res.data
    assert "objects" not in lyr_res.data
    assert isinstance(lyr_res.data["access-layers"], list)

    pkg_empty = await mock.api_call("mds", "show-packages", {}, domain="EmptyDom", sid=sid)
    assert pkg_empty.success is True
    assert pkg_empty.data == {"packages": [], "from": 0, "to": 0, "total": 0}

    lyr_empty = await mock.api_call("mds", "show-access-layers", {}, domain="EmptyDom", sid=sid)
    assert lyr_empty.success is True
    assert lyr_empty.data == {"access-layers": [], "from": 0, "to": 0, "total": 0}


@pytest.mark.spec("SCN-ITEST-064-2")
@pytest.mark.asyncio
async def test_seed_domain_object_on_canonical_collections_is_visible_and_eliminates_split_brain() -> None:
    """Seeding on legacy dual-key or objects-only bucket preserves items and removes split-brain objects key."""
    mock = FileReplayApiMock()

    # seed_domain_object is synchronous
    seeded_pkg = mock.seed_domain_object(
        "Branch",
        "show-packages",
        {"uid": "uid-seed-pkg-001", "name": "Seeded_Package", "type": "package"},
    )
    assert seeded_pkg["uid"] == "uid-seed-pkg-001"

    sid, _ = await mock.create_dedicated_session("mds", "Branch")

    pkg_res = await mock.api_call("mds", "show-packages", {}, domain="Branch", sid=sid)
    assert pkg_res.success is True
    assert "packages" in pkg_res.data
    assert "objects" not in pkg_res.data
    pkg_names = [p["name"] for p in pkg_res.data["packages"]]
    assert "Seeded_Package" in pkg_names

    seeded_lyr = mock.seed_domain_object(
        "Branch",
        "show-access-layers",
        {"uid": "uid-seed-lyr-001", "name": "Seeded_Layer", "type": "access-layer"},
    )
    assert seeded_lyr["uid"] == "uid-seed-lyr-001"

    lyr_res = await mock.api_call("mds", "show-access-layers", {}, domain="Branch", sid=sid)
    assert lyr_res.success is True
    assert "access-layers" in lyr_res.data
    assert "objects" not in lyr_res.data
    lyr_names = [lyr["name"] for lyr in lyr_res.data["access-layers"]]
    assert "Seeded_Layer" in lyr_names

    # (a) Legacy dual-key bucket: seed onto "packages" + stale "objects"; the stale key is dropped
    #     and existing canonical items are preserved alongside the seeded item.
    mock_dual = FileReplayApiMock()
    mock_dual._domain_data["Branch"]["show-packages"] = {
        "packages": [{"uid": "uid-legacy-pkg-001", "name": "Legacy_Package", "type": "package"}],
        "objects": [{"uid": "uid-stale-001", "name": "Stale_Dual", "type": "host"}],
        "from": 1,
        "to": 1,
        "total": 1,
    }
    seeded_dual = mock_dual.seed_domain_object(
        "Branch",
        "show-packages",
        {"uid": "uid-seed-dual-001", "name": "Seeded_Dual", "type": "package"},
    )
    assert seeded_dual["uid"] == "uid-seed-dual-001"
    bucket_dual = mock_dual._domain_data["Branch"]["show-packages"]
    assert "objects" not in bucket_dual
    dual_names = [p["name"] for p in bucket_dual["packages"]]
    assert "Legacy_Package" in dual_names
    assert "Seeded_Dual" in dual_names
    assert bucket_dual["total"] == len(bucket_dual["packages"])

    # (b) Legacy objects-only bucket: the legacy items are preserved under the canonical key
    #     and "objects" is removed from the bucket after seeding.
    mock_obj_only = FileReplayApiMock()
    mock_obj_only._domain_data["Branch"]["show-packages"] = {
        "objects": [{"uid": "uid-legacy-obj-001", "name": "Legacy_Only_Package", "type": "package"}],
        "from": 1,
        "to": 1,
        "total": 1,
    }
    seeded_obj = mock_obj_only.seed_domain_object(
        "Branch",
        "show-packages",
        {"uid": "uid-seed-obj-001", "name": "Seeded_Only", "type": "package"},
    )
    assert seeded_obj["uid"] == "uid-seed-obj-001"
    bucket_obj = mock_obj_only._domain_data["Branch"]["show-packages"]
    assert "objects" not in bucket_obj
    obj_names = [p["name"] for p in bucket_obj["packages"]]
    assert "Legacy_Only_Package" in obj_names
    assert "Seeded_Only" in obj_names
    assert bucket_obj["total"] == len(bucket_obj["packages"])


@pytest.mark.spec("SCN-ITEST-064-3")
@pytest.mark.asyncio
async def test_declarative_overlays_cross_merge_canonical_and_legacy_datasets_without_split_brain(
    tmp_path: Path,
) -> None:
    """Overlay packages/access-layers merge cleanly onto canonical and legacy base datasets."""
    ov_dir = tmp_path / "overlay"
    _write_json(
        ov_dir / "domains" / "Branch" / "show-packages.json",
        {
            "packages": [
                {"uid": "uid-ov-pkg-001", "name": "Overlay_Package", "type": "package"},
            ]
        },
    )
    _write_json(
        ov_dir / "domains" / "Branch" / "show-access-layers.json",
        {
            "access-layers": [
                {"uid": "uid-ov-lyr-001", "name": "Overlay_Layer", "type": "access-layer"},
            ]
        },
    )

    mock = FileReplayApiMock(overlay_dirs=[ov_dir])
    sid, _ = await mock.create_dedicated_session("mds", "Branch")

    pkg_res = await mock.api_call("mds", "show-packages", {}, domain="Branch", sid=sid)
    assert pkg_res.success is True
    assert "packages" in pkg_res.data
    assert "objects" not in pkg_res.data
    pkg_names = [p["name"] for p in pkg_res.data["packages"]]
    assert "Overlay_Package" in pkg_names

    lyr_res = await mock.api_call("mds", "show-access-layers", {}, domain="Branch", sid=sid)
    assert lyr_res.success is True
    assert "access-layers" in lyr_res.data
    assert "objects" not in lyr_res.data
    lyr_names = [lyr["name"] for lyr in lyr_res.data["access-layers"]]
    assert "Overlay_Layer" in lyr_names

    # (a) Canonical overlay with a tombstone merged onto legacy "objects"-only and dual-key bases.
    src_dataset = Path(__file__).parent.parent / "fixtures" / "enterprise_raw_dataset"
    ov_tomb = tmp_path / "overlay_tomb"
    legacy_obj_only = tmp_path / "legacy_obj_only"
    shutil.copytree(src_dataset, legacy_obj_only)
    pkg_path = legacy_obj_only / "domains" / "Branch" / "show-packages.json"
    pkg_data = json.loads(pkg_path.read_text(encoding="utf-8"))
    base_items = pkg_data.pop("packages")
    pkg_data["objects"] = base_items
    pkg_path.write_text(json.dumps(pkg_data, indent=2), encoding="utf-8")
    deleted_uid = base_items[0]["uid"]
    deleted_name = base_items[0]["name"]
    _write_json(
        ov_tomb / "domains" / "Branch" / "show-packages.json",
        {
            "packages": [
                {"uid": deleted_uid, "__delete__": True},
                {"uid": "uid-ov-tomb-001", "name": "Overlay_Tomb_Package", "type": "package"},
            ]
        },
    )

    mock_tomb = FileReplayApiMock(dataset_dir=legacy_obj_only, overlay_dirs=[ov_tomb])
    sid_tomb, _ = await mock_tomb.create_dedicated_session("mds", "Branch")
    pkg_tomb_res = await mock_tomb.api_call("mds", "show-packages", {}, domain="Branch", sid=sid_tomb)
    assert pkg_tomb_res.success is True
    assert "packages" in pkg_tomb_res.data
    assert "objects" not in pkg_tomb_res.data
    tomb_names = [p["name"] for p in pkg_tomb_res.data["packages"]]
    assert deleted_name not in tomb_names
    assert "Overlay_Tomb_Package" in tomb_names
    for item in base_items[1:]:
        assert item["name"] in tomb_names
    assert pkg_tomb_res.data["total"] == len(pkg_tomb_res.data["packages"])

    legacy_dual = tmp_path / "legacy_dual"
    shutil.copytree(src_dataset, legacy_dual)
    pkg_path_dual = legacy_dual / "domains" / "Branch" / "show-packages.json"
    pkg_data_dual = json.loads(pkg_path_dual.read_text(encoding="utf-8"))
    base_items_dual = pkg_data_dual["packages"]
    pkg_data_dual["objects"] = [{"uid": "uid-stale-001", "name": "Stale_Dual", "type": "host"}]
    pkg_path_dual.write_text(json.dumps(pkg_data_dual, indent=2), encoding="utf-8")

    mock_dual = FileReplayApiMock(dataset_dir=legacy_dual, overlay_dirs=[ov_tomb])
    sid_dual, _ = await mock_dual.create_dedicated_session("mds", "Branch")
    pkg_dual_res = await mock_dual.api_call("mds", "show-packages", {}, domain="Branch", sid=sid_dual)
    assert pkg_dual_res.success is True
    assert "packages" in pkg_dual_res.data
    assert "objects" not in pkg_dual_res.data
    dual_merged_names = [p["name"] for p in pkg_dual_res.data["packages"]]
    assert base_items_dual[0]["name"] not in dual_merged_names
    assert "Overlay_Tomb_Package" in dual_merged_names
    for item in base_items_dual[1:]:
        assert item["name"] in dual_merged_names
    assert pkg_dual_res.data["total"] == len(pkg_dual_res.data["packages"])

    # (b) Legacy objects-only overlay merged onto the canonical v1.5.4 base dataset.
    ov_legacy = tmp_path / "overlay_legacy"
    _write_json(
        ov_legacy / "domains" / "Branch" / "show-packages.json",
        {
            "objects": [
                {"uid": "uid-ov-leg-001", "name": "Legacy_Overlay_Package", "type": "package"},
            ]
        },
    )

    mock_leg = FileReplayApiMock(overlay_dirs=[ov_legacy])
    sid_leg, _ = await mock_leg.create_dedicated_session("mds", "Branch")
    pkg_leg_res = await mock_leg.api_call("mds", "show-packages", {}, domain="Branch", sid=sid_leg)
    assert pkg_leg_res.success is True
    assert "packages" in pkg_leg_res.data
    assert "objects" not in pkg_leg_res.data
    leg_names = [p["name"] for p in pkg_leg_res.data["packages"]]
    assert "Legacy_Overlay_Package" in leg_names
    assert pkg_leg_res.data["total"] == len(pkg_leg_res.data["packages"])


@pytest.mark.spec("SCN-ITEST-064-4")
@pytest.mark.asyncio
async def test_legacy_dual_key_and_objects_only_datasets_remain_backward_compatible(tmp_path: Path) -> None:
    """Legacy datasets with dual-key or objects-only shape still serve cleanly with canonical priority."""
    # Copy the full enterprise dataset to tmp, then mutate specific domain files
    src_dataset = Path(__file__).parent.parent / "fixtures" / "enterprise_raw_dataset"
    legacy_dir = tmp_path / "legacy_dataset"
    shutil.copytree(src_dataset, legacy_dir)

    # Mutate Branch show-packages.json to have dual-key (packages + stale objects)
    pkg_path = legacy_dir / "domains" / "Branch" / "show-packages.json"
    pkg_data = json.loads(pkg_path.read_text(encoding="utf-8"))
    # Add a stale "objects" key with divergent data
    pkg_data["objects"] = [{"uid": "uid-stale-001", "name": "Stale_Object", "type": "host"}]
    pkg_path.write_text(json.dumps(pkg_data, indent=2), encoding="utf-8")

    # Mutate Branch show-access-layers.json to have dual-key
    lyr_path = legacy_dir / "domains" / "Branch" / "show-access-layers.json"
    lyr_data = json.loads(lyr_path.read_text(encoding="utf-8"))
    lyr_data["objects"] = [{"uid": "uid-stale-lyr-001", "name": "Stale_Layer", "type": "access-layer"}]
    lyr_path.write_text(json.dumps(lyr_data, indent=2), encoding="utf-8")

    mock = FileReplayApiMock(dataset_dir=legacy_dir)
    sid, _ = await mock.create_dedicated_session("mds", "Branch")

    # Dual-key dataset: canonical key should take priority over stale "objects"
    pkg_res = await mock.api_call("mds", "show-packages", {}, domain="Branch", sid=sid)
    assert pkg_res.success is True
    assert "packages" in pkg_res.data
    pkg_names = [p["name"] for p in pkg_res.data["packages"]]
    # Should NOT contain the stale object name
    assert "Stale_Object" not in pkg_names

    lyr_res = await mock.api_call("mds", "show-access-layers", {}, domain="Branch", sid=sid)
    assert lyr_res.success is True
    assert "access-layers" in lyr_res.data
    lyr_names = [lyr["name"] for lyr in lyr_res.data["access-layers"]]
    assert "Stale_Layer" not in lyr_names

    # Create an objects-only dataset for backward compat
    obj_only_dir = tmp_path / "obj_only_dataset"
    shutil.copytree(src_dataset, obj_only_dir)
    pkg_path2 = obj_only_dir / "domains" / "Branch" / "show-packages.json"
    pkg_data2 = json.loads(pkg_path2.read_text(encoding="utf-8"))
    # Replace with objects-only (remove "packages" key, keep as "objects")
    if "packages" in pkg_data2:
        pkg_data2["objects"] = pkg_data2.pop("packages")
    pkg_path2.write_text(json.dumps(pkg_data2, indent=2), encoding="utf-8")

    mock2 = FileReplayApiMock(dataset_dir=obj_only_dir)
    sid2, _ = await mock2.create_dedicated_session("mds", "Branch")
    pkg_res2 = await mock2.api_call("mds", "show-packages", {}, domain="Branch", sid=sid2)
    assert pkg_res2.success is True
    # Objects-only dataset serves the legacy "objects" list verbatim
    assert "objects" in pkg_res2.data and len(pkg_res2.data["objects"]) > 0
