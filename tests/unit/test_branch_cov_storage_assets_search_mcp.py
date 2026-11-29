"""Branch coverage uplift tests for storage, cache, asset linking, search, and MCP helpers (Batch C)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import Boolean, Column, DateTime, Integer, MetaData, String, Table

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.database import (
    _is_table_schema_incompatible,
    _prepare_and_harden_sqlite_path,
    _resolve_sqlite_file_path,
)
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import UserContext, user_context
from arodonata.core.errors import CacheError, InvalidCredentialsError, ValidationError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import DomainRulebaseSnapshot, RulebaseLayerEntry, RulebasePackageLayerEntry
from arodonata.core.models.services import CPService
from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation
from arodonata.core.services._asset_linking import ClusterRelationshipManager, VSXRelationshipManager
from arodonata.core.services.search.finder import _parse_find_target
from arodonata.core.services.search.resolver import _expand_group_bfs
from arodonata.mcp.errors import (
    ToolFailure,
    collect_known_sids,
    get_known_domain_names,
    resolve_mcp_caller_id,
    resolve_mgmt_name,
)
from arodonata.mcp.tools._common import _fetch_live_collection, _filter_assets, _filter_cp_services
from arodonata.mcp.tools.rulebase import _fetch_live_rulebase, _find_missing_target_hint


@pytest.mark.asyncio
async def test_database_sqlite_path_schema_compatibility_and_cache_repositories(tmp_path: Path) -> None:
    """Cover `database.py` path resolution/hardening/schema mismatch checks and `cache/{topology,inventory}.py` branches."""
    assert _resolve_sqlite_file_path(None) is None
    assert _resolve_sqlite_file_path(":memory:") is None
    assert _resolve_sqlite_file_path("file::memory:?cache=shared") is None
    assert _resolve_sqlite_file_path("file:///tmp/test_a.db?mode=rw") == Path("/tmp/test_a.db")
    assert _resolve_sqlite_file_path("file://localhost/tmp/test_b.db") == Path("/tmp/test_b.db")
    assert _resolve_sqlite_file_path("file://tmp/test_c.db") == Path("/tmp/test_c.db")

    sym_dir = tmp_path / "sym_parent"
    real_dir = tmp_path / "real_parent"
    real_dir.mkdir()
    sym_dir.symlink_to(real_dir)
    with pytest.raises(CacheError, match="Unsafe symlink"):
        _prepare_and_harden_sqlite_path(str(sym_dir / "cache.db"))

    # Nested uncreated parent dir + permissive existing parent hardened to 0700
    perm_parent = tmp_path / "open_dir"
    perm_parent.mkdir()
    os.chmod(perm_parent, 0o755)
    nested_db = perm_parent / "sub" / "cache.db"
    _prepare_and_harden_sqlite_path(str(nested_db))
    assert (os.stat(nested_db.parent).st_mode & 0o777) == 0o700
    assert (os.stat(nested_db).st_mode & 0o777) == 0o600
    direct_db = perm_parent / "direct.db"
    _prepare_and_harden_sqlite_path(str(direct_db))
    assert (os.stat(perm_parent).st_mode & 0o777) == 0o700

    # _is_table_schema_incompatible branches
    md = MetaData()
    tbl = Table(
        "arodonata_domains",
        md,
        Column("id", String, primary_key=True),
        Column("count", Integer, nullable=False),
        Column("created_at", DateTime(timezone=False), nullable=True),
        Column("flag", Boolean, nullable=False),
    )

    class _FakeInspector:
        def __init__(self, pk: list[str], cols: list[dict[str, Any]]) -> None:
            self._pk = pk
            self._cols = cols

        def get_pk_constraint(self, _name: str) -> dict[str, Any]:
            return {"constrained_columns": self._pk}

        def get_columns(self, _name: str) -> list[dict[str, Any]]:
            return self._cols

    # PK mismatch
    assert _is_table_schema_incompatible(_FakeInspector(["wrong"], []), "arodonata_domains", tbl) is True
    # Orphaned NOT NULL column without default
    assert (
        _is_table_schema_incompatible(
            _FakeInspector(["id"], [{"name": "orphan", "nullable": False, "default": None, "type": String()}]),
            "arodonata_domains",
            tbl,
        )
        is True
    )
    # TIMESTAMPTZ -> DateTime(timezone=False) mismatch
    assert (
        _is_table_schema_incompatible(
            _FakeInspector(
                ["id"],
                [
                    {"name": "id", "nullable": False, "type": String()},
                    {"name": "count", "nullable": False, "type": Integer()},
                    {"name": "created_at", "nullable": True, "type": DateTime(timezone=True)},
                    {"name": "flag", "nullable": False, "type": Boolean()},
                ],
            ),
            "arodonata_domains",
            tbl,
        )
        is True
    )
    # Column type family mismatch + missing NOT NULL column
    assert (
        _is_table_schema_incompatible(
            _FakeInspector(
                ["id"],
                [
                    {"name": "id", "nullable": False, "type": String()},
                    {"name": "count", "nullable": False, "type": String()},
                ],
            ),
            "arodonata_domains",
            tbl,
        )
        is True
    )
    # Nullable -> NOT NULL tightening
    assert (
        _is_table_schema_incompatible(
            _FakeInspector(
                ["id"],
                [
                    {"name": "id", "nullable": False, "type": String()},
                    {"name": "count", "nullable": True, "type": Integer()},
                    {"name": "flag", "nullable": False, "type": Boolean()},
                ],
            ),
            "arodonata_domains",
            tbl,
        )
        is True
    )

    # cache/{topology,inventory} empty/filter/upsert/diff branches
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        assert await cache.get_objects("mds1", "Corp", types=[]) == []
        assert await cache.get_objects("mds1", "Corp", names=[]) == []
        assert await cache.get_objects("mds1", "Corp", uids=[]) == []
        assert await cache.get_services("mds1", "Corp", types=[]) == []
        assert await cache.get_services("mds1", "Corp", names=[]) == []
        assert await cache.get_services("mds1", "Corp", uids=[]) == []
        assert await cache.replace_domain_objects("mds1", "Corp", [], types=[]) == 0
        assert await cache.upsert_objects([]) == 0
        assert await cache.delete_objects_by_uids("mds1", "Corp", []) == 0
        assert await cache.apply_object_diff("mds1", "Corp") == 0
        assert await cache.apply_service_diff("mds1", "Corp") == 0

        h1 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u-o1", name="h1", type="host")
        st = DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="host", status="ok")
        assert await cache.upsert_objects([h1], sync_states=[st]) == 1
        assert await cache.apply_object_diff("mds1", "Corp", deleted_uids=["u-o1"], objects=[h1], sync_states=[st]) == 2

        s1 = CPService(mgmt_name="mds1", domain_name="Corp", uid="u-s1", name="s1", type="service-tcp", port="80")
        assert (
            await cache.apply_service_diff("mds1", "Corp", deleted_uids=["u-s1"], services=[s1], sync_states=[st]) == 2
        )

        assert await cache.get_gateway_topology("mds1", "Corp", gateway_uids=[]) == []
        assert await cache.get_gateway_topology("mds1", "Corp", gateway_names=[]) == []
        assert await cache.get_gateway_topology("mds1", "Corp", source_types=[]) == []
        assert await cache.replace_domain_topology("mds1", "Corp", [], gateway_uids=[], sync_states=[st]) == 0
        assert await cache.replace_domain_topology("mds1", "Corp", [], source_types=[], sync_states=[st]) == 0
        assert await cache.upsert_gateway_topology([]) == 0
        assert await cache.get_topology_annotations("mds1", "Corp", gateway_uids=[]) == []
        assert await cache.upsert_topology_annotations([]) == 0

        te = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-1",
            gateway_name="gw1",
            gateway_type="simple-gateway",
            interface_name="eth1",
            cidr_or_range="10.1.0.0/24",
            ip_first_int=167837696,
            ip_last_int=167837951,
            source_type="interface_connected",
            topology_zone="internal",
        )
        await cache.upsert_gateway_topology([te], sync_states=[st])
        assert (
            len(
                await cache.get_gateway_topology(
                    "mds1", "Corp", topology_zone="internal", source_types=["interface_connected"]
                )
            )
            == 1
        )
        assert await cache.replace_domain_topology("mds1", "Corp", [te], source_types=["interface_connected"]) == 1

        ann = TopologyAnnotation(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-1",
            gateway_name="gw1",
            interface_name="eth1",
            cidr_or_range="10.1.0.0/24",
        )
        assert await cache.upsert_topology_annotations([ann]) == 1
        assert (
            len(await cache.get_topology_annotations("mds1", "Corp", gateway_uids=["gw-1"], interface_name="eth1")) == 1
        )
    finally:
        await db.close()


def test_asset_linking_and_search_parsing_and_bfs() -> None:
    """Cover `ClusterRelationshipManager`, `VsxRelationshipManager`, `_parse_find_target`, and `_expand_group_bfs`."""
    cl_mgr = ClusterRelationshipManager()
    cl_parent = Asset(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="cl-1",
        name="ClusA",
        type="gateway-cluster",
        raw_data={
            "cluster-members": [
                {"uid": "vs-skip", "type": "virtual-system"},
                {"uid": "mem-synth", "name": "ClusA_1"},
            ]
        },
    )
    cl_orphan_child = Asset(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="mem-2",
        name="ClusA_2",
        type="cluster-member",
        raw_data={"cluster": "ClusA"},
    )
    enriched_cl = cl_mgr.enrich([cl_parent, cl_orphan_child])
    by_uid_cl = {a.uid: a for a in enriched_cl}
    assert "mem-synth" in by_uid_cl and by_uid_cl["mem-2"].parent_uid == "cl-1"

    # VSX slot0 + VS slot attachment across domains
    vsx_mgr = VSXRelationshipManager(MagicMock())
    vsx_gw = Asset(mgmt_name="mds1", domain_name="Global", uid="vsx-1", name="VSX_GW", type="vsx-gateway")
    vs_1 = Asset(
        mgmt_name="mds1",
        domain_name="DMZ",
        uid="vs-1",
        name="VS_DMZ",
        type="virtual-system",
        raw_data={"domain": {"uid": "DMZ"}},
    )
    vsx_by_uid = {vsx_gw.uid: vsx_gw}
    vsx_by_name = {vsx_gw.name: vsx_gw}
    vsx_mgr._attach_vsx_slot_objects(
        "Global",
        [
            {"uid": "slot0-uid", "name": "VSX_GW", "vsId": 0},
            {"uid": "slot1-uid", "name": "VSX_GW_VS_DMZ", "vsId": 1, "vsxGateway": "slot0-uid", "vsDomain": "DMZ"},
        ],
        vsx_by_uid,
        vsx_by_name,
    )
    assert "vs_slots" in vsx_by_uid["vsx-1"].raw_data
    changed_vs = vsx_mgr.reconcile_cross_domain([vsx_by_uid["vsx-1"], vs_1])
    assert any(a.uid == "vs-1" and a.parent_uid == "vsx-1" for a in changed_vs)

    # _parse_find_target branches
    with pytest.raises(ValidationError):
        _parse_find_target("mds1", None, "   ", None)
    t_comp = _parse_find_target("mds1", "Corp", "mds1:Corp:h1", "tcp")
    assert t_comp.lookup_key == "h1" and t_comp.is_service_type is True
    t_unscoped = _parse_find_target("mds1", None, "mds1:DMZ:gw1", "gateway")
    assert t_unscoped.eff_domain == "DMZ" and t_unscoped.is_asset_type is True

    # _expand_group_bfs recursive with cycle protection
    g_root = CPObject(
        mgmt_name="mds1", domain_name="Corp", uid="g1", name="G1", type="group", members=["g2", "missing", "g1"]
    )
    g_sub = CPObject(mgmt_name="mds1", domain_name="Corp", uid="g2", name="G2", type="group", members=["h1", "g1"])
    h1 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="h1", name="H1", type="host")
    expanded = _expand_group_bfs(g_root, [g_root, g_sub, h1], recursive=True, max_depth=3)
    assert [e.uid for e in expanded] == ["g2", "h1"]


@pytest.mark.asyncio
async def test_mcp_errors_common_filters_and_rulebase_discovery() -> None:
    """Cover `mcp.errors`, `mcp.tools._common`, and `mcp.tools.rulebase` live/hint branches."""
    with user_context(UserContext(client_id="cid-1", user_id="uid-1")):
        assert resolve_mcp_caller_id() == "cid-1:uid-1"
    with user_context(UserContext(client_id="same", user_id="same")):
        assert resolve_mcp_caller_id() == "same"
    with user_context(UserContext(user_id="only-u")):
        assert resolve_mcp_caller_id() == "only-u"

    fake_client = MagicMock()
    fake_client.settings = ArodonataSettings(
        mgmt_names=["mds1", "mds2"], mgmt_servers=["10.0.0.1", "10.0.0.2"], api_keys=["k1", "k2"]
    )
    fake_client.cache = MagicMock()
    fake_client.cache.list_sids = AsyncMock(return_value=[MagicMock(sid="sid-cached")])
    fake_client.get_active_dedicated_sids = MagicMock(return_value=["sid-ded", "sid-cached"])
    assert await collect_known_sids(fake_client, "mds1") == ["sid-cached", "sid-ded"]

    with pytest.raises(ToolFailure, match="Unknown management server"):
        resolve_mgmt_name(fake_client, "mds-unknown")
    assert resolve_mgmt_name(fake_client, None) == "mds1"

    fake_client.cache.get_domains = AsyncMock(return_value=[])
    fake_client.get_domains = AsyncMock(side_effect=InvalidCredentialsError("bad creds"))
    with pytest.raises(InvalidCredentialsError):
        await get_known_domain_names(fake_client, "mds1", refresh_if_empty=True)

    fake_client.get_domains = AsyncMock(return_value=[DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
    assert await get_known_domain_names(fake_client, "mds1", refresh_if_empty=True) == ["Corp"]

    # _filter_cp_services and _filter_assets
    svcs = [CPService(mgmt_name="mds1", domain_name="Corp", uid="s1", name="http", type="service-tcp", port="80")]
    assert len(_filter_cp_services(svcs, "80")) == 1 and _filter_cp_services(svcs, "999") == []
    assets = [
        Asset(mgmt_name="mds1", domain_name="Corp", uid="a1", name="gw1", type="gateway", ipv4_address="10.0.0.1")
    ]
    assert len(_filter_assets(assets, "10.0.0.1")) == 1 and _filter_assets(assets, "missing") == []

    # _fetch_live_collection single & multi-type error paths
    fake_client.api_call = AsyncMock(return_value=ApiCallResult(success=False, status_code=500, error_message="boom"))
    with pytest.raises(ToolFailure, match="boom"):
        await _fetch_live_collection(
            fake_client,
            eff_mgmt="mds1",
            eff_domain="Corp",
            live_types=["host"],
            command_resolver=lambda t: (f"show-{t}s", {}),
            filter_text="web",
            details_level="standard",
            limit=10,
            offset=0,
        )

    fake_client.api_query = AsyncMock(return_value=ApiQueryResult(success=True, objects=[{"uid": "u1", "name": "h1"}]))
    multi_env = await _fetch_live_collection(
        fake_client,
        eff_mgmt="mds1",
        eff_domain="Corp",
        live_types=["host", "network"],
        command_resolver=lambda t: (f"show-{t}s", {}),
        filter_text="h1",
        names=["h1"],
        details_level="standard",
        limit=10,
        offset=0,
    )
    assert multi_env["total"] == 2

    # _find_missing_target_hint across nat/package/layer
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        layers=[RulebaseLayerEntry(mgmt_name="mds1", domain_name="Corp", uid="l1", name="Net", rulebase_type="access")],
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="p1",
                package_name="Std",
                rulebase_type="access",
                layer_uid="l1",
                layer_name="Net",
            )
        ],
    )
    assert "NAT rulebases" in (
        _find_missing_target_hint(
            snap, eff_mgmt="mds1", target_domain="Corp", rulebase_type="nat", eff_package="NoPkg", eff_layer=None
        )
        or ""
    )
    assert "Policy package" in (
        _find_missing_target_hint(
            snap, eff_mgmt="mds1", target_domain="Corp", rulebase_type="access", eff_package="NoPkg", eff_layer=None
        )
        or ""
    )
    assert "Layer" in (
        _find_missing_target_hint(
            snap, eff_mgmt="mds1", target_domain="Corp", rulebase_type="access", eff_package="Std", eff_layer="NoLyr"
        )
        or ""
    )

    # _fetch_live_rulebase NAT + UUID layer + flags
    fake_client.api_call = AsyncMock(return_value=ApiCallResult(success=True, status_code=200, data={"rulebase": []}))
    rb_res = await _fetch_live_rulebase(
        fake_client,
        live_command="show-access-rulebase",
        eff_mgmt="mds1",
        eff_domain="Corp",
        rulebase_type="access",
        eff_package="Std",
        eff_layer="11111111-1111-1111-1111-111111111111",
        filter_query="accept",
        format="raw",
        limit=10,
        offset=0,
        show_hits=True,
        order=[{"ASC": "name"}],
        show_as_ranges=True,
        show_expiration_settings=True,
        filter_settings={"search-mode": "packet"},
        hits_settings={"from-date": "2026-01-01"},
        dereference_group_members=True,
        show_membership=True,
    )
    assert rb_res.is_error is False
