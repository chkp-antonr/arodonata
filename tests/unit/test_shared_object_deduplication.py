"""Unit tests for cross-CMA shared object/service deduplication, authority, mutual exclusion, and orphan GC."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.cache._base import shared_advisory_lock_key
from arodonata.adapters.storage.database import PG_ADVISORY_MIGRATION_LOCK_KEY, build_dialect_upsert_stmt
from arodonata.adapters.storage.tables import (
    CPObjectRecord,
    CPServiceRecord,
    ObjectRefRecord,
    ServiceRefRecord,
    SharedObjectRecord,
    SharedServiceRecord,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery
from arodonata.core.models.services import CPService
from arodonata.testing import FileReplayApiMock


@pytest.mark.spec("SCN-CACHE-037-1")
@pytest.mark.asyncio
async def test_shared_global_and_data_domain_deduplicate_to_one_canonical_row_and_preserve_exclude_global(
    tmp_path: Path,
) -> None:
    """Global and data-domain entities store 1x canonical payload + N lightweight refs across CMAs and Global."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'dedup_basic.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        global_host = CPObject(
            uid="u-glb-host",
            name="Glb_DC_1",
            type="host",
            mgmt_name="mds1",
            domain_name="Global",
            original_domain="Global",
            ipv4_address="10.10.0.5",
            raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
        )
        cma1_glb_host = global_host.model_copy(
            update={"id": "mds1:CMA1:u-glb-host", "object_id": "mds1:CMA1:Glb_DC_1", "domain_name": "CMA1"}
        )
        cma2_glb_host = global_host.model_copy(
            update={"id": "mds1:CMA2:u-glb-host", "object_id": "mds1:CMA2:Glb_DC_1", "domain_name": "CMA2"}
        )

        cp_data_net_cma1 = CPObject(
            uid="u-data-net",
            name="DMZ_Default",
            type="network",
            mgmt_name="mds1",
            domain_name="CMA1",
            original_domain="Check Point Data",
            subnet4="192.0.2.0",
            mask_length4=24,
            raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
        )
        cp_data_net_cma2 = cp_data_net_cma1.model_copy(
            update={"id": "mds1:CMA2:u-data-net", "object_id": "mds1:CMA2:DMZ_Default", "domain_name": "CMA2"}
        )
        local_host = CPObject(
            uid="u-loc-host",
            name="Loc_App",
            type="host",
            mgmt_name="mds1",
            domain_name="CMA1",
            original_domain="CMA1",
            ipv4_address="172.16.1.10",
            raw_data={"domain": {"domain-type": "domain", "name": "CMA1"}},
        )

        await cache.replace_domain_objects("mds1", "Global", [global_host], types=["host"])
        await cache.replace_domain_objects(
            "mds1", "CMA1", [cma1_glb_host, cp_data_net_cma1, local_host], types=["host", "network"]
        )
        await cache.replace_domain_objects("mds1", "CMA2", [cma2_glb_host, cp_data_net_cma2], types=["host", "network"])

        # Services across Check Point Data and IPS Data
        ips_svc_cma1 = CPService(
            uid="s-ips-1",
            name="IPS_GTP",
            type="service-group",
            mgmt_name="mds1",
            domain_name="CMA1",
            original_domain="CMA1",
            raw_data={"domain": {"domain-type": "data domain", "name": "IPS Data"}},
        )
        ips_svc_cma2 = ips_svc_cma1.model_copy(
            update={"id": "mds1:CMA2:s-ips-1", "service_id": "mds1:CMA2:IPS_GTP", "domain_name": "CMA2"}
        )
        local_svc = CPService(
            uid="s-loc-1",
            name="svc_8443",
            type="service-tcp",
            mgmt_name="mds1",
            domain_name="CMA1",
            original_domain="CMA1",
            port="8443",
            protocol="tcp",
        )
        await cache.upsert_services([ips_svc_cma1, ips_svc_cma2, local_svc])

        async with db.session() as s:
            local_obj_rows = (await s.execute(select(CPObjectRecord))).scalars().all()
            shared_obj_rows = (await s.execute(select(SharedObjectRecord))).scalars().all()
            obj_ref_rows = (await s.execute(select(ObjectRefRecord))).scalars().all()
            assert [r.uid for r in local_obj_rows] == ["u-loc-host"]
            assert len(shared_obj_rows) == 2
            assert len(obj_ref_rows) == 5

            local_svc_rows = (await s.execute(select(CPServiceRecord))).scalars().all()
            shared_svc_rows = (await s.execute(select(SharedServiceRecord))).scalars().all()
            svc_ref_rows = (await s.execute(select(ServiceRefRecord))).scalars().all()
            assert [r.uid for r in local_svc_rows] == ["s-loc-1"]
            assert [r.uid for r in shared_svc_rows] == ["s-ips-1"]
            assert {(r.domain_name, r.uid) for r in svc_ref_rows} == {("CMA1", "s-ips-1"), ("CMA2", "s-ips-1")}

        # Transparent read projection
        cma1_objs = await cache.get_objects("mds1", "CMA1")
        assert {(o.uid, o.id, o.object_id, o.domain_name, o.original_domain) for o in cma1_objs} == {
            ("u-glb-host", "mds1:CMA1:u-glb-host", "mds1:CMA1:Glb_DC_1", "CMA1", "Global"),
            ("u-data-net", "mds1:CMA1:u-data-net", "mds1:CMA1:DMZ_Default", "CMA1", "Check Point Data"),
            ("u-loc-host", "mds1:CMA1:u-loc-host", "mds1:CMA1:Loc_App", "CMA1", "CMA1"),
        }

        # exclude_global=True with domain_name=None hides ONLY domain_name=="Global" while keeping inherited CMA rows
        no_glb = await cache.get_objects("mds1", exclude_global=True)
        assert {(o.domain_name, o.uid) for o in no_glb} == {
            ("CMA1", "u-glb-host"),
            ("CMA1", "u-data-net"),
            ("CMA1", "u-loc-host"),
            ("CMA2", "u-glb-host"),
            ("CMA2", "u-data-net"),
        }

        cma2_svcs = await cache.get_services("mds1", "CMA2")
        assert len(cma2_svcs) == 1
        assert cma2_svcs[0].id == "mds1:CMA2:s-ips-1"
        assert cma2_svcs[0].service_id == "mds1:CMA2:IPS_GTP"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-038-1")
@pytest.mark.invariant("INV-CACHE-005")
@pytest.mark.asyncio
async def test_cma_auto_seed_does_not_pollute_global_and_demotes_when_global_ref_deleted(tmp_path: Path) -> None:
    """CMA include_global=False never pollutes Global state; deleting Global ref demotes authority to cma_inferred."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'authority.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    t1 = datetime(2026, 2, 1, 10, 0, 0)
    t2 = datetime(2026, 2, 2, 10, 0, 0)
    t3 = datetime(2026, 2, 3, 10, 0, 0)
    t4 = datetime(2026, 2, 4, 10, 0, 0)

    try:
        # 1. CMA1 syncs before Global -> auto-seeds cma_inferred, Global remains empty
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-glb-1",
                    name="Glb_v1",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                    comments="from-cma1-v1",
                    updated_at=t1,
                )
            ]
        )
        assert await cache.has_cached_objects("mds1", "Global") is False
        assert await cache.get_objects("mds1", "Global") == []
        assert await cache.list_distinct_object_domains("mds1", exclude_global=False) == ["CMA1"]

        # 2. Subsequent CMA2 sync updates cma_inferred copy
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-glb-1",
                    name="Glb_v2_cma",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA2",
                    original_domain="Global",
                    comments="from-cma2-v2",
                    updated_at=t2,
                )
            ]
        )
        hit = await cache.get_object_by_uid("mds1", "CMA1", "u-glb-1")
        assert hit is not None and hit.comments == "from-cma2-v2"

        # 3. Authoritative Global sync takes precedence; subsequent CMA sync MUST NOT overwrite it
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-glb-1",
                    name="Glb_Auth",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    comments="from-global-auth",
                    updated_at=t2,
                )
            ]
        )
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-glb-1",
                    name="Glb_Stale_CMA",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                    comments="should-not-overwrite",
                    updated_at=t3,
                )
            ]
        )
        hit_after_cma = await cache.get_object_by_uid("mds1", "CMA1", "u-glb-1")
        assert hit_after_cma is not None and hit_after_cma.comments == "from-global-auth"

        # 4. Delete Global ref via apply_object_diff -> authority demotes to cma_inferred (since CMA refs remain),
        #    so a subsequent CMA sync CAN update it again!
        await cache.apply_object_diff("mds1", "Global", deleted_uids=["u-glb-1"])
        async with db.session() as s:
            shr = await s.get(SharedObjectRecord, "mds1:u-glb-1")
            assert shr is not None
            assert shr.source_authority == "cma_inferred"

        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-glb-1",
                    name="Glb_Refreshed_After_Demote",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                    comments="refreshed-cma",
                    updated_at=t4,
                )
            ]
        )
        refreshed = await cache.get_object_by_uid("mds1", "CMA2", "u-glb-1")
        assert refreshed is not None and refreshed.comments == "refreshed-cma"

        # 5. Re-seed Global, then demote via replace_domain_objects("Global", [], types=["host"])
        await cache.upsert_objects(
            [CPObject(uid="u-glb-1", name="Glb_Again", type="host", mgmt_name="mds1", domain_name="Global")]
        )
        await cache.replace_domain_objects("mds1", "Global", [], types=["host"])
        async with db.session() as s:
            shr2 = await s.get(SharedObjectRecord, "mds1:u-glb-1")
            assert shr2 is not None and shr2.source_authority == "cma_inferred"

        # 6. Service Global ref deletion demotes SharedServiceRecord when CMA ref survives
        await cache.upsert_services(
            [
                CPService(
                    uid="s-glb", name="S_Glb", type="service-tcp", mgmt_name="mds1", domain_name="Global", port="80"
                ),
                CPService(
                    uid="s-glb",
                    name="S_CMA",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                    port="80",
                ),
            ]
        )
        await cache.delete_services_by_uids("mds1", "Global", ["s-glb"])
        async with db.session() as s:
            sshr = await s.get(SharedServiceRecord, "mds1:s-glb")
            assert sshr is not None and sshr.source_authority == "cma_inferred"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-038-2")
@pytest.mark.invariant("INV-CACHE-005")
@pytest.mark.asyncio
async def test_mixed_domain_batch_mutual_exclusion_rolling_guard_pg_sql_locks_and_orphan_gc(
    tmp_path: Path,
) -> None:
    """Mixed-domain batches, mutual exclusion, >500 orphan GC chunking, rolling guard, PG SQL, and advisory locks."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'mutex_gc.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        # 1. Mixed-domain duplicate-UID batch in ONE upsert_objects call: Global must win over CMA even if CMA comes second
        t_old = datetime(2026, 3, 1, 10, 0, 0)
        t_new = datetime(2026, 3, 2, 10, 0, 0)
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-mix",
                    name="Auth_Name",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Global",
                    comments="auth",
                    updated_at=t_old,
                ),
                CPObject(
                    uid="u-mix",
                    name="Stale_CMA_Name",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                    comments="cma-later-in-batch",
                    updated_at=t_new,
                ),
            ]
        )
        loaded_mix = await cache.get_object_by_uid("mds1", "CMA1", "u-mix")
        assert loaded_mix is not None
        assert loaded_mix.name == "Auth_Name"
        assert loaded_mix.comments == "auth"

        # 2. Local <-> shared transition mutual exclusion + GC
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-trans",
                    name="NowLocal",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="CMA1",
                )
            ]
        )
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-trans",
                    name="NowShared",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                )
            ]
        )
        async with db.session() as s:
            assert await s.get(CPObjectRecord, "mds1:CMA1:u-trans") is None
            assert await s.get(ObjectRefRecord, "mds1:CMA1:u-trans") is not None
            assert await s.get(SharedObjectRecord, "mds1:u-trans") is not None

        # Transition back to local removes ref and GCs the orphaned shared row
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-trans",
                    name="BackToLocal",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="CMA1",
                )
            ]
        )
        async with db.session() as s:
            assert await s.get(CPObjectRecord, "mds1:CMA1:u-trans") is not None
            assert await s.get(ObjectRefRecord, "mds1:CMA1:u-trans") is None
            assert await s.get(SharedObjectRecord, "mds1:u-trans") is None

        # Cross-type shared->local replacement via replace_domain_objects must also GC the old-type shared row!
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-xtype",
                    name="OldSharedNet",
                    type="network",
                    mgmt_name="mds1",
                    domain_name="CMA_XType",
                    original_domain="Check Point Data",
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                )
            ]
        )
        await cache.replace_domain_objects(
            "mds1",
            "CMA_XType",
            [
                CPObject(
                    uid="u-xtype",
                    name="ReplacedLocalHost",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA_XType",
                    original_domain="CMA_XType",
                )
            ],
            types=["host"],
        )
        async with db.session() as s:
            assert await s.get(CPObjectRecord, "mds1:CMA_XType:u-xtype") is not None
            assert await s.get(ObjectRefRecord, "mds1:CMA_XType:u-xtype") is None
            assert await s.get(SharedObjectRecord, "mds1:u-xtype") is None

        # Late-arriving older CMA sync must not overwrite newer cma_inferred row
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-mono",
                    name="NewerCMA",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Check Point Data",
                    updated_at=t_new,
                )
            ]
        )
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-mono",
                    name="OlderStaleCMA",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA2",
                    original_domain="Check Point Data",
                    updated_at=t_old,
                )
            ]
        )
        mono = await cache.get_object_by_uid("mds1", "CMA2", "u-mono")
        assert mono is not None and mono.name == "NewerCMA"
        await cache.delete_objects_by_uids("mds1", "CMA1", ["u-mono"])
        await cache.delete_objects_by_uids("mds1", "CMA2", ["u-mono"])

        # 3. Rolling-deploy NOT EXISTS defense on stray duplicate local row
        async with db.session() as s:
            from arodonata.adapters.storage.cache.mappers import _cp_object_to_row

            stray = CPObject(
                uid="u-mix",
                name="Stale_Rolling_Local",
                type="host",
                mgmt_name="mds1",
                domain_name="CMA1",
                original_domain="CMA1",
            )
            await s.execute(CPObjectRecord.__table__.insert().values(**_cp_object_to_row(stray)))
            await s.commit()

        deduped_read = await cache.get_objects(query=ObjectQuery(mgmt_name="mds1", domain_name="CMA1", uids=["u-mix"]))
        assert len(deduped_read) == 1
        assert deduped_read[0].name == "Auth_Name"
        # Clean up stray local row cleanly
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-mix",
                    name="Auth_Name",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    original_domain="Global",
                )
            ]
        )

        # 4. Chunked orphan GC with > 600 UIDs (respects SQLite 999-param ceiling)
        many_shared = [
            CPObject(
                uid=f"u-gc-{i:04d}",
                name=f"GC_{i:04d}",
                type="host",
                mgmt_name="mds1",
                domain_name="Global",
            )
            for i in range(620)
        ]
        await cache.upsert_objects(many_shared)
        deleted = await cache.delete_objects_by_uids("mds1", "Global", [o.uid for o in many_shared])
        assert deleted == 620
        async with db.session() as s:
            remaining_shared = (
                (await s.execute(select(SharedObjectRecord).where(SharedObjectRecord.mgmt_name == "mds1")))
                .scalars()
                .all()
            )
            assert {r.uid for r in remaining_shared} == {"u-mix"}

        # 5. PostgreSQL dialect conditional ON CONFLICT ... WHERE SQL compilation check
        pg_stmt = build_dialect_upsert_stmt(
            SharedObjectRecord.__table__,
            [
                {
                    "id": "mds1:u-pg",
                    "uid": "u-pg",
                    "name": "PgObj",
                    "type": "host",
                    "mgmt_name": "mds1",
                    "original_domain": "Global",
                    "source_authority": "cma_inferred",
                    "members": [],
                    "comments": "",
                    "tags": [],
                    "nat_settings": {},
                    "raw_data": {},
                    "updated_at": t_old,
                }
            ],
            dialect_name="postgresql",
            where_factory=lambda _excl: SharedObjectRecord.__table__.c.source_authority != "global_authoritative",
        )
        pg_sql = str(pg_stmt.compile(dialect=postgresql.dialect()))
        assert "ON CONFLICT (id) DO UPDATE SET" in pg_sql
        assert "WHERE arodonata_shared_objects.source_authority !=" in pg_sql

        # 6. Advisory lock key determinism, signed int64 bounds, non-collision, & PG acquisition order
        k_obj = shared_advisory_lock_key("mds1", "objects")
        k_svc = shared_advisory_lock_key("mds1", "services")
        assert k_obj == shared_advisory_lock_key("mds1", "objects")
        assert k_obj != k_svc
        assert -(2**63) <= k_obj < 2**63
        assert -(2**63) <= k_svc < 2**63
        assert k_obj != PG_ADVISORY_MIGRATION_LOCK_KEY
        assert k_svc != PG_ADVISORY_MIGRATION_LOCK_KEY

        class _FakeDialect:
            name = "postgresql"

        class _FakeEngine:
            dialect = _FakeDialect()

        class _FakeSession:
            def __init__(self) -> None:
                self.executed: list[tuple[str, dict[str, Any]]] = []

            async def execute(self, stmt: Any, params: dict[str, Any] | None = None) -> None:
                self.executed.append((str(stmt), dict(params or {})))

        fake_db = type("_FakeDB", (), {"engine": _FakeEngine()})()
        fake_cache = SqlCacheAdapter.__new__(SqlCacheAdapter)
        fake_cache._db = fake_db
        fake_sess = _FakeSession()
        await fake_cache._acquire_shared_advisory_locks(fake_sess, ["mds-b", "mds-a"], ("services", "objects"))
        assert fake_sess.executed == [
            ("SELECT pg_advisory_xact_lock(:key)", {"key": shared_advisory_lock_key("mds-a", "objects")}),
            ("SELECT pg_advisory_xact_lock(:key)", {"key": shared_advisory_lock_key("mds-a", "services")}),
            ("SELECT pg_advisory_xact_lock(:key)", {"key": shared_advisory_lock_key("mds-b", "objects")}),
            ("SELECT pg_advisory_xact_lock(:key)", {"key": shared_advisory_lock_key("mds-b", "services")}),
        ]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_downstream_services_parity_against_deduplicated_cache() -> None:
    """Verify ObjectService, ServiceCacheService, SearchService, CachedRulebaseSource, CPCRUD, and TopologyService."""
    mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_names=["mds"],
        mgmt_servers=["127.0.0.1"],
        api_keys=["k"],
        tls_trust="lab-memory",
    )
    async with ArodonataClient(settings=settings, api=mock) as client:
        assert client.cache is not None
        # Seed mixed local + Global + Check Point Data directly alongside FileReplayApiMock Branch fixtures
        await client.cache.upsert_objects(
            [
                CPObject(
                    uid="u-ds-glb",
                    name="DS_Glb_Host",
                    type="host",
                    mgmt_name="mds",
                    domain_name="Global",
                    original_domain="Global",
                    ipv4_address="10.99.0.1",
                    raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                ),
                CPObject(
                    uid="u-ds-glb",
                    name="DS_Glb_Host",
                    type="host",
                    mgmt_name="mds",
                    domain_name="Branch",
                    original_domain="Global",
                    ipv4_address="10.99.0.1",
                    raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                ),
                CPObject(
                    uid="u-ds-data",
                    name="DS_Data_Net",
                    type="network",
                    mgmt_name="mds",
                    domain_name="Branch",
                    original_domain="Check Point Data",
                    subnet4="10.99.1.0",
                    mask_length4=24,
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                ),
            ]
        )

        # 1. ObjectService & ServiceCacheService (smart + cache_mode)
        hosts = await client.get_objects("mds", "Branch", types=["host"], cache_mode="smart")
        assert any(h.name == "DS_Glb_Host" or h.type == "host" for h in hosts)
        svcs = await client.get_services("mds", "Branch", types=["service-tcp"], cache_mode="smart")
        assert svcs is not None

        # 2. SearchService (`scope_origin`, `group_by`, `aggregate="describe"`)
        # Re-seed shared rows alongside synced Branch hosts
        await client.cache.upsert_objects(
            [
                CPObject(
                    uid="u-ds-glb",
                    name="DS_Glb_Host",
                    type="host",
                    mgmt_name="mds",
                    domain_name="Branch",
                    original_domain="Global",
                    ipv4_address="10.99.0.1",
                    raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                )
            ]
        )
        glb_scoped = await client.query_objects(
            mgmt_name="mds", domains=["Branch"], scope_origin="global", cache_mode="cache"
        )
        assert any(o["uid"] == "u-ds-glb" and o["domain_name"] == "Branch" for o in glb_scoped["objects"])
        loc_scoped = await client.query_objects(
            mgmt_name="mds", domains=["Branch"], scope_origin="local", cache_mode="cache"
        )
        assert all(o["uid"] != "u-ds-glb" for o in loc_scoped["objects"])
        grouped = await client.query_objects(
            mgmt_name="mds", group_by=["domain_name"], aggregate="count", cache_mode="cache"
        )
        assert "groups" in grouped
        described = await client.query_objects(mgmt_name="mds", aggregate="describe", cache_mode="cache")
        assert described["domains"]

        # 3. CachedRulebaseSource.filter_rulebase + TopologyService targeted BFS & scoped loader + CPCRUD WriteSession
        rb = await client.filter_rulebase("mds", "Branch", layer="Network", cache_mode="smart")
        assert rb is not None

        from arodonata.core.services.topology._object_loader import _load_targeted_objects_from_cache

        targeted = await _load_targeted_objects_from_cache(
            client.cache,
            "mds",
            "Branch",
            seed_refs=[(None, "DS_Glb_Host")],
        )
        assert {(o.domain_name, o.uid) for o in targeted} == {("Global", "u-ds-glb"), ("Branch", "u-ds-glb")}

        scoped_objs = await client._topology_service._load_domain_scoped_objects("mds", "Branch")
        assert any(o.uid == "u-ds-glb" and o.domain_name == "Branch" for o in scoped_objs)
        topo_outcome = await client.refresh_topology(mgmt_name="mds", domains=["Branch"], mode="smart")
        assert not topo_outcome.failed_domains

        found_obj = await client.get_object_by_uid("mds", "Branch", "u-ds-glb")
        assert found_obj is not None
        assert found_obj.domain_name == "Branch"

        # CPCRUD WriteSession read + overlay over deduplicated shared/local state
        async with client.write_session("mds", "Branch") as ws:
            overlay_hit = await client.get_object_by_uid("mds", "Branch", "u-ds-glb")
            assert overlay_hit is not None
            assert overlay_hit.uid == "u-ds-glb"
            assert ws is not None
