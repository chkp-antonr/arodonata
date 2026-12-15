"""Unit and integration tests for DatabaseManager, SqlLockAdapter, and SqlCacheAdapter on SQLite."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, inspect, select, text

from arodonata.adapters.storage import (
    ARODONATA_TABLE_NAMES,
    AssetRecord,
    DatabaseLockManager,
    DatabaseManager,
    DistributedLockRecord,
    GatewayTopologyRecord,
    SchemaVersionRecord,
    SIDCacheRecord,
    SqlCacheAdapter,
    SqlLockAdapter,
    compute_schema_hash,
)
from arodonata.core.errors import REDACTED_PLACEHOLDER, LockAcquisitionError
from arodonata.core.models import (
    AccessRuleEntry,
    Asset,
    CPObject,
    CPService,
    DomainInfo,
    DomainRulebaseSnapshot,
    DomainSyncState,
    GatewayTopologyEntry,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
    SIDCacheEntry,
    to_naive_utc,
    utc_now,
)
from arodonata.core.ports import CachePort, LockPort


@pytest.mark.spec("SCN-CACHE-001-1")
async def test_database_manager_default_memory_sqlite_and_busy_timeout() -> None:
    """Verify engine=None creates an auto-owned in-memory SQLite engine with 30s busy timeout."""
    db = DatabaseManager(engine=None)
    try:
        assert db.owns_engine is True
        assert db.is_initialized is False

        schema_hash = await db.initialize()
        assert db.is_initialized is True
        assert len(schema_hash) == 64
        assert db.migration_inspection_count == 1

        # Second initialize() with unchanged schema hash must skip per-table inspection
        schema_hash_2 = await db.initialize()
        assert schema_hash_2 == schema_hash
        assert db.migration_inspection_count == 1

        # Check SQLite busy_timeout PRAGMA (30000 ms)
        async with db.session() as session:
            pragma_val = (await session.execute(text("PRAGMA busy_timeout"))).scalar_one()
            assert int(pragma_val) == 30000

            rows = (await session.execute(select(SchemaVersionRecord))).scalars().all()
            assert len(rows) == 1
            assert rows[0].schema_hash == schema_hash
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-001-2")
async def test_database_manager_schema_evolution_adds_missing_columns(tmp_path: Path) -> None:
    """Verify schema evolution detects a new metadata hash, adds missing columns, and records the new hash."""
    db_file = tmp_path / "evolution.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    meta_v1 = MetaData()
    Table(
        "custom_items",
        meta_v1,
        Column("id", String, primary_key=True),
        Column("name", String, nullable=False),
    )

    db_v1 = DatabaseManager(engine=url, metadata=meta_v1)
    try:
        hash_v1 = await db_v1.initialize()
        assert db_v1.migration_inspection_count == 1
    finally:
        await db_v1.close()

    # Evolve metadata by adding a new column 'count'
    meta_v2 = MetaData()
    Table(
        "custom_items",
        meta_v2,
        Column("id", String, primary_key=True),
        Column("name", String, nullable=False),
        Column("count", Integer, nullable=True),
    )
    assert compute_schema_hash(meta_v2) != hash_v1

    db_v2 = DatabaseManager(engine=url, metadata=meta_v2)
    try:
        hash_v2 = await db_v2.initialize()
        assert hash_v2 != hash_v1
        assert db_v2.migration_inspection_count == 1

        async with db_v2.engine.begin() as conn:
            cols = await conn.run_sync(
                lambda sync_conn: [c["name"] for c in inspect(sync_conn).get_columns("custom_items")]
            )
            assert "count" in cols

            versions = (await conn.execute(select(SchemaVersionRecord.schema_hash))).scalars().all()
            assert set(versions) == {hash_v1, hash_v2}
    finally:
        await db_v2.close()


@pytest.mark.spec("SCN-CACHE-003-1")
async def test_sql_lock_adapter_and_expired_lock_reclamation() -> None:
    """Verify DatabaseLockManager coordinates locks and atomically reclaims expired locks."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        lock_mgr = DatabaseLockManager(db, default_owner_id="worker-a")
        assert isinstance(lock_mgr, LockPort)
        assert isinstance(lock_mgr, SqlLockAdapter)

        # Acquire lock with worker-a
        acquired_a = await lock_mgr.acquire("sync:mds1:CMA1:objects", ttl_seconds=30.0, owner_id="worker-a")
        assert acquired_a is True

        # Contending worker-b cannot acquire while unexpired
        acquired_b = await lock_mgr.acquire("sync:mds1:CMA1:objects", ttl_seconds=30.0, owner_id="worker-b")
        assert acquired_b is False

        # Backdate expires_at to the past to simulate crashed worker-a
        past_time = utc_now() - timedelta(seconds=10)
        async with db.session() as session:
            rec = await session.get(DistributedLockRecord, "sync:mds1:CMA1:objects")
            assert rec is not None
            rec.expires_at = past_time
            await session.commit()

        # Worker-b must now atomically reclaim the expired lock
        reclaimed_b = await lock_mgr.acquire("sync:mds1:CMA1:objects", ttl_seconds=30.0, owner_id="worker-b")
        assert reclaimed_b is True

        async with db.session() as session:
            rec_after = await session.get(DistributedLockRecord, "sync:mds1:CMA1:objects")
            assert rec_after is not None
            assert rec_after.owner_id == "worker-b"

        released = await lock_mgr.release("sync:mds1:CMA1:objects", owner_id="worker-b")
        assert released is True

        # Context manager test and contention error
        async with lock_mgr.lock("sync:mds1:CMA1:rulebase", ttl_seconds=30.0, owner_id="worker-1"):
            with pytest.raises(LockAcquisitionError):
                async with lock_mgr.lock("sync:mds1:CMA1:rulebase", ttl_seconds=30.0, owner_id="worker-2"):
                    pass
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-007-1")
async def test_sql_cache_adapter_domains_sids_and_sync_state() -> None:
    """Verify domains (Global filtering), sid_cache (repr hygiene), and domain_sync_state operations."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        assert isinstance(cache, CachePort)

        # 1. Domains with Global opt-in
        await cache.upsert_domains(
            [
                DomainInfo(
                    mgmt_name="mds1", uid="u-cma1", name="CMA1", active_ip="10.0.0.11", active_mds_ip="10.0.0.1"
                ),
                DomainInfo(
                    mgmt_name="mds1",
                    uid="u-global",
                    name="Global",
                    domain_type="global domain",
                    is_global=True,
                ),
            ]
        )
        regular_domains = await cache.get_domains("mds1", include_global=False)
        assert [d.name for d in regular_domains] == ["CMA1"]

        all_domains = await cache.get_domains("mds1", include_global=True)
        assert {d.name for d in all_domains} == {"CMA1", "Global"}
        cma1 = await cache.get_domain("mds1", "CMA1")
        assert cma1 is not None and cma1.active_ip == "10.0.0.11"

        # 2. SID cache and strict SID repr hygiene
        sid_entry = SIDCacheEntry(
            mgmt_name="mds1",
            domain_name="CMA1",
            sid="sensitive_sid_998877",
            server_ip="10.0.0.11",
            session_uid="sess-1",
        )
        await cache.upsert_sid(sid_entry)
        loaded_sid = await cache.get_sid("mds1", "CMA1")
        assert loaded_sid is not None
        assert loaded_sid.sid == "sensitive_sid_998877"
        assert "sensitive_sid_998877" not in repr(loaded_sid)

        async with db.session() as session:
            raw_rec = await session.get(SIDCacheRecord, "mds1:CMA1")
            assert raw_rec is not None
            assert "sensitive_sid_998877" not in repr(raw_rec)
            assert "sensitive_sid_998877" not in str(raw_rec)
            assert REDACTED_PLACEHOLDER in repr(raw_rec)

        assert len(await cache.list_sids("mds1")) == 1
        assert await cache.evict_sid("mds1", "CMA1") is True
        assert await cache.get_sid("mds1", "CMA1") is None

        # 3. Unified domain_sync_state
        pub_time = datetime(2026, 10, 23, 12, 0)
        sync_time = datetime(2026, 10, 23, 12, 5)
        state = DomainSyncState(
            mgmt_name="mds1",
            domain_name="CMA1",
            scope="objects",
            item_type="host",
            last_published_at=pub_time,
            last_session_uid="pub-sess-42",
            synced_at=sync_time,
            status="ok",
            object_count=15,
        )
        await cache.upsert_sync_state(state)
        loaded_state = await cache.get_sync_state("mds1", "CMA1", "objects", "host")
        assert loaded_state is not None
        assert loaded_state.id == "mds1:CMA1:objects:host"
        assert loaded_state.last_published_at == pub_time
        assert loaded_state.last_session_uid == "pub-sess-42"
        assert loaded_state.synced_at == sync_time
        assert loaded_state.status == "ok"
        assert loaded_state.object_count == 15
    finally:
        await db.close()


async def test_sql_cache_adapter_selective_objects_services_assets_and_rulebase() -> None:
    """Verify type-scoped replacement for objects and services, asset storage, and atomic rulebase snapshot."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)

        # 1. Selective object replacement: refreshing 'network' must preserve 'host'
        host_obj = CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "h-1", "name": "host-1", "type": "host", "ipv4-address": "10.1.1.1"},
        )
        net_obj = CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "n-1", "name": "net-1", "type": "network", "subnet4": "10.1.0.0", "mask-length4": 16},
        )
        await cache.replace_domain_objects("mds1", "CMA1", [host_obj], types=["host"])
        await cache.replace_domain_objects("mds1", "CMA1", [net_obj], types=["network"])

        all_objs = await cache.get_objects("mds1", "CMA1")
        assert {o.uid for o in all_objs} == {"h-1", "n-1"}
        assert (await cache.get_object_by_uid("mds1", "CMA1", "h-1")) is not None

        # Incremental upsert & delete
        host_obj_2 = CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "h-2", "name": "host-2", "type": "host", "ipv4-address": "10.1.1.2"},
        )
        await cache.upsert_objects([host_obj_2])
        assert len(await cache.get_objects("mds1", "CMA1", types=["host"])) == 2
        deleted_count = await cache.delete_objects_by_uids("mds1", "CMA1", ["h-1"])
        assert deleted_count == 1
        assert [o.uid for o in await cache.get_objects("mds1", "CMA1", types=["host"])] == ["h-2"]

        # 2. Selective service replacement: refreshing 'service-other' preserves 'service-tcp'
        tcp_svc = CPService.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "s-tcp-443", "name": "https", "type": "service-tcp", "port": "443"},
        )
        other_svc = CPService.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "s-other-gre", "name": "gre-proto", "type": "service-other", "ip-protocol": "47"},
        )
        await cache.replace_domain_services("mds1", "CMA1", [tcp_svc], types=["service-tcp"])
        await cache.replace_domain_services("mds1", "CMA1", [other_svc], types=["service-other"])

        cached_services = await cache.get_services("mds1", "CMA1")
        assert {s.uid for s in cached_services} == {"s-tcp-443", "s-other-gre"}
        assert (await cache.get_service_by_uid("mds1", "CMA1", "s-tcp-443")) is not None

        # 3. Assets replacement
        gw = Asset.from_cp_dict(
            "mds1",
            "CMA1",
            {
                "uid": "gw-1",
                "name": "cluster-1",
                "type": "CpmiGatewayCluster",
                "ipv4-address": "172.16.0.1",
                "member_uids": ["m-1", "m-2"],
            },
        )
        await cache.replace_domain_assets("mds1", "CMA1", [gw])
        assets = await cache.get_assets("mds1", "CMA1")
        assert len(assets) == 1
        assert assets[0].member_uids == ["m-1", "m-2"]

        # 4. Atomic rulebase snapshot replacement
        snapshot = DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="CMA1",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    package_uid="pkg-1",
                    package_name="Standard",
                    rulebase_type="access",
                    layer_uid="layer-1",
                    layer_name="Network",
                    position=1,
                )
            ],
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    uid="layer-1",
                    name="Network",
                    rulebase_type="access",
                )
            ],
            sections=[
                RulebaseSectionEntry(
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    layer_uid="layer-1",
                    layer_name="Network",
                    rulebase_type="access",
                    uid="sec-1",
                    name="Core Rules",
                    position=1,
                    from_rule=1,
                    to_rule=1,
                    rule_uids=["rule-1"],
                )
            ],
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    layer_uid="layer-1",
                    layer_name="Network",
                    section_uid="sec-1",
                    section_name="Core Rules",
                    uid="rule-1",
                    name="Allow HTTPS",
                    position=1,
                    rule_number="1",
                    action="Accept",
                    source=["h-2"],
                    destination=["n-1"],
                    service=["s-tcp-443"],
                )
            ],
            nat_rules=[
                NatRuleEntry(
                    mgmt_name="mds1",
                    domain_name="CMA1",
                    package_uid="pkg-1",
                    package_name="Standard",
                    uid="nat-1",
                    name="Hide NAT",
                    position=1,
                    rule_number="1",
                    method="hide",
                )
            ],
        )
        await cache.replace_domain_rulebase(snapshot)
        loaded_rb = await cache.get_domain_rulebase("mds1", "CMA1")
        assert len(loaded_rb.package_layers) == 1
        assert len(loaded_rb.layers) == 1
        assert len(loaded_rb.sections) == 1
        assert len(loaded_rb.access_rules) == 1
        assert loaded_rb.access_rules[0].name == "Allow HTTPS"
        assert len(loaded_rb.nat_rules) == 1
        assert loaded_rb.nat_rules[0].method == "hide"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-001-2", "SCN-CACHE-008-1")
async def test_arodonata_assets_table_name_and_naive_utc_columns() -> None:
    """Verify every table in `ARODONATA_TABLE_NAMES` starts with `arodonata_` and all DateTime columns use `timezone=False` (`C5`, `I15`)."""
    from datetime import UTC as _UTC

    from sqlalchemy import DateTime
    from sqlmodel import SQLModel

    assert AssetRecord.__tablename__ == "arodonata_assets"
    assert GatewayTopologyRecord.__tablename__ == "arodonata_gateway_topology"
    assert "arodonata_assets" in ARODONATA_TABLE_NAMES
    assert "arodonata_gateway_topology" in ARODONATA_TABLE_NAMES
    assert "arodonata_topology_annotations" in ARODONATA_TABLE_NAMES
    assert "arodonata_topology_network_exclusions" in ARODONATA_TABLE_NAMES
    assert "arodonata_shared_objects" in ARODONATA_TABLE_NAMES
    assert "arodonata_object_refs" in ARODONATA_TABLE_NAMES
    assert "arodonata_shared_services" in ARODONATA_TABLE_NAMES
    assert "arodonata_service_refs" in ARODONATA_TABLE_NAMES
    assert "assets" not in ARODONATA_TABLE_NAMES
    assert len(ARODONATA_TABLE_NAMES) == 22

    for table_name in ARODONATA_TABLE_NAMES:
        assert table_name.startswith("arodonata_"), f"Table {table_name!r} must start with 'arodonata_'"

    now = utc_now()
    assert now.tzinfo is None
    aware = datetime(2026, 10, 25, 12, 0, 0, tzinfo=_UTC)
    assert to_naive_utc(aware) == datetime(2026, 10, 25, 12, 0, 0)
    assert to_naive_utc(aware).tzinfo is None  # type: ignore[union-attr]

    for table_name in ARODONATA_TABLE_NAMES:
        table = SQLModel.metadata.tables[table_name]
        for col in table.columns:
            if isinstance(col.type, DateTime):
                assert col.type.timezone is False, f"{table_name}.{col.name} must have DateTime(timezone=False)"


@pytest.mark.spec("SCN-CACHE-001-2", "SCN-CACHE-001-3")
async def test_database_manager_ignores_foreign_tables_and_recovers_legacy_v1_tables(tmp_path: Path) -> None:
    """Verify foreign tables in `SQLModel.metadata` are ignored and legacy v1 `domains`/`sid_cache` tables are dropped while `arodonata_*` tables are created (`C5`)."""
    from sqlmodel import SQLModel

    db_file = tmp_path / "legacy_upgrade.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    # 1. Register a foreign host-application table in SQLModel.metadata (e.g. a host "assets" table)
    hash_before = compute_schema_hash(SQLModel.metadata)
    foreign_table = Table(
        "host_app_custom_inventory",
        SQLModel.metadata,
        Column("asset_id", String, primary_key=True),
        Column("hostname", String, nullable=False),
    )
    try:
        # Foreign table must not affect Arodonata's schema hash
        assert compute_schema_hash(SQLModel.metadata) == hash_before

        db = DatabaseManager(engine=url)
        try:
            # Seed incompatible legacy v1 tables (`domains` with PK `mdm_dmn`, `sid_cache` with PK `mgmt_dmn_key`,
            # and `arodonata_schema_version` with integer `id` PK) before running initialize()
            async with db.engine.begin() as conn:
                await conn.execute(
                    text("CREATE TABLE arodonata_schema_version (id INTEGER PRIMARY KEY, version_hash TEXT NOT NULL)")
                )
                await conn.execute(
                    text("CREATE TABLE domains (mdm_dmn TEXT PRIMARY KEY, ip TEXT NOT NULL, domain_type TEXT NOT NULL)")
                )
                await conn.execute(
                    text("CREATE TABLE sid_cache (mgmt_dmn_key TEXT PRIMARY KEY, sid TEXT NOT NULL, ip TEXT NOT NULL)")
                )

            await db.initialize()

            async with db.engine.begin() as conn:
                table_names = await conn.run_sync(lambda sc: set(inspect(sc).get_table_names()))
                # Foreign host table was NOT created by Arodonata DatabaseManager
                assert "host_app_custom_inventory" not in table_names
                assert "arodonata_assets" in table_names
                assert "arodonata_domains" in table_names
                assert "arodonata_sid_cache" in table_names
                # Legacy v1 fingerprinted tables were dropped
                assert "domains" not in table_names
                assert "sid_cache" not in table_names

                domains_pk = await conn.run_sync(
                    lambda sc: inspect(sc).get_pk_constraint("arodonata_domains").get("constrained_columns")
                )
                sid_pk = await conn.run_sync(
                    lambda sc: inspect(sc).get_pk_constraint("arodonata_sid_cache").get("constrained_columns")
                )
                assert domains_pk == ["id"]
                assert sid_pk == ["id"]

            # Verify SqlCacheAdapter can now write and read domains and SIDs without NotNullViolation
            cache = SqlCacheAdapter(db)
            await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="u1", name="CMA1", active_ip="10.0.0.11")])
            await cache.upsert_sid(
                SIDCacheEntry(mgmt_name="mds1", domain_name="CMA1", sid="s-123", server_ip="10.0.0.11")
            )
            assert len(await cache.get_domains("mds1")) == 1
            assert (await cache.get_sid("mds1", "CMA1")) is not None
        finally:
            await db.close()
    finally:
        SQLModel.metadata.remove(foreign_table)


@pytest.mark.spec("SCN-CACHE-001-3")
async def test_colliding_host_unprefixed_tables_are_never_dropped_or_altered(tmp_path: Path) -> None:
    """Verify host application tables named `domains`, `sid_cache`, `distributed_locks`, `domain_sync_state` without v1 fingerprints are NEVER dropped or altered (`C5`)."""
    db_file = tmp_path / "host_collision.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    db = DatabaseManager(engine=url)
    try:
        async with db.engine.begin() as conn:
            await conn.execute(text("CREATE TABLE domains (tenant_id INTEGER PRIMARY KEY, fqdn TEXT NOT NULL)"))
            await conn.execute(text("INSERT INTO domains (tenant_id, fqdn) VALUES (1, 'corp.example.com')"))
            await conn.execute(text("CREATE TABLE sid_cache (token_id TEXT PRIMARY KEY, owner TEXT NOT NULL)"))
            await conn.execute(text("INSERT INTO sid_cache (token_id, owner) VALUES ('t1', 'alice')"))
            await conn.execute(text("CREATE TABLE distributed_locks (resource TEXT PRIMARY KEY, holder TEXT NOT NULL)"))
            await conn.execute(text("INSERT INTO distributed_locks (resource, holder) VALUES ('r1', 'node-1')"))
            await conn.execute(text("CREATE TABLE domain_sync_state (job_id INTEGER PRIMARY KEY, state TEXT NOT NULL)"))
            await conn.execute(text("INSERT INTO domain_sync_state (job_id, state) VALUES (42, 'running')"))

        await db.initialize()

        async with db.engine.begin() as conn:
            # All 4 host tables and their rows must remain intact!
            dom_row = (await conn.execute(text("SELECT tenant_id, fqdn FROM domains"))).one()
            assert tuple(dom_row) == (1, "corp.example.com")
            sid_row = (await conn.execute(text("SELECT token_id, owner FROM sid_cache"))).one()
            assert tuple(sid_row) == ("t1", "alice")
            lock_row = (await conn.execute(text("SELECT resource, holder FROM distributed_locks"))).one()
            assert tuple(lock_row) == ("r1", "node-1")
            sync_row = (await conn.execute(text("SELECT job_id, state FROM domain_sync_state"))).one()
            assert tuple(sync_row) == (42, "running")

            # And Arodonata's prefixed tables must also exist
            table_names = await conn.run_sync(lambda sc: set(inspect(sc).get_table_names()))
            assert ARODONATA_TABLE_NAMES <= table_names
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-001-1", "SCN-CACHE-001-2")
async def test_concurrent_initialize_and_out_of_band_dropped_table_recovery(tmp_path: Path) -> None:
    """Verify concurrent `DatabaseManager.initialize()` calls serialize cleanly (`C6`), out-of-band dropped tables are recreated even when `schema_hash` matches (`I2`), and incompatible column types/NOT NULL changes trigger table recreation (`I1`)."""
    import asyncio

    db_file = tmp_path / "concurrent_init.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    managers = [DatabaseManager(engine=url) for _ in range(4)]
    try:
        hashes = await asyncio.gather(*(m.initialize() for m in managers))
        assert len(set(hashes)) == 1

        # Simulate out-of-band table drop while arodonata_schema_version still holds the current hash (I2)
        async with managers[0].engine.begin() as conn:
            await conn.execute(text("DROP TABLE arodonata_objects"))

        # Re-initializing must detect the missing managed table and recreate it even though schema_hash matched
        await managers[1].initialize()
        async with managers[1].engine.begin() as conn:
            table_names = await conn.run_sync(lambda sc: set(inspect(sc).get_table_names()))
            assert "arodonata_objects" in table_names

        # Simulate column type incompatibility on arodonata_domains (updated_at as INTEGER instead of DATETIME) (I1)
        async with managers[0].engine.begin() as conn:
            await conn.execute(text("DELETE FROM arodonata_schema_version"))
            await conn.execute(text("DROP TABLE arodonata_domains"))
            await conn.execute(
                text("CREATE TABLE arodonata_domains (id TEXT PRIMARY KEY, mgmt_name TEXT, updated_at INTEGER)")
            )

        await managers[2].initialize()
        cache = SqlCacheAdapter(managers[2])
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="u1", name="CMA1", active_ip="10.0.0.11")])
        assert len(await cache.get_domains("mds1")) == 1
    finally:
        for m in managers:
            await m.close()


async def test_in_memory_sqlite_concurrent_session_isolation_and_dialect_on_conflict_upsert() -> None:
    """Verify in-memory SQLite concurrent sessions do not cross-rollback (`W17`) and `SqlCacheAdapter` uses atomic `ON CONFLICT` upserts (`W21`)."""
    import asyncio

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)

        # Concurrent first-insert and update upserts for the same primary key must never raise IntegrityError (W21)
        async def _upsert_worker(idx: int) -> None:
            await cache.upsert_domains(
                [DomainInfo(mgmt_name="mds1", uid="u-cma1", name="CMA1", active_ip=f"10.0.0.{idx}")]
            )
            await cache.upsert_objects(
                [
                    CPObject.from_cp_dict(
                        "mds1",
                        "CMA1",
                        {"uid": "h-shared", "name": f"host-{idx}", "type": "host", "ipv4-address": f"10.1.1.{idx}"},
                    )
                ]
            )
            await cache.upsert_services(
                [
                    CPService.from_cp_dict(
                        "mds1",
                        "CMA1",
                        {"uid": "s-shared", "name": f"svc-{idx}", "type": "service-tcp", "port": str(8000 + idx)},
                    )
                ]
            )

        await asyncio.gather(*(_upsert_worker(i) for i in range(1, 9)))

        dom = await cache.get_domain("mds1", "CMA1")
        assert dom is not None
        obj = await cache.get_object_by_uid("mds1", "CMA1", "h-shared")
        assert obj is not None
        svc = await cache.get_service_by_uid("mds1", "CMA1", "s-shared")
        assert svc is not None
    finally:
        await db.close()


async def test_database_manager_tolerates_duplicate_column_and_index_errors_in_savepoints(tmp_path: Path) -> None:
    """Verify `_is_benign_concurrent_ddl_error` and savepoint-wrapped `ALTER TABLE` tolerate duplicate column errors."""
    from sqlalchemy.exc import OperationalError

    from arodonata.adapters.storage.database import _is_benign_concurrent_ddl_error

    assert _is_benign_concurrent_ddl_error(OperationalError("ALTER TABLE", {}, Exception("duplicate column name: x")))
    assert _is_benign_concurrent_ddl_error(
        OperationalError("CREATE INDEX", {}, Exception("relation 'idx_x' already exists"))
    )
    assert not _is_benign_concurrent_ddl_error(OperationalError("ALTER TABLE", {}, Exception("syntax error near FROM")))


@pytest.mark.spec("SCN-CACHE-002-1", "SCN-CACHE-006-1")
async def test_duplicate_named_objects_and_services_with_distinct_uids_and_human_readable_ids() -> None:
    """Verify duplicate-named objects/services (`email`) with distinct UIDs coexist in DB and expose human-readable composite IDs."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)

        # Two objects sharing the exact name "email" in the same domain with distinct UIDs
        obj_email_1 = CPObject.from_cp_dict(
            "mds1",
            "General",
            {
                "uid": "uid-email-1",
                "name": "email",
                "type": "application-site",
                "primary-category": "Custom_Application_Site",
                "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                "urls-defined-as-regular-expression": True,
                "description": "Custom regex site",
            },
        )
        obj_email_2 = CPObject.from_cp_dict(
            "mds1",
            "General",
            {"uid": "uid-email-2", "name": "email", "type": "application-site"},
        )
        await cache.replace_domain_objects(
            "mds1",
            "General",
            [obj_email_1, obj_email_2],
            types=["application-site"],
        )
        objs = await cache.get_objects("mds1", "General", names=["email"])
        assert len(objs) == 2
        assert {o.uid for o in objs} == {"uid-email-1", "uid-email-2"}
        assert {o.id for o in objs} == {"mds1:General:uid-email-1", "mds1:General:uid-email-2"}
        assert [o.object_id for o in objs] == ["mds1:General:email", "mds1:General:email"]
        hydrated_1 = next(o for o in objs if o.uid == "uid-email-1")
        assert hydrated_1.primary_category == "Custom_Application_Site"
        assert hydrated_1.url_list == [r"\/baidu\.com", r"\.baidu\.com"]
        assert hydrated_1.urls_defined_as_regular_expression is True
        assert hydrated_1.description == "Custom regex site"

        # Two services sharing the exact name "email" in the same domain with distinct UIDs
        svc_email_1 = CPService.from_cp_dict(
            "mds1",
            "General",
            {"uid": "uid-svc-email-1", "name": "email", "type": "service-other"},
        )
        svc_email_2 = CPService.from_cp_dict(
            "mds1",
            "General",
            {"uid": "uid-svc-email-2", "name": "email", "type": "service-other"},
        )
        await cache.replace_domain_services(
            "mds1",
            "General",
            [svc_email_1, svc_email_2],
            types=["service-other"],
        )
        svcs = await cache.get_services("mds1", "General", names=["email"])
        assert len(svcs) == 2
        assert {s.uid for s in svcs} == {"uid-svc-email-1", "uid-svc-email-2"}
        assert {s.id for s in svcs} == {"mds1:General:uid-svc-email-1", "mds1:General:uid-svc-email-2"}
        assert [s.service_id for s in svcs] == ["mds1:General:email", "mds1:General:email"]

        # Assets with asset_id, parent_id, parent_asset_id, member_asset_ids, virtual_system_asset_ids, and upsert_assets
        cluster = Asset(
            uid="c-1",
            name="gw-cluster",
            type="CpmiGatewayCluster",
            mgmt_name="mds1",
            domain_name="General",
            member_uids=["m-1"],
            member_asset_ids=["mds1:General:gw-m1"],
        )
        member = Asset(
            uid="m-1",
            name="gw-m1",
            type="CpmiClusterMember",
            mgmt_name="mds1",
            domain_name="General",
            parent_uid="c-1",
            parent_name="gw-cluster",
        )
        await cache.replace_domain_assets("mds1", "General", [cluster, member])
        loaded_assets = {a.uid: a for a in await cache.get_assets("mds1", "General")}
        assert loaded_assets["c-1"].asset_id == "mds1:General:gw-cluster"
        assert loaded_assets["c-1"].member_asset_ids == ["mds1:General:gw-m1"]
        assert loaded_assets["m-1"].asset_id == "mds1:General:gw-m1"
        assert loaded_assets["m-1"].parent_id == "mds1:General:c-1"
        assert loaded_assets["m-1"].parent_asset_id == "mds1:General:gw-cluster"

        # Test upsert_assets updating cross-domain parent_asset_id
        vs = Asset(
            uid="vs-1",
            name="vs-tenant-1",
            type="virtual-system",
            mgmt_name="mds1",
            domain_name="Tenant",
            parent_uid="vsx-1",
            parent_name="vsx-core",
            parent_id="mds1:Infra:vsx-1",
            parent_asset_id="mds1:Infra:vsx-core",
        )
        await cache.upsert_assets([vs])
        tenant_assets = await cache.get_assets("mds1", "Tenant")
        assert len(tenant_assets) == 1
        assert tenant_assets[0].asset_id == "mds1:Tenant:vs-tenant-1"
        assert tenant_assets[0].parent_id == "mds1:Infra:vsx-1"
        assert tenant_assets[0].parent_asset_id == "mds1:Infra:vsx-core"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-011-1")
async def test_gateway_topology_persistence_and_64bit_ipv4_bounds() -> None:
    """Verify `arodonata_gateway_topology` schema auto-migration, `BigInteger` upper-half IPv4 bounds, `replace_domain_topology`, and `upsert_gateway_topology`."""
    from sqlalchemy import BigInteger
    from sqlmodel import SQLModel

    topo_table = SQLModel.metadata.tables["arodonata_gateway_topology"]
    assert isinstance(topo_table.c.ip_first_int.type, BigInteger)
    assert isinstance(topo_table.c.ip_last_int.type, BigInteger)

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)

        # 192.168.1.0/24 -> 3232235776..3232236031 (exceeds signed 32-bit int 2147483647)
        entry_connected = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Domain4",
            gateway_uid="gw-uid-1",
            gateway_name="gw-edge-1",
            gateway_type="simple-gateway",
            interface_name="eth1",
            interface_ipv4="192.168.1.1",
            interface_mask_length=24,
            topology_zone="internal",
            source_type="interface_connected",
            source_ref="connected",
            cidr_or_range="192.168.1.0/24",
            ip_first_int=3232235776,
            ip_last_int=3232236031,
            prefix_len=24,
        )
        # External 0.0.0.0/0 -> 0..4294967295 (255.255.255.255)
        entry_external = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Domain4",
            gateway_uid="gw-uid-1",
            gateway_name="gw-edge-1",
            gateway_type="simple-gateway",
            interface_name="eth0",
            interface_ipv4="203.0.113.2",
            interface_mask_length=29,
            topology_zone="external",
            source_type="external_interface",
            source_ref="leads-to-internet",
            cidr_or_range="0.0.0.0/0",
            ip_first_int=0,
            ip_last_int=4294967295,
            prefix_len=0,
        )
        sync_state = DomainSyncState(
            mgmt_name="mds1",
            domain_name="Domain4",
            scope="topology",
            item_type="*",
            status="ok",
            object_count=2,
            synced_at=utc_now(),
        )
        count = await cache.replace_domain_topology(
            "mds1",
            "Domain4",
            [entry_connected, entry_external],
            sync_states=[sync_state],
        )
        assert count == 2

        loaded_all = await cache.get_gateway_topology("mds1", "Domain4")
        assert len(loaded_all) == 2
        by_if = {e.interface_name: e for e in loaded_all}
        assert by_if["eth1"].ip_first_int == 3232235776
        assert by_if["eth1"].ip_last_int == 3232236031
        assert by_if["eth0"].ip_last_int == 4294967295
        assert by_if["eth0"].topology_zone == "external"

        st = await cache.get_sync_state("mds1", "Domain4", "topology", "*")
        assert st is not None
        assert st.status == "ok"
        assert st.object_count == 2

        # Upsert an extensible dynamic route source on eth1 alongside connected subnet
        entry_bgp = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Domain4",
            gateway_uid="gw-uid-1",
            gateway_name="gw-edge-1",
            gateway_type="simple-gateway",
            interface_name="eth1",
            interface_ipv4="192.168.1.1",
            interface_mask_length=24,
            topology_zone="internal",
            source_type="bgp_route",
            source_ref="AS65001",
            cidr_or_range="172.31.0.0/16",
            ip_first_int=2887712768,
            ip_last_int=2887778303,
            prefix_len=16,
        )
        await cache.upsert_gateway_topology([entry_bgp])

        internal_only = await cache.get_gateway_topology(
            "mds1",
            "Domain4",
            gateway_names=["gw-edge-1"],
            topology_zone="internal",
        )
        assert len(internal_only) == 2
        assert {e.source_type for e in internal_only} == {"interface_connected", "bgp_route"}

        bgp_only = await cache.get_gateway_topology(
            "mds1",
            "Domain4",
            gateway_uids=["gw-uid-1"],
            source_types=["bgp_route"],
        )
        assert len(bgp_only) == 1
        assert bgp_only[0].cidr_or_range == "172.31.0.0/16"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-004-1")
async def test_batched_core_replace_and_duplicate_pk_upsert() -> None:
    """Verify multi-batch (>500 rows) `replace_domain_objects` and duplicate-PK `upsert_objects` persist cleanly."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        bulk_hosts = [
            CPObject.from_cp_dict(
                "mds1",
                "BulkDom",
                {
                    "uid": f"uid-h-{i}",
                    "name": f"H_Bulk_{i}",
                    "type": "host",
                    "ipv4-address": f"10.50.{i // 256}.{i % 256}",
                },
            )
            for i in range(1250)
        ]
        written = await cache.replace_domain_objects("mds1", "BulkDom", bulk_hosts, types=["host"])
        assert written == 1250

        loaded = await cache.get_objects("mds1", "BulkDom", types=["host"])
        assert len(loaded) == 1250

        # Duplicate PK in a single upsert batch keeps the final value without raising SQL errors
        dup_updates = [
            CPObject.from_cp_dict(
                "mds1",
                "BulkDom",
                {"uid": "uid-h-0", "name": "H_Bulk_0_v1", "type": "host", "ipv4-address": "10.99.0.1"},
            ),
            CPObject.from_cp_dict(
                "mds1",
                "BulkDom",
                {"uid": "uid-h-0", "name": "H_Bulk_0_v2", "type": "host", "ipv4-address": "10.99.0.2"},
            ),
        ]
        await cache.upsert_objects(dup_updates)
        updated = await cache.get_object_by_uid("mds1", "BulkDom", "uid-h-0")
        assert updated is not None
        assert updated.name == "H_Bulk_0_v2"
        assert updated.ipv4_address == "10.99.0.2"
    finally:
        await db.close()


async def test_batched_replace_domain_rulebase_and_package_only_snapshot() -> None:
    """Verify `replace_domain_rulebase` batches >500 rules via Core INSERT and `get_domain_rulebase_packages` avoids loading access rules."""
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        DomainRulebaseSnapshot,
        NatRuleEntry,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        access_rules = [
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="BulkRuleDom",
                layer_uid="layer-acc-1",
                layer_name="Network",
                uid=f"rule-uid-{i}",
                rule_number=str(i + 1),
                position=i,
                name=f"Rule_{i}",
                enabled=True,
                action="Accept",
            )
            for i in range(1150)
        ]
        nat_rules = [
            NatRuleEntry(
                mgmt_name="mds1",
                domain_name="BulkRuleDom",
                package_uid="pkg-nat-only",
                package_name="NatOnlyPkg",
                uid="nat-rule-1",
                rule_number="1",
                position=0,
                enabled=True,
            )
        ]
        snapshot = DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="BulkRuleDom",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="BulkRuleDom",
                    package_uid="pkg-main",
                    package_name="MainPkg",
                    rulebase_type="access",
                    layer_uid="layer-acc-1",
                    layer_name="Network",
                    position=0,
                    raw_data={"installation-targets": [{"name": "gw-1"}]},
                )
            ],
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="BulkRuleDom",
                    uid="layer-acc-1",
                    name="Network",
                    rulebase_type="access",
                )
            ],
            access_rules=access_rules,
            nat_rules=nat_rules,
        )
        await cache.replace_domain_rulebase(snapshot)

        full_snap = await cache.get_domain_rulebase("mds1", "BulkRuleDom")
        assert len(full_snap.access_rules) == 1150
        assert len(full_snap.nat_rules) == 1

        pkg_only = await cache.get_domain_rulebase_packages("mds1", "BulkRuleDom")
        assert len(pkg_only.package_layers) == 1
        assert pkg_only.package_layers[0].package_name == "MainPkg"
        # Lightweight snapshot never loads access rules into memory, only package layers + 1 stub per NAT-only package
        assert pkg_only.access_rules == []
        assert len(pkg_only.nat_rules) == 1
        assert pkg_only.nat_rules[0].package_name == "NatOnlyPkg"
    finally:
        await db.close()


async def test_sql_cache_adapter_package_catalog_and_targeted_rulebase_layers() -> None:
    """Verify `replace_domain_package_catalog` and `upsert_domain_rulebase_layers` preserve sibling layers and sync slices."""
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        NatRuleEntry,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
        RulebaseSectionEntry,
    )

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        assert isinstance(cache, CachePort)

        # 1. Replace package catalog with two packages
        pkg_links = [
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-a",
                package_name="PkgA",
                rulebase_type="access",
                layer_uid="layer-a",
                layer_name="LayerA",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-b",
                package_name="PkgB",
                rulebase_type="access",
                layer_uid="layer-b",
                layer_name="LayerB",
                position=1,
            ),
        ]
        pkg_sync = DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="rulebase",
            item_type="packages",
            status="ok",
            object_count=2,
            synced_at=utc_now(),
        )
        inserted_links = await cache.replace_domain_package_catalog(
            "mds1",
            "Corp",
            pkg_links,
            sync_states=[pkg_sync],
        )
        assert inserted_links == 2
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None
        st_pkgs = await cache.get_sync_state("mds1", "Corp", "rulebase", "packages")
        assert st_pkgs is not None and st_pkgs.status == "ok"

        # 2. Upsert layers for PkgA and PkgB separately
        await cache.upsert_domain_rulebase_layers(
            "mds1",
            "Corp",
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="layer-a",
                    name="LayerA",
                    rulebase_type="access",
                )
            ],
            sections=[
                RulebaseSectionEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-a",
                    layer_name="LayerA",
                    rulebase_type="access",
                    uid="sec-a",
                    name="SecA",
                    position=1,
                    rule_uids=["r-a1", "r-a2"],
                )
            ],
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-a",
                    layer_name="LayerA",
                    section_uid="sec-a",
                    uid="r-a1",
                    name="RuleA1",
                    position=1,
                ),
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-a",
                    layer_name="LayerA",
                    section_uid="sec-a",
                    uid="r-a2",
                    name="RuleA2",
                    position=2,
                ),
            ],
            replaced_layer_uids=["layer-a"],
            sync_states=[
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    scope="rulebase",
                    item_type="package:access:pkg-a",
                    status="ok",
                    object_count=2,
                    synced_at=utc_now(),
                )
            ],
        )
        await cache.upsert_domain_rulebase_layers(
            "mds1",
            "Corp",
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="layer-b",
                    name="LayerB",
                    rulebase_type="access",
                )
            ],
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-b",
                    layer_name="LayerB",
                    uid="r-b1",
                    name="RuleB1",
                    position=1,
                )
            ],
            nat_rules=[
                NatRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-b",
                    package_name="PkgB",
                    uid="nat-b1",
                    name="NatB1",
                    position=1,
                )
            ],
            replaced_layer_uids=["layer-b"],
            replaced_nat_package_uids=["pkg-b"],
        )

        # 3. Re-upserting layer-a with 1 rule deletes r-a2 without touching layer-b or nat-b1 or package_layers
        count_a = await cache.upsert_domain_rulebase_layers(
            "mds1",
            "Corp",
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="layer-a",
                    name="LayerA",
                    rulebase_type="access",
                )
            ],
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-a",
                    layer_name="LayerA",
                    uid="r-a1",
                    name="RuleA1-Updated",
                    position=1,
                )
            ],
            replaced_layer_uids=["layer-a"],
        )
        assert count_a == 1

        # 4. Replacing package catalog alone preserves existing layer/rule rows
        await cache.replace_domain_package_catalog("mds1", "Corp", pkg_links[:1])
        snap = await cache.get_domain_rulebase("mds1", "Corp")
        assert len(snap.package_layers) == 1
        assert sorted(r.uid for r in snap.access_rules) == ["r-a1", "r-b1"]
        assert snap.sections == []  # sec-a was replaced when layer-a re-upserted with sections=[]
        assert [r.uid for r in snap.nat_rules] == ["nat-b1"]
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-001-4")
async def test_local_sqlite_cache_permissions_0700_dir_and_0600_file(tmp_path: Path) -> None:
    """SCN-CACHE-001-4: Local file-backed SQLite DB enforces 0700 parent dir and 0600 file permissions."""
    import os

    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permissions required")

    db_file = tmp_path / "secure_cache_dir" / "sub" / "arodonata_cache.db"
    db = DatabaseManager(engine=f"sqlite+aiosqlite:///{db_file}")
    try:
        await db.initialize()
        assert (os.stat(db_file.parent).st_mode & 0o777) == 0o700
        assert (os.stat(db_file.parent.parent).st_mode & 0o777) == 0o700
        assert (os.stat(db_file).st_mode & 0o777) == 0o600
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-020-2")
async def test_sqlite_rejects_symlinks_and_tightens_preexisting_file_permissions(tmp_path: Path) -> None:
    """SCN-CACHE-020-2: DatabaseManager rejects SQLite symlinks/non-regular files and tightens pre-existing 0644 files to 0600."""
    import os

    from arodonata.core.errors import CacheError

    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permissions and symlinks required")

    # 1. Pre-existing regular file with 0644 is tightened to 0600
    existing_db = tmp_path / "preexisting.db"
    existing_db.write_bytes(b"")
    os.chmod(existing_db, 0o644)
    db = DatabaseManager(engine=f"sqlite+aiosqlite:///{existing_db}")
    try:
        await db.initialize()
        assert (os.stat(existing_db).st_mode & 0o777) == 0o600
    finally:
        await db.close()

    # 2. Pre-planted symlink (valid target and dangling) fails closed before SQLite opens it
    target_file = tmp_path / "real_target.db"
    target_file.write_bytes(b"original")
    symlink_db = tmp_path / "symlink.db"
    symlink_db.symlink_to(target_file)
    with pytest.raises(CacheError, match="symlink"):
        DatabaseManager(engine=f"sqlite+aiosqlite:///{symlink_db}")
    assert target_file.read_bytes() == b"original"

    dangling_link = tmp_path / "dangling.db"
    dangling_target = tmp_path / "does_not_exist.db"
    dangling_link.symlink_to(dangling_target)
    with pytest.raises(CacheError, match="symlink"):
        DatabaseManager(engine=f"sqlite+aiosqlite:///{dangling_link}")
    assert not dangling_target.exists()

    # 3. Non-regular path (directory) fails closed
    dir_path = tmp_path / "dir_as_db.db"
    dir_path.mkdir()
    with pytest.raises(CacheError, match="regular file"):
        DatabaseManager(engine=f"sqlite+aiosqlite:///{dir_path}")


@pytest.mark.spec("SCN-CACHE-021-1")
async def test_external_sqlite_engine_and_file_exists_toctou_hardening(tmp_path: Path) -> None:
    """SCN-CACHE-021-1: External file-backed SQLite AsyncEngine and FileExistsError race enforce symlink & 0o600 checks."""
    import os

    from sqlalchemy.ext.asyncio import create_async_engine

    from arodonata.core.errors import CacheError

    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permissions and symlinks required")

    # 1. External AsyncEngine on pre-existing 0644 file tightens to 0o600 during initialize()
    ext_file = tmp_path / "external_0644.db"
    ext_file.write_bytes(b"")
    os.chmod(ext_file, 0o644)
    ext_engine = create_async_engine(f"sqlite+aiosqlite:///{ext_file}")
    db_ext = DatabaseManager(engine=ext_engine)
    try:
        await db_ext.initialize()
        assert (os.stat(ext_file).st_mode & 0o777) == 0o600
    finally:
        await db_ext.close()
        await ext_engine.dispose()

    # 2. External AsyncEngine pointing at symlink fails closed inside initialize()
    real_target = tmp_path / "real_ext.db"
    real_target.write_bytes(b"safe")
    sym_ext = tmp_path / "sym_ext.db"
    sym_ext.symlink_to(real_target)
    sym_engine = create_async_engine(f"sqlite+aiosqlite:///{sym_ext}")
    db_sym = DatabaseManager(engine=sym_engine)
    try:
        with pytest.raises(CacheError, match="symlink"):
            await db_sym.initialize()
        assert real_target.read_bytes() == b"safe"
    finally:
        await db_sym.close()
        await sym_engine.dispose()

    # 3. Direct helper rejects symlinks and tightens 0644 files (used in FileExistsError race branch)
    from arodonata.adapters.storage.database import _validate_and_harden_sqlite_file

    raced_file = tmp_path / "raced.db"
    raced_file.write_bytes(b"")
    os.chmod(raced_file, 0o644)
    _validate_and_harden_sqlite_file(raced_file)
    assert (os.stat(raced_file).st_mode & 0o777) == 0o600

    with pytest.raises(CacheError, match="symlink"):
        _validate_and_harden_sqlite_file(sym_ext)


@pytest.mark.spec("SCN-CACHE-022-1")
async def test_external_nonexistent_sqlite_engine_and_file_uri_hardening(tmp_path: Path) -> None:
    """SCN-CACHE-022-1: External non-existent SQLite AsyncEngine and file: URI enforce 0o700 dir, symlink safety, 0o600 file."""
    import os

    from sqlalchemy.ext.asyncio import create_async_engine

    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.core.errors import CacheError

    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permissions and symlinks required")

    # 1. Externally constructed AsyncEngine targeting a non-existent file inside a 0o755 dir
    ext_dir = tmp_path / "ext_cache_dir"
    ext_dir.mkdir(mode=0o755)
    os.chmod(ext_dir, 0o755)
    ext_file = ext_dir / "new_ext.db"
    ext_engine = create_async_engine(f"sqlite+aiosqlite:///{ext_file}")
    client = ArodonataClient(ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k"), engine=ext_engine)
    try:
        await client.initialize()
        assert (os.stat(ext_dir).st_mode & 0o777) == 0o700
        assert (os.stat(ext_file).st_mode & 0o777) == 0o600
    finally:
        await client.close(logout=False)
        await ext_engine.dispose()

    # 2. file: URI path with query parameters enforces 0o700 dir and 0o600 file
    uri_dir = tmp_path / "uri_dir"
    uri_dir.mkdir(mode=0o755)
    os.chmod(uri_dir, 0o755)
    uri_file = uri_dir / "uri_cache.db"
    db_uri = DatabaseManager(engine=f"sqlite+aiosqlite:///file:{uri_file}?uri=true")
    try:
        await db_uri.initialize()
        assert (os.stat(uri_dir).st_mode & 0o777) == 0o700
        assert (os.stat(uri_file).st_mode & 0o777) == 0o600
    finally:
        await db_uri.close()

    # 3. file: URI pointing at a symlink is rejected before connect
    real_target = tmp_path / "uri_real.db"
    real_target.write_bytes(b"safe")
    uri_sym = tmp_path / "uri_sym.db"
    uri_sym.symlink_to(real_target)
    with pytest.raises(CacheError, match="symlink"):
        DatabaseManager(engine=f"sqlite+aiosqlite:///file:{uri_sym}?uri=true")


@pytest.mark.spec("SCN-SESS-019-2")
async def test_evict_sid_scopes_null_identity_and_row_id_without_wiping_siblings() -> None:
    """SCN-SESS-019-2: evict_sid(auth_identity=None) deletes only legacy NULL-identity rows; row_id deletes exact row."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    cache = SqlCacheAdapter(db)
    try:
        legacy = SIDCacheEntry(
            id="mds1:CMA1",
            mgmt_name="mds1",
            domain_name="CMA1",
            sid="sid_legacy_null",
            server_ip="10.0.0.11",
            auth_identity=None,
        )
        alice = SIDCacheEntry(
            id="mds1:CMA1:alice",
            mgmt_name="mds1",
            domain_name="CMA1",
            sid="sid_alice_scoped",
            server_ip="10.0.0.11",
            auth_identity="alice",
        )
        bob = SIDCacheEntry(
            id="mds1:CMA1:bob",
            mgmt_name="mds1",
            domain_name="CMA1",
            sid="sid_bob_scoped",
            server_ip="10.0.0.11",
            auth_identity="bob",
        )
        for entry in (legacy, alice, bob):
            await cache.upsert_sid(entry)

        # Direct auth_identity=None evicts ONLY the legacy NULL-identity row
        assert await cache.evict_sid("mds1", "CMA1", auth_identity=None) is True
        remaining = {e.id: e for e in await cache.list_sids("mds1")}
        assert set(remaining.keys()) == {"mds1:CMA1:alice", "mds1:CMA1:bob"}
        # Second call with auth_identity=None is a no-op and preserves alice & bob
        assert await cache.evict_sid("mds1", "CMA1", auth_identity=None) is False
        assert {e.id for e in await cache.list_sids("mds1")} == {"mds1:CMA1:alice", "mds1:CMA1:bob"}

        # Primary-key row_id eviction removes only the targeted row
        assert await cache.evict_sid("mds1", "CMA1", row_id="mds1:CMA1:alice") is True
        assert {e.id for e in await cache.list_sids("mds1")} == {"mds1:CMA1:bob"}
    finally:
        await db.close()


async def test_sql_cache_pushdown_empty_filters_limits_and_vsx_link_edge_cases() -> None:
    """Cover SQL pushdown short-circuit empty sequences, limits, has_cached_objects, and update_assets_vsx_links guards."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    cache = SqlCacheAdapter(db)
    try:
        assert await cache.has_cached_objects() is False
        assert await cache.has_cached_objects(domains=[]) is False

        await cache.upsert_objects(
            [
                CPObject.from_cp_dict(
                    "mds1", "D1", {"uid": "h1", "name": "h1", "type": "host", "ipv4-address": "1.1.1.1"}
                ),
                CPObject.from_cp_dict(
                    "mds1", "D2", {"uid": "h2", "name": "h2", "type": "host", "ipv4-address": "1.1.1.2"}
                ),
            ]
        )
        await cache.upsert_services(
            [
                CPService.from_cp_dict("mds1", "D1", {"uid": "s1", "name": "s1", "type": "service-tcp", "port": "80"}),
                CPService.from_cp_dict("mds1", "D2", {"uid": "s2", "name": "s2", "type": "service-tcp", "port": "443"}),
            ]
        )
        await cache.upsert_assets(
            [
                Asset(
                    mgmt_name="mds1",
                    domain_name="D1",
                    uid="a1",
                    name="gw1",
                    type="simple-gateway",
                    asset_role="gateway",
                    platform_family="gaia",
                    is_policy_target=True,
                    is_execution_target=True,
                ),
            ]
        )

        # has_cached_objects with mgmt_name=None, domains=[...]
        assert await cache.has_cached_objects(domains=["D1"]) is True
        assert await cache.has_cached_objects(domains=["NoSuchDomain"]) is False

        # Empty sequences short-circuit cleanly; domains + limit pushdown work across objects/services/assets
        assert await cache.get_objects("mds1", domains=[]) == []
        assert len(await cache.get_objects("mds1", domains=["D1", "D2"], limit=1)) == 1
        assert await cache.get_services("mds1", domains=[]) == []
        assert len(await cache.get_services("mds1", domains=["D1", "D2"], limit=1)) == 1
        assert await cache.get_assets("mds1", domains=[]) == []
        assert await cache.get_assets("mds1", roles=[]) == []
        assert await cache.get_assets("mds1", platforms=[]) == []
        assert (
            len(
                await cache.get_assets(
                    "mds1",
                    domains=["D1"],
                    roles=["gateway"],
                    platforms="gaia",
                    is_policy_target=True,
                    is_execution_target=True,
                    limit=1,
                )
            )
            == 1
        )
        assert await cache.get_assets("mds1", is_policy_target=False) == []
        assert await cache.get_assets("mds1", is_execution_target=False) == []

        # update_assets_vsx_links empty patches and non-allowlisted column patch
        assert await cache.update_assets_vsx_links([]) == 0
        assert await cache.update_assets_vsx_links([("mds1:D1:a1", utc_now(), {"not_allowed_col": "x"})]) == 0
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-032-1")
async def test_scn_topo_032_1_portable_128bit_ipv6_persistence() -> None:
    """SCN-TOPO-032-1: 128-bit IPv6 topology entries and exclusions persist portably via hex bounds without overflow."""
    import ipaddress

    from sqlalchemy import select as sa_select

    from arodonata.adapters.storage.tables import GatewayTopologyRecord, TopologyNetworkExclusionRecord
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyNetworkExclusion
    from arodonata.core.primitives import MAX_IPV6_INT, ip_int_to_hex

    net6 = ipaddress.IPv6Network("2001:db8:abcd::/48")
    lo6 = int(net6.network_address)
    hi6 = int(net6.broadcast_address)
    assert hi6 > (1 << 63) - 1  # Exceeds signed 64-bit BIGINT

    with pytest.raises(ValueError, match="::/0"):
        TopologyNetworkExclusion(scope="global", cidr_or_range="::/0")

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        v6_entry = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-v6",
            gateway_name="gw-v6",
            gateway_type="simple-gateway",
            interface_name="eth1",
            ip_version=6,
            interface_ipv6="2001:db8:abcd::1",
            interface_ipv6_mask_length=64,
            topology_zone="internal",
            source_type="interface_connected",
            source_ref="connected",
            cidr_or_range=str(net6),
            ip_first_int=lo6,
            ip_last_int=hi6,
            prefix_len=48,
        )
        v6_default = GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-v6",
            gateway_name="gw-v6",
            gateway_type="simple-gateway",
            interface_name="eth0",
            ip_version=6,
            interface_ipv6="2001:db8:ffff::1",
            interface_ipv6_mask_length=64,
            topology_zone="external",
            source_type="external_interface",
            source_ref="external",
            cidr_or_range="::/0",
            ip_first_int=0,
            ip_last_int=MAX_IPV6_INT,
            prefix_len=0,
        )
        await cache.replace_domain_topology("mds1", "Corp", [v6_entry, v6_default])

        v6_excl = TopologyNetworkExclusion(
            scope="global",
            cidr_or_range="fe80::/10",
            comment="IPv6 link-local",
        )
        assert v6_excl.ip_version == 6
        await cache.upsert_topology_network_exclusions([v6_excl])

        loaded = await cache.get_gateway_topology("mds1", "Corp")
        by_cidr = {e.cidr_or_range: e for e in loaded}
        assert by_cidr[str(net6)].ip_version == 6
        assert by_cidr[str(net6)].ip_first_int == lo6
        assert by_cidr[str(net6)].ip_last_int == hi6
        assert by_cidr[str(net6)].interface_ipv6 == "2001:db8:abcd::1"
        assert by_cidr[str(net6)].interface_ipv6_mask_length == 64
        assert by_cidr["::/0"].ip_version == 6
        assert by_cidr["::/0"].ip_last_int == MAX_IPV6_INT

        excls = await cache.get_topology_network_exclusions(scope="global")
        v6_loaded_excl = next(e for e in excls if e.cidr_or_range == "fe80::/10")
        assert v6_loaded_excl.ip_version == 6
        assert v6_loaded_excl.ip_first_int == int(ipaddress.IPv6Network("fe80::/10").network_address)
        assert v6_loaded_excl.ip_last_int == int(ipaddress.IPv6Network("fe80::/10").broadcast_address)

        # Verify raw SQL columns store hex bounds and NULL BigInteger for ip_version == 6
        async with db.session() as session:
            rec = (
                await session.execute(
                    sa_select(GatewayTopologyRecord).where(GatewayTopologyRecord.cidr_or_range == str(net6))
                )
            ).scalar_one()
            assert rec.ip_version == 6
            assert rec.ip_first_int is None
            assert rec.ip_last_int is None
            assert rec.ip_first_hex == ip_int_to_hex(lo6)
            assert rec.ip_last_hex == ip_int_to_hex(hi6)

            excl_rec = (
                await session.execute(
                    sa_select(TopologyNetworkExclusionRecord).where(
                        TopologyNetworkExclusionRecord.cidr_or_range == "fe80::/10"
                    )
                )
            ).scalar_one()
            assert excl_rec.ip_version == 6
            assert excl_rec.ip_first_int is None
            assert excl_rec.ip_last_int is None
            assert excl_rec.ip_first_hex < excl_rec.ip_last_hex
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-030-3")
async def test_external_sqlite_listener_detach_and_cpobject_round_trip(tmp_path: Path) -> None:
    """SCN-CACHE-030-3 (DA-013, DA-037): DatabaseManager performs zero listener mutations on external SQLite engines; CPObject metadata survives cache round-trip."""
    from sqlalchemy import event, text
    from sqlalchemy.ext.asyncio import create_async_engine

    from arodonata.core.models.objects import CPObject

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'shared_ext.db'}")
    sibling_calls = 0

    def _sibling_listener(_conn: Any, _rec: Any) -> None:
        nonlocal sibling_calls
        sibling_calls += 1

    event.listen(engine.sync_engine, "connect", _sibling_listener)
    baseline_connect = len(engine.sync_engine.pool.dispatch.connect)
    baseline_checkout = len(engine.sync_engine.pool.dispatch.checkout)
    try:
        db1 = DatabaseManager(engine=engine)
        assert len(engine.sync_engine.pool.dispatch.connect) == baseline_connect
        assert len(engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
        assert event.contains(engine.sync_engine, "connect", _sibling_listener) is True
        await db1.initialize()
        assert len(engine.sync_engine.pool.dispatch.connect) == baseline_connect
        assert len(engine.sync_engine.pool.dispatch.checkout) == baseline_checkout

        async with db1.session() as session:
            busy_timeout = (await session.execute(text("PRAGMA busy_timeout"))).scalar_one()
            assert int(busy_timeout) >= 30000
            lowered = (await session.execute(text("SELECT arodonata_lower('ОФИС')"))).scalar_one()
            assert lowered == "офис"

        cache = SqlCacheAdapter(db1)
        direct_obj = CPObject(
            id="mds1:DomA:app-1",
            object_id="mds1:DomA:AppSite",
            uid="app-1",
            name="AppSite",
            type="application-site",
            mgmt_name="mds1",
            domain_name="DomA",
            primary_category="Social Networking",
            additional_categories=["Custom_Cat"],
            url_list=["https://example.test/api"],
            urls_defined_as_regular_expression=True,
            description="Custom app site",
            groups=["AppGrp1"],
        )
        await cache.replace_domain_objects("mds1", "DomA", [direct_obj], types=["application-site"])
        loaded = await cache.get_object_by_uid("mds1", "DomA", "app-1")
        assert loaded is not None
        assert loaded.primary_category == "Social Networking"
        assert loaded.additional_categories == ["Custom_Cat"]
        assert loaded.url_list == ["https://example.test/api"]
        assert loaded.urls_defined_as_regular_expression is True
        assert loaded.description == "Custom app site"
        assert loaded.groups == ["AppGrp1"]

        await db1.close()
        assert len(engine.sync_engine.pool.dispatch.connect) == baseline_connect
        assert len(engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
        assert event.contains(engine.sync_engine, "connect", _sibling_listener) is True
        assert sibling_calls >= 1
    finally:
        await engine.dispose()


def test_shared_routing_predicate_and_row_dict_parity() -> None:
    """Verify `is_shared_object`, `is_shared_service`, and `is_shared_row_dict` agree across all D2 cases."""
    from arodonata.adapters.storage.cache.mappers import (
        _cp_object_to_ref_row,
        _cp_object_to_row,
        _cp_object_to_shared_row,
        _cp_service_to_ref_row,
        _cp_service_to_row,
        _cp_service_to_shared_row,
        _shared_and_ref_to_cp_object,
        _shared_and_ref_to_cp_service,
        is_shared_object,
        is_shared_row_dict,
        is_shared_service,
    )
    from arodonata.adapters.storage.tables import (
        ObjectRefRecord,
        ServiceRefRecord,
        SharedObjectRecord,
        SharedServiceRecord,
    )
    from arodonata.core.models.objects import CPObject
    from arodonata.core.models.services import CPService

    cases = [
        # (domain_name, original_domain, raw_data, expected_shared)
        ("Global", "Global", {"domain": {"domain-type": "global domain", "name": "Global"}}, True),
        ("Global", None, {}, True),
        ("Domain4", "Global", {"domain": {"domain-type": "global domain", "name": "Global"}}, True),
        ("Domain4", "  Global  ", {}, True),
        ("Domain4", "Check Point Data", {"domain": {"domain-type": "data domain", "name": "Check Point Data"}}, True),
        ("Domain4", "Domain4", {"domain": {"domain-type": "data domain", "name": "IPS Data"}}, True),
        ("General", None, {"domain": {"domain-type": "data domain", "name": "Check Point Data"}}, True),
        ("Domain4", "   ", {}, False),
        ("Domain4", "Domain4", {"domain": {"domain-type": "domain", "name": "Domain4"}}, False),
        ("Local", None, {}, False),  # Standalone SMS / local domainless object
    ]

    for idx, (dom, orig, raw, expected) in enumerate(cases):
        obj = CPObject(
            uid=f"u-obj-{idx}",
            name=f"obj_{idx}",
            type="host" if idx != 5 else "network",
            mgmt_name="mds1",
            domain_name=dom,
            original_domain=orig,
            ipv4_address="10.0.0.1" if idx % 2 == 0 else None,
            raw_data=dict(raw),
        )
        assert is_shared_object(obj) is expected
        obj_row = _cp_object_to_row(obj)
        assert is_shared_row_dict(obj_row) is expected
        if expected:
            s_row = _cp_object_to_shared_row(obj)
            r_row = _cp_object_to_ref_row(obj)
            assert s_row["source_authority"] == ("global_authoritative" if dom == "Global" else "cma_inferred")
            hydrated = _shared_and_ref_to_cp_object(ObjectRefRecord(**r_row), SharedObjectRecord(**s_row))
            assert hydrated.id == obj.id
            assert hydrated.object_id == f"mds1:{dom}:{obj.name}"
            assert hydrated.domain_name == dom
            assert hydrated.original_domain == (orig or dom)

        svc = CPService(
            uid=f"u-svc-{idx}",
            name=f"svc_{idx}",
            type="service-tcp",
            mgmt_name="mds1",
            domain_name=dom,
            original_domain=orig,
            port="443",
            protocol="tcp",
            raw_data=dict(raw),
        )
        assert is_shared_service(svc) is expected
        svc_row = _cp_service_to_row(svc)
        assert is_shared_row_dict(svc_row) is expected
        if expected:
            s_srow = _cp_service_to_shared_row(svc)
            r_srow = _cp_service_to_ref_row(svc)
            hydrated_svc = _shared_and_ref_to_cp_service(ServiceRefRecord(**r_srow), SharedServiceRecord(**s_srow))
            assert hydrated_svc.id == svc.id
            assert hydrated_svc.service_id == f"mds1:{dom}:{svc.name}"
            assert hydrated_svc.domain_name == dom


@pytest.mark.spec("SCN-CACHE-038-3")
async def test_legacy_sqlite_upgrade_migrates_shared_objects_and_services_preserving_sync_state(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Upgrading a pre-populated legacy SQLite DB moves shared rows in batches without dropping tables or resetting sync state."""
    from datetime import datetime

    from sqlalchemy import MetaData, insert
    from sqlalchemy import select as sa_select

    from arodonata.adapters.storage.tables import (
        CPObjectRecord,
        CPServiceRecord,
        DomainSyncStateRecord,
        ObjectRefRecord,
        SchemaVersionRecord,
        ServiceRefRecord,
        SharedObjectRecord,
        SharedServiceRecord,
    )

    db_file = tmp_path / "legacy_v18_shared.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    # 1. Build a legacy 18-table Metadata (before adding the 4 Wave 4B tables)
    legacy_table_names = frozenset(
        name
        for name in ARODONATA_TABLE_NAMES
        if name
        not in {
            "arodonata_shared_objects",
            "arodonata_object_refs",
            "arodonata_shared_services",
            "arodonata_service_refs",
        }
    )
    legacy_meta = MetaData()
    for tname in sorted(legacy_table_names):
        from sqlmodel import SQLModel as _SM

        _SM.metadata.tables[tname].to_metadata(legacy_meta)
    legacy_hash = compute_schema_hash(legacy_meta)

    legacy_db = DatabaseManager(engine=url, metadata=legacy_meta)
    try:
        async with legacy_db.engine.begin() as conn:
            await conn.run_sync(legacy_meta.create_all)
            await conn.execute(
                insert(legacy_meta.tables[SchemaVersionRecord.__tablename__]).values(
                    schema_hash=legacy_hash,
                    applied_at=datetime(2026, 1, 1, 0, 0, 0),
                )
            )
            await conn.execute(
                insert(legacy_meta.tables[DomainSyncStateRecord.__tablename__]).values(
                    [
                        {
                            "id": "mds1:Domain4:objects:*",
                            "mgmt_name": "mds1",
                            "domain_name": "Domain4",
                            "scope": "objects",
                            "item_type": "*",
                            "status": "ok",
                            "object_count": 4,
                        },
                        {
                            "id": "mds1:Global:objects:*",
                            "mgmt_name": "mds1",
                            "domain_name": "Global",
                            "scope": "objects",
                            "item_type": "*",
                            "status": "ok",
                            "object_count": 1,
                        },
                    ]
                )
            )

            t_old = datetime(2026, 1, 1, 10, 0, 0)
            t_mid = datetime(2026, 1, 2, 10, 0, 0)
            t_new = datetime(2026, 1, 3, 10, 0, 0)

            from arodonata.adapters.storage.cache.mappers import _cp_object_to_row, _cp_service_to_row
            from arodonata.core.models.objects import CPObject
            from arodonata.core.models.services import CPService

            row_glb = _cp_object_to_row(
                CPObject(
                    uid="u-glb-1",
                    name="glb-host-authoritative",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    ipv4_address="10.0.0.10",
                    comments="authoritative",
                    tags=["Prod"],
                    raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                    updated_at=t_old,
                )
            )
            row_glb_cma = _cp_object_to_row(
                CPObject(
                    uid="u-glb-1",
                    name="glb-host-stale",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Domain4",
                    original_domain="Global",
                    ipv4_address="10.0.0.99",
                    comments="cma-copy",
                    tags=["Prod"],
                    raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                    updated_at=t_new,  # Newer timestamp MUST NOT override Global!
                )
            )
            row_data_old = _cp_object_to_row(
                CPObject(
                    uid="u-data-1",
                    name="DMZ_Zone",
                    type="network",
                    mgmt_name="mds1",
                    domain_name="General",
                    original_domain="General",  # Equal to domain_name: only domain-type triggers Rule 3!
                    comments="older-data",
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                    updated_at=t_old,
                )
            )
            row_data_new = _cp_object_to_row(
                CPObject(
                    uid="u-data-1",
                    name="DMZ_Zone_Updated",
                    type="network",
                    mgmt_name="mds1",
                    domain_name="Domain4",
                    original_domain="Domain4",
                    comments="newer-data",
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                    updated_at=t_new,
                )
            )
            row_local = _cp_object_to_row(
                CPObject(
                    uid="u-local-1",
                    name="loc-host",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Domain4",
                    original_domain="Domain4",
                    ipv4_address="192.168.1.10",
                    raw_data={"domain": {"domain-type": "domain", "name": "Domain4"}},
                    updated_at=t_mid,
                )
            )
            await conn.execute(
                insert(legacy_meta.tables[CPObjectRecord.__tablename__]).values(
                    [row_glb, row_glb_cma, row_data_old, row_data_new, row_local]
                )
            )

            svc_d4 = _cp_service_to_row(
                CPService(
                    uid="u-svc-data",
                    name="http",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="Domain4",
                    original_domain="Check Point Data",
                    port="80",
                    protocol="tcp",
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                    updated_at=t_mid,
                )
            )
            svc_gen = _cp_service_to_row(
                CPService(
                    uid="u-svc-data",
                    name="http",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="General",
                    original_domain="General",
                    port="80",
                    protocol="tcp",
                    raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                    updated_at=t_old,
                )
            )
            svc_loc = _cp_service_to_row(
                CPService(
                    uid="u-svc-local",
                    name="custom-9000",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="Domain4",
                    original_domain="Domain4",
                    port="9000",
                    protocol="tcp",
                    raw_data={},
                    updated_at=t_mid,
                )
            )
            await conn.execute(
                insert(legacy_meta.tables[CPServiceRecord.__tablename__]).values([svc_d4, svc_gen, svc_loc])
            )
    finally:
        await legacy_db.close()

    # 2. Initialize new 22-table DatabaseManager on the legacy SQLite DB with small keyset batch size (2)
    #    so both Pass 1 and Pass 2 span multiple keyset batches (testing cross-batch updated_at guard too!).
    import arodonata.adapters.storage.database as db_mod

    monkeypatch.setattr(db_mod, "_LEGACY_MIGRATION_BATCH_SIZE", 2)
    upgraded_db = DatabaseManager(engine=url)
    try:
        new_hash = await upgraded_db.initialize()
        assert new_hash != legacy_hash

        # Re-running initialize() is idempotent and hits the schema-hash fast path
        await upgraded_db.initialize()

        async with upgraded_db.session() as s:
            local_objs = (await s.execute(sa_select(CPObjectRecord))).scalars().all()
            assert [o.uid for o in local_objs] == ["u-local-1"]

            shared_objs = {r.uid: r for r in (await s.execute(sa_select(SharedObjectRecord))).scalars().all()}
            assert set(shared_objs) == {"u-glb-1", "u-data-1"}
            # Global wins unconditionally over newer Domain4 copy
            assert shared_objs["u-glb-1"].source_authority == "global_authoritative"
            assert shared_objs["u-glb-1"].name == "glb-host-authoritative"
            # Deterministic (updated_at, id) CMA winner for data-domain Rule 3 rows
            assert shared_objs["u-data-1"].source_authority == "cma_inferred"
            assert shared_objs["u-data-1"].name == "DMZ_Zone_Updated"

            obj_refs = {(r.domain_name, r.uid) for r in (await s.execute(sa_select(ObjectRefRecord))).scalars().all()}
            assert obj_refs == {
                ("Global", "u-glb-1"),
                ("Domain4", "u-glb-1"),
                ("General", "u-data-1"),
                ("Domain4", "u-data-1"),
            }

            local_svcs = (await s.execute(sa_select(CPServiceRecord))).scalars().all()
            assert [sv.uid for sv in local_svcs] == ["u-svc-local"]
            shared_svcs = {r.uid: r for r in (await s.execute(sa_select(SharedServiceRecord))).scalars().all()}
            assert set(shared_svcs) == {"u-svc-data"}
            assert shared_svcs["u-svc-data"].source_authority == "cma_inferred"
            svc_refs = {(r.domain_name, r.uid) for r in (await s.execute(sa_select(ServiceRefRecord))).scalars().all()}
            assert svc_refs == {("Domain4", "u-svc-data"), ("General", "u-svc-data")}

            # Sync states MUST remain completely untouched!
            sync_rows = (await s.execute(sa_select(DomainSyncStateRecord))).scalars().all()
            assert {(r.domain_name, r.status) for r in sync_rows} == {("Domain4", "ok"), ("Global", "ok")}
    finally:
        await upgraded_db.close()


@pytest.mark.spec("SCN-CACHE-039-1")
async def test_external_sqlite_non_downgrading_busy_timeout_nullpool_invalidation_and_fallbacks(tmp_path: Path) -> None:
    """SCN-CACHE-039-1: External SQLite engines preserve higher host busy_timeout, raise lower timeouts, survive NullPool & invalidation, and handle conn_record/fetchone edge cases."""
    from types import SimpleNamespace

    from sqlalchemy import event, text
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool, StaticPool

    from arodonata import ObjectQuery
    from arodonata.core.models.objects import CPObject

    # 1. Higher host-configured busy_timeout (60000 ms) is never downgraded by default 30000 ms DatabaseManager
    host_engine = create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)

    def _host_high_timeout(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        try:
            cur.execute("PRAGMA busy_timeout = 60000")
        finally:
            cur.close()

    event.listen(host_engine.sync_engine, "connect", _host_high_timeout)
    base_connect = len(host_engine.sync_engine.pool.dispatch.connect)
    base_checkout = len(host_engine.sync_engine.pool.dispatch.checkout)
    try:
        db_default = DatabaseManager(engine=host_engine, busy_timeout_ms=30000)
        await db_default.initialize()
        async with db_default.session() as session:
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) == 60000
            assert (await session.execute(text("SELECT arodonata_lower('СЕТИ')"))).scalar_one() == "сети"
        await db_default.close()
        assert len(host_engine.sync_engine.pool.dispatch.connect) == base_connect
        assert len(host_engine.sync_engine.pool.dispatch.checkout) == base_checkout
    finally:
        await host_engine.dispose()

    # 2. Lower timeout is raised cleanly when a later DatabaseManager requests higher busy_timeout_ms (30000 -> 45000)
    raise_engine = create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)
    try:
        db_low = DatabaseManager(engine=raise_engine, busy_timeout_ms=30000)
        await db_low.initialize()
        async with db_low.session() as session:
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) == 30000

        db_high = DatabaseManager(engine=raise_engine, busy_timeout_ms=45000)
        async with db_high.session() as session:
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) == 45000

        # Subsequent low-timeout manager never downgrades the raised 45000 ms timeout
        async with db_low.session() as session:
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) == 45000

        await db_low.close()
        await db_high.close()
    finally:
        await raise_engine.dispose()

    # 3. NullPool external file-backed SQLite engine works with arodonata_lower and busy_timeout with zero listeners
    null_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'nullpool_ext.db'}", poolclass=NullPool)
    base_null_connect = len(null_engine.sync_engine.pool.dispatch.connect)
    base_null_checkout = len(null_engine.sync_engine.pool.dispatch.checkout)
    try:
        db_null = DatabaseManager(engine=null_engine, busy_timeout_ms=30000)
        await db_null.initialize()
        cache_null = SqlCacheAdapter(db_null)
        await cache_null.upsert_objects(
            [CPObject(uid="u-null-1", name="Филиал_Юг", type="host", mgmt_name="mds", domain_name="DomA")]
        )
        hits = await cache_null.get_objects(
            query=ObjectQuery(mgmt_name="mds", domain_name="DomA", names=["филиал_юг"], case_insensitive=True)
        )
        assert [o.name for o in hits] == ["Филиал_Юг"]
        async with db_null.session() as session:
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) >= 30000
        await db_null.close()
        assert len(null_engine.sync_engine.pool.dispatch.connect) == base_null_connect
        assert len(null_engine.sync_engine.pool.dispatch.checkout) == base_null_checkout
    finally:
        await null_engine.dispose()

    # 4. Connection invalidation/reconnect clears conn_record.info and re-registers arodonata_lower cleanly
    inv_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'inv_ext.db'}")
    try:
        db_inv = DatabaseManager(engine=inv_engine, busy_timeout_ms=30000)
        await db_inv.initialize()
        async with db_inv.session() as session:
            assert (await session.execute(text("SELECT arodonata_lower('ОФИС')"))).scalar_one() == "офис"

        async with inv_engine.connect() as raw_conn:
            await raw_conn.invalidate()

        async with db_inv.session() as session:
            assert (await session.execute(text("SELECT arodonata_lower('ОФИС')"))).scalar_one() == "офис"
            assert int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one()) >= 30000
        await db_inv.close()
    finally:
        await inv_engine.dispose()

    # 5. Direct defensive unit test for conn_record is None and empty fetchone() is None
    executed_sql: list[str] = []
    registered_udfs: list[tuple[str, int]] = []
    cursor_closed = False

    class _FakeCursor:
        def execute(self, sql: str) -> None:
            executed_sql.append(sql)

        def fetchone(self) -> None:
            return None

        def close(self) -> None:
            nonlocal cursor_closed
            cursor_closed = True

    class _FakeDbapiConn:
        def create_function(self, name: str, num_params: int, _fn: Any, **_kwargs: Any) -> None:
            registered_udfs.append((name, num_params))

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

    fake_fairy = SimpleNamespace(_connection_record=None, dbapi_connection=_FakeDbapiConn())
    fake_sync_conn = SimpleNamespace(connection=fake_fairy)

    db_stub = DatabaseManager(
        engine=create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool), busy_timeout_ms=35000
    )
    try:
        db_stub._ensure_sqlite_connection_ready_sync(fake_sync_conn)  # type: ignore[arg-type]
        assert registered_udfs == [("arodonata_lower", 1)]
        assert executed_sql == ["PRAGMA busy_timeout", "PRAGMA busy_timeout = 35000"]
        assert cursor_closed is True
    finally:
        await db_stub.engine.dispose()


@pytest.mark.spec("SCN-CACHE-039-2")
async def test_external_sqlite_clean_transaction_state_pool_return_and_initialize_ordering(tmp_path: Path) -> None:
    """SCN-CACHE-039-2: External SQLite preserves clean transaction state, works with session.begin() and rulebase snapshot reads, returns pooled connections, and initializes before BEGIN IMMEDIATE."""
    import asyncio

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool, StaticPool

    from arodonata.core.models.objects import CPObject

    # 1. Clean transaction state, session.begin() persistence, and rulebase._begin_snapshot_read() on StaticPool & NullPool
    for label, pool_cls, url in [
        ("static", StaticPool, "sqlite+aiosqlite:///:memory:"),
        ("null", NullPool, f"sqlite+aiosqlite:///{tmp_path / 'tx_null.db'}"),
    ]:
        ext_engine = create_async_engine(url, poolclass=pool_cls)
        try:
            db = DatabaseManager(engine=ext_engine)
            await db.initialize()

            async with db.session() as session:
                assert session.in_transaction() is False, f"{label}: session autobegin triggered before caller work"
                assert session.bind is not None
                assert session.bind.in_transaction() is False, f"{label}: bound connection already in transaction"
                async with session.begin():
                    await session.execute(
                        text("CREATE TABLE IF NOT EXISTS _tx_probe (id INTEGER PRIMARY KEY, val TEXT)")
                    )
                    await session.execute(
                        text("INSERT INTO _tx_probe (id, val) VALUES (1, :val)"),
                        {"val": label},
                    )

            # Verify commit persisted across a new session
            async with db.session() as session:
                row_val = (await session.execute(text("SELECT val FROM _tx_probe WHERE id = 1"))).scalar_one()
                assert row_val == label

            # Verify rulebase._begin_snapshot_read() works cleanly on external SQLite
            cache = SqlCacheAdapter(db)
            snapshot = await cache.get_domain_rulebase_packages("mds", f"Dom_{label}")
            assert snapshot.package_layers == []
            assert snapshot.nat_rules == []

            await db.close()
        finally:
            await ext_engine.dispose()

    # 2. Pool checkedout() returns to baseline after normal exit, exception, and CancelledError
    pool_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'pool_return.db'}")
    try:
        db_pool = DatabaseManager(engine=pool_engine)
        await db_pool.initialize()
        baseline_checkedout = pool_engine.sync_engine.pool.checkedout()

        # Normal exit
        async with db_pool.session() as session:
            await session.execute(text("SELECT 1"))
        assert pool_engine.sync_engine.pool.checkedout() == baseline_checkedout

        # Application exception
        with pytest.raises(ValueError, match="boom"):
            async with db_pool.session() as session:
                await session.execute(text("SELECT 1"))
                raise ValueError("boom")
        assert pool_engine.sync_engine.pool.checkedout() == baseline_checkedout

        # CancelledError
        with pytest.raises(asyncio.CancelledError):
            async with db_pool.session() as session:
                await session.execute(text("SELECT 1"))
                raise asyncio.CancelledError
        assert pool_engine.sync_engine.pool.checkedout() == baseline_checkedout

        # Verify cache still usable after error & cancellation
        cache_pool = SqlCacheAdapter(db_pool)
        await cache_pool.upsert_objects(
            [CPObject(uid="u-after-err", name="AfterErr", type="host", mgmt_name="mds", domain_name="DomA")]
        )
        assert await cache_pool.get_object_by_uid("mds", "DomA", "u-after-err") is not None

        await db_pool.close()
    finally:
        await pool_engine.dispose()

    # 3. initialize() runs _ensure_sqlite_connection_ready_sync strictly BEFORE BEGIN IMMEDIATE
    from sqlalchemy import event

    order_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'init_order.db'}")
    call_order: list[str] = []

    def _on_before_cursor_execute(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if statement == "BEGIN IMMEDIATE":
            call_order.append("BEGIN IMMEDIATE")

    event.listen(order_engine.sync_engine, "before_cursor_execute", _on_before_cursor_execute)
    try:
        db_order = DatabaseManager(engine=order_engine)
        orig_ready = db_order._ensure_sqlite_connection_ready_sync

        def _spy_ready(sync_conn: Any) -> None:
            call_order.append("ensure_ready")
            orig_ready(sync_conn)

        db_order._ensure_sqlite_connection_ready_sync = _spy_ready  # type: ignore[method-assign]
        await db_order.initialize()
        assert call_order[:2] == ["ensure_ready", "BEGIN IMMEDIATE"]
        await db_order.close()
    finally:
        event.remove(order_engine.sync_engine, "before_cursor_execute", _on_before_cursor_execute)
        await order_engine.dispose()


@pytest.mark.spec("SCN-CACHE-039-1")
def test_ast_barrier_zero_listener_mutations_on_external_sqlite_engines() -> None:
    """SCN-CACHE-039-1 (Barrier 2): Whole-module AST check guaranteeing event.listen is restricted solely to owned _create_engine path."""
    import ast

    db_path = Path(__file__).resolve().parents[2] / "src" / "arodonata" / "adapters" / "storage" / "database.py"
    source = db_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(db_path))

    # 1. Ban `from sqlalchemy.event import ...`
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "sqlalchemy.event":
            raise AssertionError("`from sqlalchemy.event import ...` is forbidden in database.py")

    # 2. Ban removed symbols anywhere in database.py
    forbidden_names = {
        "_attach_sqlite_lower_checkout_listener",
        "_sqlite_connect_listener",
        "_sqlite_checkout_listener",
        "listens_for",
    }
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in forbidden_names:
            raise AssertionError(f"Forbidden function `{node.name}` found in database.py")
        if isinstance(node, ast.Name) and node.id in forbidden_names:
            raise AssertionError(f"Forbidden identifier `{node.id}` found in database.py")
        if isinstance(node, ast.Attribute) and node.attr in forbidden_names:
            raise AssertionError(f"Forbidden attribute `{node.attr}` found in database.py")

    # 3. Walk scopes to enforce where `event.listen`, `event.remove`, `_attach_sqlite_busy_timeout`, and `event` appear
    event_listen_scopes: list[str] = []
    event_remove_scopes: list[str] = []
    attach_busy_call_scopes: list[str] = []
    restricted_methods = {
        "DatabaseManager.__init__",
        "DatabaseManager.initialize",
        "DatabaseManager.session",
        "DatabaseManager.close",
    }

    def _visit(node: ast.AST, scope: str) -> None:
        if isinstance(node, ast.ClassDef):
            next_scope = f"{scope}.{node.name}" if scope else node.name
            for child in ast.iter_child_nodes(node):
                _visit(child, next_scope)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            next_scope = f"{scope}.{node.name}" if scope else node.name
            for child in ast.iter_child_nodes(node):
                _visit(child, next_scope)
            return

        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "event":
            if node.attr == "listen":
                event_listen_scopes.append(scope)
            elif node.attr == "remove":
                event_remove_scopes.append(scope)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_attach_sqlite_busy_timeout"
        ):
            attach_busy_call_scopes.append(scope)
        if scope in restricted_methods and isinstance(node, ast.Name) and node.id == "event":
            raise AssertionError(f"Forbidden `event` reference inside `{scope}`")

        for child in ast.iter_child_nodes(node):
            _visit(child, scope)

    _visit(tree, "")

    assert event_listen_scopes == ["_attach_sqlite_busy_timeout"], (
        f"event.listen must appear ONLY in _attach_sqlite_busy_timeout, found in: {event_listen_scopes}"
    )
    assert event_remove_scopes == [], f"event.remove is forbidden in database.py, found in: {event_remove_scopes}"
    assert attach_busy_call_scopes == ["DatabaseManager._create_engine"], (
        f"_attach_sqlite_busy_timeout must be called ONLY from DatabaseManager._create_engine, found in: {attach_busy_call_scopes}"
    )
