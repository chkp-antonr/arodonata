"""Regression and barrier tests for resumable SQL-pushed legacy shared-cache migration (`ADR-018`)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import MetaData, event, insert, inspect, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlmodel import SQLModel

import arodonata.adapters.storage.database as db_mod
from arodonata.adapters.storage._legacy_migration import (
    build_legacy_shared_candidate_where,
    migrate_legacy_shared_table_batch_sync,
)
from arodonata.adapters.storage.cache.mappers import _cp_object_to_row, _cp_service_to_row
from arodonata.adapters.storage.database import (
    PG_ADVISORY_MIGRATION_LOCK_KEY,
    DatabaseManager,
    compute_schema_hash,
)
from arodonata.adapters.storage.tables import (
    ARODONATA_TABLE_NAMES,
    CPObjectRecord,
    CPServiceRecord,
    DomainSyncStateRecord,
    ObjectRefRecord,
    SchemaVersionRecord,
    SharedObjectRecord,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService


def _build_legacy_18_metadata() -> MetaData:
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
        SQLModel.metadata.tables[tname].to_metadata(legacy_meta)
    return legacy_meta


@pytest.mark.spec("SCN-CACHE-038-4")
async def test_resumable_legacy_migration_commits_batches_and_recovers_after_crash(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """SCN-CACHE-038-4: Interrupting after batch 1 preserves committed batch 1 rows, defers schema_hash, and resumes cleanly."""
    db_file = tmp_path / "resumable_crash.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"
    legacy_meta = _build_legacy_18_metadata()
    legacy_hash = compute_schema_hash(legacy_meta)

    t1 = datetime(2026, 2, 1, 10, 0, 0)
    t2 = datetime(2026, 2, 2, 10, 0, 0)

    legacy_db = DatabaseManager(engine=url, metadata=legacy_meta)
    try:
        async with legacy_db.engine.begin() as conn:
            await conn.run_sync(legacy_meta.create_all)
            await conn.execute(
                insert(legacy_meta.tables[SchemaVersionRecord.__tablename__]).values(
                    schema_hash=legacy_hash,
                    applied_at=t1,
                )
            )
            await conn.execute(
                insert(legacy_meta.tables[DomainSyncStateRecord.__tablename__]).values(
                    {
                        "id": "mds1:Domain4:objects:*",
                        "mgmt_name": "mds1",
                        "domain_name": "Domain4",
                        "scope": "objects",
                        "item_type": "*",
                        "status": "ok",
                        "object_count": 6,
                    }
                )
            )
            rows = [
                _cp_object_to_row(
                    CPObject(
                        uid=f"u-glb-{i}",
                        name=f"glb-{i}",
                        type="host",
                        mgmt_name="mds1",
                        domain_name="Global",
                        original_domain="Global",
                        ipv4_address=f"10.0.0.{i}",
                        raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                        updated_at=t1,
                    )
                )
                for i in range(1, 5)
            ] + [
                _cp_object_to_row(
                    CPObject(
                        uid="u-cma-shared",
                        name="cma-shared",
                        type="network",
                        mgmt_name="mds1",
                        domain_name="Domain4",
                        original_domain="Check Point Data",
                        raw_data={"domain": {"domain-type": "data domain", "name": "Check Point Data"}},
                        updated_at=t2,
                    )
                ),
                _cp_object_to_row(
                    CPObject(
                        uid="u-local-keep",
                        name="loc-keep",
                        type="host",
                        mgmt_name="mds1",
                        domain_name="Domain4",
                        original_domain="Domain4",
                        raw_data={"domain": {"domain-type": "domain", "name": "Domain4"}},
                        updated_at=t2,
                    )
                ),
            ]
            await conn.execute(insert(legacy_meta.tables[CPObjectRecord.__tablename__]).values(rows))
    finally:
        await legacy_db.close()

    monkeypatch.setattr(db_mod, "_LEGACY_MIGRATION_BATCH_SIZE", 2)
    orig_batch_fn = db_mod.migrate_legacy_shared_table_batch_sync
    batch_calls = 0

    def _fail_on_second_batch(*args: Any, **kwargs: Any) -> tuple[int, str | None]:
        nonlocal batch_calls
        batch_calls += 1
        if batch_calls == 2:
            raise RuntimeError("injected batch 2 crash")
        return orig_batch_fn(*args, **kwargs)

    monkeypatch.setattr(db_mod, "migrate_legacy_shared_table_batch_sync", _fail_on_second_batch)

    db_first = DatabaseManager(engine=url)
    try:
        with pytest.raises(RuntimeError, match="injected batch 2 crash"):
            await db_first.initialize()

        # Batch 1 (2 Global rows) MUST already be committed in shared/ref and deleted from local;
        # new schema_hash MUST NOT be recorded yet.
        async with db_first.session() as s:
            shared_after_crash = (await s.execute(select(SharedObjectRecord))).scalars().all()
            assert len(shared_after_crash) == 2
            refs_after_crash = (await s.execute(select(ObjectRefRecord))).scalars().all()
            assert len(refs_after_crash) == 2
            local_after_crash = (await s.execute(select(CPObjectRecord))).scalars().all()
            assert len(local_after_crash) == 4  # 2 remaining Global + 1 CMA shared + 1 local

            sv_rows = (await s.execute(select(SchemaVersionRecord))).scalars().all()
            assert [r.schema_hash for r in sv_rows] == [legacy_hash]
            assert all(r.legacy_shared_migrated_at is None for r in sv_rows)
    finally:
        await db_first.close()

    # Remove fault injection and resume
    monkeypatch.setattr(db_mod, "migrate_legacy_shared_table_batch_sync", orig_batch_fn)
    db_resume = DatabaseManager(engine=url)
    try:
        final_hash = await db_resume.initialize()
        assert final_hash != legacy_hash

        async with db_resume.session() as s:
            local_final = (await s.execute(select(CPObjectRecord))).scalars().all()
            assert [o.uid for o in local_final] == ["u-local-keep"]
            shared_final = {r.uid: r for r in (await s.execute(select(SharedObjectRecord))).scalars().all()}
            assert set(shared_final) == {"u-glb-1", "u-glb-2", "u-glb-3", "u-glb-4", "u-cma-shared"}
            assert shared_final["u-glb-1"].source_authority == "global_authoritative"
            assert shared_final["u-cma-shared"].source_authority == "cma_inferred"

            sync_rows = (await s.execute(select(DomainSyncStateRecord))).scalars().all()
            assert len(sync_rows) == 1
            assert sync_rows[0].status == "ok"

            sv_final = (await s.execute(select(SchemaVersionRecord))).scalars().all()
            by_hash = {r.schema_hash: r for r in sv_final}
            assert final_hash in by_hash
            assert by_hash[final_hash].legacy_shared_migrated_at is not None
    finally:
        await db_resume.close()


@pytest.mark.spec("SCN-CACHE-038-3")
async def test_sql_pushdown_filters_local_rows_handles_malformed_json_and_compiles_postgresql(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """SCN-CACHE-038-3: SQL pushdown never fetches local CMA rows, tolerates malformed JSON on SQLite, and compiles native PG ->/->>."""
    # 1. PostgreSQL dialect SQL compilation barrier
    pg_where = build_legacy_shared_candidate_where(
        CPObjectRecord.__table__,  # type: ignore[arg-type]
        dialect_name="postgresql",
        global_pass=False,
    )
    compiled_pg = str(
        select(CPObjectRecord.__table__.c.id)  # type: ignore[attr-defined]
        .where(pg_where)
        .compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})
    )
    assert "(arodonata_objects.raw_data -> 'domain') ->> 'domain-type'" in compiled_pg
    assert "arodonata_objects.original_domain IS NOT NULL" in compiled_pg
    assert "CAST(" not in compiled_pg.upper()
    assert "JSONB" not in compiled_pg.upper()

    # 2. Real SQLite seam: local rows with malformed JSON, array, null, and non-dict domain are filtered in SQL
    db_file = tmp_path / "sql_pushdown.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"
    legacy_meta = _build_legacy_18_metadata()
    legacy_hash = compute_schema_hash(legacy_meta)
    now = datetime(2026, 2, 10, 12, 0, 0)

    legacy_db = DatabaseManager(engine=url, metadata=legacy_meta)
    try:
        async with legacy_db.engine.begin() as conn:
            await conn.run_sync(legacy_meta.create_all)
            await conn.execute(
                insert(legacy_meta.tables[SchemaVersionRecord.__tablename__]).values(
                    schema_hash=legacy_hash,
                    applied_at=now,
                )
            )
            valid_rows = [
                _cp_object_to_row(
                    CPObject(
                        uid="u-shared-orig",
                        name="shared-by-orig",
                        type="host",
                        mgmt_name="mds1",
                        domain_name="Domain4",
                        original_domain="Global",
                        raw_data={"domain": {"domain-type": "domain", "name": "Global"}},
                        updated_at=now,
                    )
                ),
                _cp_object_to_row(
                    CPObject(
                        uid="u-shared-dtype",
                        name="shared-by-dtype",
                        type="network",
                        mgmt_name="mds1",
                        domain_name="Domain4",
                        original_domain="Domain4",
                        raw_data={"domain": {"domain-type": " Global Domain ", "name": "Global"}},
                        updated_at=now,
                    )
                ),
                _cp_object_to_row(
                    CPObject(
                        uid="u-local-clean",
                        name="local-clean",
                        type="host",
                        mgmt_name="mds1",
                        domain_name="Domain4",
                        original_domain="Domain4",
                        raw_data={"domain": {"domain-type": "domain", "name": "Domain4"}},
                        updated_at=now,
                    )
                ),
            ]
            await conn.execute(insert(legacy_meta.tables[CPObjectRecord.__tablename__]).values(valid_rows))

            # Insert malformed/edge raw_data rows directly via raw SQL
            for idx, bad_raw in enumerate(["{bad", "[]", "null", '{"domain": "str"}'], start=1):
                await conn.execute(
                    text(
                        "INSERT INTO arodonata_objects "
                        "(id, object_id, uid, name, type, mgmt_name, domain_name, original_domain, "
                        "members, comments, tags, nat_settings, raw_data, updated_at) "
                        "VALUES (:id, :oid, :uid, :name, 'host', 'mds1', 'Domain4', 'Domain4', "
                        "'[]', '', '[]', '{}', :raw_data, :updated_at)"
                    ),
                    {
                        "id": f"mds1:Domain4:u-bad-{idx}",
                        "oid": f"mds1:Domain4:bad-{idx}",
                        "uid": f"u-bad-{idx}",
                        "name": f"bad-{idx}",
                        "raw_data": bad_raw,
                        "updated_at": now.isoformat(sep=" "),
                    },
                )
    finally:
        await legacy_db.close()

    # Spy on candidate rows fetched by SQL SELECT during migration
    fetched_candidate_uids: list[str] = []
    orig_batch = migrate_legacy_shared_table_batch_sync

    def _spy_batch(sync_conn: Any, **kwargs: Any) -> tuple[int, str | None]:
        local_table = kwargs["local_table"]
        stmt = select(local_table.c.uid).where(
            build_legacy_shared_candidate_where(
                local_table,
                dialect_name=sync_conn.dialect.name,
                global_pass=kwargs["global_pass"],
            )
        )
        if kwargs["last_id"] is not None:
            stmt = stmt.where(local_table.c.id > kwargs["last_id"])
        stmt = stmt.order_by(local_table.c.id.asc()).limit(kwargs["batch_size"])
        fetched_candidate_uids.extend(sync_conn.execute(stmt).scalars().all())
        return orig_batch(sync_conn, **kwargs)

    monkeypatch.setattr(db_mod, "migrate_legacy_shared_table_batch_sync", _spy_batch)

    upgraded_db = DatabaseManager(engine=url)
    try:
        await upgraded_db.initialize()
        # Local CMA rows (clean + all 4 malformed/edge JSON rows) MUST NEVER be fetched by SQL
        assert set(fetched_candidate_uids) == {"u-shared-orig", "u-shared-dtype"}

        async with upgraded_db.session() as s:
            shared_uids = set((await s.execute(select(SharedObjectRecord.uid))).scalars().all())
            assert shared_uids == {"u-shared-orig", "u-shared-dtype"}
            local_uids = set((await s.execute(select(CPObjectRecord.uid))).scalars().all())
            assert local_uids == {"u-local-clean", "u-bad-1", "u-bad-2", "u-bad-3", "u-bad-4"}
    finally:
        await upgraded_db.close()


@pytest.mark.spec("SCN-CACHE-038-5")
async def test_o1_skip_on_future_schema_hash_bump_and_pre_v2102_schema_version_upgrade(tmp_path: Path) -> None:
    """SCN-CACHE-038-5: Pre-v2.10.2 arodonata_schema_version evolves in place and future schema_hash bumps skip legacy scans in O(1)."""
    db_file = tmp_path / "pre_v2102_and_o1_skip.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"
    now = datetime(2026, 2, 15, 8, 0, 0)

    # 1. Seed pre-v2.10.2 DB with arodonata_schema_version lacking legacy_shared_migrated_at
    seed_db = DatabaseManager(engine=url)
    try:
        async with seed_db.engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TABLE arodonata_schema_version ("
                    "schema_hash VARCHAR PRIMARY KEY, "
                    "applied_at DATETIME NOT NULL)"
                )
            )
            await conn.execute(
                text("INSERT INTO arodonata_schema_version (schema_hash, applied_at) VALUES (:h, :ts)"),
                {"h": "pre_v2102_hash", "ts": now.isoformat(sep=" ")},
            )
            await conn.run_sync(lambda sc: CPObjectRecord.__table__.create(sc, checkfirst=True))  # type: ignore[attr-defined]
            await conn.execute(
                insert(CPObjectRecord.__table__).values(  # type: ignore[attr-defined]
                    _cp_object_to_row(
                        CPObject(
                            uid="u-pre-glb",
                            name="pre-glb",
                            type="host",
                            mgmt_name="mds1",
                            domain_name="Global",
                            original_domain="Global",
                            raw_data={"domain": {"domain-type": "global domain", "name": "Global"}},
                            updated_at=now,
                        )
                    )
                )
            )
    finally:
        await seed_db.close()

    # Upgrade adds legacy_shared_migrated_at via ALTER TABLE, preserves pre_v2102_hash, and migrates u-pre-glb
    upgraded_db = DatabaseManager(engine=url)
    try:
        new_hash = await upgraded_db.initialize()
        async with upgraded_db.engine.begin() as conn:
            cols = await conn.run_sync(
                lambda sc: {c["name"] for c in inspect(sc).get_columns("arodonata_schema_version")}
            )
            assert "legacy_shared_migrated_at" in cols
            sv_rows = (await conn.execute(select(SchemaVersionRecord))).mappings().all()
            by_hash = {r["schema_hash"]: r for r in sv_rows}
            assert set(by_hash) == {"pre_v2102_hash", new_hash}
            assert by_hash["pre_v2102_hash"]["legacy_shared_migrated_at"] is None
            assert by_hash[new_hash]["legacy_shared_migrated_at"] is not None

        # Seed local rows in objects & services, then simulate a future schema_hash bump while keeping a stamped row
        # (coexisting with the marker-less pre_v2102_hash row)
        async with upgraded_db.engine.begin() as conn:
            await conn.execute(
                insert(CPObjectRecord.__table__).values(  # type: ignore[attr-defined]
                    _cp_object_to_row(
                        CPObject(
                            uid="u-loc-after",
                            name="loc-after",
                            type="host",
                            mgmt_name="mds1",
                            domain_name="Domain4",
                            original_domain="Domain4",
                            raw_data={"domain": {"domain-type": "domain", "name": "Domain4"}},
                            updated_at=now,
                        )
                    )
                )
            )
            await conn.execute(
                insert(CPServiceRecord.__table__).values(  # type: ignore[attr-defined]
                    _cp_service_to_row(
                        CPService(
                            uid="u-svc-after",
                            name="svc-after",
                            type="service-tcp",
                            mgmt_name="mds1",
                            domain_name="Domain4",
                            original_domain="Domain4",
                            port="443",
                            protocol="tcp",
                            raw_data={"domain": {"domain-type": "domain", "name": "Domain4"}},
                            updated_at=now,
                        )
                    )
                )
            )
            await conn.execute(
                text("UPDATE arodonata_schema_version SET schema_hash = 'older_stamped_hash' WHERE schema_hash = :h"),
                {"h": new_hash},
            )
    finally:
        await upgraded_db.close()

    # 2. Second initialize() after schema_hash bump MUST execute ZERO queries against arodonata_objects / arodonata_services
    db_o1 = DatabaseManager(engine=url)
    executed_dml: list[str] = []

    def _on_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        upper = statement.strip().upper()
        if upper.startswith(("SELECT", "DELETE", "INSERT", "UPDATE")):
            executed_dml.append(statement)

    event.listen(db_o1.engine.sync_engine, "before_cursor_execute", _on_sql)
    try:
        await db_o1.initialize()
        touched_local = [
            sql
            for sql in executed_dml
            if ("arodonata_objects" in sql.lower() or "arodonata_services" in sql.lower())
            and "sqlite_master" not in sql.lower()
        ]
        assert touched_local == [], f"Expected O(1) skip with zero local table queries, got: {touched_local}"
    finally:
        event.remove(db_o1.engine.sync_engine, "before_cursor_execute", _on_sql)
        await db_o1.close()


class _FakeScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar(self) -> Any:
        return self._value

    def scalar_one_or_none(self) -> Any:
        return self._value

    def first(self) -> Any:
        return (self._value,) if self._value is not None else None


class _FakePgConnection:
    """Lightweight async fake PostgreSQL connection recording lock, transaction, and invalidation events."""

    def __init__(
        self,
        *,
        hash_recorded: bool = False,
        all_tables_exist: bool = True,
        legacy_already_migrated: bool = False,
        pending_tables: list[tuple[Any, Any, Any]] | None = None,
        batch_outcomes: list[tuple[int, str | None]] | None = None,
        fail_on_batch: BaseException | None = None,
        unlock_result: bool = True,
        unlock_raises: Exception | None = None,
        rollback_raises: Exception | None = None,
        phase3_insert_conflict: bool = False,
    ) -> None:
        self.events: list[str] = []
        self._in_tx = False
        self._hash_recorded = hash_recorded
        self._all_tables_exist = all_tables_exist
        self._legacy_already_migrated = legacy_already_migrated
        self._pending_tables = pending_tables or []
        self._batch_outcomes = list(batch_outcomes or [])
        self._fail_on_batch = fail_on_batch
        self._unlock_result = unlock_result
        self._unlock_raises = unlock_raises
        self._rollback_raises = rollback_raises
        self._phase3_insert_conflict = phase3_insert_conflict

    def in_transaction(self) -> bool:
        return self._in_tx

    async def begin(self) -> None:
        self._in_tx = True
        self.events.append("begin")

    @asynccontextmanager
    async def begin_nested(self) -> AsyncIterator[None]:
        self.events.append("begin_nested")
        yield

    async def commit(self) -> None:
        self._in_tx = False
        self.events.append("commit")

    async def rollback(self) -> None:
        self.events.append("rollback")
        if self._rollback_raises is not None:
            raise self._rollback_raises
        self._in_tx = False

    async def invalidate(self) -> None:
        self._in_tx = False
        self.events.append("invalidate")

    async def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _FakeScalarResult:
        sql = str(stmt)
        if not self._in_tx:
            self._in_tx = True
        if "pg_advisory_lock" in sql:
            self.events.append(f"pg_advisory_lock:{PG_ADVISORY_MIGRATION_LOCK_KEY}")
            return _FakeScalarResult(None)
        if "pg_advisory_unlock" in sql:
            self.events.append(f"pg_advisory_unlock:{PG_ADVISORY_MIGRATION_LOCK_KEY}")
            if self._unlock_raises is not None:
                raise self._unlock_raises
            return _FakeScalarResult(self._unlock_result)
        if "INSERT INTO arodonata_schema_version" in sql:
            self.events.append("insert_schema_version")
            if self._phase3_insert_conflict:
                raise IntegrityError(sql, {}, Exception("duplicate key"))
            return _FakeScalarResult(None)
        if "UPDATE arodonata_schema_version" in sql:
            self.events.append("update_schema_version")
            return _FakeScalarResult(None)
        if "legacy_shared_migrated_at IS NOT NULL" in sql:
            self.events.append("check_legacy_marker")
            return _FakeScalarResult("stamped" if self._legacy_already_migrated else None)
        if "FROM arodonata_schema_version" in sql:
            self.events.append("select_schema_hash")
            return _FakeScalarResult("existing" if self._hash_recorded else None)
        self.events.append(f"execute:{sql}")
        return _FakeScalarResult(None)

    async def run_sync(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        name = getattr(fn, "__name__", str(fn))
        self.events.append(f"run_sync:{name}")
        if name == "_ensure_schema_version_table_sync":
            return None
        if name == "_all_managed_tables_exist_sync":
            return self._all_tables_exist
        if name == "_apply_ddl_evolution_sync":
            return None
        if name == "_non_empty_legacy_shared_table_specs_sync":
            return list(self._pending_tables)
        if name == "migrate_legacy_shared_table_batch_sync":
            if self._fail_on_batch is not None:
                exc = self._fail_on_batch
                self._fail_on_batch = None
                raise exc
            if self._batch_outcomes:
                return self._batch_outcomes.pop(0)
            return (0, None)
        return None


class _FakePgEngine:
    def __init__(self, conn: _FakePgConnection) -> None:
        self.dialect = SimpleNamespace(name="postgresql")
        self.url = SimpleNamespace(database="arodonata", query={})
        self._conn = conn

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[_FakePgConnection]:
        yield self._conn


@pytest.mark.spec("SCN-CACHE-001-5")
async def test_postgresql_advisory_lock_lifecycle_cancellation_and_fail_closed_invalidation(
    monkeypatch: Any,
) -> None:
    """SCN-CACHE-001-5: Verify PG pg_advisory_lock ordering, rollback-before-unlock on error/CancelledError, and conn.invalidate()."""
    table_triple = (
        CPObjectRecord.__table__,
        SharedObjectRecord.__table__,
        ObjectRefRecord.__table__,
    )

    # 1. Happy path (multi-batch Phase 2 + Phase 3)
    conn_ok = _FakePgConnection(
        pending_tables=[table_triple],
        batch_outcomes=[(2, "id-2"), (1, None), (0, None)],
    )
    db_ok = DatabaseManager(engine=_FakePgEngine(conn_ok))  # type: ignore[arg-type]
    await db_ok.initialize()
    assert conn_ok.events[:2] == [f"pg_advisory_lock:{PG_ADVISORY_MIGRATION_LOCK_KEY}", "commit"]
    assert conn_ok.events[-2:] == [f"pg_advisory_unlock:{PG_ADVISORY_MIGRATION_LOCK_KEY}", "commit"]
    assert "invalidate" not in conn_ok.events
    assert conn_ok.events.count("run_sync:migrate_legacy_shared_table_batch_sync") == 3

    # 2. Fast path (hash_recorded=True and all_tables_exist=True) still unlocks cleanly
    conn_fast = _FakePgConnection(hash_recorded=True, all_tables_exist=True)
    db_fast = DatabaseManager(engine=_FakePgEngine(conn_fast))  # type: ignore[arg-type]
    await db_fast.initialize()
    assert conn_fast.events[-2:] == [f"pg_advisory_unlock:{PG_ADVISORY_MIGRATION_LOCK_KEY}", "commit"]
    assert "invalidate" not in conn_fast.events

    # 3. Mid-migration RuntimeError and CancelledError: rollback runs strictly BEFORE pg_advisory_unlock + commit
    for injected_exc in (RuntimeError("pg boom"), asyncio.CancelledError()):
        conn_err = _FakePgConnection(
            pending_tables=[table_triple],
            fail_on_batch=injected_exc,
        )
        db_err = DatabaseManager(engine=_FakePgEngine(conn_err))  # type: ignore[arg-type]
        with pytest.raises(type(injected_exc)):
            await db_err.initialize()
        rb_idx = conn_err.events.index("rollback")
        unlock_idx = conn_err.events.index(f"pg_advisory_unlock:{PG_ADVISORY_MIGRATION_LOCK_KEY}")
        assert rb_idx < unlock_idx
        assert conn_err.events[unlock_idx + 1] == "commit"
        assert "invalidate" not in conn_err.events

    # 4. Unlock returns False when acquired -> fail-closed conn.invalidate()
    conn_false = _FakePgConnection(unlock_result=False)
    db_false = DatabaseManager(engine=_FakePgEngine(conn_false))  # type: ignore[arg-type]
    await db_false.initialize()
    assert "invalidate" in conn_false.events

    # 5. Unlock raises exception -> fail-closed conn.invalidate()
    conn_exc = _FakePgConnection(unlock_raises=RuntimeError("unlock broken"))
    db_exc = DatabaseManager(engine=_FakePgEngine(conn_exc))  # type: ignore[arg-type]
    await db_exc.initialize()
    assert "invalidate" in conn_exc.events

    # 6. Phase 3 concurrent IntegrityError falls back to UPDATE legacy_shared_migrated_at
    conn_race = _FakePgConnection(phase3_insert_conflict=True)
    db_race = DatabaseManager(engine=_FakePgEngine(conn_race))  # type: ignore[arg-type]
    await db_race.initialize()
    assert "insert_schema_version" in conn_race.events
    assert "update_schema_version" in conn_race.events

    # 7. Shielded timeout (shielded_best_effort returns None) -> fallback conn.invalidate()
    conn_timeout = _FakePgConnection()
    orig_shielded = db_mod.shielded_best_effort
    calls = 0

    async def _fake_shielded(awaitable: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            awaitable.close()
            return None
        return await orig_shielded(awaitable, **kwargs)

    monkeypatch.setattr(db_mod, "shielded_best_effort", _fake_shielded)
    db_timeout = DatabaseManager(engine=_FakePgEngine(conn_timeout))  # type: ignore[arg-type]
    await db_timeout.initialize()
    assert "invalidate" in conn_timeout.events

    # 8. Cancel + timeout during cleanup (shielded_best_effort raises CancelledError) -> conn.invalidate() still runs
    conn_cancel_timeout = _FakePgConnection()
    cancel_calls = 0

    async def _fake_shielded_cancel_timeout(awaitable: Any, **kwargs: Any) -> Any:
        nonlocal cancel_calls
        cancel_calls += 1
        if cancel_calls == 1:
            awaitable.close()
            raise asyncio.CancelledError
        return await orig_shielded(awaitable, **kwargs)

    monkeypatch.setattr(db_mod, "shielded_best_effort", _fake_shielded_cancel_timeout)
    db_cancel_timeout = DatabaseManager(engine=_FakePgEngine(conn_cancel_timeout))  # type: ignore[arg-type]
    with pytest.raises(asyncio.CancelledError):
        await db_cancel_timeout.initialize()
    assert "invalidate" in conn_cancel_timeout.events

    # 9. Broken PG rollback during mid-migration CancelledError does not mask CancelledError and invalidates conn
    monkeypatch.setattr(db_mod, "shielded_best_effort", orig_shielded)
    conn_broken_rb = _FakePgConnection(
        pending_tables=[table_triple],
        fail_on_batch=asyncio.CancelledError(),
        rollback_raises=RuntimeError("connection lost"),
    )
    db_broken_rb = DatabaseManager(engine=_FakePgEngine(conn_broken_rb))  # type: ignore[arg-type]
    with pytest.raises(asyncio.CancelledError):
        await db_broken_rb.initialize()
    assert "invalidate" in conn_broken_rb.events
