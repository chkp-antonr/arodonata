"""Shared-DB coexistence seam tests on external SQLite WAL AsyncEngine (`SCN-CACHE-035-1`, `SCN-CACHE-035-2`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import create_async_engine

from arodonata import ARODONATA_TABLE_NAMES, ArodonataClient, ArodonataSettings
from arodonata.testing import FileReplayApiMock


@pytest.mark.spec("SCN-CACHE-035-1", "SCN-CACHE-035-2")
async def test_shared_sqlite_wal_engine_coexistence_preserves_foreign_tables_and_cleans_listeners(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "shared_host_app.db"
    external_engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )

    # Host app attaches its own WAL PRAGMA connect listener before Arodonata ever sees the engine
    def _host_wal_listener(dbapi_conn: Any, _conn_record: Any) -> None:
        cur = dbapi_conn.cursor()
        try:
            cur.execute("PRAGMA journal_mode = WAL")
        finally:
            cur.close()

    event.listen(external_engine.sync_engine, "connect", _host_wal_listener)
    baseline_listener_count = len(external_engine.sync_engine.pool.dispatch.connect)

    try:
        # 1. Host application creates and populates foreign app_* tables
        async with external_engine.begin() as conn:
            await conn.execute(text("PRAGMA journal_mode = WAL"))
            await conn.execute(
                text("CREATE TABLE app_tenants (id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, plan TEXT NOT NULL)")
            )
            await conn.execute(
                text("CREATE TABLE app_jobs (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, status TEXT NOT NULL)")
            )
            await conn.execute(text("INSERT INTO app_tenants (id, slug, plan) VALUES (1, 'acme', 'enterprise')"))
            await conn.execute(text("INSERT INTO app_jobs (id, tenant_id, status) VALUES (10, 1, 'completed')"))

        # 2. Run multiple ArodonataClient(engine=external_engine) lifecycles sequentially
        for cycle in range(3):
            mock = FileReplayApiMock()
            settings = ArodonataSettings(
                mgmt_names=["mds"],
                mgmt_servers=["127.0.0.1"],
                api_keys=["k"],
                tls_trust="lab-memory",
            )
            client = ArodonataClient(settings=settings, api=mock, engine=external_engine)
            assert client.owns_engine is False
            # While client is open, DatabaseManager attached exactly one busy_timeout listener
            assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_listener_count + 1

            async with client:
                domains = await client.get_domains("mds")
                assert len(domains) >= 1
                objects = await client.get_objects("mds", "Branch", types=["host"], cache_mode="smart")
                assert len(objects) >= 1

            # After close(), zero leaked SQLAlchemy connect listeners remain!
            assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_listener_count, (
                f"SQLAlchemy connect listener leaked after cycle {cycle}"
            )

        # 3. Verify external_engine is still open & usable, WAL is preserved, ARODONATA_TABLE_NAMES is exact,
        #    and foreign app_* schemas and rows are completely untouched
        async with external_engine.connect() as conn:
            journal_mode = (await conn.execute(text("PRAGMA journal_mode"))).scalar_one()
            assert str(journal_mode).lower() == "wal"

            all_tables = {
                str(row[0])
                for row in (
                    await conn.execute(
                        text("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
                    )
                ).all()
            }
            arodonata_tables = {t for t in all_tables if t.startswith("arodonata_")}
            assert arodonata_tables == ARODONATA_TABLE_NAMES
            assert {"app_tenants", "app_jobs"}.issubset(all_tables)

            tenant_rows = (await conn.execute(text("SELECT id, slug, plan FROM app_tenants ORDER BY id"))).all()
            job_rows = (await conn.execute(text("SELECT id, tenant_id, status FROM app_jobs ORDER BY id"))).all()
            assert tenant_rows == [(1, "acme", "enterprise")]
            assert job_rows == [(10, 1, "completed")]
    finally:
        if event.contains(external_engine.sync_engine, "connect", _host_wal_listener):
            event.remove(external_engine.sync_engine, "connect", _host_wal_listener)
        await external_engine.dispose()
