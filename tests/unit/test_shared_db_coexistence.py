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
    baseline_connect = len(external_engine.sync_engine.pool.dispatch.connect)
    baseline_checkout = len(external_engine.sync_engine.pool.dispatch.checkout)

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
            # Zero engine-level connect/checkout listeners are ever attached on external engines
            assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_connect
            assert len(external_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout

            async with client:
                assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_connect
                assert len(external_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
                domains = await client.get_domains("mds")
                assert len(domains) >= 1
                objects = await client.get_objects("mds", "Branch", types=["host"], cache_mode="smart")
                assert len(objects) >= 1

            # After close(), zero listener delta remains
            assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_connect, (
                f"SQLAlchemy connect listener count drifted after cycle {cycle}"
            )
            assert len(external_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout, (
                f"SQLAlchemy checkout listener count drifted after cycle {cycle}"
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


@pytest.mark.spec("SCN-CACHE-039-3")
async def test_concurrent_external_sqlite_lifecycle_churn_and_host_queries_zero_deque_race(
    tmp_path: Path,
) -> None:
    """SCN-CACHE-039-3 (Barrier 1): Concurrent DatabaseManager/ArodonataClient churn + host queries never hit deque mutation races."""
    import asyncio

    from sqlalchemy.pool import StaticPool

    from arodonata.adapters.storage import DatabaseManager

    async def _run_churn_scenario(*, use_static_pool: bool) -> None:
        if use_static_pool:
            shared_engine = create_async_engine(
                "sqlite+aiosqlite:///:memory:",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
        else:
            db_file = tmp_path / "shared_churn_wal.db"
            shared_engine = create_async_engine(
                f"sqlite+aiosqlite:///{db_file}",
                connect_args={"check_same_thread": False},
                pool_size=4,
                max_overflow=4,
            )

        def _host_connect_listener(dbapi_conn: Any, _conn_record: Any) -> None:
            cur = dbapi_conn.cursor()
            try:
                if not use_static_pool:
                    cur.execute("PRAGMA journal_mode = WAL")
                cur.execute("PRAGMA busy_timeout = 60000")
            finally:
                cur.close()

        event.listen(shared_engine.sync_engine, "connect", _host_connect_listener)

        # Pre-warm engine & create host table
        async with shared_engine.begin() as conn:
            await conn.execute(text("CREATE TABLE app_tenants (id INTEGER PRIMARY KEY, slug TEXT NOT NULL)"))
            await conn.execute(text("INSERT INTO app_tenants (id, slug) VALUES (1, 'acme')"))

        baseline_connect = len(shared_engine.sync_engine.pool.dispatch.connect)
        baseline_checkout = len(shared_engine.sync_engine.pool.dispatch.checkout)

        # StaticPool shares a single physical SQLite connection, so concurrent explicit
        # transactions on it must serialize via a shared gate while still interleaving
        # DatabaseManager/ArodonataClient construction, close(), and host SELECTs.
        static_tx_gate = asyncio.Lock() if use_static_pool else None

        async def _db_manager_worker(worker_id: int) -> None:
            for i in range(6):
                db = DatabaseManager(engine=shared_engine, busy_timeout_ms=30000)
                assert len(shared_engine.sync_engine.pool.dispatch.connect) == baseline_connect
                assert len(shared_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
                try:
                    if static_tx_gate is not None:
                        async with static_tx_gate:
                            await db.initialize()
                            async with db.session() as session:
                                assert session.in_transaction() is False
                                async with session.begin():
                                    lowered = (
                                        await session.execute(text("SELECT arodonata_lower('Офис_Сеть')"))
                                    ).scalar_one()
                                    assert lowered == "офис_сеть"
                                    bt = int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one())
                                    assert bt == 60000, (
                                        f"worker {worker_id} iter {i}: host busy_timeout downgraded to {bt}"
                                    )
                    else:
                        await db.initialize()
                        async with db.session() as session:
                            assert session.in_transaction() is False
                            async with session.begin():
                                lowered = (
                                    await session.execute(text("SELECT arodonata_lower('Офис_Сеть')"))
                                ).scalar_one()
                                assert lowered == "офис_сеть"
                                bt = int((await session.execute(text("PRAGMA busy_timeout"))).scalar_one())
                                assert bt == 60000, f"worker {worker_id} iter {i}: host busy_timeout downgraded to {bt}"
                finally:
                    await db.close()
                    assert len(shared_engine.sync_engine.pool.dispatch.connect) == baseline_connect
                    assert len(shared_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout

        async def _client_worker() -> None:
            for _ in range(3):
                mock = FileReplayApiMock()
                settings = ArodonataSettings(
                    mgmt_names=["mds"],
                    mgmt_servers=["127.0.0.1"],
                    api_keys=["k"],
                    tls_trust="lab-memory",
                )
                client = ArodonataClient(settings=settings, api=mock, engine=shared_engine)
                if static_tx_gate is not None:
                    async with static_tx_gate:
                        async with client:
                            domains = await client.get_domains("mds")
                            assert len(domains) >= 1
                else:
                    async with client:
                        domains = await client.get_domains("mds")
                        assert len(domains) >= 1
                assert len(shared_engine.sync_engine.pool.dispatch.connect) == baseline_connect
                assert len(shared_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout

        async def _host_query_worker() -> None:
            for _ in range(12):
                if static_tx_gate is not None:
                    async with static_tx_gate, shared_engine.connect() as conn:
                        slug = (await conn.execute(text("SELECT slug FROM app_tenants WHERE id = 1"))).scalar_one()
                        assert slug == "acme"
                        bt = int((await conn.execute(text("PRAGMA busy_timeout"))).scalar_one())
                        assert bt == 60000
                else:
                    async with shared_engine.connect() as conn:
                        slug = (await conn.execute(text("SELECT slug FROM app_tenants WHERE id = 1"))).scalar_one()
                        assert slug == "acme"
                        bt = int((await conn.execute(text("PRAGMA busy_timeout"))).scalar_one())
                        assert bt == 60000
                await asyncio.sleep(0)

        try:
            await asyncio.gather(
                _db_manager_worker(0),
                _db_manager_worker(1),
                _client_worker(),
                _host_query_worker(),
                _host_query_worker(),
            )
            assert len(shared_engine.sync_engine.pool.dispatch.connect) == baseline_connect
            assert len(shared_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
        finally:
            if event.contains(shared_engine.sync_engine, "connect", _host_connect_listener):
                event.remove(shared_engine.sync_engine, "connect", _host_connect_listener)
            await shared_engine.dispose()

    await _run_churn_scenario(use_static_pool=False)
    await _run_churn_scenario(use_static_pool=True)
