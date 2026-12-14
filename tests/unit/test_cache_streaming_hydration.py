"""Unit tests for case-insensitive SQLite UDF queries and streaming chunked `get_objects()`."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from arodonata.adapters.storage.cache import SqlCacheAdapter
from arodonata.adapters.storage.database import DatabaseManager
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery, RawFilter, ServiceQuery
from arodonata.core.models.services import CPService


@pytest.mark.spec("SCN-CACHE-036-1")
@pytest.mark.asyncio
async def test_sqlite_case_insensitive_ascii_and_unicode_queries_avoid_unrelated_scan(tmp_path: Any) -> None:
    """Mixed-case ASCII and Unicode `names`/`uids` resolve cleanly via SQLite UDF without unrelated hydration."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'ci_udf.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        objs = [
            CPObject(uid="UID-Ascii-1", name="Edge_Net", type="network", mgmt_name="mds", domain_name="DomA"),
            CPObject(uid="UID-Юни-2", name="Привет_Сеть", type="network", mgmt_name="mds", domain_name="DomA"),
            CPObject(uid="UID-Ümlaut-3", name="Über_Host", type="host", mgmt_name="mds", domain_name="DomA"),
            *[
                CPObject(uid=f"u-extra-{i}", name=f"Noise_{i}", type="host", mgmt_name="mds", domain_name="DomA")
                for i in range(50)
            ],
        ]
        await cache.upsert_objects(objs)
        await cache.upsert_services(
            [
                CPService(
                    uid="Svc-Юни-1",
                    name="Сервис_HTTP",
                    type="service-tcp",
                    mgmt_name="mds",
                    domain_name="DomA",
                    port="8080",
                    protocol="tcp",
                )
            ]
        )

        # Case-sensitive misses mixed case, case_insensitive=True hits both ASCII and Unicode.
        assert (
            await cache.get_objects(query=ObjectQuery(mgmt_name="mds", domain_name="DomA", names=["привет_сеть"])) == []
        )
        uni_hits = await cache.get_objects(
            query=ObjectQuery(
                mgmt_name="mds",
                domain_name="DomA",
                names=["привет_сеть", "edge_net", "über_host"],
                case_insensitive=True,
            )
        )
        assert {o.uid for o in uni_hits} == {"UID-Ascii-1", "UID-Юни-2", "UID-Ümlaut-3"}

        uid_hits = await cache.get_objects(
            query=ObjectQuery(mgmt_name="mds", uids=["uid-юни-2"], case_insensitive=True)
        )
        assert [o.name for o in uid_hits] == ["Привет_Сеть"]

        svc_hits = await cache.get_services(
            query=ServiceQuery(mgmt_name="mds", names=["сервис_http"], case_insensitive=True)
        )
        assert [s.uid for s in svc_hits] == ["Svc-Юни-1"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-036-2")
@pytest.mark.invariant("INV-CACHE-004")
@pytest.mark.asyncio
async def test_streaming_chunked_get_objects_bounds_identity_map_and_preserves_pagination(tmp_path: Any) -> None:
    """`get_objects()` streams in 1000-row chunks, expunging each record without breaking post-filter offset/limit."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'stream_chunked.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        total_rows = 2505
        objs = [
            CPObject(
                uid=f"u-{i:04d}",
                name=f"Obj_{i:04d}",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                tags=["Target"] if i % 3 == 0 else ["Other"],
                raw_data={"idx": i, "tags": ["Target"] if i % 3 == 0 else ["Other"]},
            )
            for i in range(total_rows)
        ]
        await cache.upsert_objects(objs)

        observed_identity_map_sizes: list[int] = []
        closed_flags: list[bool] = []
        orig_session = db.session

        @asynccontextmanager
        async def _tracked_session() -> AsyncIterator[Any]:
            async with orig_session() as s:
                orig_stream_scalars = s.stream_scalars

                async def _wrapped_stream_scalars(*args: Any, **kwargs: Any) -> Any:
                    stream = await orig_stream_scalars(*args, **kwargs)
                    orig_close = stream.close
                    orig_partitions = stream.partitions

                    async def _tracked_partitions(size: int) -> AsyncIterator[Any]:
                        async for part in orig_partitions(size):
                            yield part
                            observed_identity_map_sizes.append(len(s.identity_map))

                    async def _tracked_close() -> None:
                        closed_flags.append(True)
                        await orig_close()

                    stream.partitions = _tracked_partitions  # type: ignore[method-assign]
                    stream.close = _tracked_close  # type: ignore[method-assign]
                    return stream

                s.stream_scalars = _wrapped_stream_scalars  # type: ignore[method-assign]
                yield s
                observed_identity_map_sizes.append(len(s.identity_map))

        db.session = _tracked_session  # type: ignore[method-assign]

        # 1. Full 2,505-row scan across 3 partitions (1000, 1000, 505): identity_map stays 0 after each chunk.
        all_items = await cache.get_objects(mgmt_name="mds", domain_name="DomA")
        assert len(all_items) == total_rows
        assert observed_identity_map_sizes and all(sz == 0 for sz in observed_identity_map_sizes)
        assert closed_flags == [True]

        # 2. Post-filtered query (tags + raw_filters `in` empty? no, tags triggers needs_post_filter=True)
        #    with offset/limit parity and early cursor break.
        closed_flags.clear()
        unlimited_filtered = await cache.get_objects(
            query=ObjectQuery(
                mgmt_name="mds",
                domain_name="DomA",
                tags=["target"],
                raw_filters=[RawFilter(path="idx", op="ne", value=9)],
                order_by=["name"],
            )
        )
        closed_flags.clear()
        sliced = await cache.get_objects(
            query=ObjectQuery(
                mgmt_name="mds",
                domain_name="DomA",
                tags=["target"],
                raw_filters=[RawFilter(path="idx", op="ne", value=9)],
                offset=12,
                limit=25,
                order_by=["name"],
            )
        )
        assert sliced == unlimited_filtered[12:37]
        assert closed_flags == [True]

        # 3. Mid-stream CancelledError closes cursor via shielded_best_effort in finally.
        close_completed = asyncio.Event()

        @asynccontextmanager
        async def _cancelling_session() -> AsyncIterator[Any]:
            async with orig_session() as s:
                orig_stream_scalars = s.stream_scalars

                async def _wrapped_stream_scalars(*args: Any, **kwargs: Any) -> Any:
                    stream = await orig_stream_scalars(*args, **kwargs)
                    orig_close = stream.close
                    orig_partitions = stream.partitions

                    async def _cancelling_partitions(size: int) -> AsyncIterator[Any]:
                        async for part in orig_partitions(size):
                            yield part
                            raise asyncio.CancelledError("mid-stream cancel")

                    async def _shielded_close() -> None:
                        await asyncio.sleep(0.01)
                        await orig_close()
                        close_completed.set()

                    stream.partitions = _cancelling_partitions  # type: ignore[method-assign]
                    stream.close = _shielded_close  # type: ignore[method-assign]
                    return stream

                s.stream_scalars = _wrapped_stream_scalars  # type: ignore[method-assign]
                yield s

        db.session = _cancelling_session  # type: ignore[method-assign]
        with pytest.raises(asyncio.CancelledError):
            await cache.get_objects(mgmt_name="mds", domain_name="DomA")
        assert close_completed.is_set()
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-036-1", "SCN-CACHE-035-2")
@pytest.mark.asyncio
async def test_external_prewarmed_static_pool_sqlite_engine_registers_arodonata_lower_and_cleans_listeners() -> None:
    """Already-open pooled SQLite connections register `arodonata_lower` via checkout and detach cleanly on close."""
    external_engine = create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)
    # Pre-warm StaticPool so its single DBAPI connection is already open BEFORE DatabaseManager sees the engine.
    async with external_engine.connect() as conn:
        assert (await conn.execute(text("SELECT 1"))).scalar_one() == 1

    baseline_connect = len(external_engine.sync_engine.pool.dispatch.connect)
    baseline_checkout = len(external_engine.sync_engine.pool.dispatch.checkout)

    db = DatabaseManager(engine=external_engine)
    assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_connect + 1
    assert len(external_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout + 1

    try:
        await db.initialize()
        cache = SqlCacheAdapter(db)
        await cache.upsert_objects(
            [
                CPObject(
                    uid="u-ext-uni",
                    name="Сеть_Офис",
                    type="network",
                    mgmt_name="mds",
                    domain_name="DomA",
                )
            ]
        )
        hits = await cache.get_objects(
            query=ObjectQuery(
                mgmt_name="mds",
                domain_name="DomA",
                names=["сеть_офис"],
                case_insensitive=True,
            )
        )
        assert [o.name for o in hits] == ["Сеть_Офис"]
    finally:
        await db.close()
        assert len(external_engine.sync_engine.pool.dispatch.connect) == baseline_connect
        assert len(external_engine.sync_engine.pool.dispatch.checkout) == baseline_checkout
        await external_engine.dispose()
