"""Unit tests for `DomainSyncCoordinator`."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext
from arodonata.core.errors import InvalidCredentialsError, ServerIdentityError
from arodonata.core.events import (
    DomainSyncFailedEvent,
    DomainSyncSkippedEvent,
    SyncProgressEvent,
)
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.models.objects import CPObject
from arodonata.core.services import (
    DomainProbeResult,
    DomainService,
    DomainSyncCoordinator,
    parse_cp_publish_timestamp,
)


class CoordinatorFakeApi:
    """In-memory `ApiPort` double for `DomainSyncCoordinator` tests."""

    def __init__(self) -> None:
        self.published_sessions: dict[str, dict[str, Any]] = {}
        self.session_info: dict[str, dict[str, Any]] = {}
        self.fail_credentials_domains: set[str] = set()

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
    ) -> ApiCallResult:
        if domain and domain in self.fail_credentials_domains:
            raise InvalidCredentialsError(f"Authentication to server failed for {domain}")

        if command == "show-last-published-session" and domain:
            info = self.published_sessions.get(
                domain,
                {
                    "uid": f"sess-{domain}",
                    "publish-time": {
                        "iso-8601": "2026-10-23T12:00:00Z",
                        "posix": 1792756800000,
                    },
                },
            )
            return ApiCallResult(success=True, data=info)

        if command == "show-session" and domain:
            s_info = self.session_info.get(domain, {"locks": 0, "changes": 0, "number-of-published-changes": 0})
            return ApiCallResult(success=True, data=s_info)

        return ApiCallResult(success=True, data={})

    async def api_query(
        self,
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        payload: dict[str, Any] | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        limit: int = 300,
    ) -> ApiQueryResult:
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        return "ded-sid", "10.0.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        async def _noop() -> bool:
            return True

        return _noop()

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.spec("SCN-CACHE-004-1")
@pytest.mark.asyncio
async def test_coordinator_concurrency_per_mds_member() -> None:
    """`DomainSyncCoordinator` runs up to `max(1, concurrent_limit - 1)` domains per MDS member in parallel across members."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    # concurrent_limit=3 -> max(1, 3 - 1) = 2 concurrent domains per MDS member
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", concurrent_limit=3)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")

    # 3 domains on MDS member 10.0.0.1, 2 domains on MDS member 10.0.0.2
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid="d1",
                name="Dom1",
                active_ip="10.1.0.1",
                active_mds_ip="10.0.0.1",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d2",
                name="Dom2",
                active_ip="10.1.0.2",
                active_mds_ip="10.0.0.1",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d3",
                name="Dom3",
                active_ip="10.1.0.3",
                active_mds_ip="10.0.0.1",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d4",
                name="Dom4",
                active_ip="10.2.0.1",
                active_mds_ip="10.0.0.2",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d5",
                name="Dom5",
                active_ip="10.2.0.2",
                active_mds_ip="10.0.0.2",
            ),
        ]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )

    active_per_mds: dict[str, int] = {"10.0.0.1": 0, "10.0.0.2": 0}
    max_per_mds: dict[str, int] = {"10.0.0.1": 0, "10.0.0.2": 0}
    max_global = 0
    active_global = 0

    async def _handler(
        probe: DomainProbeResult,
        _emit: Any,
    ) -> int:
        nonlocal active_global, max_global
        mds = probe.domain.active_mds_ip or "10.0.0.1"
        active_per_mds[mds] += 1
        active_global += 1
        max_per_mds[mds] = max(max_per_mds[mds], active_per_mds[mds])
        max_global = max(max_global, active_global)
        await asyncio.sleep(0.03)
        active_per_mds[mds] -= 1
        active_global -= 1
        return 1

    outcome = await coordinator.ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name="mds1",
        mode="force",
    )

    assert len(outcome.refreshed_domains) == 5
    # On MDS 10.0.0.1 (3 domains), concurrency is capped at 2 (`concurrent_limit - 1`)
    assert max_per_mds["10.0.0.1"] <= 2
    assert max_per_mds["10.0.0.2"] <= 2
    # Across both MDS members in parallel, global concurrency exceeds a single member's cap
    assert max_global >= 3

    await db.close()


@pytest.mark.asyncio
async def test_coordinator_timestamp_and_session_uid_staleness_check() -> None:
    """Staleness compares `last_published_at` first and `last_session_uid` when timestamps match."""
    pub_time = datetime(2026, 10, 23, 12, 0, 0)
    now = datetime(2026, 10, 23, 13, 0, 0)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    api.published_sessions["Corp"] = {
        "uid": "sess-v2",
        "publish-time": {"iso-8601": "2026-10-23T12:00:00Z"},
    }

    # cache_ttl=0 forces server probe every time
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: now)
    domain_service.tracker.mark_refreshed("mds1", now)

    dom = DomainInfo(
        mgmt_name="mds1",
        uid="d1",
        name="Corp",
        active_ip="10.1.0.1",
        active_mds_ip="10.0.0.1",
    )
    await cache.upsert_domains([dom])

    # "host" has matching timestamp AND matching session UID ("sess-v2") -> fresh!
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=pub_time,
            last_session_uid="sess-v2",
            synced_at=pub_time,
            status="ok",
            object_count=10,
        )
    )
    # "network" has matching timestamp ("12:00:00Z") but DIFFERENT session UID ("sess-v1") -> stale!
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="network",
            last_published_at=pub_time,
            last_session_uid="sess-v1",
            synced_at=pub_time,
            status="ok",
            object_count=5,
        )
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
        now_fn=lambda: now,
    )

    probe = await coordinator.probe_domain_staleness(
        dom,
        scope="objects",
        item_types=["host", "network"],
        mode="smart",
    )
    assert probe.fresh_types == ["host"]
    assert probe.stale_types == ["network"]

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-2")
@pytest.mark.asyncio
async def test_coordinator_dirty_session_and_invalid_credentials_preserve_cache() -> None:
    """Dirty session or `InvalidCredentialsError` during probe records `failed_domains` and emits `DomainSyncFailedEvent` while preserving cached rows."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")

    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid="d1",
                name="DirtyDom",
                active_ip="10.1.0.1",
                active_mds_ip="10.0.0.1",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d2",
                name="BadAuthDom",
                active_ip="10.1.0.2",
                active_mds_ip="10.0.0.1",
            ),
        ]
    )

    # Seed previously cached objects in both domains
    await cache.replace_domain_objects(
        "mds1",
        "DirtyDom",
        [
            CPObject(
                uid="h1",
                name="h-dirty",
                type="host",
                mgmt_name="mds1",
                domain_name="DirtyDom",
            )
        ],
        types=["host"],
    )
    await cache.replace_domain_objects(
        "mds1",
        "BadAuthDom",
        [
            CPObject(
                uid="h2",
                name="h-badauth",
                type="host",
                mgmt_name="mds1",
                domain_name="BadAuthDom",
            )
        ],
        types=["host"],
    )

    # DirtyDom has locks=1 on shared session; BadAuthDom raises InvalidCredentialsError on probe
    api.session_info["DirtyDom"] = {
        "locks": 1,
        "changes": 2,
        "number-of-published-changes": 0,
    }
    api.fail_credentials_domains.add("BadAuthDom")

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )

    events: list[SyncProgressEvent] = []

    async def _handler(_probe: DomainProbeResult, _emit: Any) -> int:
        return 0

    async for ev in coordinator.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name="mds1",
        mode="smart",
    ):
        events.append(ev)

    failed_events = [e for e in events if isinstance(e, DomainSyncFailedEvent)]
    assert len(failed_events) == 2

    outcome = await coordinator.ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name="mds1",
        mode="smart",
    )
    assert "mds1:DirtyDom" in outcome.failed_domains
    assert "dirty" in outcome.failed_domains["mds1:DirtyDom"].lower()
    assert "mds1:BadAuthDom" in outcome.failed_domains
    assert "authentication" in outcome.failed_domains["mds1:BadAuthDom"].lower()

    # Previously cached objects remain intact!
    assert len(await cache.get_objects("mds1", "DirtyDom")) == 1
    assert len(await cache.get_objects("mds1", "BadAuthDom")) == 1

    # Also test timestamp parser helper formats
    assert parse_cp_publish_timestamp({"iso-8601": "2026-10-23T12:00:00+0300"}) is not None
    assert parse_cp_publish_timestamp(1792756800) is not None

    await db.close()


@pytest.mark.spec("SCN-CACHE-003-2", "SCN-CACHE-004-1", "SCN-CACHE-004-2")
@pytest.mark.asyncio
async def test_coordinator_lock_heartbeat_contention_skip_taskgroup_cancel_and_sid_redaction() -> None:
    """Adversarial test for W13, W14, W15, W20, W22:
    - Periodic lock renewal heartbeat keeps lock alive during slow sync (W13).
    - LockAcquisitionError skips the domain without marking status='failed' or emitting DomainSyncFailedEvent (W14).
    - ServerIdentityError cancels sibling domain sync tasks immediately via asyncio.TaskGroup (W15).
    - verify_session_clean fails closed when show-session returns success=False (W20).
    - last_error and DomainSyncFailedEvent redact known_sids from arodonata_sid_cache (W22).
    """
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")

    dom1 = DomainInfo(
        mgmt_name="mds1",
        uid="d1",
        name="DomLocked",
        active_ip="10.1.0.1",
        active_mds_ip="10.0.0.1",
    )
    await cache.upsert_domains([dom1])
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="DomLocked",
            scope="objects",
            item_type="host",
            synced_at=datetime(2026, 10, 23, 10, 0, 0),
            status="ok",
            object_count=3,
        )
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )

    # 1. W14: Pre-acquire the distributed lock under another worker owner -> coordinator skips without marking failed!
    await lock_port.acquire(
        "sync:mds1:DomLocked:objects",
        ttl_seconds=60.0,
        wait_timeout=0.05,
        owner_id="other-worker",
    )

    orig_lock = lock_port.lock

    def fast_failing_lock(
        lock_key: str,
        *,
        ttl_seconds: float = 60.0,
        wait_timeout: float = 30.0,
        owner_id: str | None = None,
    ) -> Any:
        return orig_lock(lock_key, ttl_seconds=ttl_seconds, wait_timeout=0.03, owner_id=owner_id)

    lock_port.lock = fast_failing_lock  # type: ignore[method-assign]

    events: list[SyncProgressEvent] = []
    async for ev in coordinator.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=lambda _p, _e: asyncio.sleep(0, result=1),
        mgmt_name="mds1",
        mode="force",
        lock_ttl_seconds=60.0,
    ):
        events.append(ev)

    lock_port.lock = orig_lock  # type: ignore[method-assign]

    assert any(isinstance(e, DomainSyncSkippedEvent) for e in events)
    assert not any(isinstance(e, DomainSyncFailedEvent) for e in events)
    st_after_lock = await cache.get_sync_state("mds1", "DomLocked", "objects", "host")
    assert st_after_lock is not None and st_after_lock.status == "ok"

    await lock_port.release("sync:mds1:DomLocked:objects", owner_id="other-worker")

    # 2. W13: Lock heartbeat renews the lock during a handler that runs longer than initial TTL
    renew_count = 0
    orig_renew = lock_port.renew

    async def counting_renew(lock_key: str, *, ttl_seconds: float = 60.0, owner_id: str | None = None) -> bool:
        nonlocal renew_count
        renew_count += 1
        return await orig_renew(lock_key, ttl_seconds=ttl_seconds, owner_id=owner_id)

    lock_port.renew = counting_renew  # type: ignore[method-assign]

    async def slow_handler(_p: DomainProbeResult, _e: Any) -> int:
        await asyncio.sleep(0.14)
        return 2

    outcome_hb = await coordinator.ensure(
        scope="objects",
        item_types=["host"],
        handler=slow_handler,
        mgmt_name="mds1",
        mode="force",
        lock_ttl_seconds=0.15,
    )
    assert outcome_hb.refreshed_domains == ["mds1:DomLocked"]
    assert renew_count >= 1

    # 3. W20 & W22: When show-session fails with HTTP 500 or handler leaks a known short SID,
    # verify_session_clean fails closed AND redacts known_sids in last_error and DomainSyncFailedEvent!
    await cache.upsert_sid(
        SIDCacheEntry(
            id="mds1:DomLocked:id1",
            mgmt_name="mds1",
            domain_name="DomLocked",
            sid="short_sid_999",
            server_ip="10.1.0.1",
            auth_identity="id1",
        )
    )

    async def leaking_handler(_p: DomainProbeResult, _e: Any) -> int:
        raise RuntimeError("Upstream failed with session token short_sid_999 on DomLocked")

    outcome_leak = await coordinator.ensure(
        scope="objects",
        item_types=["host"],
        handler=leaking_handler,
        mgmt_name="mds1",
        mode="force",
    )
    assert "mds1:DomLocked" in outcome_leak.failed_domains
    assert "short_sid_999" not in outcome_leak.failed_domains["mds1:DomLocked"]
    assert "***REDACTED***" in outcome_leak.failed_domains["mds1:DomLocked"]
    st_failed = await cache.get_sync_state("mds1", "DomLocked", "objects", "host")
    assert st_failed is not None
    assert st_failed.last_error is not None and "short_sid_999" not in st_failed.last_error

    # 4. W15: ServerIdentityError cancels sibling domain tasks immediately via TaskGroup
    dom2 = DomainInfo(
        mgmt_name="mds1",
        uid="d2",
        name="DomSibling",
        active_ip="10.2.0.1",
        active_mds_ip="10.0.0.2",
    )
    await cache.upsert_domains([dom1, dom2])
    sibling_cancelled = False

    async def identity_or_sibling_handler(probe: DomainProbeResult, _e: Any) -> int:
        nonlocal sibling_cancelled
        if probe.domain.name == "DomLocked":
            await asyncio.sleep(0.01)
            raise ServerIdentityError("TLS certificate fingerprint mismatch on 10.1.0.1:443")
        try:
            await asyncio.sleep(2.0)
            return 1
        except asyncio.CancelledError:
            sibling_cancelled = True
            raise

    with pytest.raises(ServerIdentityError):
        await coordinator.ensure(
            scope="objects",
            item_types=["host"],
            handler=identity_or_sibling_handler,
            mgmt_name="mds1",
            mode="force",
        )
    assert sibling_cancelled is True

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-1")
@pytest.mark.asyncio
async def test_coordinator_shared_mds_semaphore_and_single_flight_coalescing() -> None:
    """Multiple coordinators sharing a `DatabaseManager` coalesce same-domain syncs and cap total MDS concurrency."""
    db = DatabaseManager()
    await db.initialize()
    cache1 = SqlCacheAdapter(db)
    cache2 = SqlCacheAdapter(db)
    lock1 = SqlLockAdapter(db)
    lock2 = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        concurrent_limit=8,  # default domain_sync_concurrency == 2
        cache_ttl=0,
    )
    ds1 = DomainService(settings=settings, api=api, cache=cache1, lock_port=lock1)
    ds2 = DomainService(settings=settings, api=api, cache=cache2, lock_port=lock2)
    ds1.tracker.mark_refreshed("mds1")
    ds2.tracker.mark_refreshed("mds1")

    await cache1.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid=f"d{i}",
                name=f"Dom{i}",
                active_ip=f"10.1.0.{i}",
                active_mds_ip="10.0.0.1",
            )
            for i in range(1, 5)
        ]
    )

    c1 = DomainSyncCoordinator(settings=settings, api=api, cache=cache1, lock_port=lock1, domain_service=ds1)
    c2 = DomainSyncCoordinator(settings=settings, api=api, cache=cache2, lock_port=lock2, domain_service=ds2)

    active = 0
    max_active = 0
    calls_by_domain: dict[str, int] = {}

    async def _handler(probe: DomainProbeResult, _emit: Any) -> int:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        calls_by_domain[probe.domain.name] = calls_by_domain.get(probe.domain.name, 0) + 1
        await asyncio.sleep(0.05)
        active -= 1
        return 10

    out1, out2 = await asyncio.gather(
        c1.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler,
            mgmt_name="mds1",
            mode="force",
        ),
        c2.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler,
            mgmt_name="mds1",
            mode="force",
        ),
    )

    # Across both coordinators running concurrently, total active syncs on 10.0.0.1 never exceeded 2,
    # and each domain handler ran at most once thanks to in-process single-flight coalescing!
    assert max_active <= 2
    assert calls_by_domain == {"Dom1": 1, "Dom2": 1, "Dom3": 1, "Dom4": 1}
    assert set(out1.refreshed_domains) | set(out2.refreshed_domains) == {
        "mds1:Dom1",
        "mds1:Dom2",
        "mds1:Dom3",
        "mds1:Dom4",
    }

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-1")
@pytest.mark.asyncio
async def test_coordinator_reentrant_nested_ensure_does_not_deadlock_or_leak_closed_loops() -> None:
    """Nested `coordinator.ensure()` inside a domain handler reuses the active MDS permit without deadlocking, and closed loops are pruned."""
    import gc

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        domain_sync_concurrency=2,
        cache_ttl=0,
    )
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid="d1",
                name="Dom1",
                active_ip="10.1.0.1",
                active_mds_ip="10.0.0.1",
            ),
            DomainInfo(
                mgmt_name="mds1",
                uid="d2",
                name="Dom2",
                active_ip="10.1.0.2",
                active_mds_ip="10.0.0.1",
            ),
        ]
    )
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,
    )

    both_entered = asyncio.Event()
    entered_count = 0

    async def _nested_asset_handler(_probe: DomainProbeResult, _emit: Any) -> int:
        return 3

    async def _outer_topology_handler(probe: DomainProbeResult, _emit: Any) -> int:
        nonlocal entered_count
        entered_count += 1
        if entered_count >= 2:
            both_entered.set()
        # Wait until BOTH outer tasks hold all 2 permits on mds_key="10.0.0.1"
        await asyncio.wait_for(both_entered.wait(), timeout=2.0)
        nested = await coordinator.ensure(
            scope="assets",
            item_types=["*"],
            handler=_nested_asset_handler,
            mgmt_name="mds1",
            domains=[probe.domain.name],
            mode="force",
        )
        assert nested.refreshed_domains == [f"mds1:{probe.domain.name}"]
        return 5

    outcome = await asyncio.wait_for(
        coordinator.ensure(
            scope="topology",
            item_types=["*"],
            handler=_outer_topology_handler,
            mgmt_name="mds1",
            mode="force",
        ),
        timeout=5.0,
    )
    assert set(outcome.refreshed_domains) == {"mds1:Dom1", "mds1:Dom2"}
    assert outcome.total_items == 10

    # Verify per-loop state is weakly keyed and automatically pruned when a transient loop is garbage-collected
    registry = coordinator._get_sync_registry()

    def _run_transient_loop() -> None:
        async def _touch_registry() -> None:
            _ = registry.get_mds_semaphore("10.0.0.1", 2)
            assert asyncio.get_running_loop() in registry._loop_states

        asyncio.run(_touch_registry())

    await asyncio.to_thread(_run_transient_loop)
    gc.collect()
    assert len(registry._loop_states) == 1

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-2")
@pytest.mark.asyncio
async def test_coordinator_partial_refresh_when_one_server_unreachable_cold_cache() -> None:
    """When one configured server fails `show-domains` with `AuthenticationError` on cold cache, `stream_ensure` and `ensure` emit `DomainSyncFailedEvent` for that server and still refresh all reachable servers."""
    from arodonata.core.errors import AuthenticationError
    from arodonata.core.events import SyncCompletedEvent

    class MultiServerApi(CoordinatorFakeApi):
        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            wait_for_task: bool = True,
            timeout: float | None = None,
        ) -> ApiCallResult:
            if mgmt_name == "smsNP82":
                raise AuthenticationError(
                    "Login to 'smsNP82' ('System Data' at 10.192.11.138) timed out or failed: Connect call failed"
                )
            if mgmt_name == "mdsNP2" and command == "show-domains":
                return ApiCallResult(
                    success=True,
                    data={
                        "objects": [
                            {
                                "uid": "dom-prod-1",
                                "name": "ProdDom",
                                "type": "domain",
                                "servers": [
                                    {
                                        "ipv4-address": "10.192.20.11",
                                        "active": True,
                                        "multi-domain-server": {"ipv4-address": "10.192.20.1"},
                                    }
                                ],
                            }
                        ],
                        "total": 1,
                    },
                )
            return await super().api_call(
                mgmt_name,
                command,
                payload,
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=wait_for_task,
                timeout=timeout,
            )

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = MultiServerApi()
    api.published_sessions["ProdDom"] = {
        "uid": "sess-prod-1",
        "publish-time": {"iso-8601": "2026-11-12T10:00:00Z"},
    }

    settings = ArodonataSettings(
        mgmt_names=["smsNP82", "mdsNP2"],
        mgmt_servers=["10.192.11.138", "10.192.20.1"],
        api_keys=["key-dead", "key-alive"],
        cache_ttl=0,
    )
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,
    )

    async def _handler(_probe: DomainProbeResult, _emit: Any) -> int:
        return 7

    # 1. Multi-server stream_ensure: smsNP82 fails discovery, mdsNP2:ProdDom refreshes 7 items!
    events: list[SyncProgressEvent] = []
    async for ev in coordinator.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name=None,
        mode="force",
    ):
        events.append(ev)

    failed_events = [e for e in events if isinstance(e, DomainSyncFailedEvent)]
    assert len(failed_events) == 1
    assert failed_events[0].mgmt_name == "smsNP82"
    assert failed_events[0].domain == "System Data"
    assert "10.192.11.138" in (failed_events[0].error or "")

    completed_ev = next(e for e in events if isinstance(e, SyncCompletedEvent))
    assert completed_ev.details["refreshed_domains"] == ["mdsNP2:ProdDom"]
    assert "smsNP82:System Data" in completed_ev.details["failed_domains"]
    assert completed_ev.details["total_items"] == 7

    # 2. Single-server ensure on the dead server alone: returns failed_domains without raising!
    single_dead = await coordinator.ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler,
        mgmt_name="smsNP82",
        mode="force",
    )
    assert single_dead.refreshed_domains == []
    assert "smsNP82:System Data" in single_dead.failed_domains
    assert single_dead.total_items == 0

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-3")
@pytest.mark.asyncio
async def test_timestamped_domain_and_wildcard_invalidation_persists_across_scopes() -> None:
    """SCN-CACHE-004-3 (DA-002): Partial/single-scope sync never clears invalidation for other scopes or domains."""
    from datetime import timedelta

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()
    clock = [datetime(2026, 11, 23, 12, 0, 0)]

    probe_calls: list[tuple[str, str]] = []
    orig_api_call = api.api_call

    async def spy_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-last-published-session" and domain:
            probe_calls.append((mgmt_name, domain))
        return await orig_api_call(mgmt_name, command, payload, domain=domain, **kwargs)

    api.api_call = spy_api_call  # type: ignore[method-assign]

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: clock[0])
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d2", name="Sales", active_ip="10.1.0.2", active_mds_ip="10.0.0.1"),
        ]
    )

    t0 = clock[0]
    for dom in ("Corp", "Sales"):
        for scope, item_type in (("objects", "host"), ("objects", "network"), ("services", "service-tcp")):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom,
                    scope=scope,
                    item_type=item_type,
                    last_published_at=datetime(2026, 10, 23, 12, 0, 0),
                    last_session_uid=f"sess-{dom}",
                    synced_at=t0,
                    status="ok",
                    object_count=1,
                )
            )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,
        now_fn=lambda: clock[0],
    )

    async def _noop_handler(_probe: DomainProbeResult, _emit: Any) -> int:
        return 0

    # Advance 10s (< cache_ttl=300) and wildcard-invalidate all domains on mds1
    clock[0] = t0 + timedelta(seconds=10)
    coordinator.invalidate_domain("mds1", None)

    # 1. Sync ONLY objects/host for Corp -> must probe Corp, then skip second objects/host read within TTL
    probe_calls.clear()
    clock[0] = t0 + timedelta(seconds=11)
    await coordinator.ensure(
        scope="objects", item_types=["host"], handler=_noop_handler, mgmt_name="mds1", domains=["Corp"]
    )
    assert probe_calls == [("mds1", "Corp")]

    probe_calls.clear()
    await coordinator.ensure(
        scope="objects", item_types=["host"], handler=_noop_handler, mgmt_name="mds1", domains=["Corp"]
    )
    assert probe_calls == []  # objects/host on Corp is now fresh!

    # 2. Other item_type ("network"), other scope ("services"), and other domain ("Sales") MUST STILL be invalidated!
    probe_calls.clear()
    await coordinator.ensure(
        scope="objects", item_types=["network"], handler=_noop_handler, mgmt_name="mds1", domains=["Corp"]
    )
    assert probe_calls == [("mds1", "Corp")]

    probe_calls.clear()
    await coordinator.ensure(
        scope="services", item_types=["service-tcp"], handler=_noop_handler, mgmt_name="mds1", domains=["Corp"]
    )
    assert probe_calls == [("mds1", "Corp")]

    probe_calls.clear()
    await coordinator.ensure(
        scope="objects", item_types=["host"], handler=_noop_handler, mgmt_name="mds1", domains=["Sales"]
    )
    assert probe_calls == [("mds1", "Sales")]

    await db.close()


class _InvalidatingApi(CoordinatorFakeApi):
    """Fake API that triggers a domain invalidation while `show-last-published-session` is in flight."""

    def __init__(self) -> None:
        super().__init__()
        self.on_probe: Any = None

    async def api_call(
        self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        res = await super().api_call(mgmt_name, command, payload, **kwargs)
        if command == "show-last-published-session" and self.on_probe is not None:
            self.on_probe()
        return res


@pytest.mark.spec("SCN-CACHE-015-1")
@pytest.mark.asyncio
@pytest.mark.parametrize("frozen_clock", [False, True])
async def test_probe_preserves_invalidation_arriving_mid_flight(frozen_clock: bool) -> None:
    """An invalidation during `show-last-published-session` must not be masked by probe completion."""
    from datetime import timedelta

    pub_time = datetime(2026, 10, 23, 12, 0, 0)
    clock = {"now": datetime(2026, 10, 23, 13, 0, 0)}

    def _now() -> datetime:
        if not frozen_clock:
            clock["now"] += timedelta(seconds=1)
        return clock["now"]

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = _InvalidatingApi()
    api.published_sessions["Corp"] = {"uid": "sess-v2", "publish-time": {"iso-8601": "2026-10-23T12:00:00Z"}}

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=_now)
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])
    # Synced long ago (beyond ttl) so the probe hits the server and finds the head unchanged.
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=pub_time,
            last_session_uid="sess-v2",
            synced_at=datetime(2026, 10, 23, 1, 0, 0),
            status="ok",
            object_count=3,
        )
    )
    coordinator = DomainSyncCoordinator(
        settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=domain_service, now_fn=_now
    )
    api.on_probe = lambda: coordinator.invalidate_domain("mds1", "Corp")

    probe = await coordinator.probe_domain_staleness(dom, scope="objects", item_types=["host"], mode="smart")
    assert probe.probe_started_at is not None

    state = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert state is not None
    assert coordinator.is_slice_invalidated("mds1", "Corp", "objects", "host", state.synced_at)

    # A probe without mid-flight invalidation stamps synced_at at probe start and stays valid.
    api.on_probe = None
    await coordinator.probe_domain_staleness(dom, scope="objects", item_types=["host"], mode="smart")
    state = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert state is not None
    assert not coordinator.is_slice_invalidated("mds1", "Corp", "objects", "host", state.synced_at)

    # Invalidation after a clean probe wins even with a frozen clock (sequence tie-break).
    coordinator.invalidate_domain("mds1", "Corp")
    assert coordinator.is_slice_invalidated("mds1", "Corp", "objects", "host", state.synced_at)

    await db.close()


@pytest.mark.spec("SCN-CACHE-016-1")
@pytest.mark.asyncio
@pytest.mark.parametrize("frozen_clock", [False, True])
async def test_slice_sync_stamps_probe_start_and_preserves_mid_handler_invalidation(frozen_clock: bool) -> None:
    """Slice sync handlers stamp `synced_at` at `probe_started_at` and preserve mid-handler invalidations."""
    from datetime import timedelta

    from arodonata.core.services import ObjectService

    clock = {"now": datetime(2026, 10, 23, 13, 0, 0)}

    def _now() -> datetime:
        if not frozen_clock:
            clock["now"] += timedelta(seconds=5)
        return clock["now"]

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = _InvalidatingApi()
    api.published_sessions["Corp"] = {"uid": "sess-v1", "publish-time": {"iso-8601": "2026-10-23T12:00:00Z"}}

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=_now)
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])

    coordinator = DomainSyncCoordinator(
        settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=domain_service, now_fn=_now
    )
    obj_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        now_fn=_now,
    )

    probe_calls = 0

    async def _api_query(
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "full",
        payload: dict[str, Any] | None = None,
    ) -> ApiQueryResult:
        # Simulate a WriteSession publish / invalidate_domain arriving mid-handler while fetching objects.
        coordinator.invalidate_domain(mgmt_name, domain)
        return ApiQueryResult(
            success=True,
            objects=[{"uid": "h1", "name": "host-1", "type": "host", "ipv4-address": "10.0.0.1"}],
            total=1,
        )

    orig_api_call = api.api_call
    probe_call_time: datetime | None = None

    async def _counting_api_call(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        nonlocal probe_calls, probe_call_time
        if command == "show-last-published-session":
            probe_calls += 1
            probe_call_time = clock["now"]
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    api.api_query = _api_query  # type: ignore[method-assign]
    api.api_call = _counting_api_call  # type: ignore[method-assign]

    await obj_service.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["host"], mode="smart")

    state = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert state is not None
    assert probe_call_time is not None
    assert state.synced_at == probe_call_time
    assert state.object_count == 1
    assert coordinator.is_slice_invalidated("mds1", "Corp", "objects", "host", state.synced_at)

    # A subsequent smart probe within cache_ttl must NOT skip via TTL; it must hit the server.
    prev_probes = probe_calls
    await coordinator.probe_domain_staleness(dom, scope="objects", item_types=["host"], mode="smart")
    assert probe_calls == prev_probes + 1

    await db.close()


@pytest.mark.spec("SCN-CACHE-020-1")
@pytest.mark.asyncio
async def test_single_flight_cache_mode_ttl_invalidation_and_partial_failure_isolation() -> None:
    """SCN-CACHE-020-1: mode='cache'/looser-TTL/invalidated flights do not suppress smart waiters, and fresh sibling slices stay ok."""
    from datetime import timedelta

    clock = [datetime(2026, 11, 26, 12, 0, 0)]
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: clock[0])
    ds.tracker.mark_refreshed("mds1")
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,
        now_fn=lambda: clock[0],
    )

    # Seed fresh host sync state (10s old) and stale network sync state
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=datetime(2026, 10, 23, 12, 0, 0),
            last_session_uid="sess-Corp",
            synced_at=clock[0] - timedelta(seconds=10),
            status="ok",
            object_count=5,
        )
    )

    # 1. Concurrent mode="cache" (or looser-TTL) flight must NOT suppress mode="smart" cache_ttl=0 waiter
    gate_started = asyncio.Event()
    gate_release = asyncio.Event()
    orig_get_sync_state = cache.get_sync_state
    hold_once = True

    async def _slow_once(mgmt_name: str, dom_name: str, scope: str, item_type: str) -> DomainSyncState | None:
        nonlocal hold_once
        if hold_once and scope == "objects" and item_type == "host":
            hold_once = False
            gate_started.set()
            await gate_release.wait()
        return await orig_get_sync_state(mgmt_name, dom_name, scope, item_type)

    cache.get_sync_state = _slow_once  # type: ignore[method-assign]

    smart_calls = 0

    async def _handler_count(probe: DomainProbeResult, _emit: Any) -> int:
        nonlocal smart_calls
        smart_calls += 1
        return 1

    t_cache = asyncio.create_task(
        coordinator.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler_count,
            mgmt_name="mds1",
            domains=["Corp"],
            mode="cache",
        )
    )
    await gate_started.wait()
    api.published_sessions["Corp"] = {"uid": "sess-new", "publish-time": {"iso-8601": "2026-10-23T15:00:00Z"}}
    t_smart = asyncio.create_task(
        coordinator.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler_count,
            mgmt_name="mds1",
            domains=["Corp"],
            mode="smart",
            cache_ttl=0,
        )
    )
    await asyncio.sleep(0.01)
    gate_release.set()
    await asyncio.gather(t_cache, t_smart)
    assert smart_calls == 1

    # Also verify looser-TTL (cache_ttl=3600) fast-path does NOT suppress tighter-TTL (cache_ttl=0) waiter
    api.published_sessions.pop("Corp", None)
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=datetime(2026, 10, 23, 12, 0, 0),
            last_session_uid="sess-Corp",
            synced_at=clock[0] - timedelta(seconds=10),
            status="ok",
            object_count=5,
        )
    )
    cache.get_sync_state = orig_get_sync_state  # type: ignore[method-assign]
    hold_once = True
    gate_started.clear()
    gate_release.clear()
    cache.get_sync_state = _slow_once  # type: ignore[method-assign]
    ttl_calls = 0

    async def _handler_ttl(probe: DomainProbeResult, _emit: Any) -> int:
        nonlocal ttl_calls
        ttl_calls += 1
        return 1

    orig_api_call = api.api_call
    probe_calls = 0

    async def _counting_api_call(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        nonlocal probe_calls
        if command == "show-last-published-session":
            probe_calls += 1
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = _counting_api_call  # type: ignore[method-assign]

    t_loose = asyncio.create_task(
        coordinator.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler_ttl,
            mgmt_name="mds1",
            domains=["Corp"],
            mode="smart",
            cache_ttl=3600,
        )
    )
    await gate_started.wait()
    probes_before = probe_calls
    t_tight = asyncio.create_task(
        coordinator.ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler_ttl,
            mgmt_name="mds1",
            domains=["Corp"],
            mode="smart",
            cache_ttl=0,
        )
    )
    await asyncio.sleep(0.01)
    gate_release.set()
    await asyncio.gather(t_loose, t_tight)
    # Waiter with cache_ttl=0 ran remote probe even though loose TTL leader skipped remote probe!
    assert probe_calls == probes_before + 1
    assert ttl_calls == 0

    cache.get_sync_state = orig_get_sync_state  # type: ignore[method-assign]

    # 2. Mid-flight invalidation prevents waiter from skipping
    handler_entered = asyncio.Event()
    allow_handler_exit = asyncio.Event()
    inv_runs = 0

    async def _inv_handler(probe: DomainProbeResult, _emit: Any) -> int:
        nonlocal inv_runs
        inv_runs += 1
        if inv_runs == 1:
            handler_entered.set()
            api.published_sessions["Corp"] = {
                "uid": "sess-after-pub",
                "publish-time": {"iso-8601": "2026-10-23T19:00:00Z"},
            }
            coordinator.invalidate_domain("mds1", "Corp")
            await allow_handler_exit.wait()
        return 2

    t_lead = asyncio.create_task(
        coordinator.ensure(
            scope="objects", item_types=["host"], handler=_inv_handler, mgmt_name="mds1", domains=["Corp"], mode="force"
        )
    )
    await handler_entered.wait()
    t_wait = asyncio.create_task(
        coordinator.ensure(
            scope="objects", item_types=["host"], handler=_inv_handler, mgmt_name="mds1", domains=["Corp"], mode="smart"
        )
    )
    await asyncio.sleep(0.01)
    allow_handler_exit.set()
    await asyncio.gather(t_lead, t_wait)
    assert inv_runs == 2

    # 3. Partial failure on stale 'network' does NOT overwrite already-fresh sibling 'host' as status="failed"
    api.published_sessions.pop("Corp", None)
    clock[0] += timedelta(seconds=1)
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=datetime(2026, 10, 23, 12, 0, 0),
            last_session_uid="sess-Corp",
            synced_at=clock[0],
            status="ok",
            object_count=5,
        )
    )

    async def _fail_network(probe: DomainProbeResult, _emit: Any) -> int:
        assert probe.stale_types == ["network"]
        assert probe.fresh_types == ["host"]
        raise RuntimeError("network fetch failed")

    outcome = await coordinator.ensure(
        scope="objects",
        item_types=["host", "network"],
        handler=_fail_network,
        mgmt_name="mds1",
        domains=["Corp"],
        mode="smart",
        cache_ttl=0,
    )
    assert "mds1:Corp" in outcome.failed_domains
    host_state = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    net_state = await cache.get_sync_state("mds1", "Corp", "objects", "network")
    assert host_state is not None and host_state.status == "ok"
    assert net_state is not None and net_state.status == "failed"

    await db.close()


@pytest.mark.spec("SCN-CACHE-022-2")
@pytest.mark.asyncio
async def test_smart_fast_show_changes_pagination_fallback_and_discovery_failure_cooldown() -> None:
    """SCN-CACHE-022-2: smart-fast paginates or falls back on truncated show-changes, and discovery cooldown skips retries."""
    from datetime import timedelta

    from arodonata.core.services.object_service import ObjectService

    clock = [datetime(2026, 11, 26, 12, 0, 0)]
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=3600,
        max_incremental_changes=50,
    )
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: clock[0])
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])
    ds.tracker.mark_refreshed("mds1", clock[0])
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,
        now_fn=lambda: clock[0],
    )
    obj_svc = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        now_fn=lambda: clock[0],
    )

    # Seed baseline state at sess-1
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=datetime(2026, 10, 23, 12, 0, 0),
            last_session_uid="sess-1",
            synced_at=clock[0],
            status="ok",
            object_count=0,
        )
    )

    # 1A. Paginated show-changes (from=1, to=1, total=2 -> offset=1 fetches second item)
    api.published_sessions["Corp"] = {
        "uid": "sess-12",
        "publish-time": {"iso-8601": "2026-10-23T12:10:00Z"},
    }
    show_changes_payloads: list[dict[str, Any]] = []
    full_reload_queries = 0

    async def _paginated_api_call(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        if command == "show-changes":
            pl = dict(payload or {})
            show_changes_payloads.append(pl)
            if pl.get("offset", 0) == 0:
                return ApiCallResult(
                    success=True,
                    data={
                        "tasks": [
                            {
                                "task-details": [
                                    {
                                        "from": 1,
                                        "to": 1,
                                        "total": 2,
                                        "changes": [{"added-objects": [{"uid": "h-p1", "type": "host"}]}],
                                    }
                                ]
                            }
                        ]
                    },
                )
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-details": [
                                {
                                    "from": 2,
                                    "to": 2,
                                    "total": 2,
                                    "changes": [{"added-objects": [{"uid": "h-p2", "type": "host"}]}],
                                }
                            ]
                        }
                    ]
                },
            )
        if command == "show-object":
            uid = str((payload or {}).get("uid"))
            return ApiCallResult(
                success=True,
                data={"uid": uid, "name": f"name-{uid}", "type": "host", "ipv4-address": "10.0.0.1"},
            )
        if command == "show-domains":
            return ApiCallResult(success=False, status_code=503, error_message="mds busy")
        return await CoordinatorFakeApi.api_call(api, mgmt_name, command, payload, **kwargs)

    query_objects_override: list[dict[str, Any]] | None = None

    async def _counting_query(mgmt_name: str, command: str, **kwargs: Any) -> Any:
        nonlocal full_reload_queries
        full_reload_queries += 1
        if query_objects_override is not None:
            from arodonata.core.models.common import ApiQueryResult

            return ApiQueryResult(
                success=True,
                objects=list(query_objects_override),
                total=len(query_objects_override),
            )
        return await CoordinatorFakeApi.api_query(api, mgmt_name, command, **kwargs)

    api.api_call = _paginated_api_call  # type: ignore[method-assign]
    api.api_query = _counting_query  # type: ignore[method-assign]

    await obj_svc.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["host"], mode="smart-fast", cache_ttl=0)
    assert len(show_changes_payloads) == 2
    assert show_changes_payloads[1]["offset"] == 1
    assert show_changes_payloads[1]["to-session"] == "sess-12"
    assert full_reload_queries == 0
    cached_hosts = await cache.get_objects("mds1", "Corp", types=["host"])
    assert {h.uid for h in cached_hosts} == {"h-p1", "h-p2"}

    # 1B. Non-advancing truncated show-changes (to < total without progress) falls back to atomic full reload
    api.published_sessions["Corp"] = {
        "uid": "sess-25",
        "publish-time": {"iso-8601": "2026-10-23T12:20:00Z"},
    }
    query_objects_override = [{"uid": "h-full-1", "name": "HFull1", "type": "host", "ipv4-address": "10.0.0.9"}]

    async def _truncated_api_call(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        if command == "show-changes":
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-details": [
                                {
                                    "from": 1,
                                    "to": 10,
                                    "total": 15,
                                    "changes": [{"added-objects": [{"uid": "h-partial", "type": "host"}]}],
                                }
                            ]
                        }
                    ]
                },
            )
        return await _paginated_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = _truncated_api_call  # type: ignore[method-assign]
    await obj_svc.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["host"], mode="smart-fast", cache_ttl=0)
    assert full_reload_queries == 1
    assert {h.uid for h in await cache.get_objects("mds1", "Corp", types=["host"])} == {"h-full-1"}
    st_after = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert st_after is not None and st_after.last_session_uid == "sess-25"

    # 2. Discovery failure cooldown: TTL expires -> show-domains fails -> resolve_target_domains honors 5s cooldown
    show_domains_calls = 0

    async def _failing_domains_api_call(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        nonlocal show_domains_calls
        if command == "show-domains":
            show_domains_calls += 1
            return ApiCallResult(success=False, status_code=503, error_message="mds busy")
        return await _paginated_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = _failing_domains_api_call  # type: ignore[method-assign]
    clock[0] += timedelta(seconds=7200)  # Expire domain_list_ttl (3600s)
    await ds.get_domains(mgmt_name="mds1", cache_mode="smart")
    assert show_domains_calls == 1
    assert ds.tracker.last_failed_at("mds1") == clock[0]

    # Within 5s cooldown -> resolve_target_domains("UnknownDomain") must NOT issue redundant force retry
    clock[0] += timedelta(seconds=2)
    await coordinator.resolve_target_domains(mgmt_name="mds1", domains=["UnknownDomain"], mode="smart")
    assert show_domains_calls == 1

    # After >5s cooldown -> force retry runs
    clock[0] += timedelta(seconds=5)
    await coordinator.resolve_target_domains(mgmt_name="mds1", domains=["UnknownDomain"], mode="smart")
    assert show_domains_calls == 2

    await db.close()


@pytest.mark.spec("SCN-CACHE-023-2")
@pytest.mark.asyncio
async def test_try_incremental_sync_caps_show_changes_pages_and_falls_back() -> None:
    """SCN-CACHE-023-2: try_incremental_sync bounds show-changes pagination by max_query_pages and falls back."""
    from arodonata.core.models.objects import CPObject
    from arodonata.core.services._typed_cache_sync import try_incremental_sync
    from arodonata.core.services.sync_coordinator import DomainProbeResult

    clock = [datetime(2026, 11, 28, 12, 0, 0)]
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = CoordinatorFakeApi()
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=3600,
        max_incremental_changes=500,
        max_query_pages=2,
    )
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])
    existing_state = DomainSyncState(
        mgmt_name="mds1",
        domain_name="Corp",
        scope="objects",
        item_type="host",
        last_published_at=datetime(2026, 10, 23, 12, 0, 0),
        last_session_uid="sess-1",
        synced_at=clock[0],
        status="ok",
        object_count=0,
    )
    await cache.upsert_sync_state(existing_state)
    api.published_sessions["Corp"] = {
        "uid": "sess-2",
        "publish-time": {"iso-8601": "2026-10-23T12:10:00Z"},
    }

    show_changes_calls = 0

    async def _endless_advancing_changes(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        nonlocal show_changes_calls
        if command == "show-changes":
            show_changes_calls += 1
            offset = int((payload or {}).get("offset", 0))
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-details": [
                                {
                                    "from": offset + 1,
                                    "to": offset + 1,
                                    "total": 100,
                                    "changes": [{"added-objects": [{"uid": f"h-{offset}", "type": "host"}]}],
                                }
                            ]
                        }
                    ]
                },
            )
        return await CoordinatorFakeApi.api_call(api, mgmt_name, command, payload, **kwargs)

    api.api_call = _endless_advancing_changes  # type: ignore[method-assign]

    probe = DomainProbeResult(
        mgmt_name="mds1",
        domain=dom,
        stale_types=["host"],
        fresh_types=[],
        existing_states={"host": existing_state},
        remote_published_at=datetime(2026, 10, 23, 12, 10, 0),
        remote_session_uid="sess-2",
    )

    async def _noop_emit(_ev: Any) -> None:
        return None

    async def _get_cached(_m: str, _d: str, _t: list[str]) -> list[CPObject]:
        return []

    async def _apply_diff(*_args: Any) -> None:
        return None

    res = await try_incremental_sync(
        scope="objects",
        probe=probe,
        emit=_noop_emit,
        api=api,
        settings=settings,
        now_fn=lambda: clock[0],
        model_from_cp_dict=CPObject.from_cp_dict,
        get_cached_by_type=_get_cached,
        apply_diff_fn=_apply_diff,
    )
    assert res is None
    assert show_changes_calls == 2
    await db.close()


@pytest.mark.spec("SCN-CACHE-024-1")
@pytest.mark.asyncio
async def test_sync_heartbeat_aborts_handler_on_lock_loss_or_db_error() -> None:
    """SCN-CACHE-024-1: Heartbeat cancels in-flight handler on renew()==False or DB error and emits DomainSyncFailedEvent."""
    from contextlib import asynccontextmanager

    for mode in ("renew_false", "renew_error"):
        db = DatabaseManager()
        await db.initialize()
        cache = SqlCacheAdapter(db)
        api = CoordinatorFakeApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
        dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
        await cache.upsert_domains([dom])

        class _FailingRenewLockPort:
            def __init__(self, fail_mode: str) -> None:
                self._fail_mode = fail_mode

            async def acquire(self, *_a: Any, **_kw: Any) -> bool:
                return True

            async def release(self, *_a: Any, **_kw: Any) -> bool:
                return True

            async def renew(self, lock_key: str, *, ttl_seconds: float = 60.0, owner_id: str | None = None) -> bool:
                if self._fail_mode == "renew_false":
                    return False
                raise RuntimeError("non-transient database connection lost")

            @asynccontextmanager
            async def lock(self, lock_key: str, **_kw: Any):  # type: ignore[no-untyped-def]
                yield "owner-hb-1"

        lock_port = _FailingRenewLockPort(mode)
        ds = DomainService(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,  # type: ignore[arg-type]
        )
        ds.tracker.mark_refreshed("mds1")
        coord = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,  # type: ignore[arg-type]
            domain_service=ds,
        )

        handler_cancelled = False
        handler_completed_write = False

        async def _slow_handler(_probe: DomainProbeResult, _emit: Any) -> int:
            nonlocal handler_cancelled, handler_completed_write
            try:
                await asyncio.sleep(5.0)
                handler_completed_write = True
                return 1
            except asyncio.CancelledError:
                handler_cancelled = True
                raise

        events: list[Any] = []
        async for ev in coord.stream_ensure(
            scope="objects",
            item_types=["host"],
            handler=_slow_handler,
            mgmt_name="mds1",
            domains=["Corp"],
            mode="force",
            lock_ttl_seconds=0.15,
        ):
            events.append(ev)

        assert handler_cancelled is True
        assert handler_completed_write is False
        failed_events = [e for e in events if e.event_type == "domain_sync_failed"]
        assert len(failed_events) == 1
        completed = next(e for e in events if e.event_type == "sync_completed")
        assert "mds1:Corp" in completed.details["failed_domains"]
        assert "mds1:Corp" not in completed.details["refreshed_domains"]
        assert failed_events[0].domain == "Corp"
        st = await cache.get_sync_state("mds1", "Corp", "objects", "host")
        assert st is not None and st.status == "failed"
        await db.close()


@pytest.mark.spec("SCN-CACHE-025-2", "SCN-CACHE-025-3", "SCN-CACHE-025-4")
@pytest.mark.asyncio
async def test_cross_worker_lock_diagnostics_non_blocking_wait_coalesce_and_reentrant_skip() -> None:
    """SCN-CACHE-025-2/3/4: Post-lock Started ordering, holder diagnostics, permit-free cross-worker wait/coalesce, and re-entrant skip."""
    from arodonata.core.events import DomainSyncStartedEvent

    now = datetime(2026, 12, 1, 14, 0, 0)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db, default_owner_id="worker-B")
    holder_lock = SqlLockAdapter(db, default_owner_id="worker-A")
    api = CoordinatorFakeApi()

    api.published_sessions["DomLocked"] = {
        "uid": "sess-locked-v1",
        "publish-time": {"iso-8601": "2026-12-01T13:55:00Z"},
    }
    api.published_sessions["DomFree"] = {
        "uid": "sess-free-v1",
        "publish-time": {"iso-8601": "2026-12-01T13:55:00Z"},
    }
    pub_dt = datetime(2026, 12, 1, 13, 55, 0)

    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-l", name="DomLocked", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d-f", name="DomFree", active_ip="10.1.0.2", active_mds_ip="10.0.0.1"),
        ]
    )

    # 1. SCN-CACHE-025-2: Default sync_lock_wait_timeout=0.0 skips immediately WITHOUT emitting DomainSyncStartedEvent
    settings_imm = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        concurrent_limit=2,
        domain_sync_concurrency=1,
        cache_ttl=0,
        sync_lock_wait_timeout=0.0,
    )
    ds_imm = DomainService(settings=settings_imm, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: now)
    ds_imm.tracker.mark_refreshed("mds1", now)
    coord_imm = DomainSyncCoordinator(
        settings=settings_imm, api=api, cache=cache, lock_port=lock_port, domain_service=ds_imm, now_fn=lambda: now
    )

    assert await holder_lock.acquire("sync:mds1:DomLocked:objects", ttl_seconds=120.0, owner_id="worker-A") is True
    events_imm: list[SyncProgressEvent] = []
    async for ev in coord_imm.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=lambda _p, _e: asyncio.sleep(0, result=1),
        mgmt_name="mds1",
        domains=["DomLocked"],
        mode="smart",
    ):
        events_imm.append(ev)

    assert not any(isinstance(e, DomainSyncStartedEvent) for e in events_imm)
    assert not any(isinstance(e, DomainSyncFailedEvent) for e in events_imm)
    skip_evs = [e for e in events_imm if isinstance(e, DomainSyncSkippedEvent)]
    assert len(skip_evs) == 1
    assert "worker-A" in skip_evs[0].message
    assert skip_evs[0].details.get("reason") == "lock_held"
    assert skip_evs[0].details.get("holder_owner_id") == "worker-A"
    assert "holder_expires_at" in skip_evs[0].details
    assert skip_evs[0].details.get("requester_owner_id") is not None

    # 2. SCN-CACHE-025-3 (Case A): sync_lock_wait_timeout > 0 releases MDS permit (domain_sync_concurrency=1)
    #    so DomFree syncs immediately, and DomLocked coalesces cross-worker once worker-A commits fresh state!
    settings_wait = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        concurrent_limit=2,
        domain_sync_concurrency=1,
        cache_ttl=0,
        sync_lock_wait_timeout=1.5,
    )
    ds_wait = DomainService(settings=settings_wait, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: now)
    ds_wait.tracker.mark_refreshed("mds1", now)
    coord_wait = DomainSyncCoordinator(
        settings=settings_wait, api=api, cache=cache, lock_port=lock_port, domain_service=ds_wait, now_fn=lambda: now
    )

    dom_free_done = asyncio.Event()
    locked_hit_contention = asyncio.Event()
    handler_calls: list[str] = []

    orig_lock_method = lock_port.lock

    def _spying_lock(lock_key: str, **kw: Any) -> Any:
        cm = orig_lock_method(lock_key, **kw)
        if lock_key == "sync:mds1:DomLocked:objects":
            from contextlib import asynccontextmanager as _acm

            @_acm
            async def _wrapped() -> Any:
                try:
                    async with cm as owner:
                        yield owner
                except Exception:
                    locked_hit_contention.set()
                    raise

            return _wrapped()
        return cm

    lock_port.lock = _spying_lock  # type: ignore[method-assign]

    async def _handler_wait(probe: DomainProbeResult, _emit: Any) -> int:
        handler_calls.append(probe.domain.name)
        if probe.domain.name == "DomFree":
            dom_free_done.set()
        return 5

    async def _worker_a_finish_after_dom_free() -> None:
        # Wait until DomLocked has hit lock contention AND DomFree has executed on the released MDS permit!
        await asyncio.wait_for(locked_hit_contention.wait(), timeout=1.0)
        await asyncio.wait_for(dom_free_done.wait(), timeout=1.0)
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="DomLocked",
                scope="objects",
                item_type="host",
                last_published_at=pub_dt,
                last_session_uid="sess-locked-v1",
                synced_at=now,
                status="ok",
                object_count=10,
            )
        )
        await holder_lock.release("sync:mds1:DomLocked:objects", owner_id="worker-A")

    bg_a = asyncio.create_task(_worker_a_finish_after_dom_free())
    events_wait: list[SyncProgressEvent] = []
    try:
        async for ev in coord_wait.stream_ensure(
            scope="objects",
            item_types=["host"],
            handler=_handler_wait,
            mgmt_name="mds1",
            domains=["DomLocked", "DomFree"],
            mode="smart",
        ):
            events_wait.append(ev)
        await bg_a
    finally:
        lock_port.lock = orig_lock_method  # type: ignore[method-assign]

    assert handler_calls == ["DomFree"]  # DomLocked coalesced cross-worker without re-running handler!
    locked_skips = [e for e in events_wait if isinstance(e, DomainSyncSkippedEvent) and e.domain == "DomLocked"]
    assert len(locked_skips) == 1
    assert locked_skips[0].details.get("reason") == "coalesced_cross_worker"

    # 3. SCN-CACHE-025-3 (Case B): Lock clears in force mode -> worker-B re-acquires MDS permit & lock and syncs
    assert await holder_lock.acquire("sync:mds1:DomLocked:objects", ttl_seconds=120.0, owner_id="worker-A") is True

    async def _release_soon() -> None:
        await asyncio.sleep(0.08)
        await holder_lock.release("sync:mds1:DomLocked:objects", owner_id="worker-A")

    bg_rel = asyncio.create_task(_release_soon())
    force_calls: list[str] = []

    async def _force_handler(probe: DomainProbeResult, _emit: Any) -> int:
        force_calls.append(probe.domain.name)
        return 7

    force_out = await coord_wait.ensure(
        scope="objects",
        item_types=["host"],
        handler=_force_handler,
        mgmt_name="mds1",
        domains=["DomLocked"],
        mode="force",
    )
    await bg_rel
    assert force_calls == ["DomLocked"]
    assert force_out.refreshed_domains == ["mds1:DomLocked"]

    # 4. SCN-CACHE-025-3 (Case C): Timeout expires while lock remains held -> skips cleanly with holder diagnostics
    settings_short = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        concurrent_limit=2,
        domain_sync_concurrency=1,
        cache_ttl=0,
        sync_lock_wait_timeout=0.12,
    )
    ds_short = DomainService(settings=settings_short, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: now)
    ds_short.tracker.mark_refreshed("mds1", now)
    coord_short = DomainSyncCoordinator(
        settings=settings_short, api=api, cache=cache, lock_port=lock_port, domain_service=ds_short, now_fn=lambda: now
    )
    assert await holder_lock.acquire("sync:mds1:DomLocked:objects", ttl_seconds=120.0, owner_id="worker-A") is True
    timeout_evs: list[SyncProgressEvent] = []
    async for ev in coord_short.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=lambda _p, _e: asyncio.sleep(0, result=1),
        mgmt_name="mds1",
        domains=["DomLocked"],
        mode="force",
    ):
        timeout_evs.append(ev)
    t_skips = [e for e in timeout_evs if isinstance(e, DomainSyncSkippedEvent) and e.domain == "DomLocked"]
    assert len(t_skips) == 1
    assert t_skips[0].details.get("reason") == "lock_held"
    assert t_skips[0].details.get("holder_owner_id") == "worker-A"
    assert not any(isinstance(e, DomainSyncFailedEvent) for e in timeout_evs)

    # 5. SCN-CACHE-025-4: Re-entrant coordinator call skips immediately even when sync_lock_wait_timeout > 0
    inner_elapsed: list[float] = []

    async def _outer_handler(_probe: DomainProbeResult, _emit: Any) -> int:
        import time as _time

        t0 = _time.monotonic()
        inner_out = await coord_wait.ensure(
            scope="objects",
            item_types=["host"],
            handler=lambda _p, _e: asyncio.sleep(0, result=1),
            mgmt_name="mds1",
            domains=["DomLocked"],
            mode="force",
        )
        inner_elapsed.append(_time.monotonic() - t0)
        assert inner_out.skipped_domains == ["mds1:DomLocked"]
        return 1

    outer_out = await coord_wait.ensure(
        scope="assets",
        item_types=["*"],
        handler=_outer_handler,
        mgmt_name="mds1",
        domains=["DomFree"],
        mode="force",
    )
    assert outer_out.refreshed_domains == ["mds1:DomFree"]
    assert inner_elapsed and inner_elapsed[0] < 0.3  # Did NOT block for 1.5s sync_lock_wait_timeout!

    await holder_lock.release("sync:mds1:DomLocked:objects", owner_id="worker-A")
    await db.close()


@pytest.mark.spec("SCN-CACHE-025-2")
def test_format_lock_skip_details_normalizes_aware_holder_expires_at() -> None:
    """`_format_lock_skip_details` normalizes timezone-aware `holder_expires_at` to canonical UTC `Z` without `+00:00Z`."""
    from datetime import timedelta, timezone

    from arodonata.core.errors import LockAcquisitionError

    aware_exp = datetime(2026, 12, 1, 13, 30, 0, tzinfo=timezone(timedelta(hours=3)))
    exc = LockAcquisitionError(
        "lock held",
        lock_key="sync:mds1:DomA:objects",
        holder_owner_id="worker-A",
        holder_expires_at=aware_exp,
        requester_owner_id="worker-B",
    )
    details = DomainSyncCoordinator._format_lock_skip_details(exc, reason="lock_held", waited_seconds=0.5)
    assert details["holder_expires_at"] == "2026-12-01T10:30:00Z"
    assert "+00:00" not in details["holder_expires_at"]
    assert details["holder_owner_id"] == "worker-A"
    assert details["requester_owner_id"] == "worker-B"
    assert details["waited_seconds"] == 0.5


@pytest.mark.spec("SCN-CACHE-027-1")
@pytest.mark.asyncio
async def test_multi_mds_target_domain_resolution_detects_missing_domain_name_by_set(tmp_path: Path) -> None:
    """SCN-CACHE-027-1: Multi-MDS shared domain name ('Global') does not mask an uncached requested domain."""
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services.sync.probe import resolve_target_domains

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'multi_mds_probe.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["k1", "k2"],
        domain_list_ttl=3600,
    )
    now = datetime(2026, 12, 9, 10, 0, 0)
    await cache.upsert_domains(
        [
            DomainInfo(id="mds1:Global", mgmt_name="mds1", uid="g1", name="Global", is_global=True),
            DomainInfo(id="mds2:Global", mgmt_name="mds2", uid="g2", name="Global", is_global=True),
        ]
    )

    seen_modes: list[str] = []

    class _FakeTracker:
        def last_failed_at(self, _mgmt: str) -> datetime | None:
            return None

    class _FakeDomainService:
        _tracker = _FakeTracker()

        def resolve_mgmt_names(self, mgmt_name: str | None = None) -> list[str]:
            return [mgmt_name] if mgmt_name else ["mds1", "mds2"]

        async def get_domains(
            self,
            mgmt_name: str | None = None,
            *,
            include_global: bool = False,
            cache_mode: str = "smart",
        ) -> list[DomainInfo]:
            seen_modes.append(cache_mode)
            if cache_mode == "force":
                await cache.upsert_domains(
                    [
                        DomainInfo(id="mds2:Branch_New", mgmt_name="mds2", uid="b2", name="Branch_New"),
                    ]
                )
            return await cache.get_domains(mgmt_name, include_global=include_global)

    try:
        matched = await resolve_target_domains(
            cache=cache,
            domain_service=_FakeDomainService(),  # type: ignore[arg-type]
            settings=settings,
            mgmt_name=None,
            domains=["Global", "Branch_New"],
            include_global=True,
            mode="smart",
            now_fn=lambda: now,
        )
        assert seen_modes == ["smart", "force"]
        assert sorted(d.id for d in matched) == ["mds1:Global", "mds2:Branch_New", "mds2:Global"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-027-2")
@pytest.mark.asyncio
async def test_unlocked_probe_touch_never_regresses_concurrent_worker_sync_state(tmp_path: Path) -> None:
    """SCN-CACHE-027-2: Conditional touch_sync_state_verified preserves a newer concurrent worker's sync state."""
    from datetime import timedelta

    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.services.sync.probe import probe_domain_staleness

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", cache_ttl=60)

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'probe_race.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    t0 = datetime(2026, 12, 9, 9, 0, 0)
    t_probe = datetime(2026, 12, 9, 10, 0, 0)
    t_worker_b = t_probe + timedelta(seconds=5)

    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=t0,
            last_session_uid="sess-old",
            synced_at=t0,
            status="ok",
            object_count=10,
        )
    )

    class _RaceApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            # While Worker A's probe is in flight, Worker B finishes a locked sync for sess-new
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    scope="objects",
                    item_type="host",
                    last_published_at=t_worker_b,
                    last_session_uid="sess-new",
                    synced_at=t_worker_b,
                    status="ok",
                    object_count=25,
                )
            )
            return ApiCallResult(
                success=True,
                status_code=200,
                data={
                    "uid": "sess-old",
                    "publish-time": {"iso-8601": t0.isoformat() + "Z"},
                },
            )

    try:
        res = await probe_domain_staleness(
            api=_RaceApi(),  # type: ignore[arg-type]
            cache=cache,
            settings=settings,
            domain=DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d1", name="Corp"),
            scope="objects",
            item_types=["host"],
            mode="smart",
            cache_ttl=60.0,
            now_fn=lambda: t_probe,
            effective_invalidation_fn=lambda _m, _d: (None, 0),
            is_slice_invalidated_fn=lambda *_a, **_kw: False,
            record_slice_synced_fn=lambda *_a, **_kw: None,
        )
        assert res.fresh_types == ["host"]
        final_state = await cache.get_sync_state("mds1", "Corp", "objects", "host")
        assert final_state is not None
        assert final_state.last_session_uid == "sess-new"
        assert final_state.last_published_at == t_worker_b
        assert final_state.synced_at == t_worker_b
        assert final_state.object_count == 25
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-028-2")
async def test_verify_session_clean_fails_closed_even_on_unsupported_mock_text() -> None:
    """SCN-CACHE-028-2: verify_session_clean must fail closed on command_not_found / unknown command responses."""
    from arodonata.core.errors import DirtySessionError
    from arodonata.core.services.sync.probe import verify_session_clean

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    class _UnsupportedShowSessionApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            return ApiCallResult(
                success=False,
                status_code=400,
                error_code="command_not_found",
                error_message="Unknown command show-session (not implemented) sid=secret-probe-sid",
            )

    try:
        with pytest.raises(DirtySessionError, match="Failed to verify session cleanliness"):
            await verify_session_clean(
                api=_UnsupportedShowSessionApi(),  # type: ignore[arg-type]
                cache=cache,
                mgmt_name="mds1",
                domain_name="Corp",
            )
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-030-1")
async def test_collect_discovery_failures_reports_failed_system_state_even_with_cached_domains() -> None:
    """SCN-CACHE-030-1 (DA-007): Preserved cached domains never mask failed show-domains discovery."""
    from unittest.mock import MagicMock

    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.services.domain_service import DomainService
    from arodonata.core.services.sync.probe import collect_discovery_failures

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = MagicMock()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    domain_service = DomainService(settings=settings, api=api, cache=cache)
    try:
        dom = DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d1", name="Corp")
        await cache.upsert_domains([dom])
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name=SYSTEM_DOMAIN_KEY,
                scope="domains",
                item_type="*",
                status="failed",
                last_error="show-domains failed timeout",
            )
        )
        failed, events = await collect_discovery_failures(
            cache=cache,
            domain_service=domain_service,
            scope="objects",
            mgmt_name="mds1",
            domains=None,
            target_domains=[dom],
            mode="smart",
        )
        assert f"mds1:{SYSTEM_DOMAIN_KEY}" in failed
        assert len(events) == 1
        assert events[0].domain == SYSTEM_DOMAIN_KEY
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-030-1")
@pytest.mark.asyncio
async def test_synthesized_placeholders_never_mask_cold_discovery_failure() -> None:
    """SCN-CACHE-030-1 (DA-018): Live modes never fabricate placeholder domains and synthesized rows never silence a failed discovery."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = CoordinatorFakeApi()

    async def _failing_domains(mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any) -> Any:
        if command == "show-domains":
            return ApiCallResult(success=False, status_code=503, error_message="mds busy")
        return await CoordinatorFakeApi.api_call(api, mgmt_name, command, payload, **kw)

    api.api_call = _failing_domains  # type: ignore[method-assign]
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    ds = DomainService(settings=settings, api=api, cache=cache)
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)
    try:
        # 1. Smart mode on a cold cache with failing discovery resolves NO domains (no placeholders).
        targets = await coord.resolve_target_domains(mgmt_name="mds1", domains=["Corp"], mode="smart")
        assert targets == []
        st = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
        assert st is not None and st.status == "failed"

        failed, events = await coord.collect_discovery_failures(
            scope="objects",
            mgmt_name="mds1",
            domains=["Corp"],
            target_domains=targets,
            mode="smart",
        )
        assert f"mds1:{SYSTEM_DOMAIN_KEY}" in failed
        assert len(events) == 1 and events[0].domain == SYSTEM_DOMAIN_KEY

        # 2. Cache mode still synthesizes read-only placeholders and reports no failure.
        targets_cache = await coord.resolve_target_domains(mgmt_name="mds1", domains=["Corp"], mode="cache")
        assert [d.name for d in targets_cache] == ["Corp"]
        assert targets_cache[0].uid == "domain:mds1:Corp"
        failed_cache, events_cache = await coord.collect_discovery_failures(
            scope="objects",
            mgmt_name="mds1",
            domains=["Corp"],
            target_domains=targets_cache,
            mode="cache",
        )
        assert failed_cache == {} and events_cache == []

        # 3. A synthesized placeholder never counts as a resolved explicit domain in live modes
        #    (pre-fix `matched_dom_names` swallowed the System Data failure here).
        failed_synth, events_synth = await coord.collect_discovery_failures(
            scope="objects",
            mgmt_name="mds1",
            domains=["Corp"],
            target_domains=[DomainInfo(mgmt_name="mds1", uid="domain:mds1:Corp", name="Corp")],
            mode="smart",
        )
        assert f"mds1:{SYSTEM_DOMAIN_KEY}" in failed_synth
        assert len(events_synth) == 1

        # 4. A genuinely resolved explicit domain still silences the failure check.
        failed_ok, events_ok = await coord.collect_discovery_failures(
            scope="objects",
            mgmt_name="mds1",
            domains=["Corp"],
            target_domains=[DomainInfo(mgmt_name="mds1", uid="real-uid", name="Corp")],
            mode="smart",
        )
        assert failed_ok == {} and events_ok == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-024-4")
@pytest.mark.asyncio
async def test_delayed_failure_recording_never_regresses_newer_cross_worker_ok_state() -> None:
    """SCN-CACHE-024-4 (DA-008): in-lock guarded recording and lock-reacquired post-release writes preserve Worker B's newer ok slice."""
    from datetime import timedelta

    from arodonata.core.models.common import utc_now

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db, default_owner_id="worker-A")
    other_worker_lock = SqlLockAdapter(db, default_owner_id="worker-B")
    api = CoordinatorFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    dom_guard = DomainInfo(mgmt_name="mds1", uid="d2", name="DomGuard", active_ip="10.1.0.2", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom, dom_guard])
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)

    # Phase 1: Worker B commits a newer `ok` slice inside Worker A's locked handler; A's in-lock failure
    # recording must skip the regression and keep B's successful state while still reporting the failure.
    async def _handler_with_late_ok(_probe: DomainProbeResult, _emit: Any) -> int:
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                synced_at=utc_now(),
                status="ok",
                object_count=7,
                last_error=None,
            )
        )
        raise RuntimeError("boom after a concurrent worker committed ok")

    events: list[SyncProgressEvent] = []
    async for ev in coord.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=_handler_with_late_ok,
        mgmt_name="mds1",
        domains=["Corp"],
        mode="force",
    ):
        events.append(ev)
    st_ok = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert st_ok is not None and st_ok.status == "ok" and st_ok.object_count == 7 and st_ok.last_error is None
    failed_events = [e for e in events if isinstance(e, DomainSyncFailedEvent)]
    assert len(failed_events) == 1  # recorded once, inside the lock; outer path skipped via the flag
    completed = next(e for e in events if e.event_type == "sync_completed")
    assert "mds1:Corp" in completed.details["failed_domains"]

    # Phase 2: single-worker failure with no newer `ok` row still records `status="failed"` exactly as before.
    async def _failing_handler(_probe: DomainProbeResult, _emit: Any) -> int:
        raise RuntimeError("solo failure")

    events_solo: list[SyncProgressEvent] = []
    async for ev in coord.stream_ensure(
        scope="objects",
        item_types=["host"],
        handler=_failing_handler,
        mgmt_name="mds1",
        domains=["DomGuard"],
        mode="force",
    ):
        events_solo.append(ev)
    st_failed = await cache.get_sync_state("mds1", "DomGuard", "objects", "host")
    assert st_failed is not None and st_failed.status == "failed" and "solo failure" in (st_failed.last_error or "")
    assert len([e for e in events_solo if isinstance(e, DomainSyncFailedEvent)]) == 1

    # Phase 3: a post-release guarded write while another worker HOLDS the slice lock skips persistence
    # entirely (the competing worker owns the outcome), keeping failed bookkeeping and the event.
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="DomGuard",
            scope="services",
            item_type="tcp",
            synced_at=utc_now(),
            status="ok",
            object_count=3,
        )
    )
    held = await other_worker_lock.acquire("sync:mds1:DomGuard:services", ttl_seconds=120.0, owner_id="worker-B")
    assert held is True
    late_events: list[SyncProgressEvent] = []

    async def _emit(ev: SyncProgressEvent) -> None:
        late_events.append(ev)

    late_failed: dict[str, str] = {}
    await coord._record_domain_failure(
        dom=dom_guard,
        scope="services",
        failed_types=["tcp"],
        exc=RuntimeError("late lock-lost failure"),
        state_lock=asyncio.Lock(),
        failed_domains=late_failed,
        emit=_emit,
        failure_run_started_at=utc_now() - timedelta(minutes=5),
        distributed_lock_key="sync:mds1:DomGuard:services",
    )
    st_guard = await cache.get_sync_state("mds1", "DomGuard", "services", "tcp")
    assert st_guard is not None and st_guard.status == "ok"  # contention skipped the regression entirely
    assert "mds1:DomGuard" in late_failed
    assert len([e for e in late_events if isinstance(e, DomainSyncFailedEvent)]) == 1
    await other_worker_lock.release("sync:mds1:DomGuard:services", owner_id="worker-B")

    # Phase 4: same post-release call while the key is free applies the timestamp guard and preserves
    # the newer `ok` row via the `synced_at >= failure_run_started_at` comparison.
    await coord._record_domain_failure(
        dom=dom_guard,
        scope="services",
        failed_types=["tcp"],
        exc=RuntimeError("late post-release failure"),
        state_lock=asyncio.Lock(),
        failed_domains=late_failed,
        emit=_emit,
        failure_run_started_at=utc_now() - timedelta(minutes=5),
        distributed_lock_key="sync:mds1:DomGuard:services",
    )
    st_guard2 = await cache.get_sync_state("mds1", "DomGuard", "services", "tcp")
    assert st_guard2 is not None and st_guard2.status == "ok" and st_guard2.object_count == 3
    await db.close()


@pytest.mark.spec("SCN-CACHE-024-4")
@pytest.mark.asyncio
async def test_server_identity_error_propagates_without_failure_recording() -> None:
    """ADR-011: a handler `ServerIdentityError` propagates out of the sync entry point without persisting `status="failed"` or emitting `DomainSyncFailedEvent`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db, default_owner_id="worker-A")
    api = CoordinatorFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="DomIdent", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")
    await cache.upsert_domains([dom])
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)

    async def _identity_failing_handler(_probe: DomainProbeResult, _emit: Any) -> int:
        raise ServerIdentityError("certificate fingerprint mismatch sid=never-log-this")

    events: list[SyncProgressEvent] = []
    with pytest.raises(ServerIdentityError, match="certificate fingerprint mismatch"):
        async for ev in coord.stream_ensure(
            scope="objects",
            item_types=["host"],
            handler=_identity_failing_handler,
            mgmt_name="mds1",
            domains=["DomIdent"],
            mode="force",
        ):
            events.append(ev)

    # No `status="failed"` slice was persisted and no DomainSyncFailedEvent was emitted: the identity
    # failure propagates immediately, before any in-lock or post-release failure recording runs.
    assert not any(isinstance(e, DomainSyncFailedEvent) for e in events)
    st = await cache.get_sync_state("mds1", "DomIdent", "objects", "host")
    assert st is None
    await db.close()
