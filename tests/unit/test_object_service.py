"""Unit tests for `ObjectService`."""

from __future__ import annotations

from collections.abc import Awaitable
from datetime import datetime
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext, SessionOverlay, WriteSession, write_session_context
from arodonata.core.models.common import DEFAULT_OBJECT_TYPES, ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.services import (
    DomainService,
    DomainSyncCoordinator,
    ObjectService,
)


class ObjectFakeApi:
    """In-memory `ApiPort` double for `ObjectService` tests."""

    def __init__(self) -> None:
        self.published_session: dict[str, Any] = {
            "uid": "sess-1",
            "publish-time": {"iso-8601": "2026-10-23T12:00:00Z"},
        }
        self.query_data: dict[str, list[dict[str, Any]]] = {
            "show-hosts": [
                {"uid": "h1", "name": "web-01", "type": "host", "ipv4-address": "10.1.1.10"},
                {"uid": "h2", "name": "db-01", "type": "host", "ipv4-address": "10.1.1.20"},
            ],
            "show-networks": [
                {"uid": "n1", "name": "net-corp", "type": "network", "subnet4": "10.1.1.0", "mask-length4": 24},
            ],
            "show-address-ranges": [
                {
                    "uid": "r1",
                    "name": "range-dhcp",
                    "type": "address-range",
                    "ipv4-address-first": "10.1.1.100",
                    "ipv4-address-last": "10.1.1.200",
                }
            ],
            "show-groups": [
                {"uid": "g1", "name": "grp-servers", "type": "group", "members": ["h1", "h2"]},
            ],
            "show-dns-domains": [
                {"uid": "d1", "name": ".corp.example.com", "type": "dns-domain", "is-sub-domain": True},
            ],
        }
        self.changes_response: ApiCallResult | None = None
        self.objects_by_uid: dict[str, dict[str, Any]] = {}
        self.query_calls: list[str] = []
        self.call_commands: list[str] = []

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
        self.call_commands.append(command)
        if command == "show-last-published-session":
            return ApiCallResult(success=True, data=self.published_session)
        if command == "show-session":
            return ApiCallResult(success=True, data={"locks": 0, "changes": 0, "number-of-published-changes": 0})
        if command == "show-changes" and self.changes_response is not None:
            return self.changes_response
        if command == "show-object" and payload:
            uid = str(payload.get("uid") or "")
            if uid in self.objects_by_uid:
                return ApiCallResult(success=True, data={"object": self.objects_by_uid[uid]})
            return ApiCallResult(success=False, status_code=404, error_message="not found")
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
        self.query_calls.append(command)
        items = self.query_data.get(command, [])
        return ApiQueryResult(success=True, objects=items, total=len(items))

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


@pytest.mark.asyncio
async def test_object_service_default_types_and_type_scoped_replacement() -> None:
    """`ObjectService` syncs the 5 default types and replaces only requested `types` without wiping other cached types."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    # 1. Default refresh syncs ("host", "network", "address-range", "group", "dns-domain")
    outcome = await obj_service.refresh_objects(mgmt_name="mds1", mode="smart")
    assert outcome.refreshed_domains == ["mds1:Corp"]
    assert outcome.total_items == 6

    all_cached = await cache.get_objects("mds1", "Corp")
    assert len(all_cached) == 6
    for t in DEFAULT_OBJECT_TYPES:
        st = await cache.get_sync_state("mds1", "Corp", "objects", t)
        assert st is not None
        assert st.status == "ok"
        assert st.last_session_uid == "sess-1"

    # 2. Type-scoped replacement: refresh only types=["wildcard"] without wiping hosts/networks
    api.query_data["show-wildcards"] = [
        {
            "uid": "w1",
            "name": "wild-printer",
            "type": "wildcard",
            "ipv4-address": "10.1.0.5",
            "ipv4-mask-wildcard": "0.0.255.0",
        }
    ]
    await obj_service.refresh_objects(mgmt_name="mds1", types=["wildcard"], mode="force")

    hosts_still_there = await cache.get_objects("mds1", "Corp", types=["host"])
    assert len(hosts_still_there) == 2
    wildcards = await cache.get_objects("mds1", "Corp", types=["wildcard"])
    assert len(wildcards) == 1
    assert wildcards[0].name == "wild-printer"

    # 3. On-demand refresh and query of application-site objects
    api.query_data["show-application-sites"] = [
        {
            "uid": "site-1",
            "name": "Site_baidu.com",
            "type": "application-site",
            "primary-category": "Custom_Application_Site",
            "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
            "urls-defined-as-regular-expression": True,
            "description": "Baidu custom site",
        }
    ]
    await obj_service.refresh_objects(mgmt_name="mds1", types=["application-site"], mode="force")
    assert "show-application-sites" in api.query_calls

    site_state = await cache.get_sync_state("mds1", "Corp", "objects", "application-site")
    assert site_state is not None
    assert site_state.status == "ok"
    assert site_state.object_count == 1

    sites = await obj_service.get_objects("mds1", "Corp", types=["application-site"], cache_mode="cache")
    assert len(sites) == 1
    assert sites[0].name == "Site_baidu.com"
    assert sites[0].primary_category == "Custom_Application_Site"
    assert sites[0].url_list == [r"\/baidu\.com", r"\.baidu\.com"]
    assert sites[0].urls_defined_as_regular_expression is True
    assert sites[0].description == "Baidu custom site"

    await db.close()


@pytest.mark.asyncio
async def test_object_service_smart_fast_incremental_diff_and_fallback() -> None:
    """`mode='smart-fast'` applies `show-changes` diff (upserts & deletes) and falls back to full reload when `> max_incremental_changes`."""
    t1 = datetime(2026, 10, 23, 12, 0, 0)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=0,
        max_incremental_changes=2,
    )
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    # Seed initial state at sess-1
    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="h1", name="web-01", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.1.1.10"
            ),
            CPObject(
                uid="h2", name="db-01", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.1.1.20"
            ),
        ],
        types=["host"],
    )
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=t1,
            last_session_uid="sess-1",
            synced_at=t1,
            status="ok",
            object_count=2,
        )
    )

    # Advance server published session to sess-2 with 2 changes (<= max_incremental_changes=2):
    # - h1 deleted
    # - h3 added
    api.published_session = {
        "uid": "sess-2",
        "publish-time": {"iso-8601": "2026-10-23T12:05:00Z"},
    }
    api.changes_response = ApiCallResult(
        success=True,
        data={
            "tasks": [
                {
                    "task-details": [
                        {
                            "changes": [
                                {
                                    "operations": {
                                        "added-objects": [{"uid": "h3", "type": "host", "name": "app-01"}],
                                        "modified-objects": [],
                                        "deleted-objects": [{"uid": "h1", "type": "host", "name": "web-01"}],
                                    }
                                }
                            ]
                        }
                    ]
                }
            ]
        },
    )
    api.objects_by_uid["h3"] = {
        "uid": "h3",
        "name": "app-01",
        "type": "host",
        "ipv4-address": "10.1.1.30",
    }

    api.query_calls.clear()
    events = [
        ev
        async for ev in obj_service.stream_refresh_objects(
            mgmt_name="mds1",
            types=["host"],
            mode="smart-fast",
        )
    ]
    assert any("incremental" in ev.message.lower() for ev in events)
    # Full show-hosts query was NOT called!
    assert "show-hosts" not in api.query_calls

    cached_hosts = await cache.get_objects("mds1", "Corp", types=["host"])
    assert {h.uid for h in cached_hosts} == {"h2", "h3"}

    # Now advance to sess-3 with 3 changes (> max_incremental_changes=2) -> must fall back to full reload!
    api.published_session = {
        "uid": "sess-3",
        "publish-time": {"iso-8601": "2026-10-23T12:10:00Z"},
    }
    api.changes_response = ApiCallResult(
        success=True,
        data={
            "changes": [
                {
                    "operations": {
                        "added-objects": [
                            {"uid": "h4", "type": "host"},
                            {"uid": "h5", "type": "host"},
                            {"uid": "h6", "type": "host"},
                        ]
                    }
                }
            ]
        },
    )
    api.query_data["show-hosts"] = [{"uid": "h10", "name": "reloaded-host", "type": "host", "ipv4-address": "10.9.9.9"}]

    await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="smart-fast")
    assert "show-hosts" in api.query_calls
    reloaded = await cache.get_objects("mds1", "Corp", types=["host"])
    assert [h.uid for h in reloaded] == ["h10"]

    # Verify WriteSession overlay on get_objects / get_object_by_uid
    overlay = SessionOverlay("mds1", "Corp")
    overlay.record_object_upsert(
        CPObject(uid="h-uncommitted", name="stage-host", type="host", mgmt_name="mds1", domain_name="Corp")
    )
    overlay.record_object_delete(uid="h10")
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-write", server_ip="10.1.0.1", overlay=overlay)
    with write_session_context(ws):
        visible = await obj_service.get_objects("mds1", "Corp", types=["host"], cache_mode="cache")
        assert [h.uid for h in visible] == ["h-uncommitted"]
        assert await obj_service.get_object_by_uid("mds1", "Corp", "h10", cache_mode="cache") is None
        overlaid_obj = await obj_service.get_object_by_uid("mds1", "Corp", "h-uncommitted", cache_mode="cache")
        assert overlaid_obj is not None and overlaid_obj.name == "stage-host"

    await db.close()


@pytest.mark.asyncio
async def test_object_service_from_date_utc_z_suffix_and_never_published_domain() -> None:
    """Adversarial test for W18, I4, I5:
    - When last_session_uid is None, show-changes uses from-date formatted with explicit UTC 'Z' suffix.
    - When a domain has never been published (remote_published_at is None), last_published_at remains None.
    """
    t1 = datetime(2026, 10, 23, 12, 30, 45)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()

    captured_from_date: list[str] = []
    orig_api_call = api.api_call

    async def intercept_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-changes" and payload and "from-date" in payload:
            captured_from_date.append(str(payload["from-date"]))
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = intercept_api_call  # type: ignore[method-assign]

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    # Seed baseline state with last_session_uid=None and last_published_at=t1
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=t1,
            last_session_uid=None,
            synced_at=t1,
            status="ok",
            object_count=2,
        )
    )
    api.published_session = {"uid": "sess-2", "publish-time": {"iso-8601": "2026-10-23T13:00:00Z"}}
    api.changes_response = ApiCallResult(success=True, data={"changes": [{"operations": {}}]})

    await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="smart-fast")
    assert captured_from_date == ["2026-10-23T12:30:45Z"]

    # I5: Never-published domain (show-last-published-session returns empty {}) -> last_published_at stays None
    api.published_session = {}
    await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="force")
    st_never_pub = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert st_never_pub is not None
    assert st_never_pub.last_published_at is None
    assert st_never_pub.synced_at is not None

    # Verify full reload does not clear/mutate a memoized ApiQueryResult returned across calls
    memoized_hosts = ApiQueryResult(
        success=True,
        objects=[
            {"uid": "h-memo-1", "name": "memo-host-1", "type": "host", "ipv4-address": "10.99.0.1"},
            {"uid": "h-memo-2", "name": "memo-host-2", "type": "host", "ipv4-address": "10.99.0.2"},
        ],
        total=2,
    )

    async def memoized_api_query(
        mgmt_name: str,
        command: str,
        **kwargs: Any,
    ) -> ApiQueryResult:
        _ = (mgmt_name, command, kwargs)
        return memoized_hosts

    api.api_query = memoized_api_query  # type: ignore[method-assign]
    await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="force")
    await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="force")
    assert len(memoized_hosts.objects) == 2
    cached_memo = await obj_service.get_objects("mds1", "Corp", types=["host"], cache_mode="cache")
    assert {h.uid for h in cached_memo} == {"h-memo-1", "h-memo-2"}

    await db.close()


@pytest.mark.spec("SCN-CACHE-005-2")
@pytest.mark.asyncio
async def test_object_service_smart_fast_atomic_hydration_preserves_cache_on_show_object_error() -> None:
    """SCN-CACHE-005-2 (DA-004): smart-fast hydrates all show-object calls before DB writes so errors leave zero partial deletions."""
    t1 = datetime(2026, 10, 23, 12, 0, 0)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )
    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="h1", name="host-1", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.1"
            ),
            CPObject(
                uid="h2", name="host-2", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.2"
            ),
        ],
        types=["host"],
        sync_states=[
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                last_published_at=t1,
                last_session_uid="sess-1",
                synced_at=t1,
                status="ok",
                object_count=2,
            )
        ],
    )

    api.published_session = {"uid": "sess-2", "publish-time": {"iso-8601": "2026-10-23T12:10:00Z"}}
    api.changes_response = ApiCallResult(
        success=True,
        data={
            "changes": [
                {
                    "operations": {
                        "added-objects": [{"uid": "h3", "type": "host"}],
                        "deleted-objects": [{"uid": "h1", "type": "host"}],
                    }
                }
            ]
        },
    )
    # Fail show-object for h3 AND fail full reload fallback so DB state after failure is observable!
    orig_api_call = api.api_call

    async def failing_show_object(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-object":
            return ApiCallResult(success=False, error_message="transient show-object error")
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    async def failing_api_query(*_args: Any, **_kwargs: Any) -> ApiQueryResult:
        return ApiQueryResult(success=False, error_message="fallback reload unavailable")

    api.api_call = failing_show_object  # type: ignore[method-assign]
    api.api_query = failing_api_query  # type: ignore[method-assign]

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)

    outcome = await obj_service.refresh_objects(mgmt_name="mds1", types=["host"], mode="smart-fast")
    assert "mds1:Corp" in outcome.failed_domains

    # Both h1 (marked deleted in diff) and h2 MUST still be intact in DB, and sync_state baseline unchanged!
    cached_after = await cache.get_objects("mds1", "Corp", types=["host"])
    assert {o.uid for o in cached_after} == {"h1", "h2"}
    st_after = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert st_after is not None and st_after.last_session_uid == "sess-1"

    await db.close()


async def test_object_service_single_overlay_isolation_and_empty_types_short_circuit() -> None:
    """DA-007/DA-018: `get_object_by_uid` never returns unrelated overlay items; `types=[]` skips refresh."""
    from arodonata.core.context import WriteSession, write_session_context
    from arodonata.core.models.objects import CPObject

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache)
    coord = DomainSyncCoordinator(
        settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=domain_service
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)

    # DA-018: types=[] returns [] with zero API calls
    assert await obj_service.get_objects("mds1", "Corp", types=[], cache_mode="force") == []
    assert len(api.query_calls) == 0

    existing = CPObject(
        id="mds1:Corp:uid-1",
        object_id="mds1:Corp:uid-1",
        uid="uid-1",
        name="H1",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
    )
    other = CPObject(
        id="mds1:Corp:uid-other",
        object_id="mds1:Corp:uid-other",
        uid="uid-other",
        name="OtherHost",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
    )
    await cache.replace_domain_objects("mds1", "Corp", [existing], types=["host"])

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s1", server_ip="10.0.0.1")
    ws.overlay.record_object_upsert(other)
    with write_session_context(ws):
        got = await obj_service.get_object_by_uid("mds1", "Corp", "uid-1", cache_mode="cache")
        assert got is not None and got.uid == "uid-1"

        ws.overlay.record_object_delete(uid="uid-1")
        deleted_res = await obj_service.get_object_by_uid("mds1", "Corp", "uid-1", cache_mode="cache")
        assert deleted_res is None

    await db.close()


@pytest.mark.spec("SCN-CACHE-030-2")
async def test_inventory_sql_pushdown_and_post_overlay_limit_truncation() -> None:
    """SCN-CACHE-030-2 (DA-021): exclude_global/roles/platforms push to SQL and limit applies after WriteSession overlay."""
    from arodonata.core.context import WriteSession, write_session_context
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.objects import CPObject
    from arodonata.core.models.services import CPService
    from arodonata.core.services.asset_service import AssetRefreshService
    from arodonata.core.services.service_cache import ServiceCacheService

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = ObjectFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache)
    coord = DomainSyncCoordinator(
        settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=domain_service
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_service = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    asset_service = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
    try:
        # 1. Global + DomA items with limit=2 and include_global=False must return 2 DomA items (SQL exclude_global)
        g_objs = [
            CPObject(
                id=f"mds1:Global:ug{i}",
                object_id=f"mds1:Global:ag{i}",
                uid=f"ug{i}",
                name=f"AGlobal{i}",
                type="host",
                mgmt_name="mds1",
                domain_name="Global",
            )
            for i in range(2)
        ]
        d_objs = [
            CPObject(
                id=f"mds1:DomA:ud{i}",
                object_id=f"mds1:DomA:hd{i}",
                uid=f"ud{i}",
                name=f"HostD{i}",
                type="host",
                mgmt_name="mds1",
                domain_name="DomA",
            )
            for i in range(3)
        ]
        await cache.replace_domain_objects("mds1", "Global", g_objs, types=["host"])
        await cache.replace_domain_objects("mds1", "DomA", d_objs, types=["host"])

        got_objs = await obj_service.get_objects("mds1", include_global=False, cache_mode="cache", limit=2)
        assert len(got_objs) == 2
        assert all(o.domain_name == "DomA" for o in got_objs)

        # WriteSession overlay delete + upsert still produces full `limit=2` non-Global items
        ws = WriteSession(mgmt_name="mds1", domain_name="DomA", sid="ws-lim", server_ip="10.0.0.1")
        ws.overlay.record_object_delete(uid="ud0")
        ws.overlay.record_object_delete(uid="ud1")
        ws.overlay.record_object_upsert(
            CPObject(
                id="mds1:DomA:unew",
                object_id="mds1:DomA:hnew",
                uid="unew",
                name="HostNew",
                type="host",
                mgmt_name="mds1",
                domain_name="DomA",
            )
        )
        with write_session_context(ws):
            overlaid_objs = await obj_service.get_objects("mds1", "DomA", cache_mode="cache", limit=2)
            assert len(overlaid_objs) == 2
            assert {o.uid for o in overlaid_objs} == {"ud2", "unew"}

        # 2. Same SQL pushdown + overlay deferral for services
        g_svcs = [
            CPService(
                id=f"mds1:Global:sg{i}",
                service_id=f"mds1:Global:sg{i}",
                uid=f"sg{i}",
                name=f"ASvcG{i}",
                type="service-tcp",
                port="80",
                mgmt_name="mds1",
                domain_name="Global",
            )
            for i in range(2)
        ]
        d_svcs = [
            CPService(
                id=f"mds1:DomA:sd{i}",
                service_id=f"mds1:DomA:sd{i}",
                uid=f"sd{i}",
                name=f"SvcD{i}",
                type="service-tcp",
                port="443",
                mgmt_name="mds1",
                domain_name="DomA",
            )
            for i in range(2)
        ]
        await cache.replace_domain_services("mds1", "Global", g_svcs, types=["service-tcp"])
        await cache.replace_domain_services("mds1", "DomA", d_svcs, types=["service-tcp"])
        got_svcs = await svc_service.get_services("mds1", include_global=False, cache_mode="cache", limit=2)
        assert len(got_svcs) == 2
        assert all(s.domain_name == "DomA" for s in got_svcs)

        # 3. Asset roles/platforms/exclude_global push down before limit
        await cache.replace_domain_assets(
            "mds1",
            "Global",
            [Asset.from_cp_dict("mds1", "Global", {"uid": "a-g", "name": "AGlobMds", "type": "mds"})],
        )
        await cache.replace_domain_assets(
            "mds1",
            "DomA",
            [
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "a-gw1", "name": "BGw1", "type": "simple-gateway", "os-name": "Gaia"}
                ),
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "a-srv1", "name": "ASrv1", "type": "CpmiHostCkp", "os-name": "Linux"}
                ),
            ],
        )
        filtered_assets = await asset_service.get_assets(
            "mds1", roles=["gateway"], platforms=["gaia"], include_global=False, cache_mode="cache", limit=1
        )
        assert [a.uid for a in filtered_assets] == ["a-gw1"]
    finally:
        await db.close()
