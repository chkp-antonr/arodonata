"""Unit tests for `SearchService` (`search_objects`, `describe_objects`, `query_objects`, `get_cache_status`)."""

from __future__ import annotations

from collections.abc import Awaitable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext, SessionOverlay, WriteSession, write_session_context
from arodonata.core.errors import AmbiguousObjectError, ValidationError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.services import (
    DomainService,
    DomainSyncCoordinator,
    ObjectService,
    SearchService,
    ServiceCacheService,
    classify_search_term,
)


class SearchFakeApi:
    """No-op `ApiPort` double for cache-backed search tests."""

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


def test_classify_search_term_variants() -> None:
    """`classify_search_term` distinguishes IPv4, CIDR, range, wildcard, UID, and object name."""
    assert classify_search_term("10.1.10.50").kind == "ipv4"
    assert classify_search_term("10.1.0.0/16").kind == "cidr"
    assert classify_search_term("10.1.10.10-10.1.10.99").kind == "range"
    assert classify_search_term("web-prod-*").kind == "wildcard"
    assert classify_search_term("550e8400-e29b-41d4-a716-446655440000").kind == "uid"
    assert classify_search_term("corp-db-primary").kind == "name"


@pytest.mark.spec("SCN-CACHE-002-3", "SCN-CACHE-013-1")
@pytest.mark.asyncio
async def test_search_objects_ip_containment_and_recursive_group_membership_and_overlay() -> None:
    """`search_objects` resolves direct matches (host, containing network, containing range) and recursive parent groups up to `max_depth`, reflecting active `WriteSession` overlays."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    svc_service = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    search_service = SearchService(cache=cache, object_service=obj_service, service_cache=svc_service)

    host_uid = "550e8400-e29b-41d4-a716-446655440001"
    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid=host_uid,
                name="srv-app-50",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.1.10.50",
            ),
            CPObject(
                uid="net-1",
                name="net-10-1-10",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.1.10.0",
                mask_length4=24,
            ),
            CPObject(
                uid="rng-1",
                name="rng-pool",
                type="address-range",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address_first="10.1.10.40",
                ipv4_address_last="10.1.10.60",
            ),
            CPObject(
                uid="grp-tier1",
                name="G_App_Servers",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=[host_uid],
            ),
            CPObject(
                uid="grp-tier2",
                name="G_All_Prod",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=["grp-tier1"],
            ),
            CPObject(
                uid="grp-tier3",
                name="G_Enterprise",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=["grp-tier2"],
            ),
        ],
        types=["host", "network", "address-range", "group"],
    )

    # 1. Search by IP "10.1.10.50" with max_depth=2
    res = await search_service.search_objects("10.1.10.50", mgmt_name="mds1", max_depth=2, cache_mode="cache")
    matched_uids = {m.uid for m in res.matches}
    assert matched_uids == {host_uid, "net-1", "rng-1"}

    # Check group hierarchy for host_uid up to depth 2 (G_App_Servers at depth=1, G_All_Prod at depth=2; G_Enterprise at depth=3 excluded)
    host_groups = res.memberships.get(host_uid, [])
    assert [(g.name, g.depth) for g in host_groups] == [("G_App_Servers", 1), ("G_All_Prod", 2)]
    assert host_groups[0].id == "mds1:Corp:grp-tier1"
    assert host_groups[0].object_id == "mds1:Corp:G_App_Servers"
    assert host_groups[0].parent_uids == ["grp-tier2"]
    assert host_groups[0].parent_object_ids == ["mds1:Corp:G_All_Prod"]
    assert host_groups[1].id == "mds1:Corp:grp-tier2"
    assert host_groups[1].object_id == "mds1:Corp:G_All_Prod"
    assert host_groups[1].parent_uids == ["grp-tier3"]
    assert host_groups[1].parent_object_ids == ["mds1:Corp:G_Enterprise"]

    # Search by composite object_id and wildcard composite object_id
    res_obj_id = await search_service.search_objects(
        "mds1:Corp:srv-app-50", mgmt_name="mds1", exact_match=True, cache_mode="cache"
    )
    assert [m.uid for m in res_obj_id.matches] == [host_uid]

    res_obj_wild = await search_service.search_objects(
        "mds1:Corp:srv-app-*", mgmt_name="mds1", exact_match=True, cache_mode="cache"
    )
    assert [m.uid for m in res_obj_wild.matches] == [host_uid]

    # 2. Search with WriteSession overlay adding a new host and a group containing it
    overlay = SessionOverlay("mds1", "Corp")
    overlay.record_object_upsert(
        CPObject(
            uid="h-overlay",
            name="srv-staged-99",
            type="host",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.1.10.99",
        )
    )
    overlay.record_object_upsert(
        CPObject(
            uid="grp-tier1",
            name="G_App_Servers",
            type="group",
            mgmt_name="mds1",
            domain_name="Corp",
            members=[host_uid, "h-overlay"],
        )
    )
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-write", server_ip="10.1.0.1", overlay=overlay)
    with write_session_context(ws):
        res_overlay = await search_service.search_objects(
            "srv-staged-*", mgmt_name="mds1", max_depth=2, cache_mode="cache"
        )
        assert [m.uid for m in res_overlay.matches] == ["h-overlay"]
        assert [g.name for g in res_overlay.memberships["h-overlay"]] == ["G_App_Servers", "G_All_Prod"]

    # 3. Verify get_group_members recursive expansion on network groups, service-groups, and cluster/VSX assets
    members = await search_service.get_group_members("mds1", "Corp", "G_Enterprise", recursive=True, cache_mode="cache")
    assert {m.name for m in members} == {"G_All_Prod", "G_App_Servers", "srv-app-50"}

    await cache.replace_domain_services(
        "mds1",
        "Corp",
        [
            CPService(
                uid="svc-http",
                name="http",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="80",
                protocol="tcp",
            ),
            CPService(
                uid="svc-https",
                name="https",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="tcp",
            ),
            CPService(
                uid="svc-grp-web",
                name="SG_Web",
                type="service-group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=["svc-http", "svc-https"],
            ),
        ],
        types=["service-tcp", "service-group"],
    )
    svc_members = await search_service.get_group_members("mds1", "Corp", "SG_Web", recursive=True, cache_mode="cache")
    assert {m.name for m in svc_members} == {"http", "https"}

    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                uid="cl-1",
                name="corp-cluster",
                type="simple-cluster",
                mgmt_name="mds1",
                domain_name="Corp",
                member_uids=["cm-1", "cm-2"],
            ),
            Asset(
                uid="cm-1",
                name="corp-cluster-m1",
                type="cluster-member",
                mgmt_name="mds1",
                domain_name="Corp",
                parent_uid="cl-1",
                parent_name="corp-cluster",
            ),
            Asset(
                uid="cm-2",
                name="corp-cluster-m2",
                type="cluster-member",
                mgmt_name="mds1",
                domain_name="Corp",
                parent_uid="cl-1",
                parent_name="corp-cluster",
            ),
        ],
    )
    cluster_members = await search_service.get_group_members(
        "mds1", "Corp", "corp-cluster", recursive=True, cache_mode="cache"
    )
    assert [m.name for m in cluster_members] == ["corp-cluster-m1", "corp-cluster-m2"]

    # Also test get_group_members by composite object_id, service_id, and asset_id
    members_by_obj_id = await search_service.get_group_members(
        "mds1", "Corp", "mds1:Corp:G_Enterprise", recursive=True, cache_mode="cache"
    )
    assert {m.name for m in members_by_obj_id} == {"G_All_Prod", "G_App_Servers", "srv-app-50"}

    svc_members_by_id = await search_service.get_group_members(
        "mds1", "Corp", "mds1:Corp:SG_Web", recursive=True, cache_mode="cache"
    )
    assert {m.name for m in svc_members_by_id} == {"http", "https"}

    cluster_members_by_asset_id = await search_service.get_group_members(
        "mds1", "Corp", "mds1:Corp:corp-cluster", recursive=True, cache_mode="cache"
    )
    assert [m.name for m in cluster_members_by_asset_id] == ["corp-cluster-m1", "corp-cluster-m2"]

    await db.close()


@pytest.mark.asyncio
async def test_describe_objects_query_objects_and_cache_status() -> None:
    """`describe_objects`, `query_objects` (with `group_by`, `aggregate='count'`, `original_domain`), and `get_cache_status` work across domains."""
    t0 = datetime(2026, 10, 23, 12, 0, 0)
    now = t0 + timedelta(seconds=45)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port, now_fn=lambda: now)
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
        now_fn=lambda: now,
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator, now_fn=lambda: now)
    svc_service = ServiceCacheService(
        settings=settings, api=api, cache=cache, coordinator=coordinator, now_fn=lambda: now
    )
    search_service = SearchService(
        cache=cache,
        object_service=obj_service,
        service_cache=svc_service,
        now_fn=lambda: now,
    )

    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="h1",
                name="h-local-1",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                original_domain="Corp",
                ipv4_address="10.1.0.10",
                tags=["prod"],
            ),
            CPObject(
                uid="h2",
                name="h-global-shared",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                original_domain="Global",
                ipv4_address="10.0.0.50",
                tags=["shared"],
            ),
            CPObject(
                uid="n1",
                name="net-corp",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                original_domain="Corp",
                subnet4="10.1.0.0",
                mask_length4=24,
            ),
        ],
        types=["host", "network"],
    )
    await cache.replace_domain_services(
        "mds1",
        "Corp",
        [
            CPService(
                uid="s1",
                name="https",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="tcp",
            )
        ],
        types=["service-tcp"],
    )
    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                uid="gw1",
                name="corp-fw-01",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.1.0.254",
            )
        ],
    )
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_published_at=t0,
            last_session_uid="sess-abc",
            synced_at=t0,
            status="ok",
            object_count=2,
        )
    )

    desc = await search_service.describe_objects(mgmt_name="mds1")
    assert desc["total_objects"] == 3
    assert desc["total_services"] == 1
    assert desc["total_assets"] == 1
    assert desc["object_types"] == {"host": 2, "network": 1}
    assert desc["service_types"] == {"service-tcp": 1}
    assert desc["asset_types"] == {"simple-gateway": 1}
    for expected_field in ("id", "object_id", "service_id", "asset_id", "parent_id", "parent_asset_id"):
        assert expected_field in desc["filterable_fields"]

    # query_objects(..., aggregate="describe") delegates to describe_objects
    desc_via_query = await search_service.query_objects(mgmt_name="mds1", include_global=True, aggregate="describe")
    assert desc_via_query == desc

    # query_objects with composite object_id / service_id / asset_id in name_pattern
    by_comp_obj = await search_service.query_objects(mgmt_name="mds1", name_pattern="mds1:Corp:h-local-1")
    assert by_comp_obj["total"] == 1
    assert by_comp_obj["objects"][0]["object_id"] == "mds1:Corp:h-local-1"

    by_comp_svc = await search_service.query_objects(
        mgmt_name="mds1", types=["service-tcp"], name_pattern="mds1:Corp:https"
    )
    assert by_comp_svc["total"] == 1
    assert by_comp_svc["objects"][0]["service_id"] == "mds1:Corp:https"

    by_comp_asset = await search_service.query_objects(
        mgmt_name="mds1", types=["simple-gateway"], name_pattern="mds1:Corp:corp-fw-*"
    )
    assert by_comp_asset["total"] == 1
    assert by_comp_asset["objects"][0]["asset_id"] == "mds1:Corp:corp-fw-01"

    # query_objects with short service alias ("tcp") and asset alias ("gateway")
    svc_alias_res = await search_service.query_objects(mgmt_name="mds1", types=["tcp"])
    assert svc_alias_res["total"] == 1
    assert svc_alias_res["objects"][0]["name"] == "https"

    gw_alias_res = await search_service.query_objects(mgmt_name="mds1", types=["gateway"])
    assert gw_alias_res["total"] == 1
    assert gw_alias_res["objects"][0]["name"] == "corp-fw-01"

    # Grouped aggregation by (domain_name, type)
    grouped = await search_service.query_objects(
        mgmt_name="mds1",
        types=["host", "network"],
        group_by=["domain_name", "type"],
        aggregate="count",
    )
    assert grouped["total"] == 3
    assert grouped["groups"] == [
        {"domain_name": "Corp", "type": "host", "count": 2},
        {"domain_name": "Corp", "type": "network", "count": 1},
    ]

    # Filter local vs global via scope_origin
    local_only = await search_service.query_objects(mgmt_name="mds1", types=["host"], scope_origin="local")
    assert local_only["total"] == 1
    assert local_only["objects"][0]["name"] == "h-local-1"

    global_only = await search_service.query_objects(mgmt_name="mds1", types=["host"], scope_origin="global")
    assert global_only["total"] == 1
    assert global_only["objects"][0]["name"] == "h-global-shared"

    # Cache status reports cache_age_seconds = 45.0
    status = await search_service.get_cache_status(mgmt_name="mds1")
    assert status["total_entries"] == 1
    entry = status["entries"][0]
    assert entry["cache_age_seconds"] == 45.0
    assert entry["last_session_uid"] == "sess-abc"

    await db.close()


@pytest.mark.spec("SCN-CACHE-013-2")
@pytest.mark.asyncio
async def test_search_objects_exact_match_and_wildcards() -> None:
    """Verify `exact_match=True` matches `.example.com` without matching `sub.example.com`, while preserving `*` and `?` wildcards and parent group traversal."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = SearchFakeApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        search_service = SearchService(cache=cache, object_service=obj_service)

        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        await cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject.from_cp_dict(
                    "mds1",
                    "Corp",
                    {"uid": "dom-exact", "name": ".example.com", "type": "dns-domain", "is-sub-domain": True},
                ),
                CPObject.from_cp_dict(
                    "mds1",
                    "Corp",
                    {"uid": "dom-sub", "name": ".sub.example.com", "type": "dns-domain", "is-sub-domain": True},
                ),
                CPObject.from_cp_dict(
                    "mds1",
                    "Corp",
                    {"uid": "grp-domains", "name": "G_Allowed_Domains", "type": "group", "members": ["dom-exact"]},
                ),
            ],
            types=["dns-domain", "group"],
        )

        # Substring search (exact_match=False) matches both .example.com and .sub.example.com
        sub_res = await search_service.search_objects(
            ".example.com",
            mgmt_name="mds1",
            domains=["Corp"],
            exact_match=False,
            cache_mode="cache",
        )
        assert {m.name for m in sub_res.matches} == {".example.com", ".sub.example.com"}

        # Exact search (exact_match=True) matches ONLY .example.com and resolves its parent group
        exact_res = await search_service.search_objects(
            ".example.com",
            mgmt_name="mds1",
            domains=["Corp"],
            exact_match=True,
            cache_mode="cache",
        )
        assert [m.name for m in exact_res.matches] == [".example.com"]
        assert [g.name for g in exact_res.memberships["dom-exact"]] == ["G_Allowed_Domains"]

        # Wildcard search (*.example.com) still matches both even with exact_match=True
        wild_res = await search_service.search_objects(
            "*.example.com",
            mgmt_name="mds1",
            domains=["Corp"],
            exact_match=True,
            cache_mode="cache",
        )
        assert {m.name for m in wild_res.matches} == {".example.com", ".sub.example.com"}
    finally:
        await db.close()


class CountingSearchApi(SearchFakeApi):
    """Fake API that counts `api_call` and `api_query` invocations."""

    def __init__(self) -> None:
        self.call_count = 0
        self.query_count = 0

    async def api_call(
        self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        self.call_count += 1
        return await super().api_call(mgmt_name, command, payload, **kwargs)

    async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
        self.query_count += 1
        return await super().api_query(mgmt_name, command, **kwargs)


@pytest.mark.spec("SCN-CACHE-013-3", "SCN-CACHE-014-1")
@pytest.mark.asyncio
async def test_cross_domain_get_group_members_cache_only_global_visibility_and_ambiguity() -> None:
    """`SearchService.get_group_members` with `domain=None` rejects blank targets, triggers zero remote syncs, includes Global, and raises `AmbiguousObjectError` on multi-domain collisions (`W3`, `I3`)."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = CountingSearchApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        svc_service = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        search_service = SearchService(cache=cache, object_service=obj_service, service_cache=svc_service)

        # Blank or whitespace group_name_or_uid is rejected with ValidationError immediately
        with pytest.raises(ValidationError, match="group_name_or_uid must not be empty"):
            await search_service.get_group_members("mds1", None, "   ")

        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp"),
                DomainInfo(mgmt_name="mds1", uid="d-dmz", name="DMZ"),
                DomainInfo(mgmt_name="mds1", uid="d-glob", name="Global", is_global=True),
            ]
        )
        await cache.replace_domain_objects(
            "mds1",
            "Global",
            [
                CPObject(uid="h-glob-1", name="glob-dns", type="host", mgmt_name="mds1", domain_name="Global"),
                CPObject(
                    uid="g-glob-1",
                    name="GlobalSharedGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Global",
                    members=["h-glob-1"],
                ),
            ],
            types=["host", "group"],
        )
        await cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject(uid="h-corp-1", name="corp-srv", type="host", mgmt_name="mds1", domain_name="Corp"),
                CPObject(
                    uid="g-shared-corp",
                    name="SharedGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["h-corp-1"],
                ),
            ],
            types=["host", "group"],
        )
        await cache.replace_domain_objects(
            "mds1",
            "DMZ",
            [
                CPObject(uid="h-dmz-1", name="dmz-srv", type="host", mgmt_name="mds1", domain_name="DMZ"),
                CPObject(
                    uid="g-shared-dmz",
                    name="SharedGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="DMZ",
                    members=["h-dmz-1"],
                ),
            ],
            types=["host", "group"],
        )

        # 1. Global group is visible when domain=None and triggers zero API calls even with cache_mode="smart"
        glob_members = await search_service.get_group_members("mds1", None, "GlobalSharedGroup", cache_mode="smart")
        assert [m.name for m in glob_members] == ["glob-dns"]
        assert api.call_count == 0
        assert api.query_count == 0

        # 2. Multi-domain collision raises AmbiguousObjectError without triggering API calls
        with pytest.raises(AmbiguousObjectError) as exc_info:
            await search_service.get_group_members("mds1", None, "SharedGroup", cache_mode="smart")
        assert len(exc_info.value.candidates) == 2
        assert {c["domain_name"] for c in exc_info.value.candidates} == {"Corp", "DMZ"}
        assert api.call_count == 0
        assert api.query_count == 0

        # 3. Disambiguating via composite ID (mds1:Corp:SharedGroup) succeeds even when domain=None
        corp_members = await search_service.get_group_members("mds1", None, "mds1:Corp:SharedGroup", cache_mode="cache")
        assert [m.name for m in corp_members] == ["corp-srv"]

        # 4. Asset-only search (`types=["gateway"]`, `max_depth=2`) still resolves group memberships from cached groups
        from arodonata.core.models.assets import Asset

        await cache.replace_domain_assets(
            "mds1",
            "Corp",
            [
                Asset(
                    uid="gw-corp-01",
                    name="corp-fw-01",
                    type="simple-gateway",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    ipv4_address="10.1.0.254",
                )
            ],
        )
        await cache.upsert_objects(
            [
                CPObject(
                    uid="grp-corp-firewalls",
                    name="G_Corp_Firewalls",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["gw-corp-01"],
                )
            ]
        )
        gw_search = await search_service.search_objects(
            "corp-fw-01",
            mgmt_name="mds1",
            domains=["Corp"],
            types=["gateway"],
            max_depth=2,
            cache_mode="cache",
        )
        assert [m.name for m in gw_search.matches] == ["corp-fw-01"]
        gw_match_uid = gw_search.matches[0].uid
        assert gw_match_uid in gw_search.memberships
        assert [g.name for g in gw_search.memberships[gw_match_uid]] == ["G_Corp_Firewalls"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_query_objects_cpmi_asset_equivalents_and_group_by_aliases() -> None:
    """`query_objects` matches Check Point `Cpmi*` asset classes via short aliases and resolves `group_by` aliases."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = SearchFakeApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        object_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        service_cache = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        search_service = SearchService(
            cache=cache,
            object_service=object_service,
            service_cache=service_cache,
        )

        await cache.replace_domain_assets(
            "mds1",
            "Perimeter",
            [
                Asset(
                    uid="gw-1",
                    name="perim-gw-01",
                    type="CpmiGatewayPlain",
                    mgmt_name="mds1",
                    domain_name="Perimeter",
                ),
                Asset(
                    uid="cl-1",
                    name="perim-cl-01",
                    type="CpmiGatewayCluster",
                    mgmt_name="mds1",
                    domain_name="Perimeter",
                ),
                Asset(
                    uid="m-1",
                    name="perim-cl-01-m1",
                    type="CpmiVsxClusterMember",
                    mgmt_name="mds1",
                    domain_name="Perimeter",
                ),
                Asset(
                    uid="vsx-1",
                    name="perim-vsx-01",
                    type="CpmiVsxClusterNetobj",
                    mgmt_name="mds1",
                    domain_name="Perimeter",
                ),
                Asset(
                    uid="vs-1",
                    name="perim-vs-01",
                    type="CpmiVsNetobj",
                    mgmt_name="mds1",
                    domain_name="Perimeter",
                ),
            ],
        )

        res = await search_service.query_objects(
            mgmt_name="mds1",
            types=["gateway", "cluster", "member", "vsx", "vs"],
            group_by=["domain", "asset_type"],
            aggregate="count",
            cache_mode="cache",
        )
        assert res["total"] == 5
        assert res["group_by"] == ["domain_name", "type"]
        assert all(g["domain"] == "Perimeter" and g["domain_name"] == "Perimeter" for g in res["groups"])
        assert {g["asset_type"] for g in res["groups"]} == {
            "CpmiGatewayPlain",
            "CpmiGatewayCluster",
            "CpmiVsxClusterMember",
            "CpmiVsxClusterNetobj",
            "CpmiVsNetobj",
        }
        assert all(g["type"] == g["asset_type"] for g in res["groups"])

        # Canonical keys must not inject alias keys
        canon = await search_service.query_objects(
            mgmt_name="mds1",
            types=["cluster"],
            group_by=["domain_name", "type"],
            aggregate="count",
            cache_mode="cache",
        )
        assert canon["groups"] == [{"domain_name": "Perimeter", "type": "CpmiGatewayCluster", "count": 1}]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CLIENT-005-1")
async def test_search_service_find_object_cache_fallbacks_and_single_asset_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SearchService.find_object falls back to CachePort for services/assets and scans assets once per pass."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = SearchFakeApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        object_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        # Omit optional service_cache and asset_service intentionally (F5)
        search_service = SearchService(cache=cache, object_service=object_service)

        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp"),
                DomainInfo(mgmt_name="mds1", uid="d-dmz", name="DMZ"),
            ]
        )
        await cache.replace_domain_services(
            "mds1",
            "Corp",
            [
                CPService.from_cp_dict(
                    "mds1",
                    "Corp",
                    {"uid": "svc-8443", "name": "tcp_8443", "type": "service-tcp", "port": "8443"},
                )
            ],
            types=["service-tcp"],
        )
        await cache.replace_domain_assets(
            "mds1",
            "Corp",
            [
                Asset(
                    uid="gw-corp-1",
                    name="CorpGw01",
                    type="CpmiGatewayPlain",
                    mgmt_name="mds1",
                    domain_name="Corp",
                )
            ],
        )

        # Single-domain fallback lookups for services and assets
        found_svc = await search_service.find_object(
            "mds1",
            "Corp",
            "tcp_8443",
            obj_type="service-tcp",
            cache_mode="cache",
        )
        assert isinstance(found_svc, CPService) and found_svc.uid == "svc-8443"

        found_gw = await search_service.find_object(
            "mds1",
            "Corp",
            "CorpGw01",
            obj_type="gateway",
            cache_mode="cache",
        )
        assert isinstance(found_gw, Asset) and found_gw.uid == "gw-corp-1"

        # Active WriteSession overlay for service UID works even without service_cache
        overlay = SessionOverlay(mgmt_name="mds1", domain_name="Corp")
        overlay_svc = CPService.from_cp_dict(
            "mds1",
            "Corp",
            {"uid": "uid-overlay-svc", "name": "tcp_9443", "type": "service-tcp", "port": "9443"},
        )
        overlay.record_service_upsert(overlay_svc)
        ws = WriteSession(
            mgmt_name="mds1",
            domain_name="Corp",
            sid="ws-sid-1",
            server_ip="10.1.0.1",
            overlay=overlay,
        )
        with write_session_context(ws):
            found_ws_svc = await search_service.find_object(
                "mds1",
                "Corp",
                "uid-overlay-svc",
                obj_type="service-tcp",
                cache_mode="cache",
            )
            assert isinstance(found_ws_svc, CPService) and found_ws_svc.name == "tcp_9443"

        # Cross-domain lookup runs get_assets only once across Pass 1 + Pass 2
        get_assets_calls = 0
        orig_get_assets = cache.get_assets

        async def _spy_get_assets(*args: Any, **kwargs: Any) -> list[Asset]:
            nonlocal get_assets_calls
            get_assets_calls += 1
            return await orig_get_assets(*args, **kwargs)

        monkeypatch.setattr(cache, "get_assets", _spy_get_assets)

        ci_gw = await search_service.find_object("mds1", None, "corpgw01", cache_mode="cache")
        assert isinstance(ci_gw, Asset) and ci_gw.uid == "gw-corp-1"
        assert get_assets_calls == 1

        get_assets_calls = 0
        missing = await search_service.find_object("mds1", None, "totally-nonexistent", cache_mode="cache")
        assert missing is None
        assert get_assets_calls == 1
    finally:
        await db.close()


@pytest.mark.spec("SCN-CLIENT-003-1", "SCN-CACHE-013-1")
async def test_search_and_overlay_domain_isolation_and_global_membership_merge() -> None:
    """SCN-CLIENT-003-1 & SCN-CACHE-013-1: Isolate WriteSession overlays and merge Global UID memberships."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_svc,
    )
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_svc = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    search_service = SearchService(
        cache=cache,
        object_service=obj_svc,
        service_cache=svc_svc,
    )
    try:
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-a", name="DomainA"),
                DomainInfo(mgmt_name="mds1", uid="d-b", name="DomainB"),
                DomainInfo(mgmt_name="mds1", uid="d-c", name="Corp"),
            ]
        )
        # Global object u-global-1 present in both DomainA and DomainB with domain-specific parent groups
        await cache.replace_domain_objects(
            "mds1",
            "DomainA",
            [
                CPObject(
                    uid="u-global-1",
                    name="g_DNS_Server",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    original_domain="Global",
                    ipv4_address="10.0.0.53",
                ),
                CPObject(
                    uid="g-dom-a",
                    name="Grp_DomainA_DNS",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    members=["u-global-1"],
                ),
            ],
            types=["host", "group"],
        )
        await cache.replace_domain_objects(
            "mds1",
            "DomainB",
            [
                CPObject(
                    uid="u-global-1",
                    name="g_DNS_Server",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="DomainB",
                    original_domain="Global",
                    ipv4_address="10.0.0.53",
                ),
                CPObject(
                    uid="g-dom-b",
                    name="Grp_DomainB_DNS",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="DomainB",
                    members=["u-global-1"],
                ),
            ],
            types=["host", "group"],
        )
        await cache.replace_domain_objects(
            "mds1",
            "Global",
            [
                CPObject(
                    uid="u-glob-only",
                    name="h-glob-only",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Global",
                    ipv4_address="10.99.99.99",
                )
            ],
            types=["host"],
        )

        # DA-030: Search across domains retains BOTH DomainA and DomainB parent groups for u-global-1
        res = await search_service.search_objects("10.0.0.53", mgmt_name="mds1", cache_mode="cache")
        assert "u-global-1" in res.memberships
        group_ids = {n.id for n in res.memberships["u-global-1"]}
        assert group_ids == {"mds1:DomainA:g-dom-a", "mds1:DomainB:g-dom-b"}

        # DA-024: Global WriteSession overlay must not leak when include_global=False or domain excluded
        glob_overlay = SessionOverlay("mds1", "Global")
        glob_overlay.record_object_upsert(
            CPObject(
                uid="u-glob-ov",
                name="h-glob-overlay",
                type="host",
                mgmt_name="mds1",
                domain_name="Global",
                ipv4_address="10.0.0.53",
            )
        )
        ws_glob = WriteSession(
            mgmt_name="mds1", domain_name="Global", sid="s-glob", server_ip="10.0.0.1", overlay=glob_overlay
        )
        with write_session_context(ws_glob):
            objs_no_glob = await obj_svc.get_objects("mds1", None, include_global=False, cache_mode="cache")
            assert all(o.uid != "u-glob-ov" for o in objs_no_glob)
            s_no_glob = await search_service.search_objects(
                "10.0.0.53",
                mgmt_name="mds1",
                include_global=False,
                cache_mode="cache",
            )
            assert all(m.uid != "u-glob-ov" for m in s_no_glob.matches)
            desc_no_glob = await search_service.describe_objects(mgmt_name="mds1", include_global=False)
            assert "Global" not in desc_no_glob["domains"]

        # Multi-domain search_objects excludes overlay from unlisted domain "Corp"
        corp_overlay = SessionOverlay("mds1", "Corp")
        corp_overlay.record_object_upsert(
            CPObject(
                uid="u-corp-ov",
                name="h-corp-overlay",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.53",
            )
        )
        ws_corp = WriteSession(
            mgmt_name="mds1", domain_name="Corp", sid="s-corp", server_ip="10.0.0.1", overlay=corp_overlay
        )
        with write_session_context(ws_corp):
            multi_dom_search = await search_service.search_objects(
                "10.0.0.53",
                mgmt_name="mds1",
                domains=["DomainA", "DomainB"],
                cache_mode="cache",
            )
            assert all(m.uid != "u-corp-ov" for m in multi_dom_search.matches)
            q_multi = await search_service.query_objects(
                mgmt_name="mds1",
                domains=["DomainA", "DomainB"],
                cache_mode="cache",
            )
            assert all(item["uid"] != "u-corp-ov" for item in q_multi["objects"])
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-006-2", "SCN-CLIENT-005-1")
async def test_find_object_on_demand_types_and_single_force_refresh() -> None:
    """SCN-CACHE-006-2 & SCN-CLIENT-005-1 (DA-005): On-demand non-default obj_type sync and single force reload."""

    class _TrackingApi(SearchFakeApi):
        def __init__(self) -> None:
            self.queried: list[str] = []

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
            if command == "show-last-published-session":
                return ApiCallResult(
                    success=True,
                    data={"uid": "sess-app-1", "publish-time": {"iso-8601": "2026-10-23T12:00:00Z"}},
                )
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
            self.queried.append(command)
            if command == "show-application-sites":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "app-1", "name": "MyAppSite", "type": "application-site"}],
                    total=1,
                )
            if command == "show-services-other":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "so-1", "name": "CustomProto", "type": "service-other", "ip-protocol": 47}],
                    total=1,
                )
            if command == "show-hosts":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "h-1", "name": "ForceHost", "type": "host", "ipv4-address": "10.0.0.10"}],
                    total=1,
                )
            return ApiQueryResult(success=True, objects=[], total=0)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = _TrackingApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_svc.tracker.mark_refreshed("mds1")
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_svc,
    )
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_svc = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    search_service = SearchService(
        cache=cache,
        object_service=obj_svc,
        service_cache=svc_svc,
    )
    try:
        # 1. smart mode refreshes non-default obj_type="application-site" on demand
        app = await search_service.find_object(
            "mds1",
            "Corp",
            "MyAppSite",
            obj_type="application-site",
            cache_mode="smart",
        )
        assert isinstance(app, CPObject) and app.uid == "app-1"
        assert "show-application-sites" in api.queried

        # 2. smart mode refreshes non-default obj_type="service-other" on demand
        api.queried.clear()
        svc_other = await search_service.find_object(
            "mds1",
            "Corp",
            "CustomProto",
            obj_type="service-other",
            cache_mode="smart",
        )
        assert isinstance(svc_other, CPService) and svc_other.uid == "so-1"
        assert api.queried == ["show-services-other"]

        # 3. force mode with obj_type="host" name lookup reloads show-hosts exactly ONCE
        api.queried.clear()
        forced = await search_service.find_object("mds1", "Corp", "ForceHost", obj_type="host", cache_mode="force")
        assert isinstance(forced, CPObject) and forced.uid == "h-1"
        assert api.queried == ["show-hosts"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-014-1", "SCN-CLIENT-005-1")
async def test_resolve_group_with_members_isolation_precedence_and_query_bounds() -> None:
    """SCN-CACHE-014-1 & SCN-CLIENT-005-1 (DA-031, VVAH-SEARCH-01): Cluster isolation, container precedence, and query bounds."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_svc,
    )
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_svc = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    search_service = SearchService(
        cache=cache,
        object_service=obj_svc,
        service_cache=svc_svc,
    )
    try:
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-a", name="DomainA"),
                DomainInfo(mgmt_name="mds1", uid="d-b", name="DomainB"),
            ]
        )
        # Non-group host "DNS" in DomainA alongside service-group "DNS" in DomainA + group "CrossScope" in DomainA
        await cache.replace_domain_objects(
            "mds1",
            "DomainA",
            [
                CPObject(uid="h-dns", name="DNS", type="host", mgmt_name="mds1", domain_name="DomainA"),
                CPObject(
                    uid="h-1",
                    name="h-1",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    ipv4_address="10.0.0.1",
                ),
                CPObject(
                    uid="grp-cross",
                    name="CrossScope",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    members=["h-1"],
                ),
            ],
            types=["host", "group"],
        )
        await cache.replace_domain_services(
            "mds1",
            "DomainA",
            [
                CPService(
                    uid="s-53", name="udp-53", type="service-udp", mgmt_name="mds1", domain_name="DomainA", port="53"
                ),
                CPService(
                    uid="sg-dns",
                    name="DNS",
                    type="service-group",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    members=["s-53"],
                ),
                CPService(
                    uid="s-non-grp",
                    name="Cluster01",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    port="80",
                ),
            ],
            types=["service-udp", "service-group", "service-tcp"],
        )
        await cache.replace_domain_services(
            "mds1",
            "DomainB",
            [
                CPService(
                    uid="sg-cross-b",
                    name="CrossScope",
                    type="service-group",
                    mgmt_name="mds1",
                    domain_name="DomainB",
                    members=[],
                )
            ],
            types=["service-group"],
        )
        # Two clusters named Cluster01 in DomainA and DomainB with parent_name="Cluster01"
        await cache.replace_domain_assets(
            "mds1",
            "DomainA",
            [
                Asset(
                    uid="clu-a", name="Cluster01", type="CpmiGatewayCluster", mgmt_name="mds1", domain_name="DomainA"
                ),
                Asset(
                    uid="mA1",
                    name="NodeA1",
                    type="CpmiClusterMember",
                    mgmt_name="mds1",
                    domain_name="DomainA",
                    parent_name="Cluster01",
                ),
            ],
        )
        await cache.replace_domain_assets(
            "mds1",
            "DomainB",
            [
                Asset(
                    uid="clu-b", name="Cluster01", type="CpmiGatewayCluster", mgmt_name="mds1", domain_name="DomainB"
                ),
                Asset(
                    uid="mB1",
                    name="NodeB1",
                    type="CpmiClusterMember",
                    mgmt_name="mds1",
                    domain_name="DomainB",
                    parent_uid="clu-b",
                    parent_name="Cluster01",
                ),
                Asset(
                    uid="mB2-noname",
                    name="NodeB2",
                    type="CpmiClusterMember",
                    mgmt_name="mds1",
                    domain_name="DomainB",
                    parent_name="Cluster01",
                ),
            ],
        )

        # 1. Host "DNS" does NOT shadow service-group "DNS"
        dns_target, dns_members = await search_service.resolve_group_with_members(
            "mds1",
            "DomainA",
            "DNS",
            cache_mode="cache",
        )
        assert isinstance(dns_target, CPService) and dns_target.uid == "sg-dns"
        assert [m.uid for m in dns_members] == ["s-53"]

        # 2. Non-group service "Cluster01" does NOT shadow Cluster01 asset, and DomainB members do NOT leak
        clu_target, clu_members = await search_service.resolve_group_with_members(
            "mds1",
            "DomainA",
            "Cluster01",
            cache_mode="cache",
        )
        assert isinstance(clu_target, Asset) and clu_target.uid == "clu-a"
        assert [m.uid for m in clu_members] == ["mA1"]

        # 3. Cross-scope container collision (CPObject group vs CPService service-group across domains) raises AmbiguousObjectError
        with pytest.raises(AmbiguousObjectError):
            await search_service.resolve_group_with_members("mds1", None, "CrossScope", cache_mode="cache")

        # 4. VVAH-SEARCH-01: query_objects bounds limit (<= 1000), offset (>= 0), and group_by slices
        bulk_hosts = [
            CPObject(uid=f"bh-{i:04d}", name=f"bulk-{i:04d}", type="host", mgmt_name="mds1", domain_name="DomainB")
            for i in range(1005)
        ]
        await cache.replace_domain_objects("mds1", "DomainB", bulk_hosts, types=["host"])
        bounded = await search_service.query_objects(mgmt_name="mds1", limit=99999, offset=-10, cache_mode="cache")
        assert len(bounded["objects"]) == 1000
        assert bounded["from"] == 1
        assert bounded["to"] == 1000

        grouped_page = await search_service.query_objects(
            mgmt_name="mds1",
            domain_name="DomainB",
            types=["host"],
            group_by=["name"],
            limit=3,
            offset=2,
            cache_mode="cache",
        )
        assert grouped_page["total_groups"] == 1005
        assert len(grouped_page["groups"]) == 3
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-018-2")
def test_decomposed_search_package_compat_traced_and_shared_asset_linking() -> None:
    """Verify `search_service` compatibility exports, `@traced` method parity, and shared cluster/VSX asset linking."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.services import search_service as legacy_mod
    from arodonata.core.services.asset_service import ClusterRelationshipManager, VSXRelationshipManager
    from arodonata.core.services.search import SearchService as PkgSearchService
    from arodonata.core.services.search import classify_search_term as pkg_classify

    assert legacy_mod.SearchService is PkgSearchService
    assert legacy_mod.classify_search_term is pkg_classify
    for method_name in (
        "search_objects",
        "resolve_group_with_members",
        "get_group_members",
        "find_object",
        "describe_objects",
        "query_objects",
        "get_cache_status",
    ):
        fn = getattr(PkgSearchService, method_name)
        assert hasattr(fn, "__wrapped__")
        assert fn.__qualname__ == f"SearchService.{method_name}"

    parent_clu = Asset(
        id="mds1:Corp:clu-1",
        asset_id="mds1:Corp:Cluster1",
        mgmt_name="mds1",
        domain_name="Corp",
        uid="clu-1",
        name="Cluster1",
        type="simple-cluster",
        raw_data={"members": ["mem-1"]},
    )
    mem_clu = Asset(
        id="mds1:Corp:mem-1",
        asset_id="mds1:Corp:Member1",
        mgmt_name="mds1",
        domain_name="Corp",
        uid="mem-1",
        name="Member1",
        type="cluster-member",
    )
    enriched_clu = {a.uid: a for a in ClusterRelationshipManager().enrich([parent_clu, mem_clu])}
    assert enriched_clu["mem-1"].parent_uid == "clu-1"
    assert enriched_clu["clu-1"].member_uids == ["mem-1"]

    vsx_p = Asset(
        id="mds1:DC:vsx-1",
        asset_id="mds1:DC:VSX1",
        mgmt_name="mds1",
        domain_name="DC",
        uid="vsx-1",
        name="VSX1",
        type="vsx-gateway",
    )
    vs_c = Asset(
        id="mds1:Tenant:vs-1",
        asset_id="mds1:Tenant:VS1",
        mgmt_name="mds1",
        domain_name="Tenant",
        uid="vs-1",
        name="VS1",
        type="virtual-system",
        raw_data={"vsx-gateway": {"uid": "vsx-1"}},
    )
    reconciled = {a.uid: a for a in VSXRelationshipManager(api=None).reconcile_cross_domain([vsx_p, vs_c])}  # type: ignore[arg-type]
    assert reconciled["vs-1"].parent_id == vsx_p.id
    assert reconciled["vsx-1"].virtual_system_uids == ["vs-1"]


async def test_search_service_group_by_validation_telemetry_range_exact_and_single_domain_refresh() -> None:
    """DA-011/DA-013/DA-019/DA-025/DA-028/DA-030: SearchService safety, module metadata, and freshness."""
    from arodonata.core.errors import ServerIdentityError
    from arodonata.core.models.domains import RefreshOutcome
    from arodonata.core.services.search.terms import matches_classified_term

    assert SearchService.__module__ == "arodonata.core.services.search_service"
    assert SearchService.search_objects.__module__ == "arodonata.core.services.search_service"

    # DA-030: IP range exact_match=True enforces containment
    host_inside = CPObject(
        id="m:d:h1",
        object_id="m:d:h1",
        uid="h1",
        name="H1",
        type="host",
        mgmt_name="m",
        domain_name="d",
        ipv4_address="10.0.0.5",
    )
    range_wider = CPObject.from_cp_dict(
        "m",
        "d",
        {
            "uid": "r1",
            "name": "R1",
            "type": "address-range",
            "ipv4-address-first": "10.0.0.1",
            "ipv4-address-last": "10.0.0.20",
        },
    )
    term_range = classify_search_term("10.0.0.4-10.0.0.10")
    assert matches_classified_term(host_inside, term_range, exact_match=True) is True
    assert matches_classified_term(range_wider, term_range, exact_match=True) is False
    assert matches_classified_term(range_wider, term_range, exact_match=False) is True

    # DA-011, DA-013, DA-019, DA-028 using lightweight stubs
    refreshed_scopes: list[str] = []

    class _StubCache:
        async def get_domains(self, mgmt_name: str, *, include_global: bool = True) -> list[DomainInfo]:
            return [DomainInfo(id="m:Corp", mgmt_name="m", uid="d1", name="Corp", domain_type="domain")]

        async def get_objects(self, **kwargs: Any) -> list[CPObject]:
            return []

        async def get_services(self, **kwargs: Any) -> list[CPService]:
            return []

        async def get_assets(self, **kwargs: Any) -> list[Asset]:
            return []

        async def list_distinct_object_domains(self, *_a: Any, **_kw: Any) -> list[str]:
            return []

    class _StubObjSvc:
        async def refresh_objects(self, **kwargs: Any) -> RefreshOutcome:
            refreshed_scopes.append("objects")
            return RefreshOutcome(scope="objects")

        async def get_objects(self, **kwargs: Any) -> list[CPObject]:
            return [host_inside] if kwargs.get("names") or kwargs.get("uids") else []

    class _StubSvcCache:
        async def refresh_services(self, **kwargs: Any) -> RefreshOutcome:
            refreshed_scopes.append("services")
            return RefreshOutcome(scope="services")

        async def get_services(self, **kwargs: Any) -> list[CPService]:
            return []

    class _BoomDomSvc:
        async def get_domains(self, **kwargs: Any) -> list[DomainInfo]:
            raise ServerIdentityError("cert changed")

    s = SearchService(
        cache=_StubCache(),  # type: ignore[arg-type]
        object_service=_StubObjSvc(),  # type: ignore[arg-type]
        service_cache=_StubSvcCache(),  # type: ignore[arg-type]
        domain_service=_BoomDomSvc(),  # type: ignore[arg-type]
    )

    with pytest.raises(ValidationError, match="Unsupported group_by"):
        await s.query_objects(group_by=["__class__"], cache_mode="cache")

    # DA-028: port filter skips objects refresh
    await s.query_objects(mgmt_name="m", port="443", cache_mode="smart")
    assert refreshed_scopes == ["services"]

    # DA-019: single-domain find_object still invokes refresh_objects even when object exists in cache
    refreshed_scopes.clear()
    found = await s.find_object("m", None, "H1", cache_mode="smart")
    assert found is not None and found.uid == "h1"
    assert refreshed_scopes == ["objects"]

    # DA-013: ServerIdentityError propagates through resolve_implicit_domain_mode (DA-027: injected seam)
    class _EmptyDomainCache(_StubCache):
        async def get_domains(self, mgmt_name: str, *, include_global: bool = True) -> list[DomainInfo]:
            return []

    s._cache = _EmptyDomainCache()  # type: ignore[assignment]
    with pytest.raises(ServerIdentityError, match="cert changed"):
        await s.resolve_implicit_domain_mode("m", None, "smart")


@pytest.mark.spec("SCN-CACHE-021-3")
async def test_asset_ip_subnet_query_empty_types_short_circuit_and_partitioning() -> None:
    """SCN-CACHE-021-3: query_objects(ip_subnet=...) matches Asset primary/interface IPs; types=[] short-circuits."""
    from arodonata.core.models.common import partition_entity_types

    # 1. Unified type partitioning
    part = partition_entity_types(["host", "tcp", "gateway", "service-group"])
    assert part.object_types == ["host"]
    assert part.service_types == ["service-tcp", "service-group"]
    assert "simple-gateway" in part.asset_types
    assert part.is_explicit_empty is False

    empty_part = partition_entity_types(["  ", ""])
    assert empty_part.is_explicit_empty is True

    # 2. Asset ip_subnet CIDR/range and interface IP matching + types=[] short-circuit
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_svc.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_svc,
    )
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_svc = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    search_service = SearchService(cache=cache, object_service=obj_svc, service_cache=svc_svc)
    try:
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        gw = Asset(
            id="mds1:Corp:gw-1",
            asset_id="mds1:Corp:gw-edge",
            uid="gw-1",
            name="gw-edge",
            type="simple-gateway",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.10.1.5",
            interfaces=[{"name": "eth1", "ipv4-address": "192.168.50.1"}],
        )
        await cache.replace_domain_assets("mds1", "Corp", [gw])

        # Primary IP CIDR match
        res_primary = await search_service.query_objects(
            mgmt_name="mds1",
            domains=["Corp"],
            types=["gateway"],
            ip_subnet="10.10.1.0/24",
            cache_mode="cache",
        )
        assert res_primary["total"] == 1
        assert res_primary["objects"][0]["name"] == "gw-edge"

        # Interface IP range match
        res_iface = await search_service.query_objects(
            mgmt_name="mds1",
            domains=["Corp"],
            types=["gateway"],
            ip_subnet="192.168.50.0-192.168.50.10",
            cache_mode="cache",
        )
        assert res_iface["total"] == 1

        # Explicit types=[] / [" "] returns zero matches and performs zero API calls
        api_calls: list[str] = []
        orig_api_call = api.api_call

        async def _tracking_call(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> Any:
            api_calls.append(command)
            return await orig_api_call(mgmt_name, command, *args, **kwargs)

        api.api_call = _tracking_call  # type: ignore[method-assign]
        empty_search = await search_service.search_objects("10.10.1.5", mgmt_name="mds1", types=[], cache_mode="smart")
        assert empty_search.matches == []
        empty_query = await search_service.query_objects(mgmt_name="mds1", types=["  "], cache_mode="smart")
        assert empty_query["total"] == 0
        assert api_calls == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-023-3")
@pytest.mark.asyncio
async def test_describe_and_query_objects_domain_filter_and_cold_cache_check() -> None:
    """SCN-CACHE-023-3: describe_objects and query_objects honor domains filter and per-target cold-cache check."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_svc.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_svc,
    )
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_svc = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    search_service = SearchService(cache=cache, object_service=obj_svc, service_cache=svc_svc)
    try:
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="Corp"),
                DomainInfo(mgmt_name="mds1", uid="d2", name="Branch"),
            ]
        )
        await cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject(
                    id="mds1:Corp:h1",
                    object_id="mds1:Corp:h1",
                    uid="u-c1",
                    name="h1",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    ipv4_address="10.1.1.1",
                )
            ],
            types=["host"],
        )
        await cache.replace_domain_assets(
            "mds1",
            "Branch",
            [
                Asset(
                    id="mds1:Branch:gw-b1",
                    asset_id="mds1:Branch:gw-b1",
                    uid="u-b1",
                    name="gw-b1",
                    type="simple-gateway",
                    mgmt_name="mds1",
                    domain_name="Branch",
                    ipv4_address="10.2.2.2",
                )
            ],
        )
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                status="ok",
                object_count=1,
            )
        )
        # Branch objects slice is NOT synced yet -> warm Corp + cold Branch

        desc_corp = await search_service.describe_objects(mgmt_name="mds1", domains=["Corp"])
        assert desc_corp["total_objects"] == 1
        assert desc_corp["total_assets"] == 0

        desc_via_query = await search_service.query_objects(
            mgmt_name="mds1",
            domains=["Corp"],
            aggregate="describe",
            cache_mode="cache",
        )
        assert desc_via_query["total_objects"] == 1

        # Cold-cache check in query_objects(..., domains=["Branch"], aggregate="describe", cache_mode="smart")
        # triggers Branch sync rather than skipping because Corp had unrelated rows
        sync_calls: list[tuple[str, list[str] | None]] = []
        orig_ensure = coord.ensure

        async def _spy_ensure(*args: Any, **kwargs: Any) -> Any:
            doms = kwargs.get("domains")
            sync_calls.append((str(kwargs.get("scope", "")), list(doms) if doms is not None else None))
            return await orig_ensure(*args, **kwargs)

        coord.ensure = _spy_ensure  # type: ignore[method-assign]
        await search_service.query_objects(
            mgmt_name="mds1",
            domains=["Branch"],
            types=["host"],
            aggregate="describe",
            cache_mode="smart",
        )
        assert any(doms == ["Branch"] for _sc, doms in sync_calls)

        # Cache-mode list filtered strictly by domains=["Corp"] must exclude Branch rows
        res_corp_only = await search_service.query_objects(
            mgmt_name="mds1",
            domains=["Corp"],
            types=["host"],
            cache_mode="cache",
        )
        assert res_corp_only["total"] == 1
        assert res_corp_only["objects"][0]["domain_name"] == "Corp"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-024-2")
async def test_local_cache_query_sql_pushdown_exists_probe_and_scan_cap() -> None:
    """SCN-CACHE-024-2: SQL pushdown filters domains/types/assets, EXISTS probe avoids full scan, and scan cap fails closed."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.services.asset_service import AssetRefreshService

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        max_cache_scan_rows=100,
    )
    api = SearchFakeApi()
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_cache = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord, lock_port=lock_port)
    search = SearchService(
        cache=cache,
        object_service=obj_svc,
        service_cache=svc_cache,
        asset_service=asset_svc,
        settings=settings,
    )

    try:
        # 1. Seed multi-domain objects and assets for SQL pushdown tests
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="DomA", active_ip="10.0.0.1", active_mds_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d2", name="DomB", active_ip="10.0.0.1", active_mds_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d3", name="DomC", active_ip="10.0.0.1", active_mds_ip="10.0.0.1"),
            ]
        )
        await cache.upsert_objects(
            [
                CPObject(
                    id="mds1:DomA:h1",
                    mgmt_name="mds1",
                    domain_name="DomA",
                    uid="h1",
                    name="H_A",
                    type="host",
                    ipv4_address="10.1.0.1",
                ),
                CPObject(
                    id="mds1:DomB:n1",
                    mgmt_name="mds1",
                    domain_name="DomB",
                    uid="n1",
                    name="N_B",
                    type="network",
                    subnet4="10.2.0.0",
                    mask_length4=24,
                ),
                CPObject(
                    id="mds1:DomC:h3",
                    mgmt_name="mds1",
                    domain_name="DomC",
                    uid="h3",
                    name="H_C",
                    type="host",
                    ipv4_address="10.3.0.1",
                ),
            ]
        )
        await cache.upsert_assets(
            [
                Asset(
                    id="mds1:DomA:gw1",
                    asset_id="mds1:DomA:GW1",
                    mgmt_name="mds1",
                    domain_name="DomA",
                    uid="gw1",
                    name="GW1",
                    type="simple-gateway",
                    asset_role="gateway",
                    platform_family="gaia",
                    is_policy_target=True,
                    is_execution_target=True,
                ),
                Asset(
                    id="mds1:DomB:sms1",
                    asset_id="mds1:DomB:SMS1",
                    mgmt_name="mds1",
                    domain_name="DomB",
                    uid="sms1",
                    name="SMS1",
                    type="checkpoint-host",
                    asset_role="management_server",
                    platform_family="gaia",
                    is_policy_target=False,
                    is_execution_target=False,
                ),
            ]
        )

        # Spy on SqlCacheAdapter calls to confirm SQL pushdown kwargs and EXISTS probe usage
        obj_kwargs_seen: list[dict[str, Any]] = []
        asset_kwargs_seen: list[dict[str, Any]] = []
        exists_calls: list[dict[str, Any]] = []
        orig_get_objects = cache.get_objects
        orig_get_assets = cache.get_assets
        orig_has_cached = cache.has_cached_objects

        async def _spy_get_objects(*args: Any, **kwargs: Any) -> list[CPObject]:
            obj_kwargs_seen.append(dict(kwargs))
            return await orig_get_objects(*args, **kwargs)

        async def _spy_get_assets(*args: Any, **kwargs: Any) -> list[Asset]:
            asset_kwargs_seen.append(dict(kwargs))
            return await orig_get_assets(*args, **kwargs)

        async def _spy_has_cached(*args: Any, **kwargs: Any) -> bool:
            exists_calls.append(dict(kwargs))
            return await orig_has_cached(*args, **kwargs)

        cache.get_objects = _spy_get_objects  # type: ignore[method-assign]
        cache.get_assets = _spy_get_assets  # type: ignore[method-assign]
        cache.has_cached_objects = _spy_has_cached  # type: ignore[method-assign]

        # Multi-domain + type pushdown on objects
        q_objs = await search.query_objects(
            mgmt_name="mds1",
            domains=["DomA", "DomB"],
            types=["host"],
            cache_mode="cache",
        )
        assert q_objs["total"] == 1
        assert q_objs["objects"][0]["name"] == "H_A"
        # DA-017: query_objects always forwards a typed ObjectQuery with the structured predicates.
        pushed_obj_query = obj_kwargs_seen[-1]["query"]
        assert list(pushed_obj_query.domains) == ["DomA", "DomB"]
        assert list(pushed_obj_query.types) == ["host"]
        assert pushed_obj_query.limit == 101

        # Asset column pushdown (roles, platforms, is_policy_target, is_execution_target)
        q_assets = await search.query_objects(
            mgmt_name="mds1",
            domains=["DomA", "DomB"],
            roles=["gateway"],
            platforms=["gaia"],
            is_policy_target=True,
            is_execution_target=True,
            cache_mode="cache",
        )
        assert q_assets["total"] == 1
        assert q_assets["objects"][0]["name"] == "GW1"
        assert asset_kwargs_seen[-1]["roles"] == ["gateway"]
        assert asset_kwargs_seen[-1]["platforms"] == ["gaia"]
        assert asset_kwargs_seen[-1]["is_policy_target"] is True
        assert asset_kwargs_seen[-1]["is_execution_target"] is True
        assert asset_kwargs_seen[-1]["limit"] == 101

        # Cold-cache probe in aggregate="describe" uses has_cached_objects instead of full-table get_objects
        obj_kwargs_seen.clear()
        exists_calls.clear()
        await search.query_objects(mgmt_name="mds1", aggregate="describe", cache_mode="smart")
        assert len(exists_calls) >= 1
        assert await cache.has_cached_objects("mds1", "DomA") is True
        assert await cache.has_cached_objects("mds1", "NoSuchDom") is False
        assert await cache.has_cached_objects("mds1", domains=[]) is False

        # 2. Exceeding max_cache_scan_rows (100) fails closed with ValidationError instructing caller to narrow filters
        bulk = [
            CPObject(
                id=f"mds1:DomC:bulk-{i}",
                mgmt_name="mds1",
                domain_name="DomC",
                uid=f"bulk-{i}",
                name=f"BulkHost_{i:03d}",
                type="host",
                ipv4_address=f"10.99.0.{i % 250 + 1}",
            )
            for i in range(105)
        ]
        await cache.upsert_objects(bulk)
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.query_objects(mgmt_name="mds1", cache_mode="cache")
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.describe_objects(mgmt_name="mds1")
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-026-2")
@pytest.mark.asyncio
async def test_search_objects_ipv6_dual_stack_assets_and_af_isolation() -> None:
    """SCN-CACHE-026-2: Search matches IPv6 hosts/CIDRs/ranges/wildcards/assets with RFC-5952 normalization and strict AF isolation."""
    assert classify_search_term("2001:0DB8::1").kind == "ipv6"
    assert classify_search_term("[2001:db8::1]").kind == "ipv6"
    assert classify_search_term("2001:db8::/32").kind == "cidr"
    assert classify_search_term("2001:db8::1-2001:db8::ff").kind == "range"
    assert classify_search_term("10.0.0.1-2001:db8::1").kind == "name"

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    svc_service = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    search_service = SearchService(cache=cache, object_service=obj_service, service_cache=svc_service)

    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="u-h4",
                name="Host_v4_Only",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.1",
            ),
            CPObject(
                uid="u-h6",
                name="Host_v6_Only",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv6_address="2001:db8::1",
            ),
            CPObject(
                uid="u-hds",
                name="Host_Dual",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.2",
                ipv6_address="2001:db8::2",
            ),
            CPObject(
                uid="u-n6",
                name="Net_v6",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet6="2001:db8::",
                mask_length6=32,
            ),
            CPObject(
                uid="u-n96",
                name="Net_v6_Slash96",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet6="::",
                mask_length6=96,
            ),
            CPObject(
                uid="u-r6",
                name="Range_v6",
                type="address-range",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv6_address_first="2001:db8::10",
                ipv6_address_last="2001:db8::20",
            ),
        ],
        types=["host", "network", "address-range"],
    )
    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                uid="gw-v6",
                name="GW_IPv6",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="192.0.2.1",
                interfaces=[
                    {"name": "eth0", "ipv4-address": "192.0.2.1"},
                    {"name": "eth1", "ipv6-address": "2001:db8:cafe::1"},
                ],
            )
        ],
    )

    try:
        # Expanded IPv6 query matches compressed host, containing net6, and NOT IPv4 objects
        res_exp = await search_service.search_objects(
            "2001:0DB8:0000:0000:0000:0000:0000:0001",
            mgmt_name="mds1",
            domains=["Corp"],
            cache_mode="cache",
        )
        assert {m.name for m in res_exp.matches} == {"Host_v6_Only", "Net_v6"}

        # exact_match=True matches only the exact host/IPv6 literal, not containing /32 network
        res_exact = await search_service.search_objects(
            "2001:0DB8::1",
            mgmt_name="mds1",
            domains=["Corp"],
            exact_match=True,
            cache_mode="cache",
        )
        assert {m.name for m in res_exact.matches} == {"Host_v6_Only"}

        # IPv6 CIDR matches IPv6 host, dual-stack host, net6, range6
        res_cidr = await search_service.search_objects(
            "2001:db8::/32",
            mgmt_name="mds1",
            domains=["Corp"],
            cache_mode="cache",
        )
        assert {m.name for m in res_cidr.matches} == {"Host_v6_Only", "Host_Dual", "Net_v6", "Range_v6"}

        # IPv6 range matches overlapping net6 and range6
        res_rng = await search_service.search_objects(
            "2001:db8::15-2001:db8::18",
            mgmt_name="mds1",
            domains=["Corp"],
            cache_mode="cache",
        )
        assert {m.name for m in res_rng.matches} == {"Net_v6", "Range_v6"}

        # Wildcard matches IPv6 string fields
        res_wild = await search_service.search_objects(
            "2001:db8::*",
            mgmt_name="mds1",
            domains=["Corp"],
            cache_mode="cache",
        )
        assert {"Host_v6_Only", "Host_Dual", "Net_v6", "Range_v6"} <= {m.name for m in res_wild.matches}

        # Asset interface ipv6-address search
        res_asset = await search_service.search_objects(
            "2001:0db8:cafe::1",
            mgmt_name="mds1",
            domains=["Corp"],
            types=["gateway"],
            cache_mode="cache",
        )
        assert [m.name for m in res_asset.matches] == ["GW_IPv6"]

        # Strict AF isolation: 10.0.0.1 must NEVER match ::/96, and 2001:db8::1 must NEVER match IPv4 objects
        res_af_v4 = await search_service.search_objects(
            "10.0.0.1",
            mgmt_name="mds1",
            domains=["Corp"],
            cache_mode="cache",
        )
        assert {m.name for m in res_af_v4.matches} == {"Host_v4_Only"}
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-026-3")
@pytest.mark.asyncio
async def test_query_objects_ipv6_subnet_filter_group_by_and_describe_fields() -> None:
    """SCN-CACHE-026-3: query_objects filters via IPv6 ip_subnet, groups by subnet6/mask_length6, and describe_objects exposes IPv6 fields."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = SearchFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    obj_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    svc_service = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    search_service = SearchService(cache=cache, object_service=obj_service, service_cache=svc_service)

    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="n6-a",
                name="Net6_A",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet6="2001:db8:1::",
                mask_length6=48,
            ),
            CPObject(
                uid="n6-b",
                name="Net6_B",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet6="2001:db8:2::",
                mask_length6=48,
            ),
            CPObject(
                uid="h-ds",
                name="Host_DS",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.5.0.1",
                ipv6_address="2001:db8:1::10",
            ),
            CPObject(
                uid="h-v4",
                name="Host_v4",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.5.0.2",
            ),
        ],
        types=["host", "network"],
    )

    try:
        q_sub = await search_service.query_objects(
            mgmt_name="mds1",
            domain_name="Corp",
            ip_subnet="2001:db8::/32",
            cache_mode="cache",
        )
        assert q_sub["total"] == 3
        assert {o["name"] for o in q_sub["objects"]} == {"Net6_A", "Net6_B", "Host_DS"}

        q_grp = await search_service.query_objects(
            mgmt_name="mds1",
            domain_name="Corp",
            types=["network"],
            group_by=["subnet6", "mask_length6"],
            cache_mode="cache",
        )
        assert q_grp["total"] == 2
        assert q_grp["group_by"] == ["subnet6", "mask_length6"]
        assert {(g["subnet6"], g["mask_length6"], g["count"]) for g in q_grp["groups"]} == {
            ("2001:db8:1::", 48, 1),
            ("2001:db8:2::", 48, 1),
        }

        desc = await search_service.describe_objects(mgmt_name="mds1", domain_name="Corp")
        assert {"ipv6_address", "subnet6", "mask_length6"} <= set(desc["filterable_fields"])
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-027-3")
@pytest.mark.asyncio
async def test_local_search_and_lookup_push_sql_filters_and_enforce_scan_cap(tmp_path: Path) -> None:
    """SCN-CACHE-027-3: search_objects/find_object/resolve_group push SQL filters, cap scans, and avoid full-table domain probes."""
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.services.object_service import ObjectService
    from arodonata.core.services.search.service import SearchService

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'search_cap.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        max_cache_scan_rows=100,
    )

    class _NoopApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> Any:
            return None

    class _NoopCoord:
        pass

    obj_svc = ObjectService(api=_NoopApi(), cache=cache, coordinator=_NoopCoord(), settings=settings)  # type: ignore[arg-type]
    search = SearchService(cache=cache, object_service=obj_svc, settings=settings)

    dom_a = [
        CPObject(
            id=f"mds1:DomA:a-{i}",
            mgmt_name="mds1",
            domain_name="DomA",
            uid=f"a-{i}",
            name=f"HostA_{i}",
            type="host",
            ipv4_address=f"10.1.0.{i + 1}",
        )
        for i in range(60)
    ]
    dom_b = [
        CPObject(
            id=f"mds1:DomB:b-{i}",
            mgmt_name="mds1",
            domain_name="DomB",
            uid=f"b-{i}",
            name=f"HostB_{i}",
            type="host",
            ipv4_address=f"10.2.0.{i + 1}",
        )
        for i in range(60)
    ]
    await cache.upsert_objects([*dom_a, *dom_b])

    obj_calls: list[dict[str, Any]] = []
    orig_get_objects = cache.get_objects

    async def _spied_get_objects(*args: Any, **kwargs: Any) -> list[CPObject]:
        obj_calls.append({"args": args, "kwargs": dict(kwargs)})
        return await orig_get_objects(*args, **kwargs)

    cache.get_objects = _spied_get_objects  # type: ignore[method-assign]

    try:
        # 1. Domain-scoped search_objects pushes domain_name + limit=101 and succeeds (60 <= 100)
        res_a = await search.search_objects(
            "HostA_*",
            mgmt_name="mds1",
            domains=["DomA"],
            types=["host"],
            max_depth=0,
            cache_mode="cache",
        )
        assert len(res_a.matches) == 60
        assert obj_calls[-1]["kwargs"]["domain_name"] == "DomA"
        assert obj_calls[-1]["kwargs"]["types"] == ["host"]
        assert obj_calls[-1]["kwargs"]["limit"] == 101

        # 2. Implicit domain detection uses list_distinct_object_domains rather than full get_objects scan
        obj_calls.clear()
        sync_dom, eff_mode = await search.resolve_implicit_domain_mode("mds1", None, "smart")
        assert sync_dom is None and eff_mode == "cache"
        assert obj_calls == []

        # 3. Unscoped search_objects, find_object (CI fallback), and resolve_group_with_members enforce scan_cap (8 > 5)
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.search_objects("Host*", mgmt_name="mds1", max_depth=0, cache_mode="cache")
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.find_object("mds1", None, "NonExistent", cache_mode="cache")
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.resolve_group_with_members("mds1", None, "MissingGrp", cache_mode="cache")
    finally:
        await db.close()


async def _wave4_cap_env(*, cap: int = 100) -> tuple[DatabaseManager, SqlCacheAdapter, SearchService]:
    """Build a `SearchService` on an in-memory cache with a reduced `max_cache_scan_rows` (DA-017)."""
    from arodonata.core.services.asset_service import AssetRefreshService

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        max_cache_scan_rows=cap,
    )
    api = SearchFakeApi()
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
    svc_cache = ServiceCacheService(settings=settings, api=api, cache=cache, coordinator=coord)
    asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord, lock_port=lock_port)
    search = SearchService(
        cache=cache,
        object_service=obj_svc,
        service_cache=svc_cache,
        asset_service=asset_svc,
        settings=settings,
    )
    return db, cache, search


def _wave4_host(idx: int, *, name: str | None = None, tags: list[str] | None = None) -> CPObject:
    return CPObject(
        id=f"mds1:Corp:h-{idx}",
        mgmt_name="mds1",
        domain_name="Corp",
        uid=f"h-{idx}",
        name=name or f"BulkHost{idx}",
        type="host",
        ipv4_address=f"10.77.{idx // 250}.{idx % 250 + 1}",
        tags=tags or ["bulk"],
    )


def _wave4_svc(
    idx: int,
    *,
    port: str = "80",
    protocol: str = "udp",
    name: str | None = None,
    tags: list[str] | None = None,
) -> CPService:
    return CPService(
        id=f"mds1:Corp:s-{idx}",
        mgmt_name="mds1",
        domain_name="Corp",
        uid=f"s-{idx}",
        name=name or f"BulkSvc{idx}",
        type="service-tcp",
        port=port,
        protocol=protocol,
        tags=tags or ["bulk"],
    )


async def _wave4_seed_corp(cache: SqlCacheAdapter) -> None:
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.0.0.1", active_mds_ip="10.0.0.1")]
    )


@pytest.mark.spec("SCN-CACHE-040-1")
async def test_pushdown_selective_predicates_over_scan_cap_return_matches() -> None:
    """SCN-CACHE-040-1: Pushed port/protocol/name_pattern/tags never fail closed on non-matching rows."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)

        # Port + protocol: 150 non-matching services (> cap) with a single 443/tcp row must not raise.
        await cache.replace_domain_objects("mds1", "Corp", [_wave4_host(i) for i in range(60)], types=["host"])
        svcs = [_wave4_svc(i) for i in range(150)]
        svcs.append(_wave4_svc(9998, port="443", protocol="tcp", name="lb443-frontend", tags=["prod"]))
        await cache.replace_domain_services("mds1", "Corp", svcs, types=["service-tcp"])

        by_port = await search.query_objects(mgmt_name="mds1", port="443", cache_mode="cache")
        assert [o["name"] for o in by_port["objects"]] == ["lb443-frontend"]
        by_proto = await search.query_objects(mgmt_name="mds1", protocol="TCP", cache_mode="cache")
        assert [o["name"] for o in by_proto["objects"]] == ["lb443-frontend"]

        # Name pattern: 150 non-matching hosts (> cap) with a single wildcard match.
        hosts = [_wave4_host(i) for i in range(150)]
        hosts.append(_wave4_host(9997, name="web-uniq-host"))
        await cache.replace_domain_objects("mds1", "Corp", hosts, types=["host"])
        by_pattern = await search.query_objects(mgmt_name="mds1", name_pattern="WEB-UNIQ-*", cache_mode="cache")
        assert [o["name"] for o in by_pattern["objects"]] == ["web-uniq-host"]

        # Tags (post-filter stream, case-insensitive any-match): > cap non-matching rows both sides.
        hosts = [_wave4_host(i) for i in range(150)] + [_wave4_host(9996, name="needle-host", tags=["Needle"])]
        svcs = [_wave4_svc(i) for i in range(150)] + [_wave4_svc(9995, name="tagged-svc", tags=["Needle"])]
        await cache.replace_domain_objects("mds1", "Corp", hosts, types=["host"])
        await cache.replace_domain_services("mds1", "Corp", svcs, types=["service-tcp"])
        by_tags = await search.query_objects(
            mgmt_name="mds1", tags=["NEEDLE"], types=["host", "service-tcp"], cache_mode="cache"
        )
        assert sorted(o["name"] for o in by_tags["objects"]) == ["needle-host", "tagged-svc"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-1")
async def test_pushdown_post_filter_budget_fails_closed_on_sparse_matches() -> None:
    """SCN-CACHE-040-1: Sparse post-filter scans exceed the bounded examined-row budget and fail closed."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        # Budget is (cap + 1) * 50 = 5050 examined rows; seed 5101 tag-non-matching hosts with no matches.
        await cache.replace_domain_objects("mds1", "Corp", [_wave4_host(i) for i in range(5101)], types=["host"])
        await cache.replace_domain_services("mds1", "Corp", [], types=["service-tcp"])
        with pytest.raises(ValidationError, match=r"max_scanned_rows \(5050\)"):
            await search.query_objects(mgmt_name="mds1", tags=["Nope"], cache_mode="cache")
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-2")
async def test_pushdown_scan_cap_still_fails_closed_when_matches_exceed_cap() -> None:
    """SCN-CACHE-040-2: Genuinely matching rows beyond the scan cap still raise fail-closed."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        await cache.replace_domain_objects("mds1", "Corp", [_wave4_host(1)], types=["host"])
        await cache.replace_domain_services(
            "mds1",
            "Corp",
            [_wave4_svc(i, port="443", protocol="tcp") for i in range(150)],
            types=["service-tcp"],
        )
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.query_objects(mgmt_name="mds1", port="443", cache_mode="cache")
        with pytest.raises(ValidationError, match="max_cache_scan_rows"):
            await search.query_objects(mgmt_name="mds1", protocol="tcp", cache_mode="cache")
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-3")
async def test_name_pattern_identifier_parity_and_python_only_divergence() -> None:
    """SCN-CACHE-040-3: Composite-ID `name_pattern` matches via pushdown; divergent patterns stay Python-only."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="d2", name="Global", active_ip="10.0.0.1", active_mds_ip="10.0.0.1")]
        )
        await cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject(
                    id="mds1:Corp:tok-h",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="tok-h",
                    name="hidden-host",
                    type="host",
                    ipv4_address="10.80.0.1",
                ),
                CPObject(
                    id="mds1:Corp:g7",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="g7",
                    name="srv7",
                    type="host",
                    ipv4_address="10.80.0.2",
                ),
                CPObject(
                    id="mds1:Corp:uni1",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="uni1",
                    name="СерверLocal",
                    type="host",
                    ipv4_address="10.80.0.3",
                ),
            ],
            types=["host"],
        )
        await cache.replace_domain_services(
            "mds1",
            "Corp",
            [
                CPService(
                    id="mds1:Corp:tok-s",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="tok-s",
                    name="sneaky-svc",
                    type="service-tcp",
                    port="8080",
                    protocol="tcp",
                )
            ],
            types=["service-tcp"],
        )
        await cache.replace_domain_objects(
            "mds1",
            "Global",
            [
                CPObject(
                    id="mds1:Global:glob1",
                    mgmt_name="mds1",
                    domain_name="Global",
                    uid="glob1",
                    name="globshared-host",
                    type="host",
                    ipv4_address="10.80.9.1",
                )
            ],
            types=["host"],
        )

        by_uid_id = await search.query_objects(mgmt_name="mds1", name_pattern="mds1:Corp:tok-h", cache_mode="cache")
        assert [o["name"] for o in by_uid_id["objects"]] == ["hidden-host"]

        by_svc_id = await search.query_objects(
            mgmt_name="mds1", name_pattern="mds1:Corp:tok-s", types=["service-tcp"], cache_mode="cache"
        )
        assert [o["name"] for o in by_svc_id["objects"]] == ["sneaky-svc"]

        by_shared_comp = await search.query_objects(
            mgmt_name="mds1", name_pattern="mds1:Global:globshared-h*", include_global=True, cache_mode="cache"
        )
        assert [o["name"] for o in by_shared_comp["objects"]] == ["globshared-host"]

        # `fnmatch` character-class semantics diverge from SQL `LIKE`; the pattern stays Python-only
        # and must keep matching (never under-fetched by the guard).
        by_class = await search.query_objects(mgmt_name="mds1", name_pattern="srv[0-9]*", cache_mode="cache")
        assert [o["name"] for o in by_class["objects"]] == ["srv7"]

        # Non-ASCII patterns stay Python-only for the same reason (Unicode case folding).
        by_nonascii = await search.query_objects(mgmt_name="mds1", name_pattern="сервер", cache_mode="cache")
        assert [o["name"] for o in by_nonascii["objects"]] == ["СерверLocal"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-4")
async def test_writesession_overlay_stays_visible_and_filtered_under_pushdown() -> None:
    """SCN-CACHE-040-4: Staged items survive pushdown (even without their stale base row) and Python filters."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        await cache.replace_domain_objects("mds1", "Corp", [_wave4_host(1, name="plain-host")], types=["host"])
        await cache.replace_domain_services(
            "mds1", "Corp", [_wave4_svc(i, port="80", protocol="udp") for i in range(150)], types=["service-tcp"]
        )

        ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-040-4", server_ip="10.0.0.1")
        ws.overlay.record_service_upsert(
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="svc-new",
                name="svc-new-443",
                type="service-tcp",
                port="443",
                protocol="tcp",
            )
        )
        # Staged edit of `s-7`: its port-80 base row is excluded by the pushed SQL predicate, but the
        # staged final state must still surface exactly once.
        ws.overlay.record_service_upsert(
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-7",
                name="BulkSvc7",
                type="service-tcp",
                port="443",
                protocol="tcp",
            )
        )
        ws.overlay.record_service_upsert(
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="svc-noise",
                name="svc-noise",
                type="service-tcp",
                port="9991",
                protocol="tcp",
            )
        )
        with write_session_context(ws):
            res = await search.query_objects(mgmt_name="mds1", port="443", cache_mode="cache")
        assert sorted(o["name"] for o in res["objects"]) == ["BulkSvc7", "svc-new-443"]
        assert res["total"] == 2
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-3")
async def test_pushdown_accepted_divergence_sqlite_data_side_unicode_fold_is_documented() -> None:
    """SCN-CACHE-040-3: Pin the accepted SQLite data-side folding divergence (design D2, Gate B WARNING).

    SQLite ``LOWER()`` leaves non-ASCII codepoints unchanged while Python ``str.lower()`` folds
    some of them (Kelvin sign U+212A -> ``k``). A search pattern is only pushed when it is pure
    ASCII, so such a row used to match through the Python-only filter and is now dropped by SQL
    before the authoritative Python filter runs. This is the documented, accepted under-fetch
    exception; the test pins the behavior so any future change to it is a deliberate decision.
    """
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        await cache.replace_domain_objects(
            "mds1",
            "Corp",
            [_wave4_host(1, name="\u212aey-host"), _wave4_host(2, name="plain-host")],
            types=["host"],
        )
        res = await search.query_objects(mgmt_name="mds1", name_pattern="key", cache_mode="cache")
        assert [o["name"] for o in res["objects"]] == []
        assert res["total"] == 0
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-040-5")
async def test_exclude_global_sql_pushdown_prevents_false_scan_cap_errors() -> None:
    """SCN-CACHE-040-5 (DA-018): SQL exclude_global=True pushdown prevents Global rows from tripping scan-cap errors."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await _wave4_seed_corp(cache)
        await cache.upsert_domains(
            [
                DomainInfo(
                    id="mds1:Global",
                    mgmt_name="mds1",
                    uid="dom-global",
                    name="Global",
                    domain_type="global domain",
                )
            ]
        )
        # Seed >100 Global objects, services, and assets alongside 2 Corp rows of each
        global_objs = [
            CPObject(
                id=f"mds1:Global:g-host-{i}",
                object_id=f"mds1:Global:GHost{i}",
                uid=f"g-host-{i}",
                name=f"GHost{i}",
                type="host",
                mgmt_name="mds1",
                domain_name="Global",
                ipv4_address=f"10.99.{i // 250}.{i % 250 + 1}",
            )
            for i in range(105)
        ]
        corp_objs = [
            CPObject(
                id="mds1:Corp:c-host-1",
                object_id="mds1:Corp:CorpWeb1",
                uid="c-host-1",
                name="CorpWeb1",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.1.1.1",
            ),
            CPObject(
                id="mds1:Corp:c-host-2",
                object_id="mds1:Corp:CorpWeb2",
                uid="c-host-2",
                name="CorpWeb2",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.1.1.2",
            ),
        ]
        global_svcs = [
            CPService(
                id=f"mds1:Global:g-svc-{i}",
                service_id=f"mds1:Global:GSvc{i}",
                uid=f"g-svc-{i}",
                name=f"GSvc{i}",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Global",
                port=str(2000 + i),
                protocol="tcp",
            )
            for i in range(105)
        ]
        corp_svcs = [
            CPService(
                id="mds1:Corp:c-svc-1",
                service_id="mds1:Corp:CorpSvc1",
                uid="c-svc-1",
                name="CorpSvc1",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="8443",
                protocol="tcp",
            )
        ]
        global_assets = [
            Asset(
                id=f"mds1:Global:g-gw-{i}",
                asset_id=f"mds1:Global:GGw{i}",
                uid=f"g-gw-{i}",
                name=f"GGw{i}",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Global",
                ipv4_address=f"10.88.0.{i + 1}",
            )
            for i in range(105)
        ]
        corp_assets = [
            Asset(
                id="mds1:Corp:c-gw-1",
                asset_id="mds1:Corp:CorpGw1",
                uid="c-gw-1",
                name="CorpGw1",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.1.1.254",
            )
        ]
        await cache.replace_domain_objects("mds1", "Global", global_objs, types=["host"])
        await cache.replace_domain_objects("mds1", "Corp", corp_objs, types=["host"])
        await cache.replace_domain_services("mds1", "Global", global_svcs, types=["service-tcp"])
        await cache.replace_domain_services("mds1", "Corp", corp_svcs, types=["service-tcp"])
        await cache.replace_domain_assets("mds1", "Global", global_assets)
        await cache.replace_domain_assets("mds1", "Corp", corp_assets)

        # 1. query_objects(include_global=False) succeeds across objects, services, and assets
        q_obj = await search.query_objects(mgmt_name="mds1", include_global=False, cache_mode="cache")
        assert q_obj["total"] == 2
        assert all(item["domain_name"] == "Corp" for item in q_obj["objects"])

        q_svc = await search.query_objects(
            mgmt_name="mds1", types=["service-tcp"], include_global=False, cache_mode="cache"
        )
        assert q_svc["total"] == 1
        assert [item["name"] for item in q_svc["objects"]] == ["CorpSvc1"]

        q_asset = await search.query_objects(
            mgmt_name="mds1", types=["simple-gateway"], include_global=False, cache_mode="cache"
        )
        assert q_asset["total"] == 1
        assert [item["name"] for item in q_asset["objects"]] == ["CorpGw1"]

        # 2. describe_objects(include_global=False) succeeds without false scan-cap error
        d_res = await search.describe_objects(mgmt_name="mds1", include_global=False)
        assert d_res["total_objects"] == 2
        assert d_res["total_services"] == 1
        assert d_res["total_assets"] == 1
        assert d_res["domains"] == ["Corp"]

        # 3. search_objects(..., include_global=False) succeeds for both objects and assets
        s_obj = await search.search_objects("10.1.1.1", mgmt_name="mds1", include_global=False, cache_mode="cache")
        assert [m.name for m in s_obj.matches] == ["CorpWeb1"]

        s_asset = await search.search_objects(
            "10.1.1.254",
            mgmt_name="mds1",
            types=["simple-gateway"],
            include_global=False,
            cache_mode="cache",
        )
        assert [m.name for m in s_asset.matches] == ["CorpGw1"]

        # 4. Fallback find helpers (_get_services_for_find / _get_assets_for_find) push exclude_global=True
        search_no_sub = SearchService(
            settings=search._settings,
            cache=cache,
            object_service=search._object_service,
            service_cache=None,
            asset_service=None,
        )
        found_svcs = await search_no_sub._get_services_for_find(
            mgmt_name="mds1", domain=None, types=None, include_global=False, limit=5
        )
        assert [s.name for s in found_svcs] == ["CorpSvc1"]
        found_assets = await search_no_sub._get_assets_for_find(
            mgmt_name="mds1", domain=None, types=None, include_global=False, limit=5
        )
        assert [a.name for a in found_assets] == ["CorpGw1"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-030-2")
@pytest.mark.spec("SCN-CACHE-031-3")
async def test_search_service_no_service_cache_limit_after_overlay_parity() -> None:
    """DA-027: `SearchService(service_cache=None)` applies `limit` after active `WriteSession` overlay."""
    db, cache, search = await _wave4_cap_env(cap=100)
    try:
        await cache.replace_domain_services(
            "mds1",
            "Corp",
            [
                CPService(
                    id="mds1:Corp:svc-1",
                    service_id="mds1:Corp:SvcDeleted",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="svc-1",
                    name="SvcDeleted",
                    type="service-tcp",
                    port="81",
                    protocol="tcp",
                    raw_data={"uid": "svc-1", "name": "SvcDeleted", "type": "service-tcp", "port": "81"},
                ),
                CPService(
                    id="mds1:Corp:svc-2",
                    service_id="mds1:Corp:SvcKept",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="svc-2",
                    name="SvcKept",
                    type="service-tcp",
                    port="82",
                    protocol="tcp",
                    raw_data={"uid": "svc-2", "name": "SvcKept", "type": "service-tcp", "port": "82"},
                ),
            ],
            types=["service-tcp"],
        )

        search_no_sub = SearchService(
            settings=search._settings,
            cache=cache,
            object_service=search._object_service,
            service_cache=None,
            asset_service=None,
        )

        overlay = SessionOverlay(mgmt_name="mds1", domain_name="Corp")
        overlay.record_service_delete(uid="svc-1", name="SvcDeleted")
        ws = WriteSession(
            mgmt_name="mds1",
            domain_name="Corp",
            sid="s-da027",
            server_ip="10.1.0.1",
            overlay=overlay,
        )

        with write_session_context(ws):
            found = await search_no_sub._get_services_for_find(
                mgmt_name="mds1",
                domain="Corp",
                types=["service-tcp"],
                include_global=False,
                limit=1,
            )

        # If `limit=1` were pushed to SQL before applying the overlay tombstone on `svc-1`,
        # the result would be empty instead of returning the surviving `svc-2`.
        assert [s.name for s in found] == ["SvcKept"]
    finally:
        await db.close()
