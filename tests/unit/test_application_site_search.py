"""Unit tests for application-site, category, and site-group sync, mapping, and search."""

from __future__ import annotations

import pytest

from arodonata.adapters.storage.cache.mappers import _cp_object_to_row, _record_to_cp_object
from arodonata.adapters.storage.tables import CPObjectRecord
from arodonata.core.models.common import (
    APPLICATION_SITE_OBJECT_TYPES,
    DEFAULT_OBJECT_TYPES,
    normalize_object_type,
    partition_entity_types,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.services.object_service import resolve_object_query_command
from arodonata.core.services.search.terms import (
    classify_search_term,
    matches_classified_term,
    resolve_group_memberships,
    unescape_cp_regex_url,
)


@pytest.mark.spec("SCN-CACHE-013-4")
def test_default_object_types_aliases_and_show_commands() -> None:
    assert DEFAULT_OBJECT_TYPES == (
        "host",
        "network",
        "address-range",
        "group",
        "dns-domain",
    )
    assert APPLICATION_SITE_OBJECT_TYPES == (
        "application-site",
        "application-site-category",
        "application-site-group",
    )
    for app_type in APPLICATION_SITE_OBJECT_TYPES:
        assert app_type not in DEFAULT_OBJECT_TYPES

    assert normalize_object_type("app-site") == "application-site"
    assert normalize_object_type("site-category") == "application-site-category"
    assert normalize_object_type("app-site-group") == "application-site-group"

    assert resolve_object_query_command("application-site") == ("show-application-sites", {})
    assert resolve_object_query_command("application-site-category") == (
        "show-application-site-categories",
        {},
    )
    assert resolve_object_query_command("application-site-group") == (
        "show-application-site-groups",
        {},
    )

    part = partition_entity_types(["app-site", "site-category", "site-group", "host"])
    assert part.object_types == [
        "application-site",
        "application-site-category",
        "application-site-group",
        "host",
    ]


@pytest.mark.spec("SCN-CACHE-013-4")
def test_cp_object_round_trip_hydrates_categories_urls_and_groups() -> None:
    raw = {
        "uid": "site-win-1",
        "name": "MS_Windows_Update",
        "type": "application-site",
        "primary-category": "Windows_Updates_Cat",
        "additional-categories": ["OS_Updates", {"name": "Trusted_Vendors"}],
        "url-list": [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"],
        "urls-defined-as-regular-expression": True,
        "description": "Windows Update endpoints",
        "groups": [{"name": "AppSiteGrp_OS", "uid": "asg-1"}],
        "domain": {"name": "DomA"},
    }
    obj = CPObject.from_cp_dict("mds1", "DomA", raw)
    assert obj.primary_category == "Windows_Updates_Cat"
    assert obj.additional_categories == ["OS_Updates", "Trusted_Vendors"]
    assert obj.url_list == [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"]
    assert obj.urls_defined_as_regular_expression is True
    assert obj.description == "Windows Update endpoints"
    assert obj.groups == ["AppSiteGrp_OS"]

    row = _cp_object_to_row(obj)
    rec = CPObjectRecord(**row)
    restored = _record_to_cp_object(rec)
    assert restored.primary_category == "Windows_Updates_Cat"
    assert restored.additional_categories == ["OS_Updates", "Trusted_Vendors"]
    assert restored.url_list == [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"]
    assert restored.urls_defined_as_regular_expression is True
    assert restored.description == "Windows Update endpoints"
    assert restored.groups == ["AppSiteGrp_OS"]


@pytest.mark.spec("SCN-CACHE-013-4")
def test_matches_classified_term_handles_raw_and_unescaped_urls_and_categories() -> None:
    assert unescape_cp_regex_url(r"\.windowsupdate\.com") == ".windowsupdate.com"
    assert unescape_cp_regex_url(r"\/windows\.com") == "/windows.com"

    site = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "site-1",
            "name": "Custom_Win_Site",
            "type": "application-site",
            "primary-category": "Windows_Updates_Cat",
            "additional-categories": ["Patch_Management"],
            "url-list": [r"\.windowsupdate\.com", r"\/download\.windows\.com"],
            "urls-defined-as-regular-expression": True,
            "description": "Microsoft patch hosts",
        },
    )

    # Substring matches unescaped regex dot and raw regex string
    assert matches_classified_term(site, classify_search_term(".windowsupdate.com")) is True
    assert matches_classified_term(site, classify_search_term(".windows")) is True
    assert matches_classified_term(site, classify_search_term(r"\.windowsupdate\.com")) is True
    # Wildcard matches unescaped pattern
    assert matches_classified_term(site, classify_search_term("*.windowsupdate.*")) is True
    # Exact match hits unescaped URL and categories
    assert matches_classified_term(site, classify_search_term(".windowsupdate.com"), exact_match=True) is True
    assert matches_classified_term(site, classify_search_term("Windows_Updates_Cat"), exact_match=True) is True
    assert matches_classified_term(site, classify_search_term("Patch_Management"), exact_match=True) is True
    # Description substring matches when not exact
    assert matches_classified_term(site, classify_search_term("patch hosts"), exact_match=False) is True
    assert matches_classified_term(site, classify_search_term("patch hosts"), exact_match=True) is False


@pytest.mark.spec("SCN-CACHE-013-4")
def test_resolve_group_memberships_traverses_site_groups_and_categories() -> None:
    site = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "site-1",
            "name": "MS_Windows_Update",
            "type": "application-site",
            "primary-category": "Windows_Updates_Cat",
            "url-list": [r"\.windowsupdate\.com"],
        },
    )
    category = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "cat-1",
            "name": "Windows_Updates_Cat",
            "type": "application-site-category",
        },
    )
    site_grp = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "asg-1",
            "name": "Allowed_OS_Updates_Grp",
            "type": "application-site-group",
            "members": ["cat-1"],
        },
    )

    memberships = resolve_group_memberships([site], [site, category, site_grp], max_depth=3)
    assert "site-1" in memberships
    nodes = memberships["site-1"]
    assert [(n.uid, n.depth) for n in nodes] == [("cat-1", 1), ("asg-1", 2)]


@pytest.mark.spec("SCN-CACHE-006-3")
@pytest.mark.asyncio
async def test_custom_default_object_types_propagates_to_sync_and_search() -> None:
    """SCN-CACHE-006-3: settings.default_object_types drives ObjectService and SearchService defaults."""
    from collections.abc import Awaitable
    from typing import Any

    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.context import AuthContext
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services import DomainService, DomainSyncCoordinator, ObjectService, SearchService

    class _AppSiteFakeApi:
        def __init__(self) -> None:
            self.query_calls: list[str] = []
            self.query_data: dict[str, list[dict[str, Any]]] = {
                "show-hosts": [
                    {"uid": "h-1", "name": "web-01", "type": "host", "ipv4-address": "10.1.1.10"},
                ],
                "show-groups": [
                    {"uid": "g-1", "name": "grp-web", "type": "group", "members": ["h-1"]},
                ],
                "show-application-sites": [
                    {
                        "uid": "site-1",
                        "name": "MS_Windows_Update",
                        "type": "application-site",
                        "primary-category": "Windows_Updates_Cat",
                        "url-list": [r"\.windowsupdate\.com"],
                        "urls-defined-as-regular-expression": True,
                    }
                ],
                "show-application-site-categories": [
                    {"uid": "cat-1", "name": "Windows_Updates_Cat", "type": "application-site-category"},
                ],
                "show-application-site-groups": [
                    {
                        "uid": "asg-1",
                        "name": "Allowed_OS_Updates_Grp",
                        "type": "application-site-group",
                        "members": ["cat-1"],
                    }
                ],
            }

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
                    data={"uid": "sess-app-1", "publish-time": {"iso-8601": "2026-12-03T12:00:00Z"}},
                )
            if command == "show-session":
                return ApiCallResult(success=True, data={"locks": 0, "changes": 0, "number-of-published-changes": 0})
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

        def logout_sid(self, mgmt_name: str, sid: str, *, server_ip: str | None = None) -> Awaitable[bool]:
            async def _noop() -> bool:
                return True

            return _noop()

        async def close(self, *, logout: bool | None = None) -> None:
            return None

    # 1. Opt-in settings.default_object_types including APPLICATION_SITE_OBJECT_TYPES
    db1 = DatabaseManager()
    await db1.initialize()
    cache1 = SqlCacheAdapter(db1)
    lock1 = SqlLockAdapter(db1)
    api1 = _AppSiteFakeApi()
    settings1 = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=300,
        default_object_types=[*DEFAULT_OBJECT_TYPES, *APPLICATION_SITE_OBJECT_TYPES],
    )
    dom_svc1 = DomainService(settings=settings1, api=api1, cache=cache1, lock_port=lock1)
    dom_svc1.tracker.mark_refreshed("mds1")
    await cache1.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
    coord1 = DomainSyncCoordinator(settings=settings1, api=api1, cache=cache1, lock_port=lock1, domain_service=dom_svc1)
    obj_svc1 = ObjectService(settings=settings1, api=api1, cache=cache1, coordinator=coord1)
    search_svc1 = SearchService(cache=cache1, object_service=obj_svc1)

    try:
        res_default = await search_svc1.search_objects(".windowsupdate.com", mgmt_name="mds1", cache_mode="smart")
        assert [m.name for m in res_default.matches] == ["MS_Windows_Update"]
        assert [(n.uid, n.depth) for n in res_default.memberships["site-1"]] == [("cat-1", 1), ("asg-1", 2)]
        assert "show-application-sites" in api1.query_calls
        assert "show-application-site-categories" in api1.query_calls
        assert "show-application-site-groups" in api1.query_calls

        # Explicit types=["host"] still overrides settings.default_object_types
        api1.query_calls.clear()
        hosts_only = await obj_svc1.get_objects("mds1", "Corp", types=["host"], cache_mode="force")
        assert [h.name for h in hosts_only] == ["web-01"]
        assert api1.query_calls == ["show-hosts"]
    finally:
        await db1.close()

    # 2. Narrowed default_object_types=["host", "group"] + explicit types=["application-site"] with max_depth=2
    db2 = DatabaseManager()
    await db2.initialize()
    cache2 = SqlCacheAdapter(db2)
    lock2 = SqlLockAdapter(db2)
    api2 = _AppSiteFakeApi()
    settings2 = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=300,
        default_object_types=["host", "group"],
    )
    dom_svc2 = DomainService(settings=settings2, api=api2, cache=cache2, lock_port=lock2)
    dom_svc2.tracker.mark_refreshed("mds1")
    await cache2.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
    coord2 = DomainSyncCoordinator(settings=settings2, api=api2, cache=cache2, lock_port=lock2, domain_service=dom_svc2)
    obj_svc2 = ObjectService(settings=settings2, api=api2, cache=cache2, coordinator=coord2)
    search_svc2 = SearchService(cache=cache2, object_service=obj_svc2)

    try:
        outcome = await obj_svc2.refresh_objects(mgmt_name="mds1", mode="smart")
        assert outcome.total_items == 2
        assert set(api2.query_calls) == {"show-hosts", "show-groups"}

        # Searching types=["application-site"] with max_depth=2 auto-syncs category and site-group for membership traversal
        api2.query_calls.clear()
        res_app = await search_svc2.search_objects(
            ".windowsupdate.com",
            mgmt_name="mds1",
            types=["application-site"],
            max_depth=2,
            cache_mode="smart",
        )
        assert [m.name for m in res_app.matches] == ["MS_Windows_Update"]
        assert [(n.uid, n.depth) for n in res_app.memberships["site-1"]] == [("cat-1", 1), ("asg-1", 2)]
        assert set(api2.query_calls) == {
            "show-application-sites",
            "show-application-site-categories",
            "show-application-site-groups",
        }
    finally:
        await db2.close()
