"""Unit tests for `HybridStateReader` (`src/arodonata/cpcrud/state_reader.py`)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.cpcrud.models import DomainStamp
from arodonata.cpcrud.state_reader import HybridStateReader, StateLookupError, normalize_mask_length


class ReaderFakeApi:
    """Configurable `ApiPort` double for `HybridStateReader` unit tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None, str | None]] = []
        self.queries: list[tuple[str, str, str | None]] = []
        self.query_payloads: list[dict[str, Any] | None] = []
        self.fail_api_call: bool = False
        self.paging_inconsistent: bool = False
        self.unrecognized_show_objects: bool = False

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
        self.calls.append((mgmt_name, command, payload, domain))
        if self.fail_api_call:
            return ApiCallResult(
                success=False,
                status_code=500,
                error_code="generic_err",
                error_message="Backend API timeout",
            )
        if command == "show-host" and payload and payload.get("name") == "live-host-1":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "h-live-1",
                    "name": "live-host-1",
                    "type": "host",
                    "ipv4-address": "10.20.1.1",
                },
            )
        if command == "show-service-tcp" and payload and payload.get("name") == "live-tcp-9000":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "s-live-9000",
                    "name": "live-tcp-9000",
                    "type": "service-tcp",
                    "port": "9000",
                    "protocol": "tcp",
                },
            )
        if command == "show-application-site" and payload and payload.get("name") == "Site_baidu.com":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "site-baidu-1",
                    "name": "Site_baidu.com",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                    "urls-defined-as-regular-expression": True,
                },
            )
        return ApiCallResult(
            success=False,
            status_code=404,
            error_code="generic_err_object_not_found",
            error_message="Requested object [not_found] not found",
        )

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
        self.queries.append((mgmt_name, command, domain))
        self.query_payloads.append(payload)
        if self.paging_inconsistent:
            return ApiQueryResult(
                success=False,
                code="paging_inconsistent",
                error_message="Concurrent publish detected during pagination",
            )
        if command == "show-objects":
            if self.unrecognized_show_objects:
                return ApiQueryResult(
                    success=False,
                    code="generic_err_command_not_recognized",
                    error_message="Command [show-objects] not recognized",
                )
            req_type = str((payload or {}).get("type") or "")
            filter_needle = str((payload or {}).get("filter") or "")
            if req_type == "host" and filter_needle in "10.20.1.1":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "h-live-1",
                            "name": "live-host-1",
                            "type": "host",
                            "ipv4-address": "10.20.1.1",
                        }
                    ],
                    total=1,
                )
            if req_type == "service-tcp" and filter_needle in "9000":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "s-live-9000",
                            "name": "live-tcp-9000",
                            "type": "service-tcp",
                            "port": "9000",
                            "protocol": "tcp",
                        }
                    ],
                    total=1,
                )
            return ApiQueryResult(success=True, objects=[], total=0)
        if command == "show-hosts":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "h-live-1",
                        "name": "live-host-1",
                        "type": "host",
                        "ipv4-address": "10.20.1.1",
                    }
                ],
                total=1,
            )
        if command == "show-services-tcp":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "s-live-9000",
                        "name": "live-tcp-9000",
                        "type": "service-tcp",
                        "port": "9000",
                        "protocol": "tcp",
                    }
                ],
                total=1,
            )
        if command == "show-application-sites":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "site-baidu-1",
                        "name": "Site_baidu.com",
                        "type": "application-site",
                        "primary-category": "Custom_Application_Site",
                        "url-list": [r"\.baidu\.com", r"\/baidu\.com"],
                        "urls-defined-as-regular-expression": True,
                    }
                ],
                total=1,
            )
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sid", "10.0.0.1"

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.spec("SCN-CPCRUD-003-4")
@pytest.mark.asyncio
async def test_hybrid_state_reader_uses_cache_when_stamp_matches_and_falls_back_when_stale() -> None:
    """`HybridStateReader` reads from `arodonata_objects` / `arodonata_services` when `domain_sync_state` matches `DomainStamp`, and falls back to live API calls otherwise."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()

    pub_at = datetime(2026, 10, 24, 8, 0, 0)
    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        last_session_uid="sess-pub-100",
        last_published_at=pub_at,
        readable=True,
    )

    # Seed cache with a host and a service-tcp, and mark only ("objects", "host") as fresh matching stamp
    await cache.upsert_objects(
        [
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-cached-1",
                name="cached-host-1",
                type="host",
                ipv4_address="10.10.1.1",
            )
        ]
    )
    await cache.upsert_services(
        [
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-cached-8080",
                name="cached-tcp-8080",
                type="service-tcp",
                port="8080",
            )
        ]
    )
    global_stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Global",
        last_session_uid="sess-pub-100",
        last_published_at=pub_at,
        readable=True,
    )
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="objects",
            item_type="host",
            last_session_uid="sess-pub-100",
            last_published_at=pub_at,
            status="ok",
        )
    )
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Global",
            scope="objects",
            item_type="host",
            last_session_uid="sess-pub-100",
            last_published_at=pub_at,
            status="ok",
        )
    )
    # Service slice has an older session UID -> stale!
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="services",
            item_type="service-tcp",
            last_session_uid="sess-pub-099",
            last_published_at=pub_at,
            status="ok",
        )
    )

    reader = HybridStateReader(
        api=api,
        cache=cache,
        domain_stamps={stamp.key: stamp, global_stamp.key: global_stamp},
    )

    # 1. Host slice matches stamp -> served from SQLite cache with ZERO live API calls
    host = await reader.get_object_by_name("mds1", "Corp", "host", "cached-host-1")
    assert host is not None and host.uid == "h-cached-1"
    hosts_by_ip = await reader.find_host_by_ip("mds1", "Corp", "10.10.1.1")
    assert [h.name for h in hosts_by_ip] == ["cached-host-1"]
    assert api.calls == []
    assert api.queries == []

    # 2. Service slice has mismatched session UID -> falls back to live API calls
    svc = await reader.get_service_by_name("mds1", "Corp", "service-tcp", "live-tcp-9000")
    assert svc is not None and svc.uid == "s-live-9000"
    assert len(api.calls) == 1 and api.calls[0][1] == "show-service-tcp"

    svcs_by_port = await reader.find_service_by_port("mds1", "Corp", "service-tcp", "9000")
    assert [s.name for s in svcs_by_port] == ["live-tcp-9000"]
    assert len(api.queries) == 1 and api.queries[0][1] == "show-objects"
    assert api.query_payloads[0] == {"type": "service-tcp", "filter": "9000"}

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-004-3")
@pytest.mark.asyncio
async def test_hybrid_state_reader_raises_state_lookup_error_on_api_or_paging_failure() -> None:
    """`HybridStateReader` raises `StateLookupError` on API errors or `paging_inconsistent`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()

    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        last_session_uid="sess-pub-100",
        readable=True,
    )
    reader = HybridStateReader(api=api, cache=cache, domain_stamps={stamp.key: stamp})

    api.fail_api_call = True
    with pytest.raises(StateLookupError, match="Backend API timeout"):
        await reader.get_object_by_name("mds1", "Corp", "host", "any-host")

    api.fail_api_call = False
    api.paging_inconsistent = True
    with pytest.raises(StateLookupError, match="Concurrent publish detected"):
        await reader.find_host_by_ip("mds1", "Corp", "10.20.1.1")

    await db.close()


def test_normalize_mask_length_handles_prefix_and_dotted_quad() -> None:
    """`normalize_mask_length` converts prefix ints/strings and dotted-quad subnet masks."""
    assert normalize_mask_length(24) == 24
    assert normalize_mask_length("16") == 16
    assert normalize_mask_length(None, "255.255.255.0") == 24
    assert normalize_mask_length(None, "255.255.255.252") == 30
    assert normalize_mask_length(None, "invalid-mask") is None


@pytest.mark.asyncio
async def test_hybrid_state_reader_application_site_lookup_and_find_objects_by_value() -> None:
    """`HybridStateReader` looks up `application-site` by name and matches by normalized `url-list` and regex flag."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()

    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        last_session_uid="sess-pub-100",
        readable=True,
    )
    reader = HybridStateReader(api=api, cache=cache, domain_stamps={stamp.key: stamp})

    site = await reader.get_object_by_name("mds1", "Corp", "application-site", "Site_baidu.com")
    assert site is not None
    assert site.uid == "site-baidu-1"
    assert site.primary_category == "Custom_Application_Site"
    assert site.urls_defined_as_regular_expression is True
    assert set(site.url_list) == {r"\/baidu\.com", r"\.baidu\.com"}

    matches = await reader.find_objects_by_value(
        "mds1",
        "Corp",
        obj_type="application-site",
        url_list=[r"\/baidu\.com", r"\.baidu\.com"],
        urls_defined_as_regular_expression=True,
    )
    assert [m.name for m in matches] == ["Site_baidu.com"]

    # Mismatched regex flag does not match
    no_matches = await reader.find_objects_by_value(
        "mds1",
        "Corp",
        obj_type="application-site",
        url_list=[r"\/baidu\.com", r"\.baidu\.com"],
        urls_defined_as_regular_expression=False,
    )
    assert no_matches == []

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-004-1", "SCN-CPCRUD-004-3")
@pytest.mark.asyncio
async def test_hybrid_state_reader_cold_show_objects_overlay_and_unrecognized_fallback() -> None:
    """Cold-cache value lookups merge intra-plan virtual overlays and fall back cleanly on `generic_err_command_not_recognized`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()
    reader = HybridStateReader(api=api, cache=cache)

    # Virtual creation before server lookup is visible to cold `find_host_by_ip` and `find_service_by_port`
    reader.record_virtual_object(
        CPObject(
            mgmt_name="mds1",
            domain_name="Corp",
            uid="",
            name="virt-host-99",
            type="host",
            ipv4_address="192.0.2.99",
        )
    )
    virt_hosts = await reader.find_host_by_ip("mds1", "Corp", "192.0.2.99")
    assert [h.name for h in virt_hosts] == ["virt-host-99"]
    assert api.queries == [("mds1", "show-objects", "Corp")]
    assert api.query_payloads[0] == {"type": "host", "filter": "192.0.2.99", "ip-only": True}

    # Virtual deletion suppresses a live `show-objects` match
    reader.record_virtual_object_delete("mds1", "Corp", obj_type="host", uid="h-live-1", name="live-host-1")
    deleted_hosts = await reader.find_host_by_ip("mds1", "Corp", "10.20.1.1")
    assert deleted_hosts == []

    # Legacy/custom adapter returning `generic_err_command_not_recognized` falls back to `show-hosts` / `show-services-tcp`
    api2 = ReaderFakeApi()
    api2.unrecognized_show_objects = True
    reader2 = HybridStateReader(api=api2, cache=cache)
    fallback_hosts = await reader2.find_host_by_ip("mds1", "Corp", "10.20.1.1")
    assert [h.name for h in fallback_hosts] == ["live-host-1"]
    assert [q[1] for q in api2.queries] == ["show-objects", "show-hosts"]

    fallback_svcs = await reader2.find_service_by_port("mds1", "Corp", "service-tcp", "9000")
    assert [s.name for s in fallback_svcs] == ["live-tcp-9000"]
    assert [q[1] for q in api2.queries] == ["show-objects", "show-hosts", "show-objects", "show-services-tcp"]

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-016-1")
@pytest.mark.asyncio
async def test_unified_state_reader_exact_service_name_and_shared_staged_inverse_helpers() -> None:
    """Verify exact service name filtering, shared adopted staged-session logout shielding, and `_copy_prior_fields`."""
    from arodonata.core.models.common import ApiCallResult, utc_now
    from arodonata.core.models.services import CPService
    from arodonata.cpcrud.executor import Executor
    from arodonata.cpcrud.inverse import _copy_prior_fields, build_inverse_template
    from arodonata.cpcrud.models import DomainStamp, Outcome, Plan, PlannedAction, StagedSessionInfo

    # 1. Exact service name guard rejects mismatched cache results (matching get_object_by_name)
    class _MismatchedServiceCache:
        async def get_sync_state(self, mgmt_name: str, domain_name: str, scope: str, item_type: str) -> Any:
            return DomainSyncState(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                scope=scope,  # type: ignore[arg-type]
                item_type=item_type,
                status="ok",
                synced_at=utc_now(),
                last_session_uid="sess-1",
                last_published_at=utc_now(),
            )

        async def get_services(self, **kwargs: Any) -> list[CPService]:
            return [
                CPService(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="svc-wrong",
                    name="TCP_8080",
                    type="service-tcp",
                    port="8080",
                )
            ]

    now = utc_now()

    class _SyncFixedCache(_MismatchedServiceCache):
        async def get_sync_state(self, mgmt_name: str, domain_name: str, scope: str, item_type: str) -> Any:
            return DomainSyncState(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                scope=scope,  # type: ignore[arg-type]
                item_type=item_type,
                status="ok",
                synced_at=now,
                last_session_uid="sess-1",
                last_published_at=now,
            )

    stamp = DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        readable=True,
        last_session_uid="sess-1",
        last_published_at=now,
        captured_at=now,
    )
    reader = HybridStateReader(
        api=ReaderFakeApi(),
        cache=_SyncFixedCache(),  # type: ignore[arg-type]
        domain_stamps={"mds1:Corp": stamp},
    )
    assert await reader.get_service_by_name("mds1", "Corp", "service-tcp", "TCP_80") is None

    # 2. Shared _run_on_adopted_staged_session shields logout_sid across publish and discard failures
    #    and clears dead SIDs from _staged_sessions via notify_sid_logged_out
    logged_out: list[str] = []

    class _StagedFailApi:
        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
        ) -> ApiCallResult:
            if command == "show-session":
                uid = "sess-uid-2" if kw.get("sid") == "orig-sid-2" else "sess-uid-1"
                return ApiCallResult(success=True, status_code=200, data={"uid": uid, "state": "open"})
            raise RuntimeError(f"boom with orig-sid-1 and orig-sid-2 on {command}")

        async def logout_sid(self, mgmt_name: str, sid: str, server_ip: str | None = None) -> None:
            logged_out.append(sid)

    executor = Executor(api=_StagedFailApi())  # type: ignore[arg-type]
    disc_entry = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        session_uid="sess-uid-1",
        sid="orig-sid-1",
        server_ip="10.0.0.1",
        session_name="staged-1",
        baseline_session_uid=None,
        baseline_published_at=None,
    )
    pub_entry = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        session_uid="sess-uid-2",
        sid="orig-sid-2",
        server_ip="10.0.0.1",
        session_name="staged-2",
        baseline_session_uid=None,
        baseline_published_at=None,
    )
    executor._staged_sessions[("mds1", "Corp", "sess-uid-1")] = disc_entry
    executor._staged_sessions[("mds1", "Corp", "sess-uid-2")] = pub_entry

    disc_res = await executor.discard_staged_session("mds1", "Corp", session_uid="sess-uid-1", allow_foreign=True)
    assert disc_res.success is False
    assert disc_res.error_code == "discard_failed"
    assert "orig-sid-1" not in (disc_res.error_message or "")
    assert "orig-sid-1" in logged_out
    assert not disc_entry.sid

    logged_out.clear()
    pub_events = [
        ev
        async for ev in executor.stream_publish_staged_session(
            "mds1", "Corp", session_uid="sess-uid-2", allow_foreign=True, allow_stale=True
        )
    ]
    assert executor._last_staged_publish_result is not None
    assert executor._last_staged_publish_result.error_code == "publish_failed"
    assert "orig-sid-2" not in (executor._last_staged_publish_result.error_message or "")
    assert pub_events[-1].phase == "failed"
    assert "orig-sid-2" in logged_out
    assert not pub_entry.sid

    # 3. _copy_prior_fields & build_inverse_template preserve prior field rollback
    op: dict[str, Any] = {}
    _copy_prior_fields(op, {"port": "8443", "comments": None, "color": "blue"}, ("port", "comments", "color"))
    assert op == {"port": "8443", "color": "blue"}

    inv_plan = Plan(
        created_at=now,
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="host",
                name="H1",
                outcome=Outcome.UPDATE,
                target_uid="uid-h1",
                prior_state={"name": "H1", "ipv4-address": "10.0.0.1", "color": "green"},
            )
        ],
    )
    inv_tpl = build_inverse_template(inv_plan)
    assert "objects" not in inv_tpl
    assert inv_tpl["operations"][0]["ipv4-address"] == "10.0.0.1"
    assert inv_tpl["operations"][0]["color"] == "green"


@pytest.mark.spec("SCN-CPCRUD-025-1")
@pytest.mark.asyncio
async def test_hybrid_state_reader_fresh_local_cache_falls_back_to_global_cache_and_live() -> None:
    """Fresh local MDSM cache resolves inherited Global entities via fresh Global cache or live lookup fallback."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        pub_at = datetime(2026, 10, 24, 8, 0, 0)

        class _GlobalAwareApi(ReaderFakeApi):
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
                self.calls.append((mgmt_name, command, payload, domain))
                if command == "show-dns-domain" and payload and payload.get("name") == ".live-global.com":
                    return ApiCallResult(
                        success=True,
                        data={
                            "uid": "dd-live-global",
                            "name": ".live-global.com",
                            "type": "dns-domain",
                            "is-sub-domain": False,
                            "domain": {"name": "Global"},
                        },
                    )
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message="Not found",
                )

        api = _GlobalAwareApi()

        # Seed local Corp (fresh) + Global (fresh) caches
        await cache.upsert_objects(
            [
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="dd-local-override",
                    name=".override.com",
                    type="dns-domain",
                    is_sub_domain=True,
                ),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="dd-global-override",
                    name=".override.com",
                    type="dns-domain",
                    is_sub_domain=False,
                ),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="dd-global-baidu",
                    name=".baidu.com",
                    type="dns-domain",
                    is_sub_domain=False,
                ),
            ]
        )
        await cache.upsert_services(
            [
                CPService(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="svc-global-443",
                    name="Global_HTTPS",
                    type="service-tcp",
                    port="443",
                )
            ]
        )
        for dom_name in ("Corp", "Global", SYSTEM_DOMAIN_KEY):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom_name,
                    scope="objects",
                    item_type="dns-domain",
                    last_session_uid="sess-1",
                    last_published_at=pub_at,
                    status="ok",
                )
            )
        for dom_name in ("Corp", "Global"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom_name,
                    scope="services",
                    item_type="service-tcp",
                    last_session_uid="sess-1",
                    last_published_at=pub_at,
                    status="ok",
                )
            )

        stamps = {
            "mds1:Corp": DomainStamp(
                mgmt_name="mds1", domain_name="Corp", last_session_uid="sess-1", last_published_at=pub_at, readable=True
            ),
            "mds1:Global": DomainStamp(
                mgmt_name="mds1",
                domain_name="Global",
                last_session_uid="sess-1",
                last_published_at=pub_at,
                readable=True,
            ),
            f"mds1:{SYSTEM_DOMAIN_KEY}": DomainStamp(
                mgmt_name="mds1",
                domain_name=SYSTEM_DOMAIN_KEY,
                last_session_uid="sess-1",
                last_published_at=pub_at,
                readable=True,
            ),
        }
        reader = HybridStateReader(api=api, cache=cache, domain_stamps=stamps)

        # 1. Local wins over Global when both exist
        local_win = await reader.get_object_by_name("mds1", "Corp", "dns-domain", ".override.com")
        assert local_win is not None and local_win.uid == "dd-local-override"

        # 2. Local cache miss falls back to fresh Global cache with zero live API calls
        global_hit = await reader.get_object_by_name("mds1", "Corp", "dns-domain", ".baidu.com")
        assert global_hit is not None
        assert global_hit.uid == "dd-global-baidu"
        assert global_hit.original_domain == "Global"

        global_uid_hit = await reader.get_object_by_uid("mds1", "Corp", "dns-domain", "dd-global-baidu")
        assert global_uid_hit is not None and global_uid_hit.name == ".baidu.com"

        global_svc_hit = await reader.get_service_by_name("mds1", "Corp", "service-tcp", "Global_HTTPS")
        assert global_svc_hit is not None and global_svc_hit.original_domain == "Global"

        # 3. Absent from both fresh local and fresh Global caches -> None with zero live API calls
        assert await reader.get_object_by_name("mds1", "Corp", "dns-domain", ".does-not-exist.com") is None
        # 4. SMS (System Data) fresh cache miss does not probe Global or live API
        assert await reader.get_object_by_name("mds1", SYSTEM_DOMAIN_KEY, "dns-domain", ".baidu.com") is None
        assert api.calls == []

        # 5. When Global cache is stale/unsynced, fresh local cache miss falls back to live local-domain lookup
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Global",
                scope="objects",
                item_type="dns-domain",
                last_session_uid="sess-stale",
                last_published_at=pub_at,
                status="ok",
            )
        )
        reader_stale_global = HybridStateReader(api=api, cache=cache, domain_stamps=stamps)
        live_global = await reader_stale_global.get_object_by_name("mds1", "Corp", "dns-domain", ".live-global.com")
        assert live_global is not None
        assert live_global.uid == "dd-live-global"
        assert live_global.original_domain == "Global"
        assert any(cmd == "show-dns-domain" and dom == "Corp" for _, cmd, _, dom in api.calls)
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-027-2", "SCN-CPCRUD-027-3")
@pytest.mark.asyncio
async def test_hybrid_state_reader_ipv6_value_lookups_and_mask_validation() -> None:
    """SCN-CPCRUD-027-2 & SCN-CPCRUD-027-3: Cold IPv6 value lookups canonicalize RFC-5952 before querying and match stored records."""
    from arodonata.core.errors import ValidationError

    assert normalize_mask_length(64, ip_version=6) == 64
    assert normalize_mask_length("128", ip_version=6) == 128
    with pytest.raises(ValidationError, match="mask_length6"):
        normalize_mask_length(129, strict=True, ip_version=6)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()
    orig_query = api.api_query

    async def ipv6_query(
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
        api.queries.append((mgmt_name, command, domain))
        api.query_payloads.append(dict(payload or {}))
        if command == "show-objects":
            obj_type = (payload or {}).get("type")
            flt = str((payload or {}).get("filter") or "")
            if obj_type == "host" and flt == "2001:db8::1":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "h6-1", "name": "Host6_1", "type": "host", "ipv6-address": "2001:db8::1"}],
                    total=1,
                )
            if obj_type == "network" and flt == "2001:db8::":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "n6-1",
                            "name": "Net6_1",
                            "type": "network",
                            "subnet6": "2001:db8::",
                            "mask-length6": 32,
                        }
                    ],
                    total=1,
                )
            if obj_type == "address-range" and flt == "2001:db8::10":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "r6-1",
                            "name": "Rng6_1",
                            "type": "address-range",
                            "ipv6-address-first": "2001:db8::10",
                            "ipv6-address-last": "2001:db8::20",
                        }
                    ],
                    total=1,
                )
        return await orig_query(
            mgmt_name,
            command,
            domain=domain,
            details_level=details_level,
            payload=payload,
            sid=sid,
            server_ip=server_ip,
            limit=limit,
        )

    api.api_query = ipv6_query  # type: ignore[method-assign]
    reader = HybridStateReader(api=api, cache=cache)
    try:
        h_hit = await reader.find_host_by_ip("mds1", "Corp", "2001:0DB8:0000::1")
        assert [h.name for h in h_hit] == ["Host6_1"]
        assert api.query_payloads[-1]["filter"] == "2001:db8::1"

        n_hit = await reader.find_network_by_subnet6("mds1", "Corp", "2001:0db8::0", 32)
        assert [n.name for n in n_hit] == ["Net6_1"]
        assert api.query_payloads[-1]["filter"] == "2001:db8::"

        r_hit = await reader.find_address_range_by_bounds("mds1", "Corp", "2001:0DB8::10", "2001:0db8::20")
        assert [r.name for r in r_hit] == ["Rng6_1"]
        assert api.query_payloads[-1]["filter"] == "2001:db8::10"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-029-1")
@pytest.mark.asyncio
async def test_mdsm_global_value_conflict_parity_and_cold_cache_global_virtual_overlay() -> None:
    """SCN-CPCRUD-029-1: Value-conflict checks include fresh Global rows; stale Global falls back live; cold cache honors Global virtuals."""
    from arodonata.cpcrud.models import Outcome
    from arodonata.cpcrud.planner import Planner

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = ReaderFakeApi()
    pub_at = datetime(2026, 10, 24, 8, 0, 0)

    try:
        # 1. Seed BOTH Corp and Global fresh caches; Global owns inherited host & TCP service
        await cache.upsert_objects(
            [
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="g-host-1",
                    name="Global_Host_1",
                    type="host",
                    ipv4_address="10.90.1.5",
                )
            ]
        )
        await cache.upsert_services(
            [
                CPService(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="g-svc-8443",
                    name="Global_SVC_8443",
                    type="service-tcp",
                    port="8443",
                    protocol="tcp",
                )
            ]
        )
        for dom_n in ("Corp", "Global"):
            for scope, itype in (("objects", "host"), ("services", "service-tcp")):
                await cache.upsert_sync_state(
                    DomainSyncState(
                        mgmt_name="mds1",
                        domain_name=dom_n,
                        scope=scope,  # type: ignore[arg-type]
                        item_type=itype,
                        last_session_uid="sess-pub-100",
                        last_published_at=pub_at,
                        status="ok",
                    )
                )

        stamps = {
            "mds1:Corp": DomainStamp(
                mgmt_name="mds1", domain_name="Corp", last_session_uid="sess-pub-100", last_published_at=pub_at
            ),
            "mds1:Global": DomainStamp(
                mgmt_name="mds1", domain_name="Global", last_session_uid="sess-pub-100", last_published_at=pub_at
            ),
        }
        reader = HybridStateReader(api=api, cache=cache, domain_stamps=stamps)

        hosts = await reader.find_host_by_ip("mds1", "Corp", "10.90.1.5")
        assert [h.name for h in hosts] == ["Global_Host_1"]
        svcs = await reader.find_service_by_port("mds1", "Corp", "service-tcp", "8443")
        assert [s.name for s in svcs] == ["Global_SVC_8443"]
        assert api.calls == []
        assert api.queries == []

        # Planner reuse on inherited Global IP conflict with zero live API queries for hosts
        orig_api_call = api.api_call

        async def _planner_api_call(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kw: Any,
        ) -> Any:
            if command == "show-last-published-session":
                return ApiCallResult(
                    success=True,
                    data={"uid": "sess-pub-100", "publish-time": {"iso-8601": "2026-10-24T08:00:00Z"}},
                )
            return await orig_api_call(mgmt_name, command, payload, **kw)

        api.api_call = _planner_api_call  # type: ignore[method-assign]
        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "objects": [{"type": "host", "name": "Local_Alias_1", "ipv4-address": "10.90.1.5"}],
            }
        )
        assert plan.actions[0].outcome == Outcome.REUSE
        assert plan.actions[0].resolved_name == "Global_Host_1"
        assert api.queries == []

        # 2. Stale Global host slice while Corp remains fresh -> falls back to live show-objects
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Global",
                scope="objects",
                item_type="host",
                last_session_uid="sess-old-001",
                last_published_at=pub_at,
                status="ok",
            )
        )

        async def _live_show_objects(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            **_kw: Any,
        ) -> ApiQueryResult:
            if command == "show-objects" and (payload or {}).get("filter") == "10.90.2.5":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "g-live-2",
                            "name": "Global_Live_Host",
                            "type": "host",
                            "ipv4-address": "10.90.2.5",
                            "domain": {"name": "Global", "domain-type": "global domain"},
                        }
                    ],
                )
            return ApiQueryResult(success=True, objects=[])

        api.api_query = _live_show_objects  # type: ignore[method-assign]
        reader2 = HybridStateReader(api=api, cache=cache, domain_stamps=stamps)
        live_hosts = await reader2.find_host_by_ip("mds1", "Corp", "10.90.2.5")
        assert [h.name for h in live_hosts] == ["Global_Live_Host"]

        # 3. Cold cache local lookups resolve newly recorded Global virtual entities
        cold_reader = HybridStateReader(api=api, cache=cache, domain_stamps={})
        cold_reader.record_virtual_object(
            CPObject(
                mgmt_name="mds1",
                domain_name="Global",
                original_domain="Global",
                uid="v-glob-1",
                name="V_Global_Host",
                type="host",
                ipv4_address="10.90.3.5",
            )
        )
        v_by_name = await cold_reader.get_object_by_name("mds1", "Corp", "host", "V_Global_Host")
        assert v_by_name is not None and v_by_name.uid == "v-glob-1"
        v_by_uid = await cold_reader.get_object_by_uid("mds1", "Corp", "host", "v-glob-1")
        assert v_by_uid is not None and v_by_uid.name == "V_Global_Host"
        v_by_ip = await cold_reader.find_host_by_ip("mds1", "Corp", "10.90.3.5")
        assert [h.name for h in v_by_ip] == ["V_Global_Host"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-030-1")
def test_virtual_insert_index_sections_and_overlay_uid_isolation() -> None:
    """SCN-CPCRUD-030-1: _resolve_virtual_insert_index places empty section anchors using sections metadata and isolates UIDs."""
    from arodonata.core.models.rulebase import AccessRuleEntry, RulebaseSectionEntry
    from arodonata.cpcrud._state_reader_constants import match_deleted_entity_overlay
    from arodonata.cpcrud.state_reader import _resolve_virtual_insert_index

    r_s1 = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l1",
        layer_name="Network",
        uid="r1",
        rule_number="1",
        position=1,
        name="R1",
        section_uid="sec-1",
        section_name="Sec1",
    )
    r_s3 = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l1",
        layer_name="Network",
        uid="r3",
        rule_number="2",
        position=2,
        name="R3",
        section_uid="sec-3",
        section_name="Sec3",
    )
    sections = [
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l1",
            layer_name="Network",
            rulebase_type="access",
            uid="sec-1",
            name="Sec1",
            position=1,
            rule_uids=["r1"],
        ),
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l1",
            layer_name="Network",
            rulebase_type="access",
            uid="sec-2",
            name="Sec2_Empty",
            position=2,
            rule_uids=[],
        ),
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="l1",
            layer_name="Network",
            rulebase_type="access",
            uid="sec-3",
            name="Sec3",
            position=3,
            rule_uids=["r3"],
        ),
    ]
    idx = _resolve_virtual_insert_index({"bottom": "Sec2_Empty"}, [r_s1, r_s3], sections=sections, obj_dict=None)
    assert idx == 1

    # Deleting a rule named SharedName must NOT mask an undeleted host UID with the same name
    assert (
        match_deleted_entity_overlay(
            uid="host-live-uid",
            name="SharedName",
            entity_type="host",
            virt_objects={},
            virt_services={},
            del_objects=set(),
            del_services=set(),
            rule_buckets=[({"name:SharedName"}, {})],
        )
        is False
    )
