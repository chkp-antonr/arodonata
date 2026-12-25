"""Unit tests for `AssetRefreshService`, `ClusterRelationshipManager`, and `VSXRelationshipManager`."""

from __future__ import annotations

from collections.abc import Awaitable
from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.sse import to_sse_event
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo
from arodonata.core.services import (
    AssetRefreshService,
    DomainService,
    DomainSyncCoordinator,
)


class AssetFakeApi:
    """In-memory `ApiPort` double for `AssetRefreshService` tests."""

    def __init__(self) -> None:
        self.gateways_by_domain: dict[str, list[dict[str, Any]]] = {
            "Corp": [
                {
                    "uid": "cl-1",
                    "name": "corp-cluster-01",
                    "type": "simple-cluster",
                    "ipv4-address": "10.1.0.10",
                    "cluster-member-names": [
                        {"uid": "cm-1", "name": "corp-gw-01a", "type": "cluster-member", "ipv4-address": "10.1.0.11"},
                        "cm-2",
                    ],
                },
                {
                    "uid": "cm-2",
                    "name": "corp-gw-01b",
                    "type": "cluster-member",
                    "ipv4-address": "10.1.0.12",
                },
                {
                    "uid": "cm-3",
                    "name": "corp-gw-01c",
                    "type": "cluster-member",
                    "ipv4-address": "10.1.0.13",
                    "cluster": {"uid": "cl-1", "name": "corp-cluster-01"},
                },
            ],
            "DC": [
                {
                    "uid": "vsx-1",
                    "name": "dc-vsx-cluster",
                    "type": "vsx-cluster",
                    "ipv4-address": "10.2.0.10",
                }
            ],
        }
        self.generic_objects_by_class: dict[tuple[str, str], list[dict[str, Any]]] = {
            ("DC", "com.checkpoint.objects.classes.dummy.CpmiVsxClusterNetobj"): [
                {
                    "uid": "vsx-1",
                    "name": "dc-vsx-cluster",
                    "virtual-systems": [
                        {"uid": "vs-101", "name": "dc-vs-dmz"},
                    ],
                }
            ],
            ("DC", "com.checkpoint.objects.classes.dummy.CpmiVsNetobj"): [
                {
                    "uid": "vs-101",
                    "name": "dc-vs-dmz",
                    "type": "virtual-system",
                    "ipv4-address": "10.2.101.1",
                    "vsx-gateway": {"uid": "vsx-1", "name": "dc-vsx-cluster"},
                },
                {
                    "uid": "vs-102",
                    "name": "dc-vs-internal",
                    "type": "CpmiVsNetobj",
                    "ipv4-address": "10.2.102.1",
                    "contained-in": "vsx-1",
                },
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
                data={"uid": f"asset-sess-{domain}", "publish-time": {"iso-8601": "2026-10-23T16:00:00Z"}},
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
        dom = domain or "Corp"
        if command == "show-gateways-and-servers":
            objs = self.gateways_by_domain.get(dom, [])
            return ApiQueryResult(success=True, objects=objs, total=len(objs))
        if command == "show-generic-objects" and payload:
            cls_name = str(payload.get("class-name") or "")
            objs = self.generic_objects_by_class.get((dom, cls_name), [])
            return ApiQueryResult(success=True, objects=objs, total=len(objs))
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


@pytest.mark.spec("SCN-CACHE-008-1", "SCN-CACHE-009-1")
@pytest.mark.asyncio
async def test_asset_refresh_cluster_and_vsx_relationships_and_streaming() -> None:
    """`AssetRefreshService` resolves cluster members and VSX virtual systems across domains concurrently and emits SSE-convertible events."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = AssetFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d2", name="DC", active_ip="10.2.0.1", active_mds_ip="10.0.0.2"),
        ]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    asset_service = AssetRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    events = [ev async for ev in asset_service.stream_refresh_assets(mgmt_name="mds1", mode="force")]
    assert len(events) >= 4
    sse_events = [to_sse_event(ev) for ev in events]
    assert all(s.event for s in sse_events)

    # Verify ClusterRelationshipManager in Corp domain
    corp_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "Corp", cache_mode="cache")}
    assert {"cl-1", "cm-1", "cm-2", "cm-3"} == set(corp_assets.keys())
    cluster = corp_assets["cl-1"]
    assert cluster.id == "mds1:Corp:cl-1"
    assert cluster.asset_id == "mds1:Corp:corp-cluster-01"
    assert set(cluster.member_uids) == {"cm-1", "cm-2", "cm-3"}
    assert set(cluster.member_asset_ids) == {
        "mds1:Corp:corp-gw-01a",
        "mds1:Corp:corp-gw-01b",
        "mds1:Corp:corp-gw-01c",
    }
    for m_uid in ("cm-1", "cm-2", "cm-3"):
        member = corp_assets[m_uid]
        assert member.parent_uid == "cl-1"
        assert member.parent_name == "corp-cluster-01"
        assert member.parent_id == "mds1:Corp:cl-1"
        assert member.parent_asset_id == "mds1:Corp:corp-cluster-01"

    # Verify VSXRelationshipManager in DC domain (via encapsulated generic-object queries)
    dc_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "DC", cache_mode="cache")}
    assert {"vsx-1", "vs-101", "vs-102"} == set(dc_assets.keys())
    vsx_parent = dc_assets["vsx-1"]
    assert vsx_parent.id == "mds1:DC:vsx-1"
    assert vsx_parent.asset_id == "mds1:DC:dc-vsx-cluster"
    assert set(vsx_parent.virtual_system_uids) == {"vs-101", "vs-102"}
    assert set(vsx_parent.virtual_system_asset_ids) == {
        "mds1:DC:dc-vs-dmz",
        "mds1:DC:dc-vs-internal",
    }
    for vs_uid in ("vs-101", "vs-102"):
        vs = dc_assets[vs_uid]
        assert vs.parent_uid == "vsx-1"
        assert vs.parent_name == "dc-vsx-cluster"
        assert vs.parent_id == "mds1:DC:vsx-1"
        assert vs.parent_asset_id == "mds1:DC:dc-vsx-cluster"

    # Verify domain_sync_state for scope="assets", item_type="*"
    st_corp = await cache.get_sync_state("mds1", "Corp", "assets", "*")
    st_dc = await cache.get_sync_state("mds1", "DC", "assets", "*")
    assert st_corp is not None and st_corp.status == "ok" and st_corp.object_count == 4
    assert st_dc is not None and st_dc.status == "ok" and st_dc.object_count == 3

    await db.close()


@pytest.mark.spec("SCN-CACHE-009-1", "SCN-CACHE-009-2")
@pytest.mark.asyncio
async def test_cross_domain_vsx_reconciliation() -> None:
    """Virtual Systems in a tenant domain resolve `parent_id` and `parent_asset_id` using the parent VSX asset's infrastructure domain."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = AssetFakeApi()

    # Add a tenant domain where a Virtual System lives, referencing the VSX cluster in DC domain
    api.gateways_by_domain["TenantDomain"] = [
        {
            "uid": "vs-tenant-1",
            "name": "vs-tenant-fw",
            "type": "virtual-system",
            "ipv4-address": "10.99.0.1",
            "vsx-gateway": {"uid": "vsx-1", "name": "dc-vsx-cluster"},
        }
    ]
    api.generic_objects_by_class[("TenantDomain", "com.checkpoint.objects.classes.dummy.CpmiVsNetobj")] = [
        {
            "uid": "vs-tenant-1",
            "name": "vs-tenant-fw",
            "type": "virtual-system",
            "vsx-gateway": {"uid": "vsx-1", "name": "dc-vsx-cluster"},
        }
    ]

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d2", name="DC", active_ip="10.2.0.1", active_mds_ip="10.0.0.2"),
            DomainInfo(
                mgmt_name="mds1",
                uid="d3",
                name="TenantDomain",
                active_ip="10.3.0.1",
                active_mds_ip="10.0.0.3",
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
    asset_service = AssetRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    await asset_service.refresh_assets(mgmt_name="mds1", mode="force")

    tenant_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "TenantDomain", cache_mode="cache")}
    vs_tenant = tenant_assets["vs-tenant-1"]
    assert vs_tenant.id == "mds1:TenantDomain:vs-tenant-1"
    assert vs_tenant.asset_id == "mds1:TenantDomain:vs-tenant-fw"
    assert vs_tenant.parent_uid == "vsx-1"
    assert vs_tenant.parent_name == "dc-vsx-cluster"
    assert vs_tenant.parent_id == "mds1:DC:vsx-1"
    assert vs_tenant.parent_asset_id == "mds1:DC:dc-vsx-cluster"

    dc_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "DC", cache_mode="cache")}
    vsx_parent = dc_assets["vsx-1"]
    assert "vs-tenant-1" in vsx_parent.virtual_system_uids
    assert "mds1:TenantDomain:vs-tenant-fw" in vsx_parent.virtual_system_asset_ids

    await db.close()


@pytest.mark.spec("SCN-CACHE-010-1")
@pytest.mark.asyncio
async def test_vsx_slot_objects_cross_domain_reconciliation_and_route_merge() -> None:
    """`CpmiVsxSlotObj` (`vsid == 0`) and `CpmiVsSlotObj` (`vsid > 0`) in a VSX domain link a `CpmiVsNetobj` in a `targetCustomer` domain and merge slot `interfaces` and `routes`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = AssetFakeApi()

    # VSX cluster + VSX cluster member in Domain1 without direct `virtual-systems` array
    # Including `vsx-cluster-member` ensures `_resolve_slot_parent` picks the VSX parent (`vsx1`) rather than the member (T4)
    api.gateways_by_domain = {
        "Domain1": [
            {
                "uid": "vsx-mem-uid",
                "name": "vsx1-member1",
                "type": "vsx-cluster-member",
                "ipv4-address": "172.16.254.20",
            },
            {
                "uid": "vsx-gw-uid",
                "name": "vsx1",
                "type": "vsx-cluster",
                "ipv4-address": "172.16.254.21",
                "cluster-member-names": ["vsx1-member1"],
            },
        ],
        # Tenant VS in Domain4 WITHOUT any direct `vsx-gateway` reference on the VS object itself
        "Domain4": [
            {
                "uid": "vs-dom4-uid",
                "name": "vsx1_VS2_Domain4",
                "type": "CpmiVsNetobj",
                "ipv4-address": "10.40.0.1",
            }
        ],
    }
    api.generic_objects_by_class = {
        # Ordinary VS generic object (`CpmiVsNetobj`) carrying `vsid` and `vsxGateway` (T3) + malformed `vsid` (T5)
        ("Domain1", "com.checkpoint.objects.classes.dummy.CpmiVsNetobj"): [
            {
                "uid": "vs-local-1",
                "name": "vsx1_VS1_Local",
                "class-name": "com.checkpoint.objects.classes.dummy.CpmiVsNetobj",
                "vsid": 1,
                "vsxGateway": "vsx-gw-uid",
            },
            {
                "uid": "vs-malformed-vsid",
                "name": "vsx1_VS_Malformed",
                "class-name": "com.checkpoint.objects.classes.dummy.CpmiVsNetobj",
                "vsid": "VS0",
                "vsxGateway": "vsx-gw-uid",
            },
        ],
        ("Domain1", "com.checkpoint.objects.vsx_classes.dummy.CpmiVsxSlotObj"): [
            {
                "uid": "slot0-uid",
                "name": "vsx1",
                "class-name": "com.checkpoint.objects.vsx_classes.dummy.CpmiVsxSlotObj",
                "vsid": 0,
                "vsxGateway": "vsx-gw-uid",
            }
        ],
        ("Domain1", "com.checkpoint.objects.vsx_classes.dummy.CpmiVsSlotObj"): [
            {
                "uid": "slot2-uid",
                "name": "vsx1_VS2_Domain4",
                "class-name": "com.checkpoint.objects.vsx_classes.dummy.CpmiVsSlotObj",
                "vsid": 2,
                "vsxGateway": "slot0-uid",
                "targetCustomer": {"uid": "dom4-uid", "name": "Domain4"},
                "interfaces_installed": [
                    {
                        "officialname": "wrp128",
                        "ipaddr": "192.168.100.2",
                        "netmask": "255.255.255.252",
                    },
                    {
                        "officialname": "eth1.40",
                        "ipaddr": "10.40.0.1",
                        "netmask": "255.255.255.0",
                    },
                ],
                "routes_installed": [
                    {
                        "dest": "172.16.80.0",
                        "mask": "255.255.255.0",
                        "nexthop": "10.40.0.254",
                    },
                    {
                        "dest": "0.0.0.0",
                        "mask": "0.0.0.0",
                        "nexthop": "192.168.100.1",
                    },
                ],
            }
        ],
    }

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1", uid="dom1-uid", name="Domain1", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"
            ),
            DomainInfo(
                mgmt_name="mds1", uid="dom4-uid", name="Domain4", active_ip="10.4.0.1", active_mds_ip="10.0.0.1"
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
    asset_service = AssetRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    await asset_service.refresh_assets(mgmt_name="mds1", mode="force")

    dom1_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "Domain1", cache_mode="cache")}
    dom4_assets = {a.uid: a for a in await asset_service.get_assets("mds1", "Domain4", cache_mode="cache")}

    # Slot objects (`CpmiVsxSlotObj` / `CpmiVsSlotObj`) must not create spurious virtual-system assets in Domain1,
    # while real `CpmiVsNetobj` generic objects (`vs-local-1`, `vs-malformed-vsid`) ARE synthesized as VS assets (T3, T5)
    assert set(dom1_assets.keys()) == {"vsx-gw-uid", "vsx-mem-uid", "vs-local-1", "vs-malformed-vsid"}
    vsx_gw = dom1_assets["vsx-gw-uid"]
    assert "vs-dom4-uid" in vsx_gw.virtual_system_uids
    assert "vs-local-1" in vsx_gw.virtual_system_uids
    assert "mds1:Domain4:vsx1_VS2_Domain4" in vsx_gw.virtual_system_asset_ids

    vs_dom4 = dom4_assets["vs-dom4-uid"]
    assert vs_dom4.parent_uid == "vsx-gw-uid"
    assert vs_dom4.parent_name == "vsx1"
    assert vs_dom4.parent_id == "mds1:Domain1:vsx-gw-uid"
    assert vs_dom4.parent_asset_id == "mds1:Domain1:vsx1"
    assert len(vs_dom4.interfaces) == 2
    assert {i["officialname"] for i in vs_dom4.interfaces} == {"wrp128", "eth1.40"}
    assert len(vs_dom4.raw_data.get("routes_installed") or []) == 2

    # Verify early exit (`break` / `aclose`) on `stream_refresh_assets` still reconciles cross-domain VSX links
    await cache.replace_domain_assets(
        "mds1",
        "Domain4",
        [],
    )
    stream = asset_service.stream_refresh_assets(mgmt_name="mds1", domains=["Domain4"], mode="force")
    try:
        async for ev in stream:
            if ev.event_type == "domain_sync_completed":
                break
    finally:
        await stream.aclose()

    dom4_after_early_break = {a.uid: a for a in await asset_service.get_assets("mds1", "Domain4", cache_mode="cache")}
    assert dom4_after_early_break["vs-dom4-uid"].parent_uid == "vsx-gw-uid"

    await db.close()


@pytest.mark.spec("SCN-CACHE-017-1")
@pytest.mark.asyncio
async def test_cross_domain_vsx_reconciliation_locking_and_skip_noop() -> None:
    """Verify cross-domain VSX reconciliation keys by (mgmt_name, uid), locks per mgmt, and skips cache/no-op."""
    import contextlib

    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import RefreshOutcome
    from arodonata.core.services.asset_service import AssetRefreshService, VSXRelationshipManager

    # 1. Keying by (mgmt_name, uid) prevents cross-management UID collision
    mgr = VSXRelationshipManager(api=None)  # type: ignore[arg-type]
    p1 = Asset(
        id="mds1:DomA:shared-parent-uid",
        asset_id="mds1:DomA:vsx-parent",
        mgmt_name="mds1",
        domain_name="DomA",
        uid="shared-parent-uid",
        name="vsx-parent",
        type="vsx-cluster",
    )
    p2 = Asset(
        id="mds2:DomB:shared-parent-uid",
        asset_id="mds2:DomB:vsx-parent",
        mgmt_name="mds2",
        domain_name="DomB",
        uid="shared-parent-uid",
        name="vsx-parent",
        type="vsx-cluster",
    )
    c2 = Asset(
        id="mds2:DomC:vs-child-uid",
        asset_id="mds2:DomC:vs-child",
        mgmt_name="mds2",
        domain_name="DomC",
        uid="vs-child-uid",
        name="vs-child",
        type="vsx-virtual-system",
        raw_data={"vsx-gateway": {"uid": "shared-parent-uid"}},
    )
    modified = mgr.reconcile_cross_domain([p1, p2, c2])
    assert any(a.id == c2.id and a.parent_id == p2.id for a in modified)

    # 2. Skip on mode="cache" or wrote_any=False, and acquire explicit lock_port on _reconcile_cross_domain_vsx
    locks_acquired: list[str] = []
    vsx_patches: list[Any] = []

    class _FakeLockPort:
        @contextlib.asynccontextmanager
        async def lock(self, lock_key: str, **kwargs: Any) -> Any:
            locks_acquired.append(lock_key)
            yield "owner-1"

    class _FakeCache:
        async def get_assets(self, **kwargs: Any) -> list[Asset]:
            return [p2, c2] if kwargs.get("mgmt_name") == "mds2" else [p2, c2]

        async def upsert_assets(self, assets: list[Asset]) -> None:
            raise AssertionError("upsert_assets fallback must not be invoked")

        async def update_assets_vsx_links(self, patches: Any) -> int:
            vsx_patches.extend(patches)
            return len(patches)

    class _NoOpCoord:
        async def ensure(self, **kwargs: Any) -> RefreshOutcome:
            return RefreshOutcome(scope="assets")

        async def stream_ensure(self, **kwargs: Any) -> Any:
            from types import SimpleNamespace

            yield SimpleNamespace(event_type="sync_completed")

    svc = AssetRefreshService(
        settings=ArodonataSettings(),
        api=None,  # type: ignore[arg-type]
        cache=_FakeCache(),  # type: ignore[arg-type]
        coordinator=_NoOpCoord(),  # type: ignore[arg-type]
        lock_port=_FakeLockPort(),  # type: ignore[arg-type]
    )

    # No-op smart refresh and cache mode must NOT call _reconcile_cross_domain_vsx or acquire lock
    await svc.refresh_assets(mgmt_name="mds2", mode="cache")
    await svc.refresh_assets(mgmt_name="mds2", mode="smart")
    async for _ in svc.stream_refresh_assets(mgmt_name="mds2", mode="cache"):
        pass
    assert locks_acquired == []

    # Direct _reconcile_cross_domain_vsx acquires per-mgmt distributed lock
    await svc._reconcile_cross_domain_vsx("mds2")
    await svc._reconcile_cross_domain_vsx(None)
    assert locks_acquired == ["vsx-reconcile:mds2", "vsx-reconcile:mds2"]


async def test_asset_service_reconcile_lock_timeout_empty_types_and_vsx_fallback() -> None:
    """DA-006/DA-017/DA-018: `LockAcquisitionError` is non-fatal, empty types short-circuit, `vsx_ref` links fallback."""
    from arodonata.core.errors import LockAcquisitionError
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import RefreshOutcome
    from arodonata.core.services._asset_linking import VSXRelationshipManager

    seen_timeouts: list[float | None] = []

    class _BusyLockCoord:
        class _LP:
            def lock(self, _key: str, *, wait_timeout: float | None = None) -> Any:
                seen_timeouts.append(wait_timeout)

                class _RaiseCtx:
                    async def __aenter__(self) -> None:
                        raise LockAcquisitionError("vsx lock busy")

                    async def __aexit__(self, *args: Any) -> None:
                        return None

                return _RaiseCtx()

        lock_port = _LP()

        async def ensure(self, **kwargs: Any) -> RefreshOutcome:
            raise AssertionError("get_assets(types=[]) must short-circuit before coordinator.ensure")

    class _MinCache:
        async def get_assets(self, **kwargs: Any) -> list[Asset]:
            return []

    svc = AssetRefreshService(
        settings=ArodonataSettings(),
        api=None,  # type: ignore[arg-type]
        cache=_MinCache(),  # type: ignore[arg-type]
        coordinator=_BusyLockCoord(),  # type: ignore[arg-type]
    )
    assert await svc.get_assets(mgmt_name="mds1", types=[], cache_mode="force") == []
    await svc._reconcile_cross_domain_vsx_for_mgmt("mds1")
    assert seen_timeouts == [15.0]

    # DA-017: child with stale remote parent_uid still links local parent by vsx_ref
    class _EmptyGenApi:
        async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
            return ApiQueryResult(success=True, objects=[])

    parent = Asset(
        id="m:d:vsx-local",
        asset_id="m:d:VSX_LOCAL",
        mgmt_name="m",
        domain_name="d",
        uid="vsx-local",
        name="VSX_LOCAL",
        type="vsx-gateway",
    )
    child = Asset(
        id="m:d:vs1",
        asset_id="m:d:VS1",
        mgmt_name="m",
        domain_name="d",
        uid="vs1",
        name="VS1",
        type="virtual-system",
        parent_uid="stale-remote-uid",
        raw_data={"vsx-gateway": {"uid": "vsx-local"}},
    )
    enriched = {a.uid: a for a in await VSXRelationshipManager(_EmptyGenApi()).enrich("m", "d", [parent, child])}  # type: ignore[arg-type]
    assert enriched["vs1"].parent_uid == "vsx-local"
    assert enriched["vsx-local"].virtual_system_uids == ["vs1"]


@pytest.mark.spec("SCN-CACHE-024-3")
async def test_vsx_reconciliation_uses_formal_asset_cache_port_and_fails_closed_without_updater(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CACHE-024-3: Reconciliation uses formal LockPort + AssetCachePort.update_assets_vsx_links and fails closed when absent."""
    import contextlib

    from arodonata.core.models.assets import Asset
    from arodonata.core.ports import AssetCachePort
    from arodonata.core.services import asset_service as asset_mod

    parent = Asset(
        id="mds1:DomA:vsx-p1",
        asset_id="mds1:DomA:VSX_P1",
        mgmt_name="mds1",
        domain_name="DomA",
        uid="vsx-p1",
        name="VSX_P1",
        type="vsx-gateway",
    )
    child = Asset(
        id="mds1:DomB:vs-c1",
        asset_id="mds1:DomB:VS_C1",
        mgmt_name="mds1",
        domain_name="DomB",
        uid="vs-c1",
        name="VS_C1",
        type="virtual-system",
        parent_uid="vsx-p1",
    )

    locks_used: list[str] = []
    patches_written: list[Any] = []

    class _FormalLockPort:
        @contextlib.asynccontextmanager
        async def lock(self, lock_key: str, **_kw: Any) -> Any:
            locks_used.append(lock_key)
            yield "owner-formal"

    class _FormalAssetCache:
        # Deliberately define a decoy .lock() to ensure duck-typing cache.lock is NEVER called
        def lock(self, *_a: Any, **_kw: Any) -> Any:
            raise AssertionError("AssetRefreshService must not duck-type cache.lock")

        async def get_assets(self, **_kw: Any) -> list[Asset]:
            return [parent.model_copy(deep=True), child.model_copy(deep=True)]

        async def replace_domain_assets(self, *_a: Any, **_kw: Any) -> int:
            return 0

        async def upsert_assets(self, _assets: Any) -> int:
            raise AssertionError("upsert_assets must not be used for VSX reconciliation")

        async def update_assets_vsx_links(self, patches: Any) -> int:
            patches_written.extend(patches)
            return len(patches)

    class _CoordWithPublicLockPort:
        lock_port = _FormalLockPort()
        _lock_port = None  # private attribute must not be relied on

    formal_cache = _FormalAssetCache()
    assert isinstance(formal_cache, AssetCachePort)
    svc = AssetRefreshService(
        settings=ArodonataSettings(),
        api=None,  # type: ignore[arg-type]
        cache=formal_cache,  # type: ignore[arg-type]
        coordinator=_CoordWithPublicLockPort(),  # type: ignore[arg-type]
    )
    await svc._reconcile_cross_domain_vsx_for_mgmt("mds1")
    assert locks_used == ["vsx-reconcile:mds1"]
    assert len(patches_written) >= 1

    # 2. Custom test double lacking update_assets_vsx_links fails closed with WARNING (never calls upsert_assets)
    warnings: list[str] = []
    monkeypatch.setattr(asset_mod.logger, "warning", lambda msg, *_a, **_kw: warnings.append(str(msg)))
    upsert_called = False

    class _IncompleteCache:
        async def get_assets(self, **_kw: Any) -> list[Asset]:
            return [parent.model_copy(deep=True), child.model_copy(deep=True)]

        async def upsert_assets(self, _assets: Any) -> int:
            nonlocal upsert_called
            upsert_called = True
            return 0

    svc_fail_closed = AssetRefreshService(
        settings=ArodonataSettings(),
        api=None,  # type: ignore[arg-type]
        cache=_IncompleteCache(),  # type: ignore[arg-type]
        coordinator=_CoordWithPublicLockPort(),  # type: ignore[arg-type]
        lock_port=_FormalLockPort(),  # type: ignore[arg-type]
    )
    await svc_fail_closed._reconcile_cross_domain_vsx_for_mgmt("mds1")
    assert upsert_called is False
    assert any("update_assets_vsx_links" in w for w in warnings)


@pytest.mark.spec("SCN-CACHE-028-1")
async def test_vsx_generic_objects_fail_closed_and_pending_reconcile_marker(tmp_path: Path) -> None:
    """SCN-CACHE-028-1: VSX generic query failures abort assets sync; busy reconcile lock persists pending marker."""
    import contextlib

    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.errors import LockAcquisitionError
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services import DomainService, DomainSyncCoordinator

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'vsx_failclosed.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1")])

    # 1. Non-unsupported show-generic-objects failure causes assets sync status='failed'
    class _FailingVsxApi(AssetFakeApi):
        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            if command == "show-gateways-and-servers":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "vsx-1", "name": "VSX_GW", "type": "CpmiVsxNetobj"}],
                    total=1,
                )
            if command == "show-generic-objects":
                payload = kwargs.get("payload") or {}
                if payload.get("class-name") == "CpmiVsxClusterNetobj":
                    return ApiQueryResult(
                        success=False,
                        code="generic_err_object_not_found",
                        error_message="class unsupported",
                    )
                return ApiQueryResult(success=False, code="internal_server_error", error_message="500 backend down")
            return await super().api_query(mgmt_name, command, **kwargs)

    api = _FailingVsxApi()
    dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    dom_svc.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc)
    svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)

    outcome = await svc.refresh_assets(mgmt_name="mds1", domains=["Corp"], mode="force")
    assert "mds1:Corp" in outcome.failed_domains
    st = await cache.get_sync_state("mds1", "Corp", "assets", "*")
    assert st is None or st.status != "ok"

    # 2. Busy lock on reconcile persists vsx_reconcile_pending, consumed on next refresh even if wrote_any=False
    class _LockControl:
        busy = True

        @contextlib.asynccontextmanager
        async def lock(self, lock_key: str, **_kw: Any) -> Any:
            if self.busy and lock_key.startswith("vsx-reconcile:"):
                raise LockAcquisitionError("lock busy", lock_key=lock_key)
            yield "owner-1"

    lock_ctl = _LockControl()
    api2 = AssetFakeApi()
    api2.gateways_by_domain["Corp"] = [
        {"uid": "vsx-p1", "name": "VSX_PARENT", "type": "vsx-gateway"},
        {"uid": "vs-c1", "name": "VS_CHILD", "type": "virtual-system", "main-ip-address": "10.9.9.1"},
    ]
    # Note: fake link via virtual-system-uids after initial write so cross-domain reconcile detects change
    dom_svc2 = DomainService(settings=settings, api=api2, cache=cache, lock_port=lock_port)
    dom_svc2.tracker.mark_refreshed("mds1")
    coord2 = DomainSyncCoordinator(
        settings=settings, api=api2, cache=cache, lock_port=lock_port, domain_service=dom_svc2
    )
    svc2 = AssetRefreshService(settings=settings, api=api2, cache=cache, coordinator=coord2, lock_port=lock_ctl)  # type: ignore[arg-type]

    await svc2.refresh_assets(mgmt_name="mds1", domains=["Corp"], mode="force")
    pending = await cache.get_sync_state("mds1", "__global__", "assets", "vsx_reconcile_pending")
    assert pending is not None and pending.object_count == 1 and pending.status == "failed"

    # Now free the lock and run smart refresh where Corp is already up-to-date (wrote_any=False) -> still reconciles!
    lock_ctl.busy = False
    outcome2 = await svc2.refresh_assets(mgmt_name="mds1", domains=["Corp"], mode="smart")
    assert "mds1:Corp" in outcome2.skipped_domains
    cleared = await cache.get_sync_state("mds1", "__global__", "assets", "vsx_reconcile_pending")
    assert cleared is not None and cleared.object_count == 0 and cleared.status == "ok"
    await db.close()


@pytest.mark.spec("SCN-CACHE-023-4")
@pytest.mark.asyncio
async def test_asset_service_cancel_resilient_vsx_reconciliation_cleanup() -> None:
    """SCN-CACHE-023-4 (DA-021): Cancellation during AssetRefreshService VSX cleanup finishes reconcile and propagates."""
    import asyncio
    from types import SimpleNamespace

    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.domains import RefreshOutcome
    from arodonata.core.services.asset_service import AssetRefreshService

    reconcile_started = asyncio.Event()
    reconcile_unblock = asyncio.Event()
    reconcile_finished = False

    class _BoomCoord:
        async def ensure(self, *, handler: Any, **_kw: Any) -> RefreshOutcome:
            probe = SimpleNamespace(
                mgmt_name="mds1",
                domain=SimpleNamespace(name="Corp"),
                probe_started_at=None,
                remote_published_at=None,
                remote_session_uid=None,
            )

            async def _noop_emit(_ev: Any) -> None:
                return None

            await handler(probe, _noop_emit)
            raise RuntimeError("mid-refresh failure")

        async def stream_ensure(self, *, handler: Any, **_kw: Any) -> Any:
            probe = SimpleNamespace(
                mgmt_name="mds1",
                domain=SimpleNamespace(name="Corp"),
                probe_started_at=None,
                remote_published_at=None,
                remote_session_uid=None,
            )

            async def _noop_emit(_ev: Any) -> None:
                return None

            await handler(probe, _noop_emit)
            yield SimpleNamespace(event_type="domain_synced")

    class _FakeCache:
        async def replace_domain_assets(self, *_a: Any, **_kw: Any) -> None:
            return None

    class _FakeApi:
        async def api_query(self, *_a: Any, **_kw: Any) -> Any:
            return SimpleNamespace(success=True, objects=[], error_message=None, code=None)

    svc = AssetRefreshService(
        settings=ArodonataSettings(),
        api=_FakeApi(),  # type: ignore[arg-type]
        cache=_FakeCache(),  # type: ignore[arg-type]
        coordinator=_BoomCoord(),  # type: ignore[arg-type]
    )

    async def _slow_reconcile(_mgmt_name: str | None) -> None:
        nonlocal reconcile_finished
        reconcile_started.set()
        await reconcile_unblock.wait()
        reconcile_finished = True

    svc._reconcile_cross_domain_vsx = _slow_reconcile  # type: ignore[method-assign]

    # 1. refresh_assets() finally cleanup completes under cancellation and propagates CancelledError
    task1 = asyncio.create_task(svc.refresh_assets(mgmt_name="mds1", mode="force"))
    await reconcile_started.wait()
    task1.cancel()
    await asyncio.sleep(0.02)
    assert not task1.done()
    assert reconcile_finished is False

    reconcile_unblock.set()
    with pytest.raises(asyncio.CancelledError):
        await task1
    assert reconcile_finished is True

    # 2. stream_refresh_assets() early break + cancel during finally cleanup finishes reconcile and propagates
    reconcile_started.clear()
    reconcile_unblock.clear()
    reconcile_finished = False

    async def _consume_and_break() -> None:
        gen = svc.stream_refresh_assets(mgmt_name="mds1", mode="force")
        try:
            async for _ev in gen:
                break
        finally:
            await gen.aclose()

    task2 = asyncio.create_task(_consume_and_break())
    await reconcile_started.wait()
    task2.cancel()
    await asyncio.sleep(0.02)
    assert not task2.done()
    reconcile_unblock.set()
    with pytest.raises(asyncio.CancelledError):
        await task2
    assert reconcile_finished is True
