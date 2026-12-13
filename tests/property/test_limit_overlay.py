"""Metamorphic property tests for `limit` truncation under active `WriteSession` overlays (P3)."""

from __future__ import annotations

import uuid

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.lock_adapter import SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import WriteSession, write_session_context
from arodonata.core.models.assets import Asset
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.object_service import ObjectService
from arodonata.core.services.service_cache import ServiceCacheService
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
from arodonata.testing import FileReplayApiMock
from tests.property.strategies import run_async_isolated

_OBJ_TYPES = ("host", "network", "group")
_SVC_TYPES = ("service-tcp", "service-udp", "service-icmp")
_ASSET_TYPES = ("simple-gateway", "simple-cluster", "vsx-gateway")
_SHARED_MOCK = FileReplayApiMock()


@st.composite
def _overlay_limit_cases(draw: st.DrawFn) -> dict[str, object]:
    """Generate cached objects/services/assets, pending overlay add/edit/delete ops, filters, and `limit`."""
    dom = draw(st.sampled_from(["Corp", "Branch"]))
    n_cached_objs = draw(st.integers(min_value=0, max_value=8))
    cached_objs: list[CPObject] = []
    for i in range(n_cached_objs):
        t = draw(st.sampled_from(_OBJ_TYPES))
        dom_choice = draw(st.sampled_from([dom, "Global"]))
        cached_objs.append(
            CPObject(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"obj-{i}")),
                name=f"obj_{i:02d}",
                type=t,
                mgmt_name="mds1",
                domain_name=dom_choice,
                ipv4_address=f"10.0.0.{i + 1}" if t == "host" else None,
                subnet4=f"10.{i}.0.0" if t == "network" else None,
                mask_length4=24 if t == "network" else None,
            )
        )

    n_cached_svcs = draw(st.integers(min_value=0, max_value=6))
    cached_svcs: list[CPService] = []
    for i in range(n_cached_svcs):
        t = draw(st.sampled_from(_SVC_TYPES))
        dom_choice = draw(st.sampled_from([dom, "Global"]))
        cached_svcs.append(
            CPService(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"svc-{i}")),
                name=f"svc_{i:02d}",
                type=t,
                mgmt_name="mds1",
                domain_name=dom_choice,
                port=str(8000 + i) if t != "service-icmp" else None,
            )
        )

    n_cached_assets = draw(st.integers(min_value=0, max_value=6))
    cached_assets: list[Asset] = []
    for i in range(n_cached_assets):
        t = draw(st.sampled_from(_ASSET_TYPES))
        dom_choice = draw(st.sampled_from([dom, "Global"]))
        cached_assets.append(
            Asset(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"asset-{i}")),
                name=f"gw_{i:02d}",
                type=t,
                mgmt_name="mds1",
                domain_name=dom_choice,
                ipv4_address=f"192.0.2.{i + 1}",
                os_name="Gaia",
                hardware=draw(st.sampled_from(["Open server", "ElasticXL", "Maestro"])),
            )
        )

    obj_ops: list[tuple[str, int, str]] = []
    if cached_objs:
        for idx in range(len(cached_objs)):
            op = draw(st.sampled_from(["keep", "edit", "delete"]))
            if op != "keep":
                obj_ops.append((op, idx, f"edited_obj_{idx}"))
    n_add_objs = draw(st.integers(min_value=0, max_value=4))
    added_objs = [
        CPObject(
            uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"added-obj-{j}")),
            name=f"add_obj_{j:02d}",
            type=draw(st.sampled_from(_OBJ_TYPES)),
            mgmt_name="mds1",
            domain_name=dom,
            ipv4_address=f"10.10.0.{j + 1}",
        )
        for j in range(n_add_objs)
    ]

    svc_ops: list[tuple[str, int, str]] = []
    if cached_svcs:
        for idx in range(len(cached_svcs)):
            op = draw(st.sampled_from(["keep", "edit", "delete"]))
            if op != "keep":
                svc_ops.append((op, idx, f"edited_svc_{idx}"))
    n_add_svcs = draw(st.integers(min_value=0, max_value=3))
    added_svcs = [
        CPService(
            uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"added-svc-{j}")),
            name=f"add_svc_{j:02d}",
            type=draw(st.sampled_from(_SVC_TYPES)),
            mgmt_name="mds1",
            domain_name=dom,
            port=str(9000 + j),
        )
        for j in range(n_add_svcs)
    ]

    limit = draw(st.integers(min_value=0, max_value=12))
    include_global = draw(st.booleans())
    query_domain = draw(st.sampled_from([dom, None]))
    obj_type_filter = draw(
        st.one_of(st.none(), st.lists(st.sampled_from(_OBJ_TYPES), min_size=1, max_size=2, unique=True))
    )
    svc_type_filter = draw(
        st.one_of(st.none(), st.lists(st.sampled_from(_SVC_TYPES), min_size=1, max_size=2, unique=True))
    )
    asset_role_filter = draw(
        st.one_of(
            st.none(),
            st.lists(st.sampled_from(["gateway", "cluster", "vsx_gateway"]), min_size=1, max_size=2, unique=True),
        )
    )

    return {
        "dom": dom,
        "cached_objs": cached_objs,
        "cached_svcs": cached_svcs,
        "cached_assets": cached_assets,
        "obj_ops": obj_ops,
        "added_objs": added_objs,
        "svc_ops": svc_ops,
        "added_svcs": added_svcs,
        "limit": limit,
        "include_global": include_global,
        "query_domain": query_domain,
        "obj_type_filter": obj_type_filter,
        "svc_type_filter": svc_type_filter,
        "asset_role_filter": asset_role_filter,
    }


@pytest.mark.property
@pytest.mark.spec("SCN-CACHE-031-3")
@given(case=_overlay_limit_cases())
def test_limit_equals_slice_of_unlimited_under_overlay_and_filters(case: dict[str, object]) -> None:
    """`query(limit=n)` equals `query(limit=None)[:n]` for objects, services, and assets under overlay & filters."""

    async def _run() -> None:
        db = DatabaseManager()
        await db.initialize()
        try:
            cache = SqlCacheAdapter(db)
            lock_port = SqlLockAdapter(db)
            settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="k", tls_trust="lab-memory")
            dom_svc = DomainService(settings=settings, api=_SHARED_MOCK, cache=cache, lock_port=lock_port)
            coord = DomainSyncCoordinator(
                settings=settings, api=_SHARED_MOCK, cache=cache, lock_port=lock_port, domain_service=dom_svc
            )
            obj_svc = ObjectService(settings=settings, api=_SHARED_MOCK, cache=cache, coordinator=coord)
            svc_svc = ServiceCacheService(settings=settings, api=_SHARED_MOCK, cache=cache, coordinator=coord)
            asset_svc = AssetRefreshService(settings=settings, api=_SHARED_MOCK, cache=cache, coordinator=coord)

            cached_objs: list[CPObject] = case["cached_objs"]  # type: ignore[assignment]
            cached_svcs: list[CPService] = case["cached_svcs"]  # type: ignore[assignment]
            cached_assets: list[Asset] = case["cached_assets"]  # type: ignore[assignment]
            await cache.upsert_objects(cached_objs)
            await cache.upsert_services(cached_svcs)
            await cache.upsert_assets(cached_assets)

            dom: str = case["dom"]  # type: ignore[assignment]
            ws = WriteSession(mgmt_name="mds1", domain_name=dom, sid="overlay-sid-0001", server_ip="127.0.0.1")
            for op, idx, new_name in case["obj_ops"]:  # type: ignore[attr-defined]
                target = cached_objs[idx]
                if target.domain_name != dom:
                    continue
                if op == "edit":
                    ws.overlay.record_object_upsert(target.model_copy(update={"name": new_name}))
                elif op == "delete":
                    ws.overlay.record_object_delete(uid=target.uid, name=target.name, obj_type=target.type)
            for added in case["added_objs"]:  # type: ignore[attr-defined]
                ws.overlay.record_object_upsert(added)

            for op, idx, new_name in case["svc_ops"]:  # type: ignore[attr-defined]
                target_svc = cached_svcs[idx]
                if target_svc.domain_name != dom:
                    continue
                if op == "edit":
                    ws.overlay.record_service_upsert(target_svc.model_copy(update={"name": new_name}))
                elif op == "delete":
                    ws.overlay.record_service_delete(uid=target_svc.uid, name=target_svc.name, svc_type=target_svc.type)
            for added_svc in case["added_svcs"]:  # type: ignore[attr-defined]
                ws.overlay.record_service_upsert(added_svc)

            limit: int = case["limit"]  # type: ignore[assignment]
            include_global: bool = case["include_global"]  # type: ignore[assignment]
            q_dom: str | None = case["query_domain"]  # type: ignore[assignment]
            obj_types: list[str] | None = case["obj_type_filter"]  # type: ignore[assignment]
            svc_types: list[str] | None = case["svc_type_filter"]  # type: ignore[assignment]
            asset_roles: list[str] | None = case["asset_role_filter"]  # type: ignore[assignment]

            with write_session_context(ws):
                all_objs = await obj_svc.get_objects(
                    mgmt_name="mds1",
                    domain=q_dom,
                    types=obj_types,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=None,
                )
                lim_objs = await obj_svc.get_objects(
                    mgmt_name="mds1",
                    domain=q_dom,
                    types=obj_types,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=limit,
                )
                assert lim_objs == all_objs[:limit]

                all_svcs = await svc_svc.get_services(
                    mgmt_name="mds1",
                    domain=q_dom,
                    types=svc_types,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=None,
                )
                lim_svcs = await svc_svc.get_services(
                    mgmt_name="mds1",
                    domain=q_dom,
                    types=svc_types,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=limit,
                )
                assert lim_svcs == all_svcs[:limit]

                all_assets = await asset_svc.get_assets(
                    mgmt_name="mds1",
                    domain=q_dom,
                    roles=asset_roles,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=None,
                )
                lim_assets = await asset_svc.get_assets(
                    mgmt_name="mds1",
                    domain=q_dom,
                    roles=asset_roles,
                    include_global=include_global,
                    cache_mode="cache",
                    limit=limit,
                )
                assert lim_assets == all_assets[:limit]
        finally:
            await db.close()

    run_async_isolated(_run)
