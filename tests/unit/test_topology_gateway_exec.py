"""Unit tests for TopologyService split SSH/CPRID concurrency and SSH VSX/SMO coalescing."""

from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
from arodonata.core.services.topology.route_scripts import VSX_BUNDLE_START_MARKER
from arodonata.core.services.topology_service import TopologyService


class _FleetFakeApi:
    def __init__(self, *, cprid_delay: float = 0.05) -> None:
        self.cprid_delay = cprid_delay
        self.active_cprid = 0
        self.max_cprid = 0
        self.run_script_calls = 0

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        _ = (mgmt_name, kwargs)
        if command == "run-script":
            self.run_script_calls += 1
            self.active_cprid += 1
            self.max_cprid = max(self.max_cprid, self.active_cprid)
            try:
                if self.cprid_delay > 0:
                    await asyncio.sleep(self.cprid_delay)
                targets = (payload or {}).get("targets") or ["gw"]
                body = (
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "10.50.0.0/24 via 10.0.0.254 dev eth1 proto static\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                )
                _ = targets
                return ApiCallResult(
                    success=True,
                    data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
                )
            finally:
                self.active_cprid -= 1
        return ApiCallResult(success=True, data={})

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        _ = (args, kwargs)
        return ApiQueryResult(success=True, objects=[])

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        _ = (args, kwargs)
        return "ded-sid-topo-1", "10.0.0.1"

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        _ = (args, kwargs)
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        _ = logout


@pytest.mark.spec("SCN-TOPO-034-1")
@pytest.mark.asyncio
async def test_collect_gateway_routes_split_ssh_and_cprid_concurrency() -> None:
    """SCN-TOPO-034-1: SSH route collection uses gateway_ssh_concurrency (10) while CPRID stays capped at 2."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = _FleetFakeApi(cprid_delay=0.05)
        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            concurrent_limit=6,
            route_collect_concurrency=2,
            gateway_ssh_concurrency=10,
        )
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = __import__("arodonata.core.services.object_service", fromlist=["ObjectService"]).ObjectService(
            settings=settings, api=api, cache=cache, coordinator=coord
        )
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        gws = [
            Asset.from_cp_dict(
                "mds1",
                "DomA",
                {
                    "uid": f"u-gw-{i}",
                    "name": f"gw-{i:02d}",
                    "type": "simple-gateway",
                    "ipv4-address": f"10.10.0.{i + 1}",
                    "interfaces": [{"name": "eth1", "ipv4-address": f"10.10.0.{i + 1}", "ipv4-mask-length": 24}],
                },
            )
            for i in range(14)
        ]
        await cache.replace_domain_assets("mds1", "DomA", gws)

        active_ssh = 0
        max_ssh = 0
        ssh_peak_reached = asyncio.Event()

        async def _ssh_cli(target: GatewayCliTarget, _script: str) -> GatewayCliResult:
            nonlocal active_ssh, max_ssh
            active_ssh += 1
            max_ssh = max(max_ssh, active_ssh)
            if active_ssh >= 10:
                ssh_peak_reached.set()
            try:
                if not ssh_peak_reached.is_set():
                    with suppress(TimeoutError):
                        await asyncio.wait_for(ssh_peak_reached.wait(), timeout=2.0)
                await asyncio.sleep(0.01)
                idx = int(target.node_name.split("-")[1])
                if idx >= 10:
                    return GatewayCliResult(success=False, error_message="ssh closed", executor="ssh")
                return GatewayCliResult(
                    success=True,
                    executor="ssh",
                    stdout=(
                        "===ARODONATA_IP_ROUTE_START===\n"
                        f"10.20.{idx}.0/24 via 10.10.0.254 dev eth1 proto static\n"
                        "===ARODONATA_IP_ROUTE_END===\n"
                    ),
                )
            finally:
                active_ssh -= 1

        outcome = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domains=["DomA"],
            gateway_cli=_ssh_cli,
            fallback_to_cprid=True,
        )
        assert outcome.succeeded_gateways == 14
        assert max_ssh == 10
        assert api.max_cprid == 2
        assert api.run_script_calls == 4
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-034-2")
@pytest.mark.asyncio
async def test_collect_gateway_routes_coalesces_vs_and_vgw_over_ssh() -> None:
    """SCN-TOPO-034-2: Multiple VS/VGW targets on one SMO chassis coalesce into a single SSH execution."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = _FleetFakeApi()
        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            vsnext_smo_map={"vgw-app-exl": "sgsin-vsn8220-78", "vgw-core-exl": "sgsin-vsn8220-78"},
        )
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = __import__("arodonata.core.services.object_service", fromlist=["ObjectService"]).ObjectService(
            settings=settings, api=api, cache=cache, coordinator=coord
        )
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        smo = Asset.from_cp_dict(
            "mds1",
            "Dom-Core",
            {
                "uid": "u-smo-78",
                "name": "sgsin-vsn8220-78",
                "type": "CpmiVsxClusterNetobj",
                "hardware": "ElasticXL",
                "ipv4-address": "192.0.2.78",
            },
        )
        vgw_app = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {
                "uid": "u-vgw-app",
                "name": "vgw-app-exl",
                "type": "simple-gateway",
                "hardware": "Open server",
                "ipv4-address": "10.1.0.1",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.1.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(update={"raw_data": {"vsid": 1}})
        vgw_core = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {
                "uid": "u-vgw-core",
                "name": "vgw-core-exl",
                "type": "simple-gateway",
                "hardware": "Open server",
                "ipv4-address": "10.2.0.1",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.2.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(update={"raw_data": {"vsid": 2}})
        await cache.replace_domain_assets("mds1", "Dom-Core", [smo])
        await cache.replace_domain_assets("mds1", "Dom-App", [vgw_app, vgw_core])

        ssh_calls: list[tuple[str, bool]] = []

        async def _ssh_bundle_cli(target: GatewayCliTarget, script: str) -> GatewayCliResult:
            is_bundle = VSX_BUNDLE_START_MARKER in script
            ssh_calls.append((target.node_name, is_bundle))
            assert is_bundle
            return GatewayCliResult(
                success=True,
                executor="ssh",
                stdout=(
                    "===ARODONATA_VSX_BUNDLE_START===\n"
                    "===ARODONATA_VS_START vsid=1 name=vgw-app-exl===\n"
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "10.100.1.0/24 via 10.1.0.254 dev eth1 proto bgp\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_VS_START vsid=2 name=vgw-core-exl===\n"
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "10.100.2.0/24 via 10.2.0.254 dev eth1 proto bgp\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_VSX_BUNDLE_END===\n"
                ),
            )

        outcome = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domains=["Dom-App"],
            gateway_cli=_ssh_bundle_cli,
        )
        assert outcome.succeeded_gateways == 2
        assert ssh_calls == [("sgsin-vsn8220-78", True)]

        entries_app = await cache.get_gateway_topology("mds1", "Dom-App", gateway_names=["vgw-app-exl"])
        entries_core = await cache.get_gateway_topology("mds1", "Dom-App", gateway_names=["vgw-core-exl"])
        assert any(e.cidr_or_range == "10.100.1.0/24" for e in entries_app)
        assert not any(e.cidr_or_range == "10.100.2.0/24" for e in entries_app)
        assert any(e.cidr_or_range == "10.100.2.0/24" for e in entries_core)
        assert not any(e.cidr_or_range == "10.100.1.0/24" for e in entries_core)
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_coalesced_ssh_leader_fallback_to_inline_cprid_and_failure_propagation() -> None:
    """Verify sibling VSs fall through to per-VS inline CPRID on SSH failure (or receive real failure)."""

    class _InlineFallbackApi:
        def __init__(self, *, cprid_succeeds: bool) -> None:
            self.cprid_succeeds = cprid_succeeds
            self.run_calls = 0

        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kwargs: Any,
        ) -> ApiCallResult:
            _ = (mgmt_name, kwargs)
            if command != "run-script":
                return ApiCallResult(success=True, data={})
            self.run_calls += 1
            if not self.cprid_succeeds:
                return ApiCallResult(
                    success=False,
                    error_code="cprid_unreachable",
                    error_message="SIC/CPRID unreachable",
                )
            script = str((payload or {}).get("script") or "")
            cidr = "10.201.0.0/24" if "vsenv 1" in script else "10.202.0.0/24"
            body = (
                "===ARODONATA_IP_ROUTE_START===\n"
                f"{cidr} via 10.0.0.254 dev eth1 proto static\n"
                "===ARODONATA_IP_ROUTE_END===\n"
            )
            return ApiCallResult(
                success=True,
                data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
            )

        async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
            _ = (args, kwargs)
            return ApiQueryResult(success=True, objects=[])

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            _ = (args, kwargs)
            return "ded-sid-fb", "10.0.0.1"

        async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
            _ = (args, kwargs)
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            _ = logout

    for cprid_succeeds in (True, False):
        db = DatabaseManager()
        await db.initialize()
        try:
            cache = SqlCacheAdapter(db)
            lock_port = SqlLockAdapter(db)
            settings = ArodonataSettings(
                mgmt_name="mds1",
                mgmt_ip="127.0.0.1",
                api_key="test-key",
                vsnext_smo_map={"vgw-1": "smo-78", "vgw-2": "smo-78"},
                cprid_script_mode="inline",
            )
            api = _InlineFallbackApi(cprid_succeeds=cprid_succeeds)
            dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
            coord = DomainSyncCoordinator(
                settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
            )
            asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
            obj_svc = __import__("arodonata.core.services.object_service", fromlist=["ObjectService"]).ObjectService(
                settings=settings, api=api, cache=cache, coordinator=coord
            )
            topo_svc = TopologyService(
                settings=settings,
                api=api,
                cache=cache,
                coordinator=coord,
                asset_service=asset_svc,
                object_service=obj_svc,
            )

            smo = Asset.from_cp_dict("mds1", "DomCore", {"uid": "u-smo", "name": "smo-78", "type": "simple-gateway"})
            vgw1 = Asset.from_cp_dict(
                "mds1", "DomA", {"uid": "u-v1", "name": "vgw-1", "type": "simple-gateway"}
            ).model_copy(update={"raw_data": {"vsid": 1}})
            vgw2 = Asset.from_cp_dict(
                "mds1", "DomA", {"uid": "u-v2", "name": "vgw-2", "type": "simple-gateway"}
            ).model_copy(update={"raw_data": {"vsid": 2}})
            await cache.replace_domain_assets("mds1", "DomCore", [smo])
            await cache.replace_domain_assets("mds1", "DomA", [vgw1, vgw2])

            async def _failing_ssh(_t: GatewayCliTarget, _s: str) -> GatewayCliResult:
                return GatewayCliResult(
                    success=False, error_code="ssh_down", error_message="port 22 refused", executor="ssh"
                )

            outcome = await topo_svc.collect_gateway_routes(
                mgmt_name="mds1",
                domains=["DomA"],
                gateway_cli=_failing_ssh,
                fallback_to_cprid=True,
            )
            if cprid_succeeds:
                assert outcome.succeeded_gateways == 2
                assert outcome.failed_gateways == 0
                assert api.run_calls == 2
            else:
                assert outcome.failed_gateways == 2
                assert all(g.error_code != "vsx_bundle_missing" for g in outcome.gateways)
        finally:
            await db.close()


def test_bare_zero_destination_parses_as_default_route() -> None:
    """Ensure bare `0.0.0.0` in both CLISH and `ip route` parses as default `0.0.0.0/0`, not `/32`."""
    from arodonata.core.services.topology.route_parsers import parse_clish_show_route, parse_ip_route_show

    clish_routes = parse_clish_show_route("S        0.0.0.0             via 172.21.0.1, eth0")
    ip_routes = parse_ip_route_show("0.0.0.0 via 172.21.0.1 dev eth0 proto static")
    assert len(clish_routes) == 1
    assert str(clish_routes[0].destination) == "0.0.0.0/0"
    assert len(ip_routes) == 1
    assert str(ip_routes[0].destination) == "0.0.0.0/0"


@pytest.mark.spec("SCN-TOPO-035-1")
@pytest.mark.asyncio
async def test_cross_domain_ssh_fallback_isolates_cprid_per_domain() -> None:
    """SCN-TOPO-035-1 (DA-009): Cross-domain SSH failure falls back to domain-scoped CPRID per follower domain."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        cprid_calls_by_domain: list[str] = []

        class _CrossDomainCpridApi:
            async def api_call(
                self,
                mgmt_name: str,
                command: str,
                payload: dict[str, Any] | None = None,
                **kwargs: Any,
            ) -> ApiCallResult:
                _ = mgmt_name
                if command == "run-script":
                    dom_hint = str(kwargs.get("domain") or kwargs.get("sid") or "")
                    cprid_calls_by_domain.append(dom_hint)
                    if dom_hint == "DomA":
                        return ApiCallResult(
                            success=False, status_code=500, error_code="err_dom_a", error_message="DomA cprid failed"
                        )
                    body = (
                        "===ARODONATA_IP_ROUTE_START===\n"
                        "10.222.0.0/24 via 10.2.0.254 dev eth1 proto static\n"
                        "===ARODONATA_IP_ROUTE_END===\n"
                    )
                    return ApiCallResult(
                        success=True,
                        data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
                    )
                _ = payload
                return ApiCallResult(success=True, data={})

            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=[])

            async def create_dedicated_session(self, _m: str, domain: str = "", **_kw: Any) -> tuple[str, str]:
                return f"sid-{domain}", "10.0.0.1"

            async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
                return True

        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            cprid_script_mode="inline",
            vsnext_smo_map={"vgw-a": "smo-78", "vgw-b": "smo-78"},
        )
        api = _CrossDomainCpridApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = __import__("arodonata.core.services.object_service", fromlist=["ObjectService"]).ObjectService(
            settings=settings, api=api, cache=cache, coordinator=coord
        )
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        smo = Asset.from_cp_dict("mds1", "DomCore", {"uid": "u-smo", "name": "smo-78", "type": "CpmiVsxClusterNetobj"})
        vgw_a = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {
                "uid": "u-vgw-a",
                "name": "vgw-a",
                "type": "simple-gateway",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.1.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(update={"raw_data": {"vsid": 1}})
        vgw_b = Asset.from_cp_dict(
            "mds1",
            "DomB",
            {
                "uid": "u-vgw-b",
                "name": "vgw-b",
                "type": "simple-gateway",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.2.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(update={"raw_data": {"vsid": 2}})
        await cache.replace_domain_assets("mds1", "DomCore", [smo])
        await cache.replace_domain_assets("mds1", "DomA", [vgw_a])
        await cache.replace_domain_assets("mds1", "DomB", [vgw_b])

        async def _ssh_fails(_t: GatewayCliTarget, _s: str) -> GatewayCliResult:
            return GatewayCliResult(success=False, error_code="ssh_down", error_message="port 22 down", executor="ssh")

        out = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domains=["DomA", "DomB"],
            gateway_cli=_ssh_fails,
            fallback_to_cprid=True,
        )
        by_gw = {g.gateway_name: g for g in out.gateways}
        assert by_gw["vgw-a"].success is False
        assert by_gw["vgw-b"].success is True
        assert by_gw["vgw-b"].routes_collected > 0
        assert "DomA" in cprid_calls_by_domain and "DomB" in cprid_calls_by_domain
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-035-2")
@pytest.mark.asyncio
async def test_empty_cprid_payload_and_markerless_output_fail_closed_preserving_cache() -> None:
    """SCN-TOPO-035-2 (DA-023): Empty task-details and marker-less route output fail closed without wiping cache."""
    from datetime import UTC, datetime

    from arodonata.core.models.topology import GatewayTopologyEntry

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)

        class _EmptyPayloadApi:
            async def api_call(self, _m: str, command: str, *_a: Any, **_kw: Any) -> ApiCallResult:
                if command == "run-script":
                    return ApiCallResult(success=True, data={})
                if command == "show-repository-script":
                    return ApiCallResult(success=True, data={"name": "arodonata-route-collect"})
                return ApiCallResult(success=True, data={})

            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=[])

            async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
                return "sid-empty", "10.0.0.1"

            async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
                return True

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", cprid_script_mode="repository")
        api = _EmptyPayloadApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = __import__("arodonata.core.services.object_service", fromlist=["ObjectService"]).ObjectService(
            settings=settings, api=api, cache=cache, coordinator=coord
        )
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        gw = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {"uid": "u-gw-keep", "name": "gw-keep", "type": "simple-gateway", "ipv4-address": "10.0.0.10"},
        )
        await cache.replace_domain_assets("mds1", "DomA", [gw])
        cached_entry = GatewayTopologyEntry(
            id="mds1:DomA:u-gw-keep:eth1:gaia_static_route:10.99.0.0/24",
            mgmt_name="mds1",
            domain_name="DomA",
            gateway_id=gw.id,
            gateway_asset_id=gw.asset_id,
            gateway_uid=gw.uid,
            gateway_name=gw.name,
            gateway_type=gw.type,
            interface_name="eth1",
            ip_version=4,
            source_type="gaia_static_route",
            source_ref="nexthop:10.0.0.254",
            cidr_or_range="10.99.0.0/24",
            ip_first_hex="0000000000000000000000000a630000",
            ip_last_hex="0000000000000000000000000a6300ff",
            ip_first_int=174260224,
            ip_last_int=174260479,
            prefix_len=24,
            updated_at=datetime.now(UTC),
        )
        await cache.replace_domain_topology(
            "mds1", "DomA", [cached_entry], gateway_uids=[gw.uid], source_types=["gaia_static_route"]
        )

        out1 = await topo_svc.collect_gateway_routes(mgmt_name="mds1", domains=["DomA"])
        assert out1.failed_gateways == 1
        assert out1.gateways[0].error_code == "cprid_empty_payload"

        async def _markerless_ssh(_t: GatewayCliTarget, _s: str) -> GatewayCliResult:
            return GatewayCliResult(success=True, stdout="no route markers at all\n", executor="ssh")

        out2 = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1", domains=["DomA"], gateway_cli=_markerless_ssh, fallback_to_cprid=False
        )
        assert out2.failed_gateways == 1
        assert out2.gateways[0].error_code == "route_output_malformed"
        remaining = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="DomA", gateway_uids=[gw.uid])
        assert len(remaining) == 1 and remaining[0].cidr_or_range == "10.99.0.0/24"
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-035-3")
def test_vsx_ipv6_nexthop_and_inline_ipv6_objects_hydrate_cleanly() -> None:
    """SCN-TOPO-035-3 (DA-024): ipv6-nexthop keys and inline IPv6 host/subnet6/range6 objects normalize cleanly."""
    from arodonata.core.services.topology.normalizer import (
        _parse_route_destination,
        _parse_route_nexthop_and_interface,
    )
    from arodonata.core.services.topology.objects import _unpack_topology_raw_object

    route1 = {"destination": {"subnet6": "2001:db8:10::", "mask-length6": 64}, "ipv6-nexthop": "2001:db8:1::fe"}
    route2 = {"destination": {"ipv6-address": "2001:db8:20::5"}, "ipv6_nexthop": "2001:db8:1::fd"}

    dst1 = _parse_route_destination(route1)
    nh1, _ = _parse_route_nexthop_and_interface(route1)
    assert str(dst1) == "2001:db8:10::/64" and str(nh1) == "2001:db8:1::fe"

    dst2 = _parse_route_destination(route2)
    nh2, _ = _parse_route_nexthop_and_interface(route2)
    assert str(dst2) == "2001:db8:20::5/128" and str(nh2) == "2001:db8:1::fd"

    assert _unpack_topology_raw_object({"subnet6": "2001:db8:30::", "mask-length6": 48}, {}, {}) is not None
    assert _unpack_topology_raw_object({"ipv6-address": "2001:db8:40::1"}, {}, {}) is not None
    assert (
        _unpack_topology_raw_object(
            {"ipv6-address-first": "2001:db8:50::1", "ipv6-address-last": "2001:db8:50::ff"}, {}, {}
        )
        is not None
    )
