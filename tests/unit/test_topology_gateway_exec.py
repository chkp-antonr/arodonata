"""Unit tests for TopologyService split SSH/CPRID concurrency and SSH VSX/SMO coalescing."""

from __future__ import annotations

import asyncio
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

        async def _ssh_cli(target: GatewayCliTarget, _script: str) -> GatewayCliResult:
            nonlocal active_ssh, max_ssh
            active_ssh += 1
            max_ssh = max(max_ssh, active_ssh)
            try:
                await asyncio.sleep(0.05)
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
