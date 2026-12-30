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
    """SCN-TOPO-035-1: Distinct execution domains isolate on CPRID fallback while shared-parent cross-domain VSs coalesce on node_domain_name."""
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
                    if dom_hint == "DomCore":
                        bundle = (
                            "===ARODONATA_VSX_BUNDLE_START===\n"
                            "===ARODONATA_VS_START vsid=1 name=vs-app===\n"
                            "===ARODONATA_IP_ROUTE_START===\n"
                            "10.111.0.0/24 via 10.1.0.254 dev eth1 proto static\n"
                            "===ARODONATA_IP_ROUTE_END===\n"
                            "===ARODONATA_VS_END===\n"
                            "===ARODONATA_VS_START vsid=2 name=vs-web===\n"
                            "===ARODONATA_IP_ROUTE_START===\n"
                            "10.112.0.0/24 via 10.2.0.254 dev eth1 proto static\n"
                            "===ARODONATA_IP_ROUTE_END===\n"
                            "===ARODONATA_VS_END===\n"
                            "===ARODONATA_VSX_BUNDLE_END===\n"
                        )
                        return ApiCallResult(
                            success=True,
                            data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": bundle}]}]},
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
                if command == "show-repository-script":
                    return ApiCallResult(success=True, data={"name": "arodonata-collect-routes-v1"})
                _ = payload
                return ApiCallResult(success=True, data={})

            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=[])

            async def create_dedicated_session(self, _m: str, domain: str = "", **_kw: Any) -> tuple[str, str]:
                return f"sid-{domain}", "10.0.0.1"

            async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
                return True

        # Part A: Distinct execution domains (DomA vs DomB via uncached vsnext_smo_map IP) stay strictly isolated on CPRID fallback
        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            cprid_script_mode="inline",
            vsnext_smo_map={"vgw-a": "10.99.99.78", "vgw-b": "10.99.99.78"},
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

        # Part B: Cross-domain VSs sharing one physical VSX chassis in DomCore coalesce onto a single DomCore CPRID flight
        # and persist routes separately under DomA and DomB.
        cprid_calls_by_domain.clear()
        chassis = Asset.from_cp_dict(
            "mds1",
            "DomCore",
            {
                "uid": "u-vsx-chassis",
                "name": "vsx-chassis-core",
                "type": "CpmiVsxClusterNetobj",
                "cluster-member-names": [{"uid": "u-m1", "name": "vsx-core-m1"}],
            },
        )
        member = Asset.from_cp_dict(
            "mds1",
            "DomCore",
            {
                "uid": "u-m1",
                "name": "vsx-core-m1",
                "type": "CpmiVsxClusterMember",
                "ipv4-address": "10.99.0.1",
                "parent-uid": "u-vsx-chassis",
            },
        )
        vs_app = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {
                "uid": "u-vs-app",
                "name": "vs-app",
                "type": "CpmiVsClusterNetobj",
                "ipv4-address": "10.1.0.1",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.1.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(
            update={
                "parent_uid": "u-vsx-chassis",
                "parent_name": "vsx-chassis-core",
                "parent_id": chassis.id,
                "parent_asset_id": chassis.asset_id,
                "raw_data": {"vsid": 1},
            }
        )
        vs_web = Asset.from_cp_dict(
            "mds1",
            "DomB",
            {
                "uid": "u-vs-web",
                "name": "vs-web",
                "type": "CpmiVsClusterNetobj",
                "ipv4-address": "10.2.0.1",
                "interfaces": [{"name": "eth1", "ipv4-address": "10.2.0.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(
            update={
                "parent_uid": "u-vsx-chassis",
                "parent_name": "vsx-chassis-core",
                "parent_id": chassis.id,
                "parent_asset_id": chassis.asset_id,
                "raw_data": {"vsid": 2},
            }
        )
        await cache.replace_domain_assets("mds1", "DomCore", [chassis, member])
        await cache.replace_domain_assets("mds1", "DomA", [vs_app])
        await cache.replace_domain_assets("mds1", "DomB", [vs_web])

        out_vs = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domains=["DomA", "DomB"],
            gateway_cli=_ssh_fails,
            fallback_to_cprid=True,
            cprid_script_mode="repository",
        )
        by_vs = {g.gateway_name: g for g in out_vs.gateways}
        assert by_vs["vs-app"].success is True and by_vs["vs-app"].domain_name == "DomA"
        assert by_vs["vs-web"].success is True and by_vs["vs-web"].domain_name == "DomB"
        assert cprid_calls_by_domain == ["DomCore"]
        dom_a_routes = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="DomA", gateway_uids=["u-vs-app"])
        dom_b_routes = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="DomB", gateway_uids=["u-vs-web"])
        assert any(r.cidr_or_range == "10.111.0.0/24" for r in dom_a_routes)
        assert any(r.cidr_or_range == "10.112.0.0/24" for r in dom_b_routes)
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


@pytest.mark.spec("SCN-TOPO-033-1", "SCN-GWEXEC-004-3")
def test_target_and_node_result_preserve_execution_domain_and_unresolved_flag() -> None:
    """SCN-TOPO-033-1 / SCN-GWEXEC-004-3: Separate domain_name from node_domain_name and flag unresolved VS parents."""
    from arodonata.core.models.gateway_exec import NodeExecutionResult
    from arodonata.core.services.gateway_exec.resolver import resolve_gateway_cli_targets

    target_default = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App",
        gateway_uid="u-gw",
        gateway_name="gw1",
        gateway_type="simple-gateway",
        node_uid="u-gw",
        node_name="gw1",
    )
    assert target_default.node_domain_name == "Dom-App"
    assert target_default.node_domain_unresolved is False

    node_default = NodeExecutionResult(
        mgmt_name="mds1",
        domain_name="Dom-App",
        gateway_name="gw1",
        node_name="gw1",
    )
    assert node_default.node_domain_name == "Dom-App"

    vs_orphan = Asset.from_cp_dict(
        "mds1",
        "Dom-App",
        {"uid": "u-vs-orphan", "name": "vs-orphan", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.3.0.1"},
    ).model_copy(update={"raw_data": {"vsid": 5}})
    orphan_targets = resolve_gateway_cli_targets(vs_orphan, [vs_orphan])
    assert len(orphan_targets) == 1
    assert orphan_targets[0].domain_name == "Dom-App"
    assert orphan_targets[0].node_domain_name == "Dom-App"
    assert orphan_targets[0].node_domain_unresolved is True

    chassis = Asset.from_cp_dict(
        "mds1",
        "Dom-Core",
        {
            "uid": "u-ch",
            "name": "vsx-ch",
            "type": "CpmiVsxClusterNetobj",
            "cluster-member-names": [{"uid": "u-m1", "name": "m1"}],
        },
    )
    member = Asset.from_cp_dict(
        "mds1",
        "Dom-Core",
        {"uid": "u-m1", "name": "m1", "type": "CpmiVsxClusterMember", "ipv4-address": "10.99.0.1"},
    )
    vs_linked = vs_orphan.model_copy(update={"parent_uid": "u-ch", "parent_id": chassis.id})
    linked_targets = resolve_gateway_cli_targets(vs_linked, [vs_linked, chassis, member])
    assert len(linked_targets) == 1
    assert linked_targets[0].domain_name == "Dom-App"
    assert linked_targets[0].node_domain_name == "Dom-Core"
    assert linked_targets[0].node_domain_unresolved is False


@pytest.mark.spec("SCN-TOPO-033-1", "SCN-GWEXEC-004-3")
@pytest.mark.asyncio
async def test_targeted_parent_domain_hydration_validates_caps_and_fails_closed() -> None:
    """SCN-TOPO-033-1 / SCN-GWEXEC-004-3: Targeted parent hydration never scans whole MDS, validates/caps domains, and raises CacheError on failure."""
    from unittest.mock import AsyncMock

    from arodonata.core.errors import CacheError
    from arodonata.core.models.domains import DomainInfo, RefreshOutcome
    from arodonata.core.services.gateway_exec._hydration import resolve_orchestrator_targets

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")

        chassis = Asset.from_cp_dict(
            "mds1",
            "Dom-Core",
            {"uid": "u-ch", "name": "ch1", "type": "CpmiVsxClusterNetobj", "ipv4-address": "10.99.0.1"},
        )
        vs_app = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {"uid": "u-vs1", "name": "vs1", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.1.0.1"},
        ).model_copy(
            update={
                "parent_id": "mds1:dom-core:u-ch",
                "raw_data": {
                    "vsid": 1,
                    "vsx-gateway": {"name": "ch1", "domain": {"name": "dom-core"}},
                    "contained-in": {"domain": {"name": "Bad\x00Domain"}},
                    "parent": {"domain": {"name": "Unknown-Dom"}},
                },
            }
        )
        # Seed Dom-Core in domain inventory with canonical casing, plus 35 extra domains for cap testing.
        domain_infos = [
            DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App"),
            DomainInfo(mgmt_name="mds1", uid="d-core", name="Dom-Core"),
        ]
        await cache.upsert_domains(domain_infos)
        await cache.replace_domain_assets("mds1", "Dom-App", [vs_app])

        refresh_calls: list[dict[str, Any]] = []

        async def _fake_refresh_assets(**kwargs: Any) -> RefreshOutcome:
            refresh_calls.append(dict(kwargs))
            assert kwargs.get("domains") is not None, "EA-024 violation: whole-MDS scan triggered!"
            assert kwargs.get("mode") == "smart"
            if "Dom-Core" in (kwargs.get("domains") or []):
                await cache.replace_domain_assets("mds1", "Dom-Core", [chassis])
            return RefreshOutcome(scope="assets", refreshed_domains=list(kwargs.get("domains") or []))

        fake_api = _FleetFakeApi(cprid_delay=0.0)
        dom_svc = DomainService(settings=settings, api=fake_api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=fake_api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=fake_api, cache=cache, coordinator=coord)
        asset_svc.refresh_assets = AsyncMock(side_effect=_fake_refresh_assets)  # type: ignore[method-assign]

        targets = await resolve_orchestrator_targets(
            settings=settings,
            cache=cache,
            asset_service=asset_svc,
            mgmt_name="mds1",
            domain=None,
            domains=["Dom-App"],
            gateways=None,
            raw_targets=None,
            include_global=False,
            include_non_sic=False,
            fail_on_parent_hydration_error=True,
        )
        assert len(refresh_calls) == 1
        assert refresh_calls[0]["domains"] == ["Dom-Core"]
        assert len(targets) == 1
        assert targets[0].domain_name == "Dom-App"
        assert targets[0].node_domain_name == "Dom-Core"

        # Verify > 32 cap truncates cleanly for best-effort (fail_on_parent_hydration_error=False),
        # fails closed BEFORE hydration when fail_on_parent_hydration_error=True,
        # and redacts SIDs when <= 32 parent hydration fails.
        many_domains = [
            DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App"),
            *(DomainInfo(mgmt_name="mds1", uid=f"d-{i}", name=f"Dom-Parent-{i:02d}") for i in range(40)),
        ]
        await cache.upsert_domains(many_domains)
        many_vs = [
            Asset.from_cp_dict(
                "mds1",
                "Dom-App",
                {
                    "uid": f"u-vs-{i}",
                    "name": f"vs-{i}",
                    "type": "CpmiVsClusterNetobj",
                    "ipv4-address": f"10.1.0.{i + 1}",
                },
            ).model_copy(update={"parent_id": f"mds1:Dom-Parent-{i:02d}:u-ch-{i}", "raw_data": {"vsid": i + 1}})
            for i in range(40)
        ]
        await cache.replace_domain_assets("mds1", "Dom-App", many_vs)
        refresh_calls.clear()

        async def _cap_refresh(**kwargs: Any) -> RefreshOutcome:
            refresh_calls.append(dict(kwargs))
            return RefreshOutcome(
                scope="assets",
                failed_domains={"mds1:Dom-Parent-00": "sync failed with sid=secret-sid-1234567890"},
            )

        asset_svc.refresh_assets = AsyncMock(side_effect=_cap_refresh)  # type: ignore[method-assign]
        await resolve_orchestrator_targets(
            settings=settings,
            cache=cache,
            asset_service=asset_svc,
            mgmt_name="mds1",
            domain=None,
            domains=["Dom-App"],
            gateways=None,
            raw_targets=None,
            include_global=False,
            include_non_sic=False,
            fail_on_parent_hydration_error=False,
        )
        assert len(refresh_calls) == 1
        assert len(refresh_calls[0]["domains"]) == 32

        refresh_calls.clear()
        with pytest.raises(CacheError, match="exceeding cap 32"):
            await resolve_orchestrator_targets(
                settings=settings,
                cache=cache,
                asset_service=asset_svc,
                mgmt_name="mds1",
                domain=None,
                domains=["Dom-App"],
                gateways=None,
                raw_targets=None,
                include_global=False,
                include_non_sic=False,
                fail_on_parent_hydration_error=True,
            )
        assert refresh_calls == []

        await cache.replace_domain_assets("mds1", "Dom-App", many_vs[:5])
        with pytest.raises(CacheError) as exc_info:
            await resolve_orchestrator_targets(
                settings=settings,
                cache=cache,
                asset_service=asset_svc,
                mgmt_name="mds1",
                domain=None,
                domains=["Dom-App"],
                gateways=None,
                raw_targets=None,
                include_global=False,
                include_non_sic=False,
                fail_on_parent_hydration_error=True,
            )
        assert len(refresh_calls) == 1
        assert len(refresh_calls[0]["domains"]) == 5
        assert "secret-sid-1234567890" not in str(exc_info.value)
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-004-3")
@pytest.mark.asyncio
async def test_cprid_routing_session_normalization_and_auto_mode_use_node_domain_name() -> None:
    """SCN-GWEXEC-004-3: CpridExecutor, AutoScriptModeResolver, and domain_fallback_inline route via node_domain_name."""
    from arodonata.core.services.gateway_exec._transports import CpridGatewayTransport
    from arodonata.core.services.script_service import ScriptRepositoryService
    from arodonata.core.services.topology.route_executor import execute_gateway_cli
    from arodonata.core.services.topology.route_scripts import AutoScriptModeResolver

    seen_api_domains: list[str | None] = []
    seen_session_domains: list[str] = []

    class _RoutingApi:
        async def api_call(
            self,
            _mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kwargs: Any,
        ) -> ApiCallResult:
            dom = kwargs.get("domain")
            seen_api_domains.append(dom)
            if command == "run-script" and "script" not in (payload or {}):
                s_name = (payload or {}).get("script-name", "arodonata-collect-routes-v1")
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message=f"Requested object [{s_name}] not found",
                )
            if command == "run-script":
                body = (
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "10.88.0.0/24 via 10.88.0.254 dev eth1 proto static\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                )
                return ApiCallResult(
                    success=True,
                    data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
                )
            return ApiCallResult(success=True, data={})

        async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
            return ApiQueryResult(success=True, objects=[])

        async def create_dedicated_session(self, _m: str, domain: str = "", **_kw: Any) -> tuple[str, str]:
            seen_session_domains.append(domain)
            return f"sid-{domain}", "10.0.0.1"

        async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
            return True

    api = _RoutingApi()
    auto_resolver = AutoScriptModeResolver()
    domain_fallback_inline: dict[tuple[str, str], bool] = {}

    async def _sess_getter(_m: str, d_name: str) -> tuple[str, str]:
        seen_session_domains.append(d_name)
        return f"sid-{d_name}", "10.0.0.1"

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App",
        node_domain_name="Dom-Core",
        gateway_uid="u-vs1",
        gateway_name="vs1",
        gateway_type="CpmiVsClusterNetobj",
        node_uid="u-m1",
        node_name="m1",
        vsid=1,
        vs_name="vs1",
    )
    res = await execute_gateway_cli(
        target,
        "echo hi",
        api=api,
        fallback_to_cprid=True,
        cprid_session_getter=_sess_getter,
        cprid_script_mode="auto",
        auto_mode_resolver=auto_resolver,
        domain_fallback_inline=domain_fallback_inline,
    )
    assert res.success is True
    assert all(d == "Dom-Core" for d in seen_api_domains)
    assert auto_resolver.get_resolved("mds1", "Dom-Core") == "inline"
    assert auto_resolver.get_resolved("mds1", "Dom-App") is None
    assert domain_fallback_inline == {("mds1", "Dom-Core"): True}

    from arodonata.core.models.gateway_exec import GatewayCommandBundle

    seen_api_domains.clear()
    transport = CpridGatewayTransport(
        api=api,
        script_service=ScriptRepositoryService(api=api),
        cprid_script_mode="auto",
        auto_mode_resolver=AutoScriptModeResolver(),
    )
    bundle = GatewayCommandBundle(name="probe", commands={"c": "uname"})
    res_tr = await transport.execute(target, "echo hi", bundle=bundle)
    assert res_tr.success is True
    assert all(d == "Dom-Core" for d in seen_api_domains)
    assert transport._auto_mode_resolver.get_resolved("mds1", "Dom-Core") == "inline"
    assert transport._auto_mode_resolver.get_resolved("mds1", "Dom-App") is None


@pytest.mark.spec("SCN-TOPO-033-1", "SCN-GWEXEC-004-3")
@pytest.mark.asyncio
async def test_parent_hydration_slot_hints_string_domains_and_secret_redaction() -> None:
    """SCN-TOPO-033-1 / SCN-GWEXEC-004-3: Cover vs_slot_obj hints, string domain hints, cold/initial failure CacheError, and SSH secret redaction."""
    from unittest.mock import AsyncMock

    from arodonata.core.errors import CacheError
    from arodonata.core.models.domains import DomainInfo, RefreshOutcome
    from arodonata.core.services.gateway_exec._hydration import resolve_orchestrator_targets

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            gateway_ssh_password="ssh-password-secret",
            gateway_ssh_passphrase="ssh-passphrase-secret",
        )
        fake_api = _FleetFakeApi(cprid_delay=0.0)
        dom_svc = DomainService(settings=settings, api=fake_api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=fake_api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=fake_api, cache=cache, coordinator=coord)

        # 1. Cold domain_set=None failure raises CacheError with SSH secrets scrubbed
        asset_svc.refresh_assets = AsyncMock(  # type: ignore[method-assign]
            return_value=RefreshOutcome(
                scope="assets",
                failed_domains={"mds1:Global": "err with ssh-password-secret and ssh-passphrase-secret"},
            )
        )
        with pytest.raises(CacheError) as exc_cold:
            await resolve_orchestrator_targets(
                settings=settings,
                cache=cache,
                asset_service=asset_svc,
                mgmt_name="mds1",
                domain=None,
                domains=None,
                gateways=None,
                raw_targets=None,
                include_global=False,
                include_non_sic=False,
                fail_on_parent_hydration_error=True,
            )
        assert "ssh-password-secret" not in str(exc_cold.value)
        assert "ssh-passphrase-secret" not in str(exc_cold.value)

        # 2. Initial missing domain failure raises CacheError when fail_on_parent_hydration_error=True
        asset_svc.refresh_assets = AsyncMock(  # type: ignore[method-assign]
            return_value=RefreshOutcome(scope="assets", failed_domains={"mds1:Dom-App": "boom"})
        )
        with pytest.raises(CacheError):
            await resolve_orchestrator_targets(
                settings=settings,
                cache=cache,
                asset_service=asset_svc,
                mgmt_name="mds1",
                domain=None,
                domains=["Dom-App"],
                gateways=None,
                raw_targets=None,
                include_global=False,
                include_non_sic=False,
                fail_on_parent_hydration_error=True,
            )

        # 3. vs_slot_obj hint via linked-target dict & string domain mapping + empty domain inventory fail-closed
        vs_slot_linked = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {"uid": "u-vs-slot", "name": "vs-slot", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.7.0.1"},
        ).model_copy(
            update={
                "raw_data": {
                    "vsid": 3,
                    "vsx-gateway": {"domain": "   "},
                }
            }
        )
        slot_stub = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {"uid": "u-slot-stub", "name": "ch_vs-slot", "type": "vs_slot_obj"},
        ).model_copy(
            update={
                "parent_id": "mds1:Dom-Slot-Core:u-ch-slot",
                "raw_data": {
                    "linked-target": {"uid": "u-vs-slot"},
                    "parent": {"domain": "Dom-Slot-Core"},
                },
            }
        )
        wrong_suffix_slot = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {"uid": "u-slot-wrong", "name": "legacy_vs-slot", "type": "vs_slot_obj"},
        ).model_copy(
            update={
                "parent_id": "mds1:Dom-Wrong-Suffix:u-ch-wrong",
                "raw_data": {"parent": {"domain": "Dom-Wrong-Suffix"}},
            }
        )
        vsw_skip = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {
                "uid": "u-vsw",
                "name": "vsw",
                "type": "CpmiVsClusterNetobj",
                "isBridge": True,
                "firewall": "NOT_MINUS_INSTALLED",
                "ipaddr": "",
            },
        )
        ch_slot = Asset.from_cp_dict(
            "mds1",
            "Dom-Slot-Core",
            {"uid": "u-ch-slot", "name": "ch-slot", "type": "CpmiVsxClusterNetobj", "ipv4-address": "10.99.7.1"},
        )
        await cache.replace_domain_assets("mds1", "Dom-App", [vs_slot_linked, slot_stub, wrong_suffix_slot, vsw_skip])
        hydrated_doms: list[str] = []

        async def _hyd_slot(**kwargs: Any) -> RefreshOutcome:
            hydrated_doms.extend(kwargs.get("domains") or [])
            await cache.replace_domain_assets("mds1", "Dom-Slot-Core", [ch_slot])
            return RefreshOutcome(scope="assets", refreshed_domains=["Dom-Slot-Core"])

        asset_svc.refresh_assets = AsyncMock(side_effect=_hyd_slot)  # type: ignore[method-assign]
        dom_svc.refresh_domains = AsyncMock(return_value=[])  # type: ignore[method-assign]

        # Empty domain inventory fails closed: skips unvalidated hints when False, raises CacheError when True
        res_empty_inv = await resolve_orchestrator_targets(
            settings=settings,
            cache=cache,
            asset_service=asset_svc,
            mgmt_name="mds1",
            domain=None,
            domains=["Dom-App"],
            gateways=["vs-slot"],
            raw_targets=None,
            include_global=False,
            include_non_sic=False,
            fail_on_parent_hydration_error=False,
        )
        assert hydrated_doms == []
        assert res_empty_inv[0].node_domain_unresolved is True

        with pytest.raises(CacheError, match="domain inventory is unavailable"):
            await resolve_orchestrator_targets(
                settings=settings,
                cache=cache,
                asset_service=asset_svc,
                mgmt_name="mds1",
                domain=None,
                domains=["Dom-App"],
                gateways=["vs-slot"],
                raw_targets=None,
                include_global=False,
                include_non_sic=False,
                fail_on_parent_hydration_error=True,
            )

        # Once domain inventory is populated, UID-matched slot stub wins over suffix-matched slot stub
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-slot", name="Dom-Slot-Core"),
                DomainInfo(mgmt_name="mds1", uid="d-wrong", name="Dom-Wrong-Suffix"),
            ]
        )
        res = await resolve_orchestrator_targets(
            settings=settings,
            cache=cache,
            asset_service=asset_svc,
            mgmt_name="mds1",
            domain=None,
            domains=["Dom-App"],
            gateways=["vs-slot"],
            raw_targets=None,
            include_global=False,
            include_non_sic=False,
            fail_on_parent_hydration_error=True,
        )
        assert hydrated_doms == ["Dom-Slot-Core"]
        assert len(res) == 1 and res[0].node_domain_name == "Dom-Slot-Core"
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-007-2", "SCN-TOPO-007-3")
@pytest.mark.asyncio
async def test_collect_gateway_routes_callable_timeout_unified_mds_ceiling_and_strict_concurrency() -> None:
    """DA-013 / DA-016: hanging GatewayCliCallable times out (and falls back when enabled), differing concurrency shares one per-MDS ceiling, and invalid concurrency raises ValidationError."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.services.object_service import ObjectService

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            route_collect_concurrency=2,
        )
        gws = [
            Asset.from_cp_dict(
                "mds1",
                dom,
                {
                    "uid": f"u-{dom.lower()}-{i}",
                    "name": f"gw-{dom.lower()}-{i}",
                    "type": "simple-gateway",
                    "ipv4-address": f"10.0.{idx}.{i}",
                },
            )
            for idx, dom in enumerate(("DomA", "DomB"), start=1)
            for i in (1, 2)
        ]
        await cache.replace_domain_assets("mds1", "DomA", [g for g in gws if g.domain_name == "DomA"])
        await cache.replace_domain_assets("mds1", "DomB", [g for g in gws if g.domain_name == "DomB"])

        fake_api = _FleetFakeApi(cprid_delay=0.04)
        dom_svc = DomainService(settings=settings, api=fake_api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=fake_api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=fake_api, cache=cache, coordinator=coord)
        topo_svc = TopologyService(
            settings=settings,
            api=fake_api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=ObjectService(settings=settings, api=fake_api, cache=cache, coordinator=coord),
        )

        # 1. Invalid concurrency values fail closed with ValidationError before any transport call
        for bad_conc in (0, -1, True, False):
            with pytest.raises(ValidationError):
                await topo_svc.collect_gateway_routes(mgmt_name="mds1", domain="DomA", concurrency=bad_conc)

        # 2. Hanging GatewayCliCallable times out with cli_timeout when fallback_to_cprid=False
        async def _hang_cli(_target: GatewayCliTarget, _script: str) -> str:
            await asyncio.sleep(5.0)
            return "never"

        out_no_fb = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domain="DomA",
            gateways=["gw-doma-1"],
            gateway_cli=_hang_cli,
            fallback_to_cprid=False,
            timeout=0.05,
        )
        assert out_no_fb.failed_gateways == 1
        assert out_no_fb.gateways[0].error_code == "cli_timeout"
        assert "timed out after 0.05s" in (out_no_fb.gateways[0].error or "")

        # 3. Hanging GatewayCliCallable falls back to CPRID cleanly when fallback_to_cprid=True
        out_fb = await topo_svc.collect_gateway_routes(
            mgmt_name="mds1",
            domain="DomA",
            gateways=["gw-doma-1"],
            gateway_cli=_hang_cli,
            fallback_to_cprid=True,
            timeout=0.05,
        )
        assert out_fb.succeeded_gateways == 1
        assert out_fb.gateways[0].executor == "cprid"

        # 4. Concurrent collect_gateway_routes() calls with differing concurrency respect single per-MDS ceiling (2)
        active = 0
        max_active = 0
        orig_api_call = fake_api.api_call

        async def _tracked_api_call(
            mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
        ) -> Any:
            nonlocal active, max_active
            if command == "run-script":
                active += 1
                max_active = max(max_active, active)
                try:
                    return await orig_api_call(mgmt_name, command, payload, **kw)
                finally:
                    active -= 1
            return await orig_api_call(mgmt_name, command, payload, **kw)

        fake_api.api_call = _tracked_api_call  # type: ignore[method-assign]
        res_a, res_b = await asyncio.gather(
            topo_svc.collect_gateway_routes(mgmt_name="mds1", domain="DomA", concurrency=None),
            topo_svc.collect_gateway_routes(mgmt_name="mds1", domain="DomB", concurrency=3),
        )
        assert res_a.succeeded_gateways == 2
        assert res_b.succeeded_gateways == 2
        assert max_active <= 2
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-020-3")
@pytest.mark.asyncio
async def test_collect_gateway_routes_taskgroup_preserves_unwrapped_server_identity_error() -> None:
    """DA-005 / SCN-TOPO-020-3: multi-gateway TaskGroup propagates unwrapped ServerIdentityError even when a sibling raises RuntimeError."""
    from arodonata.core.errors import UnknownServerCertificateError
    from arodonata.core.services.object_service import ObjectService

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
        gw1 = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {"uid": "u-id-1", "name": "gw-id-1", "type": "simple-gateway", "ipv4-address": "10.1.0.1"},
        )
        gw2 = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {"uid": "u-id-2", "name": "gw-id-2", "type": "simple-gateway", "ipv4-address": "10.1.0.2"},
        )
        await cache.replace_domain_assets("mds1", "DomA", [gw1, gw2])

        fake_api = _FleetFakeApi(cprid_delay=0.0)
        dom_svc = DomainService(settings=settings, api=fake_api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=fake_api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=fake_api, cache=cache, coordinator=coord)
        topo_svc = TopologyService(
            settings=settings,
            api=fake_api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=ObjectService(settings=settings, api=fake_api, cache=cache, coordinator=coord),
        )

        orig_get_lock = topo_svc._get_route_node_lock

        class _BoomLock:
            async def __aenter__(self) -> None:
                await asyncio.sleep(0.01)
                raise RuntimeError("sibling route task boom")

            async def __aexit__(self, *_a: Any) -> None:
                return None

        def _patched_lock(mgmt_key: str, node_key: str) -> Any:
            if "u-id-2" in node_key:
                return _BoomLock()
            return orig_get_lock(mgmt_key, node_key)

        async def _id_fail_cli(target: GatewayCliTarget, _script: str) -> str:
            await asyncio.sleep(0.01)
            raise UnknownServerCertificateError(f"{target.node_name}:22 SHA256:mitm-topo")

        topo_svc._get_route_node_lock = _patched_lock  # type: ignore[method-assign]
        with pytest.raises(UnknownServerCertificateError):
            await topo_svc.collect_gateway_routes(
                mgmt_name="mds1",
                domain="DomA",
                gateway_cli=_id_fail_cli,
                fallback_to_cprid=False,
            )
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-022-4")
@pytest.mark.asyncio
async def test_ssh_to_inline_cprid_fallback_accepts_vsx_bundle_framed_output(contract_checked: Any) -> None:
    """SCN-TOPO-022-4 (DA-008/DA-024): inline CPRID must accept VSX-bundle-framed output instead of failing it via single-VS markers."""
    import base64

    from arodonata.core.services.topology.route_executor import execute_gateway_cli
    from arodonata.core.services.topology.route_parsers import extract_vs_slice_from_bundle
    from arodonata.core.services.topology.route_scripts import build_route_collection_repository_script

    healthy_v4 = "===ARODONATA_IP_ROUTE_START===\n10.88.0.0/24 via 10.88.0.254 dev eth1 proto static\n===ARODONATA_IP_ROUTE_END===\n"
    broken_sibling = "===ARODONATA_VS_ERROR vsid=2 name=VS_2 error=vsenv 2 failed===\n"
    bundle_body = (
        f"{VSX_BUNDLE_START_MARKER}\n"
        "===ARODONATA_VS_START vsid=0 name=vgw-1===\n"
        f"{healthy_v4}"
        "===ARODONATA_VS_END===\n"
        "===ARODONATA_VS_START vsid=1 name=VS_1===\n"
        f"{healthy_v4}"
        "===ARODONATA_VS_END===\n"
        "===ARODONATA_VS_START vsid=2 name=VS_2===\n"
        f"{broken_sibling}"
        "===ARODONATA_VS_END===\n"
        "===ARODONATA_VSX_BUNDLE_END===\n"
    )

    class _BundleInlineApi:
        def __init__(self) -> None:
            self.run_calls = 0

        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
        ) -> ApiCallResult:
            _ = (mgmt_name, kw)
            if command != "run-script":
                return ApiCallResult(success=True, data={})
            self.run_calls += 1
            body = base64.b64encode(bundle_body.encode("utf-8")).decode("ascii")
            return ApiCallResult(
                success=True,
                data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
            )

    async def _ssh_refused(_t: GatewayCliTarget, _s: str) -> GatewayCliResult:
        return GatewayCliResult(success=False, stderr="connection refused", exit_code=255, executor="ssh")

    async def _sess_getter(_m: str, _d: str) -> tuple[str, str]:
        return "sid-inline-bundle", "10.0.0.1"

    api = contract_checked(_BundleInlineApi())
    bundle_script = build_route_collection_repository_script()

    # Case 1: VSNext VGW leader with vsid=None / vs_name only — the bundle never carries
    # `===ARODONATA_VSID_RESOLVED=`, and the pre-fix single-VS ladder flipped it to failure.
    vgw_target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App",
        node_domain_name="Dom-App",
        gateway_uid="u-vgw1",
        gateway_name="vgw-1",
        gateway_type="CpmiObjectWithBridge",
        node_uid="u-smo78",
        node_name="smo-78",
        vsid=None,
        vs_name="vgw-1",
    )
    res_vgw = await execute_gateway_cli(
        vgw_target,
        bundle_script,
        api=api,
        gateway_cli=_ssh_refused,
        fallback_to_cprid=True,
        cprid_session_getter=_sess_getter,
        cprid_script_mode="inline",
    )
    assert res_vgw.success is True, res_vgw.error_message
    assert res_vgw.bundle_stdout and VSX_BUNDLE_START_MARKER in res_vgw.bundle_stdout
    assert api.run_calls == 1
    slice_vgw = extract_vs_slice_from_bundle(res_vgw.stdout, vsid=None, vs_name="vgw-1", base_result=res_vgw)
    assert slice_vgw.success is True and "10.88.0.0/24" in slice_vgw.stdout

    # Case 2: multi-VS bundle with one broken sibling VS — the healthy VS_1 slice must extract
    # while the broken sibling keeps its own error (leader isolation, not bundle-wide failure).
    vs_target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App",
        node_domain_name="Dom-App",
        gateway_uid="u-vs1",
        gateway_name="VS_1",
        gateway_type="CpmiVsClusterNetobj",
        node_uid="u-smo78",
        node_name="smo-78",
        vsid=1,
        vs_name="VS_1",
    )
    res_vs = await execute_gateway_cli(
        vs_target,
        bundle_script,
        api=api,
        gateway_cli=_ssh_refused,
        fallback_to_cprid=True,
        cprid_session_getter=_sess_getter,
        cprid_script_mode="inline",
    )
    assert res_vs.success is True, res_vs.error_message
    assert res_vs.bundle_stdout and "===ARODONATA_VS_ERROR" in res_vs.bundle_stdout
    slice_healthy = extract_vs_slice_from_bundle(res_vs.stdout, vsid=1, vs_name="VS_1", base_result=res_vs)
    assert slice_healthy.success is True and "10.88.0.0/24" in slice_healthy.stdout
    slice_broken = extract_vs_slice_from_bundle(res_vs.stdout, vsid=2, vs_name="VS_2", base_result=res_vs)
    assert slice_broken.success is False and "vsenv 2 failed" in (slice_broken.error_message or "")

    # DA-024 shared ladder: marker-less inline CPRID output for a non-VS target still fails
    # closed with `route_output_malformed` instead of silently succeeding.
    class _MarkerlessApi:
        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
        ) -> ApiCallResult:
            _ = (mgmt_name, payload, kw)
            if command != "run-script":
                return ApiCallResult(success=True, data={})
            body = base64.b64encode(b"no route markers at all\n").decode("ascii")
            return ApiCallResult(
                success=True,
                data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": body}]}]},
            )

    gw_target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App",
        gateway_uid="u-gw1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        node_uid="u-gw1",
        node_name="gw-1",
    )
    res_bad = await execute_gateway_cli(
        gw_target,
        "ip route show",
        api=contract_checked(_MarkerlessApi()),
        fallback_to_cprid=True,
        cprid_session_getter=_sess_getter,
        cprid_script_mode="inline",
    )
    assert res_bad.success is False
    assert res_bad.error_code == "route_output_malformed"
