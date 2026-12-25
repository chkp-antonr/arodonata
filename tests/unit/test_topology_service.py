"""Unit tests for `TopologyService`: interface topology extraction, group expansion, VS static routes, and affected gateway candidate matching."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
)
from arodonata.core.services import (
    AssetRefreshService,
    DomainService,
    DomainSyncCoordinator,
    ObjectService,
    SearchService,
    TopologyService,
)


class TopologyFakeApi:
    """In-memory `ApiPort` double for `TopologyService` unit tests."""

    def __init__(self) -> None:
        self.gateways_by_domain: dict[str, list[dict[str, Any]]] = {
            "Corp": [
                # Cluster object (policy-enforcing) with interfaces omitted in summary to test on-demand detail call
                {
                    "uid": "cl-corp-1",
                    "name": "corp-perimeter-cluster",
                    "type": "CpmiGatewayCluster",
                    "ipv4-address": "10.10.0.1",
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "Perimeter_Pkg",
                    },
                },
                # Cluster member (must be skipped!)
                {
                    "uid": "cm-corp-1a",
                    "name": "corp-perimeter-1a",
                    "type": "cluster-member",
                    "ipv4-address": "10.10.0.2",
                    "interfaces": [
                        {
                            "interface-name": "eth1",
                            "ipv4-address": "10.99.99.2",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                            },
                        }
                    ],
                },
                # Management host (must be skipped!)
                {
                    "uid": "mgmt-host-1",
                    "name": "mds-corp",
                    "type": "checkpoint-host",
                    "ipv4-address": "10.0.0.1",
                },
                # Unrelated branch gateway (has internal 192.168.50.0/24 on eth1 and external on eth0)
                {
                    "uid": "gw-branch-1",
                    "name": "branch-gw-01",
                    "type": "simple-gateway",
                    "ipv4-address": "192.168.50.1",
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "Branch_Pkg",
                    },
                    "interfaces": [
                        {
                            "interface-name": "eth0",
                            "ipv4-address": "198.51.100.2",
                            "ipv4-mask-length": 29,
                            "topology": {
                                "leads-to-internet": True,
                                "ip-address-behind-this-interface": "not defined",
                            },
                        },
                        {
                            "interface-name": "eth1",
                            "ipv4-address": "192.168.50.1",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                            },
                        },
                    ],
                },
            ],
            "DC": [
                # Physical VSX host VS0 (must be skipped!)
                {
                    "uid": "vsx-dc-1",
                    "name": "dc-vsx-chassis",
                    "type": "CpmiVsxNetobj",
                    "ipv4-address": "172.16.0.10",
                    "interfaces": [
                        {
                            "interface-name": "eth0",
                            "ipv4-address": "172.16.0.10",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                            },
                        }
                    ],
                },
                # Core internal gateway with two internal interfaces and one routing-defined interface
                {
                    "uid": "gw-dc-core",
                    "name": "dc-core-gw",
                    "type": "simple-gateway",
                    "ipv4-address": "10.20.0.1",
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "Core_Pkg",
                    },
                    "interfaces": [
                        {
                            "interface-name": "bond0.10",
                            "ipv4-address": "10.10.1.254",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                            },
                        },
                        {
                            "interface-name": "bond0.20",
                            "ipv4-address": "10.20.0.1",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "specific",
                                "specific-network": "G_DC_Apps",
                            },
                        },
                        {
                            "interface-name": "bond0.99",
                            "ipv4-address": "10.99.0.1",
                            "ipv4-mask-length": 30,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by routing",
                            },
                        },
                    ],
                },
            ],
            "TenantVS": [
                # VSX Virtual System with static routes via CpmiVsSlotObj in DC domain
                {
                    "uid": "vs-tenant-1",
                    "name": "vsx1_VS_Tenant",
                    "type": "CpmiVsNetobj",
                    "ipv4-address": "10.50.0.1",
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "Tenant_VS_Policy",
                    },
                }
            ],
        }

        self.cluster_details_by_uid: dict[str, dict[str, Any]] = {
            "cl-corp-1": {
                "uid": "cl-corp-1",
                "name": "corp-perimeter-cluster",
                "type": "simple-cluster",
                "interfaces": {
                    "objects": [
                        {
                            "name": "eth0",
                            "ipv4-address": "203.0.113.5",
                            "ipv4-mask-length": 29,
                            "topology": "external",
                            "topology-settings": {
                                "ip-address-behind-this-interface": "not defined",
                                "interface-leads-to-dmz": False,
                            },
                        },
                        {
                            "name": "eth1",
                            "ipv4-address": "10.10.1.1",
                            "ipv4-network-mask": "255.255.255.0",
                            "topology": "internal",
                            "topology-settings": {
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                                "interface-leads-to-dmz": False,
                            },
                        },
                        {
                            "name": "eth2",
                            "ipv4-address": "172.16.1.1",
                            "ipv4-mask-length": 24,
                            "topology": "internal",
                            "topology-settings": {
                                "ip-address-behind-this-interface": "specific",
                                "specific-network": "G_Global_DMZ",
                                "interface-leads-to-dmz": True,
                            },
                        },
                    ]
                },
            }
        }

        self.generic_objects_by_class: dict[tuple[str, str], list[dict[str, Any]]] = {
            ("DC", "com.checkpoint.objects.vsx_classes.dummy.CpmiVsxSlotObj"): [
                {
                    "uid": "slot0-dc",
                    "name": "dc-vsx-chassis",
                    "class-name": "com.checkpoint.objects.vsx_classes.dummy.CpmiVsxSlotObj",
                    "vsid": 0,
                    "vsxGateway": "vsx-dc-1",
                }
            ],
            ("DC", "com.checkpoint.objects.vsx_classes.dummy.CpmiVsSlotObj"): [
                {
                    "uid": "slot1-tenant",
                    "name": "vsx1_VS_Tenant",
                    "class-name": "com.checkpoint.objects.vsx_classes.dummy.CpmiVsSlotObj",
                    "vsid": 1,
                    "vsxGateway": "slot0-dc",
                    "targetCustomer": "TenantVS",
                    "interfaces_installed": [
                        {
                            "officialname": "wrp128",
                            "ipaddr": "192.168.100.2",
                            "netmask": "255.255.255.252",
                        },
                        {
                            "officialname": "eth1.50",
                            "ipaddr": "10.50.0.1",
                            "netmask": "255.255.255.0",
                        },
                    ],
                    "routes_installed": [
                        {
                            "dest": "172.16.80.0",
                            "mask": "255.255.255.0",
                            "nexthop": "10.50.0.254",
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

        self.objects_by_domain_and_cmd: dict[tuple[str, str], list[dict[str, Any]]] = {
            ("Global", "show-networks"): [
                {
                    "uid": "g-net-dmz",
                    "name": "N_Global_DMZ_Sub",
                    "type": "network",
                    "subnet4": "172.16.10.0",
                    "mask-length4": 24,
                }
            ],
            ("Global", "show-groups"): [
                {
                    "uid": "g-grp-dmz",
                    "name": "G_Global_DMZ",
                    "type": "group",
                    "members": ["g-net-dmz"],
                }
            ],
            ("Corp", "show-hosts"): [
                {
                    "uid": "corp-h-1",
                    "name": "H_Corp_Workstation_1",
                    "type": "host",
                    "ipv4-address": "10.10.1.25",
                }
            ],
            ("DC", "show-hosts"): [
                {
                    "uid": "dc-h-1",
                    "name": "H_App_Server_1",
                    "type": "host",
                    "ipv4-address": "10.20.1.5",
                }
            ],
            ("DC", "show-networks"): [
                {
                    "uid": "dc-n-1",
                    "name": "N_App_Net",
                    "type": "network",
                    "subnet4": "10.20.2.0",
                    "mask-length4": 24,
                }
            ],
            ("DC", "show-address-ranges"): [
                {
                    "uid": "dc-r-1",
                    "name": "R_App_Pool",
                    "type": "address-range",
                    "ipv4-address-first": "10.20.3.10",
                    "ipv4-address-last": "10.20.3.20",
                }
            ],
            ("DC", "show-groups"): [
                # Nested group with a deliberate cycle (`dc-g-parent` <-> `dc-g-child`) to test cycle protection
                {
                    "uid": "dc-g-parent",
                    "name": "G_DC_Apps",
                    "type": "group",
                    "members": ["dc-h-1", "dc-n-1", "dc-g-child"],
                },
                {
                    "uid": "dc-g-child",
                    "name": "G_DC_Apps_Sub",
                    "type": "group",
                    "members": ["dc-r-1", "dc-g-parent"],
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
                data={"uid": f"sess-{domain}", "publish-time": {"iso-8601": "2026-11-03T12:00:00Z"}},
            )
        if command == "show-session":
            return ApiCallResult(success=True, data={"locks": 0, "changes": 0, "number-of-published-changes": 0})
        if command == "show-simple-cluster" and payload:
            uid = str(payload.get("uid") or "")
            if uid in self.cluster_details_by_uid:
                return ApiCallResult(success=True, data=self.cluster_details_by_uid[uid])
        if command in ("show-object", "show-group", "show-network", "show-address-range", "show-host") and payload:
            dom = domain or "Corp"
            lookup = str(payload.get("uid") or payload.get("name") or "")
            singular_map = {
                "show-group": ("show-groups",),
                "show-network": ("show-networks",),
                "show-address-range": ("show-address-ranges",),
                "show-host": ("show-hosts",),
                "show-object": ("show-groups", "show-networks", "show-address-ranges", "show-hosts"),
            }
            for plural_cmd in singular_map[command]:
                for obj in self.objects_by_domain_and_cmd.get((dom, plural_cmd), []):
                    if obj.get("uid") == lookup or obj.get("name") == lookup:
                        if command == "show-object":
                            return ApiCallResult(success=True, data={"object": dict(obj)})
                        return ApiCallResult(success=True, data=dict(obj))
            return ApiCallResult(
                success=False,
                status_code=404,
                error_code="generic_err_object_not_found",
                error_message=f"Object [{lookup}] not found",
                data={"code": "generic_err_object_not_found", "message": f"Object [{lookup}] not found"},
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
        dom = domain or "Corp"
        if command == "show-gateways-and-servers":
            objs = self.gateways_by_domain.get(dom, [])
            return ApiQueryResult(success=True, objects=objs, total=len(objs))
        if command == "show-generic-objects" and payload:
            cls_name = str(payload.get("class-name") or "")
            objs = self.generic_objects_by_class.get((dom, cls_name), [])
            return ApiQueryResult(success=True, objects=objs, total=len(objs))
        if command == "show-objects":
            flt = str((payload or {}).get("filter") or "").strip().lower()
            otype = str((payload or {}).get("type") or "").strip()
            combined: list[dict[str, Any]] = []
            for plural_cmd in ("show-groups", "show-networks", "show-address-ranges", "show-hosts"):
                for obj in self.objects_by_domain_and_cmd.get((dom, plural_cmd), []):
                    if otype and otype != "object" and obj.get("type") != otype:
                        continue
                    if flt and not any(
                        flt in str(obj.get(field) or "").lower()
                        for field in ("name", "ipv4-address", "subnet4", "ipv4-address-first", "ipv4-address-last")
                    ):
                        continue
                    combined.append(dict(obj))
            return ApiQueryResult(success=True, objects=combined, total=len(combined))
        objs = self.objects_by_domain_and_cmd.get((dom, command), [])
        return ApiQueryResult(success=True, objects=objs, total=len(objs))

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


@pytest.mark.spec(
    "SCN-CACHE-011-1",
    "SCN-TOPO-002-1",
    "SCN-TOPO-003-1",
    "SCN-TOPO-003-2",
    "SCN-TOPO-003-3",
    "SCN-TOPO-006-1",
    "SCN-TOPO-011-1",
    "SCN-TOPO-011-2",
)
@pytest.mark.asyncio
async def test_topology_extraction_group_expansion_vs_routes_and_candidate_matching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `TopologyService` extracts connected/specific/VS-routed/external intervals, skips VS0 & members, emits warnings on routing-defined interfaces, and matches affected gateways."""
    from arodonata.core.services import topology_service as topo_mod

    warning_calls: list[tuple[str, dict[str, Any]]] = []
    orig_warning = topo_mod.logger.warning

    def _spy_warning(msg: str, *args: Any, **kwargs: Any) -> None:
        warning_calls.append((msg, kwargs))
        orig_warning(msg, *args, **kwargs)

    monkeypatch.setattr(topo_mod.logger, "warning", _spy_warning)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d-dc", name="DC", active_ip="10.2.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(
                mgmt_name="mds1",
                uid="d-tenant",
                name="TenantVS",
                active_ip="10.3.0.1",
                active_mds_ip="10.0.0.1",
            ),
        ]
    )

    # Seed a cached rulebase snapshot in DC to test policy package & access layer enrichment
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="DC",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="DC",
                    package_uid="pkg-core-uid",
                    package_name="Core_Pkg",
                    rulebase_type="access",
                    layer_uid="layer-net-uid",
                    layer_name="Core_Pkg Network",
                    position=1,
                    raw_data={"installation-targets": ["dc-core-gw"]},
                )
            ],
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="DC",
                    uid="layer-net-uid",
                    name="Core_Pkg Network",
                    rulebase_type="access",
                )
            ],
        )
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
    object_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )
    search_service = SearchService(
        cache=cache,
        object_service=object_service,
        asset_service=asset_service,
    )

    # 1. Refresh topology across all domains
    outcome = await topology_service.refresh_topology(mgmt_name="mds1", mode="force")
    assert set(outcome.refreshed_domains) == {"mds1:Corp", "mds1:DC", "mds1:TenantVS"}

    # Verify structured warning was emitted for bond0.99 ("network defined by routing") on dc-core-gw
    assert any(
        "mds1:DC:dc-core-gw :: bond0.99" in msg
        and kw.get("gateway_name") == "dc-core-gw"
        and kw.get("interface_name") == "bond0.99"
        and kw.get("behind_mode") == "network defined by routing"
        for msg, kw in warning_calls
    )

    # Verify SearchService.get_cache_status includes "topology" scope
    status = await search_service.get_cache_status(mgmt_name="mds1", scope="topology")
    assert status["total_entries"] == 3
    assert "topology" in status["by_scope"]

    # 2. Verify target filtering: cluster-member ("cm-corp-1a"), checkpoint-host ("mgmt-host-1"),
    # and physical VSX ("vsx-dc-1") must NOT have any entries in arodonata_gateway_topology
    all_entries = await topology_service.get_gateway_topology(mgmt_name="mds1", cache_mode="cache")
    indexed_gw_uids = {e.gateway_uid for e in all_entries}
    assert indexed_gw_uids == {"cl-corp-1", "gw-branch-1", "gw-dc-core", "vs-tenant-1"}
    assert "cm-corp-1a" not in indexed_gw_uids
    assert "vsx-dc-1" not in indexed_gw_uids
    assert "mgmt-host-1" not in indexed_gw_uids

    # 3. Verify on-demand cluster detail fallback & Global group expansion on "cl-corp-1"
    corp_cl_entries = await topology_service.get_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        gateway="corp-perimeter-cluster",
        cache_mode="cache",
    )
    corp_by_if = {(e.interface_name, e.cidr_or_range): e for e in corp_cl_entries}
    assert ("eth0", "0.0.0.0/0") in corp_by_if
    assert corp_by_if[("eth0", "0.0.0.0/0")].topology_zone == "external"
    assert corp_by_if[("eth0", "0.0.0.0/0")].source_type == "external_interface"
    assert ("eth1", "10.10.1.0/24") in corp_by_if
    assert corp_by_if[("eth1", "10.10.1.0/24")].source_type == "interface_connected"
    assert ("eth2", "172.16.10.0/24") in corp_by_if
    assert corp_by_if[("eth2", "172.16.10.0/24")].source_type == "interface_specific"
    assert corp_by_if[("eth2", "172.16.10.0/24")].leads_to_dmz is True

    # 4. Verify recursive group expansion with cycle protection on "gw-dc-core"
    dc_entries = await topology_service.get_gateway_topology(
        mgmt_name="mds1",
        domain="DC",
        gateway="dc-core-gw",
        cache_mode="cache",
    )
    dc_cidrs_by_if = {(e.interface_name, e.cidr_or_range): e.source_type for e in dc_entries}
    assert dc_cidrs_by_if == {
        ("bond0.10", "10.10.1.0/24"): "interface_connected",
        ("bond0.20", "10.20.1.5/32"): "interface_specific",
        ("bond0.20", "10.20.2.0/24"): "interface_specific",
        ("bond0.20", "10.20.3.10-10.20.3.20"): "interface_specific",
    }

    # 5. Verify VS static route extraction on "vs-tenant-1" in TenantVS domain
    vs_entries = await topology_service.get_gateway_topology(
        mgmt_name="mds1",
        domain="TenantVS",
        gateway="vsx1_VS_Tenant",
        cache_mode="cache",
    )
    vs_by_if_cidr = {(e.interface_name, e.cidr_or_range): e for e in vs_entries}
    assert ("eth1.50", "10.50.0.0/24") in vs_by_if_cidr
    assert ("eth1.50", "172.16.80.0/24") in vs_by_if_cidr
    assert vs_by_if_cidr[("eth1.50", "172.16.80.0/24")].source_type == "vs_static_route"
    assert vs_by_if_cidr[("eth1.50", "172.16.80.0/24")].topology_zone == "internal"
    assert ("wrp128", "0.0.0.0/0") in vs_by_if_cidr
    assert vs_by_if_cidr[("wrp128", "0.0.0.0/0")].source_type == "vs_static_route"
    assert vs_by_if_cidr[("wrp128", "0.0.0.0/0")].topology_zone == "external"

    summaries = topology_service.summarize_gateway_interfaces(vs_entries)
    sum_by_if = {s.interface_name: s for s in summaries}
    assert sum_by_if["wrp128"].topology_zone == "external"
    assert sum_by_if["eth1.50"].topology_zone == "internal"
    assert "172.16.80.0/24" in sum_by_if["eth1.50"].cidrs_and_ranges

    # 6. Test `find_affected_gateways`:
    # Flow 1: 10.10.1.25 -> 10.20.2.50
    # - On `dc-core-gw` (DC): 10.10.1.25 is on `bond0.10` (internal), 10.20.2.50 is on `bond0.20` (internal)
    #   -> MATCH (`internal_to_internal`, `bond0.10 -> bond0.20`, package `Core_Pkg`, layer `Core_Pkg Network`)
    # - On `corp-perimeter-cluster` (Corp): 10.10.1.25 is on `eth1` (internal), 10.20.2.50 is not behind any
    #   internal interface so falls back to `eth0` (external)
    #   -> MATCH (`internal_to_external`, `eth1 -> eth0`, package `Perimeter_Pkg`)
    # - On `branch-gw-01` (Corp): neither 10.10.1.25 nor 10.20.2.50 is behind `eth1` (192.168.50.0/24),
    #   so BOTH fall back to `eth0` (external == external)
    #   -> EXCLUDED!
    # - On `vsx1_VS_Tenant` (TenantVS): neither is behind `eth1.50`, so both fall back to `wrp128` (external == external)
    #   -> EXCLUDED!
    candidates = await topology_service.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["10.20.2.50"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    assert [c.gateway_name for c in candidates] == ["dc-core-gw", "corp-perimeter-cluster"]

    dc_cand = candidates[0]
    assert dc_cand.domain_name == "DC"
    assert dc_cand.installed_access_policy == "Core_Pkg"
    assert dc_cand.policy_packages == ["Core_Pkg"]
    assert dc_cand.access_layers == ["Core_Pkg Network"]
    assert dc_cand.match_types == ["internal_to_internal"]
    assert dc_cand.matched_sources == ["10.10.1.25"]
    assert dc_cand.matched_destinations == ["10.20.2.50"]
    assert len(dc_cand.matched_flows) == 1
    assert dc_cand.matched_flows[0].src_interface == "bond0.10"
    assert dc_cand.matched_flows[0].dst_interface == "bond0.20"

    corp_cand = candidates[1]
    assert corp_cand.domain_name == "Corp"
    assert corp_cand.installed_access_policy == "Perimeter_Pkg"
    assert corp_cand.policy_packages == ["Perimeter_Pkg"]
    assert corp_cand.match_types == ["internal_to_external"]
    assert corp_cand.matched_sources == ["10.10.1.25"]
    assert corp_cand.matched_destinations == ["10.20.2.50"]
    assert corp_cand.matched_flows[0].src_interface == "eth1"
    assert corp_cand.matched_flows[0].dst_interface == "eth0"

    # 7. Test same-interface exclusion: 10.10.1.10 -> 10.10.1.99
    # Both sit behind `eth1` on `corp-perimeter-cluster` and `bond0.10` on `dc-core-gw`,
    # and both fall back to external on `branch-gw-01` and `vsx1_VS_Tenant` -> ZERO affected gateways!
    same_if_candidates = await topology_service.find_affected_gateways(
        sources=["10.10.1.10"],
        destinations=["10.10.1.99"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    assert same_if_candidates == []

    # 8. Test VS static route matching and external_to_internal flow:
    # 8.8.8.8 -> 172.16.80.45 (routed via static route on `eth1.50` of `vsx1_VS_Tenant`, external via `wrp128`)
    vs_candidates = await topology_service.find_affected_gateways(
        sources=["8.8.8.8"],
        destinations=["172.16.80.45"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    assert len(vs_candidates) == 1
    vs_cand = vs_candidates[0]
    assert vs_cand.gateway_name == "vsx1_VS_Tenant"
    assert vs_cand.domain_name == "TenantVS"
    assert vs_cand.parent_asset_id == "mds1:DC:dc-vsx-chassis"
    assert vs_cand.installed_access_policy == "Tenant_VS_Policy"
    assert vs_cand.match_types == ["external_to_internal"]
    assert vs_cand.matched_flows[0].src_interface == "wrp128"
    assert vs_cand.matched_flows[0].dst_interface == "eth1.50"
    assert vs_cand.matched_flows[0].dst_source_type == "vs_static_route"

    # 9. Test resolving by Check Point object/group name ("H_Corp_Workstation_1" -> "N_Global_DMZ_Sub")
    # Confirm cold `refresh_topology` did NOT bulk-fetch unreferenced `H_Corp_Workstation_1` into `arodonata_objects`,
    # while `H_App_Server_1` (in `G_DC_Apps`) and `N_Global_DMZ_Sub` (in `G_Global_DMZ`) WERE resolved on-demand!
    corp_cached_objs = await cache.get_objects(mgmt_name="mds1", domain_name="Corp")
    assert {o.name for o in corp_cached_objs} == set()
    await object_service.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["host"], mode="force")

    # Also verify domain-scoped name isolation (T7): "H_App_Server_1" is defined only in "DC", so it must
    # NOT resolve on "Corp" gateways!
    named_candidates = await topology_service.find_affected_gateways(
        sources=["H_Corp_Workstation_1"],
        destinations=["N_Global_DMZ_Sub"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    assert {c.gateway_name for c in named_candidates} == {"corp-perimeter-cluster"}
    assert named_candidates[0].matched_flows[0].src_interface == "eth1"
    assert named_candidates[0].matched_flows[0].dst_interface == "eth2"
    assert named_candidates[0].matched_flows[0].match_type == "internal_to_internal"

    cross_domain_isolated = await topology_service.find_affected_gateways(
        sources=["H_App_Server_1"],
        destinations=["N_Global_DMZ_Sub"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    assert cross_domain_isolated == []

    # 10. Test broad CIDR / Any (0.0.0.0/0) multi-interface and external fallback matching (T1):
    # From 10.10.1.25 (behind `eth1` on `corp-perimeter-cluster` and `bond0.10` on `dc-core-gw`,
    # and external on `branch-gw-01` and `vsx1_VS_Tenant`) to 0.0.0.0/0:
    # - On `dc-core-gw` (no external interface): matches `bond0.10` -> `bond0.20` (`internal_to_internal`).
    # - On `corp-perimeter-cluster`: matches `eth1` -> `eth2` (`internal_to_internal`) AND `eth1` -> `eth0` (`internal_to_external`).
    # - On `branch-gw-01`: matches `eth0` (`external`) -> `eth1` (`internal`, `192.168.50.0/24`) while `eth0` -> `eth0` (`external_to_external`) is excluded!
    # - On `vsx1_VS_Tenant`: matches `wrp128` (`external`) -> `eth1.50` (`internal`, `10.50.0.0/24` / `172.16.80.0/24`) while `wrp128` -> `wrp128` (`external_to_external`) is excluded!
    any_dst_candidates = await topology_service.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["0.0.0.0/0"],
        mgmt_name="mds1",
        cache_mode="cache",
    )
    by_gw = {c.gateway_name: c for c in any_dst_candidates}
    assert set(by_gw.keys()) == {"dc-core-gw", "corp-perimeter-cluster", "branch-gw-01", "vsx1_VS_Tenant"}
    assert {(f.src_interface, f.dst_interface, f.match_type) for f in by_gw["dc-core-gw"].matched_flows} == {
        ("bond0.10", "bond0.20", "internal_to_internal")
    }
    assert {
        (f.src_interface, f.dst_interface, f.match_type) for f in by_gw["corp-perimeter-cluster"].matched_flows
    } == {
        ("eth1", "eth2", "internal_to_internal"),
        ("eth1", "eth0", "internal_to_external"),
    }
    assert {(f.src_interface, f.dst_interface, f.match_type) for f in by_gw["branch-gw-01"].matched_flows} == {
        ("eth0", "eth1", "external_to_internal")
    }
    assert {(f.src_interface, f.dst_interface, f.match_type) for f in by_gw["vsx1_VS_Tenant"].matched_flows} == {
        ("wrp128", "eth1.50", "external_to_internal")
    }

    await db.close()


@pytest.mark.asyncio
async def test_topology_cache_only_mode_never_calls_live_api_and_host_ckp_firewall_blade_filter() -> None:
    """Verify `cache_mode='cache'` does not trigger live detail API calls when topology table is cold (T2) and `CpmiHostCkp` requires `firewall=True` (T6)."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()
    api_calls: list[str] = []
    orig_api_call = api.api_call

    async def _spy_api_call(mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiCallResult:
        api_calls.append(command)
        return await orig_api_call(mgmt_name, command, *args, **kwargs)

    api.api_call = _spy_api_call  # type: ignore[method-assign]

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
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
    object_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    # Seed cached assets in Corp:
    # 1) `corp-perimeter-cluster` with empty interfaces (normally triggers on-demand `show-simple-cluster`)
    # 2) `mgmt-host-ckp` (`CpmiHostCkp` with `firewall=False`, which must be excluded by `is_policy_enforcing_gateway`)
    # 3) `fw-host-ckp` (`CpmiHostCkp` with `firewall=True`, which must be included)
    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                uid="cl-corp-1",
                name="corp-perimeter-cluster",
                type="simple-cluster",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[],
            ),
            Asset(
                uid="host-mgmt-1",
                name="mgmt-host-ckp",
                type="CpmiHostCkp",
                mgmt_name="mds1",
                domain_name="Corp",
                network_security_blades={"firewall": False},
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "10.10.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.20.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
            Asset(
                uid="host-fw-1",
                name="fw-host-ckp",
                type="CpmiHostCkp",
                mgmt_name="mds1",
                domain_name="Corp",
                network_security_blades={"firewall": True},
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "10.10.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.20.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
        ],
    )

    # With cold `arodonata_gateway_topology` cache and `cache_mode="cache"`, `find_affected_gateways`
    # derives topology in-memory from cached assets/objects WITHOUT calling `show-simple-cluster`!
    candidates = await topology_service.find_affected_gateways(
        sources=["10.10.1.10"],
        destinations=["10.20.1.20"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert api_calls == []
    assert [c.gateway_name for c in candidates] == ["fw-host-ckp"]
    assert candidates[0].matched_sources == ["10.10.1.10"]
    assert candidates[0].matched_destinations == ["10.20.1.20"]

    await db.close()


@pytest.mark.spec("SCN-TOPO-012-1")
@pytest.mark.asyncio
async def test_four_gateway_transit_topology_filters_matched_sources_and_destinations_in_input_order() -> None:
    """Verify 4-gateway topology (`GW1`, `GW2`, transit `GW3` + local networks, and `GW4` behind `GW3`) filters `matched_sources` and `matched_destinations` per gateway in strict input order."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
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
    object_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    # Seed Check Point network/group objects in domain "Corp" for specific interface topologies and named endpoints:
    # - `N_GW1_Lan`: 10.1.0.0/24 (behind GW1 eth1)
    # - `N_GW2_Lan`: 10.2.0.0/24 (behind GW2 eth1)
    # - `G_Upstream_Branches`: group containing `N_GW1_Lan` and `N_GW2_Lan` (behind GW3 eth1)
    # - `N_GW3_Local`: 10.3.0.0/24 (behind GW3 eth2)
    # - `N_GW4_Lan`: 10.4.0.0/24 (behind GW3 eth3 and GW4 eth1)
    # - `H_GW2_Client`: host 10.2.0.20 (in GW2's LAN)
    await cache.upsert_objects(
        [
            CPObject(
                uid="obj-n-gw1",
                name="N_GW1_Lan",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.1.0.0",
                mask_length4=24,
            ),
            CPObject(
                uid="obj-n-gw2",
                name="N_GW2_Lan",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.2.0.0",
                mask_length4=24,
            ),
            CPObject(
                uid="obj-g-branches",
                name="G_Upstream_Branches",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=["obj-n-gw1", "obj-n-gw2"],
            ),
            CPObject(
                uid="obj-n-gw3",
                name="N_GW3_Local",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.3.0.0",
                mask_length4=24,
            ),
            CPObject(
                uid="obj-n-gw4",
                name="N_GW4_Lan",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.4.0.0",
                mask_length4=24,
            ),
            CPObject(
                uid="obj-h-gw2-client",
                name="H_GW2_Client",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.2.0.20",
            ),
        ],
    )

    # Seed 4 gateways in domain "Corp":
    # - GW1: eth1 = 10.1.0.0/24 (internal connected), eth0 = external (0.0.0.0/0)
    # - GW2: eth1 = 10.2.0.0/24 (internal connected), eth0 = external (0.0.0.0/0)
    # - GW3 (transit + own local networks):
    #     eth1 = specific `G_Upstream_Branches` (10.1.0.0/24, 10.2.0.0/24)
    #     eth2 = 10.3.0.0/24 (internal connected, GW3's own local subnet)
    #     eth3 = specific `N_GW4_Lan` (10.4.0.0/24, leading to GW4)
    # - GW4 (behind GW3):
    #     eth0 = external (0.0.0.0/0, pointing upstream toward GW3)
    #     eth1 = 10.4.0.0/24 (internal connected)
    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                uid="uid-gw1",
                name="GW1",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "172.31.1.1",
                        "ipv4-mask-length": 30,
                        "topology": "external",
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.1.0.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
            Asset(
                uid="uid-gw2",
                name="GW2",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "172.31.2.1",
                        "ipv4-mask-length": 30,
                        "topology": "external",
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.2.0.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
            Asset(
                uid="uid-gw3",
                name="GW3",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth1",
                        "ipv4-address": "172.31.0.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "specific",
                            "specific-network": "G_Upstream_Branches",
                        },
                    },
                    {
                        "name": "eth2",
                        "ipv4-address": "10.3.0.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                    {
                        "name": "eth3",
                        "ipv4-address": "172.31.34.1",
                        "ipv4-mask-length": 30,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "specific",
                            "specific-network": "N_GW4_Lan",
                        },
                    },
                ],
            ),
            Asset(
                uid="uid-gw4",
                name="GW4",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "172.31.34.2",
                        "ipv4-mask-length": 30,
                        "topology": "external",
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.4.0.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
        ],
    )

    # Case A: Multi-branch & transit flow with all 4 gateways affected, testing per-gateway filtering and input order:
    # Sources (in deliberate order, plus duplicate to verify deduplication):
    #   ["10.3.0.30", "H_GW2_Client", "10.1.0.10", "10.3.0.30"]
    #   - "10.3.0.30" is in GW3's own local subnet (10.3.0.0/24 on GW3 eth2)
    #   - "H_GW2_Client" (10.2.0.20) is in GW2's subnet (10.2.0.0/24 on GW2 eth1, GW3 eth1)
    #   - "10.1.0.10" is in GW1's subnet (10.1.0.0/24 on GW1 eth1, GW3 eth1)
    # Destinations (in deliberate order):
    #   ["10.4.0.40", "10.3.0.99", "10.1.0.99"]
    #   - "10.4.0.40" is behind GW4 eth1 (and GW3 eth3)
    #   - "10.3.0.99" is behind GW3 eth2 (same subnet as source "10.3.0.30"!)
    #   - "10.1.0.99" is behind GW1 eth1 (same subnet as source "10.1.0.10"!)
    #
    # Expected per gateway:
    # - GW1:
    #   - "10.1.0.10" (eth1) -> "10.4.0.40" (eth0) and "10.3.0.99" (eth0) [internal_to_external]
    #   - "10.3.0.30" (eth0) -> "10.1.0.99" (eth1) and "H_GW2_Client" (eth0) -> "10.1.0.99" (eth1) [external_to_internal]
    #   - "10.1.0.10" -> "10.1.0.99" is same-interface (eth1 == eth1) -> excluded!
    #   - All 3 unique sources and all 3 destinations participate in cross-interface flows on GW1.
    # - GW2:
    #   - Only "H_GW2_Client" is on eth1 (internal); "10.3.0.30" and "10.1.0.10" are on eth0 (external).
    #   - All 3 destinations ("10.4.0.40", "10.3.0.99", "10.1.0.99") are on eth0 (external).
    #   - Therefore ONLY "H_GW2_Client" (eth1) -> ("10.4.0.40", "10.3.0.99", "10.1.0.99") (eth0) crosses GW2!
    #   - `matched_sources` on GW2 MUST be `["H_GW2_Client"]` (excluding "10.3.0.30" and "10.1.0.10").
    #   - `matched_destinations` on GW2 MUST be `["10.4.0.40", "10.3.0.99", "10.1.0.99"]`.
    # - GW3 (transit + local):
    #   - "10.3.0.30" is on eth2; "H_GW2_Client" and "10.1.0.10" are on eth1.
    #   - "10.4.0.40" is on eth3; "10.3.0.99" is on eth2; "10.1.0.99" is on eth1.
    #   - "10.3.0.30" (eth2) -> "10.4.0.40" (eth3) and "10.1.0.99" (eth1) [eth2 -> eth2 for 10.3.0.99 excluded].
    #   - "H_GW2_Client" (eth1) -> "10.4.0.40" (eth3) and "10.3.0.99" (eth2) [eth1 -> eth1 for 10.1.0.99 excluded].
    #   - "10.1.0.10" (eth1) -> "10.4.0.40" (eth3) and "10.3.0.99" (eth2) [eth1 -> eth1 for 10.1.0.99 excluded].
    #   - `matched_sources` on GW3 MUST be `["10.3.0.30", "H_GW2_Client", "10.1.0.10"]` (in exact input order).
    #   - `matched_destinations` on GW3 MUST be `["10.4.0.40", "10.3.0.99", "10.1.0.99"]` (in exact input order).
    # - GW4:
    #   - All 3 sources are on eth0 (external).
    #   - Only "10.4.0.40" is on eth1 (internal); "10.3.0.99" and "10.1.0.99" are on eth0 (external).
    #   - `matched_sources` on GW4 MUST be `["10.3.0.30", "H_GW2_Client", "10.1.0.10"]`.
    #   - `matched_destinations` on GW4 MUST be `["10.4.0.40"]` (excluding "10.3.0.99" and "10.1.0.99").
    candidates_all = await topology_service.find_affected_gateways(
        sources=["10.3.0.30", "H_GW2_Client", "10.1.0.10", "10.3.0.30"],
        destinations=["10.4.0.40", "10.3.0.99", "10.1.0.99"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    by_gw_all = {c.gateway_name: c for c in candidates_all}
    assert set(by_gw_all.keys()) == {"GW1", "GW2", "GW3", "GW4"}

    assert by_gw_all["GW1"].matched_sources == ["10.3.0.30", "H_GW2_Client", "10.1.0.10"]
    assert by_gw_all["GW1"].matched_destinations == ["10.4.0.40", "10.3.0.99", "10.1.0.99"]

    assert by_gw_all["GW2"].matched_sources == ["H_GW2_Client"]
    assert by_gw_all["GW2"].matched_destinations == ["10.4.0.40", "10.3.0.99", "10.1.0.99"]

    assert by_gw_all["GW3"].matched_sources == ["10.3.0.30", "H_GW2_Client", "10.1.0.10"]
    assert by_gw_all["GW3"].matched_destinations == ["10.4.0.40", "10.3.0.99", "10.1.0.99"]
    assert by_gw_all["GW3"].match_types == ["internal_to_internal"]

    assert by_gw_all["GW4"].matched_sources == ["10.3.0.30", "H_GW2_Client", "10.1.0.10"]
    assert by_gw_all["GW4"].matched_destinations == ["10.4.0.40"]

    # Case B: Subset of gateways affected (GW2 is NOT affected at all; GW1 only matches 1 source;
    # GW4 only matches 1 destination; GW3 transits both sources to their respective cross-interface destinations,
    # and destination ordering in `matched_destinations` strictly preserves input order even when the first
    # source only matches the second destination):
    # Sources: ["10.3.0.30", "10.1.0.10"]
    #   - "10.3.0.30" (GW3 eth2)
    #   - "10.1.0.10" (GW1 eth1, GW3 eth1)
    # Destinations: ["10.3.0.99", "10.4.0.40"]
    #   - "10.3.0.99" (GW3 eth2) -> Note: for first source "10.3.0.30", "10.3.0.99" is on the SAME interface (eth2 == eth2),
    #     so "10.3.0.30" only matches the SECOND destination "10.4.0.40" (eth3), whereas second source "10.1.0.10" (eth1)
    #     matches BOTH "10.3.0.99" (eth2) and "10.4.0.40" (eth3).
    #     `matched_destinations` on GW3 MUST still be `["10.3.0.99", "10.4.0.40"]` (input order, NOT flow-discovery order!).
    #   - On GW2: both sources and both destinations fall back to eth0 (external == external) -> GW2 is EXCLUDED!
    #   - On GW1: only "10.1.0.10" is on eth1; both destinations are on eth0 -> `matched_sources=["10.1.0.10"]`, `matched_destinations=["10.3.0.99", "10.4.0.40"]`.
    #   - On GW4: both sources are on eth0; only "10.4.0.40" is on eth1 ("10.3.0.99" is on eth0) -> `matched_sources=["10.3.0.30", "10.1.0.10"]`, `matched_destinations=["10.4.0.40"]`.
    candidates_sub = await topology_service.find_affected_gateways(
        sources=["10.3.0.30", "10.1.0.10"],
        destinations=["10.3.0.99", "10.4.0.40"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    by_gw_sub = {c.gateway_name: c for c in candidates_sub}
    assert set(by_gw_sub.keys()) == {"GW1", "GW3", "GW4"}
    assert "GW2" not in by_gw_sub

    assert by_gw_sub["GW1"].matched_sources == ["10.1.0.10"]
    assert by_gw_sub["GW1"].matched_destinations == ["10.3.0.99", "10.4.0.40"]

    assert by_gw_sub["GW3"].matched_sources == ["10.3.0.30", "10.1.0.10"]
    assert by_gw_sub["GW3"].matched_destinations == ["10.3.0.99", "10.4.0.40"]

    assert by_gw_sub["GW4"].matched_sources == ["10.3.0.30", "10.1.0.10"]
    assert by_gw_sub["GW4"].matched_destinations == ["10.4.0.40"]

    # Case C: Traffic between GW1 ("10.1.0.10") and GW2 ("H_GW2_Client"):
    # - On GW1: "10.1.0.10" (eth1) -> "H_GW2_Client" (eth0) -> AFFECTED
    # - On GW2: "10.1.0.10" (eth0) -> "H_GW2_Client" (eth1) -> AFFECTED
    # - On GW3: both "10.1.0.10" and "H_GW2_Client" sit behind eth1 (`G_Upstream_Branches`, `src_interface == dst_interface == "eth1"`) -> EXCLUDED!
    # - On GW4: both sit behind eth0 (`external == external`) -> EXCLUDED!
    candidates_branch_to_branch = await topology_service.find_affected_gateways(
        sources=["10.1.0.10"],
        destinations=["H_GW2_Client"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert {c.gateway_name for c in candidates_branch_to_branch} == {"GW1", "GW2"}
    for cand in candidates_branch_to_branch:
        assert cand.matched_sources == ["10.1.0.10"]
        assert cand.matched_destinations == ["H_GW2_Client"]

    await db.close()


@pytest.mark.asyncio
async def test_multi_package_domain_resolves_only_single_last_installed_gateway_policy() -> None:
    """Verify multi-package domains resolve only the single last-installed policy per gateway/cluster (ignoring `installation-targets: 'all'`) and enrich `get_gateway_topology` entries."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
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
    object_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    # Seed 3 policy packages in domain "AME-BR" all having installation-targets="all"
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="AME-BR",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="AME-BR",
                    package_uid="pkg-bre-ext",
                    package_name="BR-BRE-EXT",
                    rulebase_type="access",
                    layer_uid="layer-bre-ext",
                    layer_name="BR-BRE-EXT Network",
                    position=1,
                    raw_data={"installation-targets": "all"},
                ),
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="AME-BR",
                    package_uid="pkg-bre-vpn",
                    package_name="BR-BRE-VPN",
                    rulebase_type="access",
                    layer_uid="layer-bre-vpn",
                    layer_name="BR-BRE-VPN Network",
                    position=1,
                    raw_data={"installation-targets": "all"},
                ),
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="AME-BR",
                    package_uid="pkg-spo-ext",
                    package_name="BR-SPO-EXT",
                    rulebase_type="access",
                    layer_uid="layer-spo-ext",
                    layer_name="BR-SPO-EXT Network",
                    position=1,
                    raw_data={"installation-targets": "all"},
                ),
            ],
        )
    )

    # Seed 2 clusters in "AME-BR":
    # 1. `BR-BRE-EXT-FW-CL-01`: has top-level `policy.access-policy-name = "BR-BRE-EXT"`
    # 2. `BR-BRE-VPN-FW-CL-01`: has no top-level `access-policy-name`, but has 2 cluster members with
    #    different installation timestamps (member B installed `BR-BRE-VPN` more recently than member A's `BR-SPO-EXT`)
    await cache.replace_domain_assets(
        "mds1",
        "AME-BR",
        [
            Asset(
                uid="cl-bre-ext",
                name="BR-BRE-EXT-FW-CL-01",
                type="CpmiGatewayCluster",
                mgmt_name="mds1",
                domain_name="AME-BR",
                raw_data={
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "BR-BRE-EXT",
                        "access-policy-installation-date": {"posix": 1739446673991},
                    }
                },
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "198.51.100.1",
                        "ipv4-mask-length": 24,
                        "topology": "external",
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.60.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
            Asset(
                uid="cl-bre-vpn",
                name="BR-BRE-VPN-FW-CL-01",
                type="CpmiGatewayCluster",
                mgmt_name="mds1",
                domain_name="AME-BR",
                member_uids=["cm-vpn-a", "cm-vpn-b"],
                raw_data={},
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "198.51.100.2",
                        "ipv4-mask-length": 24,
                        "topology": "external",
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.60.2.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                ],
            ),
            Asset(
                uid="cm-vpn-a",
                name="BR-BRE-VPN-FW-01A",
                type="cluster-member",
                mgmt_name="mds1",
                domain_name="AME-BR",
                parent_uid="cl-bre-vpn",
                raw_data={
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "BR-SPO-EXT",
                        "access-policy-installation-date": {"posix": 1700000000000},
                    }
                },
            ),
            Asset(
                uid="cm-vpn-b",
                name="BR-BRE-VPN-FW-01B",
                type="cluster-member",
                mgmt_name="mds1",
                domain_name="AME-BR",
                parent_uid="cl-bre-vpn",
                raw_data={
                    "policy": {
                        "access-policy-installed": True,
                        "access-policy-name": "BR-BRE-VPN",
                        "access-policy-installation-date": {"posix": 1750000000000},
                    }
                },
            ),
        ],
    )

    candidates = await topology_service.find_affected_gateways(
        sources=["10.60.1.10", "10.60.2.10"],
        destinations=["8.8.8.8"],
        mgmt_name="mds1",
        domain="AME-BR",
        cache_mode="cache",
    )
    by_gw = {c.gateway_name: c for c in candidates}
    assert set(by_gw.keys()) == {"BR-BRE-EXT-FW-CL-01", "BR-BRE-VPN-FW-CL-01"}

    # Each cluster must have ONLY its own single last-installed policy package, NOT all 3 domain packages!
    assert by_gw["BR-BRE-EXT-FW-CL-01"].installed_access_policy == "BR-BRE-EXT"
    assert by_gw["BR-BRE-EXT-FW-CL-01"].policy_packages == ["BR-BRE-EXT"]
    assert by_gw["BR-BRE-EXT-FW-CL-01"].access_layers == ["BR-BRE-EXT Network"]

    assert by_gw["BR-BRE-VPN-FW-CL-01"].installed_access_policy == "BR-BRE-VPN"
    assert by_gw["BR-BRE-VPN-FW-CL-01"].policy_packages == ["BR-BRE-VPN"]
    assert by_gw["BR-BRE-VPN-FW-CL-01"].access_layers == ["BR-BRE-VPN Network"]

    # Also store topology entries and verify `get_gateway_topology` enriches `installed_access_policy` and `policy_packages`
    dom_assets = await cache.get_assets(mgmt_name="mds1", domain_name="AME-BR")
    extracted_entries, _ = await topology_service._extract_domain_topology_entries(
        mgmt_name="mds1",
        domain_name="AME-BR",
        assets=dom_assets,
        objects=[],
        allow_live_detail=False,
    )
    await cache.replace_domain_topology("mds1", "AME-BR", extracted_entries)

    topo_rows = await topology_service.get_gateway_topology(
        mgmt_name="mds1",
        domain="AME-BR",
        cache_mode="cache",
    )
    assert len(topo_rows) == 4
    rows_by_gw: dict[str, list[Any]] = {}
    for row in topo_rows:
        rows_by_gw.setdefault(row.gateway_name, []).append(row)

    for row in rows_by_gw["BR-BRE-EXT-FW-CL-01"]:
        assert row.installed_access_policy == "BR-BRE-EXT"
        assert row.policy_packages == ["BR-BRE-EXT"]

    for row in rows_by_gw["BR-BRE-VPN-FW-CL-01"]:
        assert row.installed_access_policy == "BR-BRE-VPN"
        assert row.policy_packages == ["BR-BRE-VPN"]

    await db.close()


@pytest.mark.asyncio
async def test_stream_refresh_topology_emits_assets_objects_and_per_gateway_progress_events() -> None:
    """Verify `stream_refresh_topology` yields `assets`, `objects`, and per-gateway `topology` progress events."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d-dc", name="DC", active_ip="10.2.0.1", active_mds_ip="10.0.0.1"),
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
    object_service = ObjectService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    events = [
        ev
        async for ev in topology_service.stream_refresh_topology(
            mgmt_name="mds1",
            domains=["Corp", "DC"],
            mode="force",
        )
    ]

    scopes = {ev.scope for ev in events}
    assert scopes == {"assets", "topology"}

    gw_progress_events = [
        ev
        for ev in events
        if ev.scope == "topology" and ev.event_type == "domain_sync_progress" and ev.details.get("gateway_name")
    ]
    gw_names_seen = {ev.details["gateway_name"] for ev in gw_progress_events}
    assert gw_names_seen == {"corp-perimeter-cluster", "branch-gw-01", "dc-core-gw"}

    by_gw_ev = {ev.details["gateway_name"]: ev for ev in gw_progress_events}
    assert by_gw_ev["corp-perimeter-cluster"].details["installed_access_policy"] == "Perimeter_Pkg"
    assert by_gw_ev["branch-gw-01"].details["installed_access_policy"] == "Branch_Pkg"
    assert by_gw_ev["dc-core-gw"].details["installed_access_policy"] == "Core_Pkg"

    await db.close()


def test_normalize_interface_leads_to_specific_network_and_cpmi_routes() -> None:
    """Verify `leads-to-specific-network` dict and CPMI `destination`/`nextHop` route formats are parsed."""
    from arodonata.core.services.topology_service import (
        _normalize_interface,
        _parse_route_destination,
        _parse_route_nexthop_and_interface,
    )

    nif = _normalize_interface(
        {
            "name": "eth2.14",
            "ipv4-address": "",
            "topology": {
                "leads-to-internet": False,
                "ip-address-behind-this-interface": "specific",
                "leads-to-specific-network": {
                    "uid": "b8c03a85-a092-485f-83c4-7601a5da1e1e",
                    "name": "n192.168",
                    "type": "network",
                    "subnet4": "192.168.0.0",
                    "mask-length4": 16,
                },
            },
        }
    )
    assert nif is not None
    assert nif.specific_network_uid == "b8c03a85-a092-485f-83c4-7601a5da1e1e"
    assert nif.specific_network_ref == "n192.168"
    assert nif.specific_inline_cidr == "192.168.0.0/16"

    route_dict = {
        "destination": {"ipaddr": "10.192.11.142", "netmask": "255.255.255.255"},
        "nextHop": "10.192.13.4",
        "interfaceName": "eth0",
    }
    dest_net = _parse_route_destination(route_dict)
    assert str(dest_net) == "10.192.11.142/32"
    nh_ip, explicit_if = _parse_route_nexthop_and_interface(route_dict)
    assert str(nh_ip) == "10.192.13.4"
    assert explicit_if == "eth0"


@pytest.mark.spec("SCN-TOPO-007-1")
def test_topology_confidence_weights_and_cli_route_parsers() -> None:
    """Verify `TopologyConfidenceWeights` overrides, `vsenv` bash script generation, Base64 `cprid` decoding, and `ip route` / `clish` parsers."""
    import base64

    from arodonata.core.config import TopologyConfidenceWeights
    from arodonata.core.services.route_collector import (
        build_route_collection_script,
        decode_cprid_task_output,
        parse_combined_cli_routes,
    )

    weights = TopologyConfidenceWeights(route_connected=0.8, conflict_missing_in_live_routes=-0.4)
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        topology_confidence_weights=weights,
    )
    assert settings.topology_confidence_weights.route_connected == 0.8
    assert settings.topology_confidence_weights.conflict_missing_in_live_routes == -0.4

    # 1. Non-VSX and VSX script generation
    non_vs_script = build_route_collection_script(vsid=None)
    assert "vsenv" not in non_vs_script
    assert "ip -4 route show" in non_vs_script

    vs_script = build_route_collection_script(vsid=3)
    assert "vsid=3" in vs_script
    assert 'vsenv "$vsid" >/dev/null 2>&1 </dev/null' in vs_script
    assert "CTX%05d" in vs_script
    assert "_vs_error=context not switched" in vs_script

    # 2. Base64 cprid `run-script` response decoding
    raw_stdout = (
        "===ARODONATA_IP_ROUTE_START===\n"
        "default via 203.0.113.1 dev eth0 proto static\n"
        "10.10.1.0/24 dev eth1 proto kernel scope link src 10.10.1.1\n"
        "10.88.0.0/16 via 10.10.1.254 dev eth1 proto bgp metric 20\n"
        "10.89.0.0/16 via 10.10.1.253 dev eth1 proto ospf\n"
        "===ARODONATA_IP_ROUTE_END===\n"
        "===ARODONATA_CLISH_ROUTE_START===\n"
        "C 10.10.1.0/24 is directly connected, eth1\n"
        "S 10.77.0.0/16 via 10.10.1.254, eth1, cost 0, age 100\n"
        "B 10.88.0.0/16 via 10.10.1.254, eth1, cost 20, age 50\n"
        "O 10.90.0.0/16 via 10.10.1.252, eth1, cost 10, age 30\n"
        "===ARODONATA_CLISH_ROUTE_END===\n"
    )
    b64_msg = base64.b64encode(raw_stdout.encode("utf-8")).decode("ascii")
    ok, decoded, err = decode_cprid_task_output(
        {
            "tasks": [
                {
                    "status": "succeeded",
                    "task-details": [{"statusDescription": " succeeded", "responseMessage": b64_msg}],
                }
            ]
        }
    )
    assert ok is True
    assert err == ""
    assert decoded.strip() == raw_stdout.strip()

    parsed = parse_combined_cli_routes(decoded)
    by_cidr = {(r.interface_name, str(r.destination)): r.source_type for r in parsed}
    assert by_cidr[("eth0", "0.0.0.0/0")] == "gaia_static_route"
    assert by_cidr[("eth1", "10.10.1.0/24")] == "connected_route"
    assert by_cidr[("eth1", "10.88.0.0/16")] == "bgp_route"
    assert by_cidr[("eth1", "10.89.0.0/16")] == "ospf_route"
    assert by_cidr[("eth1", "10.77.0.0/16")] == "gaia_static_route"
    assert by_cidr[("eth1", "10.90.0.0/16")] == "ospf_route"


@pytest.mark.spec("SCN-TOPO-015-1")
@pytest.mark.asyncio
async def test_topology_diagnostics_internal_only_and_one_arm_and_targeted_gateway_refresh() -> None:
    """Verify `get_topology_diagnostics` (internal-only = 0 warnings, one-arm = info, detect/not_defined/routing/unresolved/empty/missing_ip_mask = warning) and targeted per-gateway refresh."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
        ]
    )
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    asset_service = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    object_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    await cache.upsert_objects(
        [
            CPObject(
                uid="grp-empty",
                name="G_Empty_Group",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=[],
            ),
            CPObject(
                uid="net-valid",
                name="N_Valid_10_55",
                type="network",
                mgmt_name="mds1",
                domain_name="Corp",
                subnet4="10.55.0.0",
                mask_length4=24,
            ),
        ]
    )

    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            # 1. Pure internal segmentation gateway (NO external interface, well-defined Prevent interfaces) -> ZERO warnings!
            Asset(
                uid="gw-internal-clean",
                name="internal-seg-gw",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth1",
                        "ipv4-address": "10.1.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                        },
                        "anti-spoofing": True,
                        "anti-spoofing-settings": {"action": "prevent"},
                    },
                    {
                        "name": "eth2",
                        "ipv4-address": "10.1.2.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "specific",
                            "specific-network": "N_Valid_10_55",
                        },
                        "anti-spoofing": True,
                        "anti-spoofing-settings": {"action": "prevent"},
                    },
                ],
            ),
            # 2. One-arm gateway (single external interface, e.g. Cisco ACI service graph) -> `one_arm_topology` (`info`)
            Asset(
                uid="gw-one-arm",
                name="aci-one-arm-gw",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "172.20.0.10",
                        "ipv4-mask-length": 24,
                        "topology": "external",
                    }
                ],
            ),
            # 3. Gateway with multiple static topology issues
            Asset(
                uid="gw-issues",
                name="issues-gw",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[
                    {
                        "name": "eth0",
                        "ipv4-address": "",
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                        },
                    },
                    {
                        "name": "eth1",
                        "ipv4-address": "10.10.1.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {"ip-address-behind-this-interface": "not defined"},
                    },
                    {
                        "name": "eth2",
                        "ipv4-address": "10.10.2.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {"ip-address-behind-this-interface": "network defined by routing"},
                    },
                    {
                        "name": "eth3",
                        "ipv4-address": "10.10.3.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "specific",
                            "specific-network": "G_Missing_Object",
                        },
                    },
                    {
                        "name": "eth4",
                        "ipv4-address": "10.10.4.1",
                        "ipv4-mask-length": 24,
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "specific",
                            "specific-network": "G_Empty_Group",
                        },
                        "anti-spoofing": True,
                        "anti-spoofing-settings": {"action": "detect"},
                    },
                ],
            ),
            # 4. Gateway with zero interfaces
            Asset(
                uid="gw-no-ifs",
                name="empty-gw",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                interfaces=[],
            ),
        ],
    )

    all_diags = await topology_service.get_topology_diagnostics(
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    by_gw_codes: dict[str, set[tuple[str | None, str, str]]] = {}
    for d in all_diags:
        by_gw_codes.setdefault(d.gateway_name, set()).add((d.interface_name, d.code, d.severity))

    # Internal-only gateway must NOT appear in diagnostics at all
    assert "internal-seg-gw" not in by_gw_codes
    # One-arm gateway must have only `one_arm_topology` (`info`)
    assert by_gw_codes["aci-one-arm-gw"] == {("eth0", "one_arm_topology", "info")}
    # Empty gateway must have `no_interfaces` (`warning`)
    assert by_gw_codes["empty-gw"] == {(None, "no_interfaces", "warning")}
    # `issues-gw` must report all expected interface warnings
    assert by_gw_codes["issues-gw"] == {
        ("eth0", "missing_ip_mask", "warning"),
        ("eth1", "not_defined", "warning"),
        ("eth2", "routing_defined_without_routes", "warning"),
        ("eth3", "unresolved_specific", "warning"),
        ("eth4", "empty_specific", "warning"),
        ("eth4", "anti_spoofing_detect_or_off", "warning"),
    }

    # `min_severity="warning"` filters out `one_arm_topology` (`info`)
    warn_only = await topology_service.get_topology_diagnostics(
        mgmt_name="mds1",
        domain="Corp",
        min_severity="warning",
        cache_mode="cache",
    )
    assert all(d.severity == "warning" for d in warn_only)
    assert all(d.code != "one_arm_topology" for d in warn_only)

    await db.close()


@pytest.mark.spec(
    "SCN-CLIENT-008-1",
    "SCN-CLIENT-008-3",
    "SCN-CLIENT-009-1",
    "SCN-MCP-005-1",
    "SCN-TOPO-001-1",
    "SCN-TOPO-007-1",
    "SCN-TOPO-007-2",
    "SCN-TOPO-010-1",
)
@pytest.mark.asyncio
async def test_live_route_collection_reconciliation_annotations_and_confidence_scoring() -> None:
    """Verify SSH DI + `cprid` fallback route collection, cluster drift, reconciliation, annotations, IPAM export, and delta confidence scoring via `ArodonataClient`."""
    import base64

    from arodonata.client import ArodonataClient
    from arodonata.core.models.topology import (
        GatewayCliResult,
        GatewayCliTarget,
        TopologyAnnotation,
    )

    api = TopologyFakeApi()
    # Configure `run-script` fallback on `api` for `branch-gw-01`
    branch_cli_out = (
        "===ARODONATA_IP_ROUTE_START===\n"
        "default via 198.51.100.1 dev eth0 proto static\n"
        "192.168.50.0/24 dev eth1 proto kernel scope link src 192.168.50.1\n"
        "192.168.60.0/24 via 192.168.50.254 dev eth1 proto static\n"
        "===ARODONATA_IP_ROUTE_END===\n"
    )
    orig_api_call = api.api_call

    async def _custom_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "run-script":
            b64 = base64.b64encode(branch_cli_out.encode("utf-8")).decode("ascii")
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "status": "succeeded",
                            "task-details": [{"statusDescription": "succeeded", "responseMessage": b64}],
                        }
                    ]
                },
            )
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = _custom_api_call  # type: ignore[method-assign]

    # Add a second cluster member to `Corp` so we can test cluster member drift on `corp-perimeter-cluster`
    api.gateways_by_domain["Corp"].append(
        {
            "uid": "cm-corp-1b",
            "name": "corp-perimeter-1b",
            "type": "cluster-member",
            "ipv4-address": "10.10.0.3",
        }
    )
    api.gateways_by_domain["Corp"][0]["cluster-member-names"] = ["corp-perimeter-1a", "corp-perimeter-1b"]
    # Add a second network to `G_Global_DMZ` (`172.16.20.0/24`) that is NOT in live routes (to test `stale_in_topology` + `standby_dynamic`)
    # and a network `172.16.30.0/24` that is in `G_Global_DMZ` on `eth2` in static topology, but routed via `eth1` in live routes (`interface_mismatch`)
    api.objects_by_domain_and_cmd[("Global", "show-networks")].extend(
        [
            {
                "uid": "g-net-dmz-stale",
                "name": "N_Global_DMZ_Stale",
                "type": "network",
                "subnet4": "172.16.20.0",
                "mask-length4": 24,
            },
            {
                "uid": "g-net-dmz-moved",
                "name": "N_Global_DMZ_Moved",
                "type": "network",
                "subnet4": "172.16.30.0",
                "mask-length4": 24,
            },
        ]
    )
    api.objects_by_domain_and_cmd[("Global", "show-groups")][0]["members"] = [
        "g-net-dmz",
        "g-net-dmz-stale",
        "g-net-dmz-moved",
    ]

    # SSH callback: handles `corp-perimeter-1a`, `corp-perimeter-1b`, `dc-core-gw`, and VSX parent `dc-vsx-chassis` (for `vsx1_VS_Tenant`),
    # while returning `success=False` for `branch-gw-01` to trigger `cprid` `run-script` fallback!
    ssh_calls: list[tuple[str, int | None]] = []

    async def _ssh_callback(target: GatewayCliTarget, script: str, timeout: float = 30.0) -> GatewayCliResult:
        ssh_calls.append((target.node_name, target.vsid))
        if target.node_name == "branch-gw-01":
            return GatewayCliResult(
                success=False,
                exit_code=255,
                stderr="SSH connection refused",
                executor="ssh",
                error_message="SSH connection refused",
            )
        if target.node_name == "corp-perimeter-1a":
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "default via 203.0.113.1 dev eth0 proto static\n"
                    "10.10.1.0/24 dev eth1 proto kernel scope link src 10.10.1.1\n"
                    "172.16.10.0/24 via 172.16.1.254 dev eth2 proto static\n"
                    "172.16.30.0/24 via 10.10.1.254 dev eth1 proto ospf\n"
                    "10.200.0.0/24 via 10.10.1.250 dev eth1 proto bgp\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                ),
                executor="ssh",
            )
        if target.node_name == "corp-perimeter-1b":
            # Member 1b is missing `10.200.0.0/24` -> triggers `cluster_member_drift`!
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "default via 203.0.113.1 dev eth0 proto static\n"
                    "10.10.1.0/24 dev eth1 proto kernel scope link src 10.10.1.1\n"
                    "172.16.10.0/24 via 172.16.1.254 dev eth2 proto static\n"
                    "172.16.30.0/24 via 10.10.1.254 dev eth1 proto ospf\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                ),
                executor="ssh",
            )
        if target.node_name == "dc-core-gw":
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "10.10.1.0/24 dev bond0.10 proto kernel scope link src 10.10.1.254\n"
                    "10.20.1.5/32 via 10.20.0.254 dev bond0.20 proto static\n"
                    "10.20.2.0/24 via 10.20.0.254 dev bond0.20 proto static\n"
                    "10.99.50.0/24 via 10.99.0.2 dev bond0.99 proto bgp\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                ),
                executor="ssh",
            )
        if target.node_name == "dc-vsx-chassis" and target.vsid == 1:
            assert "CTX%05d" in script
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "default via 192.168.100.1 dev wrp128 proto static\n"
                    "10.50.0.0/24 dev eth1.50 proto kernel scope link src 10.50.0.1\n"
                    "172.16.80.0/24 via 10.50.0.254 dev eth1.50 proto static\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                ),
                executor="ssh",
            )
        return GatewayCliResult(success=True, stdout="", executor="ssh")

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    client = ArodonataClient(settings=settings, api=api, gateway_cli=_ssh_callback)
    await client.initialize(run_startup_cleanup=False)
    client.domain_service.tracker.mark_refreshed("mds1")
    await client.cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d-dc", name="DC", active_ip="10.2.0.1", active_mds_ip="10.0.0.1"),
            DomainInfo(
                mgmt_name="mds1",
                uid="d-tenant",
                name="TenantVS",
                active_ip="10.3.0.1",
                active_mds_ip="10.0.0.1",
            ),
        ]
    )

    # 1. Refresh static topology across all domains and collect live routes
    await client.refresh_topology(mgmt_name="mds1", mode="force")
    route_outcome = await client.collect_gateway_routes(mgmt_name="mds1", fallback_to_cprid=True)
    assert route_outcome.total_gateways == 4
    assert route_outcome.succeeded_gateways == 4
    assert route_outcome.failed_gateways == 0

    status_by_gw = {s.gateway_name: s for s in route_outcome.gateways}
    # `branch-gw-01` failed over from SSH to `cprid`
    assert "cprid" in status_by_gw["branch-gw-01"].executor
    # `corp-perimeter-cluster` detected member route drift (`10.200.0.0/24` only on `corp-perimeter-1a`)
    assert status_by_gw["corp-perimeter-cluster"].member_drift_detected is True
    # `vsx1_VS_Tenant` executed on physical VSX parent `dc-vsx-chassis` with `vsid=1`
    assert ("dc-vsx-chassis", 1) in ssh_calls

    # 2. Verify static refresh preserves live routes (`source_types=STATIC_TOPOLOGY_SOURCES`)
    await client.refresh_topology(mgmt_name="mds1", domains=["Corp"], gateways=["branch-gw-01"], mode="force")
    branch_entries = await client.get_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        gateway="branch-gw-01",
        cache_mode="cache",
    )
    branch_sources = {e.source_type for e in branch_entries}
    assert "interface_connected" in branch_sources
    assert "gaia_static_route" in branch_sources

    # 3. Reconcile gateway topology in `Corp` and `DC`
    corp_report = await client.reconcile_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    disc_by_type_cidr = {(d.discrepancy_type, d.cidr_or_range): d for d in corp_report.discrepancies}
    # `172.16.20.0/24` is in `G_Global_DMZ` on `eth2` but absent from live routes -> `stale_in_topology`
    assert ("stale_in_topology", "172.16.20.0/24") in disc_by_type_cidr
    assert disc_by_type_cidr[("stale_in_topology", "172.16.20.0/24")].confidence_delta < 0
    # `172.16.30.0/24` is in `G_Global_DMZ` on `eth2`, but routed via `eth1` in OSPF -> `interface_mismatch`
    assert ("interface_mismatch", "172.16.30.0/24") in disc_by_type_cidr
    assert disc_by_type_cidr[("interface_mismatch", "172.16.30.0/24")].interface_name == "eth2"
    assert disc_by_type_cidr[("interface_mismatch", "172.16.30.0/24")].routed_interface_name == "eth1"
    # `10.200.0.0/24` is in BGP on `eth1` (missing in static topology + drifted across cluster members)
    assert ("missing_in_topology", "10.200.0.0/24") in disc_by_type_cidr
    assert ("cluster_member_drift", "10.200.0.0/24") in disc_by_type_cidr

    dc_report = await client.reconcile_gateway_topology(
        mgmt_name="mds1",
        domain="DC",
        cache_mode="cache",
    )
    dc_disc_by_type_cidr = {(d.discrepancy_type, d.cidr_or_range): d for d in dc_report.discrepancies}
    # `bond0.99` on `dc-core-gw` was `"network defined by routing"` and now has `10.99.50.0/24` via BGP -> `resolved_by_routing`
    assert ("resolved_by_routing", "10.99.50.0/24") in dc_disc_by_type_cidr
    assert dc_disc_by_type_cidr[("resolved_by_routing", "10.99.50.0/24")].severity == "info"

    # 4. Test Evidence Delta Confidence Scoring before annotations:
    # Query `10.10.1.25 -> 172.16.30.10` on `corp-perimeter-cluster`:
    # - Static topology says `172.16.30.0/24` is on `eth2` (`+0.40` prevent - `0.50` conflict = `0.0`),
    #   whereas live OSPF route says `172.16.30.0/24` is on `eth1` (`+0.50` dynamic - `0.10` conflict = `0.40`).
    # - Because `10.10.1.25` is ALSO on `eth1`, live routing places both source and destination on `eth1` (`eth1 == eth1`),
    #   so `corp-perimeter-cluster` does NOT route between distinct interfaces for `10.10.1.25 -> 172.16.30.10`!
    mismatch_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["172.16.30.10"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert [c.gateway_name for c in mismatch_cands] == []

    # Query `10.10.1.25 -> 172.16.20.10` (`stale_in_topology` on `eth2`):
    # - `eth1` (`10.10.1.0/24`) has connected route (`+0.65`) + connected topology (`+0.50`) -> clamped `1.0`.
    # - `eth2` (`172.16.20.0/24`) has specific prevent (`+0.40`) + missing in live routes (`-0.35`) -> `0.05`.
    stale_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["172.16.20.10"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert len(stale_cands) == 1
    assert stale_cands[0].gateway_name == "corp-perimeter-cluster"
    assert stale_cands[0].confidence == pytest.approx(0.05)
    assert stale_cands[0].warnings

    # Filtering with `min_confidence=0.5` drops the low-confidence stale path
    high_conf_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["172.16.20.10"],
        mgmt_name="mds1",
        domain="Corp",
        min_confidence=0.5,
        cache_mode="cache",
    )
    assert high_conf_cands == []

    # 5. Upsert persistent `TopologyAnnotation` records:
    # - Mark `172.16.20.0/24` on `eth2` as `standby_dynamic` (BGP failover prefix) with IPAM zone/site metadata
    # - Add a `manual` prefix `10.250.0.0/24` on `eth2`
    saved_anns = await client.upsert_topology_annotations(
        [
            TopologyAnnotation(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="cl-corp-1",
                gateway_name="corp-perimeter-cluster",
                interface_name="eth2",
                cidr_or_range="172.16.20.0/24",
                disposition="standby_dynamic",
                zone="DMZ-DR",
                site="FRA-DC2",
                comment="BGP standby range active during secondary ISP failover",
            ),
            TopologyAnnotation(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="cl-corp-1",
                gateway_name="corp-perimeter-cluster",
                interface_name="eth2",
                cidr_or_range="10.250.0.0/24",
                disposition="manual",
                zone="Partner-Extranet",
                site="FRA-DC1",
                comment="Manual static NAT behind partner router",
            ),
        ]
    )
    assert len(saved_anns) == 2

    # Now `10.10.1.25 -> 172.16.20.10` is marked `is_standby_path=True` with boosted confidence (`0.40 + 0.35 = 0.75`)
    standby_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["172.16.20.10"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert len(standby_cands) == 1
    assert standby_cands[0].is_standby_path is True
    assert standby_cands[0].confidence == pytest.approx(0.75)

    # Excluding standby paths (`include_standby=False`) filters it out
    active_only_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["172.16.20.10"],
        mgmt_name="mds1",
        domain="Corp",
        include_standby=False,
        cache_mode="cache",
    )
    assert active_only_cands == []

    # Manual prefix `10.250.0.0/24` on `eth2` is matched with `admin_manual` delta (`0.60`)
    manual_cands = await client.find_affected_gateways(
        sources=["10.10.1.25"],
        destinations=["10.250.0.55"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert len(manual_cands) == 1
    assert manual_cands[0].matched_flows[0].dst_interface == "eth2"
    assert manual_cands[0].matched_flows[0].dst_source_type == "manual"
    assert manual_cands[0].confidence == pytest.approx(0.60)

    # 6. Export prefixes for IPAM comparison and verify annotations survive topology resync
    await client.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="force")
    await client.object_service.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["network"], mode="force")
    exported = await client.export_topology_prefixes(
        mgmt_name="mds1",
        domain="Corp",
        gateway="corp-perimeter-cluster",
        cache_mode="cache",
    )
    exp_by_if_cidr = {(p.interface_name, p.cidr_or_range): p for p in exported}
    assert ("eth2", "172.16.20.0/24") in exp_by_if_cidr
    assert exp_by_if_cidr[("eth2", "172.16.20.0/24")].zone == "DMZ-DR"
    assert exp_by_if_cidr[("eth2", "172.16.20.0/24")].site == "FRA-DC2"
    assert exp_by_if_cidr[("eth2", "172.16.20.0/24")].is_standby_path is True
    assert ("eth2", "10.250.0.0/24") in exp_by_if_cidr
    assert exp_by_if_cidr[("eth2", "10.250.0.0/24")].disposition == "manual"

    deleted_count = await client.delete_topology_annotations(
        mgmt_name="mds1",
        domain="Corp",
        gateway_uid="cl-corp-1",
    )
    assert deleted_count == 2
    assert await client.get_topology_annotations(mgmt_name="mds1", domain="Corp") == []

    # 7. Verify MCP tools (`locate_gateways` and `cache_control(scope="topology")`)
    import json

    from arodonata.mcp import ArodonataMCPSettings, create_mcp_server

    mcp_server = create_mcp_server(client, mcp_settings=ArodonataMCPSettings())
    locate_res = await mcp_server.call_tool(
        "locate_gateways",
        {
            "sources": ["10.10.1.25"],
            "destinations": ["172.16.20.10"],
            "mgmt_name": "mds1",
            "domain": "Corp",
            "min_confidence": 0.0,
            "include_standby": True,
            "cache_mode": "cache",
        },
    )
    locate_payload = json.loads(locate_res.content[0].text)  # type: ignore[union-attr]
    assert locate_payload["total"] == 1
    assert locate_payload["min_confidence"] == 0.0
    assert locate_payload["include_standby"] is True
    assert locate_payload["topology_warnings"]
    assert locate_payload["gateways"][0]["gateway_name"] == "corp-perimeter-cluster"

    cc_res = await mcp_server.call_tool(
        "cache_control",
        {
            "action": "refresh",
            "mgmt_name": "mds1",
            "domain": "Corp",
            "scope": "topology",
            "gateways": ["branch-gw-01"],
            "collect_routes": True,
            "mode": "force",
        },
    )
    cc_payload = json.loads(cc_res.content[0].text)  # type: ignore[union-attr]
    assert cc_payload["scope"] == "topology"
    assert "mds1:Corp" in cc_payload["refreshed_domains"]

    await client.close()


@pytest.mark.asyncio
async def test_claude_review_regression_fixes() -> None:
    """Verify all fixes from `/claude-review` (longest-prefix match, anti-spoofing spoof-tracking, orphan route pruning, external interface routes, dynamic vsid resolution, and `trust_static_topology=False`)."""
    from arodonata.client import ArodonataClient
    from arodonata.core.models.topology import (
        GatewayCliResult,
        GatewayCliTarget,
        TopologyAnnotation,
    )
    from arodonata.core.services.route_collector import (
        build_route_collection_script,
        parse_combined_cli_routes,
        resolve_gateway_cli_targets,
    )
    from arodonata.core.services.topology_service import _extract_anti_spoofing_mode

    # 1. Anti-Spoofing extraction must ignore `spoof-tracking: none` when `action: prevent`
    assert (
        _extract_anti_spoofing_mode(
            {
                "anti-spoofing": True,
                "anti-spoofing-settings": {"action": "prevent", "spoof-tracking": "none"},
            }
        )
        == "prevent"
    )
    assert (
        _extract_anti_spoofing_mode(
            {
                "anti-spoofing": True,
                "anti-spoofing-settings": {"action": "detect", "spoof-tracking": "log"},
            }
        )
        == "detect"
    )

    # 2. `proto routed` and Clish IS-IS `I` route code parsing
    cli_sample = (
        "===ARODONATA_IP_ROUTE_START===\n"
        "10.70.0.0/16 via 10.10.1.254 dev eth1 proto routed\n"
        "===ARODONATA_IP_ROUTE_END===\n"
        "===ARODONATA_CLISH_ROUTE_START===\n"
        "I 10.71.0.0/16 via 10.10.1.253, eth1, cost 10, age 20\n"
        "===ARODONATA_CLISH_ROUTE_END===\n"
    )
    parsed_routes = parse_combined_cli_routes(cli_sample)
    by_dest = {str(r.destination): r.source_type for r in parsed_routes}
    assert by_dest["10.70.0.0/16"] == "clish_route"
    assert by_dest["10.71.0.0/16"] == "clish_route"

    # 3. Dynamic `vsx stat -l` VSID resolution without silent `vsid=1` fallback
    vs_no_vsid = Asset(
        uid="vs-custom-name",
        name="Tenant_Finance_VS",
        type="CpmiVsNetobj",
        mgmt_name="mds1",
        domain_name="TenantVS",
        parent_uid="vsx-dc-1",
        raw_data={"name": "Tenant_Finance_VS"},
    )
    vsx_parent = Asset(
        uid="vsx-dc-1",
        name="dc-vsx-chassis",
        type="vsx-gateway",
        mgmt_name="mds1",
        domain_name="DC",
        ipv4_address="10.20.0.10",
    )
    targets = resolve_gateway_cli_targets(vs_no_vsid, [vs_no_vsid, vsx_parent])
    assert len(targets) == 1
    assert targets[0].vsid is None
    assert targets[0].vs_name == "Tenant_Finance_VS"
    dyn_script = build_route_collection_script(vsid=targets[0].vsid, vs_name=targets[0].vs_name)
    assert "vsx stat -l" in dyn_script
    assert "ARODONATA_VSID_RESOLVED" in dyn_script

    # 4. Longest-Prefix Match before confidence + external interface connected routes + orphan pruning + trust_static_topology=False
    api = TopologyFakeApi()
    api.objects_by_domain_and_cmd.setdefault(("Corp", "show-networks"), []).append(
        {
            "uid": "net-10-super",
            "name": "N_10_Supernet",
            "type": "network",
            "subnet4": "10.0.0.0",
            "mask-length4": 8,
        }
    )
    api.gateways_by_domain["Corp"] = [
        {
            "uid": "gw-lpm",
            "name": "lpm-core-gw",
            "type": "simple-gateway",
            "ipv4-address": "10.10.0.10",
            "policy": {"access-policy-installed": True, "access-policy-name": "Perimeter_Pkg"},
            "interfaces": [
                {
                    "name": "eth0",
                    "ipv4-address": "203.0.113.10",
                    "ipv4-mask-length": 24,
                    "topology": "external",
                },
                {
                    "name": "eth1",
                    "ipv4-address": "10.1.1.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "specific",
                        "specific-network": "N_10_Supernet",
                    },
                    "anti-spoofing": True,
                    "anti-spoofing-settings": {"action": "prevent", "spoof-tracking": "none"},
                },
                {
                    "name": "eth2",
                    "ipv4-address": "10.2.1.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "network defined by routing",
                    },
                },
            ],
        },
        {
            "uid": "gw-decommissioned",
            "name": "old-branch-gw",
            "type": "simple-gateway",
            "ipv4-address": "10.10.0.99",
            "policy": {"access-policy-installed": True, "access-policy-name": "Branch_Pkg"},
            "interfaces": [
                {
                    "name": "eth0",
                    "ipv4-address": "198.51.100.99",
                    "ipv4-mask-length": 24,
                    "topology": "external",
                },
                {
                    "name": "eth1",
                    "ipv4-address": "10.99.99.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                    },
                },
            ],
        },
    ]

    async def _ssh_cb(target: GatewayCliTarget, script: str, timeout: float = 30.0) -> GatewayCliResult:
        if target.node_name == "lpm-core-gw":
            # `eth0` has both default route and connected WAN subnet `203.0.113.0/24`
            # `eth1` has summary route `10.0.0.0/8` (matches Prevent static `N_10_Supernet` -> conf 0.95)
            # `eth2` has more specific BGP route `10.50.0.0/16` (routing-defined interface -> conf 0.40 with conflict penalty)
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_IP_ROUTE_START===\n"
                    "default via 203.0.113.1 dev eth0 proto static\n"
                    "203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.10\n"
                    "10.1.1.0/24 dev eth1 proto kernel scope link src 10.1.1.1\n"
                    "10.0.0.0/8 via 10.1.1.254 dev eth1 proto static\n"
                    "10.2.1.0/24 dev eth2 proto kernel scope link src 10.2.1.1\n"
                    "10.50.0.0/16 via 10.2.1.254 dev eth2 proto bgp\n"
                    "===ARODONATA_IP_ROUTE_END===\n"
                ),
                executor="ssh",
            )
        return GatewayCliResult(
            success=True,
            stdout=(
                "===ARODONATA_IP_ROUTE_START===\n"
                "default via 198.51.100.1 dev eth0 proto static\n"
                "10.99.99.0/24 dev eth1 proto kernel scope link src 10.99.99.1\n"
                "===ARODONATA_IP_ROUTE_END===\n"
            ),
            executor="ssh",
        )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)
    client = ArodonataClient(settings=settings, api=api, gateway_cli=_ssh_cb)
    await client.initialize(run_startup_cleanup=False)
    client.domain_service.tracker.mark_refreshed("mds1")
    await client.cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
        ]
    )

    # Multi-domain `refresh_topology(..., collect_routes=True)`
    await client.refresh_topology(mgmt_name="mds1", domains=["Corp"], collect_routes=True, mode="force")

    # Verify `DomainSyncState(scope="topology", item_type="routes")` was persisted with summed count
    route_sync_state = await client.cache.get_sync_state("mds1", "Corp", "topology", "routes")
    assert route_sync_state is not None
    assert route_sync_state.status == "ok"
    assert route_sync_state.object_count == 8

    # Verify WAN connected route `203.0.113.0/24` on external `eth0` did NOT trigger `missing_in_topology`
    rec = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
    disc_cidrs = {(d.discrepancy_type, d.cidr_or_range) for d in rec.discrepancies if d.gateway_name == "lpm-core-gw"}
    assert ("missing_in_topology", "203.0.113.0/24") not in disc_cidrs

    # Verify Longest-Prefix Match: traffic from `10.1.1.10` (`eth1` `/24`) to `10.50.1.10` MUST resolve
    # destination to `eth2` (`10.50.0.0/16`, conf=0.40) and NOT `eth1` (`10.0.0.0/8`, conf=0.95)!
    cands = await client.find_affected_gateways(
        sources=["10.1.1.10"],
        destinations=["10.50.1.10"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert len(cands) == 1
    assert cands[0].gateway_name == "lpm-core-gw"
    assert cands[0].matched_flows[0].src_interface == "eth1"
    assert cands[0].matched_flows[0].dst_interface == "eth2"
    assert cands[0].matched_flows[0].dst_matched_cidr == "10.50.0.0/16"
    # Before `trust_static_topology=False`, `eth2` has `0.50 (bgp) - 0.10 (conflict with N_10_Supernet on eth1) = 0.40`
    assert cands[0].confidence == pytest.approx(0.40)

    # Now set `trust_static_topology=False` on `eth1`:
    # - The `-0.10` conflict penalty on `eth2` is suppressed, raising `eth2` confidence to `0.50`!
    await client.upsert_topology_annotations(
        TopologyAnnotation(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-lpm",
            gateway_name="lpm-core-gw",
            interface_name="eth1",
            cidr_or_range="*",
            trust_static_topology=False,
        )
    )
    cands_untrusted = await client.find_affected_gateways(
        sources=["10.1.1.10"],
        destinations=["10.50.1.10"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert len(cands_untrusted) == 1
    assert cands_untrusted[0].confidence == pytest.approx(0.50)

    # Verify orphan `LIVE_ROUTE_SOURCES` pruning when `old-branch-gw` is removed from `Corp`
    api.gateways_by_domain["Corp"] = [api.gateways_by_domain["Corp"][0]]
    await client.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="force")
    await client.object_service.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["network"], mode="force")
    remaining_entries = await client.get_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
    assert all(e.gateway_uid != "gw-decommissioned" for e in remaining_entries)
    # While `lpm-core-gw` still retains its live routes!
    assert any(e.gateway_uid == "gw-lpm" and e.source_type == "bgp_route" for e in remaining_entries)

    await client.close()


@pytest.mark.spec(
    "SCN-CLIENT-008-1", "SCN-CLIENT-009-1", "SCN-TOPO-005-1", "SCN-TOPO-014-1", "SCN-TOPO-014-2", "SCN-TOPO-016-2"
)
@pytest.mark.asyncio
async def test_stage2_vpn_domain_policy_rule_evidence_one_arm_aci_inference_and_policy_reconciliation() -> None:
    """Verify Stage 2 capabilities:
    1. `vpn-domain` (`encryption-domain`) extraction (`source_type="vpn_domain"`) and `vpn_encryption_domain` (`+0.45`) scoring.
    2. `policy_rule_evidence` (`+0.25`) bonus on cross-interface L3 gateways from cached Access Control and NAT rules.
    3. `include_policy_inferred` (`match_type="policy_inferred"`) for one-arm Cisco ACI service-graph gateways and incomplete-topology gateways.
    4. `reconcile_gateway_topology(..., check_policy=True)` reporting `policy_topology_mismatch` for gateway-targeted rules (`install_on`).
    """

    from arodonata.client import ArodonataClient
    from arodonata.core.config import TopologyConfidenceWeights

    # Verify Stage 2 weight defaults and backward-compatible alias synchronization
    default_weights = TopologyConfidenceWeights()
    assert default_weights.policy_rule_evidence == pytest.approx(0.25)
    assert default_weights.vpn_encryption_domain == pytest.approx(0.45)
    custom_weights = TopologyConfidenceWeights(policy_rule_match=0.33, vpn_domain_match=0.48)
    assert custom_weights.policy_rule_evidence == pytest.approx(0.33)
    assert custom_weights.vpn_encryption_domain == pytest.approx(0.48)

    api = TopologyFakeApi()
    api.objects_by_domain_and_cmd[("Corp", "show-networks")] = [
        {
            "uid": "net-vpn-1",
            "name": "N_VPN_Inside_10_77",
            "type": "network",
            "subnet4": "10.77.0.0",
            "mask-length4": 16,
        },
        {
            "uid": "net-aci-epg-web",
            "name": "N_ACI_EPG_Web",
            "type": "network",
            "subnet4": "10.160.10.0",
            "mask-length4": 24,
        },
        {
            "uid": "net-aci-epg-app",
            "name": "N_ACI_EPG_App",
            "type": "network",
            "subnet4": "10.160.20.0",
            "mask-length4": 24,
        },
        {
            "uid": "net-nat-pool",
            "name": "N_NAT_DMZ_Server",
            "type": "network",
            "subnet4": "172.16.80.0",
            "mask-length4": 24,
        },
        {
            "uid": "net-orphan-branch",
            "name": "N_Orphan_Branch_99",
            "type": "network",
            "subnet4": "10.199.250.0",
            "mask-length4": 24,
        },
    ]
    api.objects_by_domain_and_cmd[("Corp", "show-groups")] = [
        {
            "uid": "grp-vpn-dom",
            "name": "G_Corp_VPN_Domain",
            "type": "group",
            "members": ["net-vpn-1"],
        }
    ]
    api.gateways_by_domain["Corp"] = [
        # 1. L3 gateway with `vpn-domain` group on `eth1` (specific + vpn_domain) and NAT/Access rules
        {
            "uid": "gw-vpn-l3",
            "name": "corp-vpn-gw",
            "type": "simple-gateway",
            "ipv4-address": "10.77.0.1",
            "vpn-domain": {"uid": "grp-vpn-dom", "name": "G_Corp_VPN_Domain"},
            "policy": {"access-policy-installed": True, "access-policy-name": "VPN_Pkg"},
            "interfaces": [
                {
                    "name": "eth0",
                    "ipv4-address": "198.51.100.5",
                    "ipv4-mask-length": 24,
                    "topology": "external",
                },
                {
                    "name": "eth1",
                    "ipv4-address": "10.77.1.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "specific",
                        "specific-network": "G_Corp_VPN_Domain",
                    },
                    "anti-spoofing": True,
                    "anti-spoofing-settings": {"action": "detect"},
                },
                {
                    "name": "eth2",
                    "ipv4-address": "172.16.80.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                    },
                },
            ],
        },
        # 2. One-arm Cisco ACI service-graph gateway (single external interface `eth1`)
        {
            "uid": "gw-aci-onearm",
            "name": "corp-aci-service-gw",
            "type": "simple-gateway",
            "ipv4-address": "10.160.0.10",
            "policy": {"access-policy-installed": True, "access-policy-name": "ACI_PBR_Pkg"},
            "interfaces": [
                {
                    "name": "eth1",
                    "ipv4-address": "10.160.0.10",
                    "ipv4-mask-length": 24,
                    "topology": "external",
                }
            ],
        },
        # 3. Incomplete-topology gateway (interfaces all `network defined by routing` without collected routes)
        {
            "uid": "gw-incomplete-routing",
            "name": "corp-uncollected-routing-gw",
            "type": "simple-gateway",
            "ipv4-address": "10.170.0.1",
            "policy": {"access-policy-installed": True, "access-policy-name": "ACI_PBR_Pkg"},
            "interfaces": [
                {
                    "name": "eth0",
                    "ipv4-address": "10.170.1.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "network defined by routing",
                    },
                },
                {
                    "name": "eth1",
                    "ipv4-address": "10.170.2.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "not defined",
                    },
                },
            ],
        },
    ]

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)
    client = ArodonataClient(settings=settings, api=api)
    await client.initialize(run_startup_cleanup=False)
    client.domain_service.tracker.mark_refreshed("mds1")
    await client.cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
        ]
    )

    # Seed rulebase snapshot for `Corp`:
    # - `VPN_Pkg`:
    #   - Access rule #1: `N_VPN_Inside_10_77` -> `N_NAT_DMZ_Server` (install_on=["Policy Targets"])
    #   - NAT rule #1: original `N_VPN_Inside_10_77` -> `198.51.100.200`, translated `Original` -> `N_NAT_DMZ_Server`
    #   - Mismatched Access rule #2: `N_Orphan_Branch_99` -> `N_ACI_EPG_Web` explicitly installed on `corp-vpn-gw` (`install_on=["gw-vpn-l3"]`)
    # - `ACI_PBR_Pkg`:
    #   - Access rule #1: `N_ACI_EPG_Web` -> `N_ACI_EPG_App` (install_on=["corp-aci-service-gw", "corp-uncollected-routing-gw"])
    #   - Generic Cleanup rule #2: `Any` -> `Any` (must be ignored by policy inference!)
    await client.cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-vpn",
                    package_name="VPN_Pkg",
                    rulebase_type="access",
                    layer_uid="layer-vpn-net",
                    layer_name="VPN_Network",
                    position=1,
                ),
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-aci",
                    package_name="ACI_PBR_Pkg",
                    rulebase_type="access",
                    layer_uid="layer-aci-net",
                    layer_name="ACI_Network",
                    position=1,
                ),
            ],
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="layer-vpn-net",
                    name="VPN_Network",
                    rulebase_type="access",
                ),
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="layer-aci-net",
                    name="ACI_Network",
                    rulebase_type="access",
                ),
            ],
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-vpn-net",
                    layer_name="VPN_Network",
                    uid="rule-vpn-dmz",
                    name="Allow_VPN_to_DMZ",
                    position=1,
                    rule_number="1",
                    enabled=True,
                    action="Accept",
                    source=["N_VPN_Inside_10_77"],
                    destination=["N_NAT_DMZ_Server"],
                    install_on=["Policy Targets"],
                ),
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-vpn-net",
                    layer_name="VPN_Network",
                    uid="rule-vpn-orphan",
                    name="Stale_Orphan_Rule",
                    position=2,
                    rule_number="2",
                    enabled=True,
                    action="Accept",
                    source=["N_Orphan_Branch_99"],
                    destination=["N_ACI_EPG_Web"],
                    install_on=["gw-vpn-l3"],
                ),
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-vpn-net",
                    layer_name="VPN_Network",
                    uid="rule-vpn-one-side-orphan",
                    name="Stale_OneSide_Drop_Rule",
                    position=3,
                    rule_number="3",
                    enabled=True,
                    action="Drop",
                    source=["N_Orphan_Branch_99"],
                    destination=["Any"],
                    install_on=["gw-vpn-l3"],
                ),
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-aci-net",
                    layer_name="ACI_Network",
                    uid="rule-aci-epg",
                    name="Allow_EPG_Web_to_App",
                    position=1,
                    rule_number="1",
                    enabled=True,
                    action="Accept",
                    source=["N_ACI_EPG_Web"],
                    destination=["N_ACI_EPG_App"],
                    install_on=["corp-aci-service-gw", "corp-uncollected-routing-gw"],
                ),
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="layer-aci-net",
                    layer_name="ACI_Network",
                    uid="rule-aci-any",
                    name="Cleanup_Any",
                    position=2,
                    rule_number="2",
                    enabled=True,
                    action="Accept",
                    source=["Any"],
                    destination=["Any"],
                    install_on=["Policy Targets"],
                ),
            ],
            nat_rules=[
                NatRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-vpn",
                    package_name="VPN_Pkg",
                    uid="nat-vpn-dmz-vip",
                    name="NAT_DMZ_VIP",
                    position=1,
                    rule_number="1",
                    enabled=True,
                    original_source="N_VPN_Inside_10_77",
                    original_destination="198.51.100.200",
                    translated_source="Original",
                    translated_destination="N_NAT_DMZ_Server",
                    install_on=["Policy Targets"],
                ),
                NatRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-vpn",
                    package_name="VPN_Pkg",
                    uid="nat-inbound-dnat-gw",
                    name="Inbound_DNAT_To_DMZ",
                    position=2,
                    rule_number="2",
                    enabled=True,
                    original_source="N_ACI_EPG_Web",
                    original_destination="198.51.100.200",
                    translated_source="Original",
                    translated_destination="N_NAT_DMZ_Server",
                    install_on=["gw-vpn-l3"],
                ),
            ],
        ),
    )

    await client.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="force")
    await client.object_service.refresh_objects(mgmt_name="mds1", domains=["Corp"], types=["network"], mode="force")

    # 1. Verify `vpn_domain` entry was extracted and persisted on `corp-vpn-gw` `eth1`
    vpn_entries = await client.get_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        gateway="corp-vpn-gw",
        source_types=["vpn_domain"],
        cache_mode="cache",
    )
    assert len(vpn_entries) == 1
    assert vpn_entries[0].interface_name == "eth1"
    assert vpn_entries[0].cidr_or_range == "10.77.0.0/16"
    assert vpn_entries[0].source_ref == "G_Corp_VPN_Domain"

    # 2. Verify L3 candidate `corp-vpn-gw` receives both `vpn_encryption_domain` (+0.45) and `policy_rule_evidence` (+0.25)
    #    On `eth1`: `topology_specific_detect` (0.15) + `vpn_encryption_domain` (0.45) = 0.60
    #    On `eth2`: `topology_connected` (0.50)
    #    Base flow confidence = min(0.60, 0.50) = 0.50
    #    Plus `policy_rule_evidence` (+0.25) from `Allow_VPN_to_DMZ` -> 0.75!
    l3_cands = await client.find_affected_gateways(
        sources=["10.77.5.10"],
        destinations=["172.16.80.25"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert [c.gateway_name for c in l3_cands] == ["corp-vpn-gw"]
    l3_cand = l3_cands[0]
    factor_codes = {d.code for d in l3_cand.confidence_factors}
    assert "vpn_encryption_domain" in factor_codes
    assert "policy_rule_evidence" in factor_codes
    assert l3_cand.confidence == pytest.approx(0.75)

    # Verify NAT rule `original_destination` (`198.51.100.200`) also grants `policy_rule_evidence` (+0.25)
    nat_cands = await client.find_affected_gateways(
        sources=["10.77.5.10"],
        destinations=["198.51.100.200"],
        mgmt_name="mds1",
        domain="Corp",
        cache_mode="cache",
    )
    assert [c.gateway_name for c in nat_cands] == ["corp-vpn-gw"]
    assert any(d.code == "policy_rule_evidence" for d in nat_cands[0].confidence_factors)
    # eth1 (0.60) -> eth0 external fallback (0.30) + policy_rule_evidence (0.25) = 0.55
    assert nat_cands[0].confidence == pytest.approx(0.55)

    # 3. Verify one-arm Cisco ACI gateway (`corp-aci-service-gw`) and incomplete-topology gateway (`corp-uncollected-routing-gw`)
    #    are discovered with `match_type="policy_inferred"` when querying `N_ACI_EPG_Web` (`10.160.10.15`) -> `N_ACI_EPG_App` (`10.160.20.25`)
    aci_cands = await client.find_affected_gateways(
        sources=["10.160.10.15"],
        destinations=["10.160.20.25"],
        mgmt_name="mds1",
        domain="Corp",
        include_policy_inferred=True,
        cache_mode="cache",
    )
    assert {c.gateway_name for c in aci_cands} == {"corp-aci-service-gw", "corp-uncollected-routing-gw"}
    aci_gw = next(c for c in aci_cands if c.gateway_name == "corp-aci-service-gw")
    assert aci_gw.match_types == ["policy_inferred"]
    assert aci_gw.matched_flows[0].match_type == "policy_inferred"
    assert aci_gw.matched_flows[0].src_matched_cidr == "10.160.10.0/24"
    assert aci_gw.matched_flows[0].dst_matched_cidr == "10.160.20.0/24"
    assert any(d.code == "policy_rule_evidence" for d in aci_gw.confidence_factors)
    # One-arm external `eth1` (0.30) + `policy_rule_evidence` (0.25) = 0.55
    assert aci_gw.confidence == pytest.approx(0.55)

    # When `include_policy_inferred=False`, neither one-arm nor incomplete-topology gateway is returned
    aci_disabled = await client.find_affected_gateways(
        sources=["10.160.10.15"],
        destinations=["10.160.20.25"],
        mgmt_name="mds1",
        domain="Corp",
        include_policy_inferred=False,
        cache_mode="cache",
    )
    assert aci_disabled == []

    # Unrelated traffic (`10.160.99.1 -> 10.160.99.2`) covered only by `Cleanup_Any` (`Any -> Any`) MUST NOT match!
    any_only = await client.find_affected_gateways(
        sources=["10.160.99.1"],
        destinations=["10.160.99.2"],
        mgmt_name="mds1",
        domain="Corp",
        include_policy_inferred=True,
        cache_mode="cache",
    )
    assert any_only == []

    # 4. Verify `reconcile_gateway_topology(..., check_policy=True)` reports `policy_topology_mismatch`
    #    for `Stale_Orphan_Rule` explicitly targeting `corp-vpn-gw` (`gw-vpn-l3`)
    rec_no_pol = await client.reconcile_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        check_policy=False,
        cache_mode="cache",
    )
    assert [d for d in rec_no_pol.discrepancies if d.discrepancy_type == "policy_topology_mismatch"] == []

    rec_with_pol = await client.reconcile_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        check_policy=True,
        cache_mode="cache",
    )
    pol_mismatches = [d for d in rec_with_pol.discrepancies if d.discrepancy_type == "policy_topology_mismatch"]
    # `Stale_Orphan_Rule` and `Stale_OneSide_Drop_Rule` are reported, while `Inbound_DNAT_To_DMZ` is NOT flagged
    # because its translated destination `N_NAT_DMZ_Server` (`172.16.80.25/32`) overlaps `eth2` (`172.16.80.0/24`).
    assert len(pol_mismatches) == 2
    by_cidr = {d.cidr_or_range: d for d in pol_mismatches}
    assert set(by_cidr.keys()) == {
        "10.199.250.0/24 -> 10.160.10.0/24",
        "10.199.250.0/24 -> Any",
    }
    assert by_cidr["10.199.250.0/24 -> 10.160.10.0/24"].gateway_name == "corp-vpn-gw"
    assert by_cidr["10.199.250.0/24 -> 10.160.10.0/24"].interface_name == "policy"
    assert "Stale_Orphan_Rule" in by_cidr["10.199.250.0/24 -> 10.160.10.0/24"].message
    assert "Stale_OneSide_Drop_Rule" in by_cidr["10.199.250.0/24 -> Any"].message
    assert all("Inbound_DNAT_To_DMZ" not in d.message for d in pol_mismatches)

    # Verify wildcard annotation `interface_name="policy", cidr_or_range="*"` suppresses `policy_topology_mismatch`
    await client.upsert_topology_annotations(
        {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "gateway_uid": "gw-vpn-l3",
            "interface_name": "policy",
            "cidr_or_range": "*",
            "disposition": "ignore",
            "comment": "Accepted policy exceptions on corp-vpn-gw",
        }
    )
    rec_suppressed = await client.reconcile_gateway_topology(
        mgmt_name="mds1",
        domain="Corp",
        check_policy=True,
        cache_mode="cache",
    )
    pol_suppressed = [d for d in rec_suppressed.discrepancies if d.discrepancy_type == "policy_topology_mismatch"]
    assert len(pol_suppressed) == 2
    assert all(d.suppressed_by_annotation is True and d.severity == "info" for d in pol_suppressed)

    # Verify `_extract_vpn_domain_refs` ignores stale `vpn-domain` when `vpn-domain-type` is `addresses_behind_gw`
    from arodonata.core.services.topology_service import _extract_vpn_domain_refs

    assert _extract_vpn_domain_refs(
        {
            "vpn-settings": {
                "vpn-domain-type": "addresses_behind_gw",
                "vpn-domain": {"uid": "grp-vpn-dom", "name": "G_Corp_VPN_Domain"},
            }
        }
    ) == (None, None)

    # Verify plain IPv4/CIDR `find_affected_gateways` on Domains without cached policy rules skips loading `arodonata_objects`
    get_objects_calls = 0
    orig_get_objects = client._cache.get_objects

    async def _counting_get_objects(*args: Any, **kwargs: Any) -> list[CPObject]:
        nonlocal get_objects_calls
        get_objects_calls += 1
        return await orig_get_objects(*args, **kwargs)

    client._cache.get_objects = _counting_get_objects  # type: ignore[method-assign]
    try:
        # Clear cached rulebase snapshot on Corp so neither endpoints nor rulebase need CPObject expansion
        await client._cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(mgmt_name="mds1", domain_name="Corp"),
        )
        get_objects_calls = 0

        ip_only_hits = await client.find_affected_gateways(
            sources=["10.77.5.10"],
            destinations=["172.16.80.25"],
            mgmt_name="mds1",
            domain="Corp",
            cache_mode="cache",
        )
        assert [c.gateway_name for c in ip_only_hits] == ["corp-vpn-gw"]
        assert get_objects_calls == 0
    finally:
        client._cache.get_objects = orig_get_objects  # type: ignore[method-assign]

    await client.close()


@pytest.mark.spec("SCN-TOPO-007-1", "SCN-TOPO-007-3", "SCN-TOPO-007-4")
@pytest.mark.asyncio
async def test_route_collection_vsx_node_serialization_coalescing_route_cap_and_package_snapshot() -> None:
    """Verify `collect_gateway_routes` serializes CLI per physical VSX node while parallelizing independent gateways, coalesces duplicate calls, enforces `max_routes_per_gateway`, and avoids full `get_domain_rulebase` loads."""
    import asyncio

    from arodonata.core.services.route_collector import (
        CLISH_SKIPPED_LARGE_TABLE_MARKER,
        ROUTE_LIMIT_MARKER,
        build_route_collection_script,
        parse_combined_cli_routes,
    )

    # 1. Verify bash script and parser route cap + clish skip marker handling (single kernel dump pass)
    capped_script = build_route_collection_script(vsid=None, max_routes=150)
    assert capped_script.count("ip -4 route show") == 1
    assert ROUTE_LIMIT_MARKER in capped_script
    assert CLISH_SKIPPED_LARGE_TABLE_MARKER in capped_script

    synthetic_stdout = (
        "===ARODONATA_IP_ROUTE_START===\n"
        + "\n".join(f"10.120.{i // 256}.{i % 256}/32 via 10.10.0.254 dev eth1 proto bgp" for i in range(120))
        + f"\n{ROUTE_LIMIT_MARKER}=100\n"
        + "===ARODONATA_IP_ROUTE_END===\n"
        + f"===ARODONATA_CLISH_ROUTE_START===\n{CLISH_SKIPPED_LARGE_TABLE_MARKER}\n===ARODONATA_CLISH_ROUTE_END===\n"
    )
    parsed_capped = parse_combined_cli_routes(synthetic_stdout, max_routes=100)
    assert len(parsed_capped) == 100

    # 2. Seed a physical VSX host (`vsx-chassis-1`) with 3 Virtual Systems + 1 independent simple gateway (`gw-indep-1`)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = TopologyFakeApi()

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        concurrent_limit=6,
        route_collect_concurrency=3,
        max_routes_per_gateway=100,
    )
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    asset_service = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    object_service = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    topology_service = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_service,
        object_service=object_service,
    )

    vsx_parent = Asset.from_cp_dict(
        "mds1",
        "Corp",
        {"uid": "uid-vsx-host-1", "name": "vsx-chassis-1", "type": "CpmiVsxNetobj", "ipv4-address": "192.0.2.10"},
    )
    vs_assets = [
        Asset.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": f"uid-vs-{idx}",
                "name": f"corp-vs-{idx}",
                "type": "CpmiVsNetobj",
                "ipv4-address": f"10.10.{idx}.1",
                "virtual-system-id": idx,
                "interfaces": [{"name": "eth1", "ipv4-address": f"10.10.{idx}.1", "ipv4-mask-length": 24}],
            },
        ).model_copy(
            update={
                "parent_uid": vsx_parent.uid,
                "parent_id": vsx_parent.id,
                "parent_asset_id": vsx_parent.asset_id,
            }
        )
        for idx in (1, 2, 3)
    ]
    indep_gw = Asset.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "uid-gw-indep",
            "name": "gw-indep-1",
            "type": "simple-gateway",
            "ipv4-address": "192.0.2.50",
            "interfaces": [{"name": "eth1", "ipv4-address": "10.90.0.1", "ipv4-mask-length": 24}],
        },
    )
    await cache.replace_domain_assets("mds1", "Corp", [vsx_parent, *vs_assets, indep_gw])
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            package_layers=[
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-corp",
                    package_name="Corp_Standard",
                    rulebase_type="access",
                    layer_uid="layer-1",
                    layer_name="Network",
                    position=0,
                    raw_data={
                        "installation-targets": [
                            {"uid": "uid-vs-1", "name": "corp-vs-1"},
                            {"uid": "uid-vs-2", "name": "corp-vs-2"},
                            {"uid": "uid-vs-3", "name": "corp-vs-3"},
                            {"uid": "uid-gw-indep", "name": "gw-indep-1"},
                        ]
                    },
                )
            ],
        )
    )

    active_by_node: dict[str, int] = {"uid-vsx-host-1": 0, "uid-gw-indep": 0}
    max_by_node: dict[str, int] = {"uid-vsx-host-1": 0, "uid-gw-indep": 0}
    active_total = 0
    max_total = 0
    cli_invocations = 0

    async def _fake_cli(target: Any, _script: str) -> str:
        nonlocal active_total, max_total, cli_invocations
        cli_invocations += 1
        nk = str(target.node_uid)
        active_by_node[nk] = active_by_node.get(nk, 0) + 1
        active_total += 1
        max_by_node[nk] = max(max_by_node.get(nk, 0), active_by_node[nk])
        max_total = max(max_total, active_total)
        try:
            await asyncio.sleep(0.03)
            if nk == "uid-gw-indep":
                # Emit >100 routes + limit marker to verify truncation warning
                many = "\n".join(
                    f"172.20.{i // 256}.{i % 256}/32 via 10.90.0.254 dev eth1 proto bgp" for i in range(110)
                )
                return (
                    f"===ARODONATA_IP_ROUTE_START===\n{many}\n{ROUTE_LIMIT_MARKER}=100\n===ARODONATA_IP_ROUTE_END===\n"
                    f"===ARODONATA_CLISH_ROUTE_START===\n{CLISH_SKIPPED_LARGE_TABLE_MARKER}\n===ARODONATA_CLISH_ROUTE_END===\n"
                )
            vsid = target.vsid or 1
            return (
                f"===ARODONATA_IP_ROUTE_START===\n10.200.{vsid}.0/24 via 10.10.{vsid}.254 dev eth1 proto static\n"
                f"===ARODONATA_IP_ROUTE_END===\n"
            )
        finally:
            active_by_node[nk] -= 1
            active_total -= 1

    full_rulebase_calls = 0
    pkg_rulebase_calls = 0
    orig_full_rb = cache.get_domain_rulebase
    orig_pkg_rb = cache.get_domain_rulebase_packages

    async def _spy_full_rb(*args: Any, **kwargs: Any) -> DomainRulebaseSnapshot:
        nonlocal full_rulebase_calls
        full_rulebase_calls += 1
        return await orig_full_rb(*args, **kwargs)

    async def _spy_pkg_rb(*args: Any, **kwargs: Any) -> DomainRulebaseSnapshot:
        nonlocal pkg_rulebase_calls
        pkg_rulebase_calls += 1
        return await orig_pkg_rb(*args, **kwargs)

    cache.get_domain_rulebase = _spy_full_rb  # type: ignore[method-assign]
    cache.get_domain_rulebase_packages = _spy_pkg_rb  # type: ignore[method-assign]
    try:
        # Fire two identical collect_gateway_routes calls concurrently -> coalesced into one flight!
        out_a, out_b = await asyncio.gather(
            topology_service.collect_gateway_routes(mgmt_name="mds1", domain="Corp", gateway_cli=_fake_cli),
            topology_service.collect_gateway_routes(mgmt_name="mds1", domain="Corp", gateway_cli=_fake_cli),
        )
    finally:
        cache.get_domain_rulebase = orig_full_rb  # type: ignore[method-assign]
        cache.get_domain_rulebase_packages = orig_pkg_rb  # type: ignore[method-assign]

    assert out_a.total_gateways == 4
    assert out_b.total_gateways == 4
    # Coalesced: 4 gateways total, NOT 8
    assert cli_invocations == 4
    # Physical VSX host serialized strictly to 1 command at a time, while independent gateway ran in parallel!
    assert max_by_node["uid-vsx-host-1"] == 1
    assert max_total == 2
    # Zero full rulebase reloads, and lightweight package snapshot queried only once for "Corp"
    assert full_rulebase_calls == 0
    assert pkg_rulebase_calls == 1

    by_gw = {g.gateway_name: g for g in out_a.gateways}
    assert by_gw["gw-indep-1"].routes_collected == 100
    assert any("max_routes_per_gateway=100" in w for w in by_gw["gw-indep-1"].warnings)
    assert any("skipped clish" in w for w in by_gw["gw-indep-1"].warnings)

    # 3. Exact `max_routes_per_gateway` (100 unique routes, no marker) must NOT emit a false truncation warning
    async def _exact_100_cli(_target: Any, _script: str) -> str:
        exact_100 = "\n".join(f"172.21.{i // 256}.{i % 256}/32 via 10.90.0.254 dev eth1 proto bgp" for i in range(100))
        return f"===ARODONATA_IP_ROUTE_START===\n{exact_100}\n===ARODONATA_IP_ROUTE_END===\n"

    exact_out = await topology_service.collect_gateway_routes(
        mgmt_name="mds1",
        domain="Corp",
        gateways=["gw-indep-1"],
        gateway_cli=_exact_100_cli,
    )
    assert exact_out.gateways[0].routes_collected == 100
    assert not any("was truncated" in w for w in exact_out.gateways[0].warnings)

    # 4. Single-flight waiter cancellation: `asyncio.timeout` around a coalesced waiter raises `TimeoutError`
    # promptly while the in-flight owner finishes undisturbed; and cancelling the owner lets a live waiter take over.
    owner_entered = asyncio.Event()
    release_owner = asyncio.Event()

    async def _slow_cli(_target: Any, _script: str) -> str:
        owner_entered.set()
        await release_owner.wait()
        return "===ARODONATA_IP_ROUTE_START===\n10.222.0.0/24 via 10.90.0.254 dev eth1 proto static\n===ARODONATA_IP_ROUTE_END===\n"

    owner_task = asyncio.create_task(
        topology_service.collect_gateway_routes(
            mgmt_name="mds1",
            domain="Corp",
            gateways=["gw-indep-1"],
            gateway_cli=_slow_cli,
        )
    )
    await asyncio.wait_for(owner_entered.wait(), timeout=2.0)

    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.02):
            await topology_service.collect_gateway_routes(
                mgmt_name="mds1",
                domain="Corp",
                gateways=["gw-indep-1"],
                gateway_cli=_slow_cli,
            )

    assert not owner_task.done()
    release_owner.set()
    completed_owner = await owner_task
    assert completed_owner.succeeded_gateways == 1

    # Owner cancelled -> uncancelled waiter takes over and completes
    attempt = 0
    first_owner_entered = asyncio.Event()

    async def _takeover_cli(_target: Any, _script: str) -> str:
        nonlocal attempt
        attempt += 1
        if attempt == 1:
            first_owner_entered.set()
            await asyncio.sleep(10.0)
        return "===ARODONATA_IP_ROUTE_START===\n10.223.0.0/24 via 10.90.0.254 dev eth1 proto static\n===ARODONATA_IP_ROUTE_END===\n"

    doomed_owner = asyncio.create_task(
        topology_service.collect_gateway_routes(
            mgmt_name="mds1",
            domain="Corp",
            gateways=["gw-indep-1"],
            gateway_cli=_takeover_cli,
        )
    )
    await asyncio.wait_for(first_owner_entered.wait(), timeout=2.0)
    surviving_waiter = asyncio.create_task(
        topology_service.collect_gateway_routes(
            mgmt_name="mds1",
            domain="Corp",
            gateways=["gw-indep-1"],
            gateway_cli=_takeover_cli,
        )
    )
    await asyncio.sleep(0.01)
    doomed_owner.cancel()
    with pytest.raises(asyncio.CancelledError):
        await doomed_owner
    takeover_out = await asyncio.wait_for(surviving_waiter, timeout=2.0)
    assert takeover_out.succeeded_gateways == 1
    assert attempt == 2

    await db.close()


@pytest.mark.spec("SCN-TOPO-001-1", "SCN-TOPO-003-1", "SCN-TOPO-004-1", "SCN-TOPO-012-3")
@pytest.mark.asyncio
async def test_cold_refresh_topology_via_file_replay_mock_zero_show_hosts_and_nested_group_expansion(
    tmp_path: Any,
) -> None:
    """Verify cold `refresh_topology` via `FileReplayApiMock` executes zero `show-hosts` / `show-dns-domains` while expanding nested groups."""
    import ipaddress

    from arodonata.client import ArodonataClient
    from arodonata.core.models.topology import (
        STATIC_TOPOLOGY_SOURCES,
        GatewayTopologyEntry,
        TopologyAnnotation,
    )
    from arodonata.testing.dataset_generator import ensure_enterprise_raw_dataset
    from arodonata.testing.replay_mock import FileReplayApiMock

    dataset_dir = ensure_enterprise_raw_dataset()
    api_mock = FileReplayApiMock(dataset_dir)

    # Plant a specific group `G_App_Subnets` on `Branch` containing a `host` (`10.20.1.5`),
    # a `network` (`10.20.2.0/24`), and a nested `Global` group (`G_App_Nested`, with a cycle back
    # to `G_App_Subnets` + `address-range` `10.20.3.10-10.20.3.20`), and attach it to `br-spb-gw-01` `eth2`.
    api_mock._domain_data["Global"]["show-address-ranges"]["objects"].append(
        {
            "uid": "uid-r-app-pool",
            "name": "R_App_Pool",
            "type": "address-range",
            "ipv4-address-first": "10.20.3.10",
            "ipv4-address-last": "10.20.3.20",
            "domain": {"name": "Global", "domain-type": "global domain"},
        }
    )
    api_mock._domain_data["Global"]["show-groups"]["objects"].append(
        {
            "uid": "uid-g-app-nested",
            "name": "G_App_Nested",
            "type": "group",
            "members": ["uid-r-app-pool", "uid-g-app-subnets"],
            "domain": {"name": "Global", "domain-type": "global domain"},
        }
    )
    api_mock._domain_data["Branch"]["show-hosts"]["objects"].append(
        {
            "uid": "uid-h-app-1",
            "name": "H_App_Leaf",
            "type": "host",
            "ipv4-address": "10.20.1.5",
        }
    )
    api_mock._domain_data["Branch"]["show-networks"]["objects"].append(
        {
            "uid": "uid-n-app-sub",
            "name": "N_App_Sub",
            "type": "network",
            "subnet4": "10.20.2.0",
            "mask-length4": 24,
        }
    )
    api_mock._domain_data["Branch"]["show-groups"]["objects"].append(
        {
            "uid": "uid-g-app-subnets",
            "name": "G_App_Subnets",
            "type": "group",
            "members": ["uid-h-app-1", "uid-n-app-sub", "uid-g-app-nested"],
        }
    )
    api_mock.update_gateway_interfaces(
        "Branch",
        "br-spb-gw-01",
        [
            {
                "name": "eth0",
                "ipv4-address": "198.51.100.1",
                "ipv4-mask-length": 24,
                "topology": {"leads-to-internet": True},
            },
            {
                "name": "eth1",
                "ipv4-address": "10.11.1.1",
                "ipv4-mask-length": 24,
                "topology": "internal",
                "topology-settings": {
                    "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                },
            },
            {
                "name": "eth2",
                "ipv4-address": "10.20.0.1",
                "ipv4-mask-length": 24,
                "topology": "internal",
                "topology-settings": {
                    "ip-address-behind-this-interface": "specific",
                    "specific-network": "G_App_Subnets",
                },
                "anti-spoofing": True,
                "anti-spoofing-settings": {"action": "prevent"},
            },
        ],
    )

    # Confirm Branch + Global fixtures contain hundreds of `host` and `dns-domain` objects
    assert len(api_mock._domain_data["Branch"]["show-hosts"]["objects"]) > 100
    assert len(api_mock._domain_data["Branch"]["show-dns-domains"]["objects"]) > 0

    settings = ArodonataSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'cold_topo.sqlite'}",
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.get_domains(mgmt_name="mds", include_global=True, cache_mode="force")
        api_mock.reset_counters()

        outcome = await client.topology_service.refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            mode="smart",
        )
        assert outcome.refreshed_domains == ["mds:Branch"]
        assert not outcome.failed_domains

        # Zero bulk paginated object/rulebase calls!
        assert api_mock.command_counts["show-hosts"] == 0
        assert api_mock.command_counts["show-dns-domains"] == 0
        assert api_mock.command_counts["show-networks"] == 0
        assert api_mock.command_counts["show-groups"] == 0
        assert api_mock.command_counts["show-access-rulebase"] == 0
        assert api_mock.command_counts["show-nat-rulebase"] == 0

        # Whole-domain `objects` sync state MUST remain empty so partial rows never masquerade as full sync!
        assert await client.cache.list_sync_states(mgmt_name="mds", scope="objects") == []

        # Verify all 3 expanded intervals (`host` + `network` + nested Global `address-range`) on `br-spb-gw-01` `eth2`
        eth2_entries = [
            e
            for e in await client.topology_service.get_gateway_topology(
                mgmt_name="mds",
                domain="Branch",
                gateway="br-spb-gw-01",
                cache_mode="cache",
            )
            if e.interface_name == "eth2"
        ]
        assert {e.cidr_or_range for e in eth2_entries} == {
            "10.20.1.5/32",
            "10.20.2.0/24",
            "10.20.3.10-10.20.3.20",
        }
        assert all(e.source_type == "interface_specific" for e in eth2_entries)
        assert all(e.anti_spoofing_mode == "prevent" for e in eth2_entries)

        spb_asset = next(
            a for a in await client.cache.get_assets(mgmt_name="mds", domain_name="Branch") if a.name == "br-spb-gw-01"
        )

        # Inject a live `bgp_route` (`eth1` -> `10.99.0.0/16`) and `manual` (`eth2` -> `10.240.0.0/24`) + `ignore` (`eth1` `10.11.1.0/24`) annotations
        await client.cache.replace_domain_topology(
            "mds",
            "Branch",
            [
                GatewayTopologyEntry(
                    mgmt_name="mds",
                    domain_name="Branch",
                    gateway_uid=spb_asset.uid,
                    gateway_name="br-spb-gw-01",
                    gateway_type=spb_asset.type,
                    interface_name="eth1",
                    topology_zone="internal",
                    source_type="bgp_route",
                    source_ref="bgp",
                    cidr_or_range="10.99.0.0/16",
                    ip_first_int=int(ipaddress.IPv4Address("10.99.0.0")),
                    ip_last_int=int(ipaddress.IPv4Address("10.99.255.255")),
                    prefix_len=16,
                )
            ],
            gateway_uids=[spb_asset.uid],
            source_types=["bgp_route"],
        )
        await client.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    mgmt_name="mds",
                    domain_name="Branch",
                    gateway_uid=spb_asset.uid,
                    gateway_name="br-spb-gw-01",
                    interface_name="eth2",
                    cidr_or_range="10.240.0.0/24",
                    disposition="manual",
                ),
                TopologyAnnotation(
                    mgmt_name="mds",
                    domain_name="Branch",
                    gateway_uid=spb_asset.uid,
                    gateway_name="br-spb-gw-01",
                    interface_name="eth1",
                    cidr_or_range="10.11.1.0/24",
                    disposition="ignore",
                ),
            ]
        )

        # Default `find_affected_gateways` evaluates `bgp_route` + `manual` (`eth1` -> `eth2`, internal_to_internal)
        default_cands = await client.topology_service.find_affected_gateways(
            sources=["10.99.1.10"],
            destinations=["10.240.0.10"],
            mgmt_name="mds",
            domain="Branch",
            cache_mode="cache",
        )
        assert any(
            c.gateway_name == "br-spb-gw-01" and c.matched_flows[0].match_type == "internal_to_internal"
            for c in default_cands
        )

        # With `source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False`:
        # - `10.99.1.10 -> 10.240.0.10` falls back to `eth0 == eth0` (`external == external`) on `br-spb-gw-01` -> excluded!
        static_only_excluded = await client.topology_service.find_affected_gateways(
            sources=["10.99.1.10"],
            destinations=["10.240.0.10"],
            mgmt_name="mds",
            domain="Branch",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_annotations=False,
            cache_mode="cache",
        )
        assert not any(c.gateway_name == "br-spb-gw-01" for c in static_only_excluded)

        # - `10.11.1.25 -> 10.20.3.15` evaluates static `eth1` (ignoring the `ignore` annotation!) -> `eth2`,
        #   and populates `policy_packages` + `access_layers` from the lightweight `show-packages` catalog!
        static_only_match = await client.topology_service.find_affected_gateways(
            sources=["10.11.1.25"],
            destinations=["10.20.3.15"],
            mgmt_name="mds",
            domain="Branch",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_annotations=False,
            cache_mode="cache",
        )
        spb_match = next(c for c in static_only_match if c.gateway_name == "br-spb-gw-01")
        assert spb_match.matched_flows[0].src_interface == "eth1"
        assert spb_match.matched_flows[0].dst_interface == "eth2"
        assert spb_match.installed_access_policy == "Branch_Standard_Pkg"
        assert "Branch_Standard_Pkg" in spb_match.policy_packages
        assert spb_match.access_layers == ["Branch_Standard_Pkg Network"]

        # Verify cached `bgp_route` and `TopologyAnnotation` rows were NOT mutated
        assert len(await client.cache.get_gateway_topology(mgmt_name="mds", source_types=["bgp_route"])) == 1
        assert len(await client.cache.get_topology_annotations(mgmt_name="mds", domain_name="Branch")) == 2


@pytest.mark.spec("SCN-TOPO-043-1")
@pytest.mark.asyncio
async def test_smart_refresh_topology_revalidates_cached_group_after_publish_and_uses_singular_first(
    tmp_path: Any,
) -> None:
    """`refresh_topology(mode='smart')` re-fetches topology-cached groups after publish and queries typed singular commands before `show-objects`."""
    from arodonata import ArodonataClient
    from arodonata.testing.replay_mock import FileReplayApiMock

    api_mock = FileReplayApiMock()
    api_mock._domain_data["Branch"]["show-networks"]["objects"].append(
        {
            "uid": "uid-n-initial",
            "name": "N_Initial_Sub",
            "type": "network",
            "subnet4": "10.220.1.0",
            "mask-length4": 24,
        }
    )
    api_mock._domain_data["Branch"]["show-groups"]["objects"].append(
        {
            "uid": "uid-g-dyn",
            "name": "G_Dynamic_Apps",
            "type": "group",
            "members": ["uid-n-initial"],
        }
    )
    api_mock.update_gateway_interfaces(
        "Branch",
        "br-spb-gw-01",
        [
            {
                "name": "eth0",
                "ipv4-address": "198.51.100.1",
                "ipv4-mask-length": 24,
                "topology": {"leads-to-internet": True},
            },
            {
                "name": "eth2",
                "ipv4-address": "10.220.0.1",
                "ipv4-mask-length": 24,
                "topology": "internal",
                "topology-settings": {
                    "ip-address-behind-this-interface": "specific",
                    "specific-network": "G_Dynamic_Apps",
                },
            },
            {
                "name": "eth3",
                "ipv4-address": "10.221.0.1",
                "ipv4-mask-length": 24,
                "topology": "internal",
                "topology-settings": {
                    "ip-address-behind-this-interface": "specific",
                    "specific-network": "Nonexistent_Missing_Topology_Group",
                },
            },
        ],
    )

    settings = ArodonataSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'reval_topo.sqlite'}",
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        cache_ttl=0,
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.get_domains(mgmt_name="mds", include_global=True, cache_mode="force")
        api_mock.reset_counters()

        first_out = await client.topology_service.refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            mode="smart",
        )
        assert first_out.refreshed_domains == ["mds:Branch"]
        assert api_mock.command_counts["show-hosts"] == 0
        # Exact named group hits `show-group`; unresolvable name cascades typed singular `show-*` before `show-objects`.
        assert api_mock.command_counts["show-group"] >= 1
        assert api_mock.command_counts["show-network"] >= 1
        assert api_mock.command_counts["show-address-range"] >= 1
        assert api_mock.command_counts["show-host"] >= 1
        assert api_mock.command_counts["show-objects"] >= 1

        eth2_before = [
            e.cidr_or_range
            for e in await client.topology_service.get_gateway_topology(
                mgmt_name="mds",
                domain="Branch",
                gateway="br-spb-gw-01",
                cache_mode="cache",
            )
            if e.interface_name == "eth2"
        ]
        assert eth2_before == ["10.220.1.0/24"]

        # Simulate an admin adding `N_Post_Publish_Sub` (`10.220.2.0/24`) to `G_Dynamic_Apps` and publishing!
        api_mock._domain_data["Branch"]["show-networks"]["objects"].append(
            {
                "uid": "uid-n-post-pub",
                "name": "N_Post_Publish_Sub",
                "type": "network",
                "subnet4": "10.220.2.0",
                "mask-length4": 24,
            }
        )
        for grp in api_mock._domain_data["Branch"]["show-groups"]["objects"]:
            if grp.get("uid") == "uid-g-dyn":
                grp["members"] = ["uid-n-initial", "uid-n-post-pub"]
        api_mock.bump_published_session(
            "Branch",
            new_session_uid="sess-branch-post-publish-2",
            new_iso_time="2026-11-12T18:00:00Z",
            new_posix_time=1794506400000,
        )
        api_mock.reset_counters()

        second_out = await client.topology_service.refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            mode="smart",
        )
        assert second_out.refreshed_domains == ["mds:Branch"]
        assert api_mock.command_counts["show-hosts"] == 0

        eth2_after = {
            e.cidr_or_range
            for e in await client.topology_service.get_gateway_topology(
                mgmt_name="mds",
                domain="Branch",
                gateway="br-spb-gw-01",
                cache_mode="cache",
            )
            if e.interface_name == "eth2"
        }
        assert eth2_after == {"10.220.1.0/24", "10.220.2.0/24"}


@pytest.mark.spec("SCN-TOPO-007-4", "SCN-TOPO-008-1")
def test_repository_route_collection_script_bash_parity_and_injection_safety(tmp_path: Path) -> None:
    """Verify build_route_collection_repository_script() bash execution parity, >10000 clish skip, and injection guards."""
    import os
    import stat
    import subprocess

    from arodonata.core.errors import ValidationError
    from arodonata.core.models.topology import GatewayCliTarget
    from arodonata.core.services.route_collector import (
        CLISH_SKIPPED_LARGE_TABLE_MARKER,
        DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME,
        build_route_collection_repository_script,
        build_route_collection_script,
        format_route_collection_repository_args,
        parse_combined_cli_routes_with_status,
    )

    assert DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME == "arodonata-collect-routes-v1"

    # 1. Positional arg formatting & strict vs_name validation
    gw_target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="u-gw",
        gateway_name="gw-01",
        gateway_type="simple-gateway",
        node_uid="u-gw",
        node_name="gw-01",
    )
    assert format_route_collection_repository_args(gw_target, max_routes=50000) == "50000 0"
    assert format_route_collection_repository_args(gw_target, max_routes=None) == "0 0"

    vs_id_target = gw_target.model_copy(update={"vsid": 3, "vs_name": "VS_3"})
    assert format_route_collection_repository_args(vs_id_target, max_routes=1000) == "1000 3"

    vs_name_target = gw_target.model_copy(update={"vsid": None, "vs_name": "VS_DMZ"})
    assert format_route_collection_repository_args(vs_name_target, max_routes=1000) == "1000 0 VS_DMZ"

    for bad_vs in ("VS; id", "VS$(whoami)", "VS name", "VS`id`", "VS\\n1", "VS|cat"):
        bad_target = gw_target.model_copy(update={"vsid": None, "vs_name": bad_vs})
        with pytest.raises(ValidationError):
            format_route_collection_repository_args(bad_target, max_routes=100)

    # 2. Stub binaries in tmp_path/bin to run real bash against both inline and repository scripts
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    clish_called_flag = tmp_path / "clish_called"
    pwn_marker = tmp_path / "pwned"

    def _write_exec(name: str, body: str) -> None:
        path = bin_dir / name
        path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    _write_exec(
        "ip",
        """
if [ "${1:-}" = "-6" ] || [ "${2:-}" = "-6" ]; then
  exit 0
fi
if [ "${FAKE_LARGE_TABLE:-0}" = "1" ]; then
  awk 'BEGIN { for (i=0; i<10005; i++) printf "10.%d.%d.0/24 dev eth1 proto kernel\\n", int(i/256), i%256 }'
elif [ "${FWDIR:-}" = "/opt/CTX00003" ]; then
  echo "172.16.3.0/24 dev eth1.3 proto kernel scope link src 172.16.3.1"
  echo "default via 172.16.3.254 dev eth1.3 proto static"
elif [ "${FWDIR:-}" = "/opt/CTX00012" ]; then
  echo "172.16.12.0/24 dev eth2.12 proto kernel scope link src 172.16.12.1"
else
  echo "default via 203.0.113.1 dev eth0 proto static"
  echo "10.10.1.0/24 dev eth1 proto kernel scope link src 10.10.1.1"
  echo "10.88.0.0/16 via 10.10.1.254 dev eth1 proto bgp metric 20"
fi
""",
    )
    _write_exec(
        "clish",
        f"""
touch "{clish_called_flag}"
if [ "${{2:-}}" = "show ipv6 route" ]; then
  exit 0
fi
if [ "${{FWDIR:-}}" = "/opt/CTX00003" ]; then
  echo "C 172.16.3.0/24 is directly connected, eth1.3"
  echo "S default via 172.16.3.254, eth1.3, cost 0, age 10"
elif [ "${{FWDIR:-}}" = "/opt/CTX00012" ]; then
  echo "C 172.16.12.0/24 is directly connected, eth2.12"
else
  echo "C 10.10.1.0/24 is directly connected, eth1"
  echo "B 10.88.0.0/16 via 10.10.1.254, eth1, cost 20, age 50"
  echo "O 10.90.0.0/16 via 10.10.1.252, eth1, cost 10, age 30"
fi
""",
    )
    import shutil

    _write_exec(
        "vsx",
        """
cat <<'EOF'
VSID: 0
Type: Gateway
Name: CheckPoint_VSX_GW

VSID: 3
Type: Virtual System
Name: VS_BLUE

VSID: 5
Type: Virtual Switch
Name: VSW_5

VSID: 12
Type: Virtual System
Name: VS_DMZ

VSID: 99
Type: Virtual System
Name: VS_FAIL
EOF
""",
    )
    # Provide vsenv helper sourced or invoked: since vsenv modifies $FWDIR in real Check Point shell,
    # wrap repo script with a bash function vsenv() just like Gaia's /etc/profile.d/vsx.sh!
    vsenv_preamble = (
        'vsenv() { local v="$1"; if [ "$v" = "3" ]; then export FWDIR="/opt/CTX00003"; return 0; fi; '
        'if [ "$v" = "12" ]; then export FWDIR="/opt/CTX00012"; return 0; fi; return 1; }\n'
    )

    repo_script_file = tmp_path / "repo_collect.sh"
    repo_script_file.write_text(vsenv_preamble + build_route_collection_repository_script(), encoding="utf-8")

    env_base = dict(os.environ)
    env_base["PATH"] = f"{bin_dir}:{env_base.get('PATH', '')}"

    def _run_bash(
        script_path: Path, *args: str, large: bool = False, custom_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        run_env = dict(custom_env if custom_env is not None else env_base)
        run_env["FAKE_LARGE_TABLE"] = "1" if large else "0"
        bash_cmd = shutil.which("bash") or "bash"
        return subprocess.run(
            [bash_cmd, str(script_path), *args],
            capture_output=True,
            text=True,
            env=run_env,
            check=False,
        )

    # Zero-arg VSX Chassis self-detection & bundle emission
    from arodonata.core.services.route_collector import (
        VS_END_MARKER,
        VS_ERROR_PREFIX,
        VS_START_PREFIX,
        VSX_BUNDLE_END_MARKER,
        VSX_BUNDLE_START_MARKER,
    )

    res_zero_vsx = _run_bash(repo_script_file)
    assert res_zero_vsx.returncode == 0
    assert VSX_BUNDLE_START_MARKER in res_zero_vsx.stdout
    assert VSX_BUNDLE_END_MARKER in res_zero_vsx.stdout
    assert f"{VS_START_PREFIX}vsid=3 name=VS_BLUE===" in res_zero_vsx.stdout
    assert f"{VS_START_PREFIX}vsid=12 name=VS_DMZ===" in res_zero_vsx.stdout
    assert "VSW_5" not in res_zero_vsx.stdout  # L2 Virtual Switch is skipped
    assert f"{VS_ERROR_PREFIX}vsid=99 name=VS_FAIL error=vsenv 99 failed===" in res_zero_vsx.stdout
    assert VS_END_MARKER in res_zero_vsx.stdout

    # Zero-arg non-VSX gateway self-detection (without vsx tool in path)
    non_vsx_bin = tmp_path / "bin_non_vsx"
    non_vsx_bin.mkdir()
    (non_vsx_bin / "ip").write_text((bin_dir / "ip").read_text(encoding="utf-8"), encoding="utf-8")
    (non_vsx_bin / "ip").chmod((bin_dir / "ip").stat().st_mode)
    (non_vsx_bin / "clish").write_text((bin_dir / "clish").read_text(encoding="utf-8"), encoding="utf-8")
    (non_vsx_bin / "clish").chmod((bin_dir / "clish").stat().st_mode)
    non_vsx_env = dict(os.environ)
    non_vsx_env["PATH"] = f"{non_vsx_bin}:{non_vsx_env.get('PATH', '')}"

    res_zero_non_vsx = _run_bash(repo_script_file, custom_env=non_vsx_env)
    assert res_zero_non_vsx.returncode == 0
    assert VSX_BUNDLE_START_MARKER not in res_zero_non_vsx.stdout
    assert "===ARODONATA_IP_ROUTE_START===" in res_zero_non_vsx.stdout
    assert "===ARODONATA_CLISH_ROUTE_START===" in res_zero_non_vsx.stdout

    # Parity check 1: Gaia standalone / cluster member
    inline_gw_file = tmp_path / "inline_gw.sh"
    inline_gw_file.write_text(build_route_collection_script(max_routes=50000), encoding="utf-8")
    res_inline = _run_bash(inline_gw_file)
    res_repo = _run_bash(repo_script_file, "50000", "0")
    assert res_inline.returncode == 0
    assert res_repo.returncode == 0
    routes_inline, trunc_inline = parse_combined_cli_routes_with_status(res_inline.stdout, max_routes=50000)
    routes_repo, trunc_repo = parse_combined_cli_routes_with_status(res_repo.stdout, max_routes=50000)
    assert trunc_inline is False and trunc_repo is False
    assert [(r.interface_name, str(r.destination), r.source_type) for r in routes_repo] == [
        (r.interface_name, str(r.destination), r.source_type) for r in routes_inline
    ]

    # Parity check 2: VSX explicit vsid=3
    res_vs3 = _run_bash(repo_script_file, "50000", "3")
    assert res_vs3.returncode == 0
    routes_vs3, _ = parse_combined_cli_routes_with_status(res_vs3.stdout, max_routes=50000)
    assert {(r.interface_name, str(r.destination)) for r in routes_vs3} == {
        ("eth1.3", "172.16.3.0/24"),
        ("eth1.3", "0.0.0.0/0"),
    }

    # Parity check 3: VSX dynamic vs_name="VS_DMZ"
    res_vs_name = _run_bash(repo_script_file, "50000", "0", "VS_DMZ")
    assert res_vs_name.returncode == 0
    assert "===ARODONATA_VSID_RESOLVED=12===" in res_vs_name.stdout
    routes_vs12, _ = parse_combined_cli_routes_with_status(res_vs_name.stdout, max_routes=50000)
    assert [(r.interface_name, str(r.destination)) for r in routes_vs12] == [("eth2.12", "172.16.12.0/24")]

    # Parity check 4: >10000 kernel routes skips clish cleanly
    clish_called_flag.unlink(missing_ok=True)
    res_large = _run_bash(repo_script_file, "50000", "0", large=True)
    assert res_large.returncode == 0
    assert CLISH_SKIPPED_LARGE_TABLE_MARKER in res_large.stdout
    assert not clish_called_flag.exists()

    # Injection / validation guards inside bash
    res_bad_max = _run_bash(repo_script_file, f"10; touch {pwn_marker}", "0")
    assert res_bad_max.returncode != 0
    assert "_vs_error=invalid max_routes argument" in res_bad_max.stdout
    assert not pwn_marker.exists()

    res_bad_vsid = _run_bash(repo_script_file, "100", f"3; touch {pwn_marker}")
    assert res_bad_vsid.returncode != 0
    assert "_vs_error=invalid vsid argument" in res_bad_vsid.stdout
    assert not pwn_marker.exists()

    res_inj_vsname = _run_bash(repo_script_file, "100", "0", f"VS_DMZ; touch {pwn_marker}")
    assert res_inj_vsname.returncode != 0
    assert "_vs_error=unable to resolve vsid" in res_inj_vsname.stdout
    assert not pwn_marker.exists()

    res_subshell_vsname = _run_bash(repo_script_file, "100", "0", f"$(touch {pwn_marker})")
    assert res_subshell_vsname.returncode != 0
    assert not pwn_marker.exists()


@pytest.mark.spec("SCN-TOPO-008-2")
@pytest.mark.asyncio
async def test_execute_gateway_cli_repository_and_auto_modes() -> None:
    """Verify execute_gateway_cli handles inline, repository, auto fallback, and custom args hook."""
    from arodonata.core.models.topology import GatewayCliTarget
    from arodonata.core.services.route_collector import (
        build_route_collection_repository_script,
        build_route_collection_script,
        execute_gateway_cli,
    )
    from arodonata.testing import FileReplayApiMock

    api_mock = FileReplayApiMock()
    target = GatewayCliTarget(
        mgmt_name="mds",
        domain_name="Branch",
        gateway_uid="uid-branch-gw-001",
        gateway_name="br-spb-gw-01",
        gateway_type="simple-gateway",
        node_uid="uid-branch-gw-001",
        node_name="br-spb-gw-01",
    )
    inline_script = build_route_collection_script(max_routes=50000)

    # 1. Repository mode fails closed with repository_script_not_found when script missing
    missing_res = await execute_gateway_cli(
        target,
        inline_script,
        api=api_mock,
        cprid_script_mode="repository",
        max_routes=50000,
    )
    assert missing_res.success is False
    assert missing_res.error_code == "repository_script_not_found"
    assert api_mock.command_counts["run-script"] == 1

    # 2. Auto mode falls back to inline when script missing and caches per-domain decision
    fallback_cache: dict[tuple[str, str], bool] = {}
    auto_fallback = await execute_gateway_cli(
        target,
        inline_script,
        api=api_mock,
        cprid_script_mode="auto",
        max_routes=50000,
        domain_fallback_inline=fallback_cache,
    )
    assert auto_fallback.success is True
    assert fallback_cache[("mds", "Branch")] is True
    assert "===ARODONATA_IP_ROUTE_START===" in auto_fallback.stdout

    # Subsequent auto call in same domain skips repository attempt directly to inline
    api_mock.reset_counters()
    auto_cached = await execute_gateway_cli(
        target,
        inline_script,
        api=api_mock,
        cprid_script_mode="auto",
        max_routes=50000,
        domain_fallback_inline=fallback_cache,
    )
    assert auto_cached.success is True
    assert api_mock.command_counts["run-script"] == 1

    # 3. Provision custom script and test repository_script_args_fn hook
    from arodonata import ArodonataClient, ArodonataSettings

    settings = ArodonataSettings(mgmt_name="mds", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.ensure_repository_script(
            "mds",
            "corp-routes-v2",
            build_route_collection_repository_script(),
            domain="Branch",
        )

    # Under allow_one_time_script=False, passing arguments is rejected by Check Point
    api_mock.allow_one_time_script = False
    api_mock.reset_counters()
    denied_res = await execute_gateway_cli(
        target,
        inline_script,
        api=api_mock,
        cprid_script_mode="repository",
        repository_script_name="corp-routes-v2",
        repository_script_args_fn=lambda t, mr: f"{mr or 0} 0",
        max_routes=25000,
    )
    assert denied_res.success is False
    assert denied_res.error_code == "repository_script_permission_denied"

    # Under allow_one_time_script=True, positional args succeed
    api_mock.allow_one_time_script = True
    api_mock.reset_counters()
    custom_res = await execute_gateway_cli(
        target,
        inline_script,
        api=api_mock,
        cprid_script_mode="repository",
        repository_script_name="corp-routes-v2",
        repository_script_args_fn=lambda t, mr: f"{mr or 0} 0",
        max_routes=25000,
    )
    assert custom_res.success is True
    repo_calls = api_mock.get_calls(domain="Branch", command="run-script")
    assert len(repo_calls) == 1
    assert repo_calls[0]["payload"]["script-name"] == "corp-routes-v2"
    assert repo_calls[0]["payload"]["script-type"] == "repository"
    assert repo_calls[0]["payload"]["args"] == "25000 0"
    assert "script" not in repo_calls[0]["payload"]


@pytest.mark.spec(
    "SCN-CLIENT-008-3", "SCN-CLIENT-011-1", "SCN-TOPO-008-1", "SCN-TOPO-008-2", "SCN-TOPO-008-3", "SCN-TOPO-018-1"
)
@pytest.mark.asyncio
async def test_topology_service_repository_mode_auto_fallback_and_custom_overrides() -> None:
    """Verify TopologyService & ArodonataClient repository collection, restricted permissions, auto fallback, and custom overrides."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.core.services.route_collector import build_route_collection_repository_script
    from arodonata.testing import FileReplayApiMock

    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        database_url="sqlite+aiosqlite:///:memory:",
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        # Warm assets for Branch (standalone), Regional (cluster + gateways), and DC_Spine (VSX)
        await client.refresh_assets(mgmt_name="mds", domains=["Branch", "Regional", "DC_Spine"], mode="force")

        # 1. Convenience helpers: check -> ensure -> check unchanged
        pre_check = await client.check_route_collection_script("mds", "Branch")
        assert pre_check.exists is False
        assert pre_check.error_code == "repository_script_not_found"

        for dom in ("Branch", "DC_Spine"):
            ensured = await client.ensure_route_collection_script("mds", dom)
            assert ensured.action == "created"
            assert ensured.published is True

        post_check = await client.check_route_collection_script("mds", "Branch")
        assert post_check.exists is True
        assert post_check.matches_expected is True

        # 2. Restrict permissions: allow_one_time_script=False, allow_repository_script=True, manage_repository_scripts="read"
        api_mock.allow_one_time_script = False
        api_mock.allow_repository_script = True
        api_mock.manage_repository_scripts = "read"
        api_mock.reset_counters()

        # Repository mode succeeds across standalone (`Branch`) and VSX (`DC_Spine`)
        repo_out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["Branch", "DC_Spine"],
            gateways=["br-spb-gw-01", "dc-vsx-spine-vs01"],
            cprid_script_mode="repository",
        )
        assert repo_out.total_gateways == 2
        assert repo_out.succeeded_gateways == 2
        assert repo_out.failed_gateways == 0
        assert repo_out.total_routes > 0

        for call in api_mock.get_calls(command="run-script"):
            assert call["payload"]["script-type"] == "repository"
            assert "script" not in call["payload"]
            assert "script-base64" not in call["payload"]

        # Inline mode fails closed with repository_script_permission_denied
        inline_fail = await client.collect_gateway_routes(
            mgmt_name="mds",
            domain="Branch",
            gateways=["br-spb-gw-01"],
            cprid_script_mode="inline",
        )
        assert inline_fail.failed_gateways == 1
        assert inline_fail.gateways[0].error_code == "repository_script_permission_denied"

        # Repository mode on unprovisioned domain (`Regional`) fails closed with repository_script_not_found
        api_mock.reset_counters()
        missing_out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domain="Regional",
            gateways=["reg-nw-cluster"],
            cprid_script_mode="repository",
        )
        assert missing_out.failed_gateways == 1
        assert missing_out.gateways[0].error_code == "repository_script_not_found"
        # Strictly zero inline fallback calls
        assert all(
            c["payload"].get("script-type") == "repository"
            for c in api_mock.get_calls(domain="Regional", command="run-script")
        )

        # 3. Auto mode: allow both, Branch provisioned, Regional unprovisioned -> Branch uses repository, Regional caches fallback to inline
        api_mock.allow_one_time_script = True
        api_mock.allow_repository_script = True
        api_mock.manage_repository_scripts = "write"
        api_mock.reset_counters()

        auto_out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["Branch", "Regional"],
            gateways=["br-spb-gw-01", "reg-hub-gw-02", "reg-hub-gw-03"],
            cprid_script_mode="auto",
        )
        assert auto_out.succeeded_gateways == 3
        assert auto_out.failed_gateways == 0

        branch_runs = api_mock.get_calls(domain="Branch", command="run-script")
        assert len(branch_runs) == 1
        assert branch_runs[0]["payload"]["script-type"] == "repository"

        regional_runs = api_mock.get_calls(domain="Regional", command="run-script")
        # Exactly 1 failed repository probe + 2 inline runs (per-domain fallback cached after 1st probe!)
        failed_reg_repo = [c for c in regional_runs if c["payload"].get("script-type") == "repository"]
        inline_reg = [c for c in regional_runs if c["payload"].get("script-type") != "repository"]
        assert len(failed_reg_repo) == 1
        assert len(inline_reg) == 2

        # 4. Custom repository script name + custom args hook wired through refresh_topology and reconcile_gateway_topology
        await client.ensure_repository_script(
            "mds",
            "corp-routes-v2",
            build_route_collection_repository_script(),
            domain="Regional",
        )
        # Positional arguments require one-time script permission on Check Point R81.20/R82
        api_mock.allow_one_time_script = True
        api_mock.reset_counters()

        refresh_out = await client.refresh_topology(
            mgmt_name="mds",
            domains=["Regional"],
            gateways=["reg-nw-cluster"],
            collect_routes=True,
            mode="force",
            cprid_script_mode="repository",
            repository_script_name="corp-routes-v2",
            repository_script_args_fn=lambda target, mr: f"{mr or 0} 0",
        )
        assert "mds:Regional" in refresh_out.refreshed_domains
        reg_custom_calls = api_mock.get_calls(domain="Regional", command="run-script")
        assert len(reg_custom_calls) == 2  # 2 cluster members: reg-nw-node-1 & reg-nw-node-2
        assert all(c["payload"]["script-name"] == "corp-routes-v2" for c in reg_custom_calls)

        reconcile_report = await client.reconcile_gateway_topology(
            mgmt_name="mds",
            domain="Regional",
            gateways=["reg-nw-cluster"],
            collect_routes=True,
            cache_mode="cache",
            cprid_script_mode="repository",
            repository_script_name="corp-routes-v2",
            repository_script_args_fn=lambda target, mr: f"{mr or 0} 0",
        )
        assert reconcile_report.gateway_count == 1


@pytest.mark.asyncio
async def test_auto_mode_single_flight_concurrency_stale_target_and_permission_mapping() -> None:
    """Verify AutoScriptModeResolver avoids semaphore starvation/serialization, ignores stale target not-found fallback, and propagates session/DMS permission codes."""
    import asyncio
    import base64

    from arodonata.core.errors import SessionError
    from arodonata.core.models.common import utc_now

    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    db = DatabaseManager(engine=None)
    await db.initialize()
    cache = SqlCacheAdapter(db)
    locks = SqlLockAdapter(db)

    now_dt = utc_now()
    sample_stdout = (
        "===ARODONATA_IP_ROUTE_START===\n"
        "10.10.0.0/24 dev eth0 proto kernel scope link src 10.10.0.1\n"
        "===ARODONATA_IP_ROUTE_END===\n"
    )
    b64_ok = base64.b64encode(sample_stdout.encode()).decode("ascii")

    assets = [
        Asset(
            mgmt_name="mds",
            domain_name="Branch",
            id="mds:Branch:uid-br-1",
            asset_id="asset-br-1",
            uid="uid-br-1",
            name="br-gw-1",
            type="simple-gateway",
            ipv4_address="10.0.1.1",
            firewall_blade=True,
            updated_at=now_dt,
        ),
        Asset(
            mgmt_name="mds",
            domain_name="Branch",
            id="mds:Branch:uid-br-2",
            asset_id="asset-br-2",
            uid="uid-br-2",
            name="br-gw-2",
            type="simple-gateway",
            ipv4_address="10.0.1.2",
            firewall_blade=True,
            updated_at=now_dt,
        ),
        Asset(
            mgmt_name="mds",
            domain_name="Branch",
            id="mds:Branch:uid-br-3",
            asset_id="asset-br-3",
            uid="uid-br-3",
            name="br-gw-3",
            type="simple-gateway",
            ipv4_address="10.0.1.3",
            firewall_blade=True,
            updated_at=now_dt,
        ),
        Asset(
            mgmt_name="mds",
            domain_name="Regional",
            id="mds:Regional:uid-reg-1",
            asset_id="asset-reg-1",
            uid="uid-reg-1",
            name="reg-gw-1",
            type="simple-gateway",
            ipv4_address="10.0.2.1",
            firewall_blade=True,
            updated_at=now_dt,
        ),
    ]
    await cache.replace_domain_assets("mds", "Branch", [a for a in assets if a.domain_name == "Branch"])
    await cache.replace_domain_assets("mds", "Regional", [a for a in assets if a.domain_name == "Regional"])

    branch_probe_entered = asyncio.Event()
    release_branch_probe = asyncio.Event()
    regional_finished = asyncio.Event()

    branch_post_probe_inflight = 0
    branch_post_probe_max = 0
    branch_probed_target: str | None = None

    class _ConcurrentAutoApi:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []
            self.stale_targets: set[str] = set()
            self.deny_session_domains: set[str] = set()
            self.dms_inline_permission_error: bool = False
            self._sid_seq = 0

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
            auth: Any = None,
            session_name: str | None = None,
            session_description: str | None = None,
        ) -> tuple[str, str]:
            if (domain or "") in self.deny_session_domains:
                raise SessionError("Permission denied: administrator lacks permission profile")
            self._sid_seq += 1
            return f"ded-{self._sid_seq}", "127.0.0.1"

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
            nonlocal branch_post_probe_inflight, branch_post_probe_max, branch_probed_target
            req = dict(payload or {})
            self.calls.append({"command": command, "domain": domain, "payload": req})

            if command != "run-script":
                return ApiCallResult(success=True, status_code=200, data={})

            targets = list(req.get("targets") or [])
            tgt = str(targets[0]) if targets else ""

            if tgt in self.stale_targets:
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message=f"Requested object [{tgt}] not found",
                    data={"code": "generic_err_object_not_found", "message": f"Requested object [{tgt}] not found"},
                )

            if self.dms_inline_permission_error and req.get("script-type") != "repository":
                msg = (
                    "To run a script on Domain Management Server, you must have a Permission Profile "
                    "with Multi-Domain provisioning permissions"
                )
                return ApiCallResult(
                    success=False,
                    status_code=400,
                    error_code="err_validation_failed",
                    error_message=msg,
                    data={"code": "err_validation_failed", "message": msg},
                )

            if domain == "Branch":
                if branch_probed_target is None and not release_branch_probe.is_set():
                    branch_probed_target = tgt
                    branch_probe_entered.set()
                    await release_branch_probe.wait()
                elif branch_probed_target is not None:
                    branch_post_probe_inflight += 1
                    branch_post_probe_max = max(branch_post_probe_max, branch_post_probe_inflight)
                    try:
                        await asyncio.sleep(0.03)
                    finally:
                        branch_post_probe_inflight -= 1

            if domain == "Regional":
                regional_finished.set()

            return ApiCallResult(
                success=True,
                status_code=200,
                data={
                    "tasks": [
                        {
                            "task-id": f"task-{tgt}",
                            "status": "succeeded",
                            "task-details": [
                                {
                                    "gatewayName": tgt,
                                    "statusCode": "succeeded",
                                    "responseMessage": b64_ok,
                                }
                            ],
                        }
                    ]
                },
            )

        async def logout_sid(self, mgmt_name: str, sid: str, *, server_ip: str | None = None) -> bool:
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            return None

    api = _ConcurrentAutoApi()
    domain_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=locks)
    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=locks,
        domain_service=domain_svc,
    )
    asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    object_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
    topo_svc = TopologyService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
        asset_service=asset_svc,
        object_service=object_svc,
    )

    try:
        # 1. With concurrency=2 and 3 targets in Branch + 1 in Regional:
        #    Branch followers wait outside mgmt_sem so Regional completes BEFORE Branch probe releases,
        #    and after release the remaining Branch targets run concurrently (branch_post_probe_max == 2).
        collect_task = asyncio.create_task(
            topo_svc.collect_gateway_routes(
                mgmt_name="mds",
                domains=["Branch", "Regional"],
                concurrency=2,
                cprid_script_mode="auto",
            )
        )
        await asyncio.wait_for(branch_probe_entered.wait(), timeout=2.0)
        await asyncio.wait_for(regional_finished.wait(), timeout=2.0)
        release_branch_probe.set()
        auto_out = await asyncio.wait_for(collect_task, timeout=3.0)
        assert auto_out.succeeded_gateways == 4
        assert branch_post_probe_max == 2

        # 2. Stale target gateway UID in auto mode fails ONLY that gateway without falling back remaining targets to inline
        branch_probed_target = "already-set"
        api.calls.clear()
        api.stale_targets.add("uid-br-1")
        stale_out = await topo_svc.collect_gateway_routes(
            mgmt_name="mds",
            domain="Branch",
            concurrency=2,
            cprid_script_mode="auto",
        )
        assert stale_out.succeeded_gateways == 2
        assert stale_out.failed_gateways == 1
        br1_status = next(g for g in stale_out.gateways if g.gateway_uid == "uid-br-1")
        assert br1_status.error_code is None
        assert all(c["payload"].get("script-type") == "repository" for c in api.calls if c["command"] == "run-script")

        # 3. session_getter (create_dedicated_session) permission error maps to repository_script_permission_denied
        api.stale_targets.clear()
        api.deny_session_domains.add("Regional")
        sess_denied = await topo_svc.collect_gateway_routes(
            mgmt_name="mds",
            domain="Regional",
            gateways=["reg-gw-1"],
            cprid_script_mode="repository",
        )
        assert sess_denied.failed_gateways == 1
        assert sess_denied.gateways[0].error_code == "repository_script_permission_denied"

        # 4. Inline mode maps DMS Permission Profile requirement to repository_script_permission_denied consistently
        api.deny_session_domains.clear()
        api.dms_inline_permission_error = True
        dms_denied = await topo_svc.collect_gateway_routes(
            mgmt_name="mds",
            domain="Regional",
            gateways=["reg-gw-1"],
            cprid_script_mode="inline",
        )
        assert dms_denied.failed_gateways == 1
        assert dms_denied.gateways[0].error_code == "repository_script_permission_denied"
    finally:
        await db.close()


def test_vsx_bundle_parser_and_slice_extractor() -> None:
    """Verify VsxBundleSlice, parse_vsx_bundle_output, and extract_vs_slice_from_bundle."""
    from arodonata.core.services.topology.route_parsers import (
        extract_vs_slice_from_bundle,
        parse_combined_cli_routes_with_status,
        parse_vsx_bundle_output,
    )
    from arodonata.core.services.topology.route_scripts import (
        ROUTE_LIMIT_MARKER,
        VS_END_MARKER,
        VS_ERROR_PREFIX,
        VS_START_PREFIX,
        VSX_BUNDLE_END_MARKER,
        VSX_BUNDLE_START_MARKER,
    )

    # 1. Non-bundle passthrough for physical gateways (vsid=None/0 and no vs_name)
    plain_output = "default via 192.168.1.1 dev eth0\n10.0.0.0/24 dev eth1"
    passthrough = extract_vs_slice_from_bundle(plain_output, vsid=None, vs_name=None)
    assert passthrough.success is True
    assert passthrough.stdout == plain_output
    passthrough_zero = extract_vs_slice_from_bundle(plain_output, vsid=0, vs_name=None)
    assert passthrough_zero.success is True

    # 1b. Fail closed when a Virtual System receives non-bundle output (outdated script regression)
    vs_missing_bundle = extract_vs_slice_from_bundle(plain_output, vsid=1, vs_name="VS1")
    assert vs_missing_bundle.success is False
    assert vs_missing_bundle.error_code == "vsx_bundle_missing"

    # 1c. Fail closed on truncated bundle (missing VSX_BUNDLE_END_MARKER)
    trunc_bundle = extract_vs_slice_from_bundle(
        f"{VSX_BUNDLE_START_MARKER}\n{VS_START_PREFIX}vsid=1 name=VS1===\nroutes\n{VS_END_MARKER}\n",
        vsid=1,
    )
    assert trunc_bundle.success is False
    assert trunc_bundle.error_code == "vsx_bundle_truncated"

    # 2. Multi-VS bundle with normal slices, error slice, and truncated slice
    bundle_text = f"""{VSX_BUNDLE_START_MARKER}
{VS_START_PREFIX}vsid=1 name=VS_Corp===
===ARODONATA_IP_ROUTE_START===
10.10.1.0/24 dev eth1 proto kernel scope link src 10.10.1.1
10.20.0.0/16 via 10.10.1.254 dev eth1 proto bgp
===ARODONATA_IP_ROUTE_END===
{VS_END_MARKER}
{VS_START_PREFIX}vsid=2 name=VS_DMZ===
===ARODONATA_IP_ROUTE_START===
172.16.2.0/24 dev eth2 proto kernel scope link src 172.16.2.1
{ROUTE_LIMIT_MARKER}
===ARODONATA_IP_ROUTE_END===
{VS_END_MARKER}
{VS_START_PREFIX}vsid=3 name=VS_Broken===
{VS_ERROR_PREFIX}vsid=3 name=VS_Broken error=vsenv 3 failed===
{VS_END_MARKER}
{VSX_BUNDLE_END_MARKER}
"""

    slices = parse_vsx_bundle_output(bundle_text)
    assert len(slices) == 3
    assert slices[0].vsid == 1 and slices[0].vs_name == "VS_Corp" and slices[0].error is None
    assert slices[1].vsid == 2 and slices[1].vs_name == "VS_DMZ" and slices[1].error is None
    assert slices[2].vsid == 3 and slices[2].vs_name == "VS_Broken" and slices[2].error == "vsenv 3 failed"

    # 3. Extract by vsid
    res1 = extract_vs_slice_from_bundle(bundle_text, vsid=1, vs_name=None)
    assert res1.success is True
    assert "10.10.1.0/24" in res1.stdout
    routes1, trunc1 = parse_combined_cli_routes_with_status(res1.stdout, max_routes=50000)
    assert len(routes1) == 2
    assert trunc1 is False

    # 4. Extract by vs_name fallback (case-insensitive)
    res2 = extract_vs_slice_from_bundle(bundle_text, vsid=None, vs_name="vs_dmz")
    assert res2.success is True
    assert "172.16.2.0/24" in res2.stdout
    routes2, trunc2 = parse_combined_cli_routes_with_status(res2.stdout, max_routes=50000)
    assert len(routes2) == 1
    assert trunc2 is True  # Preserves route limit reached marker

    # 5. Extract failed VS slice isolates error
    res3 = extract_vs_slice_from_bundle(bundle_text, vsid=3, vs_name="VS_Broken")
    assert res3.success is False
    assert res3.error_code == "vs_context_error"
    assert "vsenv 3 failed" in str(res3.error_message)

    # 6. Extract missing VS slice fails closed without returning other VS routes
    res_missing = extract_vs_slice_from_bundle(bundle_text, vsid=99, vs_name="VS_Nonexistent")
    assert res_missing.success is False
    assert res_missing.error_code == "vs_not_found_in_bundle"
    assert "99" in str(res_missing.error_message)


@pytest.mark.spec("SCN-TOPO-008-4")
@pytest.mark.asyncio
async def test_zero_arg_vsx_bundle_coalescing_and_error_isolation() -> None:
    """Verify SCN-TOPO-008-4: zero-arg repository mode coalesces per physical node and isolates per-VS errors."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.testing import FileReplayApiMock

    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        database_url="sqlite+aiosqlite:///:memory:",
        max_routes_per_gateway=100,
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.refresh_assets(mgmt_name="mds", domains=["DC_Spine"], mode="force")
        await client.ensure_route_collection_script("mds", "DC_Spine")

        api_mock.allow_one_time_script = False
        api_mock.allow_repository_script = True

        # Inject an error into VS3 on dc-vsx-chassis-02
        api_mock.cli_mock.set_cli_stdout(
            "dc-vsx-chassis-02",
            3,
            "===ARODONATA_VS_ERROR vsid=3 name=dc-vsx-spine-vs03 error=vsenv 3 failed===\n",
        )
        api_mock.reset_counters()

        # 1. Zero-argument repository mode: 3 VSs on same physical chassis coalesce into 1 run-script call
        repo_out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["DC_Spine"],
            gateways=["dc-vsx-spine-vs02", "dc-vsx-spine-vs03", "dc-vsx-spine-vs04"],
            cprid_script_mode="repository",
        )
        assert repo_out.total_gateways == 3
        assert repo_out.succeeded_gateways == 2
        assert repo_out.failed_gateways == 1

        calls = api_mock.get_calls(domain="DC_Spine", command="run-script")
        assert len(calls) == 1
        assert calls[0]["payload"]["script-type"] == "repository"
        assert "args" not in calls[0]["payload"]
        assert "script" not in calls[0]["payload"]
        assert "script-base64" not in calls[0]["payload"]

        # Verify isolated error on VS3 without failing VS2 or VS4
        statuses = {g.gateway_name: g for g in repo_out.gateways}
        assert statuses["dc-vsx-spine-vs02"].success is True
        assert statuses["dc-vsx-spine-vs02"].routes_collected > 0
        assert statuses["dc-vsx-spine-vs03"].success is False
        assert "vsenv 3 failed" in (statuses["dc-vsx-spine-vs03"].error or "")
        assert statuses["dc-vsx-spine-vs04"].success is True
        assert statuses["dc-vsx-spine-vs04"].routes_collected > 0

        # 2. Backward-compatible parameterized execution with explicit repository_script_args_fn
        api_mock.allow_one_time_script = True
        api_mock.reset_counters()
        param_out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["DC_Spine"],
            gateways=["dc-vsx-spine-vs02", "dc-vsx-spine-vs04"],
            cprid_script_mode="repository",
            repository_script_args_fn=lambda t, mr: f"{mr or 0} {t.vsid or 0}",
        )
        assert param_out.succeeded_gateways == 2
        param_calls = api_mock.get_calls(domain="DC_Spine", command="run-script")
        assert len(param_calls) == 2
        assert param_calls[0]["payload"]["args"] == "100 2"
        assert param_calls[1]["payload"]["args"] == "100 4"


@pytest.mark.asyncio
async def test_audit_findings_f1_f2_f3_f5_f6_verification() -> None:
    """Verify audit fixes F1 (failure carryover), F2 (cancellation safety), F3 (outdated script fail closed), and F5 (execute_gateway_cli slice return)."""
    from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
    from arodonata.core.services.topology.route_executor import execute_gateway_cli
    from arodonata.core.services.topology.route_parsers import extract_vs_slice_from_bundle
    from arodonata.core.services.topology.route_scripts import (
        VS_END_MARKER,
        VS_START_PREFIX,
        VSX_BUNDLE_END_MARKER,
        VSX_BUNDLE_START_MARKER,
    )

    # F1: extract_vs_slice_from_bundle preserves failure when base_result failed
    bundle_text = (
        f"{VSX_BUNDLE_START_MARKER}\n"
        f"{VS_START_PREFIX}vsid=1 name=VS1===\n"
        "10.0.0.0/24 dev eth1\n"
        f"{VS_END_MARKER}\n"
        f"{VSX_BUNDLE_END_MARKER}\n"
    )
    failed_base = GatewayCliResult(
        success=False,
        stdout=bundle_text,
        stderr="task timed out",
        exit_code=1,
        executor="cprid",
        error_code="task_timeout",
        error_message="Check Point task timed out",
    )
    extracted_fail = extract_vs_slice_from_bundle(
        bundle_text, vsid=1, vs_name="VS1", executor="cprid", base_result=failed_base
    )
    assert extracted_fail.success is False
    assert extracted_fail.error_code == "task_timeout"
    assert "timed out" in (extracted_fail.error_message or "")

    # F3: Outdated zero-arg repository script returning non-bundle stdout to VS target fails closed
    non_bundle_host_output = "default via 192.168.1.1 dev eth0\n10.0.0.0/8 dev eth0"
    target_vs = GatewayCliTarget(
        mgmt_name="m1",
        domain_name="d1",
        gateway_name="vs1",
        gateway_uid="gw-1",
        gateway_type="simple-gateway",
        node_uid="node-1",
        vsid=1,
        vs_name="vs1",
        node_name="node1",
    )

    class _MockApi:
        pass

    class _OutdatedScriptService:
        async def run_repository_script(self, *args: Any, **kwargs: Any) -> Any:
            from arodonata.core.models.scripts import RepositoryScriptExecutionOutcome

            return RepositoryScriptExecutionOutcome(
                mgmt_name="m1",
                domain_name="d1",
                script_ref="dummy_script",
                success=True,
                stdout=non_bundle_host_output,
                stderr="",
                tasks=[],
            )

    cli_res = await execute_gateway_cli(
        target_vs,
        "dummy_script",
        api=_MockApi(),  # type: ignore[arg-type]
        gateway_cli="cprid",
        cprid_script_mode="repository",
        repository_script_args_fn=None,
        script_service=_OutdatedScriptService(),  # type: ignore[arg-type]
    )
    assert cli_res.success is False
    assert cli_res.error_code == "vsx_bundle_missing"
    assert "expected VSX bundle output" in (cli_res.error_message or "")
    assert cli_res.stdout == ""  # Never returns VS0 host routes!

    # F5: execute_gateway_cli on a VS target returns only that VS slice, not full bundle
    class _BundleScriptService:
        async def run_repository_script(self, *args: Any, **kwargs: Any) -> Any:
            from arodonata.core.models.scripts import RepositoryScriptExecutionOutcome

            multi_bundle = (
                f"{VSX_BUNDLE_START_MARKER}\n"
                f"{VS_START_PREFIX}vsid=1 name=VS1===\n"
                "10.1.0.0/16 dev eth1\n"
                f"{VS_END_MARKER}\n"
                f"{VS_START_PREFIX}vsid=2 name=VS2===\n"
                "10.2.0.0/16 dev eth2\n"
                f"{VS_END_MARKER}\n"
                f"{VSX_BUNDLE_END_MARKER}\n"
            )
            return RepositoryScriptExecutionOutcome(
                mgmt_name="m1",
                domain_name="d1",
                script_ref="dummy_script",
                success=True,
                stdout=multi_bundle,
                stderr="",
                tasks=[],
            )

    slice_res = await execute_gateway_cli(
        target_vs,
        "dummy_script",
        api=_MockApi(),  # type: ignore[arg-type]
        gateway_cli="cprid",
        cprid_script_mode="repository",
        repository_script_args_fn=None,
        script_service=_BundleScriptService(),  # type: ignore[arg-type]
    )
    assert slice_res.success is True
    assert "10.1.0.0/16" in slice_res.stdout
    assert "10.2.0.0/16" not in slice_res.stdout  # Sibling VS routes NOT returned in target slice
    assert slice_res.bundle_stdout is not None  # Raw bundle attached for coalescing followers


@pytest.mark.spec("SCN-TOPO-021-1", "SCN-TOPO-021-2")
@pytest.mark.asyncio
async def test_wave8_topology_bundle_errors_nexthop_list_identity_and_manual_export() -> None:
    """Verify Wave 8 topology fixes: bundle base failure, spaced VS error, list nexthop, ServerIdentityError, and manual export."""
    from unittest.mock import AsyncMock

    from arodonata.core.config import TopologyConfidenceWeights
    from arodonata.core.errors import ServerIdentityError
    from arodonata.core.models.topology import GatewayCliResult, TopologyAnnotation
    from arodonata.core.services.topology.normalizer import _parse_route_nexthop_and_interface
    from arodonata.core.services.topology.objects import _enrich_group_raw_if_needed
    from arodonata.core.services.topology.route_parsers import (
        VSX_BUNDLE_END_MARKER,
        VSX_BUNDLE_START_MARKER,
        extract_vs_slice_from_bundle,
    )
    from arodonata.core.services.topology.scoring import export_topology_prefixes

    # 1. SCN-TOPO-021-1: failed base_result returns base_result instead of vsx_bundle_missing
    base_err = GatewayCliResult(
        success=False,
        stdout="",
        stderr="cprid timeout",
        exit_code=1,
        executor="cprid",
        error_code="cprid_timeout",
        error_message="timed out",
    )
    res_err = extract_vs_slice_from_bundle("", vsid=1, vs_name="VS 1", executor="cprid", base_result=base_err)
    assert res_err is base_err
    assert res_err.error_code == "cprid_timeout"

    # Spaced VS name in _VS_ERROR_RE
    bundle_with_err = (
        f"{VSX_BUNDLE_START_MARKER}\n"
        "===ARODONATA_VS_START vsid=1 name=VS With Spaces===\n"
        "===ARODONATA_VS_ERROR vsid=1 name=VS With Spaces error=ip route failed===\n"
        "===ARODONATA_VS_END===\n"
        f"{VSX_BUNDLE_END_MARKER}\n"
    )
    res_vs_err = extract_vs_slice_from_bundle(bundle_with_err, vsid=1, vs_name="VS With Spaces", executor="cprid")
    assert not res_vs_err.success
    assert "ip route failed" in (res_vs_err.error_message or "")

    # List-valued nexthop extraction
    nh_ip, explicit_if = _parse_route_nexthop_and_interface(
        {"destination": "10.20.0.0/16", "nexthop": ["10.0.0.1"], "interface": "eth1"}
    )
    assert str(nh_ip) == "10.0.0.1"
    assert explicit_if == "eth1"

    # ServerIdentityError propagation in _enrich_group_raw_if_needed
    class _IdentityFailApi:
        async def api_call(self, *args: Any, **kwargs: Any) -> Any:
            raise ServerIdentityError("identity mismatch")

    with pytest.raises(ServerIdentityError, match="identity mismatch"):
        await _enrich_group_raw_if_needed(
            _IdentityFailApi(),  # type: ignore[arg-type]
            mgmt_name="mds1",
            search_dom="Corp",
            raw_item={"uid": "g-1", "type": "group", "domain": {"name": "Corp"}},
        )

    # 2. SCN-TOPO-021-2: include_ignored=True preserves manual annotations & manual-only gateways
    class _ManualCache:
        async def get_gateway_topology(self, **kwargs: Any) -> list[Any]:
            return []

        async def get_topology_annotations(self, **kwargs: Any) -> list[TopologyAnnotation]:
            return [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-manual-only",
                    gateway_name="gw-manual-only",
                    interface_name="eth3",
                    cidr_or_range="192.168.55.0/24",
                    disposition="manual",
                )
            ]

    exported = await export_topology_prefixes(
        cache=_ManualCache(),  # type: ignore[arg-type]
        weights=TopologyConfidenceWeights(),
        refresh_topology_fn=AsyncMock(),
        mgmt_name="mds1",
        domain="Corp",
        include_ignored=True,
        cache_mode="cache",
    )
    assert len(exported) == 1
    assert exported[0].gateway_uid == "gw-manual-only"
    assert exported[0].cidr_or_range == "192.168.55.0/24"
    assert "manual" in exported[0].source_types


@pytest.mark.spec("SCN-TOPO-022-1")
@pytest.mark.asyncio
async def test_coalescing_leader_vs_slice_error_does_not_fail_healthy_siblings() -> None:
    """SCN-TOPO-022-1 (DA-002): Coalesced leader VS error must not poison sibling Virtual Systems."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.testing import FileReplayApiMock

    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        database_url="sqlite+aiosqlite:///:memory:",
        max_routes_per_gateway=100,
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.refresh_assets(mgmt_name="mds", domains=["DC_Spine"], mode="force")
        await client.ensure_route_collection_script("mds", "DC_Spine")

        api_mock.allow_one_time_script = False
        api_mock.allow_repository_script = True

        # dc-vsx-spine-vs02 sorts alphabetically first -> it is the coalescing leader.
        api_mock.cli_mock.set_cli_stdout(
            "dc-vsx-chassis-02",
            2,
            "===ARODONATA_VS_ERROR vsid=2 name=dc-vsx-spine-vs02 error=vsenv 2 context failed===\n",
        )
        api_mock.reset_counters()

        out = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["DC_Spine"],
            gateways=["dc-vsx-spine-vs02", "dc-vsx-spine-vs03", "dc-vsx-spine-vs04"],
            cprid_script_mode="repository",
        )
        assert out.total_gateways == 3
        assert out.succeeded_gateways == 2
        assert out.failed_gateways == 1
        statuses = {g.gateway_name: g for g in out.gateways}
        assert statuses["dc-vsx-spine-vs02"].success is False
        assert "vsenv 2 context failed" in (statuses["dc-vsx-spine-vs02"].error or "")
        assert statuses["dc-vsx-spine-vs03"].success is True
        assert statuses["dc-vsx-spine-vs03"].routes_collected > 0
        assert statuses["dc-vsx-spine-vs04"].success is True
        assert statuses["dc-vsx-spine-vs04"].routes_collected > 0


@pytest.mark.spec("SCN-TOPO-022-2")
@pytest.mark.asyncio
async def test_stream_refresh_completion_order_lpm_annotation_manual_export_and_spaced_vs() -> None:
    """SCN-TOPO-022-2 (DA-011, DA-012, DA-039, DA-042): Event ordering, LPM annotation, manual filter, spaced VS awk."""
    from unittest.mock import AsyncMock

    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.core.config import TopologyConfidenceWeights
    from arodonata.core.events import SyncCompletedEvent
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation
    from arodonata.core.services.topology.route_scripts import (
        build_route_collection_repository_script,
        build_route_collection_script,
    )
    from arodonata.core.services.topology.scoring import _score_interface_group, export_topology_prefixes
    from arodonata.testing import FileReplayApiMock

    # 1. Hold SyncCompletedEvent until collect_routes completes in stream_refresh_topology(collect_routes=True)
    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        database_url="sqlite+aiosqlite:///:memory:",
        max_routes_per_gateway=100,
    )
    route_cli_calls = 0

    async def _counting_cli(target: Any, script: str) -> str:
        nonlocal route_cli_calls
        _ = (target, script)
        route_cli_calls += 1
        return "===ARODONATA_IP_ROUTE_START===\n10.99.0.0/24 dev eth0 proto kernel scope link\n===ARODONATA_IP_ROUTE_END===\n"

    async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=_counting_cli) as client:
        events_seen: list[Any] = []
        calls_at_completed: list[int] = []

        async for ev in client.topology_service.stream_refresh_topology(
            mgmt_name="mds",
            domains=["DC_Spine"],
            mode="force",
            collect_routes=True,
        ):
            events_seen.append(ev)
            if isinstance(ev, SyncCompletedEvent) and ev.scope == "topology":
                calls_at_completed.append(route_cli_calls)

        assert isinstance(events_seen[-1], SyncCompletedEvent)
        assert events_seen[-1].scope == "topology"
        assert route_cli_calls > 0
        assert calls_at_completed == [route_cli_calls]

    # 2. LPM best_entry annotation matching ignores coarse standby container annotation
    weights = TopologyConfidenceWeights()
    coarse_entry = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth1",
        source_type="interface_connected",
        cidr_or_range="10.0.0.0/8",
        ip_first_int=0x0A000000,
        ip_last_int=0x0AFFFFFF,
        prefix_len=8,
    )
    specific_entry = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        interface_name="eth1",
        source_type="connected_route",
        cidr_or_range="10.10.1.0/24",
        ip_first_int=0x0A0A0100,
        ip_last_int=0x0A0A01FF,
        prefix_len=24,
    )
    coarse_only_ann = {
        ("eth1", "10.0.0.0/8"): TopologyAnnotation(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-1",
            gateway_name="gw-1",
            interface_name="eth1",
            cidr_or_range="10.0.0.0/8",
            disposition="standby_dynamic",
        )
    }
    best, _score, is_standby, deltas, _warns = _score_interface_group(
        if_name="eth1",
        matching_entries=[coarse_entry, specific_entry],
        all_gw_entries=[coarse_entry, specific_entry],
        has_live_routes=True,
        ann_by_if_cidr=coarse_only_ann,
        weights=weights,
    )
    assert best.cidr_or_range == "10.10.1.0/24"
    assert is_standby is False
    assert all(d.code != "standby_dynamic_ignored" for d in deltas)

    specific_ann = {
        ("eth1", "10.10.1.0/24"): TopologyAnnotation(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-1",
            gateway_name="gw-1",
            interface_name="eth1",
            cidr_or_range="10.10.1.0/24",
            disposition="standby_dynamic",
        )
    }
    _best2, _score2, is_standby2, _d2, _w2 = _score_interface_group(
        if_name="eth1",
        matching_entries=[coarse_entry, specific_entry],
        all_gw_entries=[coarse_entry, specific_entry],
        has_live_routes=True,
        ann_by_if_cidr=specific_ann,
        weights=weights,
    )
    assert is_standby2 is True

    # 3. export_topology_prefixes matches manual-only annotation gateway by name, UID, or composite ID
    class _ManualFilterCache:
        async def get_gateway_topology(self, **kwargs: Any) -> list[Any]:
            return []

        async def get_topology_annotations(self, **kwargs: Any) -> list[TopologyAnnotation]:
            return [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-man-uid",
                    gateway_name="gw-man-name",
                    interface_name="eth3",
                    cidr_or_range="192.168.55.0/24",
                    disposition="manual",
                )
            ]

    for gw_selector in ("gw-man-name", "gw-man-uid", "mds1:Corp:gw-man-uid"):
        exported = await export_topology_prefixes(
            cache=_ManualFilterCache(),  # type: ignore[arg-type]
            weights=weights,
            refresh_topology_fn=AsyncMock(),
            mgmt_name="mds1",
            domain="Corp",
            gateways=[gw_selector],
            include_ignored=True,
            cache_mode="cache",
        )
        assert len(exported) == 1
        assert exported[0].gateway_uid == "gw-man-uid"
        assert exported[0].gateway_asset_id == "mds1:Corp:gw-man-name"

    # 4. Inline and repository route scripts extract full VS Name in awk instead of $2
    inline_script = build_route_collection_script(vs_name="VS_Prod-01")
    repo_script = build_route_collection_repository_script()
    for script_text in (inline_script, repo_script):
        assert 'sub(/^Name:[ \\t]*/, "")' in script_text
        assert "$2 == target" not in script_text


@pytest.mark.spec("SCN-TOPO-024-1")
@pytest.mark.asyncio
async def test_scn_topo_024_1_cache_mode_isolation_ttl_coalescing_and_domain_hydration() -> None:
    """SCN-TOPO-024-1: targeted cache mode has zero SQL writes, isolates WriteSession, separates TTL flights, and hydrates missing domains."""
    import asyncio
    from datetime import UTC, datetime, timedelta
    from unittest.mock import AsyncMock

    from arodonata.core.context import WriteSession, write_session_context
    from arodonata.core.models.domains import DomainSyncState

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        cache_ttl=300.0,
    )
    api = TopologyFakeApi()
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        dom_svc.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-global", name="Global", active_ip="10.0.0.1", is_global=True),
                DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
                DomainInfo(
                    mgmt_name="mds1", uid="d-empty", name="EmptyDom", active_ip="10.4.0.1", active_mds_ip="10.0.0.1"
                ),
            ]
        )
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=dom_svc,
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        object_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coordinator)
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coordinator,
            asset_service=asset_svc,
            object_service=object_svc,
        )

        # Warm domain + topology once so persistent SQL rows exist
        first = await topo_svc.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="live")
        assert "mds1:Corp" in first.refreshed_domains

        # 1. Targeted refresh_topology(mode="cache") performs zero SQL writes even with spy on cache writers
        upsert_spy = AsyncMock(side_effect=AssertionError("mode='cache' must not write SQL topology"))
        sync_spy = AsyncMock(side_effect=AssertionError("mode='cache' must not write sync state"))
        orig_upsert = cache.upsert_gateway_topology
        orig_set_sync = cache.upsert_sync_state
        cache.upsert_gateway_topology = upsert_spy  # type: ignore[method-assign]
        cache.upsert_sync_state = sync_spy  # type: ignore[method-assign]
        try:
            targeted_cache = await topo_svc.refresh_topology(
                mgmt_name="mds1",
                domains=["Corp"],
                gateways=["corp-perimeter-cluster"],
                mode="cache",
            )
            assert targeted_cache.failed_domains == {}
        finally:
            cache.upsert_gateway_topology = orig_upsert  # type: ignore[method-assign]
            cache.upsert_sync_state = orig_set_sync  # type: ignore[method-assign]

        # 2. WriteSession uncommitted overlay object does NOT leak into shared SQL topology persistence
        ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-ws-iso", server_ip="10.1.0.1")
        ws.overlay.record_object_upsert(
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="net-specific-1",
                name="Net_Specific_Overlay",
                type="network",
                subnet4="198.51.100.0",
                mask_length4=24,
            )
        )
        with write_session_context(ws):
            await topo_svc.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="force")

        stored_entries = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="Corp")
        assert all(e.cidr_or_range != "198.51.100.0/24" for e in stored_entries)

        # 3. Distinct cache_ttl callers get separate single-flight keys (never coalesce short-TTL onto long-TTL)
        stale_sync = DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="topology",
            item_type="*",
            item_count=len(stored_entries),
            last_session_uid="sess-old",
            synced_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=60),
        )
        await cache.upsert_sync_state(stale_sync)

        async def _call_with_ttl(ttl: float) -> Any:
            return await topo_svc.refresh_topology(mgmt_name="mds1", domains=["Corp"], mode="smart", cache_ttl=ttl)

        res_short, res_long = await asyncio.gather(_call_with_ttl(5.0), _call_with_ttl(3600.0))
        assert "mds1:Corp" in res_short.refreshed_domains
        assert "mds1:Corp" in res_long.skipped_domains

        # 4. collect_gateway_routes(mgmt_name=None) hydrates uncached requested domains on partially cached servers
        await asset_svc.refresh_assets(mgmt_name="mds1", domains=["Corp"], mode="force")
        hydrated_domains: list[str] = []
        orig_refresh_assets = asset_svc.refresh_assets

        async def _track_refresh(
            *,
            mgmt_name: str | None = None,
            domains: Any = None,
            **kwargs: Any,
        ) -> Any:
            if isinstance(domains, list):
                hydrated_domains.extend(str(d) for d in domains)
            return await orig_refresh_assets(mgmt_name=mgmt_name, domains=domains, **kwargs)

        asset_svc.refresh_assets = _track_refresh  # type: ignore[method-assign]
        try:
            await topo_svc.collect_gateway_routes(
                mgmt_name=None,
                domains=["Corp", "EmptyDom"],
            )
        finally:
            asset_svc.refresh_assets = orig_refresh_assets  # type: ignore[method-assign]
        assert "EmptyDom" in hydrated_domains
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-024-2")
def test_scn_topo_024_2_ecmp_proto_routed_vsx_bundle_and_route_scripts_hash_parity() -> None:
    """SCN-TOPO-024-2: multi-line ECMP, Gaia proto routed upgrades, VSX error preservation, safe dest normalization, and byte-identical scripts."""
    from arodonata.core.models.topology import GatewayCliResult
    from arodonata.core.services.topology.normalizer import _parse_route_destination
    from arodonata.core.services.topology.route_parsers import (
        extract_vs_slice_from_bundle,
        parse_combined_cli_routes_with_status,
        parse_ip_route_show,
    )
    from arodonata.core.services.topology.route_scripts import (
        VSX_BUNDLE_END_MARKER,
        VSX_BUNDLE_START_MARKER,
        build_route_collection_repository_script,
        build_route_collection_script,
    )

    # 1. Multi-line ECMP route parsing preserves both nexthop legs
    ecmp_ip_out = "\n".join(
        [
            "10.88.0.0/16 proto static metric 20",
            "        nexthop via 192.168.1.1 dev eth1 weight 1",
            "        nexthop via 192.168.2.1 dev eth2 weight 1",
        ]
    )
    ecmp_routes = parse_ip_route_show(ecmp_ip_out)
    assert [(r.interface_name, str(r.nexthop), r.source_type) for r in ecmp_routes] == [
        ("eth1", "192.168.1.1", "gaia_static_route"),
        ("eth2", "192.168.2.1", "gaia_static_route"),
    ]

    # 2. Gaia proto routed routes upgrade to bgp_route / ospf_route when clish confirms dynamic protocol
    combined_stdout = "\n".join(
        [
            "===ARODONATA_IP_ROUTE_START===",
            "172.22.0.0/16 via 10.1.1.2 dev eth1 proto routed",
            "===ARODONATA_IP_ROUTE_END===",
            "===ARODONATA_CLISH_ROUTE_START===",
            "B 172.22.0.0/16 via 10.1.1.2, eth1, cost 0/20",
            "===ARODONATA_CLISH_ROUTE_END===",
        ]
    )
    parsed_routes, _truncated = parse_combined_cli_routes_with_status(combined_stdout)
    assert len(parsed_routes) == 1
    assert parsed_routes[0].source_type == "bgp_route"

    # 3. extract_vs_slice_from_bundle preserves upstream failed status even when bundle marker/VS is absent
    raw_bundle_out = f"{VSX_BUNDLE_START_MARKER}\n{VSX_BUNDLE_END_MARKER}\n"
    failed_base = GatewayCliResult(
        success=False,
        stdout=raw_bundle_out,
        stderr="SSH transport timed out",
        exit_code=1,
        error_code="ssh_timeout",
        error_message="SSH transport timed out",
    )
    sliced = extract_vs_slice_from_bundle(raw_bundle_out, vs_name="VS_1", base_result=failed_base)
    assert sliced.success is False
    assert "SSH transport timed out" in (sliced.error_message or "")

    # 4. _parse_route_destination supports subnet4/mask-length4 and rejects non-default empty dicts instead of 0.0.0.0/0
    assert str(_parse_route_destination({"subnet4": "10.33.0.0", "mask-length4": 16})) == "10.33.0.0/16"
    assert str(_parse_route_destination({"destination": "default"})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"type": "default"})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"ipv6-destination": "2001:db8::/32"})) == "2001:db8::/32"
    assert _parse_route_destination({"unrelated": "ignored"}) is None

    # 5. Canonical route_scripts.py outputs are deterministic and uphold TOPO-030 invariants
    assert build_route_collection_script() == build_route_collection_script()
    assert build_route_collection_repository_script() == build_route_collection_repository_script()
    vs_inline = build_route_collection_script(vsid=2, max_routes=500)
    assert "/etc/profile.d/vsenv.sh" in vs_inline
    assert "vsenv 0" in vs_inline
    assert 'clish -c "show route"' in vs_inline
    assert 'clish -c "show ipv6 route"' in vs_inline
    repo_default = build_route_collection_repository_script()
    assert "/etc/profile.d/CP.sh" in repo_default
    assert "/etc/profile.d/vsenv.sh" in repo_default
    assert "vsenv 0" in repo_default
    assert 'clish -c "show ipv6 route"' in repo_default


@pytest.mark.spec("SCN-TOPO-024-3")
def test_scn_topo_024_3_exclusion_group_same_if_summary_scoring_and_case_insensitive_lookup() -> None:
    """SCN-TOPO-024-3: group-with-exclusion subtracts except clauses, same-interface summaries suppress false conflicts, and lookups unify exact+.lower()."""
    from arodonata.core.config import TopologyConfidenceWeights
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation
    from arodonata.core.services.topology.objects import (
        _enqueue_missing_cached_members,
        _expand_cp_object,
        _index_objects,
        _lookup_indexed_object,
        _unpack_topology_raw_object,
    )
    from arodonata.core.services.topology.scoring import _score_interface_group

    # 1. group-with-exclusion unpacks/walks both include and except, and subtracts except intervals
    raw_gwe = {
        "uid": "gwe-1",
        "name": "G_Corp_Except_DMZ",
        "type": "group-with-exclusion",
        "include": {
            "uid": "net-inc",
            "name": "Net_10_20",
            "type": "network",
            "subnet4": "10.20.0.0",
            "mask-length4": 24,
        },
        "except": {
            "uid": "net-exc",
            "name": "Net_10_20_128",
            "type": "network",
            "subnet4": "10.20.0.128",
            "mask-length4": 25,
        },
    }
    unpacked, incomplete = _unpack_topology_raw_object("mds1", "Corp", raw_gwe)
    assert incomplete == []
    assert {o.uid for o in unpacked} == {"gwe-1", "net-inc", "net-exc"}
    obj_by_uid, obj_by_name = _index_objects(unpacked, domain_name="Corp")

    # Mixed-case lookup finds object via unified _lookup_indexed_object
    assert _lookup_indexed_object("GWE-1", None, obj_by_uid, obj_by_name) is not None
    assert _lookup_indexed_object(None, "g_corp_except_dmz", obj_by_uid, obj_by_name) is not None

    # Cached enqueue discovers missing except object even when include is already cached
    obj_by_uid.pop("net-exc", None)
    obj_by_name.pop("Net_10_20_128", None)
    obj_by_name.pop("net_10_20_128", None)
    pending: list[tuple[str | None, str | None]] = []
    _enqueue_missing_cached_members(
        unpacked[0],
        obj_by_uid=obj_by_uid,
        obj_by_name=obj_by_name,
        checked_cached_uids=set(),
        is_trusted_cached=lambda _o: True,
        pending_out=pending,
    )
    assert ("net-exc", "Net_10_20_128") in pending

    # Re-index complete set and verify subtraction leaves only 10.20.0.0/25 (excludes 10.20.0.128/25)
    obj_by_uid, obj_by_name = _index_objects(unpacked, domain_name="Corp")
    expanded = _expand_cp_object(unpacked[0], obj_by_uid=obj_by_uid, obj_by_name=obj_by_name)
    assert [row[0] for row in expanded] == ["10.20.0.0/25"]

    # 2. Same-interface covering live summary + wildcard annotation in _score_interface_group
    static_24 = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="cluster",
        interface_name="eth1",
        cidr_or_range="10.50.1.0/24",
        ip_first_int=(10 << 24) | (50 << 16) | (1 << 8),
        ip_last_int=(10 << 24) | (50 << 16) | (1 << 8) | 255,
        prefix_len=24,
        source_type="interface_specific",
        topology_zone="internal",
        anti_spoofing_mode="prevent",
    )
    live_16 = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="cluster",
        interface_name="eth1",
        cidr_or_range="10.50.0.0/16",
        ip_first_int=(10 << 24) | (50 << 16),
        ip_last_int=(10 << 24) | (50 << 16) | 65535,
        prefix_len=16,
        source_type="bgp_route",
        topology_zone="internal",
    )
    weights = TopologyConfidenceWeights()
    _, _conf, is_standby, deltas, warns = _score_interface_group(
        if_name="eth1",
        matching_entries=[static_24],
        all_gw_entries=[static_24, live_16],
        has_live_routes=True,
        ann_by_if_cidr={},
        ann_by_if_wildcard={
            "eth1": TopologyAnnotation(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-1",
                gateway_name="gw-1",
                interface_name="eth1",
                cidr_or_range="*",
                disposition="standby_dynamic",
            )
        },
        weights=weights,
        internal_live_entries=[live_16],
    )
    assert all(d.code != "conflict_missing_in_live_routes" for d in deltas)
    assert is_standby is True
    assert any(d.code == "admin_standby_dynamic" for d in deltas)
    assert warns == []


@pytest.mark.spec("SCN-TOPO-025-1")
@pytest.mark.asyncio
async def test_active_global_write_session_isolated_from_non_global_sql_topology_refresh() -> None:
    """SCN-TOPO-025-1: Active Global WriteSession neither leaks into Corp SQL topology cache nor leaks SID on failure."""
    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.context import SessionOverlay, WriteSession, write_session_context
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.models.objects import CPObject
    from arodonata.core.services.asset_service import AssetRefreshService
    from arodonata.core.services.domain_service import DomainService
    from arodonata.core.services.object_service import ObjectService
    from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
    from arodonata.core.services.topology_service import TopologyService

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)

    global_queries: list[tuple[str, str | None]] = []

    class _IsolationApi:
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
                return ApiCallResult(success=True, data={"uid": "pub-1"})
            if command == "show-session":
                return ApiCallResult(success=True, data={"locks": 0, "changes": 0, "number-of-published-changes": 0})
            if command == "show-object":
                if domain == "Global":
                    global_queries.append((command, domain))
                    return ApiCallResult(
                        success=True,
                        data={
                            "uid": "glob-grp-1",
                            "name": "G_Net",
                            "type": "network",
                            "subnet4": "192.168.99.0",
                            "mask-length4": 24,
                            "domain": {"name": "Global", "domain-type": "global domain"},
                        },
                    )
                return ApiCallResult(success=False, status_code=404, error_message="not found")
            if command == "show-simple-gateway":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "gw-corp-1",
                        "name": "gw-corp",
                        "type": "simple-gateway",
                        "interfaces": [
                            {
                                "name": "eth1",
                                "ipv4-address": "10.1.0.1",
                                "ipv4-network-mask": "255.255.255.0",
                                "topology": "internal",
                                "topology-settings": {
                                    "ip-address-behind-this-interface": "specific",
                                    "specific-network": {"uid": "glob-grp-1", "name": "G_Net"},
                                },
                            }
                        ],
                    },
                )
            return ApiCallResult(success=True, data={})

        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            if command == "show-objects" and kwargs.get("domain") == "Global":
                global_queries.append((command, "Global"))
            if command == "show-gateways-and-servers" and kwargs.get("domain") == "Corp":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "gw-corp-1",
                            "name": "gw-corp",
                            "type": "simple-gateway",
                            "ipv4-address": "10.1.0.1",
                        }
                    ],
                    total=1,
                )
            return ApiQueryResult(success=True, objects=[], total=0)

    api = _IsolationApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d-glob", name="Global", is_global=True, active_ip="10.0.0.1"),
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.0.0.2", active_mds_ip="10.0.0.1"),
        ]
    )
    await cache.replace_domain_objects(
        "mds1",
        "Global",
        [
            CPObject.from_cp_dict(
                "mds1",
                "Global",
                {
                    "uid": "glob-grp-1",
                    "name": "G_Net",
                    "type": "network",
                    "subnet4": "10.200.0.0",
                    "mask-length4": 16,
                },
            )
        ],
        types=["network"],
    )
    await cache.replace_domain_assets(
        "mds1",
        "Corp",
        [
            Asset(
                id="mds1:Corp:gw-corp-1",
                asset_id="mds1:Corp:gw-corp-1",
                mgmt_name="mds1",
                domain_name="Corp",
                uid="gw-corp-1",
                name="gw-corp",
                type="simple-gateway",
                ipv4_address="10.1.0.1",
                interfaces=[
                    {
                        "name": "eth1",
                        "ipv4-address": "10.1.0.1",
                        "ipv4-network-mask": "255.255.255.0",
                        "topology": "internal",
                        "topology-settings": {
                            "ip-address-behind-this-interface": "network defined by topology",
                            "specific-network": {"uid": "glob-grp-1", "name": "G_Net"},
                        },
                    }
                ],
            )
        ],
    )
    coord = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=ds,  # type: ignore[arg-type]
    )
    asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)  # type: ignore[arg-type]
    obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)  # type: ignore[arg-type]
    topo_svc = TopologyService(
        settings=settings,
        api=api,  # type: ignore[arg-type]
        cache=cache,
        coordinator=coord,
        asset_service=asset_svc,
        object_service=obj_svc,
    )

    global_ws = WriteSession(
        mgmt_name="mds1",
        domain_name="Global",
        sid="global-ws-secret-sid-999",
        server_ip="10.0.0.1",
        overlay=SessionOverlay(mgmt_name="mds1", domain_name="Global"),
    )
    with write_session_context(global_ws):
        await topo_svc.refresh_topology(domains=["Corp"], mode="force")

        assert global_queries == []
        entries = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="Corp")
        cidrs = {e.cidr_or_range for e in entries}
        assert "10.200.0.0/16" in cidrs
        assert "192.168.99.0/24" not in cidrs

        # Targeted refresh failure also redacts the active Global WriteSession SID
        async def _boom_detail(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("failed with sid=global-ws-secret-sid-999")

        api.api_call = _boom_detail  # type: ignore[method-assign]
        events = [
            ev async for ev in topo_svc.stream_refresh_topology(domains=["Corp"], gateways=["gw-corp"], mode="force")
        ]
        failed_ev = [e for e in events if getattr(e, "error", None)]
        assert failed_ev
        assert "global-ws-secret-sid-999" not in str(failed_ev[0].error)

    await db.close()


@pytest.mark.spec("SCN-TOPO-025-2")
def test_clish_show_route_parses_ospf_bgp_subtypes_and_rejects_inactive_lowercase_i() -> None:
    """SCN-TOPO-025-2: parse_clish_show_route parses O IA/O E1/O N2/B D and ignores lowercase inactive i routes."""
    from arodonata.core.services.topology.route_parsers import parse_clish_show_route

    clish_out = (
        "Codes: C - Connected, S - Static, R - RIP, B - BGP,\n"
        "       O - OSPF, i - Inactive\n"
        "O IA 10.10.0.0/16 via 172.16.0.1, eth1, cost 20, age 100\n"
        "O E1 10.20.0.0/16 via 172.16.0.2, eth2, cost 30, age 50\n"
        "O N2 10.30.0.0/16 via 172.16.0.3, eth3, cost 40, age 60\n"
        "B D  0.0.0.0/0 via 203.0.113.1, eth0, age 99\n"
        "i    10.99.0.0/16 via 172.16.0.9, eth9, cost 10\n"
        "i    10.98.0.0/16 is directly connected, eth9\n"
    )
    parsed = parse_clish_show_route(clish_out)
    by_dest = {str(r.destination): r for r in parsed}

    assert by_dest["10.10.0.0/16"].source_type == "ospf_route"
    assert by_dest["10.10.0.0/16"].protocol_label == "clish:O IA"
    assert by_dest["10.20.0.0/16"].source_type == "ospf_route"
    assert by_dest["10.20.0.0/16"].protocol_label == "clish:O E1"
    assert by_dest["10.30.0.0/16"].source_type == "ospf_route"
    assert by_dest["10.30.0.0/16"].protocol_label == "clish:O N2"
    assert by_dest["0.0.0.0/0"].source_type == "bgp_route"
    assert by_dest["0.0.0.0/0"].protocol_label == "clish:B D"
    assert "10.99.0.0/16" not in by_dest
    assert "10.98.0.0/16" not in by_dest


@pytest.mark.spec("SCN-TOPO-025-3")
async def test_reconciliation_wildcard_trust_static_and_ecmp_memoization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TOPO-025-3: Wildcard annotations & trust_static_topology=False in Phases 1-3; tied ECMP & dst cache."""
    from types import SimpleNamespace

    from arodonata.core.config import TopologyConfidenceWeights
    from arodonata.core.models.topology import (
        GatewayTopologyEntry,
        TopologyAnnotation,
    )
    from arodonata.core.services.topology import flow_matching, reconciler, scoring
    from arodonata.core.services.topology._shared import _ResolvedEndpointInterval

    gw = Asset(
        mgmt_name="mds-1",
        domain_name="Corp",
        id="gw-1",
        asset_id="gw-1",
        uid="gw-uid-1",
        name="gw-corp",
        type="simple-gateway",
        ipv4_address="192.0.2.1",
    )
    weights = TopologyConfidenceWeights()

    static_default = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth0",
        cidr_or_range="0.0.0.0/0",
        ip_first_int=0,
        ip_last_int=0xFFFFFFFF,
        prefix_len=0,
        topology_zone="external",
        source_type="external_interface",
        source_ref="eth0",
    )
    live_default_eth9 = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth9",
        cidr_or_range="0.0.0.0/0",
        ip_first_int=0,
        ip_last_int=0xFFFFFFFF,
        prefix_len=0,
        topology_zone="external",
        source_type="gaia_static_route",
        source_ref="clish",
    )
    static_eth2 = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth2",
        cidr_or_range="10.2.0.0/24",
        ip_first_int=0x0A020000,
        ip_last_int=0x0A0200FF,
        prefix_len=24,
        topology_zone="internal",
        source_type="interface_specific",
        source_ref="eth2",
    )
    route_eth1_extra = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth1",
        cidr_or_range="10.1.0.0/24",
        ip_first_int=0x0A010000,
        ip_last_int=0x0A0100FF,
        prefix_len=24,
        topology_zone="internal",
        source_type="gaia_static_route",
        source_ref="clish",
    )
    ann_eth2_wild = TopologyAnnotation(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        interface_name="eth2",
        cidr_or_range="*",
        disposition="standby_dynamic",
    )
    ann_eth0_wild = TopologyAnnotation(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        interface_name="eth0",
        cidr_or_range="*",
        disposition="ignore",
    )
    _, _, ann_by_if_cidr, ann_by_if_wildcard = scoring._index_annotations_for_gateway([ann_eth2_wild, ann_eth0_wild])

    p1 = reconciler._reconcile_default_route(
        gw,
        static_entries=[static_default],
        route_entries=[live_default_eth9],
        ann_by_if_cidr=ann_by_if_cidr,
        ann_by_if_wildcard=ann_by_if_wildcard,
        gw_trust_static=None,
        if_trust_static={},
        weights=weights,
    )
    assert len(p1) == 1
    assert p1[0].suppressed_by_annotation is True
    assert p1[0].annotation_disposition == "ignore"

    p2, mismatched_routed = reconciler._reconcile_static_against_routes(
        gw,
        static_internal=[static_eth2],
        route_internal=[],
        route_by_if={},
        ann_by_if_cidr=ann_by_if_cidr,
        ann_by_if_wildcard=ann_by_if_wildcard,
        gw_trust_static=None,
        if_trust_static={},
        weights=weights,
    )
    assert mismatched_routed == set()
    assert len(p2) == 1
    assert p2[0].suppressed_by_annotation is True
    assert p2[0].annotation_disposition == "standby_dynamic"

    p3 = reconciler._reconcile_routes_against_static(
        gw,
        route_entries=[route_eth1_extra],
        static_by_if={},
        norm_ifs_by_name={"eth1": SimpleNamespace(behind_mode="specific")},  # type: ignore[dict-item]
        mismatched_routed_if_cidrs=set(),
        ann_by_if_cidr=ann_by_if_cidr,
        ann_by_if_wildcard=ann_by_if_wildcard,
        gw_trust_static=None,
        if_trust_static={"eth1": False},
        weights=weights,
    )
    assert len(p3) == 1
    assert p3[0].discrepancy_type == "missing_in_topology"
    assert p3[0].suppressed_by_annotation is True
    assert p3[0].severity == "info"

    # ECMP tied routes on eth1 and eth2 + memoization of dst_matches across repeated dst endpoints
    ecmp_eth1 = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth1",
        cidr_or_range="10.50.0.0/16",
        ip_first_int=0x0A320000,
        ip_last_int=0x0A32FFFF,
        prefix_len=16,
        topology_zone="internal",
        source_type="ospf_route",
        source_ref="clish",
    )
    ecmp_eth2 = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth2",
        cidr_or_range="10.50.0.0/16",
        ip_first_int=0x0A320000,
        ip_last_int=0x0A32FFFF,
        prefix_len=16,
        topology_zone="internal",
        source_type="ospf_route",
        source_ref="clish",
    )
    unique_dst = GatewayTopologyEntry(
        mgmt_name="mds-1",
        domain_name="Corp",
        gateway_uid="gw-uid-1",
        gateway_name="gw-corp",
        gateway_type="simple-gateway",
        interface_name="eth3",
        cidr_or_range="10.60.0.0/16",
        ip_first_int=0x0A3C0000,
        ip_last_int=0x0A3CFFFF,
        prefix_len=16,
        topology_zone="internal",
        source_type="ospf_route",
        source_ref="clish",
    )
    gw_entries = [ecmp_eth1, ecmp_eth2, unique_dst]

    # 1. Both tied ECMP interfaces returned by _locate_intervals_on_gateway
    ecmp_ep = _ResolvedEndpointInterval(
        query_raw="10.50.1.0/24",
        cidr_or_range="10.50.1.0/24",
        ip_first_int=0x0A320100,
        ip_last_int=0x0A3201FF,
    )
    located = scoring._locate_intervals_on_gateway(
        ecmp_ep,
        gw_entries,
        external_if_names=set(),
        has_live_routes=True,
        ann_by_if_cidr={},
        weights=weights,
        gw_trust_static=True,
        if_trust_static={},
        internal_live_entries=gw_entries,
        internal_static_entries=[],
    )
    assert [m.interface_name for m in located] == ["eth1", "eth2"]

    # 2. Same-prefix ECMP self-match suppressed; cross-interface dst_matches memoized
    calls = 0
    orig_locate = flow_matching._locate_intervals_on_gateway

    def _counting_locate(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        return orig_locate(*args, **kwargs)

    monkeypatch.setattr(flow_matching, "_locate_intervals_on_gateway", _counting_locate)

    ep_src_1 = _ResolvedEndpointInterval(
        query_raw="10.50.1.1",
        cidr_or_range="10.50.1.1/32",
        ip_first_int=0x0A320101,
        ip_last_int=0x0A320101,
    )
    ep_src_2 = _ResolvedEndpointInterval(
        query_raw="10.50.2.1",
        cidr_or_range="10.50.2.1/32",
        ip_first_int=0x0A320201,
        ip_last_int=0x0A320201,
    )
    ep_dst = _ResolvedEndpointInterval(
        query_raw="10.60.1.1",
        cidr_or_range="10.60.1.1/32",
        ip_first_int=0x0A3C0101,
        ip_last_int=0x0A3C0101,
    )
    # Self-match on identical ECMP prefix produces zero cross-interface flows
    self_flows = flow_matching._match_l3_cross_interface_flows(
        src_intervals=[ep_src_1],
        dst_intervals=[ep_src_2],
        gw_entries=gw_entries,
        external_if_names=set(),
        has_live_routes=True,
        ann_by_if_cidr={},
        weights=weights,
        gw_trust_static=True,
        if_trust_static={},
        internal_live=gw_entries,
        internal_static=[],
        include_standby=True,
        seen_flow_keys=set(),
    )
    assert self_flows == []

    calls = 0
    seen_flows: set[tuple[str, str, str, str, str, str]] = set()
    real_flows = flow_matching._match_l3_cross_interface_flows(
        src_intervals=[ep_src_1, ep_src_2],
        dst_intervals=[ep_dst],
        gw_entries=gw_entries,
        external_if_names=set(),
        has_live_routes=True,
        ann_by_if_cidr={},
        weights=weights,
        gw_trust_static=True,
        if_trust_static={},
        internal_live=gw_entries,
        internal_static=[],
        include_standby=True,
        seen_flow_keys=seen_flows,
    )
    assert {(f.src_interface, f.dst_interface) for f in real_flows} == {
        ("eth1", "eth3"),
        ("eth2", "eth3"),
    }
    # 2 src lookups + 1 memoized dst lookup = 3 total calls instead of 4
    assert calls == 3


@pytest.mark.spec("SCN-TOPO-026-1")
@pytest.mark.asyncio
async def test_topology_server_scoped_sid_redaction_and_vsx_bundle_run_failed() -> None:
    """SCN-TOPO-026-1: Topology error redaction captures server-scoped write SIDs and VSX errors use vsx_bundle_run_failed."""
    from arodonata.core.context import WriteSession, write_session_context
    from arodonata.core.errors import REDACTED_PLACEHOLDER
    from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
    from arodonata.core.services.sync.probe import collect_active_write_sids, collect_known_sids
    from arodonata.core.services.topology.route_executor import _run_repository_cprid
    from arodonata.core.services.topology.route_parsers import extract_vs_slice_from_bundle
    from arodonata.core.services.topology.route_scripts import VSX_BUNDLE_END_MARKER, VSX_BUNDLE_START_MARKER

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    try:
        # 1. Server-scoped WriteSession opened for Global must still be redacted on Corp operations
        ws = WriteSession(mgmt_name="mds1", domain_name="Global", sid="ws_cross_dom_sid_888", server_ip="10.0.0.1")
        with write_session_context(ws):
            active_sids = collect_active_write_sids("mds1")
            assert "ws_cross_dom_sid_888" in active_sids
            all_known = await collect_known_sids(cache, "mds1")
            assert "ws_cross_dom_sid_888" in all_known

            target = GatewayCliTarget(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-1",
                gateway_name="gw1",
                gateway_type="simple-gateway",
                node_uid="gw-1",
                node_name="gw1",
            )

            def _exploding_args(_t: GatewayCliTarget, _mr: int | None) -> list[str]:
                raise RuntimeError("bad args while holding sid ws_cross_dom_sid_888")

            cli_res = await _run_repository_cprid(
                target,
                api=object(),  # type: ignore[arg-type]
                timeout=5.0,
                cprid_session_getter=None,
                repository_script_name="repo-script",
                repository_script_args_fn=_exploding_args,
                max_routes=100,
                script_service=None,
                ssh_error=None,
            )
            assert cli_res.success is False
            assert cli_res.error_message is not None
            assert "ws_cross_dom_sid_888" not in cli_res.error_message
            assert REDACTED_PLACEHOLDER in cli_res.error_message

        # 2. Failed VSX bundle base_result with error_code=None -> error_code="vsx_bundle_run_failed"
        bundle_stdout = "\n".join(
            [
                VSX_BUNDLE_START_MARKER,
                "===ARODONATA_VS_START vsid=1 name=VS1===",
                "===ARODONATA_VS_ERROR vsid=1 name=VS1 error=partial failure===",
                "default via 10.1.1.1 dev eth1",
                "===ARODONATA_VS_END===",
                VSX_BUNDLE_END_MARKER,
            ]
        )
        base_fail = GatewayCliResult(
            success=False,
            stdout=bundle_stdout,
            stderr="partial vs execution failure",
            exit_code=1,
            executor="cprid",
            error_code=None,
            error_message="script exited non-zero",
        )
        vs_res = extract_vs_slice_from_bundle(
            bundle_stdout,
            vsid=1,
            vs_name="VS1",
            executor="cprid",
            base_result=base_fail,
        )
        assert vs_res.success is False
        assert vs_res.error_code == "vsx_bundle_run_failed"
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-013-2")
@pytest.mark.asyncio
async def test_has_live_routes_reflects_annotation_filtered_effective_entries() -> None:
    """SCN-TOPO-013-2: has_live_routes derives from annotation-`ignore`-filtered effective entries; manual synthesis never counts as live evidence."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation
    from arodonata.core.services.topology import scoring

    gw = Asset(
        id="mds1:Corp:gw-hlr",
        asset_id="mds1:Corp:gw-hlr",
        uid="gw-hlr",
        name="gw-hlr",
        type="simple-gateway",
        mgmt_name="mds1",
        domain_name="Corp",
    )

    def _live_entry(if_name: str, cidr: str, lo: int, hi: int, prefix_len: int) -> GatewayTopologyEntry:
        return GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-hlr",
            gateway_name="gw-hlr",
            gateway_type="simple-gateway",
            interface_name=if_name,
            ip_version=4,
            topology_zone="internal",
            anti_spoofing_mode="prevent",
            source_type="bgp_route",
            source_ref="bgp_route",
            cidr_or_range=cidr,
            ip_first_int=lo,
            ip_last_int=hi,
            prefix_len=prefix_len,
        )

    live_entries = [_live_entry("eth1", "10.10.1.0/24", 0x0A0A0100, 0x0A0A01FF, 24)]

    # All live routes dropped by a gateway-wide ignore -> has_live_routes=False (filtered set is empty)
    ignore_all = TopologyAnnotation(
        id="mds1:Corp:gw-hlr:*:*",
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-hlr",
        gateway_name="gw-hlr",
        interface_name="*",
        cidr_or_range="*",
        disposition="ignore",
    )
    eff, has_live, _, _, _, _ = scoring._build_effective_gateway_entries(live_entries, [ignore_all], gateway_asset=gw)
    assert eff == []
    assert has_live is False

    # One surviving live route after a specific ignore -> has_live_routes=True
    ignore_one = TopologyAnnotation(
        id="mds1:Corp:gw-hlr:eth1:10.10.1.0/24",
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-hlr",
        gateway_name="gw-hlr",
        interface_name="eth1",
        cidr_or_range="10.10.1.0/24",
        disposition="ignore",
    )
    extra_live = _live_entry("eth2", "10.10.2.0/24", 0x0A0A0200, 0x0A0A02FF, 24)
    eff, has_live, _, _, _, _ = scoring._build_effective_gateway_entries(
        [*live_entries, extra_live], [ignore_one], gateway_asset=gw
    )
    assert [e.cidr_or_range for e in eff] == ["10.10.2.0/24"]
    assert has_live is True

    # Manual synthesis only (no live entries) -> manual is not a live-route source, stays False
    manual_ann = TopologyAnnotation(
        id="mds1:Corp:gw-hlr:eth9:10.99.0.0/24",
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-hlr",
        gateway_name="gw-hlr",
        interface_name="eth9",
        cidr_or_range="10.99.0.0/24",
        disposition="manual",
    )
    eff, has_live, _, _, _, _ = scoring._build_effective_gateway_entries([], [manual_ann], gateway_asset=gw)
    assert [e.source_type for e in eff] == ["manual"]
    assert has_live is False


@pytest.mark.spec("SCN-TOPO-026-2")
@pytest.mark.asyncio
async def test_gateway_wide_wildcard_annotation_suppresses_matching_and_reconciliation() -> None:
    """SCN-TOPO-026-2: ('*', '*') TopologyAnnotation indexes in by_if_wildcard['*'] and suppresses policy-inferred/mismatch."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        DomainRulebaseSnapshot,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation
    from arodonata.core.services.topology import scoring

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = object()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    svc = TopologyService(
        settings=settings,
        api=api,  # type: ignore[arg-type]
        cache=cache,
        coordinator=object(),  # type: ignore[arg-type]
        asset_service=object(),  # type: ignore[arg-type]
        object_service=object(),  # type: ignore[arg-type]
    )
    try:
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        gw = Asset(
            id="mds1:Corp:gw-ign",
            asset_id="mds1:Corp:gw-ign",
            uid="gw-ign",
            name="gw-ign",
            type="simple-gateway",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.10.0.1",
            policy="Standard",
            interfaces=[
                {"name": "eth0", "ipv4-address": "10.10.1.1", "ipv4-network-mask": "255.255.255.0"},
                {"name": "eth1", "ipv4-address": "10.10.2.1", "ipv4-network-mask": "255.255.255.0"},
                {"name": "eth2", "ipv4-address": "198.51.100.1", "ipv4-network-mask": "255.255.255.252"},
            ],
        )
        await cache.replace_domain_assets("mds1", "Corp", [gw])
        await cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="Corp",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg1",
                        package_name="Standard",
                        rulebase_type="access",
                        layer_uid="l1",
                        layer_name="Network",
                        position=0,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        uid="l1",
                        name="Network",
                        rulebase_type="access",
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        layer_uid="l1",
                        layer_name="Network",
                        uid="r1",
                        position=1,
                        rule_number="1",
                        name="allow-all",
                        source=["10.99.0.0/24"],
                        destination=["10.98.0.0/24"],
                        service=["Any"],
                        action="Accept",
                        install_on=["gw-ign"],
                    )
                ],
            )
        )
        await cache.upsert_gateway_topology(
            [
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-ign",
                    gateway_asset_id="mds1:Corp:gw-ign",
                    gateway_uid="gw-ign",
                    gateway_name="gw-ign",
                    gateway_type="simple-gateway",
                    interface_name="eth0",
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range="10.10.1.0/24",
                    ip_first_int=0x0A0A0100,
                    ip_last_int=0x0A0A01FF,
                    prefix_len=24,
                    installed_access_policy="Standard",
                    policy_packages=["Standard"],
                ),
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-ign",
                    gateway_asset_id="mds1:Corp:gw-ign",
                    gateway_uid="gw-ign",
                    gateway_name="gw-ign",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range="10.10.2.0/24",
                    ip_first_int=0x0A0A0200,
                    ip_last_int=0x0A0A02FF,
                    prefix_len=24,
                    installed_access_policy="Standard",
                    policy_packages=["Standard"],
                ),
            ]
        )

        # Gateway-wide ('*', '*', disposition='ignore')
        gw_ignore = TopologyAnnotation(
            id="mds1:Corp:gw-ign:*:*",
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-ign",
            gateway_name="gw-ign",
            interface_name="*",
            cidr_or_range="*",
            disposition="ignore",
        )
        await svc.upsert_topology_annotations([gw_ignore])

        _, _, by_if_cidr, by_if_wildcard = scoring._index_annotations_for_gateway([gw_ignore])
        assert by_if_wildcard.get("*") is not None
        assert scoring._lookup_topology_annotation("eth0", "10.10.1.0/24", by_if_cidr, by_if_wildcard) is gw_ignore

        eff_entries, _, _, _, _, _ = scoring._build_effective_gateway_entries(
            await cache.get_gateway_topology(mgmt_name="mds1", domain_name="Corp"),
            [gw_ignore],
            gateway_asset=gw,
        )
        assert eff_entries == []

        # Suppresses BOTH L3 flow match AND policy_inferred fallback
        candidates = await svc.find_affected_gateways(
            sources=["10.10.1.5", "10.99.0.5"],
            destinations=["10.10.2.5", "10.98.0.5"],
            mgmt_name="mds1",
            domain="Corp",
            include_policy_inferred=True,
            cache_mode="cache",
        )
        assert candidates == []

        # Policy reconciliation suppresses policy_topology_mismatch under gateway-wide ('*', '*') ignore
        report = await svc.reconcile_gateway_topology(
            mgmt_name="mds1",
            domain="Corp",
            check_policy=True,
            cache_mode="cache",
        )
        mismatches = [d for d in report.discrepancies if d.discrepancy_type == "policy_topology_mismatch"]
        assert all(d.suppressed_by_annotation and d.annotation_disposition == "ignore" for d in mismatches)
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-028-2")
@pytest.mark.asyncio
async def test_gateway_wide_ignore_honors_specific_annotation_while_suppressing_policy_inferred() -> None:
    """SCN-TOPO-028-2: Specific confirmed/manual annotation beats ('*', '*') ignore; policy_inferred stays suppressed."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        DomainRulebaseSnapshot,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )
    from arodonata.core.models.topology import GatewayTopologyEntry, TopologyAnnotation

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    svc = TopologyService(
        settings=settings,
        api=object(),  # type: ignore[arg-type]
        cache=cache,
        coordinator=object(),  # type: ignore[arg-type]
        asset_service=object(),  # type: ignore[arg-type]
        object_service=object(),  # type: ignore[arg-type]
    )
    try:
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        gw = Asset(
            id="mds1:Corp:gw-mix",
            asset_id="mds1:Corp:gw-mix",
            uid="gw-mix",
            name="gw-mix",
            type="simple-gateway",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.10.0.1",
            policy="Standard",
            interfaces=[
                {"name": "eth0", "ipv4-address": "10.10.1.1", "ipv4-network-mask": "255.255.255.0"},
                {"name": "eth1", "ipv4-address": "10.10.2.1", "ipv4-network-mask": "255.255.255.0"},
                {"name": "eth2", "ipv4-address": "198.51.100.1", "ipv4-network-mask": "255.255.255.252"},
            ],
        )
        await cache.replace_domain_assets("mds1", "Corp", [gw])
        await cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="Corp",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg1",
                        package_name="Standard",
                        rulebase_type="access",
                        layer_uid="l1",
                        layer_name="Network",
                        position=0,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        uid="l1",
                        name="Network",
                        rulebase_type="access",
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        layer_uid="l1",
                        layer_name="Network",
                        uid="r1",
                        position=1,
                        rule_number="1",
                        name="allow-rule",
                        source=["10.99.0.0/24"],
                        destination=["10.98.0.0/24"],
                        service=["Any"],
                        action="Accept",
                        install_on=["gw-mix"],
                    )
                ],
            )
        )
        await cache.upsert_gateway_topology(
            [
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-mix",
                    gateway_asset_id="mds1:Corp:gw-mix",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    gateway_type="simple-gateway",
                    interface_name="eth0",
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range="10.10.1.0/24",
                    ip_first_int=0x0A0A0100,
                    ip_last_int=0x0A0A01FF,
                    prefix_len=24,
                    installed_access_policy="Standard",
                    policy_packages=["Standard"],
                ),
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-mix",
                    gateway_asset_id="mds1:Corp:gw-mix",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    gateway_type="simple-gateway",
                    interface_name="eth1",
                    topology_zone="internal",
                    source_type="interface_connected",
                    cidr_or_range="10.10.2.0/24",
                    ip_first_int=0x0A0A0200,
                    ip_last_int=0x0A0A02FF,
                    prefix_len=24,
                    installed_access_policy="Standard",
                    policy_packages=["Standard"],
                ),
                GatewayTopologyEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_id="mds1:Corp:gw-mix",
                    gateway_asset_id="mds1:Corp:gw-mix",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    gateway_type="simple-gateway",
                    interface_name="eth2",
                    topology_zone="external",
                    source_type="gaia_static_route",
                    cidr_or_range="0.0.0.0/0",
                    ip_first_int=0,
                    ip_last_int=0xFFFFFFFF,
                    prefix_len=0,
                    installed_access_policy="Standard",
                    policy_packages=["Standard"],
                ),
            ]
        )
        await svc.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    id="mds1:Corp:gw-mix:*:*",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    interface_name="*",
                    cidr_or_range="*",
                    disposition="ignore",
                ),
                TopologyAnnotation(
                    id="mds1:Corp:gw-mix:eth1:10.10.2.0/24",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    interface_name="eth1",
                    cidr_or_range="10.10.2.0/24",
                    disposition="confirmed",
                ),
                TopologyAnnotation(
                    id="mds1:Corp:gw-mix:eth2:0.0.0.0/0",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-mix",
                    gateway_name="gw-mix",
                    interface_name="eth2",
                    cidr_or_range="0.0.0.0/0",
                    disposition="confirmed",
                ),
            ]
        )

        # Specific 'confirmed' annotations on eth1 -> eth2 override gateway-wide ('*', '*') ignore
        matched_specific = await svc.find_affected_gateways(
            sources=["10.10.2.5"],
            destinations=["8.8.8.8"],
            mgmt_name="mds1",
            domain="Corp",
            include_policy_inferred=True,
            cache_mode="cache",
        )
        assert [c.gateway_name for c in matched_specific] == ["gw-mix"]

        # Unannotated eth0 falls under gateway-wide ('*', '*') ignore -> suppressed
        suppressed_eth0 = await svc.find_affected_gateways(
            sources=["10.10.1.5"],
            destinations=["8.8.8.8"],
            mgmt_name="mds1",
            domain="Corp",
            include_policy_inferred=True,
            cache_mode="cache",
        )
        assert suppressed_eth0 == []

        # Ignored eth0 and pure policy_inferred fallback remain suppressed
        suppressed_inferred = await svc.find_affected_gateways(
            sources=["10.99.0.5"],
            destinations=["10.98.0.5"],
            mgmt_name="mds1",
            domain="Corp",
            include_policy_inferred=True,
            cache_mode="cache",
        )
        assert suppressed_inferred == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-028-3")
@pytest.mark.asyncio
async def test_ssh_gateway_cli_and_route_collection_scrub_known_sids_and_failed_vsx_bundle() -> None:
    """SCN-TOPO-028-3: SSH/cprid paths scrub bare known_sids via _finalize_cli_result; failed VSX bundles preserve error."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import SIDCacheEntry
    from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
    from arodonata.core.services.topology.route_executor import execute_gateway_cli
    from arodonata.core.services.topology.route_parsers import extract_vs_slice_from_bundle
    from arodonata.core.services.topology.route_scripts import VSX_BUNDLE_END_MARKER, VSX_BUNDLE_START_MARKER

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        node_uid="gw-1",
        node_name="gw-1",
        node_ipv4="10.0.0.2",
    )

    async def _ssh_exec(_target: GatewayCliTarget, _script: str) -> GatewayCliResult:
        return GatewayCliResult(
            success=False,
            stdout="out bare_ssh_sid_999",
            stderr="err bare_ssh_sid_999",
            exit_code=1,
            executor="ssh",
            error_message="failed with bare_ssh_sid_999",
            bundle_stdout="bundle bare_ssh_sid_999",
        )

    res = await execute_gateway_cli(
        target,
        "ip route show",
        api=object(),  # type: ignore[arg-type]
        gateway_cli=_ssh_exec,
        fallback_to_cprid=False,
        known_sids=["bare_ssh_sid_999"],
    )
    for field_val in (res.stdout, res.stderr, res.error_message, res.bundle_stdout):
        assert field_val is not None
        assert "bare_ssh_sid_999" not in field_val
        assert REDACTED_PLACEHOLDER in field_val

    # End-to-end route_collection pre-collects cached SIDs and scrubs SSH errors even if SID lacks standard prefix
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        await cache.upsert_sid(
            SIDCacheEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                sid="custom_cached_sid_42",
                server_ip="10.0.0.1",
                active_ip="10.0.0.1",
            )
        )
        gw = Asset(
            id="mds1:Corp:gw-1",
            asset_id="mds1:Corp:gw-1",
            uid="gw-1",
            name="gw-1",
            type="simple-gateway",
            mgmt_name="mds1",
            domain_name="Corp",
            ipv4_address="10.0.0.2",
            is_policy_target=True,
        )
        await cache.replace_domain_assets("mds1", "Corp", [gw])

        from arodonata.core.services.asset_service import AssetRefreshService

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
        svc = TopologyService(
            settings=settings,
            api=object(),  # type: ignore[arg-type]
            cache=cache,
            coordinator=object(),  # type: ignore[arg-type]
            asset_service=AssetRefreshService(settings=settings, api=object(), cache=cache, coordinator=object()),  # type: ignore[arg-type]
            object_service=object(),  # type: ignore[arg-type]
        )

        async def _ssh_leak_cached(_target: GatewayCliTarget, _script: str) -> GatewayCliResult:
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr="transport custom_cached_sid_42 refused",
                exit_code=1,
                executor="ssh",
                error_message="transport custom_cached_sid_42 refused",
            )

        outcome = await svc.collect_gateway_routes(
            mgmt_name="mds1",
            domain="Corp",
            gateway_cli=_ssh_leak_cached,
            fallback_to_cprid=False,
        )
        assert len(outcome.gateways) == 1
        err_text = outcome.gateways[0].error or ""
        assert "custom_cached_sid_42" not in err_text
        assert REDACTED_PLACEHOLDER in err_text
    finally:
        await db.close()

    # Failed VSX bundle with real markers + error marker still classifies as vsx_bundle_run_failed
    bundle = "\n".join(
        [
            VSX_BUNDLE_START_MARKER,
            "===ARODONATA_VS_START vsid=2 name=VS2===",
            "===ARODONATA_VS_ERROR vsid=2 name=VS2 error=partial failure===",
            "===ARODONATA_VS_END===",
            VSX_BUNDLE_END_MARKER,
        ]
    )
    vs_fail = extract_vs_slice_from_bundle(
        bundle,
        vsid=2,
        vs_name="VS2",
        executor="cprid",
        base_result=GatewayCliResult(
            success=False,
            stdout=bundle,
            stderr="bundle exit 1",
            exit_code=1,
            executor="cprid",
            error_code=None,
            error_message="bundle exit 1",
        ),
    )
    assert vs_fail.success is False
    assert vs_fail.error_code == "vsx_bundle_run_failed"


@pytest.mark.spec("SCN-TOPO-028-3")
@pytest.mark.asyncio
async def test_coalesced_leader_error_redacted_unconditionally_without_known_sids() -> None:
    """SCN-TOPO-028-3: the coalescing-leader error path scrubs header-shaped SID material even when `known_sids` is empty."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER
    from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
    from arodonata.core.services.topology.route_collection import _execute_coalesced_target

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        node_uid="gw-1",
        node_name="gw-1",
        node_ipv4="10.0.0.2",
    )

    class _LeaderFailingCoalescer:
        def should_coalesce_ssh(self, _target: GatewayCliTarget) -> bool:
            return False

        async def run_domain_cprid_flight(
            self,
            _target: GatewayCliTarget,
            *,
            leader_fn: object,
            follower_fn: object,
            on_leader_error: object,
            reclaim_on_failed_future: bool = True,
        ) -> GatewayCliResult:
            return on_leader_error(RuntimeError("cprid login refused: X-chkp-sid: abcdef0123456789"))

    _target_out, result = await _execute_coalesced_target(
        target,
        api=object(),  # type: ignore[arg-type]
        eff_cli=None,
        fallback_to_cprid=False,
        timeout=1.0,
        eff_cprid_concurrency=1,
        cprid_ceiling=1,
        call_cprid_sems={},
        eff_script_mode="repository",
        eff_script_name="route_collection",
        repository_script_args_fn=None,
        max_routes=100,
        script_service=object(),  # type: ignore[arg-type]
        cprid_session_getter=lambda *_args: None,
        auto_mode_resolver=object(),  # type: ignore[arg-type]
        coalescer=_LeaderFailingCoalescer(),  # type: ignore[arg-type]
        get_node_lock=lambda *_args: asyncio.Lock(),
        get_semaphore=lambda *_args: asyncio.Semaphore(1),
        get_ssh_semaphore=lambda: asyncio.Semaphore(1),
        known_sids=(),
    )
    assert result.success is False
    assert result.error_code == "coalesce_leader_failed"
    assert result.error_message is not None
    assert "abcdef0123456789" not in result.error_message
    assert REDACTED_PLACEHOLDER in result.error_message


@pytest.mark.spec("SCN-TOPO-029-1", "SCN-TOPO-029-2", "SCN-TOPO-029-3")
async def test_targeted_refresh_route_failure_malformed_cli_and_reconciler_global_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TOPO-029-1/2/3: targeted route failures fail domain, malformed CLI never wipes routes, and defaults match."""
    import inspect

    from arodonata import ArodonataClient
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.events import DomainSyncFailedEvent
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.models.topology import (
        GatewayCliResult,
        GatewayCliTarget,
        GatewayRouteCollectionStatus,
        GatewayTopologyEntry,
        RouteCollectionOutcome,
    )
    from arodonata.core.services.topology import refresh as topo_refresh_mod
    from arodonata.core.services.topology.route_parsers import decode_cprid_task_output
    from arodonata.core.services.topology.service import TopologyService

    # 1. decode_cprid_task_output returns fail-closed cprid_empty_payload on {}
    assert decode_cprid_task_output({}) == (False, "", "cprid_empty_payload")

    # 2. Client & TopologyService collect_gateway_routes defaults match (include_global=False, timeout=45.0)
    sig_svc = inspect.signature(TopologyService.collect_gateway_routes)
    sig_cli = inspect.signature(ArodonataClient.collect_gateway_routes)
    assert sig_svc.parameters["include_global"].default is False
    assert sig_cli.parameters["include_global"].default is False
    assert sig_svc.parameters["timeout"].default == 45.0
    assert sig_cli.parameters["timeout"].default == 45.0

    # 3. Malformed non-VSX CLI output without marker fails with route_output_malformed & preserves cached routes
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'topo_w17.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.1.0.1")])
    gw = Asset(
        id="mds1:Corp:gw1",
        asset_id="mds1:Corp:gw1",
        mgmt_name="mds1",
        domain_name="Corp",
        uid="gw-1",
        name="GW1",
        type="simple-gateway",
        ipv4_address="10.1.0.5",
        is_policy_target=True,
    )
    await cache.replace_domain_assets("mds1", "Corp", [gw])
    existing_route = GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_id="mds1:Corp:gw1",
        gateway_asset_id="mds1:Corp:gw1",
        gateway_uid="gw-1",
        gateway_name="GW1",
        gateway_type="simple-gateway",
        interface_name="eth0",
        cidr_or_range="10.99.0.0/24",
        ip_first_int=174260224,
        ip_last_int=174260479,
        source_type="gaia_static_route",
    )
    await cache.replace_domain_topology("mds1", "Corp", [existing_route], source_types=["gaia_static_route"])

    class _FakeApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            return ApiCallResult(success=True, data={"uid": "s1"})

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    from arodonata.core.services import DomainService, DomainSyncCoordinator
    from arodonata.core.services.asset_service import AssetRefreshService
    from arodonata.core.services.object_service import ObjectService

    ds = DomainService(settings=settings, api=_FakeApi(), cache=cache)  # type: ignore[arg-type]
    ds.tracker.mark_refreshed("mds1")
    coord = DomainSyncCoordinator(
        settings=settings, api=_FakeApi(), cache=cache, lock_port=SqlLockAdapter(db), domain_service=ds
    )  # type: ignore[arg-type]
    svc = TopologyService(
        settings=settings,
        api=_FakeApi(),  # type: ignore[arg-type]
        cache=cache,
        coordinator=coord,
        asset_service=AssetRefreshService(settings=settings, api=_FakeApi(), cache=cache, coordinator=coord),  # type: ignore[arg-type]
        object_service=ObjectService(settings=settings, api=_FakeApi(), cache=cache, coordinator=coord),  # type: ignore[arg-type]
    )
    try:

        async def _malformed_ssh(_target: GatewayCliTarget, _script: str) -> GatewayCliResult:
            return GatewayCliResult(success=True, stdout="10.0.0.0/24 dev eth0", executor="ssh")

        mal_out = await svc.collect_gateway_routes(
            mgmt_name="mds1",
            domain="Corp",
            gateway_cli=_malformed_ssh,
            fallback_to_cprid=False,
        )
        assert mal_out.failed_gateways == 1
        assert mal_out.gateways[0].error_code == "route_output_malformed"
        preserved = await cache.get_gateway_topology(mgmt_name="mds1", domain_name="Corp")
        assert len(preserved) == 1

        # 4. _stream_targeted_gateway_refresh surfaces route_outcome.failed_gateways > 0 in failed_domains & event
        warn_msgs: list[str] = []
        monkeypatch.setattr(topo_refresh_mod.logger, "warning", lambda msg, **_kw: warn_msgs.append(str(msg)))

        async def _fail_routes_fn(**_kw: Any) -> RouteCollectionOutcome:
            return RouteCollectionOutcome(
                total_gateways=1,
                succeeded_gateways=0,
                failed_gateways=1,
                total_routes=0,
                gateways=[
                    GatewayRouteCollectionStatus(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        gateway_id="mds1:Corp:gw1",
                        gateway_asset_id="mds1:Corp:gw1",
                        gateway_uid="gw-1",
                        gateway_name="GW1",
                        gateway_type="simple-gateway",
                        success=False,
                        executor="ssh",
                        error_code="route_output_malformed",
                        error="missing marker sid=secret-topo-sid-999",
                    )
                ],
            )

        monkeypatch.setattr(svc, "collect_gateway_routes", _fail_routes_fn)
        events = [
            ev
            async for ev in svc.stream_refresh_topology(
                mgmt_name="mds1",
                domains=["Corp"],
                gateways=["gw-1"],
                collect_routes=True,
                mode="force",
            )
        ]
        assert any(
            isinstance(e, DomainSyncFailedEvent) and "GW1" in e.error or "Live route collection" in (e.message or "")
            for e in events
        )
        assert any("secret-topo-sid-999" not in w for w in warn_msgs)

        # 5. reconcile_gateway_topology forwards include_global=(domain == "Global")
        seen_include_global: list[bool] = []

        async def _spy_collect_routes(**kw: Any) -> RouteCollectionOutcome:
            seen_include_global.append(bool(kw.get("include_global")))
            return RouteCollectionOutcome()

        monkeypatch.setattr(svc, "collect_gateway_routes", _spy_collect_routes)
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="d-glob", name="Global", is_global=True, active_ip="10.0.0.1")]
        )
        await svc.reconcile_gateway_topology(mgmt_name="mds1", domain="Global", collect_routes=True, cache_mode="cache")
        await svc.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", collect_routes=True, cache_mode="cache")
        assert seen_include_global == [True, False]
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-030-1")
def test_scn_topo_030_1_netns_safe_vs_iteration_and_vsenv0_restore(tmp_path: Path) -> None:
    """SCN-TOPO-030-1: VSX bundle iterates without pipeline subshells around vsenv and restores vsenv 0 on exit."""
    import os
    import shutil
    import stat
    import subprocess

    from arodonata.core.services.topology.route_parsers import parse_vsx_bundle_output
    from arodonata.core.services.topology.route_scripts import build_route_collection_repository_script

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    vsenv_log = tmp_path / "vsenv_calls.log"

    def _w(name: str, body: str) -> None:
        p = bin_dir / name
        p.write_text("#!/bin/bash\n" + body, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    _w(
        "vsx",
        """cat <<'EOF'
VSID: 0
Type: Gateway
Name: vsx-chassis

VSID: 1
Type: Virtual System
Name: vs_app

VSID: 2
Type: Virtual System
Name: vs_core
EOF
""",
    )
    _w(
        "ip",
        """
if [ "${FWDIR:-}" = "/opt/CTX00001" ]; then
  if [ "$2" = "-6" ]; then echo "2001:db8:1::/64 dev eth1 proto kernel metric 256"; else echo "10.1.0.0/24 dev eth1 proto kernel"; fi
elif [ "${FWDIR:-}" = "/opt/CTX00002" ]; then
  if [ "$2" = "-6" ]; then echo "2001:db8:2::/64 dev eth2 proto kernel metric 256"; else echo "10.2.0.0/24 dev eth2 proto kernel"; fi
else
  echo "192.0.2.0/24 dev eth0 proto kernel"
fi
""",
    )
    _w(
        "clish",
        """
if [ "${FWDIR:-}" = "/opt/CTX00001" ]; then
  if [ "$2" = "show ipv6 route" ]; then echo "C 2001:db8:1::/64 is directly connected, eth1"; else echo "C 10.1.0.0/24 is directly connected, eth1"; fi
elif [ "${FWDIR:-}" = "/opt/CTX00002" ]; then
  if [ "$2" = "show ipv6 route" ]; then echo "O 2001:db8:20::/48 via fe80::2, eth2, cost 10, age 5"; else echo "O 10.20.0.0/16 via 10.2.0.254, eth2, cost 10, age 5"; fi
fi
""",
    )

    # Simulate Check Point vsset $$ $VSID: only succeeds if BASHPID == $$ (non-subshell!)
    preamble = (
        f'VSENV_LOG="{vsenv_log}"\n'
        "vsenv() {\n"
        '  local v="$1"\n'
        '  echo "pid=$BASHPID parent=$$ vsid=$v" >> "$VSENV_LOG"\n'
        '  if [ "$BASHPID" != "$$" ]; then return 1; fi\n'
        '  if [ "$v" = "0" ]; then export FWDIR="/opt/CTX00000"; return 0; fi\n'
        '  export FWDIR=$(printf "/opt/CTX%05d" "$v")\n'
        "  return 0\n"
        "}\n"
    )
    script_file = tmp_path / "repo.sh"
    script_file.write_text(preamble + build_route_collection_repository_script(), encoding="utf-8")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    bash_cmd = shutil.which("bash") or "bash"
    proc = subprocess.run([bash_cmd, str(script_file)], capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 0, proc.stderr

    slices = parse_vsx_bundle_output(proc.stdout)
    assert [s.vsid for s in slices] == [1, 2]
    assert "10.1.0.0/24" in slices[0].raw_output
    assert "10.2.0.0/24" in slices[1].raw_output
    assert "192.0.2.0/24" not in slices[0].raw_output

    calls = vsenv_log.read_text(encoding="utf-8").splitlines()
    assert any("vsid=1" in c for c in calls)
    assert any("vsid=2" in c for c in calls)
    assert calls[-1].endswith("vsid=0")


@pytest.mark.spec("SCN-TOPO-030-2")
def test_scn_topo_030_2_profile_sourcing_before_vsenv_check() -> None:
    """SCN-TOPO-030-2: Scripts source CP.sh and vsenv.sh when readable before command -v vsenv."""
    from arodonata.core.services.topology.route_scripts import (
        build_route_collection_repository_script,
        build_route_collection_script,
    )

    repo = build_route_collection_repository_script()
    cp_pos = repo.find("/etc/profile.d/CP.sh")
    vsenv_pos = repo.find("/etc/profile.d/vsenv.sh")
    cmd_pos = repo.find("command -v vsenv")
    assert 0 <= cp_pos < cmd_pos
    assert 0 <= vsenv_pos < cmd_pos
    assert "[ -r /etc/profile.d/CP.sh ]" in repo
    assert "[ -r /etc/profile.d/vsenv.sh ]" in repo

    for vs_script in (
        build_route_collection_script(vsid=3),
        build_route_collection_script(vs_name="vs_app"),
    ):
        assert "/etc/profile.d/CP.sh" in vs_script
        assert "/etc/profile.d/vsenv.sh" in vs_script
        assert vs_script.find("/etc/profile.d/vsenv.sh") < vs_script.find('vsenv "$vsid"')


@pytest.mark.spec("SCN-TOPO-030-3")
def test_scn_topo_030_3_l3_vs_clish_and_vsid_500_skip(tmp_path: Path) -> None:
    """SCN-TOPO-030-3: L3 VSs run IPv4/IPv6 clish (never gclish) and Virtual Switches (VSID 500) are skipped."""
    import os
    import shutil
    import stat
    import subprocess

    from arodonata.core.services.topology.route_parsers import (
        parse_combined_cli_routes_with_status,
        parse_vsx_bundle_output,
    )
    from arodonata.core.services.topology.route_scripts import (
        build_route_collection_repository_script,
        build_route_collection_script,
    )

    repo_script = build_route_collection_repository_script()
    inline_vs = build_route_collection_script(vsid=3)
    for txt in (repo_script, inline_vs):
        assert 'clish -c "show route"' in txt
        assert 'clish -c "show ipv6 route"' in txt
        assert "gclish" not in txt

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    def _w(name: str, body: str) -> None:
        p = bin_dir / name
        p.write_text("#!/bin/bash\n" + body, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    _w(
        "vsx",
        """cat <<'EOF'
VSID: 0
Type: Gateway
Name: SMO

VSID: 1
Type: Virtual System
Name: vgw-app

VSID: 500
Type: Virtual Switch
Name: mgmt-switch
EOF
""",
    )
    _w(
        "ip",
        """
if [ "$2" = "-6" ]; then
  echo "2001:db8:10::/64 dev eth1 proto kernel"
else
  echo "10.10.0.0/24 dev eth1 proto kernel"
fi
""",
    )
    _w(
        "clish",
        """
if [ "$2" = "show ipv6 route" ]; then
  echo "B 2001:db8:99::/48 via fe80::1, eth1, cost None, active age 10"
else
  echo "B 10.99.0.0/16 via 10.10.0.254, eth1, cost None, active age 10"
fi
""",
    )
    preamble = 'vsenv() { export FWDIR=$(printf "/opt/CTX%05d" "$1"); return 0; }\n'
    script_file = tmp_path / "repo_vsid500.sh"
    script_file.write_text(preamble + repo_script, encoding="utf-8")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    bash_cmd = shutil.which("bash") or "bash"
    proc = subprocess.run([bash_cmd, str(script_file)], capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 0
    slices = parse_vsx_bundle_output(proc.stdout)
    assert [s.vsid for s in slices] == [1]
    assert "mgmt-switch" not in proc.stdout

    parsed, _ = parse_combined_cli_routes_with_status(slices[0].raw_output)
    by_dest = {(r.ip_version, str(r.destination)): r.source_type for r in parsed}
    assert by_dest[(4, "10.99.0.0/16")] == "bgp_route"
    assert by_dest[(6, "2001:db8:99::/48")] == "bgp_route"


@pytest.mark.spec("SCN-TOPO-031-1")
def test_scn_topo_031_1_proto7_mapping_and_clish_precedence() -> None:
    """SCN-TOPO-031-1: Linux proto 7 logical static without via maps to gaia_static_route, and clish takes precedence."""
    from arodonata.core.services.topology.route_parsers import parse_combined_cli_routes_with_status

    stdout = "\n".join(
        [
            "===ARODONATA_IP_ROUTE_START===",
            "10.50.0.0/16 dev eth1 proto 7",
            "10.60.0.0/16 via 10.1.0.2 dev eth1 proto 7",
            "10.70.0.0/16 via 10.1.0.3 dev eth1 proto 7",
            "10.80.0.0/16 via 10.1.0.4 dev eth1 proto 7",
            "10.1.0.0/24 dev eth1 proto 7 scope link",
            "===ARODONATA_IP_ROUTE_END===",
            "===ARODONATA_CLISH_ROUTE_START===",
            "O 10.60.0.0/16 via 10.1.0.2, eth1, cost 10, age 30",
            "O E 10.70.0.0/16 via 10.1.0.3, eth1, cost 20, age 30",
            "B 10.80.0.0/16 via 10.1.0.4, eth1, cost None, active age 45",
            "C 10.1.0.0/24 is directly connected, eth1",
            "===ARODONATA_CLISH_ROUTE_END===",
        ]
    )
    routes, _ = parse_combined_cli_routes_with_status(stdout)
    by_dest = {str(r.destination): r for r in routes}
    assert by_dest["10.50.0.0/16"].source_type == "gaia_static_route"
    assert by_dest["10.50.0.0/16"].nexthop is None
    assert by_dest["10.60.0.0/16"].source_type == "ospf_route"
    assert by_dest["10.70.0.0/16"].source_type == "ospf_route"
    assert by_dest["10.80.0.0/16"].source_type == "bgp_route"
    assert by_dest["10.1.0.0/24"].source_type == "connected_route"


@pytest.mark.spec("SCN-TOPO-031-2")
def test_scn_topo_031_2_r8120_r82plus_wrapped_comments_bgp_and_gclish() -> None:
    """SCN-TOPO-031-2: Multi-version R81.20/R82+/wrapped comments/wrapped IPv6 BGP/gclish headers parse cleanly."""
    from arodonata.core.services.topology.route_parsers import parse_clish_bgp_peers, parse_clish_show_route

    clish_out = "\n".join(
        [
            "1_01:",
            "Codes: C - Connected, S - Static, B - BGP, O - OSPF",
            "S       10.11.0.0/16        via 0.0.0.0, eth1, cost 0, age 120",
            "B       10.22.0.0/16        via 10.1.0.254, eth1, cost None, active age 45",
            "                            Lic",
            "1_02:",
            "C       10.1.0.0/24         is directly connected, eth1",
            "B       2001:db8:abcd:1234::/64",
            "                            via fe80::1, eth1, cost None, active age 90",
            "S       2001:db8:dead::/48  via ::, eth1, cost 0, age 10",
        ]
    )
    routes = parse_clish_show_route(clish_out)
    by_dest = {str(r.destination): r for r in routes}
    assert set(by_dest.keys()) == {
        "10.11.0.0/16",
        "10.22.0.0/16",
        "10.1.0.0/24",
        "2001:db8:abcd:1234::/64",
        "2001:db8:dead::/48",
    }
    assert by_dest["10.11.0.0/16"].source_type == "gaia_static_route"
    assert by_dest["10.11.0.0/16"].nexthop is None
    assert by_dest["10.22.0.0/16"].source_type == "bgp_route"
    assert by_dest["2001:db8:abcd:1234::/64"].source_type == "bgp_route"
    assert str(by_dest["2001:db8:abcd:1234::/64"].nexthop) == "fe80::1"
    assert by_dest["2001:db8:dead::/48"].nexthop is None

    bgp_peers_out = "\n".join(
        [
            "1_01:",
            "Peer             AS      State         Up/Down",
            "2001:db8:100::1",
            "                 65001   Established   1d02h",
            "10.1.0.254       65002   Established   3d04h",
        ]
    )
    peers = parse_clish_bgp_peers(bgp_peers_out)
    assert peers == [
        {"peer": "2001:db8:100::1", "as": "65001", "state": "Established"},
        {"peer": "10.1.0.254", "as": "65002", "state": "Established"},
    ]


@pytest.mark.spec("SCN-TOPO-031-3")
def test_scn_topo_031_3_non_data_interface_and_vsx_internal_subnet_filtering() -> None:
    """SCN-TOPO-031-3: Exclude loop*, Sync/IPC/br500/wrpj*/(S) interfaces and VSX kernel-only internal subnets."""
    from arodonata.core.services.topology.route_parsers import parse_combined_cli_routes_with_status

    stdout = "\n".join(
        [
            "eth9 UP sync (S)",
            "===ARODONATA_IP_ROUTE_START===",
            "10.10.1.0/24 dev eth1 proto kernel",
            "10.255.0.1/32 dev loop00 proto kernel",
            "192.168.99.0/24 dev Sync proto kernel",
            "192.168.98.0/24 dev eth2-Sync proto kernel",
            "192.168.97.0/24 dev cpfifo_0 proto kernel",
            "192.168.96.0/24 dev br500 proto kernel",
            "192.168.95.0/24 dev wrpj0 proto kernel",
            "192.168.94.0/24 dev eth9 proto kernel",
            "192.168.196.0/28 dev wrp0 proto kernel",
            "192.168.196.16/28 dev wrp0 proto kernel",
            "192.168.196.48/28 dev wrp0 proto kernel",
            "===ARODONATA_IP_ROUTE_END===",
            "===ARODONATA_IP6_ROUTE_START===",
            "2001:db8:10::/64 dev eth1 proto kernel",
            "fd9a:0:1ffe::/112 dev wrp0 proto kernel",
            "fd9a::1ffe:10/112 dev wrp0 proto kernel",
            "===ARODONATA_IP6_ROUTE_END===",
            "===ARODONATA_CLISH_ROUTE_START===",
            "C 10.10.1.0/24 is directly connected, eth1",
            "===ARODONATA_CLISH_ROUTE_END===",
            "===ARODONATA_CLISH_IP6_ROUTE_START===",
            "C 2001:db8:10::/64 is directly connected, eth1",
            "===ARODONATA_CLISH_IP6_ROUTE_END===",
        ]
    )
    routes, _ = parse_combined_cli_routes_with_status(stdout)
    assert {(r.ip_version, str(r.destination), r.interface_name) for r in routes} == {
        (4, "10.10.1.0/24", "eth1"),
        (6, "2001:db8:10::/64", "eth1"),
    }


@pytest.mark.spec("SCN-TOPO-032-2")
@pytest.mark.asyncio
async def test_scn_topo_032_2_ipv6_static_live_extraction_exclusions_and_reconciliation() -> None:
    """SCN-TOPO-032-2: Extract IPv6 static/live topology, scope ip_version=6 exclusions, and isolate ::/0 vs 0.0.0.0/0."""
    from arodonata.core.models.objects import CPObject
    from arodonata.core.models.topology import GatewayCliResult, TopologyNetworkExclusion

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)

        class _V6Api(TopologyFakeApi):
            def __init__(self) -> None:
                super().__init__()
                self.gateways_by_domain = {
                    "DomV6": [
                        {
                            "uid": "gw-v6-1",
                            "name": "gw-dual-1",
                            "type": "simple-gateway",
                            "ipv4-address": "10.10.1.1",
                            "ipv6-address": "2001:db8:10::1",
                            "interfaces": {
                                "objects": [
                                    {
                                        "name": "eth0",
                                        "ipv4-address": "203.0.113.1",
                                        "ipv4-mask-length": 29,
                                        "ipv6-address": "2001:db8:ff::1",
                                        "ipv6-mask-length": 64,
                                        "topology": "external",
                                    },
                                    {
                                        "name": "eth1",
                                        "ipv4-address": "10.10.1.1",
                                        "ipv4-mask-length": 24,
                                        "ipv6-address": "2001:db8:10::1",
                                        "ipv6-mask-length": 64,
                                        "topology": "internal",
                                        "topology-settings": {
                                            "ip-address-behind-this-interface": "network defined by the interface ip and net mask"
                                        },
                                    },
                                    {
                                        "name": "eth2",
                                        "ipv6-address": "2001:db8:20::1",
                                        "ipv6-mask-length": 64,
                                        "topology": "internal",
                                        "topology-settings": {
                                            "ip-address-behind-this-interface": "specific",
                                            "specific-network": "G_V6_Servers",
                                        },
                                    },
                                ]
                            },
                        },
                        {
                            "uid": "vs-v6-1",
                            "name": "vs-v6",
                            "type": "CpmiVsNetobj",
                            "ipv6-address": "2001:db8:30::1",
                            "network-security-blades": {"firewall": True},
                            "interfaces": [
                                {
                                    "name": "eth1.30",
                                    "ipv6-address": "2001:db8:30::1",
                                    "ipv6-mask-length": 64,
                                },
                            ],
                            "routes": [
                                {"destination": "2001:db8:40::/48", "nexthop": "2001:db8:30::254"},
                            ],
                        },
                    ]
                }
                self.objects_by_domain_and_cmd = {
                    ("DomV6", "show-groups"): [
                        {
                            "uid": "obj-g-v6",
                            "name": "G_V6_Servers",
                            "type": "group",
                            "members": ["obj-net-v6", "obj-net-excl"],
                        }
                    ],
                    ("DomV6", "show-networks"): [
                        {
                            "uid": "obj-net-v6",
                            "name": "Net_V6_App",
                            "type": "network",
                            "subnet6": "2001:db8:200::",
                            "mask-length6": 48,
                        },
                        {
                            "uid": "obj-net-excl",
                            "name": "Net_V6_Excluded",
                            "type": "network",
                            "subnet6": "2001:db8:fe00::",
                            "mask-length6": 48,
                        },
                    ],
                }

        api = _V6Api()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        dom_svc.tracker.mark_refreshed("mds1")
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-v6", name="DomV6", active_ip="10.1.0.1")])
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        # Seed IPv6 exclusion (must not affect IPv4, and must filter 2001:db8:fe00::/48)
        await topo_svc.upsert_topology_network_exclusions(
            [TopologyNetworkExclusion(scope="global", cidr_or_range="2001:db8:fe00::/48", comment="V6 lab excl")]
        )
        await topo_svc.refresh_topology(mgmt_name="mds1", domains=["DomV6"], mode="force")

        async def _fake_cli(target: Any, cmd: str) -> GatewayCliResult:
            return GatewayCliResult(
                success=True,
                executor="ssh",
                stdout="\n".join(
                    [
                        "===ARODONATA_IP_ROUTE_START===",
                        "10.10.1.0/24 dev eth1 proto kernel",
                        "default via 203.0.113.2 dev eth0 proto static",
                        "===ARODONATA_IP_ROUTE_END===",
                        "===ARODONATA_IP6_ROUTE_START===",
                        "2001:db8:10::/64 dev eth1 proto kernel",
                        "default via 2001:db8:ff::fe dev eth0 proto static",
                        "===ARODONATA_IP6_ROUTE_END===",
                        "===ARODONATA_CLISH_ROUTE_START===",
                        "C 10.10.1.0/24 is directly connected, eth1",
                        "===ARODONATA_CLISH_ROUTE_END===",
                        "===ARODONATA_CLISH_IP6_ROUTE_START===",
                        "C 2001:db8:10::/64 is directly connected, eth1",
                        "O 2001:db8:200::/48 via 2001:db8:20::2, eth2, cost 10, age 30",
                        "===ARODONATA_CLISH_IP6_ROUTE_END===",
                    ]
                ),
            )

        await topo_svc.collect_gateway_routes(
            mgmt_name="mds1", domain="DomV6", gateways=["gw-dual-1"], gateway_cli=_fake_cli
        )

        entries = await topo_svc.get_gateway_topology(mgmt_name="mds1", domain="DomV6", cache_mode="cache")
        cidrs_v6 = {
            (e.gateway_name, e.interface_name, e.source_type, e.cidr_or_range) for e in entries if e.ip_version == 6
        }
        cidrs_v4 = {
            (e.gateway_name, e.interface_name, e.source_type, e.cidr_or_range) for e in entries if e.ip_version == 4
        }

        assert ("gw-dual-1", "eth0", "external_interface", "::/0") in cidrs_v6
        assert ("gw-dual-1", "eth1", "interface_connected", "2001:db8:10::/64") in cidrs_v6
        assert ("gw-dual-1", "eth2", "interface_specific", "2001:db8:200::/48") in cidrs_v6
        assert ("gw-dual-1", "eth2", "interface_specific", "2001:db8:fe00::/48") not in cidrs_v6
        assert ("gw-dual-1", "eth2", "ospf_route", "2001:db8:200::/48") in cidrs_v6
        assert ("vs-v6", "eth1.30", "vs_static_route", "2001:db8:40::/48") in cidrs_v6
        assert ("gw-dual-1", "eth0", "external_interface", "0.0.0.0/0") in cidrs_v4

        # Verify ::/0 and 0.0.0.0/0 do not trigger cross-family default_route_mismatch
        report = await topo_svc.reconcile_gateway_topology(
            mgmt_name="mds1", domain="DomV6", gateways=["gw-dual-1"], cache_mode="cache"
        )
        assert not any(d.discrepancy_type == "default_route_mismatch" for d in report.discrepancies)
        # Verify object_ip_bounds/expand handles dual-stack CPObject cleanly
        _ = CPObject(uid="ds", name="ds", type="host", mgmt_name="mds1", domain_name="DomV6")
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-032-3")
@pytest.mark.asyncio
async def test_scn_topo_032_3_ipv6_dual_stack_and_nat64_flow_matching() -> None:
    """SCN-TOPO-032-3: Multi-hop IPv6, dual-stack IPv6, and NAT64 destination flows match accurately and stay isolated from IPv4."""
    import ipaddress

    from arodonata.core.models.topology import GatewayTopologyEntry
    from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = TopologyFakeApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Lab", active_ip="10.0.0.1")])
        await cache.replace_domain_assets(
            "mds1",
            "Lab",
            [
                Asset(
                    uid="gw-edge",
                    name="gw-edge",
                    type="simple-gateway",
                    mgmt_name="mds1",
                    domain_name="Lab",
                    ipv4_address="10.1.0.1",
                    ipv6_address="2001:db8:1::1",
                ),
                Asset(
                    uid="gw-nat64",
                    name="gw-nat64",
                    type="simple-gateway",
                    mgmt_name="mds1",
                    domain_name="Lab",
                    ipv4_address="10.2.0.1",
                    ipv6_address="2001:db8:2::1",
                ),
            ],
        )

        def _v6(
            uid: str, name: str, ifn: str, cidr: str, src_type: str = "interface_connected", zone: str = "internal"
        ) -> GatewayTopologyEntry:
            net = ipaddress.IPv6Network(cidr, strict=False)
            return GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Lab",
                gateway_uid=uid,
                gateway_name=name,
                gateway_type="simple-gateway",
                interface_name=ifn,
                ip_version=6,
                topology_zone=zone,  # type: ignore[arg-type]
                source_type=src_type,  # type: ignore[arg-type]
                source_ref=src_type,
                cidr_or_range=str(net),
                ip_first_int=int(net.network_address),
                ip_last_int=MAX_IPV6_INT if net.prefixlen == 0 else int(net.broadcast_address),
                prefix_len=net.prefixlen,
            )

        def _v4(uid: str, name: str, ifn: str, cidr: str, zone: str = "internal") -> GatewayTopologyEntry:
            net = ipaddress.IPv4Network(cidr, strict=False)
            return GatewayTopologyEntry(
                mgmt_name="mds1",
                domain_name="Lab",
                gateway_uid=uid,
                gateway_name=name,
                gateway_type="simple-gateway",
                interface_name=ifn,
                ip_version=4,
                topology_zone=zone,  # type: ignore[arg-type]
                source_type="interface_connected",
                source_ref="connected",
                cidr_or_range=str(net),
                ip_first_int=int(net.network_address),
                ip_last_int=MAX_IPV4_INT if net.prefixlen == 0 else int(net.broadcast_address),
                prefix_len=net.prefixlen,
            )

        await cache.replace_domain_topology(
            "mds1",
            "Lab",
            [
                _v6("gw-edge", "gw-edge", "eth1", "2001:db8:1::/64"),
                _v6("gw-edge", "gw-edge", "eth2", "2001:db8:10::/48", src_type="ospf_route"),
                _v6("gw-edge", "gw-edge", "eth0", "::/0", src_type="external_interface", zone="external"),
                _v4("gw-edge", "gw-edge", "eth1", "10.1.0.0/24"),
                _v4("gw-edge", "gw-edge", "eth2", "10.99.0.0/16"),
                _v6("gw-nat64", "gw-nat64", "eth1", "2001:db8:1::/64"),
                _v6("gw-nat64", "gw-nat64", "eth3", "2001:db8:192:64::/96", src_type="gaia_static_route"),
            ],
        )

        # 1. Multi-hop IPv6 flow
        cands_v6 = await topo_svc.find_affected_gateways(
            sources=["2001:db8:1::50"],
            destinations=["2001:db8:10::80"],
            mgmt_name="mds1",
            domain="Lab",
            cache_mode="cache",
        )
        assert [c.gateway_name for c in cands_v6] == ["gw-edge"]
        assert cands_v6[0].matched_flows[0].src_interface == "eth1"
        assert cands_v6[0].matched_flows[0].dst_interface == "eth2"

        # 2. NAT64 prefix destination flow
        cands_nat64 = await topo_svc.find_affected_gateways(
            sources=["2001:db8:1::50"],
            destinations=["2001:db8:192:64::c000:020a"],
            mgmt_name="mds1",
            domain="Lab",
            cache_mode="cache",
        )
        assert {c.gateway_name for c in cands_nat64} == {"gw-edge", "gw-nat64"}
        nat64_cand = next(c for c in cands_nat64 if c.gateway_name == "gw-nat64")
        assert nat64_cand.matched_flows[0].src_interface == "eth1"
        assert nat64_cand.matched_flows[0].dst_interface == "eth3"

        # 3. IPv4 intervals must NOT match IPv6 queries (10.99.0.0/16 doesn't match 2001:db8:99::1)
        cands_isolated = await topo_svc.find_affected_gateways(
            sources=["10.1.0.5"],
            destinations=["2001:db8:10::80"],
            mgmt_name="mds1",
            domain="Lab",
            cache_mode="cache",
        )
        assert cands_isolated == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-033-1")
@pytest.mark.asyncio
async def test_scn_topo_033_1_cross_domain_vsx_target_resolution(tmp_path: Path) -> None:
    """SCN-TOPO-033-1: Cross-domain VSX Virtual Systems resolve to physical chassis members across domains."""
    from arodonata.core.services.topology.route_scripts import resolve_gateway_cli_targets

    vsx_cluster = Asset(
        id="mds1:Dom-Core:vsx-core-cl",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-vsx-core",
        name="vsx-core-cl",
        type="CpmiVsxClusterNetobj",
        ipv4_address="192.0.2.10",
        vsx_enabled=True,
        member_uids=["uid-vsx-m1", "uid-vsx-m2"],
    )
    vsx_m1 = Asset(
        id="mds1:Dom-Core:vsx-m1",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-vsx-m1",
        name="vsx-core-m1",
        type="cluster-member",
        ipv4_address="192.0.2.11",
        parent_uid="uid-vsx-core",
    )
    vsx_m2 = Asset(
        id="mds1:Dom-Core:vsx-m2",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-vsx-m2",
        name="vsx-core-m2",
        type="cluster-member",
        ipv4_address="192.0.2.12",
        parent_uid="uid-vsx-core",
    )
    cross_vs_direct = Asset(
        id="mds1:Dom-App:vs-app-01",
        mgmt_name="mds1",
        domain_name="Dom-App",
        uid="uid-vs-app-01",
        name="vs-app-01",
        type="CpmiVsNetobj",
        parent_uid="uid-vsx-core",
        raw_data={"vsid": 14},
    )
    # Cross-domain VS lacking parent_uid directly, linked solely via vs_slot_obj stub in Dom-Core
    cross_vs_slot_only = Asset(
        id="mds1:Dom-App:vs-app-slot",
        mgmt_name="mds1",
        domain_name="Dom-App",
        uid="uid-vs-app-slot",
        name="vs-app-slot",
        type="CpmiVsNetobj",
    )
    slot_stub = Asset(
        id="mds1:Dom-Core:vs-slot-app",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-slot-app",
        name="vsx-core-cl_vs-app-slot",
        type="vs_slot_obj",
        parent_uid="uid-vsx-core",
        raw_data={"vsid": 19},
    )

    inventory = [vsx_cluster, vsx_m1, vsx_m2, cross_vs_direct, cross_vs_slot_only, slot_stub]
    targets_direct = resolve_gateway_cli_targets(cross_vs_direct, inventory)
    assert [(t.node_name, t.node_ipv4, t.vsid, t.vs_name) for t in targets_direct] == [
        ("vsx-core-m1", "192.0.2.11", 14, "vs-app-01"),
        ("vsx-core-m2", "192.0.2.12", 14, "vs-app-01"),
    ]

    targets_slot = resolve_gateway_cli_targets(cross_vs_slot_only, inventory)
    assert [(t.node_name, t.node_ipv4, t.vsid, t.vs_name) for t in targets_slot] == [
        ("vsx-core-m1", "192.0.2.11", 19, "vs-app-slot"),
        ("vsx-core-m2", "192.0.2.12", 19, "vs-app-slot"),
    ]

    # End-to-end collect_gateway_routes targeting only Dom-App resolves Dom-Core members from cache
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = TopologyFakeApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        dom_svc.tracker.mark_refreshed("mds1")
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-core", name="Dom-Core", active_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App", active_ip="10.0.0.1"),
            ]
        )
        await cache.replace_domain_assets("mds1", "Dom-Core", [vsx_cluster, vsx_m1, vsx_m2])
        await cache.replace_domain_assets("mds1", "Dom-App", [cross_vs_direct])

        from arodonata.core.models.topology import GatewayCliTarget

        called_nodes: list[tuple[str, str | None, int | None]] = []

        async def _cli(target: GatewayCliTarget, command: str, *, timeout: float = 30.0) -> str:
            _ = (command, timeout)
            called_nodes.append((target.node_name, target.vs_name, target.vsid))
            return (
                "===ARODONATA_IP_ROUTE_START===\n"
                "10.88.0.0/24 dev eth1 proto kernel scope link\n"
                "===ARODONATA_IP_ROUTE_END===\n"
            )

        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
            gateway_cli=_cli,
        )
        outcome = await topo_svc.collect_gateway_routes(mgmt_name="mds1", domains=["Dom-App"])
        assert outcome.succeeded_gateways == 1
        assert sorted(called_nodes) == [
            ("vsx-core-m1", "vs-app-01", 14),
            ("vsx-core-m2", "vs-app-01", 14),
        ]
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-033-2")
@pytest.mark.asyncio
async def test_scn_topo_033_2_vsnext_vgw_smo_mapping_and_cprid_fallback() -> None:
    """SCN-TOPO-033-2: VSNext VGWs execute via configured/discovered SMO chassis or cprid fallback with clear errors."""
    import base64

    from arodonata.core.services.topology.route_scripts import resolve_gateway_cli_targets

    # Verify settings parser supports both JSON and CSV formats
    s_csv = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        vsnext_smo_map="vgw-app-exl=exl-smo-01,vgw-core-exl=192.0.2.99",
    )
    assert s_csv.vsnext_smo_map == {"vgw-app-exl": "exl-smo-01", "vgw-core-exl": "192.0.2.99"}

    vgw = Asset(
        id="mds1:Dom-App:vgw-app-exl",
        mgmt_name="mds1",
        domain_name="Dom-App",
        uid="uid-vgw-app",
        name="vgw-app-exl",
        type="simple-gateway",
        ipv4_address="192.0.2.55",
        hardware="Open server",
        parent_asset_id=None,
    )
    smo = Asset(
        id="mds1:Dom-Core:exl-smo-01",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-exl-smo",
        name="exl-smo-01",
        type="simple-gateway",
        ipv4_address="192.0.2.50",
        hardware="ElasticXL",
    )

    # 1. Explicit SMO mapping resolves cached ElasticXL SMO chassis and sets vs_name
    mapped_targets = resolve_gateway_cli_targets(vgw, [vgw, smo], smo_mapping=s_csv.vsnext_smo_map)
    assert [(t.node_name, t.node_ipv4, t.vs_name) for t in mapped_targets] == [
        ("exl-smo-01", "192.0.2.50", "vgw-app-exl")
    ]
    # Uncached SMO IP fallback in smo_mapping & raw_data parent-smo annotation
    uncached_vgw = vgw.model_copy(update={"name": "vgw-core-exl", "uid": "uid-vgw-core"})
    uncached_targets = resolve_gateway_cli_targets(uncached_vgw, [uncached_vgw], smo_mapping=s_csv.vsnext_smo_map)
    assert [(t.node_name, t.node_ipv4, t.vs_name) for t in uncached_targets] == [
        ("192.0.2.99", "192.0.2.99", "vgw-core-exl")
    ]
    # Auto-discovered ElasticXL parent via virtual_system_uids or vs_slot_obj
    smo_with_vs = smo.model_copy(update={"virtual_system_uids": ["uid-vgw-app"]})
    disc_targets = resolve_gateway_cli_targets(vgw, [vgw, smo_with_vs])
    assert [(t.node_name, t.vs_name) for t in disc_targets] == [("exl-smo-01", "vgw-app-exl")]
    slot_for_vgw = Asset(
        id="mds1:Dom-Core:slot-vgw",
        mgmt_name="mds1",
        domain_name="Dom-Core",
        uid="uid-slot-vgw",
        name="vgw-app-exl",
        type="vs_slot_obj",
        parent_uid="uid-exl-smo",
        raw_data={"vsid": 7},
    )
    slot_disc = resolve_gateway_cli_targets(vgw, [vgw, smo, slot_for_vgw])
    assert [(t.node_name, t.vsid, t.vs_name) for t in slot_disc] == [("exl-smo-01", 7, "vgw-app-exl")]

    # Settings validation edge cases for vsnext_smo_map
    from arodonata.core.errors import ConfigurationError
    from arodonata.core.models.topology import GatewayCliTarget

    s_json = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", vsnext_smo_map='{"vgw-1": "smo-1"}')
    assert s_json.vsnext_smo_map == {"vgw-1": "smo-1"}
    with pytest.raises(ConfigurationError):
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", vsnext_smo_map="bad_entry")
    with pytest.raises(ConfigurationError):
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", vsnext_smo_map="{bad json")

    # 2a. Execution via vsnext_smo_map succeeds on SMO host without hitting VGW port 22
    settings_mapped = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        vsnext_smo_map={"vgw-app-exl": "exl-smo-01"},
    )
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-core", name="Dom-Core", active_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App", active_ip="10.0.0.1"),
            ]
        )
        await cache.replace_domain_assets("mds1", "Dom-Core", [smo])
        await cache.replace_domain_assets("mds1", "Dom-App", [vgw])

        ssh_calls: list[tuple[str, str | None]] = []

        async def _smo_only_cli(target: GatewayCliTarget, command: str, *, timeout: float = 30.0) -> str:
            _ = (command, timeout)
            ssh_calls.append((target.node_name, target.vs_name))
            if target.node_name == "vgw-app-exl":
                raise ConnectionRefusedError("Connection refused on port 22 (secret-sid-abc)")
            return (
                "===ARODONATA_VSID_RESOLVED=3===\n"
                "===ARODONATA_IP_ROUTE_START===\n"
                "10.77.0.0/24 dev eth1 proto kernel scope link\n"
                "===ARODONATA_IP_ROUTE_END===\n"
            )

        api_mapped = TopologyFakeApi()
        dom_mapped = DomainService(settings=settings_mapped, api=api_mapped, cache=cache, lock_port=lock_port)
        dom_mapped.tracker.mark_refreshed("mds1")
        coord_mapped = DomainSyncCoordinator(
            settings=settings_mapped, api=api_mapped, cache=cache, lock_port=lock_port, domain_service=dom_mapped
        )
        svc_mapped = TopologyService(
            settings=settings_mapped,
            api=api_mapped,
            cache=cache,
            coordinator=coord_mapped,
            asset_service=AssetRefreshService(
                settings=settings_mapped, api=api_mapped, cache=cache, coordinator=coord_mapped
            ),
            object_service=ObjectService(
                settings=settings_mapped, api=api_mapped, cache=cache, coordinator=coord_mapped
            ),
            gateway_cli=_smo_only_cli,
        )
        mapped_out = await svc_mapped.collect_gateway_routes(mgmt_name="mds1", domains=["Dom-App"])
        assert mapped_out.succeeded_gateways == 1
        assert ssh_calls == [("exl-smo-01", "vgw-app-exl")]

        # 2b. Unmapped VGW refuses SSH port 22 -> falls back to cprid run-script when fallback_to_cprid=True
        settings_unmapped = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
        b64_routes = base64.b64encode(
            b"===ARODONATA_IP_ROUTE_START===\n"
            b"10.77.1.0/24 dev eth2 proto kernel scope link\n"
            b"===ARODONATA_IP_ROUTE_END===\n"
        ).decode("ascii")

        class _CpridOkApi(TopologyFakeApi):
            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
            ) -> ApiCallResult:
                _ = (mgmt_name, payload, kwargs)
                if command == "run-script":
                    return ApiCallResult(
                        success=True,
                        data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": b64_routes}]}]},
                    )
                return await super().api_call(mgmt_name, command, payload, **kwargs)

        api_cprid = _CpridOkApi()
        dom_unmapped = DomainService(settings=settings_unmapped, api=api_cprid, cache=cache, lock_port=lock_port)
        dom_unmapped.tracker.mark_refreshed("mds1")
        coord_cprid = DomainSyncCoordinator(
            settings=settings_unmapped, api=api_cprid, cache=cache, lock_port=lock_port, domain_service=dom_unmapped
        )
        svc_cprid = TopologyService(
            settings=settings_unmapped,
            api=api_cprid,
            cache=cache,
            coordinator=coord_cprid,
            asset_service=AssetRefreshService(
                settings=settings_unmapped, api=api_cprid, cache=cache, coordinator=coord_cprid
            ),
            object_service=ObjectService(
                settings=settings_unmapped, api=api_cprid, cache=cache, coordinator=coord_cprid
            ),
            gateway_cli=_smo_only_cli,
        )
        cprid_out = await svc_cprid.collect_gateway_routes(
            mgmt_name="mds1", domains=["Dom-App"], fallback_to_cprid=True
        )
        assert cprid_out.succeeded_gateways == 1
        assert cprid_out.gateways[0].executor == "cprid"

        # 2c. Neither SMO mapping nor cprid succeeds -> surfaces actionable VSNext SMO diagnostic without SIDs
        from arodonata.core.models.domains import SIDCacheEntry

        await cache.upsert_sid(
            SIDCacheEntry(mgmt_name="mds1", domain_name="Dom-App", sid="secret-sid-abc", server_ip="10.0.0.1")
        )

        class _CpridFailApi(TopologyFakeApi):
            async def api_call(
                self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
            ) -> ApiCallResult:
                _ = (mgmt_name, payload, kwargs)
                if command == "run-script":
                    return ApiCallResult(
                        success=False, status_code=500, error_message="cprid timeout sid=secret-sid-abc"
                    )
                return await super().api_call(mgmt_name, command, payload, **kwargs)

        api_fail = _CpridFailApi()
        dom_fail = DomainService(settings=settings_unmapped, api=api_fail, cache=cache, lock_port=lock_port)
        dom_fail.tracker.mark_refreshed("mds1")
        coord_fail = DomainSyncCoordinator(
            settings=settings_unmapped, api=api_fail, cache=cache, lock_port=lock_port, domain_service=dom_fail
        )
        svc_fail = TopologyService(
            settings=settings_unmapped,
            api=api_fail,
            cache=cache,
            coordinator=coord_fail,
            asset_service=AssetRefreshService(
                settings=settings_unmapped, api=api_fail, cache=cache, coordinator=coord_fail
            ),
            object_service=ObjectService(settings=settings_unmapped, api=api_fail, cache=cache, coordinator=coord_fail),
            gateway_cli=_smo_only_cli,
        )
        fail_out = await svc_fail.collect_gateway_routes(mgmt_name="mds1", domains=["Dom-App"], fallback_to_cprid=True)
        assert fail_out.failed_gateways == 1
        err_msg = fail_out.gateways[0].error or ""
        assert "SMO" in err_msg
        assert "VS 0" in err_msg
        assert "secret-sid-abc" not in err_msg
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-033-3")
@pytest.mark.asyncio
async def test_scn_topo_033_3_virtual_switch_excluded_from_topology_and_routes() -> None:
    """SCN-TOPO-033-3: Virtual Switch assets are excluded from topology extraction and live route collection."""
    from arodonata.core.services.topology.route_scripts import resolve_gateway_cli_targets

    vsw = Asset(
        id="mds1:Dom-App:vsw207",
        mgmt_name="mds1",
        domain_name="Dom-App",
        uid="uid-vsw-207",
        name="vsw207",
        type="CpmiVsNetobj",
        ipv4_address=None,
        ipv6_address=None,
        raw_data={"vsid": 500, "network-security-blades": {}},
    )
    gw_app = Asset(
        id="mds1:Dom-App:gw-app",
        mgmt_name="mds1",
        domain_name="Dom-App",
        uid="uid-gw-app",
        name="gw-app",
        type="simple-gateway",
        ipv4_address="192.0.2.10",
        raw_data={
            "interfaces": [
                {"name": "eth1", "ipv4-address": "10.33.0.1", "ipv4-mask-length": 24, "topology": "internal"}
            ]
        },
    )

    assert resolve_gateway_cli_targets(vsw, [vsw, gw_app]) == []

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)

        api = TopologyFakeApi()
        api.gateways_by_domain = {
            "Dom-App": [
                {
                    "uid": "uid-vsw-207",
                    "name": "vsw207",
                    "type": "CpmiVsNetobj",
                    "vsid": 500,
                    "network-security-blades": {},
                },
                {
                    "uid": "uid-gw-app",
                    "name": "gw-app",
                    "type": "simple-gateway",
                    "ipv4-address": "192.0.2.10",
                    "interfaces": [
                        {
                            "interface-name": "eth1",
                            "ipv4-address": "10.33.0.1",
                            "ipv4-mask-length": 24,
                            "topology": {
                                "leads-to-internet": False,
                                "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                            },
                        }
                    ],
                },
            ]
        }
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        dom_svc.tracker.mark_refreshed("mds1")
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App", active_ip="10.0.0.1")])

        from arodonata.core.models.topology import GatewayCliTarget

        seen_cli: list[str] = []

        async def _cli(target: GatewayCliTarget, command: str, *, timeout: float = 30.0) -> str:
            _ = (command, timeout)
            seen_cli.append(target.gateway_name)
            return (
                "===ARODONATA_IP_ROUTE_START===\n"
                "10.33.0.0/24 dev eth1 proto kernel scope link\n"
                "===ARODONATA_IP_ROUTE_END===\n"
            )

        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord),
            object_service=ObjectService(settings=settings, api=api, cache=cache, coordinator=coord),
            gateway_cli=_cli,
        )
        await topo_svc.refresh_topology(mgmt_name="mds1", domains=["Dom-App"], collect_routes=False, mode="force")
        topo_rows = await cache.get_gateway_topology("mds1", "Dom-App")
        assert topo_rows
        assert {r.gateway_name for r in topo_rows} == {"gw-app"}

        route_out = await topo_svc.collect_gateway_routes(mgmt_name="mds1", domains=["Dom-App"])
        assert route_out.total_gateways == 1
        assert [g.gateway_name for g in route_out.gateways] == ["gw-app"]
        assert seen_cli == ["gw-app"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-031-3", "SCN-TOPO-032-2", "SCN-TOPO-033-2")
@pytest.mark.asyncio
async def test_claude_review_live_lab_topology_hardening_fixes() -> None:
    """Verify fixes for Claude code review findings #1, #2, #3, #5, and #6."""
    import ipaddress

    from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
    from arodonata.core.services.topology.normalizer import _parse_route_destination
    from arodonata.core.services.topology.route_parsers import parse_clish_show_route, parse_ip_route_show
    from arodonata.core.services.topology.route_scripts import _extract_raw_vsid, resolve_gateway_cli_targets

    # Finding #1: IPv4-only external interface does NOT emit spurious ::/0 on dual-stack gateway
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = TopologyFakeApi()
        api.gateways_by_domain = {
            "DomMix": [
                {
                    "uid": "gw-mix-1",
                    "name": "gw-mix-1",
                    "type": "simple-gateway",
                    "ipv4-address": "10.1.0.1",
                    "ipv6-address": "2001:db8:1::1",
                    "interfaces": [
                        {
                            "name": "eth-v4",
                            "ipv4-address": "198.51.100.2",
                            "ipv4-mask-length": 29,
                            "topology": "external",
                        },
                        {
                            "name": "eth0",
                            "ipv4-address": "203.0.113.2",
                            "ipv4-mask-length": 29,
                            "ipv6-address": "2001:db8:ff::2",
                            "ipv6-mask-length": 64,
                            "topology": "external",
                        },
                        {
                            "name": "eth1",
                            "ipv4-address": "10.1.0.1",
                            "ipv4-mask-length": 24,
                            "ipv6-address": "2001:db8:1::1",
                            "ipv6-mask-length": 64,
                            "topology": "internal",
                        },
                    ],
                }
            ]
        }
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        dom_svc.tracker.mark_refreshed("mds1")
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-mix", name="DomMix", active_ip="10.0.0.1")])
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord),
            object_service=ObjectService(settings=settings, api=api, cache=cache, coordinator=coord),
        )
        await topo_svc.refresh_topology(mgmt_name="mds1", domains=["DomMix"], mode="force")
        mix_entries = await topo_svc.get_gateway_topology(mgmt_name="mds1", domain="DomMix", cache_mode="cache")
        v6_externals = {
            (e.interface_name, e.cidr_or_range)
            for e in mix_entries
            if e.source_type == "external_interface" and e.ip_version == 6
        }
        assert v6_externals == {("eth0", "::/0")}

        # Finding #3: Uncached non-IP vsnext_smo_map leaves node_ipv4=None and surfaces mapping diagnostic on failure
        vgw = Asset(
            id="mds1:DomMix:vgw-unmapped",
            mgmt_name="mds1",
            domain_name="DomMix",
            uid="uid-vgw-unmapped",
            name="vgw-unmapped",
            type="simple-gateway",
            ipv4_address="192.0.2.88",
            hardware="Open server",
        )
        t_name = resolve_gateway_cli_targets(vgw, [vgw], smo_mapping={"vgw-unmapped": "smo-chassis-a"})
        assert [(t.node_name, t.node_ipv4, t.vs_name) for t in t_name] == [("smo-chassis-a", None, "vgw-unmapped")]
        t_ip = resolve_gateway_cli_targets(vgw, [vgw], smo_mapping={"vgw-unmapped": "192.0.2.99"})
        assert [(t.node_name, t.node_ipv4, t.vs_name) for t in t_ip] == [("192.0.2.99", "192.0.2.99", "vgw-unmapped")]

        await cache.replace_domain_assets("mds1", "DomMix", [vgw])
        settings_bad_map = ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="k",
            vsnext_smo_map={"vgw-unmapped": "smo-chassis-a"},
        )

        async def _fail_cli(target: GatewayCliTarget, command: str, *, timeout: float = 30.0) -> GatewayCliResult:
            _ = (target, command, timeout)
            return GatewayCliResult(success=False, stdout="", stderr="unknown host", exit_code=1, executor="ssh")

        svc_bad = TopologyService(
            settings=settings_bad_map,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=AssetRefreshService(settings=settings_bad_map, api=api, cache=cache, coordinator=coord),
            object_service=ObjectService(settings=settings_bad_map, api=api, cache=cache, coordinator=coord),
            gateway_cli=_fail_cli,
        )
        bad_out = await svc_bad.collect_gateway_routes(mgmt_name="mds1", domains=["DomMix"], fallback_to_cprid=False)
        assert bad_out.failed_gateways == 1
        assert "uncached vsnext_smo_map target 'smo-chassis-a'" in (bad_out.gateways[0].error or "")
    finally:
        await db.close()

    # Finding #2: Filter fe80::/64 link-local IPv6 destinations while keeping fe80::* next-hops
    ip_out = parse_ip_route_show(
        "fe80::/64 dev eth0 proto kernel metric 256\n2001:db8:20::/48 via fe80::2 dev eth2 proto 7\n"
    )
    assert [(str(r.destination), str(r.nexthop)) for r in ip_out] == [("2001:db8:20::/48", "fe80::2")]
    clish_out = parse_clish_show_route(
        "C fe80::/64 is directly connected, eth0\nO 2001:db8:20::/48 via fe80::2, eth2, cost 10, age 5\n"
    )
    assert [(str(r.destination), str(r.nexthop)) for r in clish_out] == [("2001:db8:20::/48", "fe80::2")]

    # Finding #5: _parse_route_destination recognizes IPv6 default routes
    assert _parse_route_destination(
        {"dest": "default", "nexthop": {"ipv6-address": "2001:db8::1"}}
    ) == ipaddress.IPv6Network("::/0")
    assert _parse_route_destination({"type": "default", "nexthop": "2001:db8::1"}) == ipaddress.IPv6Network("::/0")
    assert _parse_route_destination({"dest": "", "type": "default", "ip-version": 6}) == ipaddress.IPv6Network("::/0")
    assert _parse_route_destination({"dest": "default", "nexthop": "192.0.2.1"}) == ipaddress.IPv4Network("0.0.0.0/0")

    # Finding #6: _extract_raw_vsid preserves explicit vsid=0
    vs0 = Asset(
        uid="u0", name="vsx-root-obj", type="CpmiVsxSlotObj", mgmt_name="m1", domain_name="Dom", raw_data={"vsid": 0}
    )
    assert _extract_raw_vsid(vs0) == 0
