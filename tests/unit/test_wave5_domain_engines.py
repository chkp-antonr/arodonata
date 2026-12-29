"""Wave 5 regression tests: CPCRUD virtual overlay coherency, rulebase shared BFS, and decomposition parity."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from arodonata import cpcrud as cpcrud_pkg
from arodonata import reports as reports_pkg
from arodonata import rulebase as rulebase_pkg
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.errors import REDACTED_PLACEHOLDER
from arodonata.core.events import DomainSyncProgressEvent, SyncProgressEvent
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import RulebasePackageLayerEntry
from arodonata.core.models.services import CPService
from arodonata.cpcrud import executor as executor_mod
from arodonata.cpcrud import planner as planner_mod
from arodonata.cpcrud import state_reader as state_reader_mod
from arodonata.cpcrud.executor import Executor, resolve_allowlisted_command
from arodonata.cpcrud.models import Outcome
from arodonata.cpcrud.planner import LOOKUP_ERROR_PREFIX, Planner
from arodonata.cpcrud.state_reader import HybridStateReader, StateLookupError, normalize_mask_length
from arodonata.reports import collector as reports_collector_mod
from arodonata.reports import renderer as reports_renderer_mod
from arodonata.reports.collector import collect_change_report, is_bare_uid
from arodonata.reports.models import OwnedSession, RangeScope, SessionScope
from arodonata.reports.renderer import build_change_report, render_change_report
from arodonata.rulebase import collector as rulebase_collector_mod
from arodonata.rulebase import refresh as rulebase_refresh_mod
from arodonata.rulebase.models import PolicyPackageInfo
from arodonata.rulebase.refresh import RulebaseRefreshService

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_ROOT = _REPO_ROOT / "src" / "arodonata"


class _OverlayFakeApi:
    """Minimal `ApiPort` double supporting head stamps, cold lookups, and `dns-domain` leading-dot checks."""

    def __init__(self, *, dns_domains: dict[str, dict[str, Any]] | None = None) -> None:
        self.published_uid = "pub-wave5-1"
        self.published_iso = "2026-11-19T12:00:00Z"
        self.dns_domains = dict(dns_domains or {})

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
        req = dict(payload or {})
        if command == "show-last-published-session":
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )
        if command == "show-dns-domain":
            target = str(req.get("name") or req.get("uid") or "")
            if target in self.dns_domains:
                return ApiCallResult(success=True, data=dict(self.dns_domains[target]))
        if command == "show-access-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "layer-net",
                    "name": str(req.get("name") or "Network"),
                    "total": 0,
                    "to": 0,
                    "rulebase": [],
                },
            )
        return ApiCallResult(
            success=False,
            status_code=404,
            error_code="generic_err_object_not_found",
            error_message="Requested object not found",
        )

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sid-wave5", "10.0.0.1"

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


async def _seed_all_fresh(
    cache: SqlCacheAdapter,
    *,
    objects: list[CPObject] | None = None,
    services: list[CPService] | None = None,
    session_uid: str = "pub-wave5-1",
    cold_object_types: set[str] | None = None,
) -> None:
    pub_at = datetime(2026, 11, 19, 12, 0, 0)
    if objects:
        await cache.upsert_objects(objects)
    if services:
        await cache.upsert_services(services)
    for obj_type in ("host", "network", "address-range", "dns-domain", "group", "application-site"):
        if cold_object_types and obj_type in cold_object_types:
            continue
        for dom_name in ("Corp", "Global"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom_name,
                    scope="objects",
                    item_type=obj_type,
                    last_session_uid=session_uid,
                    last_published_at=pub_at,
                    status="ok",
                )
            )
    for svc_type in ("service-tcp", "service-udp", "service-icmp", "service-icmp6", "service-other", "service-group"):
        for dom_name in ("Corp", "Global"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom_name,
                    scope="services",
                    item_type=svc_type,
                    last_session_uid=session_uid,
                    last_published_at=pub_at,
                    status="ok",
                )
            )


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-003-6")
async def test_planner_group_and_service_group_update_overlay_coherency_and_rename() -> None:
    """SCN-CPCRUD-003-6: Group and service-group UPDATEs update the virtual overlay for downstream template steps."""
    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        await _seed_all_fresh(
            cache,
            objects=[
                CPObject(
                    uid="u-h1", name="H1", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.1"
                ),
                CPObject(
                    uid="u-h2", name="H2", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.2"
                ),
                CPObject(
                    uid="u-h3", name="H3", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.3"
                ),
                CPObject(
                    uid="u-h4", name="H4", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.0.0.4"
                ),
                CPObject(
                    uid="u-grp",
                    name="grp-web",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["u-h1", "u-h2"],
                    comments="initial",
                    raw_data={
                        "uid": "u-grp",
                        "name": "grp-web",
                        "type": "group",
                        "members": [{"uid": "u-h1", "name": "H1"}, {"uid": "u-h2", "name": "H2"}],
                        "comments": "initial",
                    },
                ),
            ],
            services=[
                CPService(
                    uid="u-s1", name="TCP_80", type="service-tcp", mgmt_name="mds1", domain_name="Corp", port="80"
                ),
                CPService(
                    uid="u-s2", name="TCP_443", type="service-tcp", mgmt_name="mds1", domain_name="Corp", port="443"
                ),
                CPService(
                    uid="u-sg",
                    name="sg-app",
                    type="service-group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["u-s1"],
                    raw_data={
                        "uid": "u-sg",
                        "name": "sg-app",
                        "type": "service-group",
                        "members": [{"uid": "u-s1", "name": "TCP_80"}],
                    },
                ),
            ],
        )

        api = _OverlayFakeApi()
        planner = Planner(api=api, cache=cache)
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {
                        "id": "g-upd-1",
                        "type": "group",
                        "operation": "set",
                        "name": "grp-web",
                        "new-name": "grp-web-v2",
                        "members": {"add": ["H3"], "remove": ["H1"]},
                        "comments": "updated",
                    },
                    {
                        "id": "g-upd-2",
                        "type": "group",
                        "operation": "set",
                        "name": "grp-web-v2",
                        "members": {"add": ["H3", "H4"]},
                        "comments": "updated",
                    },
                    {
                        "id": "g-noop",
                        "type": "group",
                        "operation": "present",
                        "name": "grp-web-v2",
                        "members": ["H2", "H3", "H4"],
                        "comments": "updated",
                    },
                    {
                        "id": "sg-upd-1",
                        "type": "service-group",
                        "operation": "set",
                        "name": "sg-app",
                        "new-name": "sg-app-v2",
                        "members": {"add": ["TCP_443"], "remove": ["TCP_80"]},
                    },
                    {
                        "id": "sg-upd-2",
                        "type": "service-group",
                        "operation": "set",
                        "name": "sg-app-v2",
                        "members": {"add": ["TCP_443", "TCP_8443"]},
                    },
                    {
                        "id": "rule-uses-renamed",
                        "type": "access-rule",
                        "layer": "Network",
                        "name": "Allow App",
                        "source": ["grp-web"],
                        "destination": ["Any"],
                        "service": ["sg-app"],
                        "action": "Accept",
                    },
                    {
                        "id": "g-stale-old-name",
                        "type": "group",
                        "operation": "set",
                        "name": "grp-web",
                        "comments": "should-fail",
                    },
                ],
            }
        )

        by_id = {a.action_id: a for a in plan.actions}

        assert by_id["g-upd-1"].outcome == Outcome.UPDATE
        assert by_id["g-upd-1"].resolved_name == "grp-web-v2"

        # Step 2 sees post-Step-1 overlay: H3 already added, comments already updated -> only H4 is added!
        assert by_id["g-upd-2"].outcome == Outcome.UPDATE
        assert by_id["g-upd-2"].payload["members"] == {"add": ["H4"]}
        assert "comments" not in by_id["g-upd-2"].payload
        assert by_id["g-upd-2"].prior_state is not None
        assert by_id["g-upd-2"].prior_state["members"] == ["H2", "H3"]

        # Step 3 sees full post-Step-2 group state and plans UNCHANGED.
        assert by_id["g-noop"].outcome == Outcome.UNCHANGED

        # Old name is tombstoned by rename, so strict set on old name fails closed.
        assert by_id["g-stale-old-name"].outcome == Outcome.ERROR

        # Service-group update + follow-up delta work identically.
        assert by_id["sg-upd-1"].outcome == Outcome.UPDATE
        assert by_id["sg-upd-1"].resolved_name == "sg-app-v2"
        assert by_id["sg-upd-2"].outcome == Outcome.UPDATE
        assert by_id["sg-upd-2"].payload["members"] == {"add": ["TCP_8443"]}
        assert by_id["sg-upd-2"].prior_state is not None
        assert by_id["sg-upd-2"].prior_state["members"] == ["TCP_443"]

        # Downstream rule resolves renamed group & service-group and records depends_on.
        assert by_id["rule-uses-renamed"].outcome == Outcome.CREATE
        assert by_id["rule-uses-renamed"].payload["source"] == ["grp-web-v2"]
        assert by_id["rule-uses-renamed"].payload["service"] == ["sg-app-v2"]
        assert "g-upd-1" in by_id["rule-uses-renamed"].depends_on
        assert "sg-upd-1" in by_id["rule-uses-renamed"].depends_on
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-003-6")
async def test_planner_object_service_update_delete_overlay_coherency_and_wire_names() -> None:
    """SCN-CPCRUD-003-6: Object/service updates, deletes, DNS leading-dot reads, and CREATE->UPDATE/DELETE wire IDs."""
    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        await _seed_all_fresh(
            cache,
            cold_object_types={"dns-domain"},
            objects=[
                CPObject(
                    uid="u-h-old",
                    name="H_Old",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    ipv4_address="10.0.0.1",
                ),
                CPObject(
                    uid="u-site-1",
                    name="Site_1",
                    type="application-site",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    primary_category="Custom_Application_Site",
                    url_list=["example.org"],
                    urls_defined_as_regular_expression=False,
                    raw_data={
                        "uid": "u-site-1",
                        "name": "Site_1",
                        "type": "application-site",
                        "primary-category": "Custom_Application_Site",
                        "url-list": ["example.org"],
                        "urls-defined-as-regular-expression": False,
                    },
                ),
            ],
            services=[
                CPService(
                    uid="u-s8080",
                    name="S_8080",
                    type="service-tcp",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    port="8080",
                    protocol="TCP",
                ),
                CPService(
                    uid="u-sicmp",
                    name="S_ICMP",
                    type="service-icmp",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    icmp_type=8,
                    icmp_code=0,
                ),
            ],
        )

        # Keep dns-domain slice cold in cache so live-API leading-dot retry is also exercised.
        api = _OverlayFakeApi(
            dns_domains={
                ".legacy.example": {
                    "uid": "u-dns-legacy",
                    "name": ".legacy.example",
                    "type": "dns-domain",
                    "is-sub-domain": True,
                }
            }
        )
        planner = Planner(api=api, cache=cache)

        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "operations": [
                    # 1. Host IP update frees 10.0.0.1 and claims 10.0.0.2
                    {"id": "h-upd", "type": "host", "operation": "set", "name": "H_Old", "ipv4-address": "10.0.0.2"},
                    {
                        "id": "h-reuse-new-ip",
                        "type": "host",
                        "operation": "present",
                        "name": "H_Alias",
                        "ipv4-address": "10.0.0.2",
                    },
                    {
                        "id": "h-reclaim-old-ip",
                        "type": "host",
                        "operation": "present",
                        "name": "H_Free",
                        "ipv4-address": "10.0.0.1",
                    },
                    # 2. Application-site url-list + signature update reflected in follow-up value conflict & repeat
                    {
                        "id": "site-upd",
                        "type": "application-site",
                        "operation": "set",
                        "name": "Site_1",
                        "url-list": {"add": ["sub.example.org"]},
                        "application-signature": "sig-v2",
                    },
                    {
                        "id": "site-reuse",
                        "type": "application-site",
                        "operation": "present",
                        "name": "Site_Alias",
                        "url-list": ["example.org", "sub.example.org"],
                        "urls-defined-as-regular-expression": False,
                    },
                    {
                        "id": "site-noop",
                        "type": "application-site",
                        "operation": "present",
                        "name": "Site_1",
                        "url-list": ["example.org", "sub.example.org"],
                        "application-signature": "sig-v2",
                    },
                    # 3. Service port & ICMP updates reflected in overlay
                    {
                        "id": "svc-upd",
                        "type": "service-tcp",
                        "operation": "set",
                        "name": "S_8080",
                        "port": "8443",
                        "session-timeout": 60,
                    },
                    {
                        "id": "svc-reuse-new-port",
                        "type": "service-tcp",
                        "operation": "present",
                        "name": "S_Alias",
                        "port": "8443",
                    },
                    {
                        "id": "svc-free-old-port",
                        "type": "service-tcp",
                        "operation": "present",
                        "name": "S_Reclaim",
                        "port": "8080",
                    },
                    {
                        "id": "icmp-upd",
                        "type": "service-icmp",
                        "operation": "set",
                        "name": "S_ICMP",
                        "icmp-type": 13,
                        "icmp-code": 0,
                    },
                    {
                        "id": "icmp-reuse",
                        "type": "service-icmp",
                        "operation": "present",
                        "name": "S_ICMP_Alias",
                        "icmp-type": 13,
                        "icmp-code": 0,
                    },
                    # 4. Delete host, service, and live leading-dot dns-domain
                    {"id": "h-del", "type": "host", "operation": "absent", "name": "H_Old"},
                    {"id": "h-del-repeat", "type": "host", "operation": "absent", "name": "H_Old"},
                    {"id": "h-set-deleted", "type": "host", "operation": "set", "name": "H_Old", "comments": "dead"},
                    {
                        "id": "h-create-reclaimed",
                        "type": "host",
                        "operation": "present",
                        "name": "H_PostDel",
                        "ipv4-address": "10.0.0.2",
                    },
                    {"id": "dns-del", "type": "dns-domain", "operation": "absent", "name": "legacy.example"},
                    {
                        "id": "dns-set-deleted",
                        "type": "dns-domain",
                        "operation": "set",
                        "name": "legacy.example",
                        "comments": "dead",
                    },
                    # 5. Same-template CREATE -> UPDATE -> DELETE uses wire "name" (no "planned:" UID)
                    {
                        "id": "fresh-create",
                        "type": "host",
                        "operation": "add",
                        "name": "H_Fresh",
                        "ipv4-address": "10.2.0.1",
                    },
                    {"id": "fresh-upd", "type": "host", "operation": "set", "name": "H_Fresh", "comments": "v2"},
                    {"id": "fresh-del", "type": "host", "operation": "absent", "name": "H_Fresh"},
                ],
            }
        )

        by_id = {a.action_id: a for a in plan.actions}

        assert by_id["h-upd"].outcome == Outcome.UPDATE
        assert by_id["h-reuse-new-ip"].outcome == Outcome.REUSE
        assert by_id["h-reuse-new-ip"].resolved_name == "H_Old"
        assert by_id["h-reclaim-old-ip"].outcome == Outcome.CREATE

        assert by_id["site-upd"].outcome == Outcome.UPDATE
        assert by_id["site-reuse"].outcome == Outcome.REUSE
        assert by_id["site-reuse"].resolved_name == "Site_1"
        assert by_id["site-noop"].outcome == Outcome.UNCHANGED

        assert by_id["svc-upd"].outcome == Outcome.UPDATE
        assert by_id["svc-reuse-new-port"].outcome == Outcome.REUSE
        assert by_id["svc-reuse-new-port"].resolved_name == "S_8080"
        assert by_id["svc-free-old-port"].outcome == Outcome.CREATE
        assert by_id["icmp-upd"].outcome == Outcome.UPDATE
        assert by_id["icmp-reuse"].outcome == Outcome.REUSE
        assert by_id["icmp-reuse"].resolved_name == "S_ICMP"

        assert by_id["h-del"].outcome == Outcome.DELETE
        assert by_id["h-del-repeat"].outcome == Outcome.UNCHANGED
        assert by_id["h-set-deleted"].outcome == Outcome.ERROR
        assert by_id["h-create-reclaimed"].outcome == Outcome.CREATE

        assert by_id["dns-del"].outcome == Outcome.DELETE
        assert by_id["dns-del"].name == ".legacy.example"
        assert by_id["dns-set-deleted"].outcome == Outcome.ERROR

        assert by_id["fresh-create"].outcome == Outcome.CREATE
        assert by_id["fresh-upd"].outcome == Outcome.UPDATE
        assert by_id["fresh-upd"].payload == {"name": "H_Fresh", "comments": "v2"}
        assert by_id["fresh-del"].outcome == Outcome.DELETE
        assert by_id["fresh-del"].payload == {"name": "H_Fresh"}
    finally:
        await db.close()


class _BfsParityFakeApi:
    """`ApiPort` double exercising Global placeholder package-context re-fetch and inline layers."""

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
        req = dict(payload or {})
        if command == "show-packages":
            return ApiCallResult(
                success=True,
                data={
                    "packages": [
                        {
                            "uid": "pkg-1",
                            "name": "Corp_Pkg",
                            "nat-policy": False,
                            "access-layers": [
                                {"uid": "layer-global", "name": "Shared_Global", "position": 1},
                                {"uid": "layer-dom", "name": "Corp Network", "position": 2},
                            ],
                        }
                    ]
                },
            )
        if command == "show-access-layers":
            return ApiCallResult(
                success=True,
                data={"access-layers": [{"uid": "layer-inline", "name": "Inline_Sub"}]},
            )
        if command in ("show-https-layers", "show-threat-layers"):
            return ApiCallResult(success=True, data={"objects": []})
        if command == "show-access-rulebase":
            target = req.get("uid") or req.get("name")
            pkg_ctx = req.get("package")
            if target == "layer-global":
                ph: dict[str, Any] = {"uid": "r-ph", "name": "PH", "type": "place-holder", "rule-number": 1}
                obj_dict: list[dict[str, Any]] = []
                if pkg_ctx:
                    ph["domain-layer"] = "layer-dom"
                    obj_dict.append({"uid": "layer-dom", "name": "Corp Network", "type": "access-layer"})
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-global",
                        "name": "Shared_Global",
                        "total": 1,
                        "to": 1,
                        "objects-dictionary": obj_dict,
                        "rulebase": [ph],
                    },
                )
            if target == "layer-dom":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-dom",
                        "name": "Corp Network",
                        "total": 1,
                        "to": 1,
                        "objects-dictionary": [{"uid": "layer-inline", "name": "Inline_Sub", "type": "access-layer"}],
                        "rulebase": [
                            {
                                "uid": "r-dom-1",
                                "name": "Inspect",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": "Apply Layer",
                                "inline-layer": "layer-inline",
                            }
                        ],
                    },
                )
            if target == "layer-inline":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-inline",
                        "name": "Inline_Sub",
                        "total": 1,
                        "to": 1,
                        "rulebase": [
                            {
                                "uid": "r-inl-1",
                                "name": "Allow Inline",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": "Accept",
                            }
                        ],
                    },
                )
        return ApiCallResult(success=False, status_code=404, error_message="Not found")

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
        if command == "show-packages":
            res = await self.api_call(mgmt_name, command, payload, domain=domain)
            pkgs = res.data.get("packages", []) if isinstance(res.data, dict) else []
            return ApiQueryResult(success=True, objects=pkgs, total=len(pkgs))
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sid", "10.0.0.1"

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.asyncio
@pytest.mark.spec("SCN-RULE-001-2", "SCN-RULE-003-1")
async def test_rulebase_shared_bfs_produces_identical_slice_and_snapshot_models_and_events() -> None:
    """Verify shared `_traverse_rulebase_layers` produces identical layers, rules, and progress events."""
    api = _BfsParityFakeApi()
    slice_events: list[SyncProgressEvent] = []
    full_events: list[SyncProgressEvent] = []

    async def _emit_slice(ev: SyncProgressEvent) -> None:
        slice_events.append(ev)

    async def _emit_full(ev: SyncProgressEvent) -> None:
        full_events.append(ev)

    pkg_info = PolicyPackageInfo(
        uid="pkg-1",
        name="Corp_Pkg",
        mgmt_name="mds1",
        domain_name="Corp",
        access_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Corp_Pkg",
                rulebase_type="access",
                layer_uid="layer-global",
                layer_name="Shared_Global",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Corp_Pkg",
                rulebase_type="access",
                layer_uid="layer-dom",
                layer_name="Corp Network",
                position=2,
            ),
        ],
    )

    slice_snap, replaced_uids, _ = await rulebase_refresh_mod.collect_package_rulebase_slice(
        api, "mds1", "Corp", pkg_info, rulebase_type="access", emit=_emit_slice
    )
    full_snap = await rulebase_refresh_mod.collect_domain_rulebase_snapshot(api, "mds1", "Corp", emit=_emit_full)

    assert set(replaced_uids) == {"layer-global", "layer-dom", "layer-inline"}
    assert [
        (layer.uid, layer.parent_layer_uid, layer.parent_rule_uid, layer.is_global) for layer in slice_snap.layers
    ] == [(layer.uid, layer.parent_layer_uid, layer.parent_rule_uid, layer.is_global) for layer in full_snap.layers]
    assert ("layer-global", None, None, True) in [
        (layer.uid, layer.parent_layer_uid, layer.parent_rule_uid, layer.is_global) for layer in full_snap.layers
    ]
    assert ("layer-dom", "layer-global", "r-ph", False) in [
        (layer.uid, layer.parent_layer_uid, layer.parent_rule_uid, layer.is_global) for layer in full_snap.layers
    ]
    assert ("layer-inline", "layer-dom", "r-dom-1", False) in [
        (layer.uid, layer.parent_layer_uid, layer.parent_rule_uid, layer.is_global) for layer in full_snap.layers
    ]
    assert [
        (r.layer_uid, r.uid, r.placeholder_domain_layer_uid, r.inline_layer_uid) for r in slice_snap.access_rules
    ] == [(r.layer_uid, r.uid, r.placeholder_domain_layer_uid, r.inline_layer_uid) for r in full_snap.access_rules]
    assert [e.message for e in slice_events if isinstance(e, DomainSyncProgressEvent)] == [
        e.message for e in full_events if isinstance(e, DomainSyncProgressEvent)
    ]


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-003-6")
async def test_planner_rename_then_recreate_old_name_and_delete_prunes_plan_resolutions() -> None:
    """SCN-CPCRUD-003-6: Recreating a renamed-away name clears stale res_map aliases and DELETE prunes Plan.name_resolutions."""
    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        await _seed_all_fresh(
            cache,
            objects=[
                CPObject(
                    uid="u-a", name="A", type="host", mgmt_name="mds1", domain_name="Corp", ipv4_address="10.1.1.1"
                ),
                CPObject(
                    uid="u-reused",
                    name="h_10.0.0.5",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    ipv4_address="10.0.0.5",
                ),
            ],
        )
        planner = Planner(api=_OverlayFakeApi(), cache=cache)
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "operations": [
                    {"id": "rename-a", "type": "host", "operation": "set", "name": "A", "new-name": "B"},
                    {"id": "recreate-a", "type": "host", "operation": "add", "name": "A", "ipv4-address": "10.1.1.2"},
                    {
                        "id": "grp-uses-a",
                        "type": "group",
                        "operation": "add",
                        "name": "G_A",
                        "members": ["A"],
                        "groups": ["Parent_Grp"],
                        "ignore-warnings": True,
                        "set-if-exists": True,
                    },
                    {
                        "id": "reuse-web",
                        "type": "host",
                        "operation": "present",
                        "name": "web",
                        "ipv4-address": "10.0.0.5",
                    },
                    {"id": "del-reused", "type": "host", "operation": "absent", "name": "h_10.0.0.5"},
                ],
            }
        )
        by_id = {a.action_id: a for a in plan.actions}
        assert by_id["rename-a"].outcome == Outcome.UPDATE
        assert by_id["recreate-a"].outcome == Outcome.CREATE
        assert "rename-a" in by_id["recreate-a"].depends_on
        assert by_id["grp-uses-a"].outcome == Outcome.CREATE
        assert by_id["grp-uses-a"].payload["members"] == ["A"]
        assert by_id["grp-uses-a"].payload["groups"] == ["Parent_Grp"]
        assert by_id["grp-uses-a"].payload["ignore-warnings"] is True
        assert by_id["grp-uses-a"].payload["set-if-exists"] is True
        assert "recreate-a" in by_id["grp-uses-a"].depends_on
        assert "rename-a" not in by_id["grp-uses-a"].depends_on
        assert by_id["reuse-web"].outcome == Outcome.REUSE
        assert by_id["del-reused"].outcome == Outcome.DELETE
        assert "A" not in plan.name_resolutions
        assert "web" not in plan.name_resolutions
        assert "h_10.0.0.5" not in plan.name_resolutions
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-003-6")
async def test_planner_fresh_cache_dns_domain_leading_dot_parity() -> None:
    """SCN-CPCRUD-003-6: Fresh cache dns-domain lookup matches live API leading-dot semantics."""
    db_fresh = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    db_cold = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db_fresh.initialize()
    await db_cold.initialize()
    try:
        fresh_cache = SqlCacheAdapter(db_fresh)
        cold_cache = SqlCacheAdapter(db_cold)
        dot_domain = CPObject(
            uid="u-dns-dot",
            name=".example.com",
            type="dns-domain",
            mgmt_name="mds1",
            domain_name="Corp",
            is_sub_domain=True,
            comments="initial",
        )
        await _seed_all_fresh(fresh_cache, objects=[dot_domain])

        template = {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "operations": [
                {
                    "id": "dns-present",
                    "type": "dns-domain",
                    "operation": "present",
                    "name": "example.com",
                    "is-sub-domain": True,
                    "comments": "initial",
                },
                {
                    "id": "dns-update",
                    "type": "dns-domain",
                    "operation": "set",
                    "name": "example.com",
                    "comments": "updated",
                },
                {"id": "dns-del", "type": "dns-domain", "operation": "absent", "name": "example.com"},
                {"id": "dns-del-again", "type": "dns-domain", "operation": "absent", "name": "example.com"},
            ],
        }
        api_live = _OverlayFakeApi(
            dns_domains={
                ".example.com": {
                    "uid": "u-dns-dot",
                    "name": ".example.com",
                    "type": "dns-domain",
                    "is-sub-domain": True,
                    "comments": "initial",
                }
            }
        )
        fresh_plan = await Planner(api=_OverlayFakeApi(), cache=fresh_cache).decide(template)
        live_plan = await Planner(api=api_live, cache=cold_cache).decide(template)

        assert [(a.action_id, a.outcome, a.name, a.payload) for a in fresh_plan.actions] == [
            (a.action_id, a.outcome, a.name, a.payload) for a in live_plan.actions
        ]
        assert [a.outcome for a in fresh_plan.actions] == [
            Outcome.UNCHANGED,
            Outcome.UPDATE,
            Outcome.DELETE,
            Outcome.UNCHANGED,
        ]
        assert fresh_plan.actions[1].name == ".example.com"
    finally:
        await db_fresh.close()
        await db_cold.close()


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-003-6", "SCN-CPCRUD-010-4")
async def test_executor_skips_same_template_update_and_delete_when_create_fails_and_uses_instance_hooks() -> None:
    """SCN-CPCRUD-003-6 / SCN-CPCRUD-010-4: Failed CREATE skips follow-up SET/DELETE and Executor hooks intercept pass checks."""

    class _ApplyFailFakeApi(_OverlayFakeApi):
        def __init__(self) -> None:
            super().__init__()
            self.write_commands: list[tuple[str, dict[str, Any]]] = []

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
            req = dict(payload or {})
            if command in ("add-host", "set-host", "delete-host"):
                self.write_commands.append((command, req))
            if command == "add-host" and req.get("name") == "web-fail":
                return ApiCallResult(success=False, status_code=400, error_code="err", error_message="bad host")
            if command in ("add-host", "set-host"):
                return ApiCallResult(success=True, data={"uid": "u-ok", "name": req.get("name")})
            if command == "publish":
                return ApiCallResult(success=True, data={"uid": "pub-wave5-2"})
            if command == "discard":
                return ApiCallResult(success=True, data={})
            return await super().api_call(
                mgmt_name,
                command,
                payload,
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=wait_for_task,
                timeout=timeout,
            )

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        await _seed_all_fresh(cache)
        api = _ApplyFailFakeApi()
        planner = Planner(api=api, cache=cache)
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {
                        "id": "ok-create",
                        "type": "host",
                        "operation": "add",
                        "name": "web-ok",
                        "ipv4-address": "10.3.0.1",
                    },
                    {"id": "ok-upd", "type": "host", "operation": "set", "name": "web-ok", "comments": "v2"},
                    {
                        "id": "fail-create",
                        "type": "host",
                        "operation": "add",
                        "name": "web-fail",
                        "ipv4-address": "10.3.0.2",
                    },
                    {"id": "fail-upd", "type": "host", "operation": "set", "name": "web-fail", "comments": "never"},
                    {"id": "fail-del", "type": "host", "operation": "absent", "name": "web-fail"},
                ],
            }
        )
        by_id = {a.action_id: a for a in plan.actions}
        assert "ok-create" in by_id["ok-upd"].depends_on
        assert "fail-create" in by_id["fail-upd"].depends_on
        assert "fail-upd" in by_id["fail-del"].depends_on

        executor = Executor(api=api)
        head_checks: list[tuple[str, str]] = []
        invalidations: list[tuple[str, str | None]] = []

        async def _hook_head(mgmt_name: str, domain_name: str) -> tuple[bool, str | None, datetime | None, str | None]:
            head_checks.append((mgmt_name, domain_name))
            stamp = plan.domain_stamps["mds1:Corp"]
            return stamp.readable, stamp.last_session_uid, stamp.last_published_at, None

        def _hook_invalidate(mgmt_name: str, domain_name: str | None) -> None:
            invalidations.append((mgmt_name, domain_name))

        executor._check_current_domain_head = _hook_head  # type: ignore[method-assign]
        executor._invalidate_domain = _hook_invalidate  # type: ignore[method-assign]

        report = await executor.apply(plan)
        res_by_id = {r.action_id: r for r in report.results}
        assert res_by_id["ok-create"].outcome == Outcome.CREATE
        assert res_by_id["ok-upd"].outcome == Outcome.UPDATE
        assert res_by_id["fail-create"].outcome == Outcome.ERROR
        assert res_by_id["fail-upd"].outcome == Outcome.SKIPPED_DEPENDENCY
        assert res_by_id["fail-del"].outcome == Outcome.SKIPPED_DEPENDENCY
        assert [cmd for cmd, _ in api.write_commands] == ["add-host", "set-host", "add-host"]
        assert len(head_checks) >= 2
        assert invalidations == [("mds1", "Corp")]
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.spec("SCN-REPORT-003-2")
async def test_reports_discover_target_sessions_redacts_sids_in_warnings_and_raw_responses() -> None:
    """SCN-REPORT-003-2: Session discovery redacts caller/header SID tokens in warnings and RawResponse payloads."""

    class _LeakySessionsApi:
        async def api_query(self, mgmt_name: str, command: str, *args: Any, **kwargs: Any) -> ApiQueryResult:
            if command == "show-sessions" and kwargs.get("domain") == "DomErr":
                raise RuntimeError("transport failed with sid-secret-999 and X-chkp-sid: header-sid-888")
            if command == "show-sessions" and kwargs.get("domain") == "DomFail":
                return ApiQueryResult(
                    success=False,
                    error_message="denied for sid-secret-999 X-chkp-sid=header-sid-777",
                    code="err",
                )
            if command == "show-sessions":
                return ApiQueryResult(
                    success=True,
                    total=1,
                    objects=[
                        {
                            "uid": "s-1",
                            "name": "ok",
                            "sid": "sid-secret-999",
                            "publish-time": {"iso-8601": "2026-11-19T12:00:00Z"},
                        }
                    ],
                )
            return ApiQueryResult(success=True, objects=[], total=0)

        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
        ) -> ApiCallResult:
            if command == "show-session":
                return ApiCallResult(
                    success=True,
                    data={"uid": (payload or {}).get("uid", "s-1"), "state": "published", "changes": 0},
                )
            if command == "show-changes":
                return ApiCallResult(success=True, data={"tasks": [{"changes": []}]})
            return ApiCallResult(success=True, data={})

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "sid-unused", "10.0.0.1"

        async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            return None

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        start_dt = datetime(2026, 11, 1, tzinfo=UTC)
        end_dt = datetime(2026, 11, 20, tzinfo=UTC)
        report = await collect_change_report(
            _LeakySessionsApi(),
            cache,
            [
                SessionScope(
                    mgmt_name="mds1",
                    domain="DomOk",
                    session_uids=["s-1"],
                    owned_sessions=OwnedSession(
                        mgmt_name="mds1", domain="DomOk", session_uid="s-1", sid="sid-secret-999"
                    ),
                ),
                RangeScope(mgmt_name="mds1", domain="DomErr", from_date=start_dt, to_date=end_dt),
                RangeScope(mgmt_name="mds1", domain="DomFail", from_date=start_dt, to_date=end_dt),
                RangeScope(mgmt_name="mds1", domain="DomOk", from_date=start_dt, to_date=end_dt),
            ],
        )
        serialized = report.model_dump_json()
        assert "sid-secret-999" not in serialized
        assert "header-sid-888" not in serialized
        assert "header-sid-777" not in serialized
        session_warnings = [w for w in report.warnings if w.code == "session_fetch_failed"]
        assert len(session_warnings) == 2
        assert all(REDACTED_PLACEHOLDER in w.message for w in session_warnings)
        raw_show_sessions = [r for r in report.raw_responses if r.command == "show-sessions"]
        assert len(raw_show_sessions) == 1
        assert REDACTED_PLACEHOLDER in str(raw_show_sessions[0].response)
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-037-1")
def test_wave5_compat_imports_logger_traced_parity_and_loc_limits() -> None:
    """Verify backward-compatible shims, logger names, 10 @traced span names, and <=700 LOC module bounds."""
    assert cpcrud_pkg.Planner is planner_mod.Planner is Planner
    assert cpcrud_pkg.LOOKUP_ERROR_PREFIX == planner_mod.LOOKUP_ERROR_PREFIX == LOOKUP_ERROR_PREFIX
    assert cpcrud_pkg.Executor is executor_mod.Executor is Executor
    assert executor_mod.resolve_allowlisted_command is resolve_allowlisted_command
    assert cpcrud_pkg.HybridStateReader is state_reader_mod.HybridStateReader is HybridStateReader
    assert cpcrud_pkg.StateLookupError is state_reader_mod.StateLookupError is StateLookupError
    assert cpcrud_pkg.normalize_mask_length is state_reader_mod.normalize_mask_length is normalize_mask_length

    assert rulebase_pkg.RulebaseRefreshService is rulebase_refresh_mod.RulebaseRefreshService is RulebaseRefreshService
    assert (
        rulebase_pkg.collect_domain_rulebase_snapshot
        is rulebase_refresh_mod.collect_domain_rulebase_snapshot
        is rulebase_collector_mod.collect_domain_rulebase_snapshot
    )
    assert reports_pkg.collect_change_report is reports_collector_mod.collect_change_report is collect_change_report
    assert reports_pkg.is_bare_uid is reports_collector_mod.is_bare_uid is is_bare_uid
    assert reports_pkg.build_change_report is reports_renderer_mod.build_change_report is build_change_report
    assert reports_pkg.render_change_report is reports_renderer_mod.render_change_report is render_change_report

    assert reports_collector_mod.logger.name == "arodonata.reports.collector"

    expected_traced = [
        (Planner.decide, "arodonata.cpcrud.planner", "Planner.decide"),
        (Executor.apply, "arodonata.cpcrud.executor", "Executor.apply"),
        (Executor.publish_staged_session, "arodonata.cpcrud.executor", "Executor.publish_staged_session"),
        (Executor.discard_staged_session, "arodonata.cpcrud.executor", "Executor.discard_staged_session"),
        (
            RulebaseRefreshService.refresh_rulebases,
            "arodonata.rulebase.refresh",
            "RulebaseRefreshService.refresh_rulebases",
        ),
        (
            RulebaseRefreshService.refresh_policy_packages,
            "arodonata.rulebase.refresh",
            "RulebaseRefreshService.refresh_policy_packages",
        ),
        (
            RulebaseRefreshService.refresh_package_rulebase,
            "arodonata.rulebase.refresh",
            "RulebaseRefreshService.refresh_package_rulebase",
        ),
        (collect_change_report, "arodonata.reports.collector", "collect_change_report"),
        (render_change_report, "arodonata.reports.renderer", "render_change_report"),
        (build_change_report, "arodonata.reports.renderer", "build_change_report"),
    ]
    for fn, mod_name, qual_name in expected_traced:
        assert hasattr(fn, "__wrapped__"), f"{mod_name}.{qual_name} missing @traced wrapper"
        assert fn.__module__ == mod_name
        assert fn.__qualname__ == qual_name

    # Every top-level `cpcrud/*.py` module is discovered dynamically (Wave 4: `differ.py` and
    # `expressions.py` decompositions must stay bounded too); `cpcrud/` itself is flat, so only the
    # `rulebase/` and `reports/` subpackages are listed explicitly.
    cpcrud_dir = _SRC_ROOT / "cpcrud"
    assert [p.name for p in cpcrud_dir.iterdir() if p.is_dir() and p.name != "__pycache__"] == []
    refactored_files = [f"cpcrud/{path.name}" for path in sorted(cpcrud_dir.glob("*.py"))] + [
        "rulebase/collector.py",
        "rulebase/refresh.py",
        "reports/_collector_diffs.py",
        "reports/_collector_changes.py",
        "reports/collector.py",
        "reports/_renderer_formatting.py",
        "reports/_renderer_html.py",
        "reports/_renderer_markdown.py",
        "reports/renderer.py",
    ]
    for rel_path in refactored_files:
        line_count = len((_SRC_ROOT / rel_path).read_text(encoding="utf-8").splitlines())
        assert line_count <= 700, f"{rel_path} exceeds 700 LOC ({line_count})"

    # Wave 4: decomposed `differ`/`expressions` modules keep byte-identical public surfaces: every
    # re-export through `arodonata.cpcrud` must be the same object (`is` identity), not a copy.
    from arodonata.cpcrud import (
        _differ_members,
        _differ_objects,
        _differ_policy_rules,
        _differ_rules,
        _expressions_domains,
        _expressions_objects,
        _expressions_ranges,
        _expressions_services,
    )
    from arodonata.cpcrud import differ as differ_mod
    from arodonata.cpcrud import expressions as expressions_mod

    assert cpcrud_pkg.compute_object_diff is differ_mod.compute_object_diff
    assert cpcrud_pkg.compute_service_diff is differ_mod.compute_service_diff
    assert cpcrud_pkg.compute_rule_diff is differ_mod.compute_rule_diff
    assert (
        cpcrud_pkg.resolve_member_reference
        is differ_mod.resolve_member_reference
        is _differ_members.resolve_member_reference
    )
    assert cpcrud_pkg.DiffSafetyError is differ_mod.DiffSafetyError
    assert differ_mod._compute_group_members_diff is _differ_members._compute_group_members_diff
    assert differ_mod._diff_host is _differ_objects._diff_host
    assert differ_mod._compute_rule_list_cell_diff is _differ_rules._compute_rule_list_cell_diff
    assert differ_mod._diff_policy_rule is _differ_policy_rules._diff_policy_rule

    assert (
        cpcrud_pkg.parse_object_expression
        is expressions_mod.parse_object_expression
        is _expressions_objects.parse_object_expression
    )
    assert (
        cpcrud_pkg.parse_group_expression
        is expressions_mod.parse_group_expression
        is _expressions_objects.parse_group_expression
    )
    assert (
        cpcrud_pkg.expand_group_expression
        is expressions_mod.expand_group_expression
        is _expressions_objects.expand_group_expression
    )
    assert cpcrud_pkg.parse_range_token is expressions_mod.parse_range_token is _expressions_ranges.parse_range_token
    assert (
        cpcrud_pkg.parse_service_expression
        is expressions_mod.parse_service_expression
        is _expressions_services.parse_service_expression
    )
    assert (
        cpcrud_pkg.normalize_wildcard_domain
        is expressions_mod.normalize_wildcard_domain
        is _expressions_domains.normalize_wildcard_domain
    )
    assert (
        cpcrud_pkg.wildcard_domain_to_cp_regex_urls
        is expressions_mod.wildcard_domain_to_cp_regex_urls
        is _expressions_domains.wildcard_domain_to_cp_regex_urls
    )
    assert (
        cpcrud_pkg.parse_app_site_expression
        is expressions_mod.parse_app_site_expression
        is _expressions_domains.parse_app_site_expression
    )


@pytest.mark.spec("SCN-GWEXEC-014-1")
def test_wave2d_gateway_exec_scripts_ssh_loc_reexports_and_traced_parity() -> None:
    """SCN-GWEXEC-014-1: Enforce <=700 LOC and MMP_v2/FPCR_v2 re-export/@traced parity across Wave 2D modules."""
    import arodonata
    from arodonata import adapters as _adapters
    from arodonata.adapters import ssh as ssh_pkg
    from arodonata.adapters.ssh import asyncssh_adapter, host_key_verifiers
    from arodonata.core.services import gateway_exec as gw_pkg
    from arodonata.core.services import script_service as script_shim
    from arodonata.core.services.gateway_exec import _transports, orchestrator
    from arodonata.core.services.scripts import _validation
    from arodonata.core.services.scripts import service as script_service_mod

    _ = _adapters

    # 1. Dynamic <= 700 LOC ceiling across every module in gateway_exec, scripts, and adapters/ssh
    for rel_dir in ("core/services/gateway_exec", "core/services/scripts", "adapters/ssh"):
        py_files = sorted((_SRC_ROOT / rel_dir).glob("*.py"))
        assert py_files, f"Expected Python files under {rel_dir}"
        for py_path in py_files:
            line_count = len(py_path.read_text(encoding="utf-8").splitlines())
            assert line_count <= 700, f"{rel_dir}/{py_path.name} exceeds 700 LOC ({line_count})"

    # 2. MMP_v2 PyInstaller paths & top-level / module re-export identity parity
    assert (
        arodonata.AsyncSshGatewayCliAdapter
        is ssh_pkg.AsyncSshGatewayCliAdapter
        is asyncssh_adapter.AsyncSshGatewayCliAdapter
    )
    assert asyncssh_adapter.TofuSshHostKeyVerifier is host_key_verifiers.TofuSshHostKeyVerifier
    assert asyncssh_adapter.StrictSshHostKeyVerifier is host_key_verifiers.StrictSshHostKeyVerifier
    assert asyncssh_adapter.KnownHostsSshVerifier is host_key_verifiers.KnownHostsSshVerifier
    assert arodonata.GatewayExecutionService is gw_pkg.GatewayExecutionService is orchestrator.GatewayExecutionService
    assert (
        arodonata.CpridGatewayTransport
        is gw_pkg.CpridGatewayTransport
        is orchestrator.CpridGatewayTransport
        is _transports.CpridGatewayTransport
    )
    assert gw_pkg.CliPortGatewayTransport is orchestrator.CliPortGatewayTransport is _transports.CliPortGatewayTransport
    assert (
        arodonata.ScriptRepositoryService
        is script_shim.ScriptRepositoryService
        is script_service_mod.ScriptRepositoryService
    )
    assert script_shim._metadata_matches is script_service_mod._metadata_matches is _validation._metadata_matches

    # 3. @traced wrapper and module attribution parity across decomposed services
    expected_traced = [
        (
            orchestrator.GatewayExecutionService.collect_gateway_commands,
            "arodonata.core.services.gateway_exec.orchestrator",
            "GatewayExecutionService.collect_gateway_commands",
        ),
        (
            orchestrator.GatewayExecutionService.run_gateway_script,
            "arodonata.core.services.gateway_exec.orchestrator",
            "GatewayExecutionService.run_gateway_script",
        ),
        (
            script_service_mod.ScriptRepositoryService.get_repository_script,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.get_repository_script",
        ),
        (
            script_service_mod.ScriptRepositoryService.list_repository_scripts,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.list_repository_scripts",
        ),
        (
            script_service_mod.ScriptRepositoryService.check_repository_script,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.check_repository_script",
        ),
        (
            script_service_mod.ScriptRepositoryService.ensure_repository_script,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.ensure_repository_script",
        ),
        (
            script_service_mod.ScriptRepositoryService.delete_repository_script,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.delete_repository_script",
        ),
        (
            script_service_mod.ScriptRepositoryService.run_repository_script,
            "arodonata.core.services.script_service",
            "ScriptRepositoryService.run_repository_script",
        ),
    ]
    for fn, mod_name, qual_name in expected_traced:
        assert hasattr(fn, "__wrapped__"), f"{mod_name}.{qual_name} missing @traced wrapper"
        assert fn.__module__ == mod_name
        assert fn.__qualname__ == qual_name


@pytest.mark.spec("SCN-CPCRUD-037-3")
def test_entity_planning_shared_skeleton_and_json_schema_defs_consolidation() -> None:
    """SCN-CPCRUD-037-3 (DA-026): Both entity planners delegate to one shared skeleton and schema cells deduplicate via `$defs`."""
    import ast
    import json

    entity_path = Path("src/arodonata/cpcrud/_planner_entity_steps.py")
    text = entity_path.read_text(encoding="utf-8")
    assert len(text.splitlines()) < 700, "_planner_entity_steps.py lost its LOC headroom"

    tree = ast.parse(text)
    funcs = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef)}
    assert "_plan_non_group_entity_step" in funcs
    for wrapper in ("plan_object_step", "plan_service_step"):
        calls = {
            node.func.id
            for node in ast.walk(funcs[wrapper])
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        assert "_plan_non_group_entity_step" in calls, f"{wrapper} must delegate to the shared skeleton"
        assert "_plan_create_entity" not in calls, f"{wrapper} must not assemble CREATE actions itself"

    schema = json.loads(Path("src/arodonata/cpcrud/checkpoint_ops_schema.json").read_text(encoding="utf-8"))
    defs = schema["definitions"]
    for cell in ("NonBlankString", "MembersCell", "UrlListCell", "GroupRefList"):
        assert cell in defs, f"missing consolidated definition {cell}"
    assert defs["NonBlankString"]["pattern"] == "\\S"
    expected_ref = {
        "members": "#/definitions/MembersCell",
        "url-list": "#/definitions/UrlListCell",
        "url_list": "#/definitions/UrlListCell",
        "groups": "#/definitions/GroupRefList",
        "uid": "#/definitions/NonBlankString",
    }
    for op in ("ObjectOperation", "ServiceOperation", "GroupOperation", "RuleOperation"):
        props = defs[op]["properties"]
        for fld, ref in expected_ref.items():
            if fld in props:
                assert props[fld] == {"$ref": ref}, f"{op}.{fld} must reference the consolidated definition"
    assert "NonBlankString" in json.dumps(defs["RuleListCell"])
    assert "NonBlankString" in json.dumps(defs["IncrementalListDelta"])
    assert json.dumps(defs["MembersCell"]).count('"$ref"') == 3
