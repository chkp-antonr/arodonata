"""Unit tests for CPCRUD `Planner`, `Differ`, `position_helper`, and `rule_identity`."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.errors import ValidationError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainSyncState, SIDCacheEntry
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.cpcrud.models import NamingPrefixes, Outcome
from arodonata.cpcrud.planner import LOOKUP_ERROR_PREFIX, Planner
from arodonata.cpcrud.rule_identity import NAT_ANY_OBJECT_UID, NAT_ORIGINAL_OBJECT_UID
from arodonata.cpcrud.state_reader import HybridStateReader


class PlannerFakeApi:
    """Configurable `ApiPort` double for `Planner` tests."""

    def __init__(self) -> None:
        self.published_uid: str = "pub-head-1"
        self.published_iso: str = "2026-10-24T08:00:00Z"
        self.fail_head: bool = False
        self.fail_commands: set[str] = set()
        self.access_rulebase_payload: dict[str, Any] = {
            "uid": "layer-net-1",
            "name": "Network",
            "rulebase": [
                {
                    "type": "access-section",
                    "uid": "sec-app-1",
                    "name": "App Section",
                    "from": 1,
                    "to": 2,
                    "rulebase": [
                        {
                            "uid": "rule-web-1",
                            "name": "Allow Web",
                            "type": "access-rule",
                            "rule-number": 1,
                            "enabled": True,
                            "source": [{"uid": "h-web", "name": "Host_10.1.1.10"}],
                            "destination": [{"uid": "any-uid", "name": "Any"}],
                            "service": [{"uid": "s-http", "name": "TCP_80"}],
                            "action": {"name": "Accept"},
                            "track": {"type": {"name": "Log"}},
                            "comments": "prod web",
                        },
                        {
                            "uid": "rule-cleanup-99",
                            "name": "Cleanup rule",
                            "type": "access-rule",
                            "rule-number": 2,
                            "enabled": True,
                            "source": [{"uid": "any-uid", "name": "Any"}],
                            "destination": [{"uid": "any-uid", "name": "Any"}],
                            "service": [{"uid": "any-uid", "name": "Any"}],
                            "action": {"name": "Drop"},
                            "track": {"type": {"name": "None"}},
                        },
                    ],
                }
            ],
            "to": 2,
            "total": 2,
        }
        self.nat_rulebase_payload: dict[str, Any] = {
            "uid": "pkg-std-1",
            "name": "Standard",
            "rulebase": [
                {
                    "uid": "nat-rule-1",
                    "name": "Hide App Outbound",
                    "type": "nat-rule",
                    "rule-number": 1,
                    "enabled": True,
                    "method": "hide",
                    "original-source": {"uid": "h-web", "name": "Host_10.1.1.10"},
                    "original-destination": {"uid": NAT_ANY_OBJECT_UID, "name": "Any"},
                    "original-service": {"uid": NAT_ANY_OBJECT_UID, "name": "Any"},
                    "translated-source": {"uid": "h-nat", "name": "nat-gw-ip"},
                    "translated-destination": {"uid": NAT_ORIGINAL_OBJECT_UID, "name": "Original"},
                    "translated-service": {"uid": NAT_ORIGINAL_OBJECT_UID, "name": "Original"},
                    "comments": "outbound hide",
                }
            ],
            "to": 1,
            "total": 1,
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
            if self.fail_head:
                return ApiCallResult(success=False, status_code=503, error_message="Management head unavailable")
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )
        if command in self.fail_commands:
            return ApiCallResult(success=False, status_code=500, error_message=f"Simulated failure on {command}")
        if command == "show-access-rulebase":
            return ApiCallResult(success=True, data=self.access_rulebase_payload)
        if command == "show-nat-rulebase":
            return ApiCallResult(success=True, data=self.nat_rulebase_payload)
        if command == "where-used":
            return ApiCallResult(success=True, data={"used-directly": {"total": 0}})
        return ApiCallResult(
            success=False,
            status_code=404,
            error_code="generic_err_object_not_found",
            error_message="Requested object not found",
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
        if command in self.fail_commands:
            return ApiQueryResult(
                success=False, code="api_error", error_message=f"Simulated query failure on {command}"
            )
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sid", "10.0.0.1"

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


async def _seed_fresh_cache(
    cache: SqlCacheAdapter,
    *,
    objects: list[CPObject] | None = None,
    services: list[CPService] | None = None,
    session_uid: str = "pub-head-1",
    include_global: bool = True,
) -> None:
    pub_at = datetime(2026, 10, 24, 8, 0, 0)
    if objects:
        await cache.upsert_objects(objects)
    if services:
        await cache.upsert_services(services)

    domains_to_seed = ("Corp", "Global") if include_global else ("Corp",)
    for dom in domains_to_seed:
        for obj_type in ("host", "network", "address-range", "dns-domain", "group", "application-site"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom,
                    scope="objects",
                    item_type=obj_type,
                    last_session_uid=session_uid,
                    last_published_at=pub_at,
                    status="ok",
                )
            )
        for svc_type in ("service-tcp", "service-udp", "service-icmp", "service-icmp6", "service-group"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom,
                    scope="services",
                    item_type=svc_type,
                    last_session_uid=session_uid,
                    last_published_at=pub_at,
                    status="ok",
                )
            )


@pytest.mark.spec("SCN-CPCRUD-003-1")
@pytest.mark.asyncio
async def test_planner_idempotent_replan_yields_unchanged_or_reuse_with_zero_writes() -> None:
    """Re-planning an already-applied template produces `Outcome.UNCHANGED` or `Outcome.REUSE` and zero write actions."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-web",
                name="Host_10.1.1.10",
                type="host",
                ipv4_address="10.1.1.10",
                comments="web server",
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="g-web",
                name="grp-web",
                type="group",
                members=["h-web"],
                raw_data={"members": [{"uid": "h-web", "name": "Host_10.1.1.10"}]},
            ),
        ],
        services=[
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-http",
                name="TCP_80",
                type="service-tcp",
                port="80",
                protocol="tcp",
            )
        ],
    )

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            # Exact name + IP match -> UNCHANGED
            {"type": "host", "name": "Host_10.1.1.10", "ipv4-address": "10.1.1.10", "comments": "web server"},
            # Different name, same IP with default on_ip_conflict="reuse" -> REUSE
            {"type": "host", "name": "alias-web", "ipv4-address": "10.1.1.10"},
        ],
        "services": [
            {"type": "service-tcp", "name": "TCP_80", "port": "80"},
        ],
        "groups": [
            {"type": "group", "name": "grp-web", "members": ["alias-web"]},
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": "Network",
                "name": "Allow Web",
                "source": ["alias-web"],
                "destination": ["Any"],
                "service": ["TCP_80"],
                "rule_action": "Accept",
                "track": "Log",
                "comments": "prod web",
            },
            # NAT rule matching by traffic tuple with Check Point "Any" and "Original" sentinels
            {
                "type": "nat-rule",
                "package": "Standard",
                "method": "hide",
                "original-source": "alias-web",
                "original-destination": "Any",
                "original-service": "Any",
                "translated-source": "nat-gw-ip",
                "translated-destination": "Original",
                "translated-service": "Original",
                "comments": "outbound hide",
            },
        ],
    }

    plan = await planner.decide(template)
    assert plan.write_actions == []
    assert plan.has_errors is False
    assert plan.actions[0].requested_name == "Host_10.1.1.10"
    assert plan.actions[0].outcome == Outcome.UNCHANGED
    assert plan.actions[1].requested_name == "alias-web"
    assert plan.actions[1].outcome == Outcome.REUSE
    assert plan.actions[1].resolved_name == "Host_10.1.1.10"

    outcomes = {a.requested_name or a.name: a.outcome for a in plan.actions}
    assert outcomes["grp-web"] == Outcome.UNCHANGED
    assert outcomes["TCP_80"] == Outcome.UNCHANGED
    assert outcomes["Allow Web"] == Outcome.UNCHANGED
    assert outcomes["Hide App Outbound"] == Outcome.UNCHANGED

    await db.close()


@pytest.mark.asyncio
async def test_planner_two_axis_conflict_resolution_and_naming_prefixes() -> None:
    """`Planner` evaluates `NameConflictPolicy` (`update` | `error`) x `IpConflictPolicy` (`reuse` | `create_new` | `error`) and applies `NamingPrefixes`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-existing",
                name="custom-host",
                type="host",
                ipv4_address="10.50.0.10",
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="n-existing",
                name="legacy-net",
                type="network",
                subnet4="10.60.0.0",
                mask_length4=24,
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="r-existing",
                name="legacy-range",
                type="address-range",
                ipv4_address_first="10.70.0.1",
                ipv4_address_last="10.70.0.10",
            ),
        ],
        services=[
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-existing",
                name="legacy-https",
                type="service-tcp",
                port="443",
                protocol="tcp",
            )
        ],
    )

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    # 1. on_name_conflict="error" when existing object has different attributes -> Outcome.ERROR
    plan_name_err = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_name_conflict": "error",
            "objects": [
                {"type": "host", "name": "custom-host", "ipv4-address": "10.50.0.99"},
            ],
        }
    )
    assert plan_name_err.actions[0].outcome == Outcome.ERROR
    assert "Name conflict" in (plan_name_err.actions[0].error or "")

    # 2. on_name_conflict="update" when existing object has different attributes -> Outcome.UPDATE
    plan_name_upd = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_name_conflict": "update",
            "objects": [
                {"type": "host", "name": "custom-host", "ipv4-address": "10.50.0.99"},
            ],
        }
    )
    assert plan_name_upd.actions[0].outcome == Outcome.UPDATE
    assert plan_name_upd.actions[0].command == "set-host"
    assert "ipv4-address" in plan_name_upd.actions[0].diffs

    # 3. on_ip_conflict="error" when another object already holds the IP/subnet/port -> Outcome.ERROR
    plan_ip_err = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_ip_conflict": "error",
            "objects": [
                {"type": "host", "name": "new-host-name", "ipv4-address": "10.50.0.10"},
            ],
        }
    )
    assert plan_ip_err.actions[0].outcome == Outcome.ERROR
    assert "conflict" in (plan_ip_err.actions[0].error or "")
    assert "on_ip_conflict='error'" in (plan_ip_err.actions[0].error or "")

    # 4. on_ip_conflict="create_new" generates convention-compliant names via NamingPrefixes
    #    and propagates resolved names into dependent groups and rules
    plan_create_new = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_ip_conflict": "create_new",
            "objects": [
                {"type": "host", "name": "req-host", "ipv4-address": "10.50.0.10"},
                {"type": "network", "name": "req-net", "subnet4": "10.60.0.0", "mask-length4": 24},
                {
                    "type": "address-range",
                    "name": "req-rng",
                    "ipv4-address-first": "10.70.0.1",
                    "ipv4-address-last": "10.70.0.10",
                },
            ],
            "services": [
                {"type": "service-tcp", "name": "req-svc", "port": "443"},
            ],
            "groups": [
                {"type": "group", "name": "grp-auto", "members": ["req-host", "req-net", "req-rng"]},
            ],
        },
        naming_prefixes=NamingPrefixes(),
    )
    by_req = {a.requested_name: a for a in plan_create_new.actions}
    assert by_req["req-host"].outcome == Outcome.CREATE
    assert by_req["req-host"].resolved_name == "Host_10.50.0.10"
    assert by_req["req-net"].outcome == Outcome.CREATE
    assert by_req["req-net"].resolved_name == "Net_10.60.0.0_24"
    assert by_req["req-rng"].outcome == Outcome.CREATE
    assert by_req["req-rng"].resolved_name == "IPR_10.70.0.1-10.70.0.10"
    assert by_req["req-svc"].outcome == Outcome.CREATE
    assert by_req["req-svc"].resolved_name == "TCP_443"

    grp_act = by_req["grp-auto"]
    assert grp_act.outcome == Outcome.CREATE
    assert grp_act.payload["members"] == [
        "Host_10.50.0.10",
        "Net_10.60.0.0_24",
        "IPR_10.70.0.1-10.70.0.10",
    ]

    await db.close()


@pytest.mark.asyncio
async def test_planner_failed_lookup_emits_error_and_skips_dependents_never_false_create() -> None:
    """Any failed state lookup produces `Outcome.ERROR` (`lookup failed, nothing planned...`) and marks dependent groups/rules `Outcome.SKIPPED_DEPENDENCY`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    # Do NOT seed cache so planner uses live API calls, then fail `show-host`
    api.fail_commands.add("show-host")
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {"type": "host", "name": "db-primary", "ipv4-address": "10.99.1.1"},
            ],
            "groups": [
                {"type": "group", "name": "grp-db", "members": ["db-primary"]},
            ],
            "rules": [
                {
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow DB",
                    "source": ["grp-db"],
                    "destination": ["Any"],
                    "service": ["Any"],
                    "rule_action": "Accept",
                }
            ],
        }
    )

    assert len(plan.actions) == 3
    host_act, grp_act, rule_act = plan.actions

    # Host step must be Outcome.ERROR with required prefix, NEVER Outcome.CREATE
    assert host_act.outcome == Outcome.ERROR
    assert host_act.message.startswith(LOOKUP_ERROR_PREFIX)
    assert host_act.is_write_action is False

    # Group and rule steps referencing the failed host/group must be SKIPPED_DEPENDENCY
    assert grp_act.outcome == Outcome.SKIPPED_DEPENDENCY
    assert grp_act.status == "skipped_dependency"
    assert "db-primary" in (grp_act.error or "")

    assert rule_act.outcome == Outcome.SKIPPED_DEPENDENCY
    assert rule_act.status == "skipped_dependency"
    assert "grp-db" in (rule_act.error or "")

    # Also test unreadable domain head (`show-last-published-session` failure)
    api.fail_head = True
    plan_head_fail = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "h1", "ipv4-address": "10.1.1.1"}],
        }
    )
    assert plan_head_fail.actions[0].outcome == Outcome.ERROR
    assert plan_head_fail.actions[0].message.startswith(LOOKUP_ERROR_PREFIX)

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-008-1")
@pytest.mark.asyncio
async def test_planner_cleanup_rule_aware_bottom_positioning() -> None:
    """`Planner` anchors `position="bottom"` and `position={"bottom": "App Section"}` at `{"above": "<cleanup_rule_uid>"}`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(cache)

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "rules": [
                {
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "New Bottom Rule",
                    "position": "bottom",
                    "source": ["Host_10.1.1.10"],
                    "destination": ["Any"],
                    "service": ["Any"],
                    "rule_action": "Accept",
                },
                {
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "New Section Bottom Rule",
                    "position": {"bottom": "App Section"},
                    "source": ["Host_10.1.1.10"],
                    "destination": ["Any"],
                    "service": ["Any"],
                    "rule_action": "Accept",
                },
            ],
        }
    )

    assert len(plan.actions) == 2
    assert plan.actions[0].outcome == Outcome.CREATE
    assert plan.actions[0].payload["position"] == {"above": "rule-cleanup-99"}
    assert plan.actions[1].outcome == Outcome.CREATE
    assert plan.actions[1].payload["position"] == {"above": "rule-cleanup-99"}

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-003-5")
@pytest.mark.asyncio
async def test_planner_rejects_unknown_object_types_duplicate_ids_wraps_dns_dot_retry_and_redacts_sids() -> None:
    """Adversarial test for C1, C2, W22, I17: validate object_type allowlist, reject duplicate operation IDs, wrap dns-domain dot-retry exceptions in StateLookupError, and redact SIDs in DomainStamp.error."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    # 1. C1 / C2: Unknown object_type in Planner and HybridStateReader raises ValidationError
    with pytest.raises(ValidationError, match="Unsupported CPCRUD"):
        await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "objects": [{"type": "run-script", "name": "evil"}],
            }
        )

    reader = HybridStateReader(api=api, cache=cache)
    with pytest.raises(ValidationError, match="Unsupported CPCRUD object type"):
        await reader.get_object_by_name("mds1", "Corp", "administrator", "admin")
    with pytest.raises(ValidationError, match="Unsupported CPCRUD service type"):
        await reader.get_service_by_name("mds1", "Corp", "generic-object", "svc1")

    # 2. I17: Duplicate explicit operation id raises ValidationError
    with pytest.raises(ValidationError, match="Duplicate CPCRUD operation id"):
        await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "objects": [
                    {"id": "dup-1", "type": "host", "name": "h1", "ipv4-address": "10.0.0.1"},
                    {"id": "dup-1", "type": "host", "name": "h2", "ipv4-address": "10.0.0.2"},
                ],
            }
        )

    # 3. I17: dns-domain dot-prefixed retry raising transport exception is caught and converted to Outcome.ERROR
    orig_api_call = api.api_call

    async def dot_raising_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-dns-domain" and payload and str(payload.get("name")).startswith("."):
            raise RuntimeError("Socket reset on dot-retry with token sid_leak_777")
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    await cache.upsert_sid(
        SIDCacheEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            auth_identity="fp1",
            sid="sid_leak_777",
            server_ip="10.0.0.1",
        )
    )
    api.api_call = dot_raising_api_call  # type: ignore[method-assign]
    dns_plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "dns-domain", "name": "example.com", "is-sub-domain": False}],
        }
    )
    assert len(dns_plan.actions) == 1
    assert dns_plan.actions[0].outcome == Outcome.ERROR
    assert dns_plan.actions[0].message.startswith(LOOKUP_ERROR_PREFIX)
    assert "sid_leak_777" not in (dns_plan.actions[0].error or "")
    assert "***REDACTED***" in (dns_plan.actions[0].error or "")

    # 4. W22: DomainStamp.error redacts known SIDs when show-last-published-session fails
    async def head_leaking_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-last-published-session":
            return ApiCallResult(
                success=False,
                status_code=500,
                error_message="Session sid_leak_777 rejected on head read",
            )
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    api.api_call = head_leaking_api_call  # type: ignore[method-assign]
    stamp_plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "h1", "ipv4-address": "10.0.0.1"}],
        }
    )
    stamp = stamp_plan.domain_stamps["mds1:Corp"]
    assert stamp.readable is False
    assert "sid_leak_777" not in (stamp.error or "")
    assert "***REDACTED***" in (stamp.error or "")

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-006-2", "SCN-CPCRUD-006-3", "SCN-CPCRUD-006-4")
@pytest.mark.asyncio
async def test_planner_application_site_create_unchanged_update_delete_and_error() -> None:
    """`Planner` handles `application-site` in `objects:`, `services:`, and `operations:` across CREATE, UNCHANGED, UPDATE, DELETE, and ERROR outcomes."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject.from_cp_dict(
                "mds1",
                "Corp",
                {
                    "uid": "site-existing-1",
                    "name": "Site_baidu.com",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\.baidu\.com", r"\/baidu\.com"],
                    "urls-defined-as-regular-expression": True,
                    "description": "Baidu custom site",
                },
            )
        ],
    )

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    # 1. CREATE new application-site (in services:) + UNCHANGED existing application-site (with reordered url-list) + access-rule referencing it
    plan_1 = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_baidu.com",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                    "urls-defined-as-regular-expression": True,
                }
            ],
            "services": [
                {
                    "type": "application-site",
                    "name": "Site_new_regex",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/example\.org"],
                    "urls-defined-as-regular-expression": True,
                    "description": "New regex site",
                }
            ],
            "rules": [
                {
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow Baidu",
                    "position": "bottom",
                    "source": ["Any"],
                    "destination": ["Any"],
                    "service": ["Site_baidu.com", "Site_new_regex"],
                    "rule_action": "Accept",
                }
            ],
        }
    )
    by_name = {a.name: a for a in plan_1.actions}
    assert by_name["Site_baidu.com"].outcome == Outcome.UNCHANGED
    assert by_name["Site_new_regex"].outcome == Outcome.CREATE
    assert by_name["Site_new_regex"].command == "add-application-site"
    assert by_name["Site_new_regex"].payload == {
        "name": "Site_new_regex",
        "primary-category": "Custom_Application_Site",
        "url-list": [r"\/example\.org"],
        "urls-defined-as-regular-expression": True,
        "description": "New regex site",
    }
    assert by_name["Allow Baidu"].outcome == Outcome.CREATE
    assert by_name["Allow Baidu"].payload["service"] == ["Site_baidu.com", "Site_new_regex"]

    # 2. Name conflict with on_name_conflict="error" -> Outcome.ERROR reporting differs on [url-list]
    plan_err = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_name_conflict": "error",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_baidu.com",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.cn"],
                    "urls-defined-as-regular-expression": True,
                }
            ],
        }
    )
    assert plan_err.actions[0].outcome == Outcome.ERROR
    assert "differs on [url-list]" in (plan_err.actions[0].error or "")

    # 3. Name conflict with on_name_conflict="update" -> Outcome.UPDATE with set-application-site
    plan_upd = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_name_conflict": "update",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_baidu.com",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.cn"],
                    "urls-defined-as-regular-expression": True,
                }
            ],
        }
    )
    assert plan_upd.actions[0].outcome == Outcome.UPDATE
    assert plan_upd.actions[0].command == "set-application-site"
    assert plan_upd.actions[0].payload["url-list"] == [r"\/baidu\.com", r"\.baidu\.cn"]

    # 4. DELETE existing application-site -> Outcome.DELETE with delete-application-site and prior_state
    plan_del = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "operations": [
                {
                    "operation": "delete",
                    "type": "application-site",
                    "name": "Site_baidu.com",
                }
            ],
        }
    )
    assert plan_del.actions[0].outcome == Outcome.DELETE
    assert plan_del.actions[0].command == "delete-application-site"
    assert plan_del.actions[0].prior_state is not None
    assert plan_del.actions[0].prior_state["primary-category"] == "Custom_Application_Site"
    assert set(plan_del.actions[0].prior_state["url-list"]) == {r"\/baidu\.com", r"\.baidu\.com"}
    assert plan_del.actions[0].prior_state["urls-defined-as-regular-expression"] is True

    # 5. R5: action="present" updating only description/comments on existing application-site without url-list -> Outcome.UPDATE
    plan_meta_upd = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_name_conflict": "update",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_baidu.com",
                    "description": "Updated metadata only",
                    "comments": "Ticket-123",
                }
            ],
        }
    )
    assert plan_meta_upd.actions[0].outcome == Outcome.UPDATE
    assert plan_meta_upd.actions[0].command == "set-application-site"
    assert plan_meta_upd.actions[0].payload["description"] == "Updated metadata only"
    assert plan_meta_upd.actions[0].payload["comments"] == "Ticket-123"
    assert "url-list" not in plan_meta_upd.actions[0].payload

    # 6. R5: action="present" for a non-existent application-site without url-list or application-signature -> Outcome.ERROR
    plan_missing_create = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_does_not_exist",
                    "description": "Missing url-list on create",
                }
            ],
        }
    )
    assert plan_missing_create.actions[0].outcome == Outcome.ERROR
    assert "url-list" in (plan_missing_create.actions[0].error or "")

    # 7. R5: signature-only application-site creation without primary-category defaults primary-category to "Custom_Application_Site"
    plan_sig_create = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_sig_only",
                    "application-signature": "http-header:X-Test",
                }
            ],
        }
    )
    assert plan_sig_create.actions[0].outcome == Outcome.CREATE
    assert plan_sig_create.actions[0].payload["primary-category"] == "Custom_Application_Site"
    assert plan_sig_create.actions[0].payload["application-signature"] == "http-header:X-Test"

    # 8. R10: duplicate url-list under a different name is detected via find_objects_by_value
    plan_dup_urls = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_ip_conflict": "reuse",
            "objects": [
                {
                    "type": "application-site",
                    "name": "Site_baidu_alias",
                    "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                    "urls-defined-as-regular-expression": True,
                }
            ],
        }
    )
    assert plan_dup_urls.actions[0].outcome == Outcome.REUSE
    assert plan_dup_urls.actions[0].resolved_name == "Site_baidu.com"

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-004-1", "SCN-CPCRUD-004-2", "SCN-CPCRUD-005-1")
@pytest.mark.asyncio
async def test_planner_cold_cache_uses_show_objects_without_full_show_hosts_or_services() -> None:
    """Cold-cache `Planner.decide()` queries `show-objects` with exact candidate verification and zero `show-hosts` / `show-services-*` calls."""
    from arodonata.testing.replay_mock import FileReplayApiMock

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api_mock = FileReplayApiMock()

    branch_files = api_mock._domain_data["Branch"]
    branch_files["show-hosts"] = {
        "objects": [
            {
                "uid": "h-existing-10",
                "name": "Host_Existing_10_20_30_40",
                "type": "host",
                "ipv4-address": "10.20.30.40",
            },
            {
                "uid": "h-prefix-collision",
                "name": "Host_Prefix_10_20_30_400_Fake",
                "type": "host",
                "ipv4-address": "10.20.30.41",
                "comments": "mentions 10.20.30.40 in comments",
            },
        ]
    }
    branch_files["show-networks"] = {
        "objects": [
            {
                "uid": "net-16",
                "name": "Net_10_10_0_0_16",
                "type": "network",
                "subnet4": "10.10.0.0",
                "mask-length4": 16,
            },
            {
                "uid": "net-24",
                "name": "Net_10_10_0_0_24",
                "type": "network",
                "subnet4": "10.10.0.0",
                "mask-length4": 24,
            },
        ]
    }
    branch_files["show-address-ranges"] = {
        "objects": [
            {
                "uid": "rng-wide",
                "name": "Range_10_50_0_100_120",
                "type": "address-range",
                "ipv4-address-first": "10.50.0.100",
                "ipv4-address-last": "10.50.0.120",
            },
            {
                "uid": "rng-exact",
                "name": "Range_10_50_0_10_20",
                "type": "address-range",
                "ipv4-address-first": "10.50.0.10",
                "ipv4-address-last": "10.50.0.20",
            },
        ]
    }
    branch_files["show-services-tcp"] = {
        "objects": [
            {
                "uid": "svc-8080",
                "name": "TCP_8080",
                "type": "service-tcp",
                "port": "8080",
            },
            {
                "uid": "svc-80",
                "name": "TCP_80",
                "type": "service-tcp",
                "port": "80",
            },
        ]
    }
    branch_files["show-services-icmp"] = {
        "objects": [
            {
                "uid": "icmp-8",
                "name": "echo-request",
                "type": "service-icmp",
                "icmp-type": 8,
                "icmp-code": 0,
            }
        ]
    }
    api_mock.reset_counters()

    planner = Planner(api=api_mock, cache=cache)
    plan_res = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Branch",
            "on_ip_conflict": "reuse",
            "objects": [
                {"type": "host", "name": "New_Host_Alias", "ipv4-address": "10.20.30.40"},
                {"type": "host", "name": "Brand_New_Host", "ipv4-address": "10.99.88.77"},
                {"type": "host", "name": "Intra_Plan_Dup_Host", "ipv4-address": "10.99.88.77"},
                {"type": "network", "name": "New_Net_24_Alias", "subnet4": "10.10.0.0", "mask-length4": 24},
                {
                    "type": "address-range",
                    "name": "New_Range_Alias",
                    "ipv4-address-first": "10.50.0.10",
                    "ipv4-address-last": "10.50.0.20",
                },
            ],
            "services": [
                {"type": "service-tcp", "name": "New_HTTP_Alias", "port": "80"},
                {"type": "service-icmp", "name": "New_ICMP_Alias", "icmp-type": 8, "icmp-code": 0},
            ],
        }
    )

    outcomes_by_name = {a.requested_name: (a.outcome, a.resolved_name) for a in plan_res.actions}
    assert outcomes_by_name["New_Host_Alias"] == (Outcome.REUSE, "Host_Existing_10_20_30_40")
    assert outcomes_by_name["Brand_New_Host"] == (Outcome.CREATE, "Brand_New_Host")
    assert outcomes_by_name["Intra_Plan_Dup_Host"] == (Outcome.REUSE, "Brand_New_Host")
    assert outcomes_by_name["New_Net_24_Alias"] == (Outcome.REUSE, "Net_10_10_0_0_24")
    assert outcomes_by_name["New_Range_Alias"] == (Outcome.REUSE, "Range_10_50_0_10_20")
    assert outcomes_by_name["New_HTTP_Alias"] == (Outcome.REUSE, "TCP_80")
    assert outcomes_by_name["New_ICMP_Alias"] == (Outcome.REUSE, "echo-request")

    # Verify targeted `show-objects` was used for IP/subnet/range/port and single-page `show-services-icmp` for ICMP
    assert api_mock.api_call_counts.get(("Branch", "show-objects"), 0) == 5
    assert api_mock.api_call_counts.get(("Branch", "show-hosts"), 0) == 0
    assert api_mock.api_call_counts.get(("Branch", "show-networks"), 0) == 0
    assert api_mock.api_call_counts.get(("Branch", "show-address-ranges"), 0) == 0
    assert api_mock.api_call_counts.get(("Branch", "show-services-tcp"), 0) == 0
    assert api_mock.api_call_counts.get(("Branch", "show-services-icmp"), 0) == 1

    await db.close()


@pytest.mark.spec("SCN-CONFIG-006-3")
@pytest.mark.asyncio
async def test_cpcrud_service_plan_uses_settings_naming_prefixes_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """`CPCRUDService.plan()` uses `settings.cpcrud_naming_prefixes` by default and honors template/arg overrides."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.testing.replay_mock import FileReplayApiMock

    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE", "Range_")
    monkeypatch.setenv("ARODONATA_CPCRUD_RANGE_SEPARATOR", "_")
    monkeypatch.setenv("ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS", "true")

    api_mock = FileReplayApiMock()
    branch_files = api_mock._domain_data["Branch"]
    branch_files["show-address-ranges"] = {
        "objects": [
            {
                "uid": "rng-legacy-1",
                "name": "Legacy_Range_10_1_1_1_9",
                "type": "address-range",
                "ipv4-address-first": "10.1.1.1",
                "ipv4-address-last": "10.1.1.9",
            }
        ]
    }

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        template = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Branch",
            "on_ip_conflict": "create_new",
            "objects": [
                {
                    "type": "address-range",
                    "name": "req_rng",
                    "ipv4-address-first": "10.1.1.1",
                    "ipv4-address-last": "10.1.1.9",
                }
            ],
        }
        plan_default = await client.cpcrud.plan(template)
        assert plan_default.actions[0].outcome == Outcome.CREATE
        assert plan_default.actions[0].resolved_name == "Range_10.1.1.1_9"

        plan_tpl_override = await client.cpcrud.plan(
            {
                **template,
                "naming_prefixes": {
                    "address-range": "TplRng_",
                    "compress-range-same-subnet": False,
                    "range-separator": "-",
                },
            }
        )
        assert plan_tpl_override.actions[0].outcome == Outcome.CREATE
        assert plan_tpl_override.actions[0].resolved_name == "TplRng_10.1.1.1-10.1.1.9"

        plan_arg_override = await client.cpcrud.plan(
            template,
            naming_prefixes={"address-range": "ArgRng_"},
        )
        assert plan_arg_override.actions[0].outcome == Outcome.CREATE
        assert plan_arg_override.actions[0].resolved_name == "ArgRng_10.1.1.1_9"


@pytest.mark.spec("SCN-CPCRUD-009-5", "SCN-CPCRUD-009-6")
@pytest.mark.asyncio
async def test_planner_strict_set_missing_targets_fail_closed() -> None:
    """`operation='set'` or `'update'` targeting absent object, service, group, or rule fails closed with `Outcome.ERROR`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(cache)

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {"operation": "set", "type": "host", "name": "Missing_Host", "ipv4-address": "10.9.9.9"},
            ],
            "services": [
                {"operation": "update", "type": "service-tcp", "name": "Missing_TCP", "port": "9443"},
            ],
            "groups": [
                {"operation": "set", "type": "group", "name": "Missing_Grp", "members": ["Any"]},
                {"operation": "update", "type": "service-group", "name": "Missing_SvcGrp", "members": ["TCP_80"]},
            ],
            "rules": [
                # Even if traffic matches an existing rule, strict_name=True must NOT hijack it when name doesn't match
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Missing Rule Name",
                    "source": ["Host_10.1.1.10"],
                    "destination": ["Any"],
                    "service": ["TCP_80"],
                    "rule_action": "Accept",
                }
            ],
        }
    )

    assert len(plan.actions) == 5
    for act in plan.actions:
        assert act.outcome == Outcome.ERROR
        assert act.is_write_action is False
        assert "not found for update" in (act.error or "")

    await db.close()


@pytest.mark.spec(
    "SCN-CPCRUD-007-1",
    "SCN-CPCRUD-007-2",
    "SCN-CPCRUD-007-3",
    "SCN-CPCRUD-009-1",
    "SCN-CPCRUD-009-2",
    "SCN-CPCRUD-009-3",
    "SCN-CPCRUD-009-5",
)
@pytest.mark.asyncio
async def test_planner_incremental_url_list_and_rule_cell_updates_with_depends_on_and_guards() -> None:
    """`Planner` handles incremental `url-list` and rule cell `{add, remove}` patches, `depends_on`, UID dereferencing, and safety errors."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    # Use raw UIDs in rulebase + objects-dictionary to verify `_build_prior_rule_state` dereferencing
    api.access_rulebase_payload["objects-dictionary"] = [
        {"uid": "h-old-5", "name": "Host_10.0.0.5", "type": "host"},
        {"uid": NAT_ANY_OBJECT_UID, "name": "Any", "type": "CpmiAnyObject"},
        {"uid": "s-http", "name": "TCP_80", "type": "service-tcp"},
    ]
    api.access_rulebase_payload["rulebase"][0]["rulebase"][0]["source"] = ["h-old-5"]
    api.access_rulebase_payload["rulebase"][0]["rulebase"][0]["destination"] = [NAT_ANY_OBJECT_UID]
    api.access_rulebase_payload["rulebase"][0]["rulebase"][0]["service"] = ["s-http"]

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject.from_cp_dict(
                "mds1",
                "Corp",
                {
                    "uid": "site-cc-1",
                    "name": "Site__chinacloudapi.cn",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"],
                    "urls-defined-as-regular-expression": True,
                },
            ),
            CPObject.from_cp_dict(
                "mds1",
                "Corp",
                {"uid": "h-old-5", "name": "Host_10.0.0.5", "type": "host", "ipv4-address": "10.0.0.5"},
            ),
            CPObject.from_cp_dict(
                "mds1",
                "Corp",
                {
                    "uid": "site-legacy-cc",
                    "name": "Custom_Legacy_Static",
                    "type": "application-site",
                    "primary-category": "Custom_Application_Site",
                    "url-list": ["HTTPS://Partner.Example.com"],
                    "urls-defined-as-regular-expression": False,
                },
            ),
        ],
    )

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_ip_conflict": "reuse",
            "objects": [
                {"id": "create-h1", "type": "host", "name": "Host_10.1.1.1", "ipv4-address": "10.1.1.1"},
                {
                    "operation": "set",
                    "type": "application-site",
                    "name": "Site__chinacloudapi.cn",
                    "url-list": {"add": [r"\.partner\.cn"], "remove": [r"\/chinacloudapi\.cn"]},
                },
                {
                    "type": "application-site",
                    "name": "Site_partner_alias",
                    "url-list": ["https://partner.example.com"],
                    "urls-defined-as-regular-expression": False,
                },
            ],
            "services": [
                {"id": "create-8443", "type": "service-tcp", "name": "TCP_8443", "port": "8443"},
            ],
            "rules": [
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow Web",
                    "source": {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]},
                    "service": {"add": ["TCP_8443"]},
                }
            ],
        }
    )

    by_name = {a.requested_name: a for a in plan.actions}
    assert by_name["Site__chinacloudapi.cn"].outcome == Outcome.UPDATE
    assert by_name["Site__chinacloudapi.cn"].payload["url-list"] == [r"\.chinacloudapi\.cn", r"\.partner\.cn"]
    assert by_name["Site_partner_alias"].outcome == Outcome.REUSE
    assert by_name["Site_partner_alias"].resolved_name == "Custom_Legacy_Static"

    rule_act = by_name["Allow Web"]
    assert rule_act.outcome == Outcome.UPDATE
    assert rule_act.command == "set-access-rule"
    assert "create-h1" in rule_act.depends_on
    assert "create-8443" in rule_act.depends_on
    assert rule_act.payload["source"] == {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}
    assert rule_act.payload["service"] == {"add": ["TCP_8443"]}
    assert rule_act.prior_state is not None
    assert rule_act.prior_state["source"] == ["Host_10.0.0.5"]
    assert rule_act.prior_state["destination"] == ["Any"]
    assert rule_act.prior_state["service"] == ["TCP_80"]

    # Safety errors surface as Outcome.ERROR
    err_plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                {
                    "operation": "set",
                    "type": "application-site",
                    "name": "Site__chinacloudapi.cn",
                    "url-list": {"remove": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"]},
                }
            ],
            "rules": [
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow Web",
                    "source": {"remove": ["Host_10.0.0.5"]},
                },
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow Web",
                    "destination": {"add": ["Host_10.0.0.5"]},
                },
                {
                    # Unmatched rule with delta cell under default 'present' verb must NOT create Any rule
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Typo Missing Rule",
                    "source": {"add": ["Host_10.1.1.1"]},
                },
                {
                    # Unnamed rule with delta cell under default 'present' verb must fail closed
                    "type": "access-rule",
                    "layer": "Network",
                    "source": {"add": ["Host_10.1.1.1"]},
                },
            ],
        }
    )
    assert err_plan.actions[0].outcome == Outcome.ERROR
    assert "empty url-list" in (err_plan.actions[0].error or "")
    assert err_plan.actions[1].outcome == Outcome.ERROR
    assert err_plan.actions[1].requested_name == "Allow Web"
    assert err_plan.actions[1].resolved_name == "Allow Web"
    assert "widens to 'Any'" in (err_plan.actions[1].error or "")
    assert err_plan.actions[2].outcome == Outcome.ERROR
    assert "include 'Any' in 'remove'" in (err_plan.actions[2].error or "")
    assert err_plan.actions[3].outcome == Outcome.ERROR
    assert "Cannot create access-rule" in (err_plan.actions[3].error or "")
    assert err_plan.actions[4].outcome == Outcome.ERROR
    assert "Cannot create access-rule" in (err_plan.actions[4].error or "")

    # Positional rule_number update + rename works even under strict_name
    rename_by_num_plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "rules": [
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "rule_number": 1,
                    "name": "Allow Web v2",
                    "source": {"add": ["Host_10.0.0.5"]},
                }
            ],
        }
    )
    assert rename_by_num_plan.actions[0].outcome == Outcome.UPDATE
    assert rename_by_num_plan.actions[0].payload["new-name"] == "Allow Web v2"

    await db.close()


@pytest.mark.spec("SCN-CPCRUD-016-2")
@pytest.mark.asyncio
async def test_single_pass_planner_steps_and_split_diff_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `_collect_ordered_steps` runs once per target and split diff helpers preserve diff parity."""
    from arodonata.core.models.rulebase import AccessRuleEntry, NatRuleEntry
    from arodonata.cpcrud.differ import (
        _diff_address_range,
        _diff_application_site,
        _diff_host,
        _diff_nat_rule,
        _diff_network,
        _diff_policy_rule,
        compute_object_diff,
        compute_rule_diff,
    )

    for fn in (
        _diff_host,
        _diff_network,
        _diff_address_range,
        _diff_application_site,
        _diff_nat_rule,
        _diff_policy_rule,
    ):
        assert callable(fn)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(cache)

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    collect_calls = 0
    orig_collect = planner._collect_ordered_steps

    def _counting_collect(target: Any) -> list[tuple[str, dict[str, Any]]]:
        nonlocal collect_calls
        collect_calls += 1
        return orig_collect(target)

    monkeypatch.setattr(planner, "_collect_ordered_steps", _counting_collect)

    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "targets": [
                {
                    "domain": "Corp",
                    "objects": [{"type": "host", "name": "New_SinglePass_1", "ipv4-address": "10.9.8.1"}],
                },
                {
                    "domain": "Corp",
                    "objects": [{"type": "host", "name": "New_SinglePass_2", "ipv4-address": "10.9.8.2"}],
                },
            ],
        }
    )
    assert collect_calls == 2
    assert len(plan.actions) == 2

    # Split object diff helpers
    net_obj = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {"uid": "net-1", "name": "Net_10_1", "type": "network", "subnet4": "10.1.0.0", "mask-length4": 24},
    )
    net_diffs, net_payload = compute_object_diff({"subnet4": "10.2.0.0", "mask-length4": 16}, net_obj)
    assert set(net_diffs) == {"subnet4", "mask-length4"}
    assert net_payload == {"subnet4": "10.2.0.0", "mask-length4": 16}

    rng_obj = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "rng-1",
            "name": "Rng_1",
            "type": "address-range",
            "ipv4-address-first": "10.1.1.1",
            "ipv4-address-last": "10.1.1.10",
        },
    )
    rng_diffs, _ = compute_object_diff({"ipv4-address-last": "10.1.1.20"}, rng_obj)
    assert set(rng_diffs) == {"ipv4-address-last"}

    # Split rule diff helpers (NAT + policy rule)
    nat_rule = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_name="Standard",
        package_uid="pkg-1",
        layer_name="NAT",
        uid="nr-1",
        rule_number="1",
        name="Nat1",
        method="static",
        original_source="Host_A",
        translated_source="Original",
    )
    nat_diffs, _ = compute_rule_diff({"translated-source": "Host_NAT"}, nat_rule, rulebase_type="nat")
    assert set(nat_diffs) == {"translated-source"}

    acc_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_name="Standard",
        package_uid="pkg-1",
        layer_name="Network",
        layer_uid="layer-1",
        uid="ar-1",
        rule_number="1",
        name="Allow1",
        action="Accept",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
        install_on=["Policy Targets"],
    )
    acc_diffs, _ = compute_rule_diff({"rule_action": "Drop"}, acc_rule, rulebase_type="access")
    assert set(acc_diffs) == {"action"}

    await db.close()


def test_resolve_domain_name_treats_none_as_empty() -> None:
    """DA-014/DA-021: `_resolve_domain_name` normalizes blank/`None` to `SYSTEM_DOMAIN_KEY` without aliasing `'Top'`."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.cpcrud.planner import _resolve_domain_name

    assert _resolve_domain_name({"domain": None}, default="Corp") == "Corp"
    assert _resolve_domain_name({"domain": None}, default="") == SYSTEM_DOMAIN_KEY
    assert _resolve_domain_name({"domain": "   "}, default="") == SYSTEM_DOMAIN_KEY
    assert _resolve_domain_name({"domain": "Top"}, default="") == "Top"
    assert _resolve_domain_name({"domain": "Global"}, default="Corp") == "Global"


@pytest.mark.spec("SCN-CPCRUD-017-2")
@pytest.mark.asyncio
async def test_check_where_used_blocks_referenced_entities_and_ignores_deleted_siblings() -> None:
    """SCN-CPCRUD-017-2 (DA-014, DA-051): Block delete with check_where_used=True when active refs exist across host/service/group/service-group."""
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject.from_cp_dict(
                "mds1", "Corp", {"uid": "u-h1", "name": "H_Used", "type": "host", "ipv4-address": "10.1.1.1"}
            ),
            CPObject.from_cp_dict(
                "mds1", "Corp", {"uid": "u-g1", "name": "G_Used", "type": "group", "members": ["H_Used"]}
            ),
            CPObject.from_cp_dict(
                "mds1", "Corp", {"uid": "u-g-ref", "name": "G_Holder", "type": "group", "members": ["H_Dead"]}
            ),
        ],
        services=[
            CPService.from_cp_dict(
                "mds1", "Corp", {"uid": "u-s1", "name": "S_Used", "type": "service-tcp", "port": "8080"}
            ),
            CPService.from_cp_dict(
                "mds1", "Corp", {"uid": "u-sg1", "name": "SG_Used", "type": "service-group", "members": []}
            ),
        ],
    )

    orig_call = api.api_call

    async def _where_used_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
    ) -> ApiCallResult:
        if command == "where-used":
            target = (payload or {}).get("uid") or (payload or {}).get("name")
            if target in ("u-h1", "H_Used"):
                return ApiCallResult(
                    success=True,
                    data={
                        "used-directly": {
                            "objects": [{"uid": "u-g1", "name": "G_Used", "type": "group"}],
                            "access-control-rules": [],
                        },
                        "used-indirectly": {"objects": []},
                    },
                )
            if target in ("u-s1", "S_Used", "u-g1", "G_Used", "u-sg1", "SG_Used"):
                return ApiCallResult(
                    success=True,
                    data={
                        "used-directly": {
                            "objects": [{"uid": "u-g-ref", "name": "G_Holder", "type": "group"}],
                        },
                        "used-indirectly": {"objects": []},
                    },
                )
            return ApiCallResult(success=True, data={"used-directly": {}, "used-indirectly": {}})
        return await orig_call(
            mgmt_name,
            command,
            payload,
            domain=domain,
            sid=sid,
            server_ip=server_ip,
            wait_for_task=wait_for_task,
        )

    api.api_call = _where_used_call  # type: ignore[method-assign]
    planner = Planner(api=api, cache=cache)
    try:
        # 1. Referenced host, service-tcp, group, and service-group all fail with Outcome.ERROR
        blocked_plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {"operation": "delete", "type": "host", "name": "H_Used", "check_where_used": True},
                    {"operation": "delete", "type": "service-tcp", "name": "S_Used", "check_where_used": True},
                    {"operation": "delete", "type": "group", "name": "G_Used", "check_where_used": True},
                    {"operation": "delete", "type": "service-group", "name": "SG_Used", "check_where_used": True},
                ],
            }
        )
        assert len(blocked_plan.actions) == 4
        assert all(act.outcome == Outcome.ERROR for act in blocked_plan.actions)
        assert all("where" in (act.error or "").lower() for act in blocked_plan.actions)

        # 2. Deleting referencing sibling G_Used first allows H_Used delete in the same plan
        unblocked_plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {"operation": "delete", "type": "group", "name": "G_Used", "check_where_used": False},
                    {"operation": "delete", "type": "host", "name": "H_Used", "check_where_used": True},
                ],
            }
        )
        assert [a.outcome for a in unblocked_plan.actions] == [Outcome.DELETE, Outcome.DELETE]
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-018-1")
async def test_planner_explicit_id_collision_virtual_rule_overlay_protocol_zero_and_https_inline() -> None:
    """DA-005, DA-027, DA-045, DA-047: Explicit act-N skipping, intra-plan virtual rule overlay, protocol=0, and HTTPS inline-layer omission."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.common import ApiCallResult
    from arodonata.core.models.rulebase import (
        DomainRulebaseSnapshot,
    )
    from arodonata.cpcrud.planner import Planner

    class _MinApi:
        async def api_call(
            self, mgmt: str, cmd: str, payload: dict[str, Any] | None = None, **_k: Any
        ) -> ApiCallResult:
            if cmd == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": "s-1", "publish-time": {"posix": 1700000000000}})
            if cmd in ("show-access-rulebase", "show-https-rulebase"):
                return ApiCallResult(success=True, data={"uid": "l-1", "name": "Network", "rulebase": [], "total": 0})
            return ApiCallResult(success=False, status_code=404, error_code="generic_err_object_not_found")

        async def api_query(self, *_a: Any, **_k: Any) -> ApiQueryResult:
            return ApiQueryResult(success=True, objects=[], total=0)

    class _MinCache:
        async def get_sync_state(self, *_a: Any, **_k: Any) -> DomainSyncState | None:
            return None

        async def get_objects(self, **_k: Any) -> list[CPObject]:
            return []

        async def get_object_by_uid(self, *_a: Any) -> CPObject | None:
            return None

        async def get_services(self, **_k: Any) -> list[CPService]:
            return []

        async def get_service_by_uid(self, *_a: Any) -> CPService | None:
            return None

        async def get_rulebase_snapshot(self, *_a: Any, **_k: Any) -> DomainRulebaseSnapshot | None:
            return None

    planner = Planner(api=_MinApi(), cache=_MinCache(), default_mgmt_name="mds1")  # type: ignore[arg-type]

    # DA-005: Reject blank/duplicate IDs
    with pytest.raises(ValidationError):
        await planner.decide(
            {"domain_name": "Corp", "objects": [{"id": "  ", "type": "host", "name": "h0", "ipv4-address": "1.1.1.1"}]}
        )
    with pytest.raises(ValidationError):
        await planner.decide(
            {
                "domain_name": "Corp",
                "objects": [
                    {"id": "dup", "type": "host", "name": "h1", "ipv4-address": "1.1.1.1"},
                    {"id": "dup", "type": "host", "name": "h2", "ipv4-address": "1.1.1.2"},
                ],
            }
        )

    # DA-005 + DA-027 + DA-045 + DA-047 combined plan
    plan = await planner.decide(
        {
            "domain_name": "Corp",
            "services": [
                {"id": "act-1", "type": "service-other", "name": "hopopt-0", "ip_protocol": 0},
            ],
            "rules": [
                {
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "r-chain",
                    "action": "Accept",
                    "source": ["Any"],
                    "destination": ["Any"],
                    "service": ["Any"],
                },
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "r-chain",
                    "comments": "updated in-plan",
                },
                {
                    "type": "https-rule",
                    "layer": "HTTPS Inspection",
                    "name": "https-r1",
                    "inline_layer": "should-not-send",
                },
            ],
        }
    )
    ids = [a.action_id for a in plan.actions]
    assert len(set(ids)) == len(ids)
    assert ids[0] == "act-1"
    assert ids[1] == "act-2"
    svc_act, r_add, r_set, https_add = plan.actions
    assert svc_act.payload["ip-protocol"] == 0
    assert r_add.outcome == Outcome.CREATE
    assert r_set.outcome == Outcome.UPDATE
    assert "uid" not in r_set.payload
    assert r_set.payload["name"] == "r-chain"
    assert r_add.action_id in r_set.depends_on
    assert "inline-layer" not in https_add.payload


@pytest.mark.spec("SCN-CPCRUD-019-1")
@pytest.mark.asyncio
async def test_scn_cpcrud_019_1_virtual_rule_ordering_delta_safety_unnamed_guard_and_where_used() -> None:
    """SCN-CPCRUD-019-1: multi-create & rename above cleanup, sequential delta widening guard, unnamed rule fail-closed, and active where-used overlay."""
    from arodonata.core.models.rulebase import AccessRuleEntry, DomainRulebaseSnapshot

    cleanup_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-net",
        layer_name="Network",
        uid="uid-cleanup",
        name="Cleanup rule",
        position=2,
        action="Drop",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    existing_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-net",
        layer_name="Network",
        uid="uid-allow-web",
        name="AllowWeb",
        position=1,
        action="Accept",
        source=["h-a", "h-b"],
        destination=["Any"],
        service=["Any"],
        raw_data={
            "uid": "uid-allow-web",
            "name": "AllowWeb",
            "action": {"name": "Accept"},
            "source": ["h-a", "h-b"],
            "destination": ["Any"],
            "service": ["Any"],
        },
    )
    objs_dict = {
        "h-a": {"uid": "h-a", "name": "Host_A", "type": "host"},
        "h-b": {"uid": "h-b", "name": "Host_B", "type": "host"},
        "g-1": {"uid": "g-1", "name": "OldGrp", "type": "group"},
        "h-del": {"uid": "h-del", "name": "H_Decom", "type": "host"},
        "any": {"uid": "97aeb369-9aea-11d5-bd16-0090272ccb30", "name": "Any", "type": "CpmiAnyObject"},
    }
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        access_rules=[existing_rule, cleanup_rule],
    )

    class _OverlayApi:
        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **_kw: Any) -> Any:
            if cmd == "show-last-published-session":
                return ApiCallResult(success=True, data={"session-uid": "s-1"})
            if cmd == "show-access-rulebase":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "l-net",
                        "name": "Network",
                        "total": 2,
                        "to": 2,
                        "objects-dictionary": list(objs_dict.values()),
                        "rulebase": [
                            existing_rule.raw_data,
                            {
                                "uid": "uid-cleanup",
                                "name": "Cleanup rule",
                                "action": {"name": "Drop"},
                                "source": ["Any"],
                                "destination": ["Any"],
                                "service": ["Any"],
                            },
                        ],
                    },
                )
            if cmd in {"show-object", "show-host", "show-group"}:
                n = str((payload or {}).get("name") or "")
                u = str((payload or {}).get("uid") or "")
                obj_match = objs_dict.get(u) if u else None
                if obj_match is None and n:
                    for v in objs_dict.values():
                        if v["name"] == n:
                            obj_match = v
                            break
                if obj_match is not None:
                    if cmd == "show-object":
                        return ApiCallResult(success=True, data={"object": obj_match})
                    return ApiCallResult(success=True, data=obj_match)
                return ApiCallResult(success=False, status_code=404, error_code="generic_err_object_not_found")
            if cmd == "where-used":
                n = str((payload or {}).get("name") or "")
                u = str((payload or {}).get("uid") or "")
                if n == "H_Decom" or u == "h-del":
                    return ApiCallResult(
                        success=True,
                        data={
                            "used-directly": {
                                "total": 2,
                                "access-control-rules": [
                                    {"rule": {"uid": "uid-allow-web", "name": "AllowWeb"}, "position": 1}
                                ],
                                "objects": [{"uid": "g-1", "name": "OldGrp", "type": "group"}],
                            },
                            "used-indirectly": {"total": 0},
                        },
                    )
                return ApiCallResult(
                    success=True, data={"used-directly": {"total": 0}, "used-indirectly": {"total": 0}}
                )
            return ApiCallResult(success=True, data={})

    class _OverlayCache:
        async def get_sync_state(self, *_a: Any) -> None:
            return None

        async def get_objects(self, **_k: Any) -> list[CPObject]:
            return [
                CPObject(
                    mgmt_name="mds1", domain_name="Corp", uid="h-a", name="Host_A", type="host", ipv4_address="10.0.0.1"
                ),
                CPObject(
                    mgmt_name="mds1", domain_name="Corp", uid="h-b", name="Host_B", type="host", ipv4_address="10.0.0.2"
                ),
                CPObject(mgmt_name="mds1", domain_name="Corp", uid="g-1", name="OldGrp", type="group"),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="h-del",
                    name="H_Decom",
                    type="host",
                    ipv4_address="10.0.0.9",
                ),
            ]

        async def get_object_by_uid(self, *_a: Any) -> None:
            return None

        async def get_object_by_name(self, _m: str, _d: str, name: str) -> CPObject | None:
            for o in await self.get_objects():
                if o.name == name:
                    return o
            return None

        async def get_services(self, **_k: Any) -> list[CPService]:
            return []

        async def get_service_by_uid(self, *_a: Any) -> None:
            return None

        async def get_rulebase_snapshot(self, *_a: Any, **_k: Any) -> DomainRulebaseSnapshot | None:
            return snap

    planner = Planner(api=_OverlayApi(), cache=_OverlayCache(), default_mgmt_name="mds1")  # type: ignore[arg-type]

    # 1. Rename existing rule + create two position="bottom" rules -> BOTH stay above uid-cleanup!
    plan_order = await planner.decide(
        {
            "domain_name": "Corp",
            "operations": [
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "AllowWeb",
                    "new-name": "AllowWebRenamed",
                },
                {
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Rule_1",
                    "action": "Accept",
                    "source": ["Host_A"],
                },
                {
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Rule_2",
                    "action": "Accept",
                    "source": ["Host_B"],
                },
            ],
        }
    )
    add1, add2 = plan_order.actions[1], plan_order.actions[2]
    assert add1.outcome == Outcome.CREATE, add1.error
    assert add2.outcome == Outcome.CREATE, add2.error
    assert add1.payload["position"] == {"above": "uid-cleanup"}
    assert add2.payload["position"] == {"above": "uid-cleanup"}

    # 2. Sequential {remove: [Host_A]} then {remove: [Host_B]} MUST fail closed with DiffSafetyError (no silent Any widening)
    plan_widen = await planner.decide(
        {
            "domain_name": "Corp",
            "operations": [
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "AllowWeb",
                    "source": {"remove": ["Host_A"]},
                },
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "AllowWeb",
                    "source": {"remove": ["Host_B"]},
                },
            ],
        }
    )
    assert plan_widen.actions[0].outcome == Outcome.UPDATE
    assert plan_widen.actions[1].outcome == Outcome.ERROR
    assert "Any" in (plan_widen.actions[1].error or "")

    # 3. Unnamed virtual rule created in Step 1 fails closed on Step 2 match instead of sending "planned:" UID
    plan_unnamed = await planner.decide(
        {
            "domain_name": "Corp",
            "operations": [
                {
                    "id": "u1",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "action": "Accept",
                    "source": ["Host_A"],
                },
                {
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "source": ["Host_A"],
                    "action": "Accept",
                    "comments": "v2",
                },
            ],
        }
    )
    assert plan_unnamed.actions[0].outcome == Outcome.CREATE
    assert plan_unnamed.actions[1].outcome == Outcome.ERROR
    assert "planned:" not in str(plan_unnamed.actions[1].payload)

    # 4. Renamed group OldGrp->NewGrp does NOT count as virtually deleted for H_Decom check_where_used;
    #    whereas deleting AllowWeb + keeping NewGrp renamed still blocks via OldGrp!
    plan_wu = await planner.decide(
        {
            "domain_name": "Corp",
            "operations": [
                {"operation": "delete", "type": "access-rule", "layer": "Network", "name": "AllowWeb"},
                {"operation": "set", "type": "group", "name": "OldGrp", "new-name": "NewGrp"},
                {"operation": "delete", "type": "host", "name": "H_Decom", "check_where_used": True},
            ],
        }
    )
    del_host_act = plan_wu.actions[2]
    assert del_host_act.outcome == Outcome.ERROR
    assert "OldGrp" in (del_host_act.error or "")
    assert "AllowWeb" not in (del_host_act.error or "")


@pytest.mark.spec("SCN-CPCRUD-020-2")
@pytest.mark.asyncio
async def test_virtual_rule_position_no_planned_uid_rename_chain_and_non_traffic_any_strip() -> None:
    """SCN-CPCRUD-020-2: Chained position above planned cleanup rule avoids planned: UID, sets depends_on, preserves rename identity, and strips Any on non-traffic patches."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    api.access_rulebase_payload = {"uid": "layer-net-1", "name": "Network", "rulebase": [], "to": 0, "total": 0}
    orig_call = api.api_call

    async def _threat_aware_api(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kw: Any,
    ) -> ApiCallResult:
        if command == "show-threat-rulebase":
            return ApiCallResult(
                success=True, data={"uid": "layer-tp-1", "name": "Threat", "rulebase": [], "to": 0, "total": 0}
            )
        return await orig_call(mgmt_name, command, payload, **kw)

    api.api_call = _threat_aware_api  # type: ignore[method-assign]
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1", domain_name="Corp", uid="h-a", name="Host_A", type="host", ipv4_address="10.0.0.1"
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="gw-1",
                name="GW_1",
                type="simple-gateway",
                ipv4_address="10.0.0.254",
            ),
        ],
    )
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]

    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "operations": [
                # 1. Create cleanup rule in empty layer
                {
                    "id": "add-cleanup",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Cleanup rule",
                    "rule_action": "Drop",
                },
                # 2. Create rule with position="bottom" -> should emit {"above": "Cleanup rule"} (not "planned:...") and depend on "add-cleanup"
                {
                    "id": "add-web",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow_Web_v1",
                    "rule_action": "Accept",
                    "source": ["Host_A"],
                    "install-on": ["Any"],
                },
                # 3. Rename Allow_Web_v1 -> Allow_Web_v2
                {
                    "id": "rename-web",
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow_Web_v1",
                    "new-name": "Allow_Web_v2",
                },
                # 4. Narrow install-on via delta {add, remove: ["Any"]} cleanly
                {
                    "id": "update-web",
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Allow_Web_v2",
                    "install-on": {"add": ["GW_1"], "remove": ["Any"]},
                },
                # 5. Also verify protected-scope & site-category virtual patches strip Any when adding specific values
                {
                    "id": "add-tp",
                    "operation": "add",
                    "type": "threat-rule",
                    "layer": "Threat",
                    "name": "TP_1",
                    "rule_action": "Detect",
                    "protected-scope": ["Any"],
                },
                {
                    "id": "set-tp",
                    "operation": "set",
                    "type": "threat-rule",
                    "layer": "Threat",
                    "name": "TP_1",
                    "protected-scope": {"add": ["Host_A"], "remove": ["Any"]},
                },
                {
                    "id": "set-tp-2",
                    "operation": "set",
                    "type": "threat-rule",
                    "layer": "Threat",
                    "name": "TP_1",
                    "protected-scope": ["Host_A"],
                },
            ],
        }
    )

    act_web = plan.actions[1]
    assert act_web.outcome == Outcome.CREATE
    assert act_web.payload["position"] == {"above": "Cleanup rule"}
    assert "planned:" not in str(act_web.payload["position"])
    assert "add-cleanup" in act_web.depends_on

    act_rename = plan.actions[2]
    assert act_rename.outcome == Outcome.UPDATE
    assert act_rename.resolved_name == "Allow_Web_v2"
    assert (act_rename.target_uid or "").startswith("planned:")
    assert "add-web" in act_rename.depends_on

    act_update = plan.actions[3]
    assert act_update.outcome == Outcome.UPDATE
    assert "rename-web" in act_update.depends_on
    assert act_update.payload["install-on"] == {"add": ["GW_1"], "remove": ["Any"]} or act_update.payload[
        "install-on"
    ] == {"add": ["GW_1"]}

    act_tp_set = plan.actions[5]
    assert act_tp_set.outcome == Outcome.UPDATE
    act_tp_noop = plan.actions[6]
    # Because set-tp stripped "Any" from virtual state, asserting ["Host_A"] next is UNCHANGED!
    assert act_tp_noop.outcome == Outcome.UNCHANGED
    from arodonata.cpcrud._planner_rule_steps import _apply_list_cell_patch

    assert _apply_list_cell_patch(["Any"], ["Any"], {"add": ["Host_A"]}, is_traffic_field=False, obj_dict=None) == [
        "Host_A"
    ]
    await db.close()


@pytest.mark.spec("SCN-CPCRUD-022-1")
@pytest.mark.asyncio
async def test_rule_namespace_isolation_and_target_scoped_virtual_uids() -> None:
    """SCN-CPCRUD-022-1: Rule actions do not pollute entity refs/failed_refs/runtime_failed_names and scope virtual/DELETE keys by target_key."""
    from arodonata.cpcrud._executor_helpers import _record_runtime_failure
    from arodonata.cpcrud.models import PlannedAction

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    orig_call = api.api_call

    async def _dual_layer_api(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kw: Any,
    ) -> ApiCallResult:
        if command == "show-access-rulebase":
            layer_name = (payload or {}).get("name") or "Network"
            if layer_name == "LayerA":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-a",
                        "name": "LayerA",
                        "rulebase": [
                            {
                                "uid": "r-a-1",
                                "name": "SharedName",
                                "type": "access-rule",
                                "rule-number": 1,
                                "source": ["Any"],
                                "destination": ["Any"],
                                "service": ["Any"],
                                "action": {"name": "Accept"},
                            }
                        ],
                        "to": 1,
                        "total": 1,
                    },
                )
            return ApiCallResult(
                success=True,
                data={"uid": "layer-b", "name": "LayerB", "rulebase": [], "to": 0, "total": 0},
            )
        return await orig_call(mgmt_name, command, payload, **kw)

    api.api_call = _dual_layer_api  # type: ignore[method-assign]
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-shared",
                name="SharedName",
                type="host",
                ipv4_address="10.0.0.10",
            ),
        ],
    )
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]

    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "operations": [
                # 1. Failing access-rule named "SharedName" -> must NOT add "SharedName" to failed_refs!
                {
                    "id": "fail-rule",
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "LayerB",
                    "name": "MissingRule",
                },
                {
                    "id": "fail-rule-shared",
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "LayerB",
                    "name": "SharedName",
                },
                # 2. Group referencing host "SharedName" -> must NOT be skipped due to failed rule!
                {
                    "id": "grp-using-host",
                    "operation": "add",
                    "type": "group",
                    "name": "Grp_Host",
                    "members": ["SharedName"],
                },
                # 3. Delete rule SharedName in LayerA, then create SharedName in LayerB with scoped virtual_uid
                {
                    "id": "del-a",
                    "operation": "delete",
                    "type": "access-rule",
                    "layer": "LayerA",
                    "name": "SharedName",
                },
                {
                    "id": "add-b",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "LayerB",
                    "name": "SharedName",
                    "rule_action": "Accept",
                },
                {
                    "id": "set-b",
                    "operation": "set",
                    "type": "access-rule",
                    "layer": "LayerB",
                    "name": "SharedName",
                    "comments": "updated in LayerB",
                },
            ],
        }
    )

    grp_act = plan.actions[2]
    assert grp_act.outcome == Outcome.CREATE
    assert "fail-rule-shared" not in grp_act.depends_on

    add_b_act = plan.actions[4]
    assert add_b_act.outcome == Outcome.CREATE
    # Delete on LayerA must NOT become a cross-layer dependency for LayerB add
    assert "del-a" not in add_b_act.depends_on

    # Subsequent update on LayerB targets the target_key-scoped virtual UID
    set_b_act = plan.actions[5]
    assert set_b_act.outcome == Outcome.UPDATE
    assert set_b_act.target_uid == "planned:access-rule:LayerB:SharedName"

    # Runtime failure tracking excludes rule names from runtime_failed_names
    r_failed_names: set[str] = set()
    r_failed_ids: set[str] = set()
    _record_runtime_failure(
        PlannedAction(
            action_id="r-act-1",
            mgmt_name="mds1",
            domain_name="Corp",
            operation="set",
            object_type="access-rule",
            name="SharedName",
            requested_name="SharedName",
            outcome=Outcome.ERROR,
        ),
        r_failed_names,
        r_failed_ids,
    )
    assert "r-act-1" in r_failed_ids
    assert "SharedName" not in r_failed_names
    await db.close()


@pytest.mark.spec("SCN-CPCRUD-022-2")
@pytest.mark.asyncio
async def test_section_aware_virtual_rules_and_top_anchors() -> None:
    """SCN-CPCRUD-022-2: _plan_rule_create infers section metadata and HybridStateReader honors 'top' / {'top': sec} anchors."""
    from arodonata.cpcrud.state_reader import HybridStateReader

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    api.access_rulebase_payload = {
        "uid": "layer-sec",
        "name": "Network",
        "rulebase": [
            {
                "type": "access-section",
                "uid": "sec-dmz",
                "name": "DMZ",
                "from": 1,
                "to": 1,
                "rulebase": [
                    {
                        "uid": "r-dmz-1",
                        "name": "DMZ_Existing",
                        "type": "access-rule",
                        "rule-number": 1,
                        "source": ["10.1.1.0/24"],
                        "destination": ["Any"],
                        "service": ["Any"],
                        "action": {"name": "Accept"},
                    }
                ],
            }
        ],
        "to": 1,
        "total": 1,
    }
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="net-1",
                name="10.1.1.0/24",
                type="network",
                subnet4="10.1.1.0",
                mask_length4=24,
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="net-2",
                name="10.2.2.0/24",
                type="network",
                subnet4="10.2.2.0",
                mask_length4=24,
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="net-3",
                name="10.3.3.0/24",
                type="network",
                subnet4="10.3.3.0",
                mask_length4=24,
            ),
        ],
    )
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]

    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "operations": [
                {
                    "id": "add-sec-top",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "DMZ_SecTop",
                    "source": ["10.2.2.0/24"],
                    "rule_action": "Accept",
                    "position": {"top": "DMZ"},
                },
                {
                    "id": "add-global-top",
                    "operation": "add",
                    "type": "access-rule",
                    "layer": "Network",
                    "name": "Layer_Top",
                    "source": ["10.3.3.0/24"],
                    "rule_action": "Drop",
                    "position": "top",
                },
            ],
        }
    )

    assert plan.actions[0].outcome == Outcome.CREATE
    assert plan.actions[1].outcome == Outcome.CREATE

    reader = HybridStateReader(api=api, cache=cache)  # type: ignore[arg-type]
    from arodonata.cpcrud._planner_rule_steps import _build_virtual_rule_from_payload

    for act in plan.actions:
        v_rule = _build_virtual_rule_from_payload(
            mgmt_name="mds1",
            domain_name="Corp",
            rb_type="access",
            rule_type="access-rule",
            uid=f"planned:access-rule:Network:{act.name}",
            payload=act.payload,
            position=1,
            section_uid="sec-dmz" if act.name == "DMZ_SecTop" else None,
            section_name="DMZ" if act.name == "DMZ_SecTop" else None,
        )
        reader.record_virtual_rule(
            "mds1",
            "Corp",
            "access",
            "Network",
            v_rule,
            placement_position=act.payload["position"],
        )

    paged_after = await reader.get_rulebase("mds1", "Corp", rulebase_type="access", layer="Network")
    names_in_order = [r.name for r in paged_after.access_rules]
    assert names_in_order[0] == "Layer_Top"
    assert names_in_order[1] == "DMZ_SecTop"
    assert names_in_order[2] == "DMZ_Existing"
    await db.close()


@pytest.mark.spec("SCN-CPCRUD-022-3")
@pytest.mark.asyncio
async def test_parent_groups_on_create_exact_icmp_and_https_prior_state() -> None:
    """SCN-CPCRUD-022-3: Parent groups resolve/depend on CREATE, ICMP matches code exactly, action strips whitespace, and HttpsRuleEntry omits inline-layer."""
    from arodonata.core.models.rulebase import HttpsRuleEntry
    from arodonata.core.models.services import CPService
    from arodonata.cpcrud._planner_helpers import _build_prior_rule_state
    from arodonata.cpcrud.differ import compute_rule_diff
    from arodonata.cpcrud.rule_identity import extract_explicit_rule_action

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-clash",
                name="AppGrp",
                type="group",
            ),
        ],
        services=[
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="icmp-8-1",
                name="icmp_type8_code1",
                type="service-icmp",
                icmp_type=8,
                icmp_code=1,
            ),
        ],
    )
    from arodonata.cpcrud.models import DomainStamp
    from arodonata.cpcrud.state_reader import HybridStateReader

    planner = Planner(
        api=api,
        cache=cache,
        default_mgmt_name="mds1",  # type: ignore[arg-type]
    )
    reader = HybridStateReader(api=api, cache=cache)  # type: ignore[arg-type]
    reader.set_domain_stamp(
        DomainStamp(
            mgmt_name="mds1",
            domain_name="Corp",
            readable=True,
            last_session_uid=api.published_uid,
            last_published_at=datetime(2026, 10, 24, 8, 0, 0),
        )
    )

    # 1. Exact ICMP matching: icmp_code=None must NOT match existing service with icmp_code=1
    no_code_matches = await reader.find_icmp_service("mds1", "Corp", "service-icmp", 8, None)
    assert no_code_matches == []
    exact_matches = await reader.find_icmp_service("mds1", "Corp", "service-icmp", 8, 1)
    assert len(exact_matches) == 1 and exact_matches[0].name == "icmp_type8_code1"

    # 2. Rename group AppGrp -> AppGrp_Renamed via name_resolutions -> CREATE host with groups=["AppGrp"] gets renamed name & depends_on
    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain_name": "Corp",
            "operations": [
                {
                    "id": "rename-parent-grp",
                    "operation": "set",
                    "type": "group",
                    "name": "AppGrp",
                    "new_name": "AppGrp_Renamed",
                },
                {
                    "id": "create-child-host",
                    "operation": "add",
                    "type": "host",
                    "name": "ChildHost",
                    "ipv4-address": "10.9.9.10",
                    "groups": ["AppGrp"],
                },
            ],
        },
        on_name_conflict="update",
    )
    grp_act, host_act = plan.actions[0], plan.actions[1]
    assert grp_act.outcome == Outcome.UPDATE
    assert grp_act.resolved_name == "AppGrp_Renamed"
    assert host_act.outcome == Outcome.CREATE
    assert "rename-parent-grp" in host_act.depends_on
    assert host_act.payload["groups"] == ["AppGrp_Renamed"]

    # 3. Stripped extract_explicit_rule_action + diff equivalence + HttpsRuleEntry prior_state omits inline-layer
    assert extract_explicit_rule_action({"action": "  Accept  "}) == "Accept"
    assert extract_explicit_rule_action({"action": "   "}) is None

    https_existing = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-https",
        layer_name="HTTPS Inspection",
        uid="hr-1",
        name="Inspect_Web",
        position=1,
        action="Inspect",
        inline_layer_uid="ignored-inline-uid",
    )
    diffs, upd_payload = compute_rule_diff({"rule_action": "  Inspect  "}, https_existing, rulebase_type="https")
    assert diffs == {} and upd_payload == {}

    prior = _build_prior_rule_state(https_existing, rulebase_type="https", layer="HTTPS Inspection", package=None)
    assert "inline-layer" not in prior
    await db.close()


@pytest.mark.spec("SCN-CPCRUD-023-2")
@pytest.mark.asyncio
async def test_named_present_rule_does_not_hijack_differently_named_real_rule_via_tuple() -> None:
    """SCN-CPCRUD-023-2: Named present access/NAT rules skip differently-named real rules while unnamed real rules still match."""
    from arodonata.core.models.rulebase import AccessRuleEntry, NatRuleEntry
    from arodonata.cpcrud.rule_identity import NAT_ANY_OBJECT_UID, NAT_ORIGINAL_OBJECT_UID, match_rule

    obj_dict = {
        "u-src": {"uid": "u-src", "name": "Host_Src"},
        "u-dst": {"uid": "u-dst", "name": "Host_Dst"},
        "u-svc": {"uid": "u-svc", "name": "https"},
        "u-xlate": {"uid": "u-xlate", "name": "Host_NAT"},
    }
    legacy_acc = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-net",
        layer_name="Network",
        uid="real-acc-uid-1",
        name="Legacy Allow",
        position=1,
        source=["u-src"],
        destination=["u-dst"],
        service=["u-svc"],
        action="Accept",
    )
    unnamed_acc = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-net",
        layer_name="Network",
        uid="real-acc-uid-unnamed",
        name="",
        position=2,
        source=["u-src"],
        destination=["u-dst"],
        service=["u-svc"],
        action="Accept",
    )
    legacy_nat = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="p-std",
        package_name="Standard",
        uid="real-nat-uid-1",
        name="Legacy NAT",
        position=1,
        method="hide",
        original_source="u-src",
        original_destination=NAT_ANY_OBJECT_UID,
        original_service=NAT_ANY_OBJECT_UID,
        translated_source="u-xlate",
        translated_destination=NAT_ORIGINAL_OBJECT_UID,
        translated_service=NAT_ORIGINAL_OBJECT_UID,
    )

    # 1. Named present spec must NOT match "Legacy Allow" by traffic tuple
    spec_new_acc = {
        "name": "New App Allow",
        "source": ["Host_Src"],
        "destination": ["Host_Dst"],
        "service": ["https"],
        "action": "Accept",
    }
    assert match_rule(spec_new_acc, [legacy_acc], rulebase_type="access", obj_dict=obj_dict) is None

    # 2. Named present NAT spec must NOT match "Legacy NAT" by traffic tuple
    spec_new_nat = {
        "name": "New App NAT",
        "method": "hide",
        "original-source": "Host_Src",
        "original-destination": "Any",
        "original-service": "Any",
        "translated-source": "Host_NAT",
        "translated-destination": "Original",
        "translated-service": "Original",
    }
    assert match_rule(spec_new_nat, [legacy_nat], rulebase_type="nat", obj_dict=obj_dict) is None

    # 3. Unnamed real rule (name == "") STILL matches by traffic tuple (SCN-CPCRUD-003-1 idempotency)
    matched_unnamed = match_rule(spec_new_acc, [legacy_acc, unnamed_acc], rulebase_type="access", obj_dict=obj_dict)
    assert matched_unnamed is not None and matched_unnamed.uid == "real-acc-uid-unnamed"


@pytest.mark.spec("SCN-CPCRUD-023-3")
@pytest.mark.asyncio
async def test_multidomain_plan_isolates_domain_name_resolutions_and_normalizes_domain_keys() -> None:
    """SCN-CPCRUD-023-3: Multi-domain plans preserve per-domain name resolutions and normalize blank domains via normalize_domain_key."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.reports.plan_report import build_change_report_from_plan

    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    try:
        # Seed DomA and DomB each with a DIFFERENT existing host sharing IP 10.50.0.10
        pub_at = datetime(2026, 10, 24, 8, 0, 0)
        await cache.upsert_objects(
            [
                CPObject.from_cp_dict(
                    "mds1",
                    "DomA",
                    {"uid": "ua-1", "name": "Existing_Web_A", "type": "host", "ipv4-address": "10.50.0.10"},
                ),
                CPObject.from_cp_dict(
                    "mds1",
                    "DomB",
                    {"uid": "ub-1", "name": "Existing_Web_B", "type": "host", "ipv4-address": "10.50.0.10"},
                ),
            ]
        )
        for dom_n in ("DomA", "DomB", SYSTEM_DOMAIN_KEY, "Top", "Global"):
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom_n,
                    scope="objects",
                    item_type="host",
                    last_session_uid=api.published_uid,
                    last_published_at=pub_at,
                    status="ok",
                )
            )
        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "targets": [
                    {
                        "domain": "DomA",
                        "on_ip_conflict": "reuse",
                        "objects": [{"name": "WebServer", "type": "host", "ipv4-address": "10.50.0.10"}],
                    },
                    {
                        "domain": "DomB",
                        "on_ip_conflict": "reuse",
                        "objects": [{"name": "WebServer", "type": "host", "ipv4-address": "10.50.0.10"}],
                    },
                    {
                        "domain": "",
                        "objects": [{"name": "SysHost", "type": "host", "ipv4-address": "10.50.0.99"}],
                    },
                    {
                        "domain": "Top",
                        "objects": [{"name": "TopHost", "type": "host", "ipv4-address": "10.50.0.100"}],
                    },
                ],
            }
        )

        # 1. Per-domain name resolutions are strictly isolated while flat name_resolutions remains populated
        assert plan.domain_name_resolutions["mds1:DomA"] == {"WebServer": "Existing_Web_A"}
        assert plan.domain_name_resolutions["mds1:DomB"] == {"WebServer": "Existing_Web_B"}
        assert "WebServer" in plan.name_resolutions

        # 2. Blank domain normalized to SYSTEM_DOMAIN_KEY, while "Top" stays "Top"
        assert f"mds1:{SYSTEM_DOMAIN_KEY}" in plan.domain_stamps
        assert "mds1:Top" in plan.domain_stamps
        assert "mds1:" not in plan.domain_stamps

        # 3. build_change_report_from_plan renders each domain's own resolved_names without cross-domain clobbering
        report = build_change_report_from_plan(plan, include_unchanged=True)
        by_dom = {s.domain_name: s for s in report.sessions}
        assert by_dom["DomA"].resolved_names == {"WebServer": "Existing_Web_A"}
        assert by_dom["DomB"].resolved_names == {"WebServer": "Existing_Web_B"}
        assert by_dom[SYSTEM_DOMAIN_KEY].resolved_names == {}
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-024-1", "SCN-CPCRUD-024-2")
@pytest.mark.asyncio
async def test_planner_dns_domain_none_no_false_diff_and_on_name_conflict_reuse() -> None:
    """`dns-domain` with `is_sub_domain=None` avoids false diffs, and `on_name_conflict='reuse'` reuses differing objects while explicit `set-group` proceeds."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        api = PlannerFakeApi()

        await _seed_fresh_cache(
            cache,
            session_uid=api.published_uid,
            objects=[
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="dd-none",
                    name=".unknown.example",
                    type="dns-domain",
                    is_sub_domain=None,
                ),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="dd-baidu",
                    name=".baidu.com",
                    type="dns-domain",
                    is_sub_domain=False,
                ),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="grp-allow",
                    name="AllowedDomains",
                    type="group",
                    members=[],
                    raw_data={"members": []},
                ),
            ],
        )
        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

        # 1. Existing dns-domain with is_sub_domain=None under on_name_conflict="error" -> UNCHANGED, dependent set-group proceeds
        plan_none = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {
                        "operation": "present",
                        "type": "dns-domain",
                        "name": ".unknown.example",
                        "is_sub_domain": True,
                        "on_name_conflict": "error",
                    },
                    {
                        "operation": "set",
                        "type": "group",
                        "name": "AllowedDomains",
                        "members": {"add": [".unknown.example"]},
                    },
                ],
            }
        )
        assert plan_none.actions[0].outcome == Outcome.UNCHANGED
        assert plan_none.actions[0].diffs == {}
        assert plan_none.actions[1].outcome == Outcome.UPDATE
        assert plan_none.actions[1].command == "set-group"
        assert plan_none.actions[1].payload["members"] == {"add": [".unknown.example"]}

        # 2. Existing dns-domain with is_sub_domain=False vs desired True under on_name_conflict="reuse" -> REUSE + explicit set-group proceeds
        plan_reuse = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "reuse",
                "operations": [
                    {
                        "operation": "present",
                        "type": "dns-domain",
                        "name": ".baidu.com",
                        "is_sub_domain": True,
                    },
                    {
                        "operation": "set",
                        "type": "group",
                        "name": "AllowedDomains",
                        "members": {"add": [".baidu.com"]},
                    },
                    {
                        "operation": "present",
                        "type": "access-rule",
                        "layer": "Network",
                        "name": "Allow Web",
                        "comments": "different comment",
                    },
                ],
            }
        )
        dd_act, grp_act, rule_act = plan_reuse.actions
        assert dd_act.outcome == Outcome.REUSE
        assert dd_act.command is None
        assert dd_act.payload == {}
        assert dd_act.target_uid == "dd-baidu"
        assert "is-sub-domain" in dd_act.diffs
        assert grp_act.outcome == Outcome.UPDATE
        assert grp_act.command == "set-group"
        assert grp_act.payload["members"] == {"add": [".baidu.com"]}
        assert rule_act.outcome == Outcome.REUSE
        assert rule_act.command is None
        assert rule_act.payload == {}
        assert "comments" in rule_act.diffs
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-025-2")
@pytest.mark.asyncio
async def test_planner_inherited_global_object_readonly_guard_and_reuse() -> None:
    """Inherited `Global` objects cannot be mutated or deleted from local domains, but reuse cleanly under `on_name_conflict='reuse'`."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        api = PlannerFakeApi()

        await _seed_fresh_cache(
            cache,
            session_uid=api.published_uid,
            objects=[
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    original_domain="Global",
                    uid="dd-global-baidu",
                    name=".baidu.com",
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
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="grp-allow",
                    name="AllowedDomains",
                    type="group",
                    members=[],
                    raw_data={"members": []},
                ),
            ],
        )
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Global",
                scope="objects",
                item_type="dns-domain",
                last_session_uid=api.published_uid,
                last_published_at=datetime(2026, 10, 24, 8, 0, 0),
                status="ok",
            )
        )
        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

        # 1. Local domain present + on_name_conflict="reuse" -> Outcome.REUSE, dependent set-group proceeds
        plan_reuse = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "reuse",
                "operations": [
                    {"operation": "present", "type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
                    {
                        "operation": "set",
                        "type": "group",
                        "name": "AllowedDomains",
                        "members": {"add": [".baidu.com"]},
                    },
                ],
            }
        )
        assert plan_reuse.actions[0].outcome == Outcome.REUSE
        assert plan_reuse.actions[0].command is None
        assert "Global" in plan_reuse.actions[0].message
        assert plan_reuse.actions[1].outcome == Outcome.UPDATE
        assert plan_reuse.actions[1].command == "set-group"

        # 2. Local domain present + on_name_conflict="update" -> read-only Global Outcome.ERROR (no set-dns-domain)
        plan_upd = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "update",
                "objects": [
                    {"operation": "present", "type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
                ],
            }
        )
        assert plan_upd.actions[0].outcome == Outcome.ERROR
        assert plan_upd.actions[0].command is None
        assert "read-only inherited Global" in (plan_upd.actions[0].error or "")

        # 3. Local domain explicit set (even with root on_name_conflict="reuse") -> read-only Global Outcome.ERROR
        plan_set = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "reuse",
                "objects": [
                    {"operation": "set", "type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
                ],
            }
        )
        assert plan_set.actions[0].outcome == Outcome.ERROR
        assert "read-only inherited Global" in (plan_set.actions[0].error or "")

        # 4. Local domain delete on inherited Global object -> read-only Global Outcome.ERROR
        plan_del = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "objects": [
                    {"operation": "delete", "type": "dns-domain", "name": ".baidu.com"},
                ],
            }
        )
        assert plan_del.actions[0].outcome == Outcome.ERROR
        assert "read-only inherited Global" in (plan_del.actions[0].error or "")

        # 5. Targeting domain="Global" directly allows set-dns-domain normally
        plan_global = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Global",
                "on_name_conflict": "update",
                "objects": [
                    {"operation": "present", "type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True},
                ],
            }
        )
        assert plan_global.actions[0].outcome == Outcome.UPDATE
        assert plan_global.actions[0].command == "set-dns-domain"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-025-1")
@pytest.mark.asyncio
async def test_planner_recognizes_inherited_global_dns_domain_when_local_cache_is_fresh() -> None:
    """Planner targeting a local domain with fresh local cache recognizes Global `dns-domain` objects without planning duplicate `add-dns-domain` or illegal `set-dns-domain`."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        api = PlannerFakeApi()

        # Local "Corp" cache is fresh and has only the group; ".baidu.com" exists ONLY in "Global" cache
        await _seed_fresh_cache(
            cache,
            session_uid=api.published_uid,
            objects=[
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    uid="dd-global-only-baidu",
                    name=".baidu.com",
                    type="dns-domain",
                    is_sub_domain=False,
                ),
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="grp-allow",
                    name="AllowedDomains",
                    type="group",
                    members=[],
                    raw_data={"members": []},
                ),
            ],
        )
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Global",
                scope="objects",
                item_type="dns-domain",
                last_session_uid=api.published_uid,
                last_published_at=datetime(2026, 10, 24, 8, 0, 0),
                status="ok",
            )
        )

        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "reuse",
                "operations": [
                    {
                        "operation": "present",
                        "type": "dns-domain",
                        "name": ".baidu.com",
                        "is_sub_domain": True,
                    },
                    {
                        "operation": "set",
                        "type": "group",
                        "name": "AllowedDomains",
                        "members": {"add": [".baidu.com"]},
                    },
                ],
            }
        )

        # Plan.domain_stamps stays scoped to targeted local domain ("mds1:Global" is internal to reader)
        assert set(plan.domain_stamps.keys()) == {"mds1:Corp"}
        dd_act, grp_act = plan.actions
        assert dd_act.outcome == Outcome.REUSE
        assert dd_act.command is None
        assert dd_act.target_uid == "dd-global-only-baidu"
        assert grp_act.outcome == Outcome.UPDATE
        assert grp_act.command == "set-group"
        assert grp_act.payload["members"] == {"add": [".baidu.com"]}

        # Under on_name_conflict="update", it fails closed as read-only Global instead of planning add-dns-domain or set-dns-domain
        plan_upd = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "update",
                "objects": [
                    {
                        "operation": "present",
                        "type": "dns-domain",
                        "name": ".baidu.com",
                        "is_sub_domain": True,
                    }
                ],
            }
        )
        assert plan_upd.actions[0].outcome == Outcome.ERROR
        assert plan_upd.actions[0].command is None
        assert "read-only inherited Global" in (plan_upd.actions[0].error or "")
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-027-1", "SCN-CPCRUD-027-2")
@pytest.mark.asyncio
async def test_planner_ipv6_generic_routing_virtual_overlay_rfc5952_and_inverse() -> None:
    """SCN-CPCRUD-027-1 & SCN-CPCRUD-027-2: Generic routing, intra-plan virtual overlay, RFC-5952 UNCHANGED/value match, and inverse."""
    from arodonata.cpcrud.inverse import build_inverse_template
    from arodonata.cpcrud.validator import validate_template

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    existing_objs = [
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-h6-exist",
                "name": "Existing_Host6",
                "type": "host",
                "ipv6-address": "2001:db8::1",
            },
        ),
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-n6-exist",
                "name": "Existing_Net6",
                "type": "network",
                "subnet6": "2001:db8::",
                "mask-length6": 32,
            },
        ),
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-r6-exist",
                "name": "Existing_Rng6",
                "type": "address-range",
                "ipv6-address-first": "2001:db8::10",
                "ipv6-address-last": "2001:db8::20",
            },
        ),
    ]
    await _seed_fresh_cache(cache, objects=existing_objs, session_uid=api.published_uid)
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    try:
        tpl = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "on_ip_conflict": "reuse",
            "objects": [
                # Expanded RFC-5952 name-matched -> UNCHANGED
                {"type": "host", "name": "Existing_Host6", "ip-address": "2001:0DB8:0000::1"},
                {"type": "network", "name": "Existing_Net6", "subnet": "2001:0DB8::0", "mask-length": 32},
                # Expanded value-conflict match -> REUSE
                {"type": "host", "name": "Alias_Host6", "ipv6-address": "2001:0db8::0001"},
                {
                    "type": "address-range",
                    "name": "Alias_Rng6",
                    "ip-address-first": "2001:0DB8::10",
                    "ip-address-last": "2001:0db8::0020",
                },
                # Create via generic fields, then update in same template via virtual overlay
                {
                    "type": "network",
                    "name": "New_Gen_Net6",
                    "subnet": "2001:0db8:99::",
                    "mask-length": 48,
                },
                {
                    "operation": "set",
                    "type": "network",
                    "name": "New_Gen_Net6",
                    "subnet": "2001:0DB8:99::0",
                    "mask-length": 48,
                    "comments": "unchanged-ip-only-comment",
                },
                {
                    "type": "address-range",
                    "name": "New_Gen_Rng6",
                    "ip-address-first": "2001:0DB8:5::1",
                    "ip-address-last": "2001:0DB8:5::ff",
                },
            ],
        }
        assert validate_template(tpl) == []
        plan = await planner.decide(tpl)
        a_h6, a_n6, a_alias_h6, a_alias_r6, a_create_n6, a_set_n6, a_create_r6 = plan.actions

        assert a_h6.outcome == Outcome.UNCHANGED
        assert a_n6.outcome == Outcome.UNCHANGED
        assert a_alias_h6.outcome == Outcome.REUSE
        assert a_alias_h6.resolved_name == "Existing_Host6"
        assert a_alias_r6.outcome == Outcome.REUSE
        assert a_alias_r6.resolved_name == "Existing_Rng6"

        assert a_create_n6.outcome == Outcome.CREATE
        assert a_create_n6.payload["subnet6"] == "2001:db8:99::"
        assert a_create_n6.payload["mask-length6"] == 48

        # Virtual overlay preserved subnet6/mask-length6 so set only diffs comments
        assert a_set_n6.outcome == Outcome.UPDATE
        assert list(a_set_n6.diffs.keys()) == ["comments"]
        assert a_set_n6.prior_state is not None
        assert a_set_n6.prior_state["subnet6"] == "2001:db8:99::"
        assert a_set_n6.prior_state["mask-length6"] == 48

        assert a_create_r6.outcome == Outcome.CREATE
        assert a_create_r6.payload["ipv6-address-first"] == "2001:db8:5::1"
        assert a_create_r6.payload["ipv6-address-last"] == "2001:db8:5::ff"

        inv = build_inverse_template(plan)
        assert validate_template(inv) == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-027-3", "SCN-CPCRUD-028-2")
@pytest.mark.asyncio
async def test_planner_dual_stack_complementary_af_upgrade_and_service_icmp6_naming() -> None:
    """SCN-CPCRUD-027-3 & SCN-CPCRUD-028-2: Dual-stack value match upgrades empty complementary AF, fails closed on conflict/split, and auto-names service-icmp6 with ICMP6_."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    seeded_objs = [
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {"uid": "u-h-v4", "name": "Host_v4Only", "type": "host", "ipv4-address": "10.10.1.1"},
        ),
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-n-v6",
                "name": "Net_v6Only",
                "type": "network",
                "subnet6": "2001:db8:10::",
                "mask-length6": 48,
            },
        ),
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-r-v4",
                "name": "Rng_v4Only",
                "type": "address-range",
                "ipv4-address-first": "10.10.2.1",
                "ipv4-address-last": "10.10.2.50",
            },
        ),
        # Object already holding conflicting IPv6
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-h-conflict",
                "name": "Host_Conflict",
                "type": "host",
                "ipv4-address": "10.10.3.1",
                "ipv6-address": "2001:db8:3::99",
            },
        ),
        # Split match across two distinct objects
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {"uid": "u-split-v4", "name": "Split_v4", "type": "host", "ipv4-address": "10.10.4.1"},
        ),
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {"uid": "u-split-v6", "name": "Split_v6", "type": "host", "ipv6-address": "2001:db8:4::1"},
        ),
        # Inherited Global object viewed from Corp
        CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-glob-v4",
                "name": "Glob_Host_v4",
                "type": "host",
                "ipv4-address": "10.250.0.1",
                "domain": {"name": "Global"},
            },
        ),
    ]
    seeded_svcs = [
        CPService.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-icmp6-orig",
                "name": "Existing_Ping6",
                "type": "service-icmp6",
                "icmp-type": 128,
                "icmp-code": 0,
            },
        )
    ]
    await _seed_fresh_cache(cache, objects=seeded_objs, services=seeded_svcs, session_uid=api.published_uid)
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")

    try:
        # 1. Dual-stack upgrades on host (v4->dual), network (v6->dual), address-range (v4->dual) + res_map in group
        plan_up = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "on_name_conflict": "update",
                "objects": [
                    {
                        "type": "host",
                        "name": "Requested_DS_Host",
                        "new-name": "Host_DualUpgraded",
                        "ipv4-address": "10.10.1.1",
                        "ipv6-address": "2001:0DB8:1::1",
                        "comments": "upgraded",
                        "color": "blue",
                    },
                    {
                        "type": "network",
                        "name": "Requested_DS_Net",
                        "subnet4": "10.10.10.0",
                        "mask-length4": 24,
                        "subnet6": "2001:db8:10::",
                        "mask-length6": 48,
                    },
                    {
                        "type": "address-range",
                        "name": "Requested_DS_Rng",
                        "ipv4-address-first": "10.10.2.1",
                        "ipv4-address-last": "10.10.2.50",
                        "ipv6-address-first": "2001:db8:2::1",
                        "ipv6-address-last": "2001:db8:2::50",
                    },
                ],
                "groups": [
                    {
                        "type": "group",
                        "name": "DualGrp",
                        "members": ["Requested_DS_Host", "Requested_DS_Net", "Requested_DS_Rng"],
                    }
                ],
            }
        )
        act_h, act_n, act_r, act_g = plan_up.actions
        assert act_h.outcome == Outcome.UPDATE
        assert act_h.command == "set-host"
        assert act_h.payload["uid"] == "u-h-v4"
        assert act_h.payload["new-name"] == "Host_DualUpgraded"
        assert act_h.payload["ipv6-address"] == "2001:db8:1::1"
        assert act_h.payload["comments"] == "upgraded"
        assert act_h.payload["color"] == "blue"
        assert act_h.prior_state is not None and act_h.prior_state["name"] == "Host_v4Only"

        assert act_n.outcome == Outcome.UPDATE
        assert act_n.command == "set-network"
        assert act_n.payload["subnet4"] == "10.10.10.0"
        assert act_n.payload["mask-length4"] == 24

        assert act_r.outcome == Outcome.UPDATE
        assert act_r.command == "set-address-range"
        assert act_r.payload["ipv6-address-first"] == "2001:db8:2::1"
        assert act_r.payload["ipv6-address-last"] == "2001:db8:2::50"

        assert act_g.outcome == Outcome.CREATE
        assert act_g.payload["members"] == ["Host_DualUpgraded", "Net_v6Only", "Rng_v4Only"]

        # 2. Respects on_name_conflict="reuse" / "error" and Global read-only protection
        plan_reuse_name = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "on_name_conflict": "reuse",
                "objects": [
                    {
                        "type": "host",
                        "name": "Requested_DS_Host2",
                        "ipv4-address": "10.10.1.1",
                        "ipv6-address": "2001:db8:1::2",
                    }
                ],
            }
        )
        assert plan_reuse_name.actions[0].outcome == Outcome.REUSE

        plan_err_name = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "on_name_conflict": "error",
                "objects": [
                    {
                        "type": "host",
                        "name": "Requested_DS_Host3",
                        "ipv4-address": "10.10.1.1",
                        "ipv6-address": "2001:db8:1::2",
                    }
                ],
            }
        )
        assert plan_err_name.actions[0].outcome == Outcome.ERROR

        plan_glob = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "on_name_conflict": "update",
                "objects": [
                    {
                        "type": "host",
                        "name": "Requested_Glob_DS",
                        "ipv4-address": "10.250.0.1",
                        "ipv6-address": "2001:db8:250::1",
                    }
                ],
            }
        )
        assert plan_glob.actions[0].outcome == Outcome.ERROR
        assert "Global" in (plan_glob.actions[0].error or "")

        # 3. Conflicting non-empty complementary AF and split-object match fail closed
        plan_fail = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "reuse",
                "objects": [
                    {
                        "type": "host",
                        "name": "Try_Conflict",
                        "ipv4-address": "10.10.3.1",
                        "ipv6-address": "2001:db8:3::1",
                    },
                    {
                        "type": "host",
                        "name": "Try_Split",
                        "ipv4-address": "10.10.4.1",
                        "ipv6-address": "2001:db8:4::1",
                    },
                ],
            }
        )
        assert plan_fail.actions[0].outcome == Outcome.ERROR
        assert "conflicting IPv6" in (plan_fail.actions[0].error or "")
        assert plan_fail.actions[1].outcome == Outcome.ERROR
        assert "distinct" in (plan_fail.actions[1].error or "")

        # 4. service-icmp6 conflict under create_new auto-names with ICMP6_
        plan_icmp6 = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_ip_conflict": "create_new",
                "services": [
                    {"type": "service-icmp6", "name": "Custom_Ping6", "icmp-type": 128, "icmp-code": 0},
                ],
            }
        )
        assert plan_icmp6.actions[0].outcome == Outcome.CREATE
        assert plan_icmp6.actions[0].resolved_name == "ICMP6_128_0"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-029-2")
@pytest.mark.asyncio
async def test_integer_rule_position_anchors_virtual_rule_before_bottom_rule() -> None:
    """SCN-CPCRUD-029-2: Integer position=1 places virtual rule at index 0 so later position='bottom' stays 'bottom'."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    api.access_rulebase_payload = {
        "uid": "l-net-1",
        "name": "Network",
        "objects-dictionary": [
            {
                "uid": "u-net",
                "name": "Net_Internal",
                "type": "network",
                "subnet4": "10.0.0.0",
                "subnet-mask": "255.255.255.0",
            }
        ],
        "rulebase": [
            {
                "uid": "r-allow-existing",
                "name": "Allow_Existing",
                "type": "access-rule",
                "rule-number": 1,
                "enabled": True,
                "source": [{"uid": "u-net", "name": "Net_Internal"}],
                "destination": [{"uid": "u-any", "name": "Any"}],
                "service": [{"uid": "u-any", "name": "Any"}],
                "action": {"name": "Accept"},
                "track": {"type": {"name": "Log"}},
            }
        ],
        "to": 1,
        "total": 1,
    }

    try:
        planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "rules": [
                    {
                        "type": "access-rule",
                        "layer": "Network",
                        "name": "Emergency_Top_Drop",
                        "position": 1,
                        "source": ["Any"],
                        "destination": ["Any"],
                        "service": ["Any"],
                        "rule_action": "Drop",
                    },
                    {
                        "type": "access-rule",
                        "layer": "Network",
                        "name": "Allow_App",
                        "position": "bottom",
                        "source": ["Any"],
                        "destination": ["Any"],
                        "service": ["Any"],
                        "rule_action": "Accept",
                    },
                ],
            }
        )
        assert len(plan.actions) == 2
        assert plan.actions[0].payload["position"] == 1
        assert plan.actions[1].payload["position"] == "bottom"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-030-1", "SCN-CPCRUD-030-2")
@pytest.mark.asyncio
async def test_where_used_cross_layer_isolation_exclusive_buckets_and_idempotent_rename() -> None:
    """SCN-CPCRUD-030-1 / SCN-CPCRUD-030-2: cross-layer rule isolation, exclusive buckets, and idempotent rename."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.rulebase import AccessRuleEntry
    from arodonata.cpcrud.differ import compute_rule_diff
    from arodonata.cpcrud.validator import validate_template

    # 1. DA-003: Exclusive template buckets rejected by schema/validator & Planner
    mixed_ops = validate_template(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "operations": [{"type": "host", "name": "H1", "ipv4-address": "10.0.0.1"}],
            "objects": [{"type": "host", "name": "H2", "ipv4-address": "10.0.0.2"}],
        }
    )
    assert mixed_ops
    mixed_targets_domains = validate_template(
        {
            "targets": [{"domain": "Corp", "objects": [{"type": "host", "name": "H1", "ipv4-address": "10.0.0.1"}]}],
            "domains": [{"domain": "Branch", "objects": [{"type": "host", "name": "H2", "ipv4-address": "10.0.0.2"}]}],
        }
    )
    assert mixed_targets_domains

    # 2. DA-026: Already-renamed rule with {uid, name: Old, new_name: New} produces no rename diff back to Old
    already_renamed = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l1",
        layer_name="Network",
        uid="r-ren-1",
        rule_number="1",
        position=1,
        name="NewRuleName",
    )
    diffs, payload = compute_rule_diff(
        {"uid": "r-ren-1", "name": "OldRuleName", "new_name": "NewRuleName"},
        already_renamed,
        rulebase_type="access",
    )
    assert diffs == {}
    assert payload == {}

    # 3. DA-002: Deleting rule 'Shared' in LayerB must not hide live rule UID 'r-live-a' named 'Shared' in LayerA
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    orig_call = api.api_call

    async def _cross_layer_api(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kw: Any,
    ) -> ApiCallResult:
        if command == "where-used":
            return ApiCallResult(
                success=True,
                data={
                    "used-directly": {
                        "access-control-rules": [
                            {"rule": {"uid": "r-live-a", "name": "SharedRule"}, "layer": "LayerA", "position": 1}
                        ]
                    },
                    "used-indirectly": {},
                },
            )
        if command == "show-access-rulebase":
            name = (payload or {}).get("name") or "Network"
            if name == "LayerB":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "lb",
                        "name": "LayerB",
                        "total": 1,
                        "to": 1,
                        "rulebase": [
                            {
                                "uid": "r-del-b",
                                "name": "SharedRule",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": {"name": "Accept"},
                            }
                        ],
                    },
                )
            return ApiCallResult(success=True, data={"uid": "la", "name": name, "total": 0, "to": 0, "rulebase": []})
        return await orig_call(mgmt_name, command, payload, **kw)

    api.api_call = _cross_layer_api  # type: ignore[method-assign]
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1", domain_name="Corp", uid="h-ref", name="H_Ref", type="host", ipv4_address="10.1.1.9"
            )
        ],
    )
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]
    try:
        with pytest.raises(ValidationError, match="combine"):
            await planner.decide(
                {
                    "domain": "Corp",
                    "operations": [{"type": "host", "name": "H1", "ipv4-address": "10.0.0.1"}],
                    "objects": [{"type": "host", "name": "H2", "ipv4-address": "10.0.0.2"}],
                }
            )
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "operations": [
                    {"operation": "delete", "type": "access-rule", "layer": "LayerB", "name": "SharedRule"},
                    {"operation": "delete", "type": "host", "name": "H_Ref", "check_where_used": True},
                ],
            }
        )
        assert plan.actions[0].outcome == Outcome.DELETE
        assert plan.actions[1].outcome == Outcome.ERROR
        assert "SharedRule" in (plan.actions[1].error or "")
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-031-1")
def test_named_rule_delete_and_action_only_specs_never_match_cleanup_or_nat_rules() -> None:
    """SCN-CPCRUD-031-1 (DA-003): Named rule delete and action-only specs never delete unnamed cleanup or NAT rules."""
    from arodonata.core.models.rulebase import AccessRuleEntry, NatRuleEntry
    from arodonata.cpcrud.rule_identity import match_rule

    cleanup_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-cleanup",
        name="",
        layer_uid="l1",
        layer_name="Network",
        position=1,
        rule_number="1",
        action="Drop",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    nat_rule = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-nat-1",
        name="",
        package_uid="pkg-1",
        package_name="Standard",
        position=1,
        rule_number="1",
        method="static",
    )

    # 1. Named delete for missing rule with strict_name=True never falls back to unnamed cleanup rule
    assert (
        match_rule(
            {"action": "delete", "name": "MissingRule"}, [cleanup_rule], rulebase_type="access", strict_name=True
        )
        is None
    )
    # 2. Verb-only delete without explicit traffic tuple never deletes unnamed cleanup or NAT rule
    assert match_rule({"action": "delete"}, [cleanup_rule], rulebase_type="access", strict_name=True) is None
    assert match_rule({"action": "delete"}, [nat_rule], rulebase_type="nat", strict_name=True) is None

    # 3. DA-004: Action-only specs (carrying rule action without explicit source/destination/service)
    # and Any/Any/Any specs never match, delete, or hijack unnamed cleanup rules across access/HTTPS/threat.
    assert (
        match_rule({"operation": "delete", "action": "Drop"}, [cleanup_rule], rulebase_type="access", strict_name=True)
        is None
    )
    assert (
        match_rule(
            {"operation": "set", "action": "Drop", "comments": "x"},
            [cleanup_rule],
            rulebase_type="access",
            strict_name=True,
        )
        is None
    )
    assert (
        match_rule(
            {"operation": "present", "name": "NewRule", "action": "Drop"},
            [cleanup_rule],
            rulebase_type="access",
            strict_name=False,
        )
        is None
    )
    assert (
        match_rule(
            {"operation": "delete", "source": ["Any"], "destination": ["Any"], "service": ["Any"], "action": "Drop"},
            [cleanup_rule],
            rulebase_type="access",
            strict_name=True,
        )
        is None
    )
    # Check Point Any UID also normalizes to ("Any",) and is blocked from matching unnamed cleanup rule
    from arodonata.core.models.rulebase import HttpsRuleEntry, ThreatRuleEntry
    from arodonata.core.models.sentinels import NAT_ANY_OBJECT_UID

    assert (
        match_rule(
            {"operation": "delete", "source": [NAT_ANY_OBJECT_UID], "action": "Drop"},
            [cleanup_rule],
            rulebase_type="access",
            strict_name=True,
        )
        is None
    )
    https_cleanup = HttpsRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-https-cleanup",
        name="",
        layer_uid="lh1",
        layer_name="HTTPS Layer",
        position=1,
        rule_number="1",
        action="Inspect",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    threat_cleanup = ThreatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-threat-cleanup",
        name="",
        layer_uid="lt1",
        layer_name="Threat Layer",
        position=1,
        rule_number="1",
        action="Optimized",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    assert match_rule({"operation": "delete", "action": "Inspect"}, [https_cleanup], rulebase_type="https") is None
    assert match_rule({"operation": "delete", "action": "Optimized"}, [threat_cleanup], rulebase_type="threat") is None
    assert match_rule({"operation": "delete", "action": "Drop"}, [nat_rule], rulebase_type="nat") is None

    # 4. Non-Any unnamed rule matching (SCN-CPCRUD-023-2) remains intact
    non_any_unnamed = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-non-any",
        name="",
        layer_uid="l1",
        layer_name="Network",
        position=2,
        rule_number="2",
        action="Accept",
        source=["Host_10.0.0.1"],
        destination=["Any"],
        service=["Any"],
    )
    matched = match_rule(
        {"operation": "delete", "source": ["Host_10.0.0.1"], "action": "Accept"},
        [cleanup_rule, non_any_unnamed],
        rulebase_type="access",
        strict_name=True,
    )
    assert matched is non_any_unnamed


@pytest.mark.spec("SCN-CPCRUD-031-2")
@pytest.mark.asyncio
async def test_explicit_entity_uid_and_virtual_overlay_enforce_authority_and_type() -> None:
    """SCN-CPCRUD-031-2 (DA-006, DA-035): Explicit missing UID never falls back to name; virtual overlay checks entity_type."""
    from arodonata.core.models.objects import CPObject
    from arodonata.cpcrud.models import ConflictPolicy, NamingPrefixes
    from arodonata.cpcrud.state_reader import HybridStateReader

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="real-host-uid",
                name="SameName",
                type="host",
                ipv4_address="10.0.0.1",
            )
        ],
    )
    reader = HybridStateReader(api=api, cache=cache)  # type: ignore[arg-type]
    # Wrong entity_type in virtual overlay must return None instead of leaking host as network
    reader.record_virtual_object(
        CPObject(mgmt_name="mds1", domain_name="Corp", uid="virt-h1", name="VH1", type="host", ipv4_address="10.0.0.2"),
    )
    try:
        assert await reader.get_object_by_uid("mds1", "Corp", "network", "virt-h1") is None

        from arodonata.cpcrud._planner_entity_steps import plan_object_step

        act = await plan_object_step(
            action_id="a1",
            mgmt_name="mds1",
            domain_name="Corp",
            spec={"action": "delete", "type": "host", "uid": "nonexistent-uid", "name": "SameName"},
            policy=ConflictPolicy(),
            prefixes=NamingPrefixes(),
            reader=reader,
            res_map={},
            collect_known_sids=lambda _m: __import__("asyncio").sleep(0, result=[]),  # type: ignore[arg-type]
        )
        assert act.outcome == Outcome.UNCHANGED
        assert act.target_uid != "real-host-uid"
    finally:
        await db.close()


@pytest.mark.spec("SCN-CPCRUD-022-4")
def test_plan_value_conflict_action_reuse_never_writes_empty_key() -> None:
    """SCN-CPCRUD-022-4: the `_planner_diff.py` reuse branch never registers an empty-string `res_map` key for unnamed specs."""
    from arodonata.cpcrud._planner_diff import _plan_value_conflict_action
    from arodonata.cpcrud.models import ConflictPolicy

    matched = CPObject(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="u-matched",
        name="custom-host",
        type="host",
        ipv4_address="10.9.9.9",
    )
    res_map: dict[str, str] = {"existing-named": "Other"}
    act = _plan_value_conflict_action(
        action_id="a1",
        mgmt_name="mds1",
        domain_name="Corp",
        verb="add-host",
        entity_type="host",
        req_name="",
        matched=matched,
        conflict_label="IP",
        policy=ConflictPolicy(on_ip_conflict="reuse"),
        spec={"type": "host", "ipv4-address": "10.9.9.9"},
        res_map=res_map,
    )
    assert act is not None
    assert act.resolved_name == "custom-host"
    assert res_map == {"existing-named": "Other"}  # no "" key added for the unnamed spec


@pytest.mark.asyncio
@pytest.mark.spec("SCN-CPCRUD-022-4")
async def test_unnamed_conflict_specs_never_pollute_resolutions_across_plan() -> None:
    """SCN-CPCRUD-022-4: unnamed conflict specs in the auto-name reuse branches and the diff reuse branch never add `""` keys, and named resolutions register exactly as before."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    await _seed_fresh_cache(
        cache,
        session_uid=api.published_uid,
        objects=[
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-auto",
                name="Host_10.50.0.10",
                type="host",
                ipv4_address="10.50.0.10",
            ),
            CPObject(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="h-holder",
                name="holder-a",
                type="host",
                ipv4_address="10.53.0.9",
            ),
        ],
        services=[
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-tcp-443",
                name="TCP_443",
                type="service-tcp",
                port="443",
                protocol="tcp",
            ),
            CPService(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="s-tcp-444",
                name="TCP_444",
                type="service-tcp",
                port="444",
                protocol="tcp",
            ),
        ],
    )

    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")
    plan = await planner.decide(
        {
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                # Unnamed host: value matches `h-auto`; the auto-name hits the existing
                # auto-named entity -> object auto-name reuse branch.
                {"type": "host", "ipv4-address": "10.50.0.10", "on_ip_conflict": "create_new"},
                # Named host: value matches `h-holder`; creates under the auto-name and
                # registers its named resolution exactly as before.
                {"type": "host", "name": "named-host", "ipv4-address": "10.53.0.9", "on_ip_conflict": "create_new"},
            ],
            "services": [
                # Unnamed service: the auto-name hits the existing `TCP_443` -> service auto-name reuse branch.
                {"type": "service-tcp", "port": "443", "on_ip_conflict": "create_new"},
                # Unnamed service: value matches `TCP_444` under `reuse` -> diff reuse branch.
                {"type": "service-tcp", "port": "444", "on_ip_conflict": "reuse"},
            ],
            "groups": [
                {"type": "group", "name": "grp-auto", "members": ["named-host"]},
            ],
        },
        naming_prefixes=NamingPrefixes(),
    )
    await db.close()

    # No empty-string key may leak into the plan's name resolutions
    assert "" not in plan.name_resolutions
    for dom_res in plan.domain_name_resolutions.values():
        assert "" not in dom_res

    # Named resolutions register exactly as before and group members resolve through them
    assert plan.name_resolutions.get("named-host") == "Host_10.53.0.9"
    by_req = {a.requested_name: a for a in plan.actions if a.requested_name}
    assert by_req["named-host"].outcome == Outcome.CREATE
    assert by_req["named-host"].resolved_name == "Host_10.53.0.9"
    assert by_req["grp-auto"].payload["members"] == ["Host_10.53.0.9"]

    # The three unnamed conflict specs plan through the guarded branches without errors
    # (the planner backfills `requested_name` with the resolved auto-name)
    assert by_req["Host_10.50.0.10"].outcome == Outcome.UNCHANGED  # object auto-name reuse branch
    assert by_req["TCP_443"].outcome == Outcome.UNCHANGED  # service auto-name reuse branch
    assert by_req["TCP_444"].outcome == Outcome.REUSE  # diff reuse branch


@pytest.mark.spec("SCN-CPCRUD-039-2")
@pytest.mark.asyncio
async def test_unnamed_auto_name_collision_honors_conflict_policy_global_ro_and_empty_name_fails_closed() -> None:
    """SCN-CPCRUD-039-2 (DA-023): Unnamed auto-name collisions check state/overlay/Global RO; empty names fail closed."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.testing import FileReplayApiMock

    api_mock = FileReplayApiMock()
    # Local Branch has Host_1.1.1.1 pointing to a DIFFERENT IP and TCP_8443 pointing to a DIFFERENT port
    branch_files = api_mock._domain_data["Branch"]
    branch_files["show-hosts"] = {
        "objects": [
            {"uid": "h-local-coll", "name": "Host_1.1.1.1", "type": "host", "ipv4-address": "1.1.1.99"},
        ]
    }
    branch_files["show-services-tcp"] = {
        "objects": [
            {"uid": "s-local-coll", "name": "TCP_8443", "type": "service-tcp", "port": "9443"},
        ]
    }
    # Global domain has g_Host_2.2.2.2 pointing to 2.2.2.99 AND Host_3.3.3.3 inherited into Branch (different IP)
    global_files = api_mock._domain_data["Global"]
    global_files["show-hosts"] = {
        "objects": [
            {
                "uid": "h-global-pref",
                "name": "g_Host_2.2.2.2",
                "type": "host",
                "ipv4-address": "2.2.2.99",
                "domain": {"name": "Global", "domain-type": "global domain"},
            },
            {
                "uid": "h-global-inh",
                "name": "Host_3.3.3.3",
                "type": "host",
                "ipv4-address": "3.3.3.99",
                "domain": {"name": "Global", "domain-type": "global domain"},
            },
        ]
    }

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        # 1. Local unnamed host & service-tcp with on_name_conflict="error" must fail closed (not CREATE)
        err_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "on_name_conflict": "error",
                "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
                "services": [{"type": "service-tcp", "port": "8443"}],
            }
        )
        assert [a.outcome for a in err_plan.actions] == [Outcome.ERROR, Outcome.ERROR]

        # 2. Local unnamed host & service-tcp with on_name_conflict="reuse" / "update" honor policy
        reuse_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "on_name_conflict": "reuse",
                "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
                "services": [{"type": "service-tcp", "port": "8443"}],
            }
        )
        assert [a.outcome for a in reuse_plan.actions] == [Outcome.REUSE, Outcome.REUSE]

        upd_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "on_name_conflict": "update",
                "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
                "services": [{"type": "service-tcp", "port": "8443"}],
            }
        )
        assert [a.outcome for a in upd_plan.actions] == [Outcome.UPDATE, Outcome.UPDATE]
        assert upd_plan.actions[0].command == "set-host"
        assert upd_plan.actions[1].command == "set-service-tcp"

        # 3. Global domain prefixed auto-name collision (global_object_prefix applied BEFORE lookup)
        global_coll_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Global",
                "on_name_conflict": "error",
                "naming_prefixes": {"global-object-prefix": "g_"},
                "objects": [{"type": "host", "ipv4-address": "2.2.2.2"}],
            }
        )
        assert global_coll_plan.actions[0].outcome == Outcome.ERROR

        # 4. Inherited Global object collision in local domain respects REQ-CPCRUD-025 read-only protection
        inh_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "on_name_conflict": "update",
                "objects": [{"type": "host", "ipv4-address": "3.3.3.3"}],
            }
        )
        assert inh_plan.actions[0].outcome == Outcome.ERROR
        assert "Global" in (inh_plan.actions[0].error or "")

        # 5. Intra-template duplicate: named spec claims auto-name first, unnamed spec collides via virtual overlay
        intra_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "on_name_conflict": "error",
                "objects": [
                    {"type": "host", "name": "Host_4.4.4.4", "ipv4-address": "4.4.4.99"},
                    {"type": "host", "ipv4-address": "4.4.4.4"},
                ],
            }
        )
        assert intra_plan.actions[0].outcome == Outcome.CREATE
        assert intra_plan.actions[1].outcome == Outcome.ERROR

        # 6. Empty target_create_name fails closed with Outcome.ERROR when schema validation is bypassed
        empty_plan = await client.cpcrud.plan(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Branch",
                "objects": [{"type": "dns-domain", "is-sub-domain": True}],
                "services": [{"type": "service-other", "ip-protocol": 47}],
                "groups": [{"type": "group", "members": ["Host_1.1.1.1"]}],
            },
            validate_schema=False,
        )
        assert [a.outcome for a in empty_plan.actions] == [Outcome.ERROR, Outcome.ERROR, Outcome.ERROR]
        assert all("'name' is required" in (a.error or "") for a in empty_plan.actions)


@pytest.mark.spec("SCN-CPCRUD-031-1")
def test_nat_method_only_and_default_catchall_specs_never_hijack_unnamed_rules() -> None:
    """SCN-CPCRUD-031-1 (DA-004): Method-only and Any/Any/Any+Original specs never match unnamed default NAT rules."""
    from arodonata.core.models.rulebase import NatRuleEntry
    from arodonata.cpcrud.rule_identity import match_rule

    def _nat_rule(uid: str, name: str, **kw: Any) -> NatRuleEntry:
        return NatRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            uid=uid,
            name=name,
            package_uid="pkg-1",
            package_name="Standard",
            position=1,
            rule_number="1",
            **kw,
        )

    default_rule = _nat_rule("nat-default", "", method="hide")
    hide_rule = _nat_rule(
        "nat-hide-1",
        "",
        method="hide",
        translated_source="203.0.113.9",
        translated_destination="Original",
        translated_service="Original",
    )
    named_rule = _nat_rule("nat-named", "KeepMe", method="static")

    # 1. Method-only delete (no explicit original-*/translated-* field) never matches the unnamed default rule
    assert match_rule({"operation": "delete", "method": "hide"}, [default_rule], rulebase_type="nat") is None
    assert (
        match_rule(
            {"operation": "set", "method": "hide", "comments": "hijack?"},
            [default_rule],
            rulebase_type="nat",
        )
        is None
    )

    # 2. Explicit Any/Any/Any + Original/Original/Original specs skip unnamed default/no-NAT rules (DA-004 catch-all guard)
    catchall_spec = {
        "operation": "delete",
        "original-source": "Any",
        "original-destination": "Any",
        "original-service": "Any",
        "translated-source": "Original",
        "translated-destination": "Original",
        "translated-service": "Original",
        "method": "hide",
    }
    assert match_rule(catchall_spec, [default_rule], rulebase_type="nat") is None

    # 3. Named NAT rules remain matchable with explicit traffic fields
    named_hit = match_rule(
        {"operation": "delete", "name": "KeepMe", "method": "static"}, [named_rule], rulebase_type="nat"
    )
    assert named_hit is not None and named_hit.uid == "nat-named"

    # 4. Unnamed hide-NAT with explicit non-Original translated target still matches (SCN-CPCRUD-023-2 preserved)
    hide_hit = match_rule(
        {
            "operation": "set",
            "original-source": "Any",
            "original-destination": "Any",
            "original-service": "Any",
            "translated-source": "203.0.113.9",
            "translated-destination": "Original",
            "translated-service": "Original",
            "method": "hide",
        },
        [hide_rule],
        rulebase_type="nat",
    )
    assert hide_hit is not None and hide_hit.uid == "nat-hide-1"


@pytest.mark.spec("SCN-CPCRUD-003-7")
@pytest.mark.asyncio
async def test_rule_rename_recreate_chain_allocates_disambiguated_planned_uids() -> None:
    """SCN-CPCRUD-003-7 (DA-029): CREATE -> rename -> CREATE same name -> UPDATE renamed rule keeps overlays and deps coherent."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()

    orig_call = api.api_call

    async def _empty_layer_b(
        mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any
    ) -> ApiCallResult:
        if command == "show-access-rulebase":
            return ApiCallResult(
                success=True, data={"uid": "layer-b", "name": "LayerB", "rulebase": [], "to": 0, "total": 0}
            )
        return await orig_call(mgmt_name, command, payload, **kw)

    api.api_call = _empty_layer_b  # type: ignore[method-assign]
    await _seed_fresh_cache(cache, session_uid=api.published_uid)
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]

    try:
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain_name": "Corp",
                "operations": [
                    {
                        "id": "add-r1",
                        "operation": "add",
                        "type": "access-rule",
                        "layer": "LayerB",
                        "name": "R1",
                        "rule_action": "Accept",
                    },
                    {
                        "id": "rename-r1",
                        "operation": "set",
                        "type": "access-rule",
                        "layer": "LayerB",
                        "name": "R1",
                        "new-name": "R2",
                    },
                    {
                        "id": "add-r1b",
                        "operation": "add",
                        "type": "access-rule",
                        "layer": "LayerB",
                        "name": "R1",
                        "rule_action": "Drop",
                    },
                    {
                        "id": "set-r2",
                        "operation": "set",
                        "type": "access-rule",
                        "layer": "LayerB",
                        "name": "R2",
                        "comments": "post-rename",
                    },
                ],
            }
        )
    finally:
        await db.close()

    add1, rename, add2, set2 = plan.actions
    assert add1.outcome == Outcome.CREATE
    assert add1.target_uid == "planned:access-rule:LayerB:R1"
    assert rename.outcome == Outcome.UPDATE and rename.resolved_name == "R2"
    assert rename.target_uid == "planned:access-rule:LayerB:R1"
    # Recreated rule receives a deterministic #-suffixed UID instead of overwriting the renamed rule's overlay key
    assert add2.outcome == Outcome.CREATE
    assert add2.target_uid == "planned:access-rule:LayerB:R1#2"
    # Update on R2 binds to the renamed virtual rule's UID and depends on the rename, not on the recreated CREATE
    assert set2.outcome == Outcome.UPDATE
    assert set2.target_uid == "planned:access-rule:LayerB:R1"
    assert "add-r1b" not in set2.depends_on


@pytest.mark.spec("SCN-CPCRUD-003-7")
@pytest.mark.asyncio
async def test_entity_rename_recreate_chain_allocates_disambiguated_planned_uids() -> None:
    """SCN-CPCRUD-003-7 (DA-029): Host CREATE -> rename -> CREATE same name -> UPDATE renamed host resolves deps to the owning CREATE."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = PlannerFakeApi()
    await _seed_fresh_cache(cache, session_uid=api.published_uid)
    planner = Planner(api=api, cache=cache, default_mgmt_name="mds1")  # type: ignore[arg-type]

    try:
        plan = await planner.decide(
            {
                "mgmt_name": "mds1",
                "domain_name": "Corp",
                "operations": [
                    {"id": "add-h1", "operation": "add", "type": "host", "name": "H1", "ip-address": "10.90.1.77"},
                    {"id": "rename-h1", "operation": "set", "type": "host", "name": "H1", "new-name": "H2"},
                    {"id": "add-h1b", "operation": "add", "type": "host", "name": "H1", "ip-address": "10.90.1.78"},
                    {"id": "set-h2", "operation": "set", "type": "host", "name": "H2", "comments": "renamed host"},
                ],
            }
        )
    finally:
        await db.close()

    add1, rename, add2, set2 = plan.actions
    assert add1.outcome == Outcome.CREATE
    assert add1.target_uid == "planned:host:H1"
    assert rename.outcome == Outcome.UPDATE and rename.resolved_name == "H2"
    assert rename.target_uid == "planned:host:H1"
    assert add2.outcome == Outcome.CREATE
    assert add2.target_uid == "planned:host:H1#2"
    assert set2.outcome == Outcome.UPDATE
    assert set2.target_uid == "planned:host:H1"
    assert set2.depends_on == ["rename-h1"]
