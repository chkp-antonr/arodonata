"""Unit tests for `ArodonataClient` composition root and facade."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from pathlib import Path
from typing import Any

import pytest

from arodonata import (
    ArodonataClient,
    SessionScope,
)
from arodonata.adapters.storage import DatabaseManager
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext, get_auth_context
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import RefreshOutcome
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    HttpsRuleEntry,
    NatRuleEntry,
    ThreatRuleEntry,
)


class FacadeFakeApi:
    """In-memory `ApiPort` double for `ArodonataClient` facade tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None, str | None, str | None]] = []
        self.queries: list[tuple[str, str, str | None]] = []
        self.close_logout_args: list[bool | None] = []
        self.logged_out_sids: list[str] = []
        self.published_uid = "pub-sess-1"
        self.published_iso = "2026-10-23T18:00:00Z"
        self.slow_query_delay: float = 0.0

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
        self.calls.append((mgmt_name, command, payload, domain, sid))
        if command == "show-domains":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {
                            "uid": "dom-corp",
                            "name": "Corp",
                            "type": "domain",
                            "servers": [
                                {
                                    "ipv4-address": "10.1.0.1",
                                    "active": True,
                                    "multi-domain-server": {"ipv4-address": "10.0.0.1"},
                                }
                            ],
                        }
                    ]
                },
            )
        if command == "show-global-domain":
            return ApiCallResult(success=True, data={"uid": "dom-global", "name": "Global", "type": "global"})
        if command == "show-last-published-session":
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )
        if command == "show-session":
            if payload and payload.get("uid") == "sess-rep-1":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "sess-rep-1",
                        "name": "CHG-1",
                        "user-name": "admin",
                        "state": "published",
                        "publish-time": {"iso-8601": "2026-10-23T18:00:00Z"},
                    },
                )
            return ApiCallResult(success=True, data={"locks": 0, "changes": 0, "number-of-published-changes": 0})
        if command == "show-changes":
            return ApiCallResult(success=True, data={"tasks": [{"task-details": [{"operations": {}}]}]})
        if command == "show-packages":
            return ApiCallResult(
                success=True,
                data={
                    "packages": [
                        {
                            "uid": "p1",
                            "name": "Standard",
                            "access": True,
                            "access-layers": [{"uid": "l1", "name": "Network", "position": 1}],
                        }
                    ],
                    "to": 1,
                    "total": 1,
                },
            )
        if command == "show-access-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "l1",
                    "name": "Network",
                    "rulebase": [
                        {
                            "uid": "ar1",
                            "name": "Allow Web",
                            "type": "access-rule",
                            "rule-number": 1,
                            "enabled": True,
                            "action": {"name": "Accept"},
                        }
                    ],
                    "to": 1,
                    "total": 1,
                },
            )
        if command.startswith(("add-", "set-")) and payload:
            _, _, obj_type = command.partition("-")
            name = str(payload.get("name") or payload.get("new-name") or "unnamed")
            uid = str(payload.get("uid") or f"uid-{obj_type}-{name}")
            return ApiCallResult(success=True, data={**payload, "uid": uid, "name": name, "type": obj_type})
        if command.startswith("delete-"):
            return ApiCallResult(success=True, data={"message": "OK"})
        if command in ("publish", "discard"):
            return ApiCallResult(success=True, data={"message": "OK"})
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
        if self.slow_query_delay > 0:
            await asyncio.sleep(self.slow_query_delay)
        self.queries.append((mgmt_name, command, domain))
        if command == "show-packages":
            call_res = await self.api_call(
                mgmt_name,
                command,
                payload,
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )
            if not call_res.success:
                return ApiQueryResult(
                    success=False,
                    code=call_res.error_code,
                    error_message=call_res.error_message,
                    status_code=call_res.status_code,
                )
            pkgs = list(call_res.data.get("packages") or [])
            return ApiQueryResult(success=True, objects=pkgs, total=int(call_res.data.get("total", len(pkgs))))
        if command == "show-hosts":
            return ApiQueryResult(
                success=True,
                objects=[
                    {"uid": "h-base-1", "name": "host-base-1", "type": "host", "ipv4-address": "10.1.1.1"},
                    {"uid": "h-base-2", "name": "host-base-2", "type": "host", "ipv4-address": "10.1.1.2"},
                ],
                total=2,
            )
        if command == "show-networks":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "n-base-1",
                        "name": "net-base-1",
                        "type": "network",
                        "subnet4": "10.1.1.0",
                        "mask-length4": 24,
                    }
                ],
                total=1,
            )
        if command == "show-address-ranges":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "r-base-1",
                        "name": "rng-base-1",
                        "type": "address-range",
                        "ipv4-address-first": "10.1.1.10",
                        "ipv4-address-last": "10.1.1.20",
                    }
                ],
                total=1,
            )
        if command == "show-dns-domains":
            return ApiQueryResult(
                success=True,
                objects=[{"uid": "d-base-1", "name": ".corp.local", "type": "dns-domain", "is-sub-domain": True}],
                total=1,
            )
        if command == "show-groups":
            return ApiQueryResult(
                success=True,
                objects=[{"uid": "g-base-1", "name": "grp-base-1", "type": "group", "members": ["h-base-1"]}],
                total=1,
            )
        if command == "show-services-tcp":
            return ApiQueryResult(
                success=True,
                objects=[{"uid": "s-tcp-1", "name": "http", "type": "service-tcp", "port": "80", "protocol": "tcp"}],
                total=1,
            )
        if command == "show-gateways-and-servers":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "gw-1",
                        "name": "corp-fw-01",
                        "type": "simple-gateway",
                        "ipv4-address": "10.1.0.254",
                        "policy": {"access-policy-name": "Standard"},
                        "interfaces": [
                            {
                                "name": "eth0",
                                "ipv4-address": "198.51.100.1",
                                "ipv4-mask-length": 24,
                                "topology": "external",
                                "topology-settings": {"interface-leads-to-dmz": False},
                            },
                            {
                                "name": "eth1",
                                "ipv4-address": "10.1.1.254",
                                "ipv4-mask-length": 24,
                                "topology": "internal",
                                "topology-settings": {
                                    "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                                    "interface-leads-to-dmz": False,
                                },
                            },
                            {
                                "name": "eth2",
                                "ipv4-address": "10.2.2.254",
                                "ipv4-mask-length": 24,
                                "topology": "internal",
                                "topology-settings": {
                                    "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                                    "interface-leads-to-dmz": True,
                                },
                            },
                        ],
                    }
                ],
                total=1,
            )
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
        return "ws-sid-123", "10.1.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        self.logged_out_sids.append(sid)

        async def _done() -> bool:
            return True

        return _done()

    async def close(self, *, logout: bool | None = None) -> None:
        self.close_logout_args.append(logout)


@pytest.mark.spec("SCN-CACHE-004-1")
@pytest.mark.asyncio
async def test_client_typed_getters_and_no_implicit_warmup_on_get_domains() -> None:
    """`ArodonataClient` exposes typed getters and `get_domains()` never starts implicit object warm-up."""
    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)

    async with ArodonataClient(settings, api=fake_api) as client:
        assert client.owns_engine is True

        # get_domains() fetches domains without querying objects
        domains = await client.get_domains("mds1")
        assert [d.name for d in domains] == ["Corp"]
        assert client.warmup_tasks == set()
        assert fake_api.queries == []

        # Typed getters
        hosts = await client.get_hosts("mds1", "Corp")
        assert [h.name for h in hosts] == ["host-base-1", "host-base-2"]

        nets = await client.get_networks("mds1", "Corp")
        assert [n.name for n in nets] == ["net-base-1"]

        ranges = await client.get_address_ranges("mds1", "Corp")
        assert [r.name for r in ranges] == ["rng-base-1"]

        dns_doms = await client.get_dns_domains("mds1", "Corp")
        assert [d.name for d in dns_doms] == [".corp.local"]

        groups = await client.get_groups("mds1", "Corp")
        assert [g.name for g in groups] == ["grp-base-1"]

        services = await client.get_services("mds1", "Corp", types=["service-tcp"])
        assert [s.name for s in services] == ["http"]

        gateways = await client.get_gateways("mds1", "Corp")
        assert [gw.name for gw in gateways] == ["corp-fw-01"]

        by_uid = await client.get_object_by_uid("mds1", "Corp", "h-base-1")
        assert by_uid is not None and by_uid.name == "host-base-1"

        found_svc = await client.find_object("mds1", "Corp", "http", obj_type="service-tcp")
        assert found_svc is not None and found_svc.uid == "s-tcp-1"

        found_svc_alias = await client.find_object("mds1", "Corp", "http", obj_type="tcp")
        assert found_svc_alias is not None and found_svc_alias.uid == "s-tcp-1"

        found_gw = await client.find_object("mds1", "Corp", "corp-fw-01")
        assert found_gw is not None and found_gw.uid == "gw-1" and found_gw.type == "simple-gateway"

        found_gw_alias = await client.find_object("mds1", "Corp", "gw-1", obj_type="gateway")
        assert found_gw_alias is not None and found_gw_alias.name == "corp-fw-01"

        # Find by composite identifiers (object_id, service_id, asset_id, and UID-based id)
        found_obj_comp = await client.find_object("mds1", "Corp", "mds1:Corp:host-base-1")
        assert found_obj_comp is not None and found_obj_comp.uid == "h-base-1"

        found_obj_id = await client.find_object("mds1", "Corp", "mds1:Corp:h-base-1")
        assert found_obj_id is not None and found_obj_id.name == "host-base-1"

        found_svc_comp = await client.find_object("mds1", "Corp", "mds1:Corp:http", obj_type="service-tcp")
        assert found_svc_comp is not None and found_svc_comp.uid == "s-tcp-1"

        found_gw_comp = await client.find_object("mds1", "Corp", "mds1:Corp:corp-fw-01", obj_type="gateway")
        assert found_gw_comp is not None and found_gw_comp.uid == "gw-1"

        grp_members = await client.get_group_members("mds1", "Corp", "grp-base-1")
        assert [m.uid for m in grp_members] == ["h-base-1"]

        grp_members_comp = await client.get_group_members("mds1", "Corp", "mds1:Corp:grp-base-1")
        assert [m.uid for m in grp_members_comp] == ["h-base-1"]

    # Auto-created in-memory engine -> logout=True on close
    assert fake_api.close_logout_args == [True]


@pytest.mark.spec("SCN-CLIENT-003-1", "SCN-SESS-002-1")
@pytest.mark.asyncio
async def test_client_write_session_overlay_and_publish_invalidation() -> None:
    """`write_session` overlays uncommitted `add_object` / `set_object` / `delete_object` onto reads, auto-publishes on clean exit, invalidates domain memo, and discards on exception."""
    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)

    async with ArodonataClient(settings, api=fake_api) as client:
        # Initial read warms the cache and sets cache_ttl memo
        initial_hosts = await client.get_hosts("mds1", "Corp")
        assert {h.name for h in initial_hosts} == {"host-base-1", "host-base-2"}

        # Open a WriteSession: add a host, update host-base-1, delete host-base-2, and add a service
        async with client.write_session("mds1", "Corp") as ws:
            await client.add_object(
                "mds1",
                "host",
                {"name": "host-staged-3", "ipv4-address": "10.1.1.3"},
                domain="Corp",
            )
            await client.set_object(
                "mds1",
                "host",
                {"uid": "h-base-1", "name": "host-base-1", "ipv4-address": "10.1.1.111"},
                domain="Corp",
            )
            await client.delete_object("mds1", "host", uid="h-base-2", domain="Corp")
            await client.add_object(
                "mds1",
                "service-tcp",
                {"name": "https-alt", "port": "8443"},
                domain="Corp",
            )

            # Inside WriteSession, get_hosts() and get_services() reflect uncommitted overlay without mutating DB
            session_hosts = await client.get_hosts("mds1", "Corp", cache_mode="cache")
            by_name = {h.name: h for h in session_hosts}
            assert set(by_name.keys()) == {"host-base-1", "host-staged-3"}
            assert by_name["host-base-1"].ipv4_address == "10.1.1.111"

            session_svcs = await client.get_services("mds1", "Corp", types=["service-tcp"], cache_mode="cache")
            assert any(s.name == "https-alt" for s in session_svcs)

            # Underlying shared SQLite cache is untouched prior to publish
            raw_db_hosts = await client.cache.get_objects("mds1", "Corp", types=["host"])
            assert {h.name for h in raw_db_hosts} == {"host-base-1", "host-base-2"}

        # Clean exit published the session and invalidated ("mds1", "Corp")
        assert ws.published is True
        assert ("mds1", "Corp") in client.sync_coordinator.invalidated_domains
        assert "ws-sid-123" in fake_api.logged_out_sids

        # Test WriteSession exception path -> discards session and clears overlay
        with pytest.raises(RuntimeError, match="abort write"):
            async with client.write_session("mds1", "Corp") as ws_fail:
                await client.add_object("mds1", "host", {"name": "never-published"}, domain="Corp")
                raise RuntimeError("abort write")

        assert ws_fail.discarded is True
        discard_calls = [c for c in fake_api.calls if c[1] == "discard"]
        assert len(discard_calls) == 1


@pytest.mark.asyncio
async def test_client_external_engine_logout_policy_warmup_cancellation_and_rulebase_getters() -> None:
    """External engine preserves sessions on `close(logout=None)`, running warm-up tasks are cancelled on `close()`, and rulebase getters filter properly."""
    ext_db = DatabaseManager()
    await ext_db.initialize()
    fake_api = FacadeFakeApi()
    fake_api.slow_query_delay = 5.0
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    client = ArodonataClient(settings, engine=ext_db.engine, api=fake_api)
    await client.initialize(run_startup_cleanup=False)
    assert client.owns_engine is False

    # Seed rulebase snapshot and verify getters
    await client.cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="l1",
                    layer_name="Network",
                    uid="ar1",
                    name="Allow Web",
                )
            ],
            nat_rules=[
                NatRuleEntry(mgmt_name="mds1", domain_name="Corp", package_uid="p1", package_name="Standard", uid="nr1")
            ],
            https_rules=[
                HttpsRuleEntry(
                    mgmt_name="mds1", domain_name="Corp", layer_uid="hl1", layer_name="HTTPS Layer", uid="hr1"
                )
            ],
            threat_rules=[
                ThreatRuleEntry(
                    mgmt_name="mds1", domain_name="Corp", layer_uid="tl1", layer_name="Threat Layer", uid="tr1"
                )
            ],
        )
    )
    assert len(await client.get_access_rules("mds1", "Corp", layer_name="Network")) == 1
    assert len(await client.get_nat_rules("mds1", "Corp", package_name="Standard")) == 1
    assert len(await client.get_https_rules("mds1", "Corp", layer_uid="hl1")) == 1
    assert len(await client.get_threat_rules("mds1", "Corp", layer_uid="tl1")) == 1

    with client.auth_context(username="admin1", password="pw1") as actx:
        assert get_auth_context() == actx

    # Start explicit background warm-up (which sleeps 5s per query) and immediately close client
    warmup_task = client.start_object_cache_warmup(mgmt_name="mds1")
    await asyncio.sleep(0.02)
    assert len(client.warmup_tasks) == 1

    await client.close()
    assert warmup_task.cancelled() or warmup_task.done()
    # Because an external engine was passed (`owns_engine == False`), `logout` defaulted to `False`
    assert fake_api.close_logout_args == [False]

    await ext_db.close()


@pytest.mark.asyncio
async def test_client_rulebase_and_change_report_facade_methods() -> None:
    """`ArodonataClient` delegates rulebase refresh, numbering, locate, filter, and change report methods."""
    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        # Refresh rulebases via client
        outcome = await client.refresh_rulebases(mgmt_name="mds1", domains=["Corp"])
        assert "mds1:Corp" in outcome.refreshed_domains

        pkgs = await client.get_policy_packages("mds1", "Corp")
        assert len(pkgs) == 1 and pkgs[0].name == "Standard"

        pkg_rb = await client.get_package_rulebase("mds1", "Corp", "Standard")
        assert pkg_rb.package_name == "Standard"
        assert len(pkg_rb.layers) == 1

        layer_rb = await client.get_layer_rulebase("mds1", "Corp", "Network")
        assert layer_rb.layer_name == "Network"
        assert layer_rb.rules[0].rule_number == "1"

        locs = await client.locate_rules("mds1", "Corp", rule_uids=["ar1"])
        assert len(locs.rule_locations["ar1"]) == 1

        filtered = await client.filter_rulebase(
            "mds1",
            "Corp",
            layer="Network",
            filter_query="Allow Web",
        )
        assert filtered.matched_count == 1 and filtered.rules[0].uid == "ar1"

        # Change report collection & rendering via client
        bundle = await client.build_change_report(
            [SessionScope(mgmt_name="mds1", domain="Corp", session_uids=["sess-rep-1"])],
            formats=("markdown", "json"),
        )
        assert bundle.markdown is not None
        assert "CHG-1" in bundle.markdown
        re_rendered = client.render_change_report(bundle.report, formats=("json",))
        assert re_rendered.json_text is not None
        assert '"format_version": 1' in re_rendered.json_text


@pytest.mark.asyncio
async def test_client_cpcrud_facade_validate_plan_apply_and_inverse() -> None:
    """`client.cpcrud` exposes `validate`, `plan`, `apply`, `stream_apply`, and `inverse` end-to-end."""
    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        # Warm host cache so HybridStateReader has a fresh slice matching `pub-sess-1`
        await client.get_hosts("mds1", "Corp")

        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [
                # Existing host-base-1 (10.1.1.1) -> UNCHANGED
                {"type": "host", "name": "host-base-1", "ipv4-address": "10.1.1.1"},
                # New host -> CREATE
                {"type": "host", "name": "host-cpcrud-new", "ipv4-address": "10.1.1.99"},
            ],
        }

        assert client.cpcrud.validate(template) == []

        plan = await client.cpcrud.plan(template)
        assert len(plan.actions) == 2
        assert plan.actions[0].outcome.value == "unchanged"
        assert plan.actions[1].outcome.value == "create"

        report = await client.cpcrud.apply(plan)
        assert report.has_failures is False
        assert report.published_domains == ["mds1:Corp"]
        assert ("mds1", "Corp") in client.sync_coordinator.invalidated_domains

        inv = client.cpcrud.inverse(plan, report)
        assert client.cpcrud.validate(inv) == []
        assert len(inv["operations"]) == 1
        assert inv["operations"][0]["operation"] == "delete"
        assert inv["operations"][0]["name"] == "host-cpcrud-new"


@pytest.mark.spec("SCN-CLIENT-007-2")
@pytest.mark.asyncio
async def test_standalone_mutation_helpers_auto_wrap_in_isolated_write_session() -> None:
    """Adversarial test for C8:
    - Calling client.add_object / set_object / delete_object outside an explicit write_session
      automatically opens an isolated WriteSession, publishes on success, and logs out the dedicated SID.
    """
    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        res = await client.add_object(
            "mds1", "host", {"name": "standalone-host", "ipv4-address": "10.9.9.9"}, domain="Corp"
        )
        assert res.success is True

        # Verify add-host used dedicated session sid ("ws-sid-123"), followed by publish and logout
        add_calls = [c for c in fake_api.calls if c[1] == "add-host"]
        pub_calls = [c for c in fake_api.calls if c[1] == "publish"]
        assert len(add_calls) == 1
        assert add_calls[0][4] == "ws-sid-123"
        assert len(pub_calls) == 1
        assert pub_calls[0][4] == "ws-sid-123"
        assert "ws-sid-123" in fake_api.logged_out_sids


@pytest.mark.spec("SCN-CACHE-004-1", "SCN-CLIENT-002-1")
@pytest.mark.asyncio
async def test_client_single_flight_warmup_coalescing_and_status_tracking() -> None:
    """Concurrent `start_object_cache_warmup` calls for the same scope coalesce into a single task and report status via `get_warmup_status`."""
    fake_api = FacadeFakeApi()
    fake_api.slow_query_delay = 0.03
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        t1 = client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], include_services=True)
        t2 = client.start_object_cache_warmup(mgmt_name="mds1", domains="Corp", include_services=True)
        t3 = client.start_object_cache_warmup(domains=["Corp"], include_services=True)
        assert t1 is t2
        assert t1 is t3

        running_status = client.get_warmup_status(mgmt_name="mds1")
        assert len(running_status) == 1
        assert running_status[0].status == "running"
        assert running_status[0].domains == ["Corp"]
        assert running_status[0].include_services is True

        outcome = await t1
        assert "mds1:Corp" in outcome.refreshed_domains
        # Only one `show-hosts` query ran despite 3 concurrent warm-up calls
        host_queries = [q for q in fake_api.queries if q[1] == "show-hosts"]
        assert len(host_queries) == 1

        completed_status = client.get_warmup_status(mgmt_name="mds1")
        assert len(completed_status) == 1
        assert completed_status[0].status == "completed"
        assert "mds1:Corp" in completed_status[0].refreshed_domains
        assert completed_status[0].completed_at is not None

        # After completion, a subsequent call spawns a new task
        fake_api.slow_query_delay = 0.0
        t4 = client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], include_services=True)
        assert t4 is not t1
        await t4


@pytest.mark.asyncio
async def test_client_fire_and_forget_warmup_failure_redacts_sid_without_unretrieved_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fire-and-forget `start_object_cache_warmup` failures record SID-redacted status without emitting unretrieved task warnings."""
    import gc

    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    loop = asyncio.get_running_loop()
    loop_exceptions: list[dict[str, Any]] = []
    prev_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _lp, ctx: loop_exceptions.append(ctx))

    try:
        async with ArodonataClient(settings, api=fake_api) as client:

            async def _boom(**kwargs: Any) -> Any:
                await asyncio.sleep(0.01)
                raise RuntimeError("CMA unreachable (X-chkp-sid: SuperSecretSidToken999999)")

            monkeypatch.setattr(client, "refresh_objects", _boom)

            # Intentionally drop returned task reference without awaiting (fire-and-forget)
            client.start_object_cache_warmup(mgmt_name="mds1", domains=["UnreachableCMA"])
            await asyncio.sleep(0.05)
            gc.collect()
            await asyncio.sleep(0.01)

            statuses = client.get_warmup_status(mgmt_name="mds1")
            assert len(statuses) == 1
            assert statuses[0].status == "failed"
            assert statuses[0].error is not None
            assert "SuperSecretSidToken999999" not in statuses[0].error
            assert "***REDACTED***" in statuses[0].error
            for err_val in statuses[0].failed_domains.values():
                assert "SuperSecretSidToken999999" not in err_val
    finally:
        loop.set_exception_handler(prev_handler)

    assert loop_exceptions == []


@pytest.mark.spec("SCN-CLIENT-004-1", "SCN-CLIENT-009-1", "SCN-CLIENT-009-2", "SCN-TOPO-012-3")
@pytest.mark.asyncio
async def test_client_lightweight_package_rulebase_and_static_gateway_facade_methods() -> None:
    """`ArodonataClient` exposes `refresh_policy_packages`, `refresh_package_rulebase`, and static-filtered `find_affected_gateways` without full NAT/HTTPS/Threat or `show-hosts` syncs."""
    from arodonata import STATIC_TOPOLOGY_SOURCES, TopologyAnnotation

    fake_api = FacadeFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        pkg_out = await client.refresh_policy_packages(mgmt_name="mds1", domains=["Corp"])
        assert "mds1:Corp" in pkg_out.refreshed_domains

        streamed_events = [
            ev async for ev in client.stream_refresh_policy_packages(mgmt_name="mds1", domains=["Corp"], mode="force")
        ]
        assert streamed_events

        pkgs = await client.get_policy_packages("mds1", "Corp", cache_mode="smart")
        assert [p.name for p in pkgs] == ["Standard"]

        rb_out = await client.refresh_package_rulebase("mds1", "Corp", "Standard", rulebase_type="access", mode="force")
        assert "mds1:Corp" in rb_out.refreshed_domains

        pkg_rb = await client.get_package_rulebase(
            "mds1", "Corp", "Standard", rulebase_type="access", cache_mode="smart"
        )
        assert pkg_rb.package_name == "Standard"
        assert len(pkg_rb.layers) == 1

        # Add a manual annotation override that would widen eth2 to 10.99.0.0/16 if annotations were enabled
        await client.upsert_topology_annotations(
            TopologyAnnotation(
                mgmt_name="mds1",
                domain_name="Corp",
                gateway_uid="gw-1",
                gateway_name="corp-fw-01",
                interface_name="eth2",
                disposition="manual",
                cidr_or_range="10.99.0.0/16",
            )
        )

        # With include_annotations=True (default), 10.99.1.5 resolves to eth2 via the manual annotation;
        # with include_annotations=False, the manual annotation on eth2 is ignored and 10.99.1.5 falls back to external eth0
        with_ann_candidates = await client.find_affected_gateways(
            "10.1.1.10",
            "10.99.1.5",
            mgmt_name="mds1",
            domain="Corp",
            include_annotations=True,
            cache_mode="smart",
        )
        assert len(with_ann_candidates) == 1
        assert with_ann_candidates[0].matched_flows[0].dst_interface == "eth2"

        no_ann_candidates = await client.find_affected_gateways(
            "10.1.1.10",
            "10.99.1.5",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_annotations=False,
            cache_mode="smart",
        )
        assert len(no_ann_candidates) == 1
        assert no_ann_candidates[0].matched_flows[0].dst_interface == "eth0"

        static_candidates = await client.find_affected_gateways(
            "10.1.1.10",
            "10.2.2.20",
            mgmt_name="mds1",
            domain="Corp",
            source_types=STATIC_TOPOLOGY_SOURCES,
            include_annotations=False,
            cache_mode="smart",
        )
        assert [c.gateway_name for c in static_candidates] == ["corp-fw-01"]
        assert static_candidates[0].policy_packages == ["Standard"]

        # Verify zero full-domain NAT/HTTPS/Threat rulebase calls and zero bulk show-hosts queries
        called_cmds = {c[1] for c in fake_api.calls}
        queried_cmds = {q[1] for q in fake_api.queries}
        assert "show-nat-rulebase" not in called_cmds
        assert "show-https-rulebase" not in called_cmds
        assert "show-threat-rulebase" not in called_cmds
        assert "show-hosts" not in queried_cmds


@pytest.mark.asyncio
async def test_client_refresh_package_rulebase_none_domain_and_force_warmup_separation() -> None:
    """`refresh_package_rulebase` resolves `domain_name=None` across MDS domains (including `Global`) and `start_object_cache_warmup` separates `mode='force'` from `mode='smart'`."""
    fake_api = FacadeFakeApi()
    orig_api_call = fake_api.api_call

    async def _mds_api_call(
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
        if command == "show-packages":
            if domain == "Global":
                return ApiCallResult(
                    success=True,
                    data={
                        "packages": [
                            {
                                "uid": "p-glob",
                                "name": "Global_Base_Policy",
                                "access": True,
                                "access-layers": [{"uid": "l1", "name": "Global Network", "position": 1}],
                            }
                        ],
                        "to": 1,
                        "total": 1,
                    },
                )
            if domain == "Corp":
                return await orig_api_call(
                    mgmt_name,
                    command,
                    payload,
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                    wait_for_task=wait_for_task,
                    timeout=timeout,
                )
            return ApiCallResult(success=True, data={"packages": [], "to": 0, "total": 0})
        return await orig_api_call(
            mgmt_name,
            command,
            payload,
            domain=domain,
            sid=sid,
            server_ip=server_ip,
            wait_for_task=wait_for_task,
            timeout=timeout,
        )

    fake_api.api_call = _mds_api_call  # type: ignore[method-assign]
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        # 1. `domain_name=None` discovers "Corp" for "Standard" (never "System Data")
        corp_out = await client.refresh_package_rulebase("mds1", None, "Standard", rulebase_type="access", mode="smart")
        assert corp_out.refreshed_domains == ["mds1:Corp"]

        # 2. `domain_name=None` also discovers "Global" for "Global_Base_Policy"
        glob_out = await client.refresh_package_rulebase(
            "mds1", None, "Global_Base_Policy", rulebase_type="access", mode="smart"
        )
        assert glob_out.refreshed_domains == ["mds1:Global"]

        # 3. Concurrent `mode="smart"` coalesces, while `mode="force"` starts an independent flight
        fake_api.slow_query_delay = 0.05
        t_smart_1 = client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], mode="smart")
        t_smart_2 = client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], mode="smart")
        t_force = client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], mode="force")
        assert t_smart_1 is t_smart_2
        assert t_force is not t_smart_1
        await asyncio.gather(t_smart_1, t_force)


@pytest.mark.spec("SCN-CONFIG-009-2")
async def test_paginate_objects_enforces_max_pages_and_max_objects() -> None:
    """DA-031: paginate_objects() terminates cleanly with paging_limit_exceeded on excessive pages or objects."""
    from arodonata.adapters.checkpoint.pager import paginate_objects

    async def _two_page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload.get("offset", 0))
        return ApiCallResult(
            success=True,
            data={
                "objects": [{"uid": f"u-{offset + 1}", "name": f"o-{offset + 1}"}],
                "from": offset + 1,
                "to": offset + 1,
                "total": 100,
            },
        )

    res_pages = await paginate_objects("show-hosts", _two_page_caller, limit=1, max_pages=2)
    assert res_pages.success is False
    assert res_pages.code == "paging_limit_exceeded"

    res_objs = await paginate_objects("show-hosts", _two_page_caller, limit=1, max_objects=1)
    assert res_objs.success is False
    assert res_objs.code == "paging_limit_exceeded"


@pytest.mark.spec("SCN-CLIENT-020-1")
async def test_standalone_mutate_object_discards_without_publish_on_api_failure() -> None:
    """DA-012: Standalone add_object/set_object/delete_object discard instead of publishing when api_call fails."""
    fake_api = FacadeFakeApi()
    orig_api_call = fake_api.api_call
    seen_cmds: list[str] = []

    async def _recording_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = False,
        timeout: float | None = None,
    ) -> ApiCallResult:
        seen_cmds.append(command)
        if command in ("add-host", "set-host", "delete-host"):
            return ApiCallResult(
                success=False,
                status_code=400,
                error_code="generic_err_invalid_parameter",
                error_message="Bad IP",
            )
        return await orig_api_call(
            mgmt_name,
            command,
            payload,
            domain=domain,
            sid=sid,
            server_ip=server_ip,
            wait_for_task=wait_for_task,
            timeout=timeout,
        )

    fake_api.api_call = _recording_call  # type: ignore[method-assign]
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        for fn in (
            lambda: client.add_object("mds1", "host", {"name": "bad", "ip-address": "bad"}, domain="Corp"),
            lambda: client.set_object("mds1", "host", {"name": "bad", "comments": "x"}, domain="Corp"),
            lambda: client.delete_object("mds1", "host", name="bad", domain="Corp"),
        ):
            res = await fn()
            assert res.success is False
            assert res.error_message == "Bad IP"
        assert "publish" not in seen_cmds
        assert seen_cmds.count("discard") == 3


@pytest.mark.spec("SCN-CLIENT-022-1")
async def test_client_close_disposes_transport_and_db_when_logout_all_raises(tmp_path: Path) -> None:
    """SCN-CLIENT-022-1: close() isolates per-server logout errors and always closes transport and owned DB."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.core.errors import CertificateMismatchError

    settings = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret-1", "secret-2"],
        database_url="sqlite+aiosqlite:///:memory:",
        tls_trust="tofu",
        tls_known_hosts_path=str(tmp_path / "known.json"),
    )
    amgmt = AMgmtClient(settings)
    await amgmt.initialize(run_startup_cleanup=False)

    amgmt.login_coordinator._active_dedicated_sids[("mds1", "sid-1")] = "10.0.0.1"
    amgmt.login_coordinator._active_dedicated_sids[("mds2", "sid-2")] = "10.0.0.2"

    logged_out_servers: list[str] = []
    transport_closed = False
    db_closed = False

    async def _fake_logout_sid(mgmt_name: str, sid: str, *, server_ip: str | None = None) -> bool:
        logged_out_servers.append(mgmt_name)
        if mgmt_name == "mds1":
            raise CertificateMismatchError("pinned cert mismatch on mds1")
        return True

    async def _fake_transport_close() -> None:
        nonlocal transport_closed
        transport_closed = True

    orig_db_close = amgmt.db.close

    async def _fake_db_close() -> None:
        nonlocal db_closed
        db_closed = True
        await orig_db_close()

    amgmt.login_coordinator.logout_sid = _fake_logout_sid  # type: ignore[method-assign]
    amgmt.transport.close = _fake_transport_close  # type: ignore[method-assign]
    amgmt.db.close = _fake_db_close  # type: ignore[method-assign]

    with pytest.raises(CertificateMismatchError):
        await amgmt.close(logout=True)

    assert sorted(logged_out_servers) == ["mds1", "mds2"]
    assert transport_closed is True
    assert db_closed is True

    # ClientLifecycleMixin.close() also disposes owned DB when api.close() raises
    client = ArodonataClient(settings)
    await client.initialize(run_startup_cleanup=False)
    facade_db_closed = False
    orig_facade_db_close = client._db.close

    async def _facade_db_close() -> None:
        nonlocal facade_db_closed
        facade_db_closed = True
        await orig_facade_db_close()

    async def _failing_api_close(*, logout: bool | None = None) -> None:
        raise CertificateMismatchError("api close failed")

    client._db.close = _facade_db_close  # type: ignore[method-assign]
    client._api.close = _failing_api_close  # type: ignore[method-assign]

    with pytest.raises(CertificateMismatchError):
        await client.close(logout=True)
    assert facade_db_closed is True


async def test_warmup_coordinator_service_merge_failure_and_eviction() -> None:
    """Cover `CacheWarmupCoordinator` `_resolve_mgmt_key`, `include_services` merge, partial/total failure, and eviction."""
    from datetime import datetime
    from unittest.mock import patch

    from arodonata.client.warmup import CacheWarmupCoordinator
    from arodonata.core.models.domains import RefreshOutcome

    settings_multi = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret1", "secret2"],
    )

    async def _noop_init() -> None:
        return None

    coord = CacheWarmupCoordinator(
        settings=settings_multi,
        now_fn=lambda: datetime(2026, 11, 28, 12, 0, 0),
        ensure_initialized=_noop_init,
    )
    assert coord._resolve_mgmt_key(None) == "*"

    async def _obj_ok(**_kw: Any) -> RefreshOutcome:
        return RefreshOutcome(
            scope="objects",
            refreshed_domains=["Corp"],
            skipped_domains=["Skip1"],
            failed_domains={"Bad": "sid=abc123"},
            total_items=10,
        )

    async def _svc_ok(**_kw: Any) -> RefreshOutcome:
        return RefreshOutcome(
            scope="services",
            refreshed_domains=["Corp", "DMZ"],
            skipped_domains=["Skip2"],
            failed_domains={"SvcFail": "err"},
            total_items=5,
        )

    t1 = coord.start_object_cache_warmup(
        mgmt_name="mds1",
        domains=["Corp", "DMZ"],
        include_services=True,
        refresh_objects_fn=_obj_ok,
        refresh_services_fn=_svc_ok,
    )
    out1 = await t1
    assert out1.refreshed_domains == ["Corp", "DMZ"]
    assert out1.skipped_domains == ["Skip1", "Skip2"]
    assert out1.total_items == 15
    assert coord.get_warmup_status("mds1")[0].status == "completed"

    # Total failure (no refreshed domains) logs warning and sets status="failed"
    async def _all_fail(**_kw: Any) -> RefreshOutcome:
        return RefreshOutcome(scope="objects", refreshed_domains=[], failed_domains={"Corp": "boom"})

    with patch("arodonata.client.warmup.logger.warning") as warn_mock:
        out2 = await coord.start_object_cache_warmup(
            mgmt_name="mds2",
            domains=["Corp"],
            refresh_objects_fn=_all_fail,
            refresh_services_fn=_svc_ok,
        )
    assert out2.failed_domains == {"Corp": "boom"}
    assert coord.get_warmup_status("mds2")[0].status == "failed"
    warn_mock.assert_called_once()

    # Eviction cap keeps <= 128 completed status entries
    async def _obj_clean(**_kw: Any) -> RefreshOutcome:
        return RefreshOutcome(scope="objects", refreshed_domains=["D"])

    for idx in range(132):
        await coord.start_object_cache_warmup(
            mgmt_name="mds1",
            domains=[f"D{idx}"],
            refresh_objects_fn=_obj_clean,
            refresh_services_fn=_svc_ok,
        )
    assert len(coord.get_warmup_status()) <= 128


@pytest.mark.spec("SCN-TRANS-013-3")
async def test_failover_and_expired_sid_preserve_readonly_retry_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-013-3: Failover and expired-SID retries preserve bounded readonly fresh-socket retry protection."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.errors import TransportError
    from arodonata.core.models.common import ApiCallResult

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'ro_retry.db'}",
    )
    monkeypatch.setenv("ARODONATA_LAB", "1")
    client = AMgmtClient(settings)
    await client._db.initialize()
    try:
        # 1. Expired RO SID triggers re-login and uses _execute_with_readonly_retry (recovers from retryable read glitch)
        call_seq: list[tuple[str, str | None, bool]] = []
        sid_counter = 0

        async def _fake_exec(host: str, command: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            nonlocal sid_counter
            if command == "login":
                sid_counter += 1
                return ApiCallResult(success=True, status_code=200, data={"sid": f"ro-sid-{sid_counter}", "uid": "u1"})
            if command == "show-domains":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "objects": [
                            {
                                "uid": "d1",
                                "name": "Corp",
                                "domain-type": "domain",
                                "servers": [{"ipv4-address": "10.0.0.11", "active": True}],
                            }
                        ]
                    },
                )
            sid = kw.get("sid")
            fresh = bool(kw.get("force_fresh_connection"))
            call_seq.append((command, sid, fresh))
            if sid == "ro-sid-1":
                return ApiCallResult(
                    success=False,
                    status_code=401,
                    error_code="generic_err_invalid_session_id",
                    error_message="expired",
                )
            if sid == "ro-sid-2" and not fresh:
                raise TransportError("reset", phase="read", request_sent=True, retryable_readonly_read=True)
            return ApiCallResult(success=True, status_code=200, data={"objects": []})

        monkeypatch.setattr(client.transport, "execute", _fake_exec)
        res = await client.api_call("mds1", "show-hosts", domain="Corp")
        assert res.success is True
        assert ("show-hosts", "ro-sid-2", False) in call_seq
        assert ("show-hosts", "ro-sid-2", True) in call_seq

        # 2. Domain failover uses _execute_with_readonly_retry as well
        failover_calls: list[tuple[str, bool]] = []

        async def _failover_exec(host: str, command: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            if command == "login":
                return ApiCallResult(success=True, status_code=200, data={"sid": "ro-sid-3", "uid": "u1"})
            if command == "show-domains":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "objects": [
                            {
                                "uid": "d1",
                                "name": "Corp",
                                "domain-type": "domain",
                                "servers": [{"ipv4-address": "10.0.0.12", "active": True}],
                            }
                        ]
                    },
                )
            fresh = bool(kw.get("force_fresh_connection"))
            failover_calls.append((host, fresh))
            if host in ("10.0.0.1", "10.0.0.11"):
                raise TransportError("connect fail", phase="connect", request_sent=False)
            if host == "10.0.0.12" and not fresh:
                raise TransportError("reset", phase="read", request_sent=True, retryable_readonly_read=True)
            return ApiCallResult(success=True, status_code=200, data={"objects": []})

        monkeypatch.setattr(client.transport, "execute", _failover_exec)
        res2 = await client.api_call("mds1", "show-hosts", domain="Corp")
        assert res2.success is True
        assert ("10.0.0.12", False) in failover_calls
        assert ("10.0.0.12", True) in failover_calls
    finally:
        await client.close()


@pytest.mark.spec("SCN-TRANS-014-1")
async def test_api_call_http_timeout_does_not_truncate_task_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-014-1: api_call() per-call HTTP timeout does not override settings.task_timeout for show-task polling."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.errors import TaskTimeoutError
    from arodonata.core.models.common import ApiCallResult

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        tls_trust="lab-memory",
        task_timeout=60.0,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'task_budget.db'}",
    )
    monkeypatch.setenv("ARODONATA_LAB", "1")
    client = AMgmtClient(settings)
    await client._db.initialize()
    try:
        recorded_task_budgets: list[float] = []

        async def _fake_exec(host: str, command: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            if command == "login":
                return ApiCallResult(success=True, status_code=200, data={"sid": "ro-sid-task", "uid": "u1"})
            if command == "install-policy":
                assert kw.get("timeout") == 1.0
                return ApiCallResult(success=True, status_code=200, data={"task-id": "t-1"})
            return ApiCallResult(success=True, status_code=200, data={"tasks": [{"status": "succeeded"}]})

        async def _fake_wait_for_tasks(
            task_ids: Any,
            poll_fn: Any,
            *,
            timeout: float,
            initial_result: Any = None,
            known_sids: Any = None,
        ) -> ApiCallResult:
            recorded_task_budgets.append(timeout)
            if timeout < 10.0:
                raise TaskTimeoutError("poll timed out")
            return await poll_fn({"task-id": task_ids[0]})

        monkeypatch.setattr(client.transport, "execute", _fake_exec)
        monkeypatch.setattr(client._task_waiter, "wait_for_tasks", _fake_wait_for_tasks)

        res = await client.api_call("mds1", "install-policy", {"policy-package": "Standard"}, sid="w1", timeout=1.0)
        assert res.success is True
        assert recorded_task_budgets == [60.0]

        with pytest.raises(TaskTimeoutError):
            await client.api_call(
                "mds1",
                "install-policy",
                {"policy-package": "Standard"},
                sid="w1",
                timeout=1.0,
                task_timeout=2.5,
            )
        assert recorded_task_budgets == [60.0, 2.5]
    finally:
        await client.close()


@pytest.mark.spec("SCN-CLIENT-023-2")
async def test_client_close_nested_cleanup_and_prestep_cancelled_warmup_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-CLIENT-023-2: ArodonataClient.close nests cleanup; pre-step cancelled warm-up marks 'cancelled'."""
    from arodonata import ArodonataClient
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.domains import RefreshOutcome

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'close_cleanup.db'}",
    )
    monkeypatch.setenv("ARODONATA_LAB", "1")
    client = ArodonataClient(settings)
    await client.initialize(run_startup_cleanup=False)

    # 1. Pre-step cancelled warm-up transitions status from 'running' to 'cancelled' inside done callback
    async def _slow_refresh(**_kw: Any) -> RefreshOutcome:
        await asyncio.sleep(10)
        return RefreshOutcome(scope="objects")

    task2 = client._warmup.start_object_cache_warmup(
        mgmt_name="mds2",
        refresh_objects_fn=_slow_refresh,
        refresh_services_fn=_slow_refresh,
    )
    task2.cancel()
    await asyncio.gather(task2, return_exceptions=True)
    statuses = client.get_warmup_status("mds2")
    assert len(statuses) == 1
    assert statuses[0].status == "cancelled"
    assert statuses[0].completed_at is not None

    # 2. Nested finally guarantees _api.close() runs even when _warmup.cancel_all() raises, and _db.close() always runs
    calls: list[str] = []
    orig_db_close = client._db.close

    async def _fail_warmup_cancel() -> None:
        calls.append("warmup")
        raise RuntimeError("warmup cancel boom")

    async def _tracked_api_close(*, logout: bool | None = None) -> None:
        calls.append(f"api:{logout}")
        raise RuntimeError("api close boom")

    async def _tracked_db_close() -> None:
        calls.append("db")
        await orig_db_close()

    monkeypatch.setattr(client._warmup, "cancel_all", _fail_warmup_cancel)
    monkeypatch.setattr(client._api, "close", _tracked_api_close)
    monkeypatch.setattr(client._db, "close", _tracked_db_close)

    with pytest.raises(RuntimeError, match="api close boom"):
        await client.close(logout=False)
    assert calls == ["warmup", "api:False", "db"]


@pytest.mark.spec("SCN-CLIENT-025-1")
@pytest.mark.asyncio
async def test_domain_discovery_and_warmup_scrub_known_sids_everywhere(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CLIENT-025-1 (DA-030): Domain discovery, WarmupStatusEntry, and transport scrub known_sids."""
    from unittest.mock import AsyncMock

    from arodonata.adapters.checkpoint.transport import _parse_cp_json_response
    from arodonata.core.models.domains import DomainSyncState, WarmupStatusEntry
    from arodonata.core.services._domain_discovery import discover_mds_domains

    bare_sid = "custom_bare_sid_token_8899"

    # 1. _parse_cp_json_response scrubs bare known_sids
    parsed = _parse_cp_json_response(
        500,
        f'{{"code": "generic_err", "message": "failed for {bare_sid}"}}'.encode(),
        known_sids=[bare_sid],
    )
    assert bare_sid not in (parsed.error_message or "")

    # 2. WarmupStatusEntry model_post_init scrubs error & failed_domains
    ws_entry = WarmupStatusEntry(
        mgmt_name="mds1",
        status="failed",
        error=f"boom sid={bare_sid}",
        failed_domains={"mds1:DomA": f"err x-chkp-sid={bare_sid}"},
    )
    assert bare_sid not in (ws_entry.error or "")
    assert bare_sid not in ws_entry.failed_domains["mds1:DomA"]

    # 3. discover_mds_domains & CacheWarmupCoordinator scrub known_sids before storing status
    async def _fail_exec(_cmd: str, _payload: dict[str, Any]) -> ApiCallResult:
        raise RuntimeError(f"socket dropped with {bare_sid}")

    disc = await discover_mds_domains(
        "mds1",
        _fail_exec,
        existing_domains=[],
        known_sids=[bare_sid],
    )
    assert bare_sid not in (disc.res.error_message or "")

    monkeypatch.setenv("ARODONATA_LAB", "1")
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'warmup_redact.db'}",
    )
    async with ArodonataClient(settings) as client:
        await client.cache.upsert_sync_state(
            DomainSyncState(mgmt_name="mds1", domain_name="DomA", scope="objects", item_type="*", status="ok")
        )
        monkeypatch.setattr(client, "list_known_sids", AsyncMock(return_value=[bare_sid]))

        async def _boom_refresh(**_kw: Any) -> RefreshOutcome:
            raise RuntimeError(f"warmup failed token={bare_sid}")

        t = client._warmup.start_object_cache_warmup(
            mgmt_name="mds1",
            domains=["DomA"],
            refresh_objects_fn=_boom_refresh,
            refresh_services_fn=_boom_refresh,
        )
        await t
        st = client.get_warmup_status("mds1")
        assert len(st) == 1
        assert bare_sid not in (st[0].error or "")
        assert all(bare_sid not in v for v in st[0].failed_domains.values())


@pytest.mark.spec("SCN-CLIENT-025-2")
def test_canonical_port_inventories_and_readme_extras_alignment() -> None:
    """SCN-CLIENT-025-2 (DA-041, DA-044, DA-045): Canonical port inventories and README extras stay in sync."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    for rel in (
        "src/arodonata/core/ports/__init__.py",
        "openspec/specs/client-and-facade/spec.md",
        "openspec/config.yaml",
        "AGENTS.md",
    ):
        txt = (root / rel).read_text(encoding="utf-8")
        assert "GatewayTransportPort" in txt, rel
        assert "SshHostKeyVerifier" in txt, rel

    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "14 OpenSpec" in readme
    assert "crypto" in readme and "SSH" in readme

    getting_started = (root / "docs/getting-started/index.md").read_text(encoding="utf-8")
    assert "`crypto`" in getting_started and "`ssh`" in getting_started


@pytest.mark.spec("SCN-SESS-028-4")
async def test_rate_limit_pre_send_rollback_and_post_send_confirmed_dirty_via_amgmt_and_facade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-SESS-028-4 / DA-022: RateLimitTimeoutError rolls back dirty tracking + checkpoint; post-send errors stay confirmed-dirty; the nested facade path matches."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.core.context import WriteSession, write_session_context
    from arodonata.core.errors import RateLimitTimeoutError, TransportError

    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["10.0.0.1"],
        api_key="secret",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'presend_rollback.db'}",
    )
    monkeypatch.setenv("ARODONATA_LAB", "1")
    client = AMgmtClient(settings)
    await client._db.initialize()
    try:
        # 1. RateLimitTimeoutError is always pre-send -> dirty rollback + checkpoint restore
        ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-rl-1", server_ip="10.0.0.1")
        ws.record_checkpoint_publish()

        async def _rate_limited(_host: str, _command: str, _payload: Any = None, **_kw: Any) -> ApiCallResult:
            raise RateLimitTimeoutError("rate limited")

        monkeypatch.setattr(client.transport, "execute", _rate_limited)
        with write_session_context(ws):
            with pytest.raises(RateLimitTimeoutError):
                await client.api_call("mds1", "add-host", {"name": "h-rl"}, domain="Corp", sid="sid-rl-1")
        assert ws.has_uncommitted_writes is False
        assert ws.last_checkpoint == "published"
        assert ws._confirmed_dirty is False

        # 2. Post-send TransportError -> confirmed dirty, no rollback
        ws2 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-rl-2", server_ip="10.0.0.1")
        ws2.record_checkpoint_publish()

        async def _post_send_fail(_host: str, _command: str, _payload: Any = None, **_kw: Any) -> ApiCallResult:
            raise TransportError("connection reset mid-read", phase="read", request_sent=True)

        monkeypatch.setattr(client.transport, "execute", _post_send_fail)
        with write_session_context(ws2):
            with pytest.raises(TransportError):
                await client.api_call("mds1", "add-host", {"name": "h-ps"}, domain="Corp", sid="sid-rl-2")
        assert ws2.has_uncommitted_writes is True
        assert ws2.last_checkpoint is None
        assert ws2._confirmed_dirty is True

        # 3. Nested facade path: ArodonataClient(api=AMgmtClient) rolls back identically
        facade = ArodonataClient(settings, api=client)
        ws3 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-rl-3", server_ip="10.0.0.1")
        ws3.record_checkpoint_discard()
        monkeypatch.setattr(client.transport, "execute", _rate_limited)
        with write_session_context(ws3):
            with pytest.raises(RateLimitTimeoutError):
                await facade.api_call("mds1", "add-host", {"name": "h-nested"}, domain="Corp", sid="sid-rl-3")
        assert ws3.has_uncommitted_writes is False
        assert ws3.last_checkpoint == "discarded"
    finally:
        await client._db.close()
