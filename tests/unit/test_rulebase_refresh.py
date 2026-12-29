"""Unit tests for `RulebaseRefreshService` (`arodonata.rulebase.refresh`)."""

from __future__ import annotations

from collections.abc import Awaitable
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo
from arodonata.core.models.rulebase import AccessRuleEntry, DomainRulebaseSnapshot
from arodonata.core.services import DomainService, DomainSyncCoordinator
from arodonata.rulebase.refresh import RulebaseRefreshService


class RulebaseRefreshFakeApi:
    """In-memory `ApiPort` double for `RulebaseRefreshService` tests."""

    def __init__(self) -> None:
        self.session_locks = 0
        self.session_changes = 0
        self.published_uid = "sess-rb-100"
        self.published_iso = "2026-10-24T06:00:00Z"
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.query_calls: list[tuple[str, dict[str, Any]]] = []
        self.include_branch_package = False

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
        self.calls.append((command, req))

        if command == "show-last-published-session":
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )

        if command == "show-session":
            return ApiCallResult(
                success=True,
                data={
                    "locks": self.session_locks,
                    "changes": self.session_changes,
                    "number-of-published-changes": self.session_changes,
                },
            )

        if command == "show-nat-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "package": req.get("package"),
                    "total": 1,
                    "to": 1,
                    "objects-dictionary": [
                        {"uid": "h-int", "name": "internal-web"},
                        {"uid": "h-pub", "name": "public-vip"},
                    ],
                    "rulebase": [
                        {
                            "uid": "nat-sec-1",
                            "name": "Manual NAT",
                            "type": "nat-section",
                            "from": 1,
                            "to": 1,
                            "rulebase": [
                                {
                                    "uid": "nat-r1",
                                    "name": "Publish Web",
                                    "type": "nat-rule",
                                    "rule-number": 1,
                                    "enabled": True,
                                    "method": "static",
                                    "original-source": "Any",
                                    "original-destination": "h-pub",
                                    "translated-destination": "h-int",
                                }
                            ],
                        }
                    ],
                },
            )

        if command == "show-access-rulebase":
            target_uid = req.get("uid") or req.get("name")
            pkg_ctx = req.get("package")

            if target_uid == "layer-global-acc":
                # Global layer containing a top-level rule and a domain place-holder!
                # When queried with `package` context, Check Point resolves `domain-layer`.
                ph_rule: dict[str, Any] = {
                    "uid": "r-global-ph",
                    "name": "Placeholder for domain rules",
                    "type": "place-holder",
                    "rule-number": 2,
                }
                obj_dict: list[dict[str, Any]] = []
                if pkg_ctx:
                    dom_uid = "layer-branch-net" if pkg_ctx in ("Branch_Pkg", "pkg-branch") else "layer-corp-net"
                    dom_name = "Branch Network" if dom_uid == "layer-branch-net" else "Corp Network"
                    ph_rule["domain-layer"] = dom_uid
                    obj_dict.append({"uid": dom_uid, "name": dom_name, "type": "access-layer"})
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-global-acc",
                        "name": "Global Access",
                        "total": 2,
                        "to": 2,
                        "objects-dictionary": obj_dict,
                        "rulebase": [
                            {
                                "uid": "r-global-1",
                                "name": "Global DNS Allow",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": "Accept",
                            },
                            ph_rule,
                        ],
                    },
                )

            if target_uid == "layer-corp-net":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-corp-net",
                        "name": "Corp Network",
                        "total": 2,
                        "to": 2,
                        "objects-dictionary": [
                            {"uid": "layer-inline-web", "name": "Web Inline Layer", "type": "access-layer"},
                        ],
                        "rulebase": [
                            {
                                "uid": "sec-corp-1",
                                "name": "Core Rules",
                                "type": "access-section",
                                "from": 1,
                                "to": 2,
                                "rulebase": [
                                    {
                                        "uid": "r-corp-1",
                                        "name": "Allow SSH",
                                        "type": "access-rule",
                                        "rule-number": 1,
                                        "action": "Accept",
                                    },
                                    {
                                        "uid": "r-corp-2",
                                        "name": "Web Inspection",
                                        "type": "access-rule",
                                        "rule-number": 2,
                                        "action": "Apply Layer",
                                        "inline-layer": "layer-inline-web",
                                    },
                                ],
                            }
                        ],
                    },
                )

            if target_uid == "layer-inline-web":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-inline-web",
                        "name": "Web Inline Layer",
                        "total": 1,
                        "to": 1,
                        "rulebase": [
                            {
                                "uid": "r-inline-1",
                                "name": "Allow HTTPS",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": "Accept",
                            }
                        ],
                    },
                )

            if target_uid == "layer-branch-net":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-branch-net",
                        "name": "Branch Network",
                        "total": 1,
                        "to": 1,
                        "objects-dictionary": [
                            {"uid": "layer-branch-inline", "name": "Branch Inline", "type": "access-layer"},
                        ],
                        "rulebase": [
                            {
                                "uid": "sec-branch-1",
                                "name": "Branch Access",
                                "type": "access-section",
                                "from": 1,
                                "to": 1,
                                "rulebase": [
                                    {
                                        "uid": "r-branch-1",
                                        "name": "Branch Inline Jump",
                                        "type": "access-rule",
                                        "rule-number": 1,
                                        "action": "Apply Layer",
                                        "inline-layer": "layer-branch-inline",
                                    }
                                ],
                            }
                        ],
                    },
                )

            if target_uid == "layer-branch-inline":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "layer-branch-inline",
                        "name": "Branch Inline",
                        "total": 1,
                        "to": 1,
                        "rulebase": [
                            {
                                "uid": "r-branch-inline-1",
                                "name": "Allow Branch DNS",
                                "type": "access-rule",
                                "rule-number": 1,
                                "action": "Accept",
                            }
                        ],
                    },
                )

        if command == "show-https-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "layer-https-1",
                    "name": "Corp HTTPS",
                    "total": 1,
                    "to": 1,
                    "rulebase": [
                        {
                            "uid": "hr-1",
                            "name": "Inspect Outbound",
                            "type": "https-rule",
                            "rule-number": 1,
                            "action": "Inspect",
                        }
                    ],
                },
            )

        if command == "show-threat-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "layer-threat-1",
                    "name": "Corp Threat",
                    "total": 1,
                    "to": 1,
                    "rulebase": [
                        {
                            "uid": "tr-1",
                            "name": "Optimized Profile",
                            "type": "threat-rule",
                            "rule-number": 1,
                            "action": "Optimized",
                        }
                    ],
                },
            )

        if command in ("show-access-layers", "show-https-layers", "show-threat-layers"):
            return ApiCallResult(success=True, data={"objects": []})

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
        self.query_calls.append((command, dict(payload or {})))
        if command == "show-packages":
            pkgs: list[dict[str, Any]] = [
                {
                    "uid": "pkg-corp",
                    "name": "Corp_Standard",
                    "nat-policy": True,
                    "access-layers": [
                        {
                            "uid": "layer-global-acc",
                            "name": "Global Access",
                            "position": 1,
                            "domain": {"name": "Global", "domain-type": "global domain"},
                        },
                        {
                            "uid": "layer-corp-net",
                            "name": "Corp Network",
                            "position": 2,
                        },
                    ],
                    "https-layers": [
                        {"uid": "layer-https-1", "name": "Corp HTTPS", "position": 1},
                    ],
                    "threat-layers": [
                        {"uid": "layer-threat-1", "name": "Corp Threat", "position": 1},
                    ],
                }
            ]
            if self.include_branch_package:
                pkgs.append(
                    {
                        "uid": "pkg-branch",
                        "name": "Branch_Pkg",
                        "nat-policy": True,
                        "access-layers": [
                            {
                                "uid": "layer-global-acc",
                                "name": "Global Access",
                                "position": 1,
                                "domain": {"name": "Global", "domain-type": "global domain"},
                            },
                            {
                                "uid": "layer-branch-net",
                                "name": "Branch Network",
                                "position": 2,
                            },
                        ],
                        "https-layers": [
                            {"uid": "layer-https-1", "name": "Corp HTTPS", "position": 1},
                        ],
                        "threat-layers": [
                            {"uid": "layer-threat-1", "name": "Corp Threat", "position": 1},
                        ],
                    }
                )
            return ApiQueryResult(
                success=True,
                objects=pkgs,
                total=len(pkgs),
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
        return "sid", "10.0.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        async def _done() -> bool:
            return True

        return _done()

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.asyncio
async def test_rulebase_refresh_refuses_dirty_session_and_preserves_existing_snapshot() -> None:
    """When the shared session has unpublished changes/locks, `refresh_rulebases` refuses with a dirty session error, preserves the cached snapshot, and marks `domain_sync_state.status = 'failed'`."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = RulebaseRefreshFakeApi()
    api.session_locks = 2
    api.session_changes = 1

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    # Pre-seed an existing cached rulebase snapshot
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="l-existing",
                    layer_name="Existing",
                    uid="r-existing-1",
                    name="Existing Rule",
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
    refresh_svc = RulebaseRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    outcome = await refresh_svc.refresh_rulebases(mgmt_name="mds1", mode="force")
    assert "mds1:Corp" in outcome.failed_domains
    assert "dirty" in outcome.failed_domains["mds1:Corp"].lower()

    # Existing cached rulebase snapshot is preserved untouched
    snap = await cache.get_domain_rulebase("mds1", "Corp")
    assert [r.uid for r in snap.access_rules] == ["r-existing-1"]

    # domain_sync_state marked status="failed" with last_error
    st = await cache.get_sync_state("mds1", "Corp", "rulebase", "*")
    assert st is not None
    assert st.status == "failed"
    assert st.last_error is not None and "dirty" in st.last_error.lower()

    await db.close()


@pytest.mark.spec("SCN-RULE-001-2")
@pytest.mark.asyncio
async def test_rulebase_refresh_traverses_packages_nat_inline_layers_and_global_placeholders() -> None:
    """`refresh_rulebases` traverses `show-packages`, NAT rulebases, ordered layers, inline layers, and Global `place-holder` in `package` context, replacing the snapshot atomically."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = RulebaseRefreshFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    refresh_svc = RulebaseRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    events = [ev async for ev in refresh_svc.stream_refresh_rulebases(mgmt_name="mds1", mode="smart")]
    assert any(ev.event_type == "domain_sync_completed" for ev in events)

    snap = await cache.get_domain_rulebase("mds1", "Corp")
    # 5 access rules (2 in global, 2 in corp-net, 1 in inline-web) + 1 NAT + 1 HTTPS + 1 Threat
    assert len(snap.access_rules) == 5
    assert len(snap.nat_rules) == 1
    assert len(snap.https_rules) == 1
    assert len(snap.threat_rules) == 1

    # Verify Global placeholder rule resolved placeholder_domain_layer_uid == "layer-corp-net"
    ph_rules = [r for r in snap.access_rules if r.uid == "r-global-ph"]
    assert len(ph_rules) == 1
    assert ph_rules[0].placeholder_domain_layer_uid == "layer-corp-net"

    # Verify inline layer has parent_layer_uid and parent_rule_uid recorded
    layers_by_uid = {l_entry.uid: l_entry for l_entry in snap.layers}
    assert "layer-inline-web" in layers_by_uid
    assert layers_by_uid["layer-inline-web"].parent_layer_uid == "layer-corp-net"
    assert layers_by_uid["layer-inline-web"].parent_rule_uid == "r-corp-2"

    # Verify domain_sync_state updated with session UID
    st = await cache.get_sync_state("mds1", "Corp", "rulebase", "*")
    assert st is not None
    assert st.status == "ok"
    assert st.last_session_uid == "sess-rb-100"
    assert st.object_count == 8

    await db.close()


@pytest.mark.spec("SCN-RULE-001-2")
@pytest.mark.asyncio
async def test_rulebase_refresh_atomic_transaction_rollback_on_sync_state_failure() -> None:
    """Adversarial test for W19:
    - If updating arodonata_domain_sync_state inside replace_domain_rulebase fails, the entire transaction
      rolls back so the previous cached rulebase snapshot remains intact!
    """
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = RulebaseRefreshFakeApi()

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
    domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    domain_service.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )

    # Seed baseline rulebase snapshot
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="l-base",
                    layer_name="Baseline",
                    uid="r-base-1",
                    name="Baseline Rule",
                )
            ],
        )
    )

    # Inject a failure during _upsert_sync_states_in_session only when replace_domain_rulebase commits
    orig_upsert_states = cache._upsert_sync_states_in_session
    fail_once = [True]

    async def failing_upsert_states(session: Any, states: Any) -> None:
        if fail_once[0]:
            fail_once[0] = False
            raise RuntimeError("Simulated mid-transaction sync_state failure")
        await orig_upsert_states(session, states)

    cache._upsert_sync_states_in_session = failing_upsert_states  # type: ignore[method-assign]

    coordinator = DomainSyncCoordinator(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        domain_service=domain_service,
    )
    refresh_svc = RulebaseRefreshService(
        settings=settings,
        api=api,
        cache=cache,
        coordinator=coordinator,
    )

    outcome = await refresh_svc.refresh_rulebases(mgmt_name="mds1", mode="force")
    cache._upsert_sync_states_in_session = orig_upsert_states  # type: ignore[method-assign]

    assert "mds1:Corp" in outcome.failed_domains
    # Because snapshot replacement and sync_state update share a single transaction,
    # the baseline rule "r-base-1" was NOT wiped when sync_state upsert failed!
    snap_after = await cache.get_domain_rulebase("mds1", "Corp")
    assert [r.uid for r in snap_after.access_rules] == ["r-base-1"]

    await db.close()


@pytest.mark.spec("SCN-RULE-002-1", "SCN-RULE-002-2", "SCN-RULE-003-1")
@pytest.mark.asyncio
async def test_refresh_policy_packages_and_targeted_package_rulebase_slices() -> None:
    """`refresh_policy_packages` and `refresh_package_rulebase` honor `verify_session_clean`, skip unrelated rulebases/sibling packages, and never stamp `item_type='*'`."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = RulebaseRefreshFakeApi()
        api.include_branch_package = True

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        domain_service.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
        )
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        refresh_svc = RulebaseRefreshService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coordinator,
        )

        # 1. Cold refresh_policy_packages fetches ONLY show-packages
        pkg_out = await refresh_svc.refresh_policy_packages(mgmt_name="mds1", domains=["Corp"], mode="smart")
        assert pkg_out.refreshed_domains == ["mds1:Corp"]
        called_cmds = [cmd for cmd, _ in api.calls]
        assert "show-session" in called_cmds
        assert not any(
            cmd in called_cmds
            for cmd in (
                "show-access-rulebase",
                "show-nat-rulebase",
                "show-https-rulebase",
                "show-threat-rulebase",
                "show-access-layers",
                "show-https-layers",
                "show-threat-layers",
            )
        )
        assert [cmd for cmd, _ in api.query_calls] == ["show-packages"]
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None
        st_pkgs = await cache.get_sync_state("mds1", "Corp", "rulebase", "packages")
        assert st_pkgs is not None and st_pkgs.status == "ok" and st_pkgs.object_count == 2

        # 2. Targeted refresh_package_rulebase for Branch_Pkg (access) skips NAT, HTTPS, Threat, and Corp_Standard
        api.calls.clear()
        api.query_calls.clear()
        branch_out = await refresh_svc.refresh_package_rulebase(
            "mds1",
            "Corp",
            "Branch_Pkg",
            rulebase_type="access",
            mode="smart",
        )
        assert branch_out.refreshed_domains == ["mds1:Corp"]
        # Package catalog was already fresh -> zero extra show-packages calls; DA-012 slice
        # enrichment adds exactly one target-type `show-access-layers` metadata listing.
        assert [cmd for cmd, _ in api.query_calls] == ["show-access-layers"]
        rb_calls = [(cmd, req) for cmd, req in api.calls if cmd.endswith("-rulebase") or cmd.endswith("-layers")]
        assert all(cmd == "show-access-rulebase" for cmd, _ in rb_calls)
        fetched_layers = {req.get("uid") or req.get("name") for _, req in rb_calls}
        assert fetched_layers == {"layer-global-acc", "layer-branch-net", "layer-branch-inline"}
        assert "layer-corp-net" not in fetched_layers

        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None
        st_branch = await cache.get_sync_state("mds1", "Corp", "rulebase", "package:access:pkg-branch")
        assert st_branch is not None and st_branch.status == "ok" and st_branch.object_count == 4

        # 3. Dirty session on partial sync refuses and preserves cached rows
        api.session_locks = 1
        dirty_out = await refresh_svc.refresh_package_rulebase(
            "mds1",
            "Corp",
            "Branch_Pkg",
            rulebase_type="access",
            mode="force",
        )
        assert "mds1:Corp" in dirty_out.failed_domains
        snap = await cache.get_domain_rulebase("mds1", "Corp")
        assert len(snap.access_rules) == 4

        # 4. Full refresh_rulebases stamps item_type="*", which satisfies subsequent smart refresh_policy_packages without show-packages
        api.session_locks = 0
        await refresh_svc.refresh_rulebases(mgmt_name="mds1", domains=["Corp"], mode="force")
        api.calls.clear()
        api.query_calls.clear()
        skip_out = await refresh_svc.refresh_policy_packages(mgmt_name="mds1", domains=["Corp"], mode="smart")
        assert skip_out.skipped_domains == ["mds1:Corp"]
        assert api.query_calls == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-002-3")
@pytest.mark.asyncio
async def test_stream_refresh_policy_packages_full_fresh_fast_paths_surface_discovery_failures() -> None:
    """SCN-RULE-002-3 (DA-010): Both full-fresh fast paths bracket with `SyncStartedEvent` and surface recorded System Data discovery failures."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.core.events import (
        DomainSyncFailedEvent,
        DomainSyncSkippedEvent,
        SyncCompletedEvent,
        SyncStartedEvent,
    )
    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainSyncState

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = RulebaseRefreshFakeApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        domain_service.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1"),
                DomainInfo(
                    mgmt_name="mds1", uid="dom2", name="StaleDom", active_ip="10.1.0.2", active_mds_ip="10.0.0.1"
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
        refresh_svc = RulebaseRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)

        # Corp gets a fresh full rulebase snapshot; StaleDom stays cold (mixed fast path split).
        await refresh_svc.refresh_rulebases(mgmt_name="mds1", domains=["Corp"], mode="force")

        async def _seed_domains_state(status: str) -> None:
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=SYSTEM_DOMAIN_KEY,
                    scope="domains",
                    item_type="*",
                    synced_at=utc_now(),
                    status=status,
                    last_error="show-domains failed mds busy" if status == "failed" else None,
                )
            )

        await _seed_domains_state("failed")

        # Phase 1 (mixed branch): fresh Corp skipped + cold StaleDom refreshed; the System Data
        # failure is bracketed by an outer SyncStartedEvent and merged into failed_domains.
        events: list[Any] = []
        async for ev in refresh_svc.stream_refresh_policy_packages(mgmt_name="mds1", mode="smart"):
            events.append(ev)
        assert isinstance(events[0], SyncStartedEvent)
        assert sum(1 for e in events if isinstance(e, SyncStartedEvent)) == 1
        skip_corp = next(
            i for i, e in enumerate(events) if isinstance(e, DomainSyncSkippedEvent) and e.domain == "Corp"
        )
        fail_sys = next(i for i, e in enumerate(events) if isinstance(e, DomainSyncFailedEvent))
        assert events[fail_sys].domain == SYSTEM_DOMAIN_KEY
        assert skip_corp < fail_sys
        completed = [e for e in events if isinstance(e, SyncCompletedEvent)][-1]
        assert "mds1:System Data" in completed.details["failed_domains"]
        assert completed.details["failed_domains"]["mds1:System Data"] == "show-domains failed mds busy"
        assert "mds1:Corp" in completed.details["skipped_domains"]
        assert "mds1:StaleDom" in completed.details["refreshed_domains"]

        # Phase 2 (all-fresh branch): both domains fresh; failure still surfaces without any API query.
        await refresh_svc.refresh_rulebases(mgmt_name="mds1", domains=["StaleDom"], mode="force")
        await _seed_domains_state("failed")
        api.query_calls.clear()
        events2: list[Any] = []
        async for ev in refresh_svc.stream_refresh_policy_packages(mgmt_name="mds1", mode="smart"):
            events2.append(ev)
        assert isinstance(events2[0], SyncStartedEvent)
        assert [e.domain for e in events2 if isinstance(e, DomainSyncSkippedEvent)] == ["Corp", "StaleDom"]
        assert [e.domain for e in events2 if isinstance(e, DomainSyncFailedEvent)] == [SYSTEM_DOMAIN_KEY]
        completed2 = [e for e in events2 if isinstance(e, SyncCompletedEvent)][-1]
        assert "mds1:System Data" in completed2.details["failed_domains"]
        assert api.query_calls == []

        # Phase 3: healthy System Data state keeps both fast paths free of spurious failures.
        await _seed_domains_state("ok")
        events3: list[Any] = []
        async for ev in refresh_svc.stream_refresh_policy_packages(mgmt_name="mds1", mode="smart"):
            events3.append(ev)
        assert not any(isinstance(e, DomainSyncFailedEvent) for e in events3)
        completed3 = [e for e in events3 if isinstance(e, SyncCompletedEvent)][-1]
        assert completed3.details["failed_domains"] == {}
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_collect_snapshot_degrades_gracefully_when_show_packages_fails_while_package_refresh_fails_strict() -> (
    None
):
    """`refresh_policy_packages` fails strictly when `show-packages` errors, whereas full `refresh_rulebases` falls back to standalone layers."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = RulebaseRefreshFakeApi()
        orig_call = api.api_call
        orig_query = api.api_query

        async def _no_pkgs_query(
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
                return ApiQueryResult(success=False, error_message="Permissions denied for show-packages")
            if command == "show-access-layers":
                return ApiQueryResult(
                    success=True,
                    objects=[{"uid": "layer-corp-net", "name": "Corp Network", "type": "access-layer"}],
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

        async def _no_pkgs_call(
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
                return ApiCallResult(
                    success=False,
                    status_code=403,
                    error_code="err_permissions",
                    error_message="Permissions denied for show-packages",
                )
            if command == "show-access-layers":
                return ApiCallResult(
                    success=True,
                    data={"access-layers": [{"uid": "layer-corp-net", "name": "Corp Network"}]},
                )
            return await orig_call(
                mgmt_name,
                command,
                payload,
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=wait_for_task,
                timeout=timeout,
            )

        api.api_query = _no_pkgs_query  # type: ignore[method-assign]
        api.api_call = _no_pkgs_call  # type: ignore[method-assign]

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        domain_service.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
        )
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        refresh_svc = RulebaseRefreshService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coordinator,
        )

        # 1. `refresh_policy_packages` surfaces the error in `failed_domains` (`strict=True`)
        pkg_fail = await refresh_svc.refresh_policy_packages(mgmt_name="mds1", domains=["Corp"], mode="force")
        assert "mds1:Corp" in pkg_fail.failed_domains

        # 2. Full `refresh_rulebases` degrades gracefully to standalone `show-access-layers` (`strict=False`)
        full_ok = await refresh_svc.refresh_rulebases(mgmt_name="mds1", domains=["Corp"], mode="force")
        assert full_ok.refreshed_domains == ["mds1:Corp"]
        assert not full_ok.failed_domains
        snap = await cache.get_domain_rulebase("mds1", "Corp")
        assert any(l_entry.uid == "layer-corp-net" for l_entry in snap.layers)
        assert len(snap.access_rules) >= 1
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-003-3")
@pytest.mark.asyncio
async def test_package_rulebase_refresh_honors_cache_ttl_after_invalidation_is_satisfied() -> None:
    """A persistent domain invalidation must not zero `cache_ttl` once the package slice synced after it."""
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = RulebaseRefreshFakeApi()
        api.include_branch_package = True

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        domain_service.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="dom1", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
        )
        coordinator = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=domain_service
        )
        refresh_svc = RulebaseRefreshService(settings=settings, api=api, cache=cache, coordinator=coordinator)

        coordinator.invalidate_domain("mds1", "Corp")
        first = await refresh_svc.refresh_package_rulebase(
            "mds1", "Corp", "Branch_Pkg", rulebase_type="access", mode="smart"
        )
        assert first.refreshed_domains == ["mds1:Corp"]

        api.calls.clear()
        api.query_calls.clear()
        second = await refresh_svc.refresh_package_rulebase(
            "mds1", "Corp", "Branch_Pkg", rulebase_type="access", mode="smart"
        )
        assert not second.failed_domains
        assert not any(cmd.endswith("-rulebase") or cmd.endswith("-layers") for cmd, _ in api.calls)
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-009-1")
@pytest.mark.asyncio
async def test_collector_fails_closed_on_paging_inconsistent_and_non_rbac_errors() -> None:
    """SCN-RULE-009-1 (DA-005): Do not commit 50-item fallback caches on `paging_inconsistent` or HTTP 500 errors."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.rulebase.collector import collect_domain_rulebase_snapshot

    class _FailFallbackApi:
        def __init__(self, *, mode: str) -> None:
            self.mode = mode
            self.api_calls: list[str] = []

        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            _ = (mgmt_name, kwargs)
            if self.mode == "paging_inconsistent" and command == "show-packages":
                return ApiQueryResult(success=False, code="paging_inconsistent", error_message="Total drifted")
            if self.mode == "empty_ok" and command == "show-packages":
                return ApiQueryResult(success=True, objects=[], total=0)
            if self.mode == "http500":
                return ApiQueryResult(success=False, code="internal_server_error", error_message="HTTP 500")
            return ApiQueryResult(success=True, objects=[], total=0)

        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kwargs: Any) -> ApiCallResult:
            _ = (mgmt_name, payload, kwargs)
            self.api_calls.append(command)
            return ApiCallResult(success=True, status_code=200, data={"packages": [{"uid": "p1", "name": "Std"}]})

    # 1. paging_inconsistent raises immediately without calling unpaginated api_call
    api_pi = _FailFallbackApi(mode="paging_inconsistent")
    with pytest.raises(RuntimeError, match="paging_inconsistent"):
        await collect_domain_rulebase_snapshot(api_pi, "mds1", "Corp")  # type: ignore[arg-type]
    assert api_pi.api_calls == []

    # 2. HTTP 500 / unexpected API errors raise rather than silently committing empty snapshot
    api_500 = _FailFallbackApi(mode="http500")
    with pytest.raises(RuntimeError, match="HTTP 500"):
        await collect_domain_rulebase_snapshot(api_500, "mds1", "Corp")  # type: ignore[arg-type]
    assert api_500.api_calls == []

    # 3. Legitimately empty objects=[] does NOT fall back to api_call
    api_empty = _FailFallbackApi(mode="empty_ok")
    snap_empty = await collect_domain_rulebase_snapshot(api_empty, "mds1", "Corp")  # type: ignore[arg-type]
    assert snap_empty.package_layers == []
    assert api_empty.api_calls == []


@pytest.mark.spec("SCN-RULE-012-1")
def test_rulebase_uid_strict_layer_lookup_and_explicit_global_metadata() -> None:
    """SCN-RULE-012-1: Exact UID precedes name in _find_layer_dict_in_package_raw and explicit global/domain overrides prefix."""
    from arodonata.rulebase.collector import _find_layer_dict_in_package_raw, _is_global_layer

    pkg_raw = {
        "uid": "pkg-1",
        "name": "Standard",
        "access-layers": [
            {"uid": "uid-dup-first", "name": "SharedNet", "is-global": True},
            {"uid": "uid-local-second", "name": "SharedNet", "is-global": False},
        ],
    }
    found = _find_layer_dict_in_package_raw(pkg_raw, "access", "uid-local-second", "SharedNet")
    assert found["uid"] == "uid-local-second"
    assert found["is-global"] is False

    # Non-matching non-empty UID must not fall back to another item sharing the same name
    not_found = _find_layer_dict_in_package_raw(pkg_raw, "access", "uid-unknown", "SharedNet")
    assert not_found == {"uid": "uid-unknown", "name": "SharedNet"}

    # Name fallback still works when package entry omits uid
    no_uid_pkg = {"access-layers": [{"name": "LegacyLayer", "domain": {"name": "Corp"}}]}
    legacy = _find_layer_dict_in_package_raw(no_uid_pkg, "access", "uid-1", "LegacyLayer")
    assert legacy["name"] == "LegacyLayer"

    # Explicit is-global / domain metadata takes precedence over "Global*" name prefix
    assert _is_global_layer({"name": "Global-Corp-Network", "is-global": False}, "Corp") is False
    assert _is_global_layer({"name": "Global-Corp-Network", "is_global": False}, "Corp") is False
    assert (
        _is_global_layer(
            {"name": "Global-Corp-Network", "domain": {"name": "Corp", "domain-type": "domain"}},
            "Corp",
        )
        is False
    )
    assert _is_global_layer({"name": "Local-Layer", "is-global": True}, "Corp") is True
    assert _is_global_layer({"name": "Global Layer"}, "Corp") is True
    assert _is_global_layer({"name": "AnyName"}, "Global") is True


@pytest.mark.spec("SCN-RULE-013-3")
@pytest.mark.asyncio
async def test_refresh_package_rulebase_missing_package_fails_closed_without_status_ok_row() -> None:
    """SCN-RULE-013-3: Nonexistent package refresh returns failed outcome and never stamps status='ok' raw-input row."""
    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    api = RulebaseRefreshFakeApi()
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
    )
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)
    svc = RulebaseRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)

    try:
        outcome = await svc.refresh_package_rulebase(
            "mds1",
            "Corp",
            "Typo_Nonexistent_Pkg",
            rulebase_type="access",
            mode="smart",
        )
        assert outcome.refreshed_domains == []
        assert "mds1:Corp" in outcome.failed_domains
        assert "Typo_Nonexistent_Pkg" in outcome.failed_domains["mds1:Corp"]

        # Verify NO status='ok' row keyed by raw user input exists in arodonata_domain_sync_state
        raw_state = await cache.get_sync_state("mds1", "Corp", "rulebase", "package:access:Typo_Nonexistent_Pkg")
        assert raw_state is None
        all_states = await cache.list_sync_states("mds1", "Corp", scope="rulebase")
        assert all("Typo_Nonexistent_Pkg" not in st.item_type for st in all_states)
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-016-1")
@pytest.mark.asyncio
async def test_collector_and_refresh_record_rbac_partial_last_error_notice() -> None:
    """SCN-RULE-016-1: RBAC-denied rulebase listing commands record `rbac_partial:` in DomainSyncState.last_error with status='ok'."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    class _RbacPartialApi:
        async def api_call(self, _m: str, cmd: str, _p: Any = None, **_kw: Any) -> ApiCallResult:
            if cmd == "show-last-published-session":
                return ApiCallResult(success=True, data={"uid": "sess-rbac", "publish-time": {"posix": 1700000000000}})
            if cmd == "show-session":
                return ApiCallResult(success=True, data={"locks": 0, "changes": 0})
            return ApiCallResult(success=True, data={})

        async def api_query(self, _m: str, cmd: str, **_kw: Any) -> ApiQueryResult:
            if cmd == "show-https-layers":
                return ApiQueryResult(
                    success=False,
                    code="err_permission_denied",
                    error_message="Permission denied for show-https-layers",
                )
            return ApiQueryResult(success=True, objects=[], total=0)

    api = _RbacPartialApi()
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1")])
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)  # type: ignore[arg-type]
    svc = RulebaseRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)  # type: ignore[arg-type]

    try:
        outcome = await svc.refresh_rulebases(mgmt_name="mds1", domains=["Corp"], mode="force")
        assert outcome.refreshed_domains == ["mds1:Corp"]
        st = await cache.get_sync_state("mds1", "Corp", "rulebase", "*")
        assert st is not None
        assert st.status == "ok"
        assert st.last_error == "rbac_partial: show-https-layers"
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-019-2")
def test_collector_helpers_normalize_nat_policy_positions_and_global_metadata() -> None:
    """SCN-RULE-019-2: _has_nat_policy, _parse_layer_position, and _is_global_layer handle string/dict/bool edge cases."""
    from arodonata.core.models.common import utc_now
    from arodonata.rulebase._helpers import _parse_layer_position
    from arodonata.rulebase.collector import (
        _extract_package_layers_and_seeds,
        _has_nat_policy,
        _is_global_layer,
    )

    assert _has_nat_policy({}) is False
    assert _has_nat_policy({"nat-policy": False}) is False
    assert _has_nat_policy({"nat-policy": "false"}) is False
    assert _has_nat_policy({"nat-policy": "0"}) is False
    assert _has_nat_policy({"nat-policy": {"enabled": False}}) is False
    assert _has_nat_policy({"nat_policy": {"is-enabled": "false"}}) is False
    assert _has_nat_policy({"nat-policy": "true"}) is True
    assert _has_nat_policy({"nat-policy": {"enabled": True}}) is True
    assert _has_nat_policy({"nat-policy": True}) is True

    assert _parse_layer_position(True, 3) == 3
    assert _parse_layer_position("not-a-number", 4) == 4
    assert _parse_layer_position("0", 2) == 2
    assert _parse_layer_position("-5", 2) == 2
    assert _parse_layer_position("7", 2) == 7

    assert _is_global_layer({"name": "GlobalNet", "is-global": "false"}, "Corp") is False
    assert _is_global_layer({"name": "LocalNet", "is-global": "true"}, "Corp") is True
    assert _is_global_layer({"name": "GlobalNet", "domain": "Corp"}, "Corp") is False
    assert _is_global_layer({"name": "Net", "domain": "Global"}, "Corp") is True

    pkg_layers, nat_pkgs, _, _ = _extract_package_layers_and_seeds(
        "mds1",
        "Corp",
        [
            {
                "uid": "pkg-1",
                "name": "Pkg1",
                "nat-policy": "false",
                "access-layers": [
                    {"uid": "l-badpos", "name": "L1", "position": "bad"},
                    {"uid": "l-boolpos", "name": "L2", "position": True},
                ],
            }
        ],
        now=utc_now(),
    )
    assert nat_pkgs == []
    assert [(pl.layer_uid, pl.position) for pl in pkg_layers] == [("l-badpos", 1), ("l-boolpos", 2)]


@pytest.mark.spec("SCN-RULE-012-3")
@pytest.mark.asyncio
async def test_collect_domain_rulebase_snapshot_enriches_package_stubs_and_prevents_self_parenting() -> None:
    """SCN-RULE-012-3 (DA-007): Enrich compact show-packages stubs from show-*-layers and guard self-parenting."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.rulebase.collector import collect_domain_rulebase_snapshot
    from arodonata.rulebase.numbering import number_layer_rulebase

    class _StubbedPackageApi:
        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            _ = (mgmt_name, kwargs)
            if command == "show-packages":
                # Compact embedded layer stubs omitting domain, is-global, shared, implicit-cleanup-action (EA-052)
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "pkg-std",
                            "name": "Standard",
                            "nat-policy": False,
                            "access-layers": [
                                {"uid": "uid-global-net", "name": "Network", "type": "access-layer", "position": 1},
                                {"uid": "uid-local-net", "name": "Network", "type": "access-layer", "position": 2},
                            ],
                            "https-layers": [
                                {
                                    "uid": "uid-global-https",
                                    "name": "HTTPS_Default",
                                    "type": "https-layer",
                                    "position": 1,
                                },
                            ],
                        }
                    ],
                    total=1,
                )
            if command == "show-access-layers":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "uid-global-net",
                            "name": "Network",
                            "domain": {"name": "Global", "domain-type": "global domain"},
                            "shared": True,
                            "implicit-cleanup-action": "drop",
                        },
                        {
                            "uid": "uid-local-net",
                            "name": "Network",
                            "domain": {"name": "Corp", "domain-type": "domain"},
                            "shared": False,
                            "implicit-cleanup-action": "accept",
                        },
                    ],
                    total=2,
                )
            if command == "show-https-layers":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "uid-global-https",
                            "name": "HTTPS_Default",
                            "domain": {"name": "Global", "domain-type": "global domain"},
                            "shared": True,
                        }
                    ],
                    total=1,
                )
            if command == "show-threat-layers":
                return ApiQueryResult(success=True, objects=[], total=0)
            return ApiQueryResult(success=True, objects=[], total=0)

        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kwargs: Any) -> ApiCallResult:
            _ = (mgmt_name, kwargs)
            p = payload or {}
            uid = p.get("uid") or p.get("name")
            if command == "show-access-rulebase" and uid == "uid-global-net":
                # Global layer has a placeholder omitting domain-layer so fallback pkg_domain_layers runs
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-global-net",
                        "name": "Network",
                        "from": 1,
                        "to": 2,
                        "total": 2,
                        "rulebase": [
                            {"uid": "g-r1", "name": "Global_Pre", "type": "access-rule", "rule-number": 1},
                            {"uid": "g-ph", "name": "Domain_Placeholder", "type": "place-holder", "rule-number": 2},
                        ],
                        "objects-dictionary": [],
                    },
                )
            if command == "show-access-rulebase" and uid == "uid-local-net":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-local-net",
                        "name": "Network",
                        "from": 1,
                        "to": 1,
                        "total": 1,
                        "rulebase": [
                            {"uid": "l-r1", "name": "Local_Allow", "type": "access-rule", "rule-number": 1},
                        ],
                        "objects-dictionary": [],
                    },
                )
            if command == "show-https-rulebase" and uid == "uid-global-https":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-global-https",
                        "name": "HTTPS_Default",
                        "from": 1,
                        "to": 1,
                        "total": 1,
                        "rulebase": [
                            {"uid": "h-r1", "name": "HTTPS_Inspect", "type": "https-rule", "rule-number": 1},
                        ],
                        "objects-dictionary": [],
                    },
                )
            return ApiCallResult(success=True, status_code=200, data={"rulebase": [], "total": 0})

    from arodonata.testing.contract import ContractCheckingApiPort

    snap = await collect_domain_rulebase_snapshot(
        ContractCheckingApiPort(_StubbedPackageApi()),  # type: ignore[arg-type]
        "mds1",
        "Corp",
    )
    layers_by_uid = {l_entry.uid: l_entry for l_entry in snap.layers}

    global_net = layers_by_uid["uid-global-net"]
    local_net = layers_by_uid["uid-local-net"]
    global_https = layers_by_uid["uid-global-https"]

    # Rich show-*-layers metadata preserved on package-attached layers
    assert global_net.is_global is True
    assert global_net.shared is True
    assert global_net.implicit_cleanup_action == "drop"
    assert global_net.parent_layer_uid != "uid-global-net"

    assert local_net.is_global is False
    assert local_net.implicit_cleanup_action == "accept"
    assert local_net.parent_layer_uid == "uid-global-net"

    assert global_https.is_global is True
    assert global_https.shared is True

    # Placeholder points to Local Network (not self) and standalone number_layer_rulebase expands it
    ph_rule = next(r for r in snap.access_rules if r.uid == "g-ph")
    assert ph_rule.placeholder_domain_layer_uid == "uid-local-net"

    numbered = number_layer_rulebase(snap, "uid-global-net", expand_placeholders=True)
    assert [(r.uid, r.rule_number) for r in numbered.flat_rules] == [
        ("g-r1", "1"),
        ("g-ph", "2"),
        ("l-r1", "2.1"),
    ]


@pytest.mark.spec("SCN-RULE-012-4")
@pytest.mark.asyncio
async def test_collect_package_rulebase_slice_enriches_compact_stubs_before_classification() -> None:
    """SCN-RULE-012-4 (DA-012): The slice path fetches `show-<type>-layers` once so `_is_global_layer()` and the placeholder fallback see explicit metadata."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.rulebase import PolicyPackageInfo, RulebasePackageLayerEntry
    from arodonata.rulebase.collector import collect_package_rulebase_slice
    from arodonata.rulebase.numbering import number_layer_rulebase

    def _link(layer_uid: str, layer_name: str, position: int) -> RulebasePackageLayerEntry:
        return RulebasePackageLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-std",
            package_name="Standard",
            rulebase_type="access",
            layer_uid=layer_uid,
            layer_name=layer_name,
            position=position,
            raw_data={"uid": layer_uid, "name": layer_name, "type": "access-layer", "position": position},
        )

    pkg_info = PolicyPackageInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="pkg-std",
        name="Standard",
        access_layers=[
            # EA-052 compact stubs: `Global_Internet` (Case 1) plus a hidden Global layer
            # named "Shared Net" (Case 2), followed by the domain-owned Network layer.
            _link("uid-gi", "Global_Internet", 1),
            _link("uid-sn", "Shared Net", 2),
            _link("uid-cn", "Network", 3),
        ],
    )

    class _SliceEnrichApi:
        def __init__(self) -> None:
            self.query_calls: list[str] = []

        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            _ = (mgmt_name, kwargs)
            self.query_calls.append(command)
            if command == "show-access-layers":
                return ApiQueryResult(
                    success=True,
                    total=3,
                    objects=[
                        {
                            "uid": "uid-gi",
                            "name": "Global_Internet",
                            "domain": {"name": "Global", "domain-type": "global domain"},
                            "shared": True,
                            "implicit-cleanup-action": "drop",
                        },
                        {
                            "uid": "uid-sn",
                            "name": "Shared Net",
                            "domain": {"name": "Global", "domain-type": "global domain"},
                            "shared": True,
                        },
                        {
                            "uid": "uid-cn",
                            "name": "Network",
                            "domain": {"name": "Corp", "domain-type": "domain"},
                            "shared": False,
                            "implicit-cleanup-action": "accept",
                        },
                    ],
                )
            return ApiQueryResult(success=True, objects=[], total=0)

        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kwargs: Any) -> ApiCallResult:
            _ = (mgmt_name, kwargs)
            uid = (payload or {}).get("uid")
            if command == "show-access-rulebase" and uid == "uid-gi":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-gi",
                        "name": "Global_Internet",
                        "from": 1,
                        "to": 2,
                        "total": 2,
                        "rulebase": [
                            {"uid": "gi-r1", "name": "CleanUp", "type": "access-rule", "rule-number": 1},
                            {"uid": "gi-ph", "name": "Domain_Placeholder", "type": "place-holder", "rule-number": 2},
                        ],
                        "objects-dictionary": [],
                    },
                )
            if command == "show-access-rulebase" and uid == "uid-sn":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-sn",
                        "name": "Shared Net",
                        "from": 1,
                        "to": 1,
                        "total": 1,
                        "rulebase": [
                            {"uid": "sn-r1", "name": "Shared_Allow", "type": "access-rule", "rule-number": 1},
                        ],
                        "objects-dictionary": [],
                    },
                )
            if command == "show-access-rulebase" and uid == "uid-cn":
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": "uid-cn",
                        "name": "Network",
                        "from": 1,
                        "to": 1,
                        "total": 1,
                        "rulebase": [
                            {"uid": "cn-r1", "name": "Local_Allow", "type": "access-rule", "rule-number": 1},
                        ],
                        "objects-dictionary": [],
                    },
                )
            return ApiCallResult(success=True, status_code=200, data={"rulebase": [], "total": 0})

    from arodonata.testing.contract import ContractCheckingApiPort

    api = _SliceEnrichApi()
    snap, visited, _ = await collect_package_rulebase_slice(
        ContractCheckingApiPort(api),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        pkg_info,
        rulebase_type="access",
    )
    assert api.query_calls == ["show-access-layers"]
    assert visited == ["uid-cn", "uid-gi", "uid-sn"]

    layers_by_uid = {l_entry.uid: l_entry for l_entry in snap.layers}
    gi, sn, cn = layers_by_uid["uid-gi"], layers_by_uid["uid-sn"], layers_by_uid["uid-cn"]

    # Case 1: `Global_Internet` stub enriched with explicit Global metadata.
    assert gi.is_global is True
    assert gi.shared is True
    assert gi.implicit_cleanup_action == "drop"

    # Case 2: "Shared Net" is a hidden Global layer (name heuristic alone says local).
    assert sn.is_global is True
    assert sn.shared is True

    assert cn.is_global is False
    assert cn.implicit_cleanup_action == "accept"

    # Placeholder fallback sees only the domain-owned layer, never the misclassified Globals.
    ph = next(r for r in snap.access_rules if r.uid == "gi-ph")
    assert ph.placeholder_domain_layer_uid == "uid-cn"

    numbered = number_layer_rulebase(snap, "uid-gi", expand_placeholders=True)
    assert [(r.uid, r.rule_number) for r in numbered.flat_rules] == [
        ("gi-r1", "1"),
        ("gi-ph", "2"),
        ("cn-r1", "2.1"),
    ]


@pytest.mark.spec("SCN-RULE-012-3")
@pytest.mark.asyncio
async def test_traverse_never_self_parents_or_reattributes_shared_inline_layers() -> None:
    """SCN-RULE-012-3 (DA-030): Self-referencing inline cycles are skipped and shared inline layers keep their first parent attribution."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.rulebase import PolicyPackageInfo, RulebasePackageLayerEntry
    from arodonata.rulebase.collector import collect_package_rulebase_slice

    def _link(layer_uid: str, position: int) -> RulebasePackageLayerEntry:
        return RulebasePackageLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-std",
            package_name="Standard",
            rulebase_type="access",
            layer_uid=layer_uid,
            layer_name=layer_uid,
            position=position,
            raw_data={
                "uid": layer_uid,
                "name": layer_uid,
                "type": "access-layer",
                "position": position,
                "domain": {"name": "Corp", "domain-type": "domain"},
            },
        )

    pkg_info = PolicyPackageInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="pkg-std",
        name="Standard",
        access_layers=[_link("layer-a", 1)],
    )

    class _SelfParentApi:
        async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
            _ = (mgmt_name, command, kwargs)
            return ApiQueryResult(success=True, objects=[], total=0)

        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kwargs: Any) -> ApiCallResult:
            _ = (mgmt_name, kwargs)
            uid = (payload or {}).get("uid")
            rules: dict[str, list[dict[str, Any]]] = {
                "layer-a": [
                    {
                        "uid": "a-1",
                        "name": "Use_Sub",
                        "type": "access-rule",
                        "rule-number": 1,
                        "inline-layer": "layer-sub",
                    },
                    {
                        "uid": "a-2",
                        "name": "Self_Ref",
                        "type": "access-rule",
                        "rule-number": 2,
                        "inline-layer": "layer-a",
                    },
                ],
                "layer-sub": [
                    {
                        "uid": "s-1",
                        "name": "Use_B",
                        "type": "access-rule",
                        "rule-number": 1,
                        "inline-layer": "layer-b",
                    },
                ],
                "layer-b": [
                    {
                        "uid": "b-1",
                        "name": "Also_Use_Sub",
                        "type": "access-rule",
                        "rule-number": 1,
                        "inline-layer": "layer-sub",
                    },
                ],
            }
            if command == "show-access-rulebase" and uid in rules:
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "uid": uid,
                        "name": str(uid),
                        "from": 1,
                        "to": len(rules[str(uid)]),
                        "total": len(rules[str(uid)]),
                        "rulebase": rules[str(uid)],
                        "objects-dictionary": [],
                    },
                )
            return ApiCallResult(success=True, status_code=200, data={"rulebase": [], "total": 0})

    from arodonata.testing.contract import ContractCheckingApiPort

    snap, visited, _ = await collect_package_rulebase_slice(
        ContractCheckingApiPort(_SelfParentApi()),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        pkg_info,
        rulebase_type="access",
    )
    layers_by_uid = {l_entry.uid: l_entry for l_entry in snap.layers}

    # Self-referencing inline (`layer-a` -> `layer-a`) never self-parents the layer.
    layer_a = layers_by_uid["layer-a"]
    assert layer_a.parent_layer_uid != "layer-a"
    assert layer_a.parent_rule_uid != "a-2"

    # Shared inline layer keeps the FIRST referencing parent (`layer-a/a-1`); `layer-b` (reached
    # through `layer-sub`) no longer clobbers the attribution on the already-materialized entry.
    layer_sub = layers_by_uid["layer-sub"]
    assert layer_sub.parent_layer_uid == "layer-a"
    assert layer_sub.parent_rule_uid == "a-1"

    layer_b = layers_by_uid["layer-b"]
    assert layer_b.parent_layer_uid == "layer-sub"
    assert layer_b.parent_rule_uid == "s-1"
    assert {"layer-a", "layer-sub", "layer-b"} <= set(visited)
