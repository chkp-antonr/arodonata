"""Unit tests for `DomainService` and `DomainListRefreshTracker`."""

from __future__ import annotations

from collections.abc import Awaitable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext
from arodonata.core.errors import ConfigurationError, DomainNotFoundError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.services.domain_service import (
    DomainListRefreshTracker,
    DomainService,
    parse_domain_dict,
)


class FakeApiPort:
    """In-memory `ApiPort` double for domain discovery tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None, str | None]] = []
        self.responses: dict[tuple[str, str], list[ApiCallResult]] = {}

    def queue_response(self, mgmt_name: str, command: str, result: ApiCallResult) -> None:
        self.responses.setdefault((mgmt_name, command), []).append(result)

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
        self.calls.append((mgmt_name, command, payload, domain))
        queue = self.responses.get((mgmt_name, command), [])
        if queue:
            return queue.pop(0) if len(queue) > 1 else queue[0]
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


@pytest.mark.spec("SCN-SESS-001-1")
@pytest.mark.asyncio
async def test_domain_discovery_global_synthesis_and_opt_in_visibility(contract_checked: Any) -> None:
    """`get_domains` discovers MDS domains, synthesizes `Global`, and filters `Global` unless `include_global=True`."""
    now = datetime(2026, 10, 23, 18, 0, 0)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = contract_checked(FakeApiPort())

    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [
                    {
                        "uid": "dom-uid-1",
                        "name": "Corp",
                        "type": "domain",
                        "servers": [
                            {
                                "name": "corp_cma_1",
                                "ipv4-address": "10.10.1.11",
                                "active": True,
                                "multi-domain-server": {"ipv4-address": "10.10.0.1"},
                            },
                            {
                                "name": "corp_cma_2",
                                "ipv4-address": "10.10.2.11",
                                "active": False,
                                "multi-domain-server": {"ipv4-address": "10.10.0.2"},
                            },
                        ],
                    },
                    {
                        "uid": "dom-uid-2",
                        "name": "DMZ",
                        "type": "domain",
                        "servers": [
                            {
                                "name": "dmz_cma_1",
                                "ipv4-address": "10.10.2.12",
                                "active": True,
                                "multi-domain-server": {"ipv4-address": "10.10.0.2"},
                            }
                        ],
                    },
                ]
            },
        ),
    )
    api.queue_response(
        "mds1",
        "show-global-domain",
        ApiCallResult(
            success=True,
            data={
                "uid": "global-uid-1",
                "name": "Global",
                "type": "global",
            },
        ),
    )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.10.0.1", api_key="secret")
    service = DomainService(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        now_fn=lambda: now,
    )

    # Default include_global=False excludes Global
    domains_no_global = await service.get_domains("mds1", include_global=False)
    assert [d.name for d in domains_no_global] == ["Corp", "DMZ"]
    corp = domains_no_global[0]
    assert corp.active_ip == "10.10.1.11"
    assert corp.active_mds_ip == "10.10.0.1"
    assert corp.standby_ips == ["10.10.2.11"]

    # include_global=True includes Global without re-querying show-domains (within 1h TTL)
    call_count_before = len(api.calls)
    domains_with_global = await service.get_domains("mds1", include_global=True)
    assert len(api.calls) == call_count_before
    assert [d.name for d in domains_with_global] == ["Corp", "DMZ", "Global"]
    global_dom = next(d for d in domains_with_global if d.name == "Global")
    assert global_dom.is_global is True
    assert global_dom.uid == "global-uid-1"

    await db.close()


@pytest.mark.spec("SCN-SESS-001-2")
@pytest.mark.asyncio
async def test_domain_list_refresh_tracker_1_hour_ttl_and_force(contract_checked: Any) -> None:
    """`DomainListRefreshTracker` skips re-fetching within 1 hour and re-fetches after 3600s or on `mode='force'`."""
    clock = [datetime(2026, 10, 23, 12, 0, 0)]
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = contract_checked(FakeApiPort())

    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={"objects": [{"uid": "u1", "name": "DomA", "type": "domain"}]},
        ),
    )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", domain_list_ttl=3600)
    tracker = DomainListRefreshTracker(ttl_seconds=3600.0, now_fn=lambda: clock[0])
    service = DomainService(
        settings=settings,
        api=api,
        cache=cache,
        tracker=tracker,
        now_fn=lambda: clock[0],
    )

    # First call fetches from server
    res1 = await service.get_domains("mds1")
    assert [d.name for d in res1] == ["DomA"]
    show_domains_calls = [c for c in api.calls if c[1] == "show-domains"]
    assert len(show_domains_calls) == 1

    # Advance 59 minutes (3540s < 3600s) -> no re-fetch
    clock[0] = clock[0] + timedelta(minutes=59)
    await service.get_domains("mds1")
    show_domains_calls = [c for c in api.calls if c[1] == "show-domains"]
    assert len(show_domains_calls) == 1

    # Advance past 1 hour (61 minutes total) -> re-fetches show-domains
    clock[0] = clock[0] + timedelta(minutes=2)
    await service.get_domains("mds1")
    show_domains_calls = [c for c in api.calls if c[1] == "show-domains"]
    assert len(show_domains_calls) == 2

    # Force mode always re-fetches even immediately
    await service.get_domains("mds1", cache_mode="force")
    show_domains_calls = [c for c in api.calls if c[1] == "show-domains"]
    assert len(show_domains_calls) == 3

    await db.close()


@pytest.mark.asyncio
async def test_domain_failover_active_ip_re_resolution(contract_checked: Any) -> None:
    """`refresh_domain_failover` updates `active_ip` and `active_mds_ip` when a domain fails over to standby."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = contract_checked(FakeApiPort())

    # Initial topology: CMA on 10.10.1.11 (MDS 10.10.0.1) is active, 10.10.2.11 (MDS 10.10.0.2) is standby
    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [
                    {
                        "uid": "dom-1",
                        "name": "Finance",
                        "servers": [
                            {
                                "ipv4-address": "10.10.1.11",
                                "active": True,
                                "multi-domain-server": {"ipv4-address": "10.10.0.1"},
                            },
                            {
                                "ipv4-address": "10.10.2.11",
                                "active": False,
                                "multi-domain-server": {"ipv4-address": "10.10.0.2"},
                            },
                        ],
                    }
                ]
            },
        ),
    )
    # Failover topology: CMA on 10.10.2.11 (MDS 10.10.0.2) is now active
    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [
                    {
                        "uid": "dom-1",
                        "name": "Finance",
                        "servers": [
                            {
                                "ipv4-address": "10.10.1.11",
                                "active": False,
                                "multi-domain-server": {"ipv4-address": "10.10.0.1"},
                            },
                            {
                                "ipv4-address": "10.10.2.11",
                                "active": True,
                                "multi-domain-server": {"ipv4-address": "10.10.0.2"},
                            },
                        ],
                    }
                ]
            },
        ),
    )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.10.0.1", api_key="secret")
    service = DomainService(settings=settings, api=api, cache=cache)

    dom_initial = await service.get_domain("mds1", "Finance")
    assert dom_initial.active_ip == "10.10.1.11"
    assert dom_initial.active_mds_ip == "10.10.0.1"
    assert dom_initial.standby_ips == ["10.10.2.11"]

    dom_failover = await service.refresh_domain_failover("mds1", "Finance")
    assert dom_failover is not None
    assert dom_failover.active_ip == "10.10.2.11"
    assert dom_failover.active_mds_ip == "10.10.0.2"
    assert dom_failover.standby_ips == ["10.10.1.11"]

    with pytest.raises(DomainNotFoundError):
        await service.get_domain("mds1", "NonExistentDomain", cache_mode="cache")

    with pytest.raises(ConfigurationError):
        await service.get_domains("unknown_mgmt")

    parsed = parse_domain_dict("mds1", {"name": "BareDomain"}, default_host="10.10.0.1")
    assert parsed.active_ip == "10.10.0.1"
    assert parsed.active_mds_ip == "10.10.0.1"

    await db.close()


@pytest.mark.asyncio
async def test_domain_service_paginates_show_domains_across_multiple_pages(contract_checked: Any) -> None:
    """Adversarial test for I14: `DomainService` paginates `show-domains` when `total` exceeds first page."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = contract_checked(FakeApiPort())

    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [{"uid": "d1", "name": "DomPage1", "type": "domain"}],
                "total": 2,
            },
        ),
    )
    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [{"uid": "d2", "name": "DomPage2", "type": "domain"}],
                "total": 2,
            },
        ),
    )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.10.0.1", api_key="secret")
    service = DomainService(settings=settings, api=api, cache=cache)

    domains = await service.get_domains("mds1")
    assert [d.name for d in domains] == ["DomPage1", "DomPage2"]
    await db.close()


@pytest.mark.spec("SCN-SESS-001-2")
@pytest.mark.asyncio
async def test_domain_service_falls_back_to_standard_details_level_on_rbac_rejection_and_preserves_cached_cma_ips(
    monkeypatch: pytest.MonkeyPatch,
    contract_checked: Any,
) -> None:
    """`DomainService` retries `show-domains` with `details-level='standard'` only on RBAC rejection, preserves cached CMA IPs, and does NOT fall back on 5xx errors."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services import domain_service as dom_mod
    from arodonata.core.services.domain_service import SYSTEM_DOMAIN_KEY

    debug_logs: list[tuple[str, dict[str, Any]]] = []
    warning_logs: list[tuple[str, dict[str, Any]]] = []
    orig_debug = dom_mod.logger.debug
    orig_warning = dom_mod.logger.warning

    def _spy_debug(msg: str, *args: Any, **kwargs: Any) -> None:
        debug_logs.append((msg, kwargs))
        orig_debug(msg, *args, **kwargs)

    def _spy_warning(msg: str, *args: Any, **kwargs: Any) -> None:
        warning_logs.append((msg, kwargs))
        orig_warning(msg, *args, **kwargs)

    monkeypatch.setattr(dom_mod.logger, "debug", _spy_debug)
    monkeypatch.setattr(dom_mod.logger, "warning", _spy_warning)

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = contract_checked(FakeApiPort())

    # Seed an existing cached domain with known CMA active_ip ("10.10.2.50") and servers list
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid="d-std-1",
                name="StandardDomain",
                active_ip="10.10.2.50",
                active_mds_ip="10.10.0.2",
                standby_ips=["10.10.2.51"],
                servers=[{"name": "cma-std-1", "ipv4-address": "10.10.2.50", "active": True}],
            )
        ]
    )

    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=False,
            status_code=403,
            error_code="err_forbidden",
            error_message="Permission denied for details-level full",
        ),
    )
    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=True,
            data={
                "objects": [
                    {"uid": "d-std-1", "name": "StandardDomain", "type": "domain"},
                    {"uid": "d-std-2", "name": "NewColdDomain", "type": "domain"},
                ],
                "total": 2,
            },
        ),
    )

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.10.0.1", api_key="secret")
    service = DomainService(settings=settings, api=api, cache=cache)

    domains = await service.refresh_domains("mds1", mode="force")
    by_name = {d.name: d for d in domains}
    assert set(by_name.keys()) == {"StandardDomain", "NewColdDomain"}
    # Previously cached CMA IPs and servers MUST be preserved when standard omits `servers`!
    assert by_name["StandardDomain"].active_ip == "10.10.2.50"
    assert by_name["StandardDomain"].active_mds_ip == "10.10.0.2"
    assert by_name["StandardDomain"].standby_ips == ["10.10.2.51"]
    assert len(by_name["StandardDomain"].servers) == 1
    # Brand-new domain with no cached servers falls back to MDS host
    assert by_name["NewColdDomain"].active_ip == "10.10.0.1"

    assert any("Discovering domains" in m and kw.get("mgmt_name") == "mds1" for m, kw in debug_logs)
    assert any("Cached 3 domain(s)" in m and kw.get("count") == 3 for m, kw in debug_logs)
    assert any("retrying with details-level=standard" in m and kw.get("mgmt_name") == "mds1" for m, kw in warning_logs)

    # Now verify that a transient 500 error on `show-domains` (`details-level=full`) does NOT trigger
    # the `details-level=standard` fallback, records `status="failed"`, and keeps existing cached domains intact.
    warning_logs.clear()
    api.calls.clear()
    api.responses.clear()
    api.queue_response(
        "mds1",
        "show-domains",
        ApiCallResult(
            success=False,
            status_code=500,
            error_code="generic_server_error",
            error_message="Internal server error",
        ),
    )

    domains_after_500 = await service.refresh_domains("mds1", mode="force")
    show_domains_calls = [c for c in api.calls if c[1] == "show-domains"]
    assert len(show_domains_calls) == 1
    assert show_domains_calls[0][2]["details-level"] == "full"
    assert {d.name for d in domains_after_500} == {"StandardDomain", "NewColdDomain"}
    sync_state = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert sync_state is not None and sync_state.status == "failed"
    assert any("Domain discovery via show-domains failed" in m for m, _ in warning_logs)

    await db.close()


@pytest.mark.asyncio
async def test_domain_service_catches_authentication_and_transport_errors_and_preserves_cached_domains(
    contract_checked: Any,
) -> None:
    """`DomainService` catches `AuthenticationError` / `TransportError` from `api_call('show-domains')`, skips standard retry, records failed sync state, and preserves cached domains (while re-raising `ServerIdentityError`)."""
    from arodonata.core.errors import (
        AuthenticationError,
        ServerIdentityError,
        TransportError,
    )
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services.domain_service import SYSTEM_DOMAIN_KEY

    class RaisingApiPort(FakeApiPort):
        def __init__(self) -> None:
            super().__init__()
            self.exc_to_raise: Exception | None = None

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
            self.calls.append((mgmt_name, command, dict(payload or {}), domain))
            if self.exc_to_raise is not None:
                raise self.exc_to_raise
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

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    api = contract_checked(RaisingApiPort())
    settings = ArodonataSettings(mgmt_name="smsNP82", mgmt_ip="10.192.11.138", api_key="secret")
    service = DomainService(settings=settings, api=api, cache=cache)

    # 1. Cold cache + AuthenticationError on login during show-domains -> returns [], records failed, 1 call only
    api.exc_to_raise = AuthenticationError(
        "Login to 'smsNP82' ('System Data' at 10.192.11.138) timed out or failed: Connect call failed"
    )
    cold_domains = await service.get_domains("smsNP82", cache_mode="force")
    assert cold_domains == []
    assert len([c for c in api.calls if c[1] == "show-domains"]) == 1
    st = await cache.get_sync_state("smsNP82", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert st is not None
    assert st.status == "failed"
    assert "10.192.11.138" in (st.last_error or "")

    # 2. Warm cache + TransportError -> preserves previously cached domains!
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="smsNP82",
                uid="dom-warm-1",
                name="WarmDom",
                active_ip="10.192.11.138",
                active_mds_ip="10.192.11.138",
            )
        ]
    )
    api.calls.clear()
    api.exc_to_raise = TransportError("Connection reset by peer")
    warm_domains = await service.get_domains("smsNP82", cache_mode="force")
    assert [d.name for d in warm_domains] == ["WarmDom"]
    assert len([c for c in api.calls if c[1] == "show-domains"]) == 1

    # 3. TLS ServerIdentityError MUST still propagate immediately (fail-closed security rule)
    api.exc_to_raise = ServerIdentityError("Fingerprint mismatch on 10.192.11.138")
    with pytest.raises(ServerIdentityError):
        await service.get_domains("smsNP82", cache_mode="force")

    await db.close()


@pytest.mark.spec("SCN-CACHE-004-3")
def test_domain_list_refresh_tracker_global_invalidate_none_forces_refresh() -> None:
    """SCN-CACHE-004-3 (DA-002): DomainListRefreshTracker.invalidate(None) overrides persisted_synced_at within TTL."""
    clock = [datetime(2026, 11, 23, 12, 0, 0)]
    tracker = DomainListRefreshTracker(ttl_seconds=3600.0, now_fn=lambda: clock[0])
    persisted_ts = clock[0] - timedelta(seconds=30)

    # Without invalidation, persisted_synced_at 30s ago is fresh (< 3600s)
    assert (
        tracker.needs_refresh(
            "mds1",
            has_cached_domains=True,
            persisted_synced_at=persisted_ts,
            mode="smart",
        )
        is False
    )

    # Calling invalidate(None) forces refresh even when persisted_synced_at is recent (and even at frozen clock)
    tracker.invalidate(None)
    assert (
        tracker.needs_refresh(
            "mds1",
            has_cached_domains=True,
            persisted_synced_at=persisted_ts,
            mode="smart",
        )
        is True
    )

    # Once refreshed, it becomes fresh again
    tracker.mark_refreshed("mds1", clock[0])
    assert (
        tracker.needs_refresh(
            "mds1",
            has_cached_domains=True,
            persisted_synced_at=clock[0],
            mode="smart",
        )
        is False
    )


@pytest.mark.spec("SCN-SESS-013-1")
@pytest.mark.asyncio
async def test_canonical_domain_parser_mds_standard_fallback_and_shared_write_session_lifecycle(
    contract_checked: Any,
) -> None:
    """Verify canonical `parse_domain_entry`/`parse_domain_dict` parity, MDS RBAC fallback preserving cached CMA IPs, and shared WriteSession lifecycle."""
    from arodonata.adapters.checkpoint import response_classifiers
    from arodonata.adapters.checkpoint import sessions as sessions_mod
    from arodonata.adapters.checkpoint.rate_limiter import RateLimiter
    from arodonata.adapters.checkpoint.target_resolver import fetch_domain_topology_from_mds
    from arodonata.core.config import ServerEndpointConfig
    from arodonata.core.context import open_api_write_session
    from arodonata.core.models.domains import DomainInfo, parse_domain_entry

    # 1. Identity and parity of parse_domain_entry / parse_domain_dict
    assert sessions_mod.parse_domain_entry is response_classifiers.parse_domain_entry is parse_domain_entry
    raw_dom = {
        "uid": "d-uid-1",
        "name": "Corp",
        "servers": [{"ipv4-address": "10.1.0.5", "active": True, "multi-domain-server": "mds-a"}],
    }
    d_entry = parse_domain_entry("mds1", raw_dom, mds_ip_by_name={"mds-a": "10.0.0.10"})
    d_dict = parse_domain_dict("mds1", raw_dom, mds_ip_by_name={"mds-a": "10.0.0.10"})
    assert d_entry.active_ip == d_dict.active_ip == "10.1.0.5"
    assert d_entry.active_mds_ip == d_dict.active_mds_ip == "10.0.0.10"

    # 2. fetch_domain_topology_from_mds falls back to details-level="standard" on 403 and preserves cached CMA IP
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    await cache.upsert_domains(
        [
            DomainInfo(
                mgmt_name="mds1",
                uid="d-corp",
                name="Corp",
                active_ip="10.9.9.9",
                active_mds_ip="10.0.0.1",
                servers=[{"ipv4-address": "10.9.9.9", "active": True}],
            )
        ]
    )

    seen_levels: list[str] = []

    class _FallbackTransport:
        async def execute(self, host: str, cmd: str, payload: dict[str, Any], **kwargs: Any) -> ApiCallResult:
            lvl = str(payload.get("details-level") or "")
            seen_levels.append(lvl)
            if cmd == "show-domains" and lvl == "full":
                return ApiCallResult(
                    success=False, status_code=403, error_code="err_forbidden", error_message="forbidden"
                )
            if cmd == "show-domains" and lvl == "standard":
                return ApiCallResult(
                    success=True, data={"objects": [{"uid": "d-corp", "name": "Corp", "type": "domain"}]}
                )
            return ApiCallResult(success=False)

    async def _fake_ro(*args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sys-sid", "10.0.0.1"

    async def _fake_id() -> str | None:
        return None

    matched = await fetch_domain_topology_from_mds(
        mgmt_name="mds1",
        domain_name="Corp",
        endpoint=ServerEndpointConfig(name="mds1", host="10.0.0.1"),
        transport=_FallbackTransport(),  # type: ignore[arg-type]
        cache=cache,
        rate_limiter=RateLimiter(concurrent_limit=10),
        settings=ArodonataSettings(),
        known_mds_ips=set(),
        get_readonly_session_fn=_fake_ro,
        resolve_identity_fn=_fake_id,
    )
    assert seen_levels == ["full", "standard"]
    assert matched is not None
    assert matched.active_ip == "10.9.9.9"

    # 3. Shared WriteSession lifecycle via open_api_write_session (publish on clean exit, discard on exception, logout)
    calls: list[str] = []

    class _FakeApi:
        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "ws-sid-1", "10.1.0.1"

        async def api_call(self, mgmt: str, cmd: str, *args: Any, **kwargs: Any) -> ApiCallResult:
            calls.append(cmd)
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, mgmt: str, sid: str, **kwargs: Any) -> bool:
            calls.append(f"logout:{sid}")
            return True

    async with open_api_write_session(contract_checked(_FakeApi()), "mds1", "Corp"):  # type: ignore[arg-type]
        pass
    # `show-session` precedes publish/logout: the best-effort uid hint resolves inside the
    # lifecycle-protected region (REQ-SESS-028 / EA-050); this fake returns no `uid`.
    assert calls == ["show-session", "publish", "logout:ws-sid-1"]
    await db.close()


async def test_discover_mds_domains_stalled_pagination_and_write_session_error_preservation(
    contract_checked: Any,
) -> None:
    """DA-021/DA-022/DA-029: Stop on stalled domain pagination and preserve body exception on discard failure."""
    from arodonata.core.context import open_api_write_session
    from arodonata.core.services._domain_discovery import discover_mds_domains

    calls = 0

    async def _stalled_exec(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
        nonlocal calls
        if cmd == "show-domains":
            calls += 1
            return ApiCallResult(
                success=True,
                data={
                    "total": 999,
                    "objects": [{"uid": "d1", "name": "Corp", "type": "domain", "servers": []}],
                },
            )
        return ApiCallResult(success=True, data={"objects": []})

    disc = await discover_mds_domains("mds1", _stalled_exec, existing_domains=[])
    assert len(disc.domains) == 1
    assert calls == 2

    class _FailingDiscardApi:
        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "ws-sid-err", "10.0.0.1"

        async def api_call(self, mgmt: str, cmd: str, *args: Any, **kwargs: Any) -> ApiCallResult:
            if cmd == "discard":
                raise RuntimeError("discard boom")
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, mgmt: str, sid: str, **kwargs: Any) -> bool:
            return True

    with pytest.raises(ValueError, match="original body error"):
        async with open_api_write_session(contract_checked(_FailingDiscardApi()), "mds1", "Corp"):  # type: ignore[arg-type]
            raise ValueError("original body error")


@pytest.mark.spec("SCN-SESS-014-2")
@pytest.mark.asyncio
async def test_failed_domain_discovery_does_not_suppress_smart_retries(tmp_path: Path, contract_checked: Any) -> None:
    """SCN-SESS-014-2: Failed show-domains sync state does not suppress subsequent smart refreshes for domain_list_ttl."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.core.models.domains import DomainInfo, DomainSyncState

    clock = [datetime(2026, 11, 26, 12, 0, 0)]
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    class _FlakyApi:
        def __init__(self) -> None:
            self.should_fail = True
            self.calls = 0

        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            **_kwargs: Any,
        ) -> ApiCallResult:
            if command == "show-domains":
                self.calls += 1
                if self.should_fail:
                    return ApiCallResult(success=False, status_code=503, error_message="MDS unavailable")
                return ApiCallResult(
                    success=True,
                    data={
                        "objects": [
                            {"uid": "d-corp", "name": "Corp", "type": "domain", "servers": []},
                        ]
                    },
                )
            if command == "show-global-domain":
                return ApiCallResult(success=False, status_code=404, error_message="no global")
            return ApiCallResult(success=True, data={})

    api = contract_checked(_FlakyApi())
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", domain_list_ttl=3600)
    svc = DomainService(settings=settings, api=api, cache=cache, now_fn=lambda: clock[0])  # type: ignore[arg-type]

    # Seed an old cached domain row whose 1-hour TTL has expired
    stale_time = clock[0] - timedelta(seconds=3700)
    await cache.upsert_domains(
        [DomainInfo(mgmt_name="mds1", uid="d-old", name="OldDom", domain_type="domain", updated_at=stale_time)]
    )
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name=SYSTEM_DOMAIN_KEY,
            scope="domains",
            item_type="*",
            synced_at=stale_time,
            status="ok",
            object_count=1,
        )
    )

    # 1. Transient show-domains failure -> status="failed", prior synced_at preserved
    doms_1 = await svc.get_domains("mds1", cache_mode="smart")
    assert [d.name for d in doms_1] == ["OldDom"]
    assert api.calls == 1
    failed_state = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert failed_state is not None and failed_state.status == "failed"
    assert failed_state.synced_at == stale_time

    # 2. Simulate restarted process / fresh tracker 5s later after MDS recovers -> smart mode MUST retry immediately
    clock[0] += timedelta(seconds=5)
    api.should_fail = False
    restarted_svc = DomainService(settings=settings, api=api, cache=cache, now_fn=lambda: clock[0])  # type: ignore[arg-type]
    doms_2 = await restarted_svc.get_domains("mds1", cache_mode="smart")
    assert api.calls == 2
    assert any(d.name == "Corp" for d in doms_2)
    ok_state = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert ok_state is not None and ok_state.status == "ok"

    await db.close()


@pytest.mark.spec("SCN-CACHE-021-1")
@pytest.mark.asyncio
async def test_midflight_domain_invalidation_cold_failure_synced_at_and_discovery_redaction(
    monkeypatch: pytest.MonkeyPatch,
    contract_checked: Any,
) -> None:
    """SCN-CACHE-021-1: Mid-flight domain invalidation preserved, cold failure synced_at=None, discovery logs/ApiQueryResult redacted."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services import _domain_discovery as dd_mod
    from arodonata.core.services import domain_service as ds_mod
    from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
    from arodonata.mcp.tools._cache import _compute_cache_age

    # 1. ApiQueryResult.__repr__ and __str__ scrub SIDs and secret keys
    q_res = ApiQueryResult(
        success=False,
        objects=[{"uid": "u1", "sid": "leak_obj_sid_111"}],
        total=1,
        error_message='X-chkp-sid: leak_err_sid_222 {"password": "pw_val"}',
        code="err_test",
    )
    for text in (repr(q_res), str(q_res)):
        assert "leak_obj_sid_111" not in text
        assert "leak_err_sid_222" not in text
        assert "pw_val" not in text
        assert REDACTED_PLACEHOLDER in text

    # 2. Mid-flight invalidation preserved even on frozen/backward clock
    clock = [datetime(2026, 11, 28, 12, 0, 0)]
    tracker = DomainListRefreshTracker(ttl_seconds=3600.0, now_fn=lambda: clock[0])
    pre_seq = tracker.invalidation_seq
    tracker.invalidate("mds1")
    # Backward clock step + mark_refreshed with pre-invalidation target_seq
    clock[0] = datetime(2026, 11, 28, 11, 59, 0)
    tracker.mark_refreshed("mds1", clock[0], target_seq=pre_seq)
    assert tracker.needs_refresh("mds1", has_cached_domains=True, mode="smart") is True

    pre_seq_2 = tracker.invalidation_seq
    tracker.invalidate(None)
    tracker.mark_refreshed("mds1", clock[0], target_seq=pre_seq_2)
    assert tracker.needs_refresh("mds1", has_cached_domains=True, persisted_synced_at=clock[0], mode="smart") is True

    # 3. Discovery warning logs redact SIDs and cold DomainSyncCoordinator failure keeps synced_at=None
    warn_msgs: list[str] = []
    monkeypatch.setattr(ds_mod.logger, "warning", lambda msg, **_kw: warn_msgs.append(str(msg)))
    monkeypatch.setattr(dd_mod.logger, "warning", lambda msg, **_kw: warn_msgs.append(str(msg)))

    class _LeakingFailApi:
        async def api_call(self, _m: str, cmd: str, _p: Any = None, **_k: Any) -> ApiCallResult:
            if cmd == "show-domains":
                return ApiCallResult(
                    success=False,
                    status_code=403,
                    error_code="generic_err_no_permissions",
                    error_message="denied for X-chkp-sid: sid_secret_warn_999",
                )
            return ApiCallResult(success=False, status_code=404, error_message="not found")

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    svc = DomainService(
        settings=settings, api=contract_checked(_LeakingFailApi()), cache=cache, now_fn=lambda: clock[0]
    )  # type: ignore[arg-type]
    await svc.get_domains("mds1", cache_mode="force")
    assert warn_msgs
    assert all("sid_secret_warn_999" not in m for m in warn_msgs)
    assert any(REDACTED_PLACEHOLDER in m for m in warn_msgs)

    # 4. Cold DomainSyncCoordinator failure leaves synced_at=None
    from arodonata.adapters.storage.lock_adapter import SqlLockAdapter

    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
    coord = DomainSyncCoordinator(
        settings=settings,
        api=contract_checked(_LeakingFailApi()),  # type: ignore[arg-type]
        cache=cache,
        lock_port=SqlLockAdapter(db),
        domain_service=svc,
        now_fn=lambda: clock[0],
    )
    svc.tracker.mark_refreshed("mds1", clock[0])

    async def _fail_handler(_probe: Any, _emit: Any) -> int:
        raise RuntimeError("cold sync boom")

    await coord.ensure(scope="objects", item_types=["host"], handler=_fail_handler, mgmt_name="mds1", domains=["Corp"])
    failed_slice = await cache.get_sync_state("mds1", "Corp", "objects", "host")
    assert failed_slice is not None
    assert failed_slice.status == "failed"
    assert failed_slice.synced_at is None
    stub_client = type("_ClientStub", (), {"cache": cache})()
    assert await _compute_cache_age(stub_client, "mds1", "Corp", "objects", "host", now_fn=lambda: clock[0]) is None

    await db.close()


@pytest.mark.spec("SCN-CACHE-023-1")
def test_domain_list_tracker_cooldown_precedes_invalidation() -> None:
    """SCN-CACHE-023-1: DomainListRefreshTracker honors 5s failure cooldown even when server is invalidated."""
    from datetime import timedelta

    clock = [datetime(2026, 11, 28, 12, 0, 0)]
    tracker = DomainListRefreshTracker(ttl_seconds=3600.0, now_fn=lambda: clock[0])
    tracker.mark_refreshed("mds1", clock[0])
    tracker.invalidate("mds1")
    assert tracker.needs_refresh("mds1", has_cached_domains=True, mode="smart") is True

    # Pending invalidation + recent failure: 5s cooldown takes precedence over _invalidated_servers
    tracker.invalidate("mds1")
    assert tracker.needs_refresh("mds1", has_cached_domains=True, mode="smart") is True
    tracker.mark_failed("mds1")
    assert tracker.needs_refresh("mds1", has_cached_domains=True, mode="smart") is False

    # After >5s cooldown passes, invalidation triggers refresh again
    clock[0] += timedelta(seconds=6)
    assert tracker.needs_refresh("mds1", has_cached_domains=True, mode="smart") is True


@pytest.mark.spec("SCN-SESS-021-2")
async def test_partial_show_domains_pagination_records_failed_and_keeps_smart_retry(
    tmp_path: Path, contract_checked: Any
) -> None:
    """SCN-SESS-021-2: Incomplete multi-page show-domains marks sync failed without suppressing smart retries."""
    from datetime import timedelta

    from arodonata.core.context import SYSTEM_DOMAIN_KEY

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'partial_doms.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    clock = [datetime(2026, 12, 9, 10, 0, 0)]
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        domain_list_ttl=3600,
    )

    page2_should_fail = True
    seen_offsets: list[int] = []

    class _PagedApi:
        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **_kw: Any
        ) -> Any:
            if command == "show-domains":
                offset = int((payload or {}).get("offset") or 0)
                seen_offsets.append(offset)
                if offset == 0:
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={
                            "total": 2,
                            "objects": [
                                {
                                    "uid": "d1",
                                    "name": "Corp",
                                    "domain-type": "domain",
                                    "servers": [{"ipv4-address": "10.0.0.11", "active": True}],
                                }
                            ],
                        },
                    )
                if page2_should_fail:
                    return ApiCallResult(success=False, status_code=500, error_code="err_page2", error_message="boom")
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "total": 2,
                        "objects": [
                            {
                                "uid": "d2",
                                "name": "Branch",
                                "domain-type": "domain",
                                "servers": [{"ipv4-address": "10.0.0.12", "active": True}],
                            }
                        ],
                    },
                )
            if command == "show-global-domain":
                return ApiCallResult(success=False, status_code=404, error_code="not_found", error_message="missing")
            return ApiCallResult(success=True, status_code=200, data={})

    svc = DomainService(api=contract_checked(_PagedApi()), cache=cache, settings=settings, now_fn=lambda: clock[0])  # type: ignore[arg-type]
    doms1 = await svc.get_domains("mds1", cache_mode="smart")
    assert [d.name for d in doms1] == ["Corp"]
    st1 = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert st1 is not None and st1.status == "failed"

    # Advance past the 5s failure cooldown and verify smart mode retries discovery instead of staying suppressed 3600s
    clock[0] += timedelta(seconds=6)
    page2_should_fail = False
    doms2 = await svc.get_domains("mds1", cache_mode="smart")
    assert sorted(d.name for d in doms2) == ["Branch", "Corp"]
    st2 = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert st2 is not None and st2.status == "ok"
    assert seen_offsets == [0, 1, 0, 1]
    await db.close()


@pytest.mark.spec("SCN-SESS-022-2")
async def test_complete_domain_discovery_replaces_and_prunes_while_partial_keeps(
    tmp_path: Path, contract_checked: Any
) -> None:
    """SCN-SESS-022-2: Complete domain discovery atomically prunes deleted domains; partial keeps existing."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'replace_doms.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        domain_list_ttl=3600,
    )

    mode = "initial"

    class _ReconcileApi:
        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **_kw: Any
        ) -> Any:
            if command == "show-domains":
                offset = int((payload or {}).get("offset") or 0)
                if mode == "initial":
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={
                            "total": 3,
                            "objects": [
                                {"uid": "d1", "name": "Corp", "domain-type": "domain"},
                                {"uid": "d2", "name": "Branch", "domain-type": "domain"},
                                {"uid": "d3", "name": "Legacy", "domain-type": "domain"},
                            ],
                        },
                    )
                if mode == "partial":
                    if offset == 0:
                        return ApiCallResult(
                            success=True,
                            status_code=200,
                            data={
                                "total": 2,
                                "objects": [{"uid": "d1", "name": "Corp", "domain-type": "domain"}],
                            },
                        )
                    return ApiCallResult(success=False, status_code=500, error_code="err_page2", error_message="boom")
                # mode == "pruned"
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={
                        "total": 2,
                        "objects": [
                            {"uid": "d1", "name": "Corp", "domain-type": "domain"},
                            {"uid": "d2", "name": "Branch", "domain-type": "domain"},
                        ],
                    },
                )
            if command == "show-global-domain":
                return ApiCallResult(success=False, status_code=404, error_code="not_found", error_message="missing")
            return ApiCallResult(success=True, status_code=200, data={})

    svc = DomainService(api=contract_checked(_ReconcileApi()), cache=cache, settings=settings)  # type: ignore[arg-type]
    initial = await svc.get_domains("mds1", cache_mode="force")
    assert sorted(d.name for d in initial) == ["Branch", "Corp", "Legacy"]

    mode = "partial"
    partial_res = await svc.get_domains("mds1", cache_mode="force")
    assert sorted(d.name for d in partial_res) == ["Branch", "Corp", "Legacy"]
    cached_after_partial = await cache.get_domains("mds1")
    assert sorted(d.name for d in cached_after_partial) == ["Branch", "Corp", "Legacy"]

    mode = "pruned"
    pruned_res = await svc.get_domains("mds1", cache_mode="force")
    assert sorted(d.name for d in pruned_res) == ["Branch", "Corp"]
    cached_after_prune = await cache.get_domains("mds1")
    assert sorted(d.name for d in cached_after_prune) == ["Branch", "Corp"]
    await db.close()


@pytest.mark.spec("SCN-SESS-023-1")
@pytest.mark.asyncio
async def test_scn_sess_023_1_ha_mds_peer_deduplication_and_warning(
    monkeypatch: pytest.MonkeyPatch, contract_checked: Any
) -> None:
    """SCN-SESS-023-1: HA MDS peers deduplicate unscoped discovery/sync to active owners and log one WARNING."""
    import arlogi

    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.services import domain_service as dom_mod
    from arodonata.core.services.sync_coordinator import DomainSyncCoordinator

    settings = ArodonataSettings(
        mgmt_names=["mds6a", "mds6b"],
        mgmt_servers=["10.6.0.10", "10.6.0.11"],
        api_keys=["k1", "k2"],
        deduplicate_ha_mds_domains=True,
    )
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)

        class _HaMdsApi(FakeApiPort):
            async def api_call(
                self,
                mgmt_name: str,
                command: str,
                payload: dict[str, Any] | None = None,
                *,
                domain: str | None = None,
                **kwargs: Any,
            ) -> ApiCallResult:
                self.calls.append((mgmt_name, command, payload, domain))
                if command == "show-domains":
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={
                            "total": 2,
                            "objects": [
                                {
                                    "uid": "uid-dom-a",
                                    "name": "Dom-A",
                                    "domain-type": "domain",
                                    "servers": [
                                        {
                                            "name": "cma-a-1",
                                            "ipv4-address": "10.6.1.10",
                                            "active": True,
                                            "multi-domain-server": {"uid": "m1", "name": "mds-a"},
                                        },
                                        {
                                            "name": "cma-a-2",
                                            "ipv4-address": "10.6.2.10",
                                            "active": False,
                                            "multi-domain-server": {"uid": "m2", "name": "mds-b"},
                                        },
                                    ],
                                },
                                {
                                    "uid": "uid-dom-b",
                                    "name": "Dom-B",
                                    "domain-type": "domain",
                                    "servers": [
                                        {
                                            "name": "cma-b-2",
                                            "ipv4-address": "10.6.2.20",
                                            "active": True,
                                            "multi-domain-server": {"uid": "m2", "name": "mds-b"},
                                        },
                                    ],
                                },
                            ],
                        },
                    )
                if command == "show-mdss":
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={
                            "total": 2,
                            "objects": [
                                {"uid": "m1", "name": "mds-a", "ipv4-address": "10.6.0.10"},
                                {"uid": "m2", "name": "mds-b", "ipv4-address": "10.6.0.11"},
                            ],
                        },
                    )
                if command == "show-global-domain":
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={
                            "uid": "uid-global",
                            "name": "Global",
                            "domain-type": "global domain",
                            "servers": [
                                {
                                    "name": "global-a",
                                    "ipv4-address": "10.6.0.10",
                                    "active": True,
                                    "multi-domain-server": {"name": "mds-a", "ipv4-address": "10.6.0.10"},
                                }
                            ],
                        },
                    )
                return ApiCallResult(success=True, status_code=200, data={})

        ha_api = contract_checked(_HaMdsApi())
        warnings: list[str] = []
        orig_warn = dom_mod.logger.warning
        monkeypatch.setattr(dom_mod.logger, "warning", lambda msg, *a, **kw: warnings.append(str(msg)))
        _ = (arlogi, orig_warn)

        svc = DomainService(settings=settings, api=ha_api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
        domains = await svc.get_domains(mgmt_name=None, include_global=True, cache_mode="smart")

        # mds6b must NEVER have been queried during unscoped discovery because mds6a show-mdss covered 10.6.0.11
        assert [c[0] for c in ha_api.calls if c[0] == "mds6b"] == []
        by_name = {d.name: d for d in domains}
        assert len(domains) == 3
        assert by_name["Dom-A"].mgmt_name == "mds6a"
        assert by_name["Dom-B"].mgmt_name == "mds6b"
        assert by_name["Global"].mgmt_name == "mds6a"
        assert len(warnings) == 1
        assert "mds6a" in warnings[0] and "mds6b" in warnings[0]

        # Calling refresh_domains(None) again does not duplicate warnings and keeps deduplicated sync targets
        await svc.refresh_domains(mgmt_name=None, mode="force")
        assert len(warnings) == 1
        assert [c[0] for c in ha_api.calls if c[0] == "mds6b"] == []

        coord = DomainSyncCoordinator(
            settings=settings,
            api=ha_api,  # type: ignore[arg-type]
            cache=cache,
            lock_port=lock_port,
            domain_service=svc,
        )
        coord_targets = await coord.resolve_target_domains(mgmt_name=None, mode="cache")
        assert {(d.name, d.mgmt_name) for d in coord_targets} == {("Dom-A", "mds6a"), ("Dom-B", "mds6b")}

        # Signal 2 fallback (uid + active_ip match when active_mds_ip absent / fallback to primary)
        await cache.replace_domains(
            "mds6a",
            [DomainInfo(mgmt_name="mds6a", uid="shared-uid", name="Dom-C", active_ip="10.6.1.30")],
        )
        await cache.replace_domains(
            "mds6b",
            [DomainInfo(mgmt_name="mds6b", uid="shared-uid", name="Dom-C", active_ip="10.6.1.30")],
        )
        sig2_svc = DomainService(settings=settings, api=ha_api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
        sig2_domains = await sig2_svc.get_domains(mgmt_name=None, cache_mode="cache")
        assert [(d.name, d.mgmt_name) for d in sig2_domains] == [("Dom-C", "mds6a")]

        # Disabled flag preserves per-server rows without deduplication
        settings_off = settings.model_copy(update={"deduplicate_ha_mds_domains": False})
        svc_off = DomainService(settings=settings_off, api=ha_api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
        domains_off = await svc_off.get_domains(mgmt_name=None, cache_mode="cache")
        assert {(d.name, d.mgmt_name) for d in domains_off} == {("Dom-C", "mds6a"), ("Dom-C", "mds6b")}
    finally:
        await db.close()


@pytest.mark.spec("SCN-SESS-023-2")
@pytest.mark.asyncio
async def test_scn_sess_023_2_independent_mds_isolation_and_explicit_mgmt_name(contract_checked: Any) -> None:
    """SCN-SESS-023-2: Independent MDS servers stay isolated and explicit mgmt_name queries bypass deduplication."""
    from arodonata.core.models.domains import DomainInfo

    settings = ArodonataSettings(
        mgmt_names=["mds-ind-1", "mds-ind-2"],
        mgmt_servers=["10.10.0.10", "10.20.0.10"],
        api_keys=["k1", "k2"],
        deduplicate_ha_mds_domains=True,
    )
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = contract_checked(FakeApiPort())

        await cache.replace_domains(
            "mds-ind-1",
            [
                DomainInfo(
                    mgmt_name="mds-ind-1",
                    uid="uid-ind-corp-1",
                    name="Corp",
                    active_ip="10.10.1.5",
                    active_mds_ip="10.10.0.10",
                )
            ],
        )
        await cache.replace_domains(
            "mds-ind-2",
            [
                DomainInfo(
                    mgmt_name="mds-ind-2",
                    uid="uid-ind-corp-2",
                    name="Corp",
                    active_ip="10.20.1.5",
                    active_mds_ip="10.20.0.10",
                )
            ],
        )

        svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
        both = await svc.get_domains(mgmt_name=None, cache_mode="cache")
        assert {(d.mgmt_name, d.uid) for d in both} == {
            ("mds-ind-1", "uid-ind-corp-1"),
            ("mds-ind-2", "uid-ind-corp-2"),
        }

        # Explicit mgmt_name queries that specific HA peer directly even after cluster warning
        ha_settings = ArodonataSettings(
            mgmt_names=["mds6a", "mds6b"],
            mgmt_servers=["10.6.0.10", "10.6.0.11"],
            api_keys=["k1", "k2"],
            deduplicate_ha_mds_domains=True,
        )

        class _ExplicitApi(FakeApiPort):
            async def api_call(
                self,
                mgmt_name: str,
                command: str,
                payload: dict[str, Any] | None = None,
                *,
                domain: str | None = None,
                **kwargs: Any,
            ) -> ApiCallResult:
                self.calls.append((mgmt_name, command, payload, domain))
                if command == "show-domains":
                    return ApiCallResult(
                        success=True,
                        status_code=200,
                        data={"total": 1, "objects": [{"uid": "uid-d1", "name": "Dom1", "domain-type": "domain"}]},
                    )
                if command == "show-global-domain":
                    return ApiCallResult(success=False, status_code=404, error_message="missing")
                return ApiCallResult(success=True, status_code=200, data={})

        explicit_api = contract_checked(_ExplicitApi())
        ha_svc = DomainService(settings=ha_settings, api=explicit_api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
        ha_svc._mds_cluster_ips["mds6a"] = {"10.6.0.10", "10.6.0.11"}
        res_6b = await ha_svc.refresh_domains(mgmt_name="mds6b", mode="force")
        assert any(c[0] == "mds6b" and c[1] == "show-domains" for c in explicit_api.calls)
        assert [d.mgmt_name for d in res_6b] == ["mds6b"]
    finally:
        await db.close()


@pytest.mark.spec("SCN-SESS-023-3")
@pytest.mark.asyncio
async def test_scn_sess_023_3_show_global_domain_requires_explicit_selector() -> None:
    """SCN-SESS-023-3: show-global-domain discovery always dispatches a non-empty name/uid selector."""
    from arodonata.core.services._domain_discovery import fetch_global_domain_entry

    seen_payloads: list[dict[str, Any]] = []

    async def _exec(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
        if cmd == "show-global-domain":
            seen_payloads.append(dict(payload))
            if not (str(payload.get("name") or "").strip() or str(payload.get("uid") or "").strip()):
                return ApiCallResult(
                    success=False,
                    status_code=400,
                    error_code="err_validation_failed",
                    error_message="Missing parameter: name or uid required",
                )
            return ApiCallResult(
                success=True,
                status_code=200,
                data={"uid": "uid-global", "name": "Global", "domain-type": "global domain"},
            )
        return ApiCallResult(success=True, status_code=200, data={})

    dom = await fetch_global_domain_entry("mds1", _exec)
    dom_blank = await fetch_global_domain_entry("mds1", _exec, global_name="   ")
    assert dom is not None and dom.name == "Global"
    assert dom_blank is not None and dom_blank.name == "Global"
    assert len(seen_payloads) == 2
    for payload in seen_payloads:
        assert payload.get("name") == "Global"
        assert payload != {}


@pytest.mark.spec("SCN-SESS-025-1")
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "show_domains_result",
    [
        ApiCallResult(success=True, data={"objects": [], "total": 0}),
        ApiCallResult(
            success=False,
            status_code=400,
            error_code="generic_err_command_not_found",
            error_message="Command not supported on non-MDS server",
        ),
    ],
)
async def test_standalone_sms_synthesizes_smc_user_without_global(
    show_domains_result: ApiCallResult,
    contract_checked: Any,
) -> None:
    """Standalone SMS synthesizes `SMC User` (`uid='smc:<mgmt>'`) and skips `show-global-domain`."""
    from arodonata.core.context import SMC_USER_DOMAIN

    now = datetime(2026, 12, 12, 8, 0, 0)
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    api = contract_checked(FakeApiPort())
    api.queue_response("sms1", "show-domains", show_domains_result)

    settings = ArodonataSettings(mgmt_name="sms1", mgmt_ip="10.192.11.138", api_key="secret")
    service = DomainService(
        settings=settings,
        api=api,
        cache=cache,
        lock_port=lock_port,
        now_fn=lambda: now,
    )
    try:
        domains = await service.get_domains("sms1", include_global=True)
        assert len(domains) == 1
        dom = domains[0]
        assert dom.id == f"sms1:{SMC_USER_DOMAIN}"
        assert dom.uid == "smc:sms1"
        assert dom.name == SMC_USER_DOMAIN
        assert dom.is_global is False
        assert not any(call[1] == "show-global-domain" for call in api.calls)
    finally:
        await db.close()


@pytest.mark.spec("SCN-SESS-026-3")
async def test_discovery_and_login_agree_on_server_kind_for_standalone_and_mds() -> None:
    """SCN-SESS-026-3: Discovery and login agree on SMS (domainless, no Global) vs MDS server kind."""
    import hashlib
    import json
    from collections.abc import Mapping

    from arodonata import ArodonataClient
    from arodonata.adapters.checkpoint import AMgmtClient, TaskWaiter
    from arodonata.adapters.checkpoint.tls import TrustPolicy
    from arodonata.adapters.checkpoint.transport import (
        ApiTransport,
        PooledSocketEntry,
        RawHttpResponse,
        VerifiedConnectionPool,
    )
    from arodonata.core.context import SMC_USER_DOMAIN, SYSTEM_DOMAIN_KEY
    from arodonata.core.domain_target import ServerKind, server_kind
    from arodonata.testing import MDSM_DEFAULT, STANDALONE_SMS, FileReplayApiMock

    async def _run_kind(mgmt: str, mock: FileReplayApiMock) -> None:
        dummy_der = b"scn-sess-026-3-cert"
        fp = hashlib.sha256(dummy_der).hexdigest()

        async def sender(
            *,
            host: str,
            port: int,
            command: str,
            url: str,
            headers: dict[str, str],
            body: bytes,
            connect_timeout: float,
            read_timeout: float,
            reused_entry: PooledSocketEntry | None,
        ) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
            _ = (url, connect_timeout, read_timeout)
            payload = json.loads(body.decode("utf-8")) if body else {}
            res = await mock.api_call(mgmt, command, payload, sid=headers.get("X-chkp-sid"), wait_for_task=False)
            wire: dict[str, Any] = (
                dict(res.data)
                if res.success and isinstance(res.data, Mapping)
                else {"code": res.error_code or "err", "message": res.error_message or "err"}
            )
            entry = reused_entry or PooledSocketEntry(
                host=host, port=port, fingerprint=fp, protocol=object(), last_used_at=1.0
            )
            return RawHttpResponse(status=res.status_code, body=json.dumps(wire).encode("utf-8")), entry

        settings = ArodonataSettings(
            mgmt_name=mgmt,
            mgmt_ip="127.0.0.1",
            api_key="test-key",
            tls_trust="lab-memory",
            database_url="sqlite+aiosqlite:///:memory:",
            persist_sid_cache=False,
            login_throttle_window=0.01,
        )
        trust = TrustPolicy(mode="lab-memory", lab_env="1")
        transport = ApiTransport(
            settings=settings,
            trust_policy=trust,
            connection_pool=VerifiedConnectionPool(),
            peer_cert_getter=lambda _h, _p: dummy_der,
            request_sender=sender,
        )
        amgmt = AMgmtClient(
            settings=settings,
            transport=transport,
            trust_policy=trust,
            task_waiter=TaskWaiter(task_timeout=5.0, initial_delay=0.001, max_delay=0.01),
        )
        async with ArodonataClient(settings=settings, api=amgmt) as client:
            doms = await client.get_domains(mgmt, include_global=True)
            if mock.profile.kind == ServerKind.SMS:
                assert server_kind(doms) == ServerKind.SMS
                mock.assert_command_not_called("show-global-domain")
                assert (await client.api_call(mgmt, "show-hosts", domain=None)).success
                assert (await client.api_call(mgmt, "show-hosts", domain=SYSTEM_DOMAIN_KEY)).success
                assert (await client.api_call(mgmt, "show-hosts", domain=SMC_USER_DOMAIN)).success
                assert all("domain" not in (c.get("payload") or {}) for c in mock.get_calls(command="login"))
            else:
                assert server_kind(doms) == ServerKind.MDS
                assert (await client.api_call(mgmt, "show-hosts", domain="Branch")).success
                branch_logins = [
                    c for c in mock.get_calls(command="login") if (c.get("payload") or {}).get("domain") == "Branch"
                ]
                assert branch_logins

    await _run_kind("sms1", FileReplayApiMock(profile=STANDALONE_SMS))
    await _run_kind("mds1", FileReplayApiMock(profile=MDSM_DEFAULT))


@pytest.mark.spec("SCN-SESS-021-4")
async def test_malformed_or_contradictory_first_page_total_marks_discovery_partial() -> None:
    """SCN-SESS-021-4 (DA-003): malformed, contradictory, or marker-carrying totals without total mark show-domains partial."""
    from arodonata.core.services._domain_discovery import discover_mds_domains

    one_domain = {"uid": "d1", "name": "Corp", "type": "domain"}
    cases: list[tuple[str, dict[str, Any]]] = [
        ("non-integer total", {"total": "lots", "objects": [one_domain]}),
        ("bool total", {"total": True, "objects": [one_domain]}),
        ("negative total", {"total": -2, "objects": [one_domain]}),
        ("positive total with empty objects", {"total": 5, "objects": []}),
        ("zero total with objects", {"total": 0, "objects": [one_domain]}),
        ("missing total with from/to markers", {"objects": [one_domain], "from": 1, "to": 1}),
    ]
    for label, data in cases:

        async def _exec(_cmd: str, _payload: dict[str, Any], _data: dict[str, Any] = data) -> ApiCallResult:
            if _cmd == "show-domains":
                return ApiCallResult(success=True, data=_data)
            return ApiCallResult(success=True, data={"objects": []})

        disc = await discover_mds_domains("mds1", _exec, existing_domains=[])
        assert disc.is_partial is True, label
        assert disc.partial_error, label


@pytest.mark.spec("SCN-SESS-021-4")
async def test_full_first_page_without_total_marks_discovery_partial() -> None:
    """SCN-SESS-021-4 (DA-006): a full 500-entry first page without total is indistinguishable from truncation."""
    from arodonata.core.services._domain_discovery import discover_mds_domains

    full_page = [{"uid": f"d{i}", "name": f"Dom{i}", "type": "domain"} for i in range(500)]

    async def _exec(cmd: str, _payload: dict[str, Any]) -> ApiCallResult:
        if cmd == "show-domains":
            return ApiCallResult(success=True, data={"objects": full_page})
        return ApiCallResult(success=True, data={"objects": []})

    disc = await discover_mds_domains("mds1", _exec, existing_domains=[])
    assert disc.is_partial is True
    assert disc.partial_error is not None and "full page" in disc.partial_error


@pytest.mark.spec("SCN-SESS-021-4")
async def test_partial_empty_show_domains_never_synthesizes_smc_user_or_global(
    tmp_path: Path, contract_checked: Any
) -> None:
    """SCN-SESS-021-4 (DA-002): Contradictory empty `show-domains` never persists fake `SMC User`/`Global` rows."""
    from arodonata.core.context import SYSTEM_DOMAIN_KEY
    from arodonata.core.domain_target import ServerKind, server_kind
    from arodonata.core.models.domains import DomainInfo

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'partial_empty.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", domain_list_ttl=3600)
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="real-uid-1", name="Corp", active_ip="10.10.1.11")])

    seen_commands: list[str] = []

    class _ContradictoryEmptyApi:
        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **_kw: Any
        ) -> ApiCallResult:
            seen_commands.append(command)
            if command == "show-domains":
                return ApiCallResult(success=True, status_code=200, data={"total": 5, "objects": []})
            if command == "show-global-domain":
                return ApiCallResult(success=True, status_code=200, data={"uid": "g-uid", "name": "Global"})
            return ApiCallResult(success=True, status_code=200, data={})

    svc = DomainService(api=contract_checked(_ContradictoryEmptyApi()), cache=cache, settings=settings)  # type: ignore[arg-type]
    doms = await svc.get_domains("mds1", include_global=True, cache_mode="smart")

    names = [d.name for d in doms]
    assert "SMC User" not in names
    assert "Global" not in names
    assert all(not (d.uid or "").startswith("smc:") for d in doms)
    cached = await cache.get_domains("mds1", include_global=True)
    assert [d.name for d in cached] == ["Corp"]
    assert all(not (d.uid or "").startswith("smc:") for d in cached)
    assert server_kind(cached) == ServerKind.MDS
    assert "show-global-domain" not in seen_commands
    st = await cache.get_sync_state("mds1", SYSTEM_DOMAIN_KEY, "domains", "*")
    assert st is not None and st.status == "failed"
    await db.close()


@pytest.mark.spec("SCN-SESS-020-4")
def test_extract_mds_cluster_ips_covers_all_r8040_r82_mds_ip_key_variants() -> None:
    """SCN-SESS-020-4 (DA-023): Cluster IP extraction resolves `ip-address`, `ipv6-address`, flat, and name-ref variants."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.primitives import canonicalize_host
    from arodonata.core.services._domain_discovery import extract_mds_cluster_ips

    def _dom(servers: list[dict[str, Any]]) -> DomainInfo:
        return DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", servers=servers)

    domains = [
        _dom([{"name": "cma-a", "multi-domain-server": {"ip-address": "10.0.0.1"}}]),
        _dom([{"name": "cma-b", "multi-domain-server": {"ipv6-address": "2001:DB8::01"}}]),
        _dom([{"name": "cma-c", "multi-domain-server": "MDS-A"}]),
        _dom([{"name": "cma-d", "multi-domain-server": {"name": "mds-a"}}]),
        _dom([{"name": "cma-e", "multi-domain-server-ip": "10.0.0.9"}]),
    ]
    ips = extract_mds_cluster_ips(domains, {"MDS-A": "10.0.0.5"})
    assert {
        canonicalize_host("10.0.0.1"),
        canonicalize_host("2001:DB8::01"),
        canonicalize_host("10.0.0.9"),
        canonicalize_host("10.0.0.5"),
    } <= ips


@pytest.mark.spec("SCN-SESS-021-5")
async def test_domain_pagination_terminating_below_advertised_total_is_partial() -> None:
    """SCN-SESS-021-5 (DA-003): unique (uid, name) coverage below the advertised total ends pagination partial."""
    from arodonata.core.services._domain_discovery import discover_mds_domains

    async def _exec(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
        if cmd != "show-domains":
            return ApiCallResult(success=True, data={"objects": []})
        offset = int(payload.get("offset", 0))
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={
                    "total": 4,
                    "objects": [
                        {"uid": "d1", "name": "Dom1", "type": "domain"},
                        {"uid": "d2", "name": "Dom2", "type": "domain"},
                        {"uid": "d3", "name": "Dom3", "type": "domain"},
                    ],
                },
            )
        return ApiCallResult(success=True, data={"total": 4, "objects": ["not-a-dict"]})

    disc = await discover_mds_domains("mds1", _exec, existing_domains=[])
    assert disc.is_partial is True
    assert disc.partial_error is not None and "below the advertised total" in disc.partial_error
    assert len(disc.domains) == 3
