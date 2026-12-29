"""Multi-Domain Security Management (MDSM) discovery, Global domain synthesis, and TTL tracking.

Implements `DomainListRefreshTracker` and `DomainService`:
- Discovers and caches domains across configured management servers via `show-domains`.
- Synthesizes an explicit `Global` domain row (`show-global-domain` or fallback synthesis).
- Excludes `Global` domains by default (`include_global=False`) and includes them when `include_global=True`.
- Tracks each domain's `active_ip`, `active_mds_ip`, and `standby_ips`, and re-resolves on failover.
- Enforces the 1-hour domain list TTL (`domain_list_ttl = 3600` seconds) via `DomainListRefreshTracker`.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any, Protocol, assert_never

import arlogi

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import SMC_USER_DOMAIN, SYSTEM_DOMAIN_KEY
from arodonata.core.domain_target import (
    Cma,
    GlobalDomain,
    SmsLocal,
    SystemData,
    classify_domain_info,
)
from arodonata.core.errors import (
    ConfigurationError,
    DomainNotFoundError,
    LockAcquisitionError,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult, CacheMode, to_naive_utc, utc_now
from arodonata.core.models.domains import (
    DomainInfo,
    DomainSyncState,
    parse_domain_dict,
)
from arodonata.core.ports import ApiPort, DomainCachePort, LockPort, SyncStatePort
from arodonata.core.primitives import canonicalize_host
from arodonata.core.services._domain_discovery import (
    _raw_domains_need_mds_lookup,
    deduplicate_ha_mds_domains,
    discover_mds_domains,
    extract_mds_cluster_ips,
    fetch_global_domain_entry,
    fetch_mds_ip_map,
)
from arodonata.core.telemetry import span_attrs, traced


def _is_global_row(row: DomainInfo) -> bool:
    """Return `True` when `classify_domain_info(row)` resolves to `GlobalDomain`."""
    target = classify_domain_info(row)
    match target:
        case GlobalDomain():
            return True
        case SystemData() | Cma() | SmsLocal():
            return False
        case _:
            assert_never(target)


class _DomainServiceCachePort(DomainCachePort, SyncStatePort, Protocol):
    """Cache capabilities required by `DomainService`."""


logger = arlogi.get_logger(__name__)


class DomainListRefreshTracker:
    """Tracks per-server domain list freshness against the 1-hour (`domain_list_ttl`) TTL."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 3600.0,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._now: Callable[[], datetime] = lambda: to_naive_utc(now_fn())
        self._last_refreshed_at: dict[str, datetime] = {}
        self._last_failed_at: dict[str, datetime] = {}
        self._invalidated_servers: set[str] = set()
        self._invalidated_at: dict[str, datetime] = {}
        self._global_invalidated_at: datetime | None = None
        self._invalidation_counter: int = 0
        self._global_invalidated_seq: int = 0
        self._server_invalidated_seq: dict[str, int] = {}
        self._server_refreshed_seq: dict[str, int] = {}

    @property
    def ttl_seconds(self) -> float:
        """Configured domain list TTL in seconds (default 3600s / 1 hour)."""
        return self._ttl_seconds

    @property
    def invalidation_seq(self) -> int:
        """Current monotonic invalidation sequence counter."""
        return self._invalidation_counter

    def mark_refreshed(
        self,
        mgmt_name: str,
        refreshed_at: datetime | None = None,
        *,
        target_seq: int | None = None,
    ) -> datetime:
        """Record that `mgmt_name`'s domain list was refreshed at `refreshed_at`.

        When `target_seq` is provided and an invalidation occurred after `target_seq`
        (either globally or for `mgmt_name`), the mid-flight invalidation is preserved.
        """
        ts = to_naive_utc(refreshed_at) if refreshed_at is not None else self._now()
        if target_seq is not None:
            latest_inv_seq = max(self._global_invalidated_seq, self._server_invalidated_seq.get(mgmt_name, 0))
            if latest_inv_seq > target_seq:
                self._last_refreshed_at.pop(mgmt_name, None)
                return ts
        self._last_refreshed_at[mgmt_name] = ts
        self._last_failed_at.pop(mgmt_name, None)
        self._invalidated_servers.discard(mgmt_name)
        self._server_refreshed_seq[mgmt_name] = self._invalidation_counter
        return ts

    def mark_failed(self, mgmt_name: str, failed_at: datetime | None = None) -> datetime:
        """Record that `mgmt_name`'s domain discovery failed at `failed_at` (for retry cooldown)."""
        ts = to_naive_utc(failed_at) if failed_at is not None else self._now()
        self._last_failed_at[mgmt_name] = ts
        return ts

    def last_failed_at(self, mgmt_name: str) -> datetime | None:
        """Return the last recorded in-memory domain-discovery failure timestamp for `mgmt_name`."""
        return self._last_failed_at.get(mgmt_name)

    def invalidate(self, mgmt_name: str | None = None) -> None:
        """Invalidate the domain list TTL memo for `mgmt_name` (or all servers if `None`)."""
        self._invalidation_counter += 1
        inv_ts = self._now()
        if mgmt_name is None:
            self._last_refreshed_at.clear()
            self._last_failed_at.clear()
            self._invalidated_servers.clear()
            self._invalidated_at.clear()
            self._global_invalidated_at = inv_ts
            self._global_invalidated_seq = self._invalidation_counter
        else:
            self._last_refreshed_at.pop(mgmt_name, None)
            self._last_failed_at.pop(mgmt_name, None)
            self._invalidated_servers.add(mgmt_name)
            self._invalidated_at[mgmt_name] = inv_ts
            self._server_invalidated_seq[mgmt_name] = self._invalidation_counter

    def last_refreshed_at(self, mgmt_name: str) -> datetime | None:
        """Return the last recorded in-memory refresh timestamp for `mgmt_name`."""
        return self._last_refreshed_at.get(mgmt_name)

    def needs_refresh(
        self,
        mgmt_name: str,
        *,
        has_cached_domains: bool,
        persisted_synced_at: datetime | None = None,
        mode: CacheMode = "smart",
        ttl_override: float | None = None,
    ) -> bool:
        """Return `True` if `show-domains` should be re-fetched for `mgmt_name`."""
        if mode == "cache":
            return False
        if mode == "force":
            return True
        if not has_cached_domains:
            return True
        last_failed = self._last_failed_at.get(mgmt_name)
        if last_failed is not None and 0.0 <= (self._now() - last_failed).total_seconds() <= 5.0:
            return False
        if mgmt_name in self._invalidated_servers:
            return True

        eff_ttl = float(ttl_override) if ttl_override is not None else self._ttl_seconds
        ref_time_raw = self._last_refreshed_at.get(mgmt_name) or persisted_synced_at
        if ref_time_raw is None:
            return True
        ref_time = to_naive_utc(ref_time_raw)

        inv_candidates: list[tuple[datetime, int]] = []
        if self._global_invalidated_at is not None:
            inv_candidates.append((self._global_invalidated_at, self._global_invalidated_seq))
        srv_inv = self._invalidated_at.get(mgmt_name)
        if srv_inv is not None:
            inv_candidates.append((srv_inv, self._server_invalidated_seq.get(mgmt_name, 0)))
        if inv_candidates:
            max_inv_ts, max_inv_seq = max(inv_candidates, key=lambda pair: (pair[0], pair[1]))
            if ref_time < max_inv_ts or self._server_refreshed_seq.get(mgmt_name, 0) < max_inv_seq:
                return True

        age = (self._now() - ref_time).total_seconds()
        return age >= eff_ttl


class DomainService:
    """Discovers, caches, and resolves MDSM domains (`show-domains`, `Global`, failover IPs)."""

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        api: ApiPort,
        cache: _DomainServiceCachePort,
        lock_port: LockPort | None = None,
        tracker: DomainListRefreshTracker | None = None,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._api = api
        self._cache = cache
        self._lock_port = lock_port
        self._now: Callable[[], datetime] = lambda: to_naive_utc(now_fn())
        self._tracker = tracker or DomainListRefreshTracker(
            ttl_seconds=float(settings.domain_list_ttl),
            now_fn=self._now,
        )
        self._refresh_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._mds_cluster_ips: dict[str, set[str]] = {}
        self._warned_ha_clusters: set[tuple[str, ...]] = set()

    @property
    def tracker(self) -> DomainListRefreshTracker:
        """Return the underlying `DomainListRefreshTracker`."""
        return self._tracker

    def resolve_mgmt_names(self, mgmt_name: str | None = None) -> list[str]:
        """Return the target management server name(s)."""
        servers = self._settings.servers
        if mgmt_name is not None:
            if mgmt_name not in servers:
                raise ConfigurationError(
                    f"Unknown management server {mgmt_name!r}. Configured servers: {sorted(servers.keys())}."
                )
            return [mgmt_name]
        return list(servers.keys())

    def _warn_ha_cluster_once(self, cluster: tuple[str, ...]) -> None:
        if cluster in self._warned_ha_clusters:
            return
        self._warned_ha_clusters.add(cluster)
        logger.warning(
            f"Detected MDS HA cluster peers {', '.join(cluster)}; deduplicating shared domains to active MDS owners "
            "(set deduplicate_ha_mds_domains=False to query every peer independently).",
            ha_cluster_peers=list(cluster),
        )

    def _is_covered_ha_peer(self, m_name: str, discovered_cluster_ips: set[str]) -> bool:
        if not self._settings.deduplicate_ha_mds_domains or not discovered_cluster_ips:
            return False
        ep = self._settings.servers.get(m_name)
        host_ip = canonicalize_host(ep.host) if ep is not None else ""
        if host_ip and host_ip in discovered_cluster_ips:
            return True
        peer_ips = self._mds_cluster_ips.get(m_name)
        return bool(peer_ips and (peer_ips & discovered_cluster_ips))

    def _deduplicate_unscoped_domains(
        self,
        domains: list[DomainInfo],
        target_mgmts: Sequence[str],
    ) -> list[DomainInfo]:
        if not self._settings.deduplicate_ha_mds_domains or len(target_mgmts) <= 1 or not domains:
            return domains
        deduped, clusters = deduplicate_ha_mds_domains(
            domains,
            self._settings.servers,
            mds_cluster_ips_by_mgmt=self._mds_cluster_ips,
        )
        for cluster in clusters:
            self._warn_ha_cluster_once(cluster)
        return deduped

    async def _refresh_target_mgmts(
        self,
        target_mgmts: Sequence[str],
        *,
        mgmt_name: str | None,
        mode: CacheMode,
        ttl_override: float | None = None,
    ) -> None:
        dedup_enabled = mgmt_name is None and self._settings.deduplicate_ha_mds_domains and len(target_mgmts) > 1
        covered_cluster_ips: set[str] = set()
        peer_owners: dict[str, str] = {}
        for m_name in target_mgmts:
            if dedup_enabled and self._is_covered_ha_peer(m_name, covered_cluster_ips):
                ep = self._settings.servers.get(m_name)
                host_ip = canonicalize_host(ep.host) if ep is not None else ""
                primary = peer_owners.get(host_ip)
                if primary:
                    self._warn_ha_cluster_once((primary, m_name))
                continue
            await self._ensure_server_domains_fresh(
                m_name,
                mode=mode,
                ttl_override=ttl_override,
            )
            if dedup_enabled:
                m_ips = self._mds_cluster_ips.get(m_name, set())
                covered_cluster_ips.update(m_ips)
                for ip in m_ips:
                    peer_owners.setdefault(ip, m_name)

    @traced
    async def get_domains(
        self,
        mgmt_name: str | None = None,
        *,
        include_global: bool = False,
        cache_mode: CacheMode = "smart",
        cache_ttl: float | None = None,
    ) -> list[DomainInfo]:
        """Return domains for `mgmt_name` (or all configured servers), refreshing when stale.

        Never triggers implicit background object-cache warm-up.
        """
        span_attrs(mgmt_name=mgmt_name, include_global=include_global, cache_mode=cache_mode)
        target_mgmts = self.resolve_mgmt_names(mgmt_name)

        if cache_mode != "cache":
            await self._refresh_target_mgmts(
                target_mgmts,
                mgmt_name=mgmt_name,
                mode=cache_mode,
                ttl_override=cache_ttl,
            )

        if mgmt_name is not None:
            return await self._cache.get_domains(mgmt_name, include_global=include_global)

        all_domains = await self._cache.get_domains(None, include_global=include_global)
        if target_mgmts:
            allowed = set(target_mgmts)
            filtered = [d for d in all_domains if d.mgmt_name in allowed]
        else:
            filtered = all_domains
        return self._deduplicate_unscoped_domains(filtered, target_mgmts)

    @traced
    async def get_domain(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        cache_mode: CacheMode = "smart",
    ) -> DomainInfo:
        """Resolve a single `DomainInfo` by `(mgmt_name, domain_name)`, refreshing once if missing."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, cache_mode=cache_mode)
        cached = await self._cache.get_domain(mgmt_name, domain_name)
        if cached is not None and cache_mode != "force":
            return cached

        if cache_mode != "cache":
            await self.refresh_domains(mgmt_name=mgmt_name, mode="force" if cached is None else cache_mode)
            cached = await self._cache.get_domain(mgmt_name, domain_name)
            if cached is not None:
                return cached

        known = [d.name for d in await self._cache.get_domains(mgmt_name, include_global=True)]
        raise DomainNotFoundError(
            f"Domain {domain_name!r} not found on management server {mgmt_name!r}. Known domains: {known}."
        )

    @traced
    async def refresh_domains(
        self,
        mgmt_name: str | None = None,
        *,
        mode: CacheMode = "force",
        include_global: bool = False,
    ) -> list[DomainInfo]:
        """Explicitly refresh the domain list for `mgmt_name` (or all configured servers)."""
        span_attrs(mgmt_name=mgmt_name, mode=mode, include_global=include_global)
        target_mgmts = self.resolve_mgmt_names(mgmt_name)
        await self._refresh_target_mgmts(target_mgmts, mgmt_name=mgmt_name, mode=mode)
        if mgmt_name is not None:
            return await self._cache.get_domains(mgmt_name, include_global=include_global)
        all_domains = await self._cache.get_domains(None, include_global=include_global)
        if target_mgmts:
            allowed = set(target_mgmts)
            all_domains = [d for d in all_domains if d.mgmt_name in allowed]
        return self._deduplicate_unscoped_domains(all_domains, target_mgmts)

    @traced
    async def refresh_domain_failover(
        self,
        mgmt_name: str,
        domain_name: str,
    ) -> DomainInfo | None:
        """Re-query the MDS system domain to update `active_ip` and `active_mds_ip` after a failover."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name)
        await self._discover_server_domains(mgmt_name)
        return await self._cache.get_domain(mgmt_name, domain_name)

    async def _ensure_server_domains_fresh(
        self,
        mgmt_name: str,
        *,
        mode: CacheMode = "smart",
        ttl_override: float | None = None,
    ) -> None:
        existing = await self._cache.get_domains(mgmt_name, include_global=True)
        sync_state = await self._cache.get_sync_state(mgmt_name, SYSTEM_DOMAIN_KEY, "domains", "*")
        persisted_synced_at = sync_state.synced_at if (sync_state is not None and sync_state.status == "ok") else None

        if not self._tracker.needs_refresh(
            mgmt_name,
            has_cached_domains=bool(existing),
            persisted_synced_at=persisted_synced_at,
            mode=mode,
            ttl_override=ttl_override,
        ):
            return

        async with self._refresh_locks[mgmt_name]:
            existing = await self._cache.get_domains(mgmt_name, include_global=True)
            sync_state = await self._cache.get_sync_state(mgmt_name, SYSTEM_DOMAIN_KEY, "domains", "*")
            persisted_synced_at = (
                sync_state.synced_at if (sync_state is not None and sync_state.status == "ok") else None
            )
            if not self._tracker.needs_refresh(
                mgmt_name,
                has_cached_domains=bool(existing),
                persisted_synced_at=persisted_synced_at,
                mode=mode,
                ttl_override=ttl_override,
            ):
                return

            if self._lock_port is not None:
                lock_key = f"sync:{mgmt_name}:{SYSTEM_DOMAIN_KEY}:domains"
                try:
                    async with self._lock_port.lock(lock_key, ttl_seconds=60.0):
                        await self._discover_server_domains(mgmt_name)
                except LockAcquisitionError as exc:
                    logger.debug(
                        f"Domain discovery lock busy for '{mgmt_name}', using cached domains: {exc}",
                        mgmt_name=mgmt_name,
                    )
                    return
            else:
                await self._discover_server_domains(mgmt_name)

    async def _discover_server_domains(self, mgmt_name: str) -> list[DomainInfo]:
        """Execute `show-domains` and `show-global-domain` on `mgmt_name` and persist results."""
        servers = self._settings.servers
        endpoint = servers.get(mgmt_name)
        default_host = endpoint.host if endpoint is not None else None
        now = self._now()
        pre_discovery_seq = self._tracker.invalidation_seq
        logger.debug(
            f"Discovering domains on '{mgmt_name}' ({default_host or mgmt_name})...",
            mgmt_name=mgmt_name,
            host=default_host or mgmt_name,
        )

        from arodonata.core.services.sync.probe import collect_known_sids

        existing_domains = await self._cache.get_domains(mgmt_name, include_global=True)
        known_sids = await collect_known_sids(self._cache, mgmt_name, api=self._api) or None

        async def _get_known_sids() -> list[str] | None:
            refreshed = await collect_known_sids(self._cache, mgmt_name, api=self._api)
            merged = list(dict.fromkeys([*(refreshed or ()), *(known_sids or ())]))
            return merged or None

        async def _exec_cmd(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
            return await self._api.api_call(mgmt_name, cmd, payload, domain=None)

        discovery = await discover_mds_domains(
            mgmt_name,
            _exec_cmd,
            existing_domains=existing_domains,
            default_host=default_host,
            use_default_host_on_parse=True,
            fallback_uid=True,
            need_mdss_for_global=False,
            now_fn=self._now,
            known_sids=known_sids,
            get_known_sids=_get_known_sids,
            log=logger,
        )
        res = discovery.res
        fallback_failed_res = discovery.fallback_failed_res
        is_single_domain = discovery.is_single_domain
        discovered = list(discovery.domains)
        mds_ip_by_name = discovery.mds_ip_by_name
        mds_ip_by_domain = discovery.mds_ip_by_domain
        cluster_ips = extract_mds_cluster_ips(discovered, mds_ip_by_name)
        if cluster_ips:
            self._mds_cluster_ips[mgmt_name] = cluster_ips

        # If show-domains succeeded with no objects, or failed because server is single-domain SmartCenter,
        # synthesize the default single-domain entry if no user domains were returned.
        if not discovered and not res.success and not is_single_domain:
            post_known = await collect_known_sids(self._cache, mgmt_name, api=self._api) or known_sids
            err_summary = redact_sid(res.error_message or f"HTTP {res.status_code}", known_sids=post_known)
            if fallback_failed_res is not None:
                fb_summary = redact_sid(
                    fallback_failed_res.error_message or f"HTTP {fallback_failed_res.status_code}",
                    known_sids=post_known,
                )
                err_summary = (
                    f"{err_summary} (standard fallback failed: "
                    f"{fallback_failed_res.error_code or fallback_failed_res.status_code} - {fb_summary})"
                )
            logger.warning(
                f"Domain discovery via show-domains failed on '{mgmt_name}' ({default_host or mgmt_name}): "
                f"{res.error_code or res.status_code} - {err_summary}",
                mgmt_name=mgmt_name,
                host=default_host or mgmt_name,
                error_code=res.error_code or str(res.status_code),
                error_message=err_summary,
            )
            # Record failure in domain_sync_state while preserving prior synced_at and existing cached domains
            self._tracker.mark_failed(mgmt_name, now)
            prior_state = await self._cache.get_sync_state(mgmt_name, SYSTEM_DOMAIN_KEY, "domains", "*")
            await self._cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name=mgmt_name,
                    domain_name=SYSTEM_DOMAIN_KEY,
                    scope="domains",
                    item_type="*",
                    last_published_at=prior_state.last_published_at if prior_state is not None else None,
                    synced_at=prior_state.synced_at if prior_state is not None else None,
                    status="failed",
                    object_count=prior_state.object_count if prior_state is not None else 0,
                    last_error=err_summary,
                )
            )
            return existing_domains

        # DA-002 (SCN-SESS-021-4): Partial or contradictory discovery must short-circuit BEFORE any
        # standalone `SMC User` or fallback `Global` synthesis so synthetic rows are never persisted
        # onto an MDS whose `show-domains` listing was incomplete or self-contradictory.
        if discovery.is_partial:
            refreshed_partial = await collect_known_sids(self._cache, mgmt_name, api=self._api)
            post_known = list(dict.fromkeys([*(refreshed_partial or ()), *(known_sids or ())])) or None
            partial_msg = redact_sid(
                discovery.partial_error or "show-domains pagination incomplete",
                known_sids=post_known,
            )
            logger.warning(
                f"Partial domain discovery on '{mgmt_name}' ({default_host or mgmt_name}): {partial_msg}",
                mgmt_name=mgmt_name,
                host=default_host or mgmt_name,
                error_message=partial_msg,
            )
            if discovered:
                await self._cache.upsert_domains(discovered)
            self._tracker.mark_failed(mgmt_name, now)
            prior_state = await self._cache.get_sync_state(mgmt_name, SYSTEM_DOMAIN_KEY, "domains", "*")
            await self._cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name=mgmt_name,
                    domain_name=SYSTEM_DOMAIN_KEY,
                    scope="domains",
                    item_type="*",
                    last_published_at=prior_state.last_published_at if prior_state is not None else None,
                    synced_at=prior_state.synced_at if prior_state is not None else None,
                    status="failed",
                    object_count=prior_state.object_count if prior_state is not None else len(existing_domains),
                    last_error=partial_msg,
                )
            )
            return await self._cache.get_domains(mgmt_name, include_global=True)

        is_synthesized_smc = False
        if not discovered:
            is_synthesized_smc = True
            discovered.append(
                DomainInfo(
                    id=f"{mgmt_name}:{SMC_USER_DOMAIN}",
                    mgmt_name=mgmt_name,
                    uid=f"smc:{mgmt_name}",
                    name=SMC_USER_DOMAIN,
                    domain_type="domain",
                    active_ip=default_host,
                    active_mds_ip=default_host,
                    standby_ips=[],
                    servers=[],
                    is_global=False,
                    raw_data={"name": SMC_USER_DOMAIN, "type": "domain"},
                    updated_at=now,
                )
            )

        # Ensure an explicit Global domain row is present (`show-global-domain` or synthesized)
        has_global = any(_is_global_row(d) for d in discovered)
        if not has_global and not is_synthesized_smc:
            global_dom = await self._fetch_or_synthesize_global_domain(
                mgmt_name,
                default_host=default_host,
                mds_ip_by_name=mds_ip_by_name,
                mds_ip_by_domain=mds_ip_by_domain,
            )
            discovered.append(global_dom)

        if discovery.saw_objects_list or discovery.is_single_domain:
            await self._cache.replace_domains(mgmt_name, discovered)
        else:
            await self._cache.upsert_domains(discovered)
        refreshed_at = self._tracker.mark_refreshed(mgmt_name, now, target_seq=pre_discovery_seq)
        await self._cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name=mgmt_name,
                domain_name=SYSTEM_DOMAIN_KEY,
                scope="domains",
                item_type="*",
                last_published_at=refreshed_at,
                synced_at=refreshed_at,
                status="ok",
                object_count=len(discovered),
                last_error=None,
            )
        )
        logger.debug(
            f"Cached {len(discovered)} domain(s) for '{mgmt_name}'.",
            mgmt_name=mgmt_name,
            count=len(discovered),
        )
        return discovered

    async def _fetch_mds_ip_map(
        self,
        mgmt_name: str,
        *,
        domain_mds_out: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Query `show-mdss` on the system domain to map MDS member names to IP addresses."""
        return await fetch_mds_ip_map(
            lambda cmd, payload: self._api.api_call(mgmt_name, cmd, payload, domain=None),
            domain_mds_out=domain_mds_out,
        )

    async def _fetch_or_synthesize_global_domain(
        self,
        mgmt_name: str,
        *,
        default_host: str | None = None,
        mds_ip_by_name: dict[str, str] | None = None,
        mds_ip_by_domain: dict[str, str] | None = None,
    ) -> DomainInfo:
        """Query `show-global-domain` or synthesize a canonical `Global` `DomainInfo` row."""
        now = self._now()
        eff_mds_ips = dict(mds_ip_by_name or {})
        eff_domain_mds_ips = dict(mds_ip_by_domain or {})

        async def _exec_global(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
            return await self._api.api_call(mgmt_name, cmd, payload, domain=None)

        dom = await fetch_global_domain_entry(
            mgmt_name,
            _exec_global,
            default_host=default_host,
            mds_ip_by_name=eff_mds_ips,
            mds_ip_by_domain=eff_domain_mds_ips,
            now_fn=self._now,
            require_uid=True,
            fallback_uid=True,
        )
        if dom is not None:
            if not eff_mds_ips and not eff_domain_mds_ips and _raw_domains_need_mds_lookup([{"servers": dom.servers}]):
                fetched_domain_mds: dict[str, str] = {}
                fetched_ips = await self._fetch_mds_ip_map(mgmt_name, domain_mds_out=fetched_domain_mds)
                if fetched_ips or fetched_domain_mds:
                    raw_with_ips = dict(dom.raw_data)
                    raw_with_ips.setdefault("name", "Global")
                    raw_with_ips["is_global"] = True
                    dom = parse_domain_dict(
                        mgmt_name,
                        raw_with_ips,
                        default_host=default_host,
                        mds_ip_by_name=fetched_ips,
                        mds_ip_by_domain=fetched_domain_mds,
                        now_fn=self._now,
                    ).model_copy(update={"name": "Global", "is_global": True, "domain_type": "global"})
            return dom

        return DomainInfo(
            id=f"{mgmt_name}:Global",
            mgmt_name=mgmt_name,
            uid=f"global:{mgmt_name}",
            name="Global",
            domain_type="global",
            active_ip=default_host,
            active_mds_ip=default_host,
            standby_ips=[],
            servers=[],
            is_global=True,
            raw_data={"name": "Global", "type": "global"},
            updated_at=now,
        )


__all__ = [
    "DomainListRefreshTracker",
    "DomainService",
    "SYSTEM_DOMAIN_KEY",
    "parse_domain_dict",
]
