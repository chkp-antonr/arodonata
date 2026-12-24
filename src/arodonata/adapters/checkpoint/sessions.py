"""Session lifecycle, hybrid/dynamic authentication, failover resolution, and stale session cleanup.

Implements `LoginCoordinator` and re-exports `SessionCleaner`, domain parser,
response classifiers, and shared `logger`:
- Persists shared read-only session identifiers (`sid`) in `sid_cache`, reuses unexpired
  SIDs (`age < session_expire_seconds`), and immediately evicts a SID on session expiration
  error or when `keepalive` returns `success=False`.
- Supports static (`api_key`, `credential`), hybrid, and `"dynamic"` authentication via
  `contextvars` (`AuthContext`) and `AuthProvider` (with fast-fail `InvalidCredentialsError`,
  credential eviction, and `on_auth_failed` notification).
- Serializes logins per MDS member (`active_mds_ip`) via `LoginGate`, waits
  `login_throttle_window` (`70s`) on Check Point login throttling (bounded by `login_max_wait`),
  and retries transient database revision/lock conditions (`Database revision is in progress`).
- Re-resolves domain `active_ip` and `active_mds_ip` from the MDS system domain on failover.
- Cleans up stale sessions via `SessionCleaner`.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from contextlib import suppress
from datetime import datetime, timedelta
from typing import Protocol, assert_never

from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy
from arodonata.adapters.checkpoint.rate_limiter import LoginGate, RateLimiter
from arodonata.adapters.checkpoint.response_classifiers import (
    is_failover_or_unreachable_result,
    is_invalid_credentials_result,
    is_login_throttled_result,
    is_max_sessions_exceeded_result,
    is_session_expired_result,
    is_transient_revision_lock_result,
    parse_domain_entry,
)
from arodonata.adapters.checkpoint.session_cleaner import SessionCleaner
from arodonata.adapters.checkpoint.session_credentials import (
    build_login_payload,
    handle_invalid_credentials,
    is_sid_entry_fresh,
    is_sid_entry_usable,
    resolve_auth_credentials,
)
from arodonata.adapters.checkpoint.target_resolver import (
    PinnedTarget,
    _canonicalize_host,
    _is_ip_literal,
    _resolve_hostname_ips,
    collect_trusted_hosts,
    fetch_domain_topology_from_mds,
    logger,
    resolve_default_target_ips,
    resolve_failover_domain_ip,
    resolve_tls_identity_host,
    validate_explicit_server_ip,
)
from arodonata.adapters.checkpoint.transport import ApiTransport, derive_session_pool_scope
from arodonata.core.config import ArodonataSettings, ServerEndpointConfig
from arodonata.core.context import (
    SYSTEM_DOMAIN_KEY,  # kept only for cache/lock storage keys & legacy export
    AuthContext,
    UserContext,
    get_user_context,
    normalize_domain_key,
)
from arodonata.core.domain_target import (
    Cma,
    DomainTarget,
    GlobalDomain,
    SmsLocal,
    SystemData,
    classify_domain_key,
)
from arodonata.core.errors import (
    ApiTimeoutError,
    AuthenticationError,
    ConfigurationError,
    RateLimitTimeoutError,
    ServerIdentityError,
    TransportError,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult, utc_now
from arodonata.core.models.domains import DomainInfo, SIDCacheEntry, resolve_domain_mds_host
from arodonata.core.ports import AuthProvider, DomainCachePort, SidCachePort
from arodonata.core.primitives import canonicalize_host
from arodonata.core.telemetry import span_attrs, traced


class _LoginCachePort(DomainCachePort, SidCachePort, Protocol):
    """Combined domain + SID cache port required by `LoginCoordinator`."""


SYSTEM_DOMAIN_SENTINEL = SYSTEM_DOMAIN_KEY


def _is_non_system_target(target: DomainTarget) -> bool:
    """Return `True` when `target` represents a non-`SystemData` login or routing target."""
    match target:
        case SystemData():
            return False
        case GlobalDomain() | Cma() | SmsLocal():
            return True
        case _:
            assert_never(target)


class LoginCoordinator:
    """Coordinates read-only `sid_cache` reuse, dedicated write sessions, per-MDS-member
    login gating, throttle recovery (`70s`), dynamic credential resolution, and active
    domain failover IP re-resolution.
    """

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        transport: ApiTransport,
        cache: _LoginCachePort,
        login_gate: LoginGate,
        rate_limiter: RateLimiter,
        auth_provider: AuthProvider | None = None,
        session_cleaner: SessionCleaner | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        now_fn: Callable[[], datetime] = utc_now,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._cache = cache
        self._login_gate = login_gate
        self._rate_limiter = rate_limiter
        self._auth_provider = auth_provider
        self._session_cleaner = session_cleaner
        self._monotonic = monotonic_fn
        self._now = now_fn
        self._sleep = sleep_fn

        self._domain_login_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._evicted_auth_identities: set[tuple[str, str]] = set()
        self._resolved_principals: dict[tuple[str, str], str] = {}
        self._active_dedicated_sids: dict[tuple[str, str], str] = {}
        self._dedicated_tls_identity_hosts: dict[tuple[str, str], str] = {}
        self._readonly_tls_identity_hosts: dict[tuple[str, str], str] = {}
        self._known_mds_ips: dict[str, set[str]] = defaultdict(set)
        self._cleaning_max_sessions: set[str] = set()
        self._memory_sids: dict[str, SIDCacheEntry] = {}
        self._pinned_targets_by_sid: dict[tuple[str, str], PinnedTarget] = {}
        self._prevalidated_ro_targets: dict[tuple[str, str, str], PinnedTarget] = {}
        self._in_flight_logout_sids: set[tuple[str, str]] = set()

    def _identity_key(self, auth: AuthContext) -> str:
        """Derive credential identity key bound to programmatic `settings.sid_cache_encryption_key` (`DA-027`)."""
        return auth.identity_key_for(self._settings.sid_cache_encryption_key)

    def _forget_sid_metadata(self, mgmt_name: str, sid: str, *, force: bool = False) -> None:
        """Prune raw-SID pinned-target, read-only TLS identity, and prevalidated-target entries (`DA-032`)."""
        if not sid:
            return
        if not force and (
            (mgmt_name, sid) in self._in_flight_logout_sids or (mgmt_name, sid) in self._active_dedicated_sids
        ):
            return
        self._pinned_targets_by_sid.pop((mgmt_name, sid), None)
        self._readonly_tls_identity_hosts.pop((mgmt_name, sid), None)
        for key in [k for k in self._prevalidated_ro_targets if k[0] == mgmt_name and k[1] == sid]:
            self._prevalidated_ro_targets.pop(key, None)

    async def get_cached_sid(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        auth_identity: str | None = None,
    ) -> SIDCacheEntry | None:
        """Fetch a cached shared read-only SID entry from DB or in-memory store (`persist_sid_cache=False`)."""
        if not self._settings.persist_sid_cache:
            if auth_identity is not None:
                entry = self._memory_sids.get(f"{mgmt_name}:{domain_name}:{auth_identity}")
                return entry if (entry is not None and entry.auth_identity == auth_identity) else None
            entry = self._memory_sids.get(f"{mgmt_name}:{domain_name}")
            if entry is not None:
                return entry
            matches = [
                e for e in self._memory_sids.values() if e.mgmt_name == mgmt_name and e.domain_name == domain_name
            ]
            if not matches:
                return None
            return max(matches, key=lambda e: e.last_used_at)
        return await self._cache.get_sid(mgmt_name, domain_name, auth_identity=auth_identity)

    async def upsert_cached_sid(self, entry: SIDCacheEntry) -> None:
        """Persist a cached shared read-only SID entry to DB or in-memory store (`persist_sid_cache=False`)."""
        if not self._settings.persist_sid_cache:
            key = entry.id or (
                f"{entry.mgmt_name}:{entry.domain_name}:{entry.auth_identity}"
                if entry.auth_identity is not None
                else f"{entry.mgmt_name}:{entry.domain_name}"
            )
            prev = self._memory_sids.get(key)
            self._memory_sids[key] = entry.model_copy(update={"id": key})
            if prev is not None and prev.sid and prev.sid != entry.sid:
                self._forget_sid_metadata(entry.mgmt_name, prev.sid)
            return
        prev_db: SIDCacheEntry | None = None
        with suppress(Exception):
            prev_db = await self._cache.get_sid(entry.mgmt_name, entry.domain_name, auth_identity=entry.auth_identity)
        await self._cache.upsert_sid(entry)
        if prev_db is not None and prev_db.sid and prev_db.sid != entry.sid:
            self._forget_sid_metadata(entry.mgmt_name, prev_db.sid)

    async def evict_cached_sid(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        auth_identity: str | None = None,
        row_id: str | None = None,
    ) -> bool:
        """Evict a cached shared read-only SID entry from DB or in-memory store (`persist_sid_cache=False`)."""
        if not self._settings.persist_sid_cache:
            evicted_sids: list[str] = []
            if row_id is not None:
                popped = self._memory_sids.pop(row_id, None)
                if popped is not None:
                    evicted_sids.append(popped.sid)
            elif auth_identity is not None:
                popped = self._memory_sids.pop(f"{mgmt_name}:{domain_name}:{auth_identity}", None)
                if popped is not None:
                    evicted_sids.append(popped.sid)
            else:
                for k in [
                    key
                    for key, val in self._memory_sids.items()
                    if val.mgmt_name == mgmt_name and val.domain_name == domain_name and val.auth_identity is None
                ]:
                    popped = self._memory_sids.pop(k, None)
                    if popped is not None:
                        evicted_sids.append(popped.sid)
            for sid_val in evicted_sids:
                self._forget_sid_metadata(mgmt_name, sid_val)
            return bool(evicted_sids)
        evicted_db_sids: list[str] = []
        with suppress(Exception):
            if row_id is not None:
                for existing in await self._cache.list_sids(mgmt_name=mgmt_name):
                    if existing.id == row_id and existing.sid:
                        evicted_db_sids.append(existing.sid)
            elif auth_identity is not None:
                existing_one = await self._cache.get_sid(mgmt_name, domain_name, auth_identity=auth_identity)
                if existing_one is not None and existing_one.sid:
                    evicted_db_sids.append(existing_one.sid)
            else:
                for existing in await self._cache.list_sids(mgmt_name=mgmt_name):
                    if existing.domain_name == domain_name and existing.auth_identity is None and existing.sid:
                        evicted_db_sids.append(existing.sid)
        removed = await self._cache.evict_sid(mgmt_name, domain_name, auth_identity=auth_identity, row_id=row_id)
        for sid_val in evicted_db_sids:
            self._forget_sid_metadata(mgmt_name, sid_val)
        return removed

    async def list_cached_sids(self, mgmt_name: str | None = None) -> list[SIDCacheEntry]:
        """List cached shared read-only SIDs from DB or in-memory store (`persist_sid_cache=False`)."""
        if not self._settings.persist_sid_cache:
            if mgmt_name is None:
                return list(self._memory_sids.values())
            return [e for e in self._memory_sids.values() if e.mgmt_name == mgmt_name]
        return await self._cache.list_sids(mgmt_name=mgmt_name)

    async def list_known_sids(self, mgmt_name: str | None = None) -> list[str]:
        """Return deduplicated active read-only (DB or in-memory) and dedicated SIDs for redaction."""
        sids: list[str] = []
        for entry in await self.list_cached_sids(mgmt_name=mgmt_name):
            if entry.sid and entry.sid not in sids:
                sids.append(entry.sid)
        for m_name, sid_val in self._active_dedicated_sids:
            if (mgmt_name is None or m_name == mgmt_name) and sid_val and sid_val not in sids:
                sids.append(sid_val)
        return sids

    @staticmethod
    def _nonsecret_auth_fallback(auth: AuthContext) -> str:
        """Return non-secret fallback label when no username has been resolved yet."""
        if auth.user_id and auth.user_id.strip():
            uid = auth.user_id.strip()
            if not (auth.api_key and uid.startswith("static:")):
                return uid
        return "api_key"

    def _resolve_principal_label(self, mgmt_name: str, auth: AuthContext) -> str:
        """Return non-secret administrator name (or 'api_key' before first login) for logs; never returns secrets."""
        if auth.username and auth.username.strip():
            return auth.username.strip()
        cached_name = self._resolved_principals.get((mgmt_name, self._identity_key(auth)))
        if cached_name:
            return cached_name
        return self._nonsecret_auth_fallback(auth)

    @property
    def active_dedicated_sids(self) -> dict[tuple[str, str], str]:
        """Mapping of `(mgmt_name, sid) -> server_ip` for open dedicated write sessions."""
        return dict(self._active_dedicated_sids)

    def bind_session_cleaner(self, cleaner: SessionCleaner) -> None:
        """Attach `SessionCleaner` for max-sessions recovery."""
        self._session_cleaner = cleaner

    def get_tls_identity_host(self, mgmt_name: str, sid: str) -> str | None:
        """Return remembered hostname-pin identity for `(mgmt_name, sid)` if any."""
        return self._dedicated_tls_identity_hosts.get((mgmt_name, sid)) or self._readonly_tls_identity_hosts.get(
            (mgmt_name, sid)
        )

    def get_server_endpoint(self, mgmt_name: str) -> ServerEndpointConfig:
        """Resolve `ServerEndpointConfig` for `mgmt_name` from `ArodonataSettings`."""
        servers = self._settings.servers
        if mgmt_name in servers:
            return servers[mgmt_name]
        if len(servers) == 1 and not mgmt_name:
            return next(iter(servers.values()))
        raise ConfigurationError(
            f"Unknown management server {mgmt_name!r}. Configured servers: {sorted(servers.keys())}."
        )

    async def _list_known_sid_server_ips(self, mgmt_name: str) -> list[str]:
        """List known `server_ip` endpoints for `mgmt_name` without decrypting persisted SID tokens."""
        if not self._settings.persist_sid_cache:
            return [e.server_ip for e in self._memory_sids.values() if e.mgmt_name == mgmt_name and e.server_ip]
        list_ips = getattr(self._cache, "list_sid_server_ips", None)
        if callable(list_ips):
            return list(await list_ips(mgmt_name=mgmt_name))
        return [e.server_ip for e in await self._cache.list_sids(mgmt_name=mgmt_name) if e.server_ip]

    async def _collect_trusted_hosts(
        self,
        mgmt_name: str,
        endpoint_host: str,
    ) -> tuple[set[str], list[DomainInfo]]:
        """Collect canonicalized trusted host/IP strings and cached `DomainInfo` rows for `mgmt_name`."""
        return await collect_trusted_hosts(
            cache=self._cache,
            known_mds_ips=self._known_mds_ips.get(mgmt_name, set()),
            active_dedicated_sids=self._active_dedicated_sids,
            mgmt_name=mgmt_name,
            endpoint_host=endpoint_host,
            list_sid_server_ips_fn=self._list_known_sid_server_ips,
        )

    def _peer_address_policy(self) -> PeerAddressPolicy | None:
        """Return active `PeerAddressPolicy` from the bound transport, if any."""
        policy = getattr(self._transport, "peer_address_policy", None)
        return policy if isinstance(policy, PeerAddressPolicy) else None

    async def resolve_target_ips(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        explicit_server_ip: str | None = None,
    ) -> tuple[str, str, int]:
        """Resolve `(server_ip, active_mds_ip, port)` for `(mgmt_name, domain)`."""
        endpoint = self.get_server_endpoint(mgmt_name)
        peer_policy = self._peer_address_policy()
        if explicit_server_ip:
            return await validate_explicit_server_ip(
                mgmt_name=mgmt_name,
                domain=domain,
                explicit_server_ip=explicit_server_ip,
                endpoint=endpoint,
                collect_hosts_fn=self._collect_trusted_hosts,
                refresh_domain_fn=self.refresh_domain_active_ip,
                peer_address_policy=peer_policy,
            )

        dom_key = normalize_domain_key(domain)
        raw_target = endpoint.host
        raw_mds = endpoint.host
        if _is_non_system_target(classify_domain_key(dom_key, None)):
            cached_dom = await self._cache.get_domain(mgmt_name, dom_key)
            if cached_dom is not None:
                raw_target = cached_dom.active_ip or endpoint.host
                raw_mds = resolve_domain_mds_host(cached_dom, endpoint.host)

        return await resolve_default_target_ips(
            raw_target,
            raw_mds,
            endpoint.port,
            peer_address_policy=peer_policy,
        )

    async def resolve_pinned_target(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        explicit_server_ip: str | None = None,
        sid: str | None = None,
        cached_entry: SIDCacheEntry | None = None,
    ) -> PinnedTarget:
        """Resolve pinned target IP, MDS rate-limit IP, port, TLS identity host, and default-endpoint flag."""
        endpoint = self.get_server_endpoint(mgmt_name)
        dom_key = normalize_domain_key(domain)
        peer_policy = self._peer_address_policy()

        if explicit_server_ip:
            target_ip, mds_ip, port = await self.resolve_target_ips(
                mgmt_name,
                domain,
                explicit_server_ip=explicit_server_ip,
            )
            tls_identity_host = resolve_tls_identity_host(explicit_server_ip, target_ip)
            used_default_endpoint = canonicalize_host(explicit_server_ip) == canonicalize_host(endpoint.host)
        else:
            raw_target = endpoint.host
            raw_mds = endpoint.host
            used_default_endpoint = True
            if _is_non_system_target(classify_domain_key(dom_key, None)):
                cached_dom = await self._cache.get_domain(mgmt_name, dom_key)
                if cached_dom is not None:
                    if cached_dom.active_ip:
                        raw_target = cached_dom.active_ip
                        used_default_endpoint = canonicalize_host(raw_target) == canonicalize_host(endpoint.host)
                    raw_mds = resolve_domain_mds_host(cached_dom, endpoint.host)
            target_ip, mds_ip, port = await resolve_default_target_ips(
                raw_target,
                raw_mds,
                endpoint.port,
                peer_address_policy=peer_policy,
            )
            tls_identity_host = resolve_tls_identity_host(raw_target, target_ip)

        if tls_identity_host is None and sid:
            canon_explicit = canonicalize_host(explicit_server_ip) if explicit_server_ip else None
            canon_target = canonicalize_host(target_ip)
            dedicated_ip = self._active_dedicated_sids.get((mgmt_name, sid))
            dedicated_tls_host = self._dedicated_tls_identity_hosts.get((mgmt_name, sid))
            if dedicated_tls_host and (
                canon_explicit is None
                or canon_explicit in {canonicalize_host(x) for x in (dedicated_ip, dedicated_tls_host, target_ip) if x}
            ):
                tls_identity_host = resolve_tls_identity_host(dedicated_tls_host, target_ip)
            if (
                tls_identity_host is None
                and cached_entry is not None
                and cached_entry.tls_identity_host
                and (
                    canon_explicit is None
                    or canon_explicit
                    in {
                        canonicalize_host(x)
                        for x in (cached_entry.server_ip, cached_entry.tls_identity_host, target_ip)
                        if x
                    }
                )
            ):
                tls_identity_host = resolve_tls_identity_host(cached_entry.tls_identity_host, target_ip)
            if tls_identity_host is None and (canon_explicit is None or canon_explicit == canon_target):
                stored_tls_host = self.get_tls_identity_host(mgmt_name, sid)
                if stored_tls_host:
                    tls_identity_host = resolve_tls_identity_host(stored_tls_host, target_ip)

        return PinnedTarget(
            target_ip=target_ip,
            mds_ip=mds_ip,
            port=port,
            tls_identity_host=tls_identity_host,
            used_default_endpoint=used_default_endpoint,
        )

    def get_pinned_target_for_sid(self, mgmt_name: str, sid: str) -> PinnedTarget | None:
        """Return retained `PinnedTarget` metadata for `(mgmt_name, sid)` if cached in memory."""
        return self._pinned_targets_by_sid.get((mgmt_name, sid))

    async def resolve_internal_session_target(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        session_ip: str | None = None,
        sid: str | None = None,
        explicit_server_ip: str | None = None,
    ) -> PinnedTarget:
        """Resolve pinned endpoint for an internal session without redundant `list_sids()` or DNS checks.

        Caller-supplied `explicit_server_ip` values always run `REQ-SESS-008` validation (reusing
        a `PinnedTarget` validated in `get_readonly_session()` for the same call when present).
        """
        if explicit_server_ip is not None:
            if sid:
                pre = self._prevalidated_ro_targets.pop((mgmt_name, sid, explicit_server_ip), None)
                if pre is not None:
                    return pre
            return await self.resolve_pinned_target(
                mgmt_name,
                domain,
                explicit_server_ip=explicit_server_ip,
                sid=sid,
            )

        endpoint = self.get_server_endpoint(mgmt_name)
        dom_key = normalize_domain_key(domain)
        cached_pinned = self._pinned_targets_by_sid.get((mgmt_name, sid)) if sid else None

        raw_target = session_ip or (cached_pinned.target_ip if cached_pinned is not None else endpoint.host)
        raw_mds = endpoint.host
        if _is_non_system_target(classify_domain_key(dom_key, None)):
            cached_dom = await self._cache.get_domain(mgmt_name, dom_key)
            if cached_dom is not None:
                raw_mds = resolve_domain_mds_host(cached_dom, endpoint.host)

        peer_policy = self._peer_address_policy()
        if _is_ip_literal(raw_target):
            target_ip = canonicalize_host(raw_target)
            cleaned_mds = raw_mds.strip()
            canon_mds = canonicalize_host(cleaned_mds)
            if _is_ip_literal(cleaned_mds):
                mds_ip = canon_mds
            elif canon_mds == target_ip:
                mds_ip = target_ip
            elif (
                cached_pinned is not None
                and canonicalize_host(endpoint.host) == canon_mds
                and _is_ip_literal(cached_pinned.mds_ip)
            ):
                mds_ip = cached_pinned.mds_ip
            else:
                _, mds_ip, _ = await resolve_default_target_ips(
                    target_ip,
                    raw_mds,
                    endpoint.port,
                    peer_address_policy=peer_policy,
                )
            port = endpoint.port
        else:
            target_ip, mds_ip, port = await resolve_default_target_ips(
                raw_target,
                raw_mds,
                endpoint.port,
                peer_address_policy=peer_policy,
            )

        tls_identity_host = self.get_tls_identity_host(mgmt_name, sid) if sid else None
        if tls_identity_host is not None:
            tls_identity_host = resolve_tls_identity_host(tls_identity_host, target_ip)
        elif cached_pinned is not None and canonicalize_host(cached_pinned.target_ip) == canonicalize_host(target_ip):
            tls_identity_host = cached_pinned.tls_identity_host
        elif not _is_ip_literal(raw_target):
            tls_identity_host = resolve_tls_identity_host(raw_target, target_ip)

        if peer_policy is not None:
            target_ip = peer_policy.validate_peer_ip(
                target_ip,
                host=tls_identity_host or raw_target,
                port=port,
            )
            mds_ip = peer_policy.validate_peer_ip(
                mds_ip,
                host=raw_mds,
                port=port,
            )

        return PinnedTarget(
            target_ip=target_ip,
            mds_ip=mds_ip,
            port=port,
            tls_identity_host=tls_identity_host,
            used_default_endpoint=canonicalize_host(raw_target) == canonicalize_host(endpoint.host),
        )

    async def resolve_credentials(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        explicit_auth: AuthContext | None = None,
    ) -> AuthContext:
        """Resolve authentication credentials from explicit override, `contextvars`, `AuthProvider`, or static settings."""
        endpoint = self.get_server_endpoint(mgmt_name)
        return await resolve_auth_credentials(
            mgmt_name=mgmt_name,
            domain=domain,
            settings=self._settings,
            endpoint=endpoint,
            auth_provider=self._auth_provider,
            evicted_identities=self._evicted_auth_identities,
            explicit_auth=explicit_auth,
        )

    def has_static_credentials(self, mgmt_name: str | None = None) -> bool:
        """Return `True` if static startup credentials exist for `mgmt_name` (or all configured servers)."""
        if self._settings.auth_mode == "dynamic":
            return False
        if mgmt_name is not None:
            endpoint = self.get_server_endpoint(mgmt_name)
            return bool(endpoint.api_key or (self._settings.username and self._settings.password))
        return self._settings.auth_mode in ("api_key", "credential")

    def now(self) -> datetime:
        """Return the current UTC timestamp using the coordinator's injected clock."""
        return self._now()

    def has_dynamic_auth_provider(self) -> bool:
        """Return `True` if a fallback `AuthProvider` callback is configured."""
        return self._auth_provider is not None

    def is_sid_entry_fresh(self, entry: SIDCacheEntry) -> bool:
        """Return `True` if `entry` is still fresh.

        When `expires_at` is present it takes precedence (`now < expires_at`); otherwise the sliding window applies,
        i.e. the age since `last_used_at` (falling back to `created_at`) is below `session_expire_seconds`.
        """
        return is_sid_entry_fresh(
            entry,
            now=self._now(),
            session_expire_seconds=self._settings.session_expire_seconds,
        )

    def _is_sid_entry_usable(self, entry: SIDCacheEntry, auth: AuthContext) -> bool:
        """Return `True` if `entry` is fresh and belongs to the exact same credential identity (`C4`)."""
        return is_sid_entry_usable(
            entry,
            auth,
            now=self._now(),
            session_expire_seconds=self._settings.session_expire_seconds,
            sid_cache_encryption_key=self._settings.sid_cache_encryption_key,
        )

    @traced
    async def get_readonly_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        server_ip: str | None = None,
        force_new: bool = False,
    ) -> tuple[str, str]:
        """Return `(sid, server_ip)` for a shared read-only session, reusing `arodonata_sid_cache` when fresh."""
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, force_new=force_new)

        validated_ip: str | None = None
        prevalidated_target: PinnedTarget | None = None
        if server_ip:
            prevalidated_target = await self.resolve_pinned_target(
                mgmt_name,
                domain,
                explicit_server_ip=server_ip,
            )
            validated_ip = prevalidated_target.target_ip

        auth = await self.resolve_credentials(mgmt_name, domain)
        identity = self._identity_key(auth)
        lock_key = f"{mgmt_name}:{dom_key}:{identity}"

        if not force_new:
            cached = await self.get_cached_sid(mgmt_name, dom_key, auth_identity=identity)
            if cached is not None and self._is_sid_entry_usable(cached, auth):
                if cached.tls_identity_host:
                    self._readonly_tls_identity_hosts[(mgmt_name, cached.sid)] = cached.tls_identity_host
                if prevalidated_target is not None:
                    self._prevalidated_ro_targets[(mgmt_name, cached.sid, server_ip or "")] = prevalidated_target
                span_attrs(sid_reused=True)
                return cached.sid, (validated_ip or cached.server_ip)

        async with self._domain_login_locks[lock_key]:
            if not force_new:
                cached = await self.get_cached_sid(mgmt_name, dom_key, auth_identity=identity)
                if cached is not None and self._is_sid_entry_usable(cached, auth):
                    if cached.tls_identity_host:
                        self._readonly_tls_identity_hosts[(mgmt_name, cached.sid)] = cached.tls_identity_host
                    if prevalidated_target is not None:
                        self._prevalidated_ro_targets[(mgmt_name, cached.sid, server_ip or "")] = prevalidated_target
                    span_attrs(sid_reused=True)
                    return cached.sid, (validated_ip or cached.server_ip)

            sid, resolved_ip, session_uid, tls_identity_host = await self._perform_gated_login_with_tls(
                mgmt_name,
                domain,
                auth=auth,
                explicit_server_ip=server_ip,
                prevalidated_target=prevalidated_target,
                read_only=True,
            )
            if tls_identity_host:
                self._readonly_tls_identity_hosts[(mgmt_name, sid)] = tls_identity_host
            if prevalidated_target is not None and server_ip:
                self._prevalidated_ro_targets[(mgmt_name, sid, server_ip)] = prevalidated_target
            now = self._now()
            entry = SIDCacheEntry(
                id=f"{mgmt_name}:{dom_key}:{identity}",
                mgmt_name=mgmt_name,
                domain_name=dom_key,
                sid=sid,
                server_ip=resolved_ip,
                tls_identity_host=tls_identity_host,
                session_uid=session_uid,
                auth_identity=identity,
                created_at=now,
                last_used_at=now,
                expires_at=now + timedelta(seconds=self._settings.session_expire_seconds),
            )
            await self.upsert_cached_sid(entry)
            span_attrs(sid_reused=False, server_ip=resolved_ip)
            return sid, resolved_ip

    @traced
    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
        server_ip: str | None = None,
        allow_max_sessions_cleanup: bool = True,
    ) -> tuple[str, str, str | None]:
        """Open an isolated dedicated session outside `sid_cache`, returning `(sid, server_ip, session_uid)`."""
        resolved_auth = await self.resolve_credentials(mgmt_name, domain, explicit_auth=auth)
        resolved_user = user or get_user_context()
        eff_name = session_name or (resolved_user.session_name if resolved_user else None)
        eff_desc = session_description or (resolved_user.session_description if resolved_user else None)

        sid, resolved_ip, session_uid, tls_identity_host = await self._perform_gated_login_with_tls(
            mgmt_name,
            domain,
            auth=resolved_auth,
            explicit_server_ip=server_ip,
            session_name=eff_name,
            session_description=eff_desc,
            read_only=False,
            allow_max_sessions_cleanup=allow_max_sessions_cleanup,
        )
        self._active_dedicated_sids[(mgmt_name, sid)] = resolved_ip
        if tls_identity_host:
            self._dedicated_tls_identity_hosts[(mgmt_name, sid)] = tls_identity_host
        return sid, resolved_ip, session_uid

    async def _perform_gated_login(
        self,
        mgmt_name: str,
        domain: str | None,
        *,
        auth: AuthContext,
        explicit_server_ip: str | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
        read_only: bool = False,
        allow_max_sessions_cleanup: bool = True,
    ) -> tuple[str, str, str | None]:
        """Authenticate against Check Point under `LoginGate` with throttle and transient retry handling."""
        sid, resolved_ip, session_uid, _tls_identity_host = await self._perform_gated_login_with_tls(
            mgmt_name,
            domain,
            auth=auth,
            explicit_server_ip=explicit_server_ip,
            session_name=session_name,
            session_description=session_description,
            read_only=read_only,
            allow_max_sessions_cleanup=allow_max_sessions_cleanup,
        )
        return sid, resolved_ip, session_uid

    async def _perform_gated_login_with_tls(
        self,
        mgmt_name: str,
        domain: str | None,
        *,
        auth: AuthContext,
        explicit_server_ip: str | None = None,
        prevalidated_target: PinnedTarget | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
        read_only: bool = False,
        allow_max_sessions_cleanup: bool = True,
    ) -> tuple[str, str, str | None, str | None]:
        """Authenticate under `LoginGate` and return `(sid, target_ip, session_uid, tls_identity_host)`."""
        dom_key = normalize_domain_key(domain)
        endpoint = self.get_server_endpoint(mgmt_name)
        pinned = prevalidated_target or await self.resolve_pinned_target(
            mgmt_name,
            domain,
            explicit_server_ip=explicit_server_ip,
        )
        target_ip = pinned.target_ip
        mds_ip = pinned.mds_ip
        port = pinned.port
        tls_identity_host = pinned.tls_identity_host
        used_default_endpoint = pinned.used_default_endpoint

        cached_domains = await self._cache.get_domains(mgmt_name, include_global=True)
        target = classify_domain_key(dom_key, cached_domains)

        payload = build_login_payload(
            session_timeout=self._settings.session_timeout,
            auth=auth,
            target=target,
            session_name=session_name,
            session_description=session_description,
            read_only=read_only,
        )

        deadline = self._monotonic() + float(self._settings.login_max_wait)
        transient_delay = 2.0
        cleaned_max_sessions = False
        failover_attempted = False
        transport_retries = 0
        max_transport_retries = 1

        while True:
            rem_wait = max(0.1, deadline - self._monotonic())
            transport_exc: Exception | None = None
            res: ApiCallResult | None = None

            async with self._login_gate.acquire(mds_ip, wait_timeout=rem_wait):
                try:
                    res = await self._transport.execute(
                        target_ip,
                        "login",
                        payload,
                        port=port,
                        timeout=self._settings.login_timeout,
                        tls_identity_host=tls_identity_host,
                    )
                except ServerIdentityError:
                    raise
                except (ApiTimeoutError, TransportError) as exc:
                    transport_exc = exc

            # Handle transport / timeout errors OUTSIDE LoginGate so refresh_domain_active_ip
            # and backoff sleep never hold or deadlock LoginGate(mds_ip) (C7, W4, W5)
            if transport_exc is not None:
                is_post_send = bool(getattr(transport_exc, "request_sent", False)) or (
                    isinstance(transport_exc, ApiTimeoutError) and transport_exc.phase == "read"
                )
                if is_post_send:
                    if isinstance(transport_exc, ApiTimeoutError) and transport_exc.phase == "read":
                        principal = self._resolve_principal_label(mgmt_name, auth)
                        self._login_gate.record_cooldown(mds_ip, transient_delay, principal=principal)
                        logger.warning(
                            f"Login to '{mgmt_name}:{dom_key}' ({target_ip}) timed out waiting for response "
                            f"(recorded {transient_delay:.1f}s cooldown, user={principal!r}): {transport_exc}",
                            mgmt_name=mgmt_name,
                            domain=dom_key,
                            target_ip=target_ip,
                        )
                    else:
                        logger.warning(
                            f"Login to '{mgmt_name}:{dom_key}' ({target_ip}) failed after transmitting request: "
                            f"{transport_exc}",
                            mgmt_name=mgmt_name,
                            domain=dom_key,
                            target_ip=target_ip,
                        )
                    raise AuthenticationError(
                        f"Login to {mgmt_name!r} ({dom_key!r} at {target_ip}) failed after transmitting request: "
                        f"{transport_exc}"
                    ) from transport_exc
                if (
                    not failover_attempted
                    and _is_non_system_target(target)
                    and explicit_server_ip is None
                    and not used_default_endpoint
                ):
                    failover_attempted = True
                    switched = await resolve_failover_domain_ip(
                        mgmt_name=mgmt_name,
                        dom_key=dom_key,
                        target_ip=target_ip,
                        require_change=True,
                        reason="switched after transport error",
                        refresh_domain_fn=self.refresh_domain_active_ip,
                        default_mds_ip=endpoint.host,
                    )
                    if switched is not None:
                        switched_target, _switched_mds = switched
                        switched_pinned = await self.resolve_pinned_target(
                            mgmt_name,
                            domain,
                            explicit_server_ip=switched_target,
                        )
                        target_ip = switched_pinned.target_ip
                        mds_ip = switched_pinned.mds_ip
                        port = switched_pinned.port
                        tls_identity_host = switched_pinned.tls_identity_host
                        used_default_endpoint = switched_pinned.used_default_endpoint
                        transport_retries = 0
                        transient_delay = 2.0
                        continue
                if transport_retries >= max_transport_retries or self._monotonic() + transient_delay >= deadline:
                    logger.warning(
                        f"Login to '{mgmt_name}:{dom_key}' ({target_ip}) failed: {transport_exc}",
                        mgmt_name=mgmt_name,
                        domain=dom_key,
                        target_ip=target_ip,
                    )
                    raise AuthenticationError(
                        f"Login to {mgmt_name!r} ({dom_key!r} at {target_ip}) timed out or failed: {transport_exc}"
                    ) from transport_exc
                transport_retries += 1
                logger.warning(
                    f"Login to '{mgmt_name}:{dom_key}' ({target_ip}) failed ({transport_exc}); "
                    f"retrying in {transient_delay:.1f}s.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                    target_ip=target_ip,
                )
                await self._sleep(transient_delay)
                transient_delay = min(15.0, transient_delay * 2.0)
                continue

            assert res is not None
            if res.success:
                sid = str(res.data.get("sid") or "")
                if not sid:
                    raise AuthenticationError(
                        f"Login to {mgmt_name!r} ({dom_key!r}) succeeded without returning a 'sid'."
                    )
                resolved_user = res.data.get("user-name")
                auth_id = self._identity_key(auth)
                if isinstance(resolved_user, str) and resolved_user.strip():
                    self._resolved_principals[(mgmt_name, auth_id)] = resolved_user.strip()
                session_uid = res.data.get("uid")
                self._evicted_auth_identities.discard((mgmt_name, auth_id))
                self._pinned_targets_by_sid[(mgmt_name, sid)] = PinnedTarget(
                    target_ip=target_ip,
                    mds_ip=mds_ip,
                    port=port,
                    tls_identity_host=tls_identity_host,
                    used_default_endpoint=used_default_endpoint,
                )
                return sid, target_ip, (str(session_uid) if session_uid else None), tls_identity_host

            # 1. Fast-fail on invalid credentials (never retry)
            if is_invalid_credentials_result(res):
                await self._handle_invalid_credentials(mgmt_name, dom_key, auth, res)

            # 2. Check Point per-IP login rate limit / throttling -> record shared gate cooldown & wait (W4)
            if is_login_throttled_result(res):
                wait_sec = float(self._settings.login_throttle_window)
                principal = self._resolve_principal_label(mgmt_name, auth)
                self._login_gate.record_cooldown(mds_ip, wait_sec, principal=principal)
                if self._monotonic() + wait_sec > deadline:
                    raise AuthenticationError(
                        f"Login to {mgmt_name!r} ({dom_key!r}) throttled and exceeded login_max_wait="
                        f"{self._settings.login_max_wait}s: {res.error_message}"
                    )
                logger.warning(
                    f"Login to '{mgmt_name}:{dom_key}' ({mds_ip}, user='{principal}') throttled by server; "
                    f"waiting {wait_sec:.0f}s before retry.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                    mds_ip=mds_ip,
                    user=principal,
                    cooldown_seconds=wait_sec,
                )
                await self._sleep(wait_sec)
                continue

            # 3. Active domain server failover or cold domain IP resolution -> re-query MDS system domain
            if (
                not failover_attempted
                and _is_non_system_target(target)
                and explicit_server_ip is None
                and (is_failover_or_unreachable_result(res) or used_default_endpoint)
            ):
                failover_attempted = True
                switched = await resolve_failover_domain_ip(
                    mgmt_name=mgmt_name,
                    dom_key=dom_key,
                    target_ip=target_ip,
                    require_change=False,
                    reason="resolved",
                    refresh_domain_fn=self.refresh_domain_active_ip,
                    default_mds_ip=endpoint.host,
                )
                if switched is not None:
                    switched_target, _switched_mds = switched
                    switched_pinned = await self.resolve_pinned_target(
                        mgmt_name,
                        domain,
                        explicit_server_ip=switched_target,
                    )
                    target_ip = switched_pinned.target_ip
                    mds_ip = switched_pinned.mds_ip
                    port = switched_pinned.port
                    tls_identity_host = switched_pinned.tls_identity_host
                    used_default_endpoint = switched_pinned.used_default_endpoint
                    continue

            # 4. Max sessions refusal -> trigger SessionCleaner once (guarded against recursion) if available
            if (
                allow_max_sessions_cleanup
                and not cleaned_max_sessions
                and mgmt_name not in self._cleaning_max_sessions
                and is_max_sessions_exceeded_result(res)
                and self._session_cleaner is not None
            ):
                cleaned_max_sessions = True
                logger.debug(
                    f"Max open sessions reached on '{mgmt_name}:{dom_key}'; running session cleanup.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                )
                self._cleaning_max_sessions.add(mgmt_name)
                try:
                    cleaned = await self._session_cleaner.cleanup_server_sessions(
                        mgmt_name,
                        domain=dom_key,
                        auth=auth,
                    )
                finally:
                    self._cleaning_max_sessions.discard(mgmt_name)
                if cleaned:
                    continue

            # 5. Transient database revision / lock condition -> retry with backoff within login_max_wait
            if is_transient_revision_lock_result(res):
                if self._monotonic() + transient_delay > deadline:
                    raise AuthenticationError(
                        f"Login to {mgmt_name!r} ({dom_key!r}) exceeded login_max_wait="
                        f"{self._settings.login_max_wait}s waiting for database revision: {res.error_message}"
                    )
                await self._sleep(transient_delay)
                transient_delay = min(15.0, transient_delay * 2.0)
                continue

            raise AuthenticationError(
                f"Login to {mgmt_name!r} ({dom_key!r} at {target_ip}) failed: "
                f"{res.error_message or f'HTTP {res.status_code}'}"
            )

    async def _handle_invalid_credentials(
        self,
        mgmt_name: str,
        dom_key: str,
        auth: AuthContext,
        res: ApiCallResult,
    ) -> None:
        """Immediately evict cached SID and credentials, notify `AuthProvider`, and raise `InvalidCredentialsError`."""
        await handle_invalid_credentials(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            auth=auth,
            res=res,
            cache=self._cache,
            settings=self._settings,
            auth_provider=self._auth_provider,
            evicted_identities=self._evicted_auth_identities,
            evict_sid_fn=self.evict_cached_sid,
        )

    @traced
    async def refresh_domain_active_ip(self, mgmt_name: str, domain_name: str) -> DomainInfo | None:
        """Query the MDS system domain (`show-domains` / `show-global-domain` / `show-mdss`) to update `active_ip` and `active_mds_ip`."""
        endpoint = self.get_server_endpoint(mgmt_name)
        span_attrs(mgmt_name=mgmt_name, domain=domain_name)

        async def _resolve_sys_identity() -> str | None:
            with suppress(Exception):
                return self._identity_key(await self.resolve_credentials(mgmt_name, None))
            return None

        return await fetch_domain_topology_from_mds(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            endpoint=endpoint,
            transport=self._transport,
            cache=self._cache,
            rate_limiter=self._rate_limiter,
            settings=self._settings,
            known_mds_ips=self._known_mds_ips[mgmt_name],
            get_readonly_session_fn=self.get_readonly_session,
            resolve_identity_fn=_resolve_sys_identity,
            evict_sid_fn=self.evict_cached_sid,
        )

    @traced
    async def keepalive_sid(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        sid: str | None = None,
        server_ip: str | None = None,
    ) -> bool:
        """Send `keepalive` for a cached or explicit session; immediately evict from `sid_cache` on failure."""
        dom_key = normalize_domain_key(domain)
        cached: SIDCacheEntry | None = None
        if sid:
            for entry in await self.list_cached_sids(mgmt_name=mgmt_name):
                if entry.sid == sid:
                    cached = entry
                    break
        else:
            try:
                resolved_identity = self._identity_key(await self.resolve_credentials(mgmt_name, domain))
            except Exception:
                return False
            cached = await self.get_cached_sid(mgmt_name, dom_key, auth_identity=resolved_identity)
        target_sid = sid or (cached.sid if cached is not None else None)
        if not target_sid:
            return False

        dedicated_ip = self._active_dedicated_sids.get((mgmt_name, target_sid)) if sid else None
        raw_target_ip = server_ip or (cached.server_ip if cached is not None else dedicated_ip)
        pinned = await self.resolve_pinned_target(
            mgmt_name,
            domain,
            explicit_server_ip=raw_target_ip,
            sid=target_sid,
            cached_entry=cached,
        )
        target_ip, mds_ip, port, tls_identity_host = (
            pinned.target_ip,
            pinned.mds_ip,
            pinned.port,
            pinned.tls_identity_host,
        )

        try:
            async with self._rate_limiter.slot(mds_ip):
                res = await self._transport.execute(
                    target_ip,
                    "keepalive",
                    {},
                    port=port,
                    sid=target_sid,
                    timeout=self._settings.api_timeout,
                    tls_identity_host=tls_identity_host,
                )
        except ServerIdentityError:
            raise
        except RateLimitTimeoutError:
            return False
        except TransportError as exc:
            if exc.request_sent and cached is not None and cached.sid == target_sid:
                await self.evict_cached_sid(
                    mgmt_name,
                    cached.domain_name,
                    auth_identity=cached.auth_identity,
                    row_id=cached.id or None,
                )
            return False
        except Exception:
            if cached is not None and cached.sid == target_sid:
                await self.evict_cached_sid(
                    mgmt_name,
                    cached.domain_name,
                    auth_identity=cached.auth_identity,
                    row_id=cached.id or None,
                )
            return False

        if not res.success:
            if cached is not None and cached.sid == target_sid:
                await self.evict_cached_sid(
                    mgmt_name,
                    cached.domain_name,
                    auth_identity=cached.auth_identity,
                    row_id=cached.id or None,
                )
            return False

        if cached is not None and cached.sid == target_sid:
            now = self._now()
            updated = cached.model_copy(
                update={
                    "last_used_at": now,
                    "expires_at": now + timedelta(seconds=self._settings.session_expire_seconds),
                }
            )
            await self.upsert_cached_sid(updated)
        return True

    @traced
    async def sweep_keepalives(self, mgmt_name: str | None = None) -> dict[str, bool]:
        """Run a coalesced background keepalive sweep across cached read-only sessions."""
        sweep_key = f"keepalive:{mgmt_name or '*'}"

        async def _do_sweep() -> dict[str, bool]:
            entries = await self.list_cached_sids(mgmt_name=mgmt_name)
            outcomes: dict[str, bool] = {}
            for entry in entries:
                ok = await self.keepalive_sid(
                    entry.mgmt_name,
                    entry.domain_name,
                    sid=entry.sid,
                    server_ip=entry.server_ip,
                )
                outcomes[entry.id] = ok
            return outcomes

        return await self._rate_limiter.run_coalesced_keepalive(sweep_key, _do_sweep)

    @traced
    async def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> bool:
        """Log out a specific session identifier and remove it from `arodonata_sid_cache` / dedicated tracking (`W7`)."""
        if not sid:
            return False
        logout_key = (mgmt_name, sid)
        self._in_flight_logout_sids.add(logout_key)
        matching_entries: list[SIDCacheEntry] = []
        logout_succeeded = False
        try:
            dedicated_ip = self._active_dedicated_sids.get(logout_key)
            cached_entries = await self.list_cached_sids(mgmt_name=mgmt_name)
            matching_entries = [entry for entry in cached_entries if entry.sid == sid]
            cached_entry = matching_entries[0] if matching_entries else None
            explicit_ip = server_ip or dedicated_ip or (cached_entry.server_ip if cached_entry is not None else None)
            pinned = await self.resolve_pinned_target(
                mgmt_name,
                explicit_server_ip=explicit_ip,
                sid=sid,
                cached_entry=cached_entry,
            )
            target_ip, mds_ip, port, tls_identity_host = (
                pinned.target_ip,
                pinned.mds_ip,
                pinned.port,
                pinned.tls_identity_host,
            )

            for entry in matching_entries:
                await self.evict_cached_sid(
                    entry.mgmt_name,
                    entry.domain_name,
                    auth_identity=entry.auth_identity,
                    row_id=entry.id or None,
                )

            scope = derive_session_pool_scope(sid)
            self._transport.connection_pool.close_session_scope(scope)
            try:
                async with self._rate_limiter.slot(mds_ip):
                    res = await self._transport.execute(
                        target_ip,
                        "logout",
                        {},
                        port=port,
                        sid=sid,
                        timeout=self._settings.api_timeout,
                        tls_identity_host=tls_identity_host,
                    )
                if res.success:
                    logout_succeeded = True
                    self._active_dedicated_sids.pop(logout_key, None)
                    self._dedicated_tls_identity_hosts.pop(logout_key, None)
                    self._forget_sid_metadata(mgmt_name, sid, force=True)
                else:
                    logger.warning(
                        f"Logout failed on '{mgmt_name}': {redact_sid(res.error_message or f'HTTP {res.status_code}', (sid,))}",
                        mgmt_name=mgmt_name,
                        error_code=res.error_code,
                    )
                return res.success
            except ServerIdentityError:
                raise
            except Exception as exc:
                logger.warning(
                    f"Failed to log out session on '{mgmt_name}': {redact_sid(str(exc), (sid,))}",
                    mgmt_name=mgmt_name,
                )
                return False
            finally:
                self._transport.connection_pool.close_session_scope(scope)
        finally:
            self._in_flight_logout_sids.discard(logout_key)
            if logout_succeeded or (matching_entries and logout_key not in self._active_dedicated_sids):
                self._forget_sid_metadata(mgmt_name, sid, force=True)

    @traced
    async def logout_all(self, *, include_cached_readonly: bool = True) -> int:
        """Log out all dedicated sessions and optionally all cached read-only sessions."""
        logged_out = 0
        first_identity_err: ServerIdentityError | None = None

        for (mgmt_name, sid), srv_ip in list(self._active_dedicated_sids.items()):
            try:
                if await self.logout_sid(mgmt_name, sid, server_ip=srv_ip):
                    logged_out += 1
            except ServerIdentityError as exc:
                if first_identity_err is None:
                    first_identity_err = exc
            except Exception as exc:
                logger.warning(
                    f"Failed to log out dedicated session on '{mgmt_name}': {redact_sid(str(exc), (sid,))}",
                    mgmt_name=mgmt_name,
                )

        if include_cached_readonly:
            for entry in await self.list_cached_sids():
                ok = False
                try:
                    ok = await self.logout_sid(entry.mgmt_name, entry.sid, server_ip=entry.server_ip)
                except ServerIdentityError as exc:
                    if first_identity_err is None:
                        first_identity_err = exc
                except Exception as exc:
                    logger.warning(
                        f"Failed to log out cached session on '{entry.mgmt_name}:{entry.domain_name}': "
                        f"{redact_sid(str(exc), (entry.sid,))}",
                        mgmt_name=entry.mgmt_name,
                        domain=entry.domain_name,
                    )
                if ok:
                    logged_out += 1
                else:
                    self._forget_sid_metadata(entry.mgmt_name, entry.sid, force=True)
                    with suppress(Exception):
                        await self.evict_cached_sid(
                            entry.mgmt_name,
                            entry.domain_name,
                            auth_identity=entry.auth_identity,
                            row_id=entry.id or None,
                        )

        if first_identity_err is not None:
            raise first_identity_err
        return logged_out


__all__ = [
    "SYSTEM_DOMAIN_SENTINEL",
    "LoginCoordinator",
    "SessionCleaner",
    "_canonicalize_host",
    "_is_ip_literal",
    "_resolve_hostname_ips",
    "is_failover_or_unreachable_result",
    "is_invalid_credentials_result",
    "is_login_throttled_result",
    "is_max_sessions_exceeded_result",
    "is_session_expired_result",
    "is_transient_revision_lock_result",
    "logger",
    "normalize_domain_key",
    "parse_domain_entry",
]
