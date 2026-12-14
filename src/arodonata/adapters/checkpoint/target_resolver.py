"""Shared session logger, target host/IP resolution, and MDS domain topology lookup helpers."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Protocol, assert_never

import arlogi

from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy, is_normalized_ip_literal
from arodonata.adapters.checkpoint.rate_limiter import RateLimiter
from arodonata.adapters.checkpoint.response_classifiers import (
    is_session_expired_result,
)
from arodonata.adapters.checkpoint.transport import ApiTransport
from arodonata.core.config import ArodonataSettings, ServerEndpointConfig
from arodonata.core.context import SYSTEM_DOMAIN_KEY, normalize_domain_key
from arodonata.core.domain_target import (
    Cma,
    DomainTarget,
    GlobalDomain,
    SmsLocal,
    SystemData,
    classify_domain_key,
)
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.domains import (
    MDS_FLAT_IP_KEYS,
    SERVER_IP_KEYS,
    DomainInfo,
    resolve_domain_mds_host,
)
from arodonata.core.ports import DomainCachePort, SidCachePort
from arodonata.core.primitives import canonicalize_host
from arodonata.core.primitives import is_ip_literal as _is_ip_literal
from arodonata.core.services._domain_discovery import discover_mds_domains, fetch_global_domain_entry

# Canonical logger shared across `sessions`, `session_cleaner`, and `target_resolver` so
# monkeypatching `arodonata.adapters.checkpoint.sessions.logger` intercepts all session logs.
logger = arlogi.get_logger("arodonata.adapters.checkpoint.sessions")


class TargetResolverCachePort(DomainCachePort, SidCachePort, Protocol):
    """Combined domain + SID cache port required by target/topology resolution."""


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """Resolved canonical target IP, MDS rate-limit IP, port, and hostname-pin identity."""

    target_ip: str
    mds_ip: str
    port: int
    tls_identity_host: str | None = None
    used_default_endpoint: bool = False


def _is_global_target(target: DomainTarget) -> bool:
    """Return `True` when `target` is the MDS `GlobalDomain`."""
    match target:
        case GlobalDomain():
            return True
        case SystemData() | Cma() | SmsLocal():
            return False
        case _:
            assert_never(target)


def _refresh_target_for_explicit_ip(
    target: DomainTarget,
    *,
    dom_key: str,
    cached_names: set[str],
    has_cached: bool,
) -> str | None:
    """Return the domain name to refresh when verifying an unknown explicit IP, or `None` if warm."""
    match target:
        case SystemData():
            return None if has_cached else "Global"
        case GlobalDomain() | Cma() | SmsLocal():
            return None if (has_cached and dom_key in cached_names) else dom_key
        case _:
            assert_never(target)


def _canonicalize_host(host: str) -> str:
    """Normalize an IP literal (IPv4/IPv6) or hostname into canonical lowercase string form."""
    return canonicalize_host(host)


def resolve_tls_identity_host(raw_host: str | None, pinned_ip: str) -> str | None:
    """Return canonical lowercase `raw_host` when it is a non-IP hostname that resolved to `pinned_ip`."""
    if not raw_host:
        return None
    cleaned = canonicalize_host(raw_host)
    if not cleaned or cleaned == canonicalize_host(pinned_ip) or _is_ip_literal(cleaned):
        return None
    return cleaned


async def _resolve_hostname_ips(host: str) -> list[str]:
    """Resolve a non-IP hostname to ordered canonical IP strings (returning empty list on failure)."""
    if not host or _is_ip_literal(host):
        return []
    resolved: dict[str, None] = {}
    with suppress(Exception):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host.strip(), None, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if isinstance(sockaddr, tuple) and sockaddr and isinstance(sockaddr[0], str):
                resolved[_canonicalize_host(sockaddr[0])] = None
    return list(resolved)


def _select_preferred_ip(candidates: Collection[str]) -> str:
    """Return the first candidate in resolution order (sorted fallback only for unordered sets)."""
    if isinstance(candidates, set):
        return str(sorted(candidates)[0])
    return str(next(iter(candidates)))


def resolve_active_mds_ip_for_target(
    target_ip: str,
    default_mds_ip: str,
    cached_domains: Sequence[DomainInfo],
) -> str:
    """Resolve the active MDS member IP hosting `target_ip` from `cached_domains`."""
    canonical_target = _canonicalize_host(target_ip)
    for dom in cached_domains:
        dom_ips = [
            ip for ip in (dom.active_ip, dom.active_mds_ip, *dom.standby_ips) if isinstance(ip, str) and ip.strip()
        ]
        if any(_canonicalize_host(ip) == canonical_target for ip in dom_ips):
            return resolve_domain_mds_host(dom, default_mds_ip)
    return default_mds_ip


async def collect_trusted_hosts(
    *,
    cache: TargetResolverCachePort,
    known_mds_ips: set[str],
    active_dedicated_sids: Mapping[tuple[str, str], str],
    mgmt_name: str,
    endpoint_host: str,
    list_sid_server_ips_fn: Callable[[str], Awaitable[Sequence[str]]] | None = None,
) -> tuple[set[str], list[DomainInfo]]:
    """Collect canonicalized trusted host/IP strings and cached `DomainInfo` rows for `mgmt_name`."""
    trusted_ips: set[str] = {_canonicalize_host(endpoint_host)}
    for mds_ip in known_mds_ips:
        if mds_ip:
            trusted_ips.add(_canonicalize_host(mds_ip))
    cached_domains = await cache.get_domains(mgmt_name, include_global=True)
    for dom in cached_domains:
        if dom.active_ip:
            trusted_ips.add(_canonicalize_host(dom.active_ip))
        if dom.active_mds_ip:
            trusted_ips.add(_canonicalize_host(dom.active_mds_ip))
        for st_ip in dom.standby_ips:
            if st_ip:
                trusted_ips.add(_canonicalize_host(st_ip))
        for srv in dom.servers:
            if isinstance(srv, dict):
                for key in (*SERVER_IP_KEYS, *MDS_FLAT_IP_KEYS):
                    val = srv.get(key)
                    if isinstance(val, str) and val.strip():
                        trusted_ips.add(_canonicalize_host(val))
                mds_sub = srv.get("multi-domain-server")
                if isinstance(mds_sub, dict):
                    for key in SERVER_IP_KEYS:
                        val = mds_sub.get(key)
                        if isinstance(val, str) and val.strip():
                            trusted_ips.add(_canonicalize_host(val))
    if list_sid_server_ips_fn is not None:
        for srv_ip in await list_sid_server_ips_fn(mgmt_name):
            if srv_ip:
                trusted_ips.add(_canonicalize_host(srv_ip))
    elif callable(getattr(cache, "list_sid_server_ips", None)):
        for srv_ip in await cache.list_sid_server_ips(mgmt_name=mgmt_name):  # type: ignore[attr-defined]
            if srv_ip:
                trusted_ips.add(_canonicalize_host(srv_ip))
    else:
        for entry in await cache.list_sids(mgmt_name=mgmt_name):
            if entry.server_ip:
                trusted_ips.add(_canonicalize_host(entry.server_ip))
    for (m_name, _sid), srv_ip in active_dedicated_sids.items():
        if m_name == mgmt_name and srv_ip:
            trusted_ips.add(_canonicalize_host(srv_ip))
    return trusted_ips, cached_domains


async def fetch_domain_topology_from_mds(
    *,
    mgmt_name: str,
    domain_name: str,
    endpoint: ServerEndpointConfig,
    transport: ApiTransport,
    cache: TargetResolverCachePort,
    rate_limiter: RateLimiter,
    settings: ArodonataSettings,
    known_mds_ips: set[str],
    get_readonly_session_fn: Callable[..., Awaitable[tuple[str, str]]],
    resolve_identity_fn: Callable[[], Awaitable[str | None]],
    evict_sid_fn: Callable[..., Awaitable[bool]] | None = None,
) -> DomainInfo | None:
    """Query the MDS system domain (`show-domains` / `show-global-domain` / `show-mdss`) to update `active_ip`."""
    try:
        sys_sid, sys_ip = await get_readonly_session_fn(
            mgmt_name,
            None,
            server_ip=endpoint.host,
        )
    except ServerIdentityError:
        raise
    except Exception:
        return None

    sys_tls_identity = resolve_tls_identity_host(endpoint.host, sys_ip)
    retried_expired = False

    async def _exec_mds_cmd(cmd: str, payload: dict[str, Any]) -> ApiCallResult:
        nonlocal sys_sid, sys_ip, sys_tls_identity, retried_expired
        exec_kwargs: dict[str, Any] = {
            "port": endpoint.port,
            "sid": sys_sid,
            "timeout": settings.api_timeout,
        }
        if sys_tls_identity is not None:
            exec_kwargs["tls_identity_host"] = sys_tls_identity
        async with rate_limiter.slot(sys_ip):
            res = await transport.execute(sys_ip, cmd, payload, **exec_kwargs)
        if not retried_expired and cmd == "show-domains" and is_session_expired_result(res):
            retried_expired = True
            expired_identity = await resolve_identity_fn()
            if expired_identity is not None:
                evictor = evict_sid_fn or cache.evict_sid
                await evictor(mgmt_name, SYSTEM_DOMAIN_KEY, auth_identity=expired_identity)
            sys_sid, sys_ip = await get_readonly_session_fn(
                mgmt_name,
                None,
                server_ip=endpoint.host,
                force_new=True,
            )
            sys_tls_identity = resolve_tls_identity_host(endpoint.host, sys_ip)
            exec_kwargs["sid"] = sys_sid
            if sys_tls_identity is not None:
                exec_kwargs["tls_identity_host"] = sys_tls_identity
            else:
                exec_kwargs.pop("tls_identity_host", None)
            async with rate_limiter.slot(sys_ip):
                res = await transport.execute(sys_ip, cmd, payload, **exec_kwargs)
        return res

    existing_domains = await cache.get_domains(mgmt_name, include_global=True)
    target = classify_domain_key(normalize_domain_key(domain_name), existing_domains)
    need_mdss = _is_global_target(target)
    discovery = await discover_mds_domains(
        mgmt_name,
        _exec_mds_cmd,
        existing_domains=existing_domains,
        default_host=endpoint.host,
        use_default_host_on_parse=False,
        fallback_uid=False,
        need_mdss_for_global=need_mdss,
        on_mds_ip=lambda ip: known_mds_ips.add(_canonicalize_host(ip)),
        known_sids=[sys_sid] if sys_sid else None,
        log=logger,
    )
    if not discovery.res.success or not discovery.saw_objects_list:
        return None

    parsed_domains = list(discovery.domains)
    matched: DomainInfo | None = next((d for d in parsed_domains if d.name == domain_name), None)

    if need_mdss and matched is None:
        g_info = await fetch_global_domain_entry(
            mgmt_name,
            _exec_mds_cmd,
            default_host=None,
            mds_ip_by_name=discovery.mds_ip_by_name,
            mds_ip_by_domain=discovery.mds_ip_by_domain,
            require_uid=True,
            fallback_uid=False,
        )
        if g_info is not None:
            if not g_info.active_ip:
                g_info.active_ip = endpoint.host
            if not g_info.active_mds_ip:
                g_info.active_mds_ip = endpoint.host
            parsed_domains.append(g_info)
            matched = g_info

    if parsed_domains:
        await cache.upsert_domains(parsed_domains)
    if matched is not None:
        logger.debug(
            f"Resolved active server for domain '{mgmt_name}:{domain_name}': "
            f"active_ip={matched.active_ip}, active_mds_ip={matched.active_mds_ip}.",
            mgmt_name=mgmt_name,
            domain=domain_name,
            active_ip=matched.active_ip,
            active_mds_ip=matched.active_mds_ip,
        )
    return matched


async def _resolve_target_pair(
    raw_target: str,
    raw_mds: str,
    endpoint_port: int,
    *,
    endpoint_host: str | None = None,
    endpoint_resolved: Collection[str] | None = None,
    pinned_target: str | None = None,
    peer_address_policy: PeerAddressPolicy | None = None,
    target_logical_host: str | None = None,
) -> tuple[str, str, int]:
    """Resolve and pin `(target_ip, mds_ip, port)` to canonical IP literals, failing closed on DNS miss or policy block."""
    cleaned_target = raw_target.strip()
    logical_target_host = target_logical_host or cleaned_target
    if pinned_target is not None:
        target_ip = pinned_target
        if peer_address_policy is not None:
            target_ip = peer_address_policy.validate_peer_ip(
                target_ip,
                host=logical_target_host,
                port=endpoint_port,
            )
    elif _is_ip_literal(cleaned_target) or is_normalized_ip_literal(cleaned_target):
        if peer_address_policy is not None:
            target_ip = peer_address_policy.validate_peer_ip(
                cleaned_target,
                host=logical_target_host,
                port=endpoint_port,
            )
        else:
            target_ip = canonicalize_host(cleaned_target)
    else:
        pinned_candidates = (
            peer_address_policy.check_hostname_pin_requirement(cleaned_target, port=endpoint_port)
            if peer_address_policy is not None
            else None
        )
        if pinned_candidates is not None:
            resolved_targets = [
                peer_address_policy.validate_peer_ip(cand, host=cleaned_target, port=endpoint_port)  # type: ignore[union-attr]
                for cand in pinned_candidates
            ]
        else:
            resolved_targets = await _resolve_hostname_ips(cleaned_target)
            if not resolved_targets:
                raise ValidationError(f"Unable to resolve management server hostname {raw_target!r} to an IP address.")
            if peer_address_policy is not None:
                resolved_targets = [
                    peer_address_policy.validate_peer_ip(cand, host=cleaned_target, port=endpoint_port)
                    for cand in resolved_targets
                ]
        target_ip = _select_preferred_ip(resolved_targets)

    cleaned_mds = raw_mds.strip()
    canonical_mds = canonicalize_host(cleaned_mds)
    if _is_ip_literal(cleaned_mds) or is_normalized_ip_literal(cleaned_mds):
        mds_ip = (
            peer_address_policy.validate_peer_ip(cleaned_mds, host=cleaned_mds, port=endpoint_port)
            if peer_address_policy is not None
            else canonical_mds
        )
    elif canonical_mds == canonicalize_host(cleaned_target):
        mds_ip = target_ip
    elif endpoint_host is not None and canonical_mds == canonicalize_host(endpoint_host) and endpoint_resolved:
        mds_ip = _select_preferred_ip(endpoint_resolved)
        if peer_address_policy is not None:
            mds_ip = peer_address_policy.validate_peer_ip(mds_ip, host=cleaned_mds, port=endpoint_port)
    else:
        pinned_mds = (
            peer_address_policy.check_hostname_pin_requirement(cleaned_mds, port=endpoint_port)
            if peer_address_policy is not None
            else None
        )
        if pinned_mds is not None:
            resolved_mds = [
                peer_address_policy.validate_peer_ip(cand, host=cleaned_mds, port=endpoint_port)  # type: ignore[union-attr]
                for cand in pinned_mds
            ]
        else:
            resolved_mds = await _resolve_hostname_ips(cleaned_mds)
            if not resolved_mds:
                raise ValidationError(f"Unable to resolve MDS hostname {raw_mds!r} to an IP address.")
            if peer_address_policy is not None:
                resolved_mds = [
                    peer_address_policy.validate_peer_ip(cand, host=cleaned_mds, port=endpoint_port)
                    for cand in resolved_mds
                ]
        mds_ip = _select_preferred_ip(resolved_mds)
    return target_ip, mds_ip, endpoint_port


async def validate_explicit_server_ip(
    *,
    mgmt_name: str,
    domain: str | None,
    explicit_server_ip: str,
    endpoint: ServerEndpointConfig,
    collect_hosts_fn: Callable[[str, str], Awaitable[tuple[set[str], list[DomainInfo]]]],
    refresh_domain_fn: Callable[[str, str], Awaitable[DomainInfo | None]],
    peer_address_policy: PeerAddressPolicy | None = None,
) -> tuple[str, str, int]:
    """Validate `explicit_server_ip` against trusted endpoints and return `(pinned_ip, mds_ip, port)`.

    Explicit hostnames are resolved and pinned to a trusted IP literal; hostnames that cannot be resolved fail
    closed with `ValidationError` before any connection is attempted.
    """
    cleaned_ip = explicit_server_ip.strip()
    if not cleaned_ip:
        raise ValidationError("explicit_server_ip must not be empty or whitespace-only.")
    canonical_ip = _canonicalize_host(cleaned_ip)
    trusted_ips, cached_domains = await collect_hosts_fn(mgmt_name, endpoint.host)

    if canonical_ip not in trusted_ips:
        dom_key = normalize_domain_key(domain)
        cached_names = {d.name for d in cached_domains}
        target = classify_domain_key(dom_key, cached_domains)
        refresh_dom = _refresh_target_for_explicit_ip(
            target,
            dom_key=dom_key,
            cached_names=cached_names,
            has_cached=bool(cached_domains),
        )
        if refresh_dom is not None:
            await refresh_domain_fn(mgmt_name, refresh_dom)
            trusted_ips, cached_domains = await collect_hosts_fn(mgmt_name, endpoint.host)

    async def _resolve_endpoint_host() -> Collection[str]:
        if peer_address_policy is not None:
            ep_pinned = peer_address_policy.check_hostname_pin_requirement(endpoint.host, port=endpoint.port)
            if ep_pinned is not None:
                return ep_pinned
        return await _resolve_hostname_ips(endpoint.host)

    endpoint_resolved: Collection[str] = ()
    pinned_target: str | None = None
    if _is_ip_literal(cleaned_ip) or is_normalized_ip_literal(cleaned_ip):
        if canonical_ip in trusted_ips:
            pinned_target = canonical_ip
        elif not (_is_ip_literal(endpoint.host) or is_normalized_ip_literal(endpoint.host)):
            endpoint_resolved = await _resolve_endpoint_host()
            trusted_ips.update(endpoint_resolved)
            if canonical_ip in trusted_ips:
                pinned_target = canonical_ip
    else:
        if not (_is_ip_literal(endpoint.host) or is_normalized_ip_literal(endpoint.host)):
            endpoint_resolved = await _resolve_endpoint_host()
            trusted_ips.update(endpoint_resolved)
        # Resolve explicit hostname: honor pinned_ips first to prevent DNS rebinding.
        explicit_pinned = (
            peer_address_policy.check_hostname_pin_requirement(cleaned_ip, port=endpoint.port)
            if peer_address_policy is not None
            else None
        )
        if explicit_pinned is not None:
            explicit_resolved: Collection[str] = explicit_pinned
        else:
            explicit_resolved = await _resolve_hostname_ips(cleaned_ip)
        if explicit_resolved and (canonical_ip in trusted_ips or set(explicit_resolved).issubset(trusted_ips)):
            if peer_address_policy is not None:
                explicit_resolved = [
                    peer_address_policy.validate_peer_ip(cand, host=cleaned_ip, port=endpoint.port)
                    for cand in explicit_resolved
                ]
            pinned_target = _select_preferred_ip(explicit_resolved)
        # Unresolvable non-IP hostnames fail closed: forwarding a raw hostname would reintroduce connect-time DNS
        # resolution (TOCTOU), so `pinned_target` stays `None` and `ValidationError` is raised below.

    if pinned_target is None:
        raise ValidationError(
            f"Untrusted explicit server_ip {explicit_server_ip!r} for management server {mgmt_name!r}. "
            f"Known trusted hosts: {sorted(trusted_ips)}."
        )
    resolved_mds_ip = resolve_active_mds_ip_for_target(pinned_target, endpoint.host, cached_domains)
    return await _resolve_target_pair(
        pinned_target,
        resolved_mds_ip,
        endpoint.port,
        endpoint_host=endpoint.host,
        endpoint_resolved=endpoint_resolved,
        pinned_target=pinned_target,
        peer_address_policy=peer_address_policy,
        target_logical_host=cleaned_ip,
    )


async def resolve_default_target_ips(
    raw_target: str,
    raw_mds: str,
    endpoint_port: int,
    *,
    peer_address_policy: PeerAddressPolicy | None = None,
) -> tuple[str, str, int]:
    """Resolve and pin default `raw_target` and `raw_mds` hosts to canonical IPs (failing closed on DNS miss or policy block)."""
    return await _resolve_target_pair(
        raw_target,
        raw_mds,
        endpoint_port,
        peer_address_policy=peer_address_policy,
    )


async def resolve_failover_domain_ip(
    *,
    mgmt_name: str,
    dom_key: str,
    target_ip: str,
    require_change: bool,
    reason: str,
    refresh_domain_fn: Callable[[str, str], Awaitable[DomainInfo | None]],
    default_mds_ip: str | None = None,
) -> tuple[str, str] | None:
    """Re-query MDS for the domain's active IP and return `(active_ip, active_mds_ip)` if usable."""
    refreshed = await refresh_domain_fn(mgmt_name, dom_key)
    if refreshed is None or not refreshed.active_ip:
        return None
    cleaned_target = canonicalize_host(target_ip)
    if require_change and canonicalize_host(refreshed.active_ip) == cleaned_target:
        return None
    resolved_mds = resolve_domain_mds_host(refreshed, default_mds_ip or refreshed.active_ip)
    if canonicalize_host(refreshed.active_ip) != cleaned_target:
        logger.debug(
            f"Domain '{mgmt_name}:{dom_key}' active server {reason}: "
            f"{target_ip} -> {refreshed.active_ip}; retrying login.",
            mgmt_name=mgmt_name,
            domain=dom_key,
            old_ip=target_ip,
            active_ip=refreshed.active_ip,
            active_mds_ip=resolved_mds,
        )
    return refreshed.active_ip, resolved_mds


__all__ = [
    "PinnedTarget",
    "TargetResolverCachePort",
    "_canonicalize_host",
    "_is_ip_literal",
    "_resolve_hostname_ips",
    "collect_trusted_hosts",
    "fetch_domain_topology_from_mds",
    "logger",
    "resolve_active_mds_ip_for_target",
    "resolve_default_target_ips",
    "resolve_failover_domain_ip",
    "validate_explicit_server_ip",
]
