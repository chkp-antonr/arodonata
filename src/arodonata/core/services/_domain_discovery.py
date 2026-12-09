"""Canonical bounded MDS domain discovery helper (`arodonata.core.services._domain_discovery`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import arlogi

from arodonata.core.errors import ServerIdentityError, redact_sid
from arodonata.core.models.common import ApiCallResult, utc_now
from arodonata.core.models.domains import (
    DomainInfo,
    _extract_server_ip,
    _extract_server_mds_ip,
    _is_log_only_server,
    _normalize_servers_list,
    is_rbac_or_details_level_rejected,
    parse_domain_entry,
    resolve_domain_mds_host,
)
from arodonata.core.primitives import canonicalize_host

logger = arlogi.get_logger(__name__)

MAX_SHOW_DOMAINS_PAGES = 200

_SINGLE_DOMAIN_UNSUPPORTED_TOKENS: tuple[str, ...] = (
    "command_not_found",
    "not supported on non-mds",
    "multi-domain",
    "unknown command",
)


def is_single_domain_unsupported(res: ApiCallResult) -> bool:
    """Return `True` if `show-domains` failed because the server is a single-domain SmartCenter."""
    err_lower = (res.error_message or "").lower()
    code_lower = (res.error_code or "").lower()
    return any(tok in err_lower or tok in code_lower for tok in _SINGLE_DOMAIN_UNSUPPORTED_TOKENS)


def coerce_total_domains(raw_total: Any, fallback: int) -> int:
    """Safely parse server-reported `total` domain count without throwing on malformed payloads."""
    if raw_total is None or isinstance(raw_total, bool):
        return fallback
    try:
        parsed = int(raw_total)
    except (TypeError, ValueError):
        return fallback
    return max(fallback, parsed) if parsed > 0 else fallback


@dataclass(frozen=True, slots=True)
class MdsDiscoveryResult:
    """Structured result returned by `discover_mds_domains`."""

    res: ApiCallResult
    fallback_failed_res: ApiCallResult | None
    is_single_domain: bool
    saw_objects_list: bool
    domains: list[DomainInfo]
    mds_ip_by_name: dict[str, str]
    mds_ip_by_domain: dict[str, str] = field(default_factory=dict)
    is_partial: bool = False
    partial_error: str | None = None


def _raw_domains_need_mds_lookup(raw_objs: Sequence[Any]) -> bool:
    """Return `True` if any domain's active/primary server lacks an inline MDS IP and benefits from `show-mdss`."""
    multi_domain = len(raw_objs) > 1
    for raw in raw_objs:
        if not isinstance(raw, dict):
            continue
        servers = _normalize_servers_list(raw.get("servers"))
        if not servers:
            continue
        mgmt_servers = [s for s in servers if not _is_log_only_server(s)]
        candidates = mgmt_servers or servers
        primary_srv = next((s for s in candidates if bool(s.get("active"))), candidates[0])
        if _extract_server_mds_ip(primary_srv, {}) is not None:
            continue
        if primary_srv.get("multi-domain-server") is not None:
            return True
        if multi_domain and _extract_server_ip(primary_srv) is not None:
            return True
    return False


async def fetch_mds_ip_map(
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    *,
    on_mds_ip: Callable[[str], None] | None = None,
    domain_mds_out: dict[str, str] | None = None,
) -> dict[str, str]:
    """Query `show-mdss` on the system domain (with `standard` RBAC fallback) to map MDS names/UIDs/domains to IPs."""
    try:
        res = await execute_cmd("show-mdss", {"details-level": "full", "limit": 500})
        if not res.success and is_rbac_or_details_level_rejected(res):
            res = await execute_cmd("show-mdss", {"details-level": "standard", "limit": 500})
        if res.success and isinstance(res.data.get("objects"), list):
            result: dict[str, str] = {}
            for obj in res.data["objects"]:
                if not isinstance(obj, dict):
                    continue
                m_name = obj.get("name")
                m_uid = obj.get("uid")
                m_ip = obj.get("ipv4-address") or obj.get("ip-address") or obj.get("ipv6-address") or obj.get("ip")
                if isinstance(m_ip, str) and m_ip.strip():
                    clean_ip = m_ip.strip()
                    if on_mds_ip is not None:
                        on_mds_ip(clean_ip)
                    if isinstance(m_name, str) and m_name.strip():
                        clean_name = m_name.strip()
                        result[clean_name] = clean_ip
                        result.setdefault(clean_name.lower(), clean_ip)
                    if isinstance(m_uid, str) and m_uid.strip():
                        result[m_uid.strip()] = clean_ip
                    if domain_mds_out is not None and isinstance(obj.get("domains"), list):
                        for dom_ref in obj["domains"]:
                            if isinstance(dom_ref, str) and dom_ref.strip():
                                d_key = dom_ref.strip()
                                domain_mds_out[d_key] = clean_ip
                                domain_mds_out.setdefault(d_key.lower(), clean_ip)
                            elif isinstance(dom_ref, dict):
                                d_name = dom_ref.get("name")
                                d_uid = dom_ref.get("uid")
                                if isinstance(d_name, str) and d_name.strip():
                                    clean_dn = d_name.strip()
                                    domain_mds_out[clean_dn] = clean_ip
                                    domain_mds_out.setdefault(clean_dn.lower(), clean_ip)
                                if isinstance(d_uid, str) and d_uid.strip():
                                    domain_mds_out[d_uid.strip()] = clean_ip
            return result
    except ServerIdentityError:
        raise
    except Exception:
        pass
    return {}


async def fetch_global_domain_entry(
    mgmt_name: str,
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    *,
    default_host: str | None = None,
    mds_ip_by_name: dict[str, str] | None = None,
    mds_ip_by_domain: dict[str, str] | None = None,
    now_fn: Callable[[], datetime] = utc_now,
    require_uid: bool = True,
    fallback_uid: bool = False,
) -> DomainInfo | None:
    """Query `show-global-domain` and parse it into a normalized `Global` `DomainInfo` row."""
    try:
        res = await execute_cmd("show-global-domain", {"name": "Global", "details-level": "full"})
        if res.success and isinstance(res.data, dict) and (not require_uid or res.data.get("uid")):
            raw = dict(res.data)
            raw.setdefault("name", "Global")
            raw["is_global"] = True
            dom = parse_domain_entry(
                mgmt_name,
                raw,
                default_host=default_host,
                mds_ip_by_name=mds_ip_by_name,
                mds_ip_by_domain=mds_ip_by_domain,
                now_fn=now_fn,
                fallback_uid=fallback_uid,
            )
            return dom.model_copy(
                update={
                    "name": "Global",
                    "is_global": True,
                    "domain_type": "global",
                }
            )
    except ServerIdentityError:
        raise
    except Exception:
        pass
    return None


def _preserve_cached_cma_fields(
    dom: DomainInfo,
    prev_dom: DomainInfo | None,
    *,
    default_host: str | None = None,
    prefer_new_mds: bool = False,
) -> DomainInfo:
    """Preserve cached CMA active/standby IPs when `details-level=standard` returns no `servers`.

    Never re-persists a legacy poisoned `prev_dom.active_mds_ip == prev_dom.active_ip` over a valid
    fallback or freshly resolved MDS IP.
    """
    if not dom.servers and prev_dom is not None and (prev_dom.servers or prev_dom.active_ip):
        if prefer_new_mds and dom.active_mds_ip:
            eff_mds_ip: str | None = dom.active_mds_ip
        else:
            fallback = (default_host or dom.active_mds_ip or "").strip()
            if fallback:
                candidate_mds = resolve_domain_mds_host(prev_dom, fallback)
                if (
                    not prev_dom.servers
                    and not prev_dom.is_global
                    and prev_dom.active_ip
                    and canonicalize_host(candidate_mds) == canonicalize_host(prev_dom.active_ip)
                    and canonicalize_host(candidate_mds) != canonicalize_host(fallback)
                ):
                    candidate_mds = fallback
                eff_mds_ip = candidate_mds or dom.active_mds_ip
            else:
                eff_mds_ip = prev_dom.active_mds_ip or dom.active_mds_ip
        return dom.model_copy(
            update={
                "active_ip": prev_dom.active_ip or dom.active_ip,
                "active_mds_ip": eff_mds_ip,
                "standby_ips": list(prev_dom.standby_ips) if prev_dom.standby_ips else dom.standby_ips,
                "servers": list(prev_dom.servers) if prev_dom.servers else dom.servers,
            }
        )
    return dom


async def _fetch_first_domains_page(
    mgmt_name: str,
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    log: Any,
) -> tuple[ApiCallResult, str, bool, ApiCallResult | None]:
    """Fetch page 0 of `show-domains` with `details-level=full` and optional `standard` RBAC fallback."""
    transport_or_auth_failed = False
    try:
        res = await execute_cmd("show-domains", {"details-level": "full", "limit": 500, "offset": 0})
    except ServerIdentityError:
        raise
    except Exception as exc:
        transport_or_auth_failed = True
        res = ApiCallResult(
            success=False,
            status_code=0,
            error_code=type(exc).__name__,
            error_message=redact_sid(str(exc)),
        )

    details_level = "full"
    is_single_domain = False
    fallback_failed_res: ApiCallResult | None = None

    if not res.success:
        is_single_domain = is_single_domain_unsupported(res)
        if not is_single_domain and not transport_or_auth_failed and is_rbac_or_details_level_rejected(res):
            safe_err = redact_sid(res.error_message or "")
            log.warning(
                f"show-domains (details-level=full) on '{mgmt_name}' rejected "
                f"({res.error_code or res.status_code}: {safe_err}); retrying with details-level=standard.",
                mgmt_name=mgmt_name,
                error_code=res.error_code or str(res.status_code),
                error_message=safe_err,
            )
            try:
                fb_res = await execute_cmd("show-domains", {"details-level": "standard", "limit": 500, "offset": 0})
            except ServerIdentityError:
                raise
            except Exception as exc:
                fb_res = ApiCallResult(
                    success=False,
                    status_code=0,
                    error_code=type(exc).__name__,
                    error_message=redact_sid(str(exc)),
                )
            if fb_res.success:
                res = fb_res
                details_level = "standard"
            else:
                fallback_failed_res = fb_res
                if is_single_domain_unsupported(fb_res):
                    is_single_domain = True

    return res, details_level, is_single_domain, fallback_failed_res


async def _paginate_remaining_domains(
    mgmt_name: str,
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    *,
    details_level: str,
    raw_objs: list[Any],
    total_domains: int,
    log: Any,
) -> tuple[bool, str | None]:
    """Paginate remaining `show-domains` pages and report `(is_partial, partial_error)` on incomplete termination."""
    seen_domain_keys: set[tuple[str, str]] = {
        (str(item.get("uid") or ""), str(item.get("name") or ""))
        for item in raw_objs
        if isinstance(item, dict) and (item.get("uid") or item.get("name"))
    }
    page_offset = len(raw_objs)
    page_count = 0

    while page_offset < total_domains and page_offset > 0:
        if page_count >= MAX_SHOW_DOMAINS_PAGES:
            msg = f"Reached max show-domains page ceiling ({MAX_SHOW_DOMAINS_PAGES}) on '{mgmt_name}'."
            log.warning(
                f"{msg[:-1]}; stopping pagination.",
                mgmt_name=mgmt_name,
                offset=page_offset,
                total=total_domains,
            )
            return True, msg
        page_count += 1
        try:
            page_res = await execute_cmd(
                "show-domains",
                {"details-level": details_level, "limit": 500, "offset": page_offset},
            )
        except ServerIdentityError:
            raise
        except Exception as exc:
            safe_exc = redact_sid(str(exc))
            log.warning(
                f"Pagination of show-domains on '{mgmt_name}' interrupted at offset {page_offset}: {safe_exc}",
                mgmt_name=mgmt_name,
                offset=page_offset,
                error=safe_exc,
            )
            return True, f"show-domains page at offset {page_offset} raised: {safe_exc}"
        if not page_res.success:
            safe_err = redact_sid(page_res.error_message or f"HTTP {page_res.status_code}")
            log.warning(
                f"Pagination of show-domains on '{mgmt_name}' failed at offset {page_offset}: {safe_err}",
                mgmt_name=mgmt_name,
                offset=page_offset,
                error_code=page_res.error_code or str(page_res.status_code),
            )
            return (
                True,
                f"show-domains page at offset {page_offset} failed ({page_res.error_code or page_res.status_code}): {safe_err}",
            )
        next_objs = page_res.data.get("objects")
        if not isinstance(next_objs, list) or not next_objs:
            log.warning(
                f"Pagination of show-domains on '{mgmt_name}' returned empty page at offset {page_offset} (expected {total_domains}).",
                mgmt_name=mgmt_name,
                offset=page_offset,
                total=total_domains,
            )
            return True, f"show-domains returned empty page at offset {page_offset} before total {total_domains}"
        new_unique = 0
        for item in next_objs:
            if isinstance(item, dict) and (item.get("uid") or item.get("name")):
                dkey = (str(item.get("uid") or ""), str(item.get("name") or ""))
                if dkey not in seen_domain_keys:
                    seen_domain_keys.add(dkey)
                    new_unique += 1
            else:
                new_unique += 1
        if new_unique == 0:
            log.warning(
                f"Pagination of show-domains on '{mgmt_name}' returned no new unique domains at offset {page_offset}; stopping.",
                mgmt_name=mgmt_name,
                offset=page_offset,
            )
            return True, f"show-domains stalled with duplicate entries at offset {page_offset}"
        raw_objs.extend(next_objs)
        page_offset += len(next_objs)

    return False, None


def _parse_discovered_domains(
    mgmt_name: str,
    raw_objs: Sequence[Any],
    *,
    existing_by_name: Mapping[str, DomainInfo],
    default_host: str | None,
    use_default_host_on_parse: bool,
    fallback_uid: bool,
    mds_ip_by_name: dict[str, str],
    mds_ip_by_domain: dict[str, str],
    now_fn: Callable[[], datetime],
    log: Any,
) -> list[DomainInfo]:
    """Parse raw `show-domains` dicts once, applying `default_host` and cached CMA field preservation."""
    discovered: list[DomainInfo] = []
    fallback_mds_count = 0
    for raw in raw_objs:
        if not isinstance(raw, dict) or not raw.get("name"):
            continue
        dom = parse_domain_entry(
            mgmt_name,
            raw,
            default_host=None,
            mds_ip_by_name=mds_ip_by_name,
            mds_ip_by_domain=mds_ip_by_domain,
            now_fn=now_fn,
            fallback_uid=fallback_uid,
        )
        resolved_mds_directly = dom.active_mds_ip is not None
        if use_default_host_on_parse and default_host:
            updates: dict[str, Any] = {}
            if dom.active_ip is None:
                updates["active_ip"] = default_host
            if dom.active_mds_ip is None:
                updates["active_mds_ip"] = default_host
            if updates:
                dom = dom.model_copy(update=updates)
        dom = _preserve_cached_cma_fields(
            dom,
            existing_by_name.get(dom.name),
            default_host=default_host,
            prefer_new_mds=resolved_mds_directly,
        )
        if not use_default_host_on_parse and not dom.active_mds_ip and default_host:
            dom.active_mds_ip = default_host
        if not resolved_mds_directly and dom.servers and default_host:
            fallback_mds_count += 1
        discovered.append(dom)

    if fallback_mds_count > 0 and default_host:
        log.debug(
            f"MDS IP was not present in show-domains/show-mdss for {fallback_mds_count} domain(s) on "
            f"'{mgmt_name}'; grouping under configured endpoint host '{default_host}' instead of per-CMA IPs.",
            mgmt_name=mgmt_name,
            fallback_host=default_host,
            fallback_domain_count=fallback_mds_count,
        )
    return discovered


async def discover_mds_domains(
    mgmt_name: str,
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    *,
    existing_domains: Sequence[DomainInfo],
    default_host: str | None = None,
    use_default_host_on_parse: bool = True,
    fallback_uid: bool = False,
    need_mdss_for_global: bool = False,
    now_fn: Callable[[], datetime] = utc_now,
    on_mds_ip: Callable[[str], None] | None = None,
    log: Any = logger,
) -> MdsDiscoveryResult:
    """Execute bounded `show-domains` (with RBAC fallback) and `show-mdss` discovery."""
    existing_by_name: dict[str, DomainInfo] = {d.name: d for d in existing_domains}
    res, details_level, is_single_domain, fallback_failed_res = await _fetch_first_domains_page(
        mgmt_name, execute_cmd, log
    )

    discovered: list[DomainInfo] = []
    mds_ip_by_name: dict[str, str] = {}
    mds_ip_by_domain: dict[str, str] = {}
    saw_objects_list = False
    is_partial = False
    partial_error: str | None = None

    if res.success:
        first_page = res.data.get("objects")
        saw_objects_list = isinstance(first_page, list)
        raw_objs: list[Any] = list(first_page) if isinstance(first_page, list) else []
        total_domains = coerce_total_domains(res.data.get("total"), len(raw_objs))
        if isinstance(first_page, list) and len(first_page) > 0 and len(raw_objs) < total_domains:
            is_partial, partial_error = await _paginate_remaining_domains(
                mgmt_name,
                execute_cmd,
                details_level=details_level,
                raw_objs=raw_objs,
                total_domains=total_domains,
                log=log,
            )

        needs_mdss = need_mdss_for_global or _raw_domains_need_mds_lookup(raw_objs)
        if needs_mdss:
            mds_ip_by_name = await fetch_mds_ip_map(
                execute_cmd,
                on_mds_ip=on_mds_ip,
                domain_mds_out=mds_ip_by_domain,
            )

        discovered = _parse_discovered_domains(
            mgmt_name,
            raw_objs,
            existing_by_name=existing_by_name,
            default_host=default_host,
            use_default_host_on_parse=use_default_host_on_parse,
            fallback_uid=fallback_uid,
            mds_ip_by_name=mds_ip_by_name,
            mds_ip_by_domain=mds_ip_by_domain,
            now_fn=now_fn,
            log=log,
        )

    return MdsDiscoveryResult(
        res=res,
        fallback_failed_res=fallback_failed_res,
        is_single_domain=is_single_domain,
        saw_objects_list=saw_objects_list,
        domains=discovered,
        mds_ip_by_name=mds_ip_by_name,
        mds_ip_by_domain=mds_ip_by_domain,
        is_partial=is_partial,
        partial_error=partial_error,
    )
