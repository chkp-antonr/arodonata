"""Canonical bounded MDS domain discovery helper (`arodonata.core.services._domain_discovery`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, assert_never

import arlogi

from arodonata.core.config import ServerEndpointConfig
from arodonata.core.domain_target import (
    Cma,
    GlobalDomain,
    SmsLocal,
    SystemData,
    classify_domain_info,
)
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


def _first_page_total_violation(
    page_data: Mapping[str, Any], raw_objs: Sequence[Any], *, page_limit: int = 500
) -> str | None:
    """Detect malformed, contradictory, or missing-but-suspect first-page `total` metadata (DA-003/DA-006).

    Returns a human-readable violation message or `None` when the first page is trustworthy enough to
    anchor pagination. A missing `total` is only acceptable for genuinely non-paginated responses: if
    `from`/`to` markers are present or the page fills the requested limit (indistinguishable from a
    truncated first page), the listing must be treated as partial so `DomainService` never prunes cached
    domains from an incomplete set (`SCN-SESS-021-4`).
    """
    raw_total = page_data.get("total")
    has_markers = "from" in page_data or "to" in page_data
    if raw_total is None:
        if has_markers or len(raw_objs) >= page_limit:
            markers = "/".join(marker for marker in ("from", "to") if marker in page_data)
            reasons = ([f"pagination markers ({markers})"] if has_markers else []) + (
                [f"full page ({len(raw_objs)} == limit {page_limit})"] if len(raw_objs) >= page_limit else []
            )
            return f"show-domains first page omits 'total' while carrying {' and '.join(reasons)}."
        return None
    if isinstance(raw_total, bool):
        return f"show-domains first page carries non-integer 'total' (bool {raw_total!r})."
    if isinstance(raw_total, int):
        parsed: int | None = raw_total
    elif isinstance(raw_total, float):
        parsed = int(raw_total) if raw_total.is_integer() else None
    else:
        try:
            text = str(raw_total).strip()
            parsed = int(text) if text and (text.lstrip("+-").isdigit()) else None
        except (TypeError, ValueError):
            parsed = None
    if parsed is None or parsed < 0:
        return f"show-domains first page carries malformed 'total' {raw_total!r}."
    if parsed > 0 and not raw_objs:
        return f"show-domains first page contradicts itself: total={parsed} with an empty objects list."
    if parsed == 0 and raw_objs:
        return f"show-domains first page contradicts itself: total=0 with {len(raw_objs)} objects."
    return None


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
    global_name: str = "Global",
    default_host: str | None = None,
    mds_ip_by_name: dict[str, str] | None = None,
    mds_ip_by_domain: dict[str, str] | None = None,
    now_fn: Callable[[], datetime] = utc_now,
    require_uid: bool = True,
    fallback_uid: bool = False,
) -> DomainInfo | None:
    """Query `show-global-domain` with an explicit selector and parse it into a `Global` `DomainInfo` row."""
    eff_selector = global_name.strip() or "Global"
    try:
        res = await execute_cmd("show-global-domain", {"name": eff_selector, "details-level": "full"})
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


async def _resolve_fresh_known_sids(
    get_known_sids: Callable[[], Awaitable[Sequence[str] | None]] | None,
    fallback: Sequence[str] | None,
) -> Sequence[str] | None:
    """Refresh active/cached SIDs after login/re-login and merge with earlier SIDs before redaction (`DA-022`)."""
    refreshed: Sequence[str] | None = None
    if get_known_sids is not None:
        try:
            refreshed = await get_known_sids()
        except Exception:
            refreshed = None
    merged = list(dict.fromkeys([*(refreshed or ()), *(fallback or ())]))
    return merged or None


async def _fetch_first_domains_page(
    mgmt_name: str,
    execute_cmd: Callable[[str, dict[str, Any]], Awaitable[ApiCallResult]],
    log: Any,
    *,
    known_sids: Sequence[str] | None = None,
    get_known_sids: Callable[[], Awaitable[Sequence[str] | None]] | None = None,
) -> tuple[ApiCallResult, str, bool, ApiCallResult | None]:
    """Fetch page 0 of `show-domains` with `details-level=full` and optional `standard` RBAC fallback."""
    transport_or_auth_failed = False
    try:
        res = await execute_cmd("show-domains", {"details-level": "full", "limit": 500, "offset": 0})
    except ServerIdentityError:
        raise
    except Exception as exc:
        transport_or_auth_failed = True
        eff_sids = await _resolve_fresh_known_sids(get_known_sids, known_sids)
        res = ApiCallResult(
            success=False,
            status_code=0,
            error_code=type(exc).__name__,
            error_message=redact_sid(str(exc), known_sids=eff_sids),
        )

    details_level = "full"
    is_single_domain = False
    fallback_failed_res: ApiCallResult | None = None

    if not res.success:
        is_single_domain = is_single_domain_unsupported(res)
        if not is_single_domain and not transport_or_auth_failed and is_rbac_or_details_level_rejected(res):
            eff_sids = await _resolve_fresh_known_sids(get_known_sids, known_sids)
            safe_err = redact_sid(res.error_message or "", known_sids=eff_sids)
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
                eff_sids = await _resolve_fresh_known_sids(get_known_sids, known_sids)
                fb_res = ApiCallResult(
                    success=False,
                    status_code=0,
                    error_code=type(exc).__name__,
                    error_message=redact_sid(str(exc), known_sids=eff_sids),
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
    known_sids: Sequence[str] | None = None,
    get_known_sids: Callable[[], Awaitable[Sequence[str] | None]] | None = None,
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
            eff_sids = await _resolve_fresh_known_sids(get_known_sids, known_sids)
            safe_exc = redact_sid(str(exc), known_sids=eff_sids)
            log.warning(
                f"Pagination of show-domains on '{mgmt_name}' interrupted at offset {page_offset}: {safe_exc}",
                mgmt_name=mgmt_name,
                offset=page_offset,
                error=safe_exc,
            )
            return True, f"show-domains page at offset {page_offset} raised: {safe_exc}"
        if not page_res.success:
            eff_sids = await _resolve_fresh_known_sids(get_known_sids, known_sids)
            safe_err = redact_sid(page_res.error_message or f"HTTP {page_res.status_code}", known_sids=eff_sids)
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

    # DA-003 (SCN-SESS-021-4): normal termination must still reconcile unique coverage against the
    # advertised total; a shortfall means rows were missed (duplicates, sparse pages, or server drift)
    # and the set must not be trusted for pruning.
    if len(seen_domain_keys) < total_domains:
        msg = (
            f"show-domains pagination on '{mgmt_name}' terminated with {len(seen_domain_keys)} unique "
            f"domain keys, below the advertised total {total_domains}."
        )
        log.warning(
            f"{msg} Treating discovery as partial.",
            mgmt_name=mgmt_name,
            unique=len(seen_domain_keys),
            total=total_domains,
        )
        return True, msg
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
    known_sids: Sequence[str] | None = None,
    get_known_sids: Callable[[], Awaitable[Sequence[str] | None]] | None = None,
    log: Any = logger,
) -> MdsDiscoveryResult:
    """Execute bounded `show-domains` (with RBAC fallback) and `show-mdss` discovery."""
    existing_by_name: dict[str, DomainInfo] = {d.name: d for d in existing_domains}
    res, details_level, is_single_domain, fallback_failed_res = await _fetch_first_domains_page(
        mgmt_name,
        execute_cmd,
        log,
        known_sids=known_sids,
        get_known_sids=get_known_sids,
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
        total_violation = _first_page_total_violation(res.data, raw_objs)
        if total_violation is not None:
            # DA-003/DA-006 (SCN-SESS-021-4, SCN-SESS-024-4): malformed, contradictory, or
            # missing-but-suspect first-page `total` metadata cannot anchor pagination. Discovery stays
            # partial so `DomainService` persists upsert-only and never prunes cached domains.
            is_partial = True
            partial_error = total_violation
            log.warning(
                f"{total_violation} Treating show-domains discovery on '{mgmt_name}' as partial.",
                mgmt_name=mgmt_name,
                objects=len(raw_objs),
            )
            total_domains = len(raw_objs)
        else:
            total_domains = coerce_total_domains(res.data.get("total"), len(raw_objs))
        if isinstance(first_page, list) and len(first_page) > 0 and len(raw_objs) < total_domains and not is_partial:
            is_partial, partial_error = await _paginate_remaining_domains(
                mgmt_name,
                execute_cmd,
                details_level=details_level,
                raw_objs=raw_objs,
                total_domains=total_domains,
                log=log,
                known_sids=known_sids,
                get_known_sids=get_known_sids,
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


_SYNTHETIC_DOMAIN_UID_PREFIX = "domain:"


def extract_mds_cluster_ips(
    domains: Sequence[DomainInfo],
    mds_ip_by_name: Mapping[str, str] | None = None,
) -> set[str]:
    """Collect canonicalized MDS member IPs from `show-mdss` output and cached `DomainInfo.servers`."""
    ips: set[str] = set()
    mds_lookup: dict[str, str] = {}
    if mds_ip_by_name:
        for raw_name, raw_ip in mds_ip_by_name.items():
            canon = canonicalize_host(raw_ip)
            if canon:
                ips.add(canon)
                mds_lookup[str(raw_name)] = canon
                mds_lookup[str(raw_name).lower()] = canon
    for dom in domains:
        for srv in dom.servers:
            if not isinstance(srv, Mapping):
                continue
            # DA-023 (SCN-SESS-020-1): Reuse `_extract_server_mds_ip()` so all R80.40-R82 IP key
            # variants (`ip-address`, `ipv6-address`, flat `multi-domain-server-ip`, name/UID refs)
            # populate HA cluster IPs identically to domain parsing.
            raw_mds_ip = _extract_server_mds_ip(dict(srv), mds_lookup)
            if isinstance(raw_mds_ip, str) and raw_mds_ip.strip():
                canon = canonicalize_host(raw_mds_ip)
                if canon:
                    ips.add(canon)
    return ips


def _logical_domain_key(dom: DomainInfo) -> tuple[str, str]:
    target = classify_domain_info(dom)
    match target:
        case GlobalDomain():
            return ("global", "Global")
        case SystemData() | SmsLocal():
            return ("name", dom.name)
        case Cma(name=cma_name):
            if dom.uid and not dom.uid.startswith(_SYNTHETIC_DOMAIN_UID_PREFIX):
                return ("uid", dom.uid)
            return ("name", cma_name)
        case _:
            assert_never(target)


def _select_ha_domain_winner(
    candidates: Sequence[DomainInfo],
    *,
    server_hosts: Mapping[str, str],
    owner_by_ip: Mapping[str, str],
    mgmt_order: Mapping[str, int],
) -> DomainInfo:
    for cand in candidates:
        cand_host = server_hosts.get(cand.mgmt_name)
        mds_ip = canonicalize_host(cand.active_mds_ip or "")
        if cand_host and mds_ip and cand_host == mds_ip:
            return cand

    for cand in candidates:
        mds_ip = canonicalize_host(cand.active_mds_ip or "")
        owner_mgmt = owner_by_ip.get(mds_ip) if mds_ip else None
        if owner_mgmt:
            return cand.model_copy(update={"mgmt_name": owner_mgmt, "id": f"{owner_mgmt}:{cand.name}"})

    return min(candidates, key=lambda c: mgmt_order.get(c.mgmt_name, len(mgmt_order)))


def deduplicate_ha_mds_domains(
    domains: Sequence[DomainInfo],
    servers: Mapping[str, ServerEndpointConfig],
    *,
    mds_cluster_ips_by_mgmt: Mapping[str, set[str]] | None = None,
) -> tuple[list[DomainInfo], list[tuple[str, ...]]]:
    """Deduplicate domains owned by HA MDS peer servers to each domain's active MDS owner."""
    if len(servers) <= 1 or not domains:
        return list(domains), []

    server_names = list(servers.keys())
    mgmt_order = {m: idx for idx, m in enumerate(server_names)}
    server_hosts = {m: canonicalize_host(ep.host) for m, ep in servers.items() if canonicalize_host(ep.host)}
    known_ips: dict[str, set[str]] = {
        m: {canonicalize_host(ip) for ip in (mds_cluster_ips_by_mgmt or {}).get(m, ()) if canonicalize_host(ip)}
        for m in server_names
    }
    by_mgmt: dict[str, list[DomainInfo]] = {m: [] for m in server_names}
    for dom in domains:
        if dom.mgmt_name in known_ips:
            known_ips[dom.mgmt_name].update(extract_mds_cluster_ips([dom]))
            by_mgmt[dom.mgmt_name].append(dom)

    parent = {m: m for m in server_names}

    def _find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if mgmt_order[ra] <= mgmt_order[rb]:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for idx, m1 in enumerate(server_names):
        h1 = server_hosts.get(m1, "")
        ips1 = known_ips[m1]
        for m2 in server_names[idx + 1 :]:
            h2 = server_hosts.get(m2, "")
            ips2 = known_ips[m2]
            if (h2 and h2 in ips1) or (h1 and h1 in ips2) or bool(ips1 & ips2):
                _union(m1, m2)

    sigs_by_uid: dict[str, list[tuple[str, str]]] = {}
    for dom in domains:
        if dom.mgmt_name not in parent:
            continue
        target = classify_domain_info(dom)
        match target:
            case GlobalDomain() | SystemData() | SmsLocal():
                continue
            case Cma():
                if not dom.uid or dom.uid.startswith(_SYNTHETIC_DOMAIN_UID_PREFIX):
                    continue
            case _:
                assert_never(target)
        sig_ip = canonicalize_host(dom.active_ip or dom.active_mds_ip or "")
        if sig_ip:
            sigs_by_uid.setdefault(dom.uid, []).append((dom.mgmt_name, sig_ip))

    for pairs in sigs_by_uid.values():
        by_sig_ip: dict[str, list[str]] = {}
        for m_name, sig_ip in pairs:
            by_sig_ip.setdefault(sig_ip, []).append(m_name)
        for peer_list in by_sig_ip.values():
            if len(peer_list) > 1:
                first_peer = peer_list[0]
                for peer in peer_list[1:]:
                    _union(first_peer, peer)

    comp_members: dict[str, list[str]] = {}
    for m_name in server_names:
        comp_members.setdefault(_find(m_name), []).append(m_name)

    ha_clusters = [tuple(members) for members in comp_members.values() if len(members) >= 2]
    if not ha_clusters:
        return list(domains), []

    cluster_id_by_mgmt: dict[str, int] = {}
    owner_by_cluster_ip: dict[int, dict[str, str]] = {}
    for cid, members in enumerate(ha_clusters):
        ip_owner: dict[str, str] = {}
        for m_name in members:
            cluster_id_by_mgmt[m_name] = cid
            m_host = server_hosts.get(m_name)
            if m_host and m_host not in ip_owner:
                ip_owner[m_host] = m_name
        owner_by_cluster_ip[cid] = ip_owner

    result: list[DomainInfo] = [d for d in domains if d.mgmt_name not in cluster_id_by_mgmt]
    for cid, members in enumerate(ha_clusters):
        grouped: dict[tuple[str, str], list[DomainInfo]] = {}
        for m_name in members:
            for dom in by_mgmt[m_name]:
                grouped.setdefault(_logical_domain_key(dom), []).append(dom)
        for candidates in grouped.values():
            result.append(
                _select_ha_domain_winner(
                    candidates,
                    server_hosts=server_hosts,
                    owner_by_ip=owner_by_cluster_ip[cid],
                    mgmt_order=mgmt_order,
                )
            )
    return result, ha_clusters
