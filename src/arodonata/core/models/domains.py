"""Domain, session cache, and synchronization state models."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from arodonata.core.errors import REDACTED_PLACEHOLDER, redact_sid
from arodonata.core.models.common import ApiCallResult, SyncScope, SyncStatus, to_naive_utc, utc_now
from arodonata.core.primitives import canonicalize_host, format_composite_id


class DomainInfo(BaseModel):
    """Check Point Management / MDSM domain metadata."""

    model_config = ConfigDict(extra="ignore")

    id: str = ""
    mgmt_name: str
    uid: str
    name: str
    domain_type: str = "domain"
    active_ip: str | None = None
    active_mds_ip: str | None = None
    standby_ips: list[str] = Field(default_factory=list)
    servers: list[dict[str, Any]] = Field(default_factory=list)
    is_global: bool = False
    raw_data: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=utc_now)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = format_composite_id(self.mgmt_name, self.name)
        self.updated_at = to_naive_utc(self.updated_at) or utc_now()


class SIDCacheEntry(BaseModel):
    """Shared read-only Check Point session identifier entry with SID-safe repr()."""

    model_config = ConfigDict(extra="ignore")

    id: str = ""
    mgmt_name: str
    domain_name: str
    sid: str = Field(repr=False, exclude=True)
    server_ip: str
    tls_identity_host: str | None = None
    session_uid: str | None = None
    auth_identity: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    last_used_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = (
                format_composite_id(self.mgmt_name, self.domain_name, self.auth_identity)
                if self.auth_identity
                else format_composite_id(self.mgmt_name, self.domain_name)
            )
        self.created_at = to_naive_utc(self.created_at) or utc_now()
        self.last_used_at = to_naive_utc(self.last_used_at) or utc_now()
        self.expires_at = to_naive_utc(self.expires_at)

    def __repr__(self) -> str:
        return (
            f"SIDCacheEntry(id={self.id!r}, mgmt_name={self.mgmt_name!r}, "
            f"domain_name={self.domain_name!r}, server_ip={self.server_ip!r}, "
            f"sid={REDACTED_PLACEHOLDER!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class DomainSyncState(BaseModel):
    """Per-(mgmt_name, domain_name, scope, item_type) synchronization state."""

    model_config = ConfigDict(extra="ignore")

    id: str = ""
    mgmt_name: str
    domain_name: str
    scope: SyncScope
    item_type: str = "*"
    last_published_at: datetime | None = None
    last_session_uid: str | None = None
    synced_at: datetime | None = None
    status: SyncStatus = "idle"
    object_count: int = 0
    last_error: str | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = self.make_id(self.mgmt_name, self.domain_name, self.scope, self.item_type)
        self.last_published_at = to_naive_utc(self.last_published_at)
        self.synced_at = to_naive_utc(self.synced_at)
        if self.last_error:
            self.last_error = redact_sid(self.last_error)

    @staticmethod
    def make_id(mgmt_name: str, domain_name: str, scope: str, item_type: str = "*") -> str:
        """Build the canonical composite primary key for domain_sync_state."""
        return format_composite_id(mgmt_name, domain_name, scope, item_type)


class RefreshOutcome(BaseModel):
    """Summary outcome returned by `refresh_objects`, `refresh_services`, `refresh_assets`, and `refresh_rulebases`."""

    model_config = ConfigDict(extra="ignore")

    scope: SyncScope
    refreshed_domains: list[str] = Field(default_factory=list)
    skipped_domains: list[str] = Field(default_factory=list)
    failed_domains: dict[str, str] = Field(default_factory=dict)
    total_items: int = 0

    def model_post_init(self, __context: Any) -> None:
        if self.failed_domains:
            self.failed_domains = {k: redact_sid(v) for k, v in self.failed_domains.items()}


WarmupTaskStatus = Literal["running", "completed", "failed", "cancelled"]


class WarmupStatusEntry(BaseModel):
    """Structured status record for background object/service cache warm-up flights."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domains: list[str] = Field(default_factory=list)
    types: list[str] = Field(default_factory=list)
    include_global: bool = False
    include_services: bool = False
    status: WarmupTaskStatus = "running"
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    refreshed_domains: list[str] = Field(default_factory=list)
    failed_domains: dict[str, str] = Field(default_factory=dict)
    error: str | None = None

    def model_post_init(self, __context: Any) -> None:
        self.started_at = to_naive_utc(self.started_at) or utc_now()
        self.completed_at = to_naive_utc(self.completed_at)


_LOG_SERVER_TYPES: frozenset[str] = frozenset(
    {
        "log server",
        "multi-domain-log-server",
        "domain-log-server",
    }
)


def _is_ip_literal(value: str) -> bool:
    """Return `True` if `value` is a valid IPv4 or IPv6 literal (with optional brackets)."""
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _normalize_servers_list(raw_servers: Any) -> list[dict[str, Any]]:
    """Normalize Check Point `servers` payloads (list or dict with `domain-management-server`) into a list of dicts."""
    if isinstance(raw_servers, list):
        return [s for s in raw_servers if isinstance(s, dict)]
    if isinstance(raw_servers, dict):
        result: list[dict[str, Any]] = []
        for key in ("domain-management-server", "management-server", "servers"):
            sub = raw_servers.get(key)
            if isinstance(sub, list):
                result.extend(s for s in sub if isinstance(s, dict))
        if not result:
            log_sub = raw_servers.get("domain-log-server")
            if isinstance(log_sub, list):
                result.extend(s for s in log_sub if isinstance(s, dict))
        return result
    return []


def _is_log_only_server(srv: dict[str, Any]) -> bool:
    """Return `True` if a `show-domains` server entry represents a log-only server rather than a CMA/DMS."""
    raw_type = srv.get("type")
    return isinstance(raw_type, str) and raw_type.strip().lower() in _LOG_SERVER_TYPES


def _extract_server_ip(srv: dict[str, Any]) -> str | None:
    """Extract the primary IP string from a Check Point `show-domains` server entry."""
    for key in ("ipv4-address", "ip-address", "ipv6-address", "ip"):
        val = srv.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _build_case_insensitive_lookup(mapping: dict[str, str] | None) -> dict[str, str]:
    """Build a lookup dict preserving exact keys plus lowercased aliases for case-insensitive matching."""
    if not mapping:
        return {}
    out: dict[str, str] = {}
    for k, v in mapping.items():
        if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
            ck = k.strip()
            cv = v.strip()
            out[ck] = cv
            out.setdefault(ck.lower(), cv)
    return out


def _lookup_mds_ip(candidate: Any, mds_lookup: dict[str, str]) -> str | None:
    """Resolve an MDS IP from an IP literal string or name/UID lookup table."""
    if not isinstance(candidate, str):
        return None
    cleaned = candidate.strip()
    if not cleaned:
        return None
    if _is_ip_literal(cleaned):
        return cleaned
    if mds_lookup:
        return mds_lookup.get(cleaned) or mds_lookup.get(cleaned.lower())
    return None


def _extract_server_mds_ip(srv: dict[str, Any], mds_lookup: dict[str, str]) -> str | None:
    """Extract hosting MDS IP from `multi-domain-server` (dict or string) or flat MDS IP fields."""
    mds_obj = srv.get("multi-domain-server")
    if isinstance(mds_obj, dict):
        for key in ("ipv4-address", "ip-address", "ipv6-address", "ip"):
            val = mds_obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for ref_key in ("name", "uid"):
            resolved = _lookup_mds_ip(mds_obj.get(ref_key), mds_lookup)
            if resolved:
                return resolved
    elif isinstance(mds_obj, str):
        resolved = _lookup_mds_ip(mds_obj, mds_lookup)
        if resolved:
            return resolved
    for flat_key in ("multi-domain-server-ip", "mds-ip", "multi-domain-server-ipv4-address"):
        resolved = _lookup_mds_ip(srv.get(flat_key), mds_lookup)
        if resolved:
            return resolved
    return None


def resolve_domain_mds_host(dom: DomainInfo, fallback_host: str) -> str:
    """Resolve the canonical MDS grouping host for `dom`, falling back to `fallback_host` rather than per-CMA `active_ip`.

    Also detects legacy cached rows where `active_mds_ip == active_ip` contradicts `dom.servers` (no inline MDS IP
    matching `active_mds_ip` and distinct from `fallback_host`), preventing per-CMA concurrency collapse before TTL expiry.
    """
    fallback = fallback_host.strip()
    raw_mds = dom.active_mds_ip.strip() if isinstance(dom.active_mds_ip, str) else ""
    if not raw_mds:
        return fallback

    raw_active = dom.active_ip.strip() if isinstance(dom.active_ip, str) else ""
    if raw_active and not dom.is_global and dom.servers:
        canon_mds = canonicalize_host(raw_mds)
        canon_active = canonicalize_host(raw_active)
        canon_fallback = canonicalize_host(fallback) if fallback else ""
        if canon_mds == canon_active and canon_fallback and canon_mds != canon_fallback:
            inline_mds_ips = {
                canonicalize_host(ip)
                for srv in dom.servers
                if isinstance(srv, dict)
                for ip in (_extract_server_mds_ip(srv, {}),)
                if ip
            }
            if canon_mds not in inline_mds_ips:
                return fallback
    return raw_mds


def parse_domain_entry(
    mgmt_name: str,
    raw: dict[str, Any],
    *,
    mds_ip_by_name: dict[str, str] | None = None,
    mds_ip_by_domain: dict[str, str] | None = None,
    default_host: str | None = None,
    now_fn: Callable[[], datetime] | None = None,
    fallback_uid: bool = False,
) -> DomainInfo:
    """Convert a raw Check Point `show-domains` / `show-domain` / `show-global-domain` dict into `DomainInfo`."""
    uid = str(raw.get("uid") or "")
    name = str(raw.get("name") or "")
    dom_type = str(raw.get("type") or raw.get("domain-type") or "domain")
    is_global = dom_type in ("global", "global-domain") or name == "Global" or bool(raw.get("is_global"))

    servers_list = _normalize_servers_list(raw.get("servers"))
    mgmt_servers = [s for s in servers_list if not _is_log_only_server(s)]
    candidate_servers = mgmt_servers or servers_list

    mds_lookup = _build_case_insensitive_lookup(mds_ip_by_name)
    domain_mds_lookup = _build_case_insensitive_lookup(mds_ip_by_domain)

    active_ip: str | None = raw.get("active_ip") or raw.get("active-ip")
    active_mds_ip: str | None = raw.get("active_mds_ip") or raw.get("active-mds-ip")
    standby_ips: list[str] = []

    for srv in candidate_servers:
        srv_ip = _extract_server_ip(srv)
        mds_ip = _extract_server_mds_ip(srv, mds_lookup)

        if bool(srv.get("active")):
            if srv_ip:
                active_ip = srv_ip
            if mds_ip:
                active_mds_ip = mds_ip
        elif srv_ip:
            standby_ips.append(srv_ip)

    if active_ip is None and is_global and active_mds_ip:
        active_ip = active_mds_ip

    if candidate_servers and (active_ip is None or active_mds_ip is None):
        first_srv = candidate_servers[0]
        if active_ip is None:
            first_ip = _extract_server_ip(first_srv)
            if first_ip:
                active_ip = first_ip
        if active_mds_ip is None:
            first_mds_ip = _extract_server_mds_ip(first_srv, mds_lookup)
            if first_mds_ip:
                active_mds_ip = first_mds_ip

    if active_mds_ip is None and domain_mds_lookup:
        active_mds_ip = (
            domain_mds_lookup.get(name)
            or domain_mds_lookup.get(name.lower())
            or (domain_mds_lookup.get(uid) if uid else None)
        )

    if active_ip is None and default_host:
        active_ip = default_host
    if active_mds_ip is None and default_host:
        active_mds_ip = default_host

    kwargs: dict[str, Any] = {}
    if now_fn is not None:
        kwargs["updated_at"] = now_fn()

    return DomainInfo(
        id=f"{mgmt_name}:{name}",
        mgmt_name=mgmt_name,
        uid=uid or (f"domain:{mgmt_name}:{name}" if fallback_uid else ""),
        name=name,
        domain_type="global" if is_global else dom_type,
        active_ip=active_ip,
        active_mds_ip=active_mds_ip,
        standby_ips=standby_ips,
        servers=servers_list,
        is_global=is_global,
        raw_data=dict(raw),
        **kwargs,
    )


def parse_domain_dict(
    mgmt_name: str,
    raw: dict[str, Any],
    *,
    default_host: str | None = None,
    mds_ip_by_name: dict[str, str] | None = None,
    mds_ip_by_domain: dict[str, str] | None = None,
    now_fn: Callable[[], datetime] = utc_now,
) -> DomainInfo:
    """Convert a raw Check Point `show-domains` / `show-domain` / `show-global-domain` dict with domain fallbacks."""
    return parse_domain_entry(
        mgmt_name,
        raw,
        default_host=default_host,
        mds_ip_by_name=mds_ip_by_name,
        mds_ip_by_domain=mds_ip_by_domain,
        now_fn=now_fn,
        fallback_uid=True,
    )


_RBAC_DETAILS_LEVEL_TOKENS: tuple[str, ...] = (
    "err_forbidden",
    "forbidden",
    "permission",
    "not authorized",
    "unauthorized",
    "not allowed",
    "details-level",
    "details_level",
    "privileges",
)


def is_rbac_or_details_level_rejected(res: ApiCallResult) -> bool:
    """Return `True` if `show-domains` with `details-level=full` was rejected due to RBAC / permissions."""
    if res.status_code in (401, 403):
        return True
    err_lower = (res.error_message or "").lower()
    code_lower = (res.error_code or "").lower()
    return any(tok in err_lower or tok in code_lower for tok in _RBAC_DETAILS_LEVEL_TOKENS)
