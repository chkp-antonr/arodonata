"""Shared serialization, cache freshness, pagination, filtering, and plan-signing helpers for MCP tools."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable, Sequence
from typing import Any, Literal

from arodonata.client import ArodonataClient
from arodonata.core.errors import sanitize_mapping
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import CANONICAL_ASSET_TYPES, CacheMode, SyncScope
from arodonata.core.models.domains import DomainInfo, resolve_domain_mds_host
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import RulebaseLayerEntry, RulebaseType
from arodonata.core.models.services import CPService
from arodonata.core.services.search_service import classify_search_term, matches_classified_term
from arodonata.cpcrud import Plan
from arodonata.cpcrud.state_reader import OBJECT_ITEM_TYPES, SERVICE_ITEM_TYPES
from arodonata.mcp.errors import (
    ToolFailure,
    consume_live_quota_if_needed,
    get_known_domain_names,
    resolve_mgmt_name,
    validate_domain_or_fail,
)
from arodonata.mcp.tools._cache import (
    _charge_force_fanout_quota as _charge_force_fanout_quota,
)
from arodonata.mcp.tools._cache import (
    _compute_cache_age as _compute_cache_age,
)
from arodonata.mcp.tools._cache import (
    _enforce_live_quota_if_sync_required as _enforce_live_quota_if_sync_required,
)
from arodonata.mcp.tools._cache import (
    _get_v2_cache as _get_v2_cache,
)
from arodonata.mcp.tools._cache import (
    _is_live_cache_mode as _is_live_cache_mode,
)
from arodonata.mcp.tools._cache import (
    _is_live_rulebase_call as _is_live_rulebase_call,
)
from arodonata.mcp.tools._cache import (
    _is_refresh_action as _is_refresh_action,
)
from arodonata.mcp.tools._cache import (
    _normalize_cache_mode as _normalize_cache_mode,
)
from arodonata.mcp.tools._cache import (
    _raise_if_sync_failed as _raise_if_sync_failed,
)
from arodonata.mcp.tools._cache import (
    _upgrade_uninitialized_cache_mode as _upgrade_uninitialized_cache_mode,
)
from arodonata.mcp.tools._cache import (
    _validate_explicit_fanout_caps as _validate_explicit_fanout_caps,
)
from arodonata.rulebase import RULEBASE_TYPE_TO_COMMAND, PolicyPackageInfo

MCPCacheModeInput = Literal["cache", "smart", "smart-fast", "force", "live"]
MAX_MCP_API_TIMEOUT_SECONDS: float = 300.0
MAX_STORED_PLANS: int = 256
CANONICAL_LAYER_AND_PACKAGE_TYPES: frozenset[str] = frozenset(
    {
        "layer",
        "access-layer",
        "https-layer",
        "threat-layer",
        "package",
        "policy-package",
    }
)
CANONICAL_SHOW_OBJECT_TYPES: frozenset[str] = (
    OBJECT_ITEM_TYPES
    | SERVICE_ITEM_TYPES
    | frozenset({t.lower() for t in CANONICAL_ASSET_TYPES})
    | CANONICAL_LAYER_AND_PACKAGE_TYPES
    | frozenset({"interoperable-device", "generic-object"})
)
RULEBASE_TYPE_TO_LIVE_COMMAND: dict[RulebaseType, str] = RULEBASE_TYPE_TO_COMMAND


def _canonical_plan_payload(plan_dict: dict[str, Any]) -> bytes:
    """Return canonical JSON bytes for a CPCRUD `Plan` dictionary excluding `plan_id` / `plan_signature`."""
    stripped = {k: v for k, v in plan_dict.items() if k not in ("plan_id", "plan_signature")}
    normalized = Plan.model_validate(stripped).model_dump(mode="json")
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_plan(
    hmac_key: bytes,
    plan_dict: dict[str, Any],
    *,
    owner_id: str | None = None,
    plan_id: str | None = None,
) -> str:
    """Compute HMAC-SHA256 hex digest over the canonical `Plan` bound to `owner_id` and `plan_id`."""
    payload = _canonical_plan_payload(plan_dict)
    eff_plan_id = (
        plan_id
        if plan_id is not None
        else (plan_dict.get("plan_id") if isinstance(plan_dict.get("plan_id"), str) else "")
    )
    if owner_id is not None or eff_plan_id:
        prefix = f"{owner_id or ''}\x00{eff_plan_id}".encode() + b"\x00"
        payload = prefix + payload
    return hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()


def _serialize_domain(
    dom: DomainInfo,
    details_level: str = "standard",
    *,
    default_host: str | None = None,
) -> dict[str, Any]:
    """Serialize `DomainInfo` preserving server-level fields (`servers`, `domain-type`, etc.) at `standard` / `full`."""
    level = (details_level or "standard").strip().lower()
    if level == "uid":
        return {
            "uid": dom.uid,
            "name": dom.name,
            "type": dom.domain_type,
            "mgmt_name": dom.mgmt_name,
        }

    base: dict[str, Any] = {}
    if dom.raw_data:
        base.update(sanitize_mapping(dom.raw_data))

    eff_mds_ip = resolve_domain_mds_host(dom, default_host) if default_host else dom.active_mds_ip
    base.update(
        {
            "uid": dom.uid,
            "name": dom.name,
            "type": dom.domain_type,
            "domain_type": dom.domain_type,
            "mgmt_name": dom.mgmt_name,
            "active_ip": dom.active_ip,
            "active_mds_ip": eff_mds_ip,
            "standby_ips": list(dom.standby_ips),
            "servers": list(dom.servers) if dom.servers else base.get("servers", []),
            "is_global": dom.is_global,
        }
    )
    return base


def _serialize_cached_model(
    item: CPObject | CPService | Asset,
    details_level: str,
    id_field: str,
    id_value: Any,
) -> dict[str, Any]:
    level = (details_level or "standard").strip().lower()
    if level == "uid":
        return {
            "id": item.id,
            id_field: id_value,
            "uid": item.uid,
            "name": item.name,
            "type": item.type,
            "mgmt_name": item.mgmt_name,
            "domain_name": item.domain_name,
        }
    dumped = item.model_dump(mode="json", exclude={"raw_data"} if level != "full" else set())
    if level == "full" and item.raw_data:
        dumped["raw_data"] = sanitize_mapping(item.raw_data)
    return dumped


def _serialize_object(obj: CPObject, details_level: str = "standard") -> dict[str, Any]:
    """Serialize `CPObject` according to `details_level`."""
    return _serialize_cached_model(obj, details_level, "object_id", obj.object_id)


def _serialize_service(svc: CPService, details_level: str = "standard") -> dict[str, Any]:
    """Serialize `CPService` according to `details_level`."""
    return _serialize_cached_model(svc, details_level, "service_id", svc.service_id)


def _serialize_asset(asset: Asset, details_level: str = "standard") -> dict[str, Any]:
    """Serialize `Asset` according to `details_level`."""
    return _serialize_cached_model(asset, details_level, "asset_id", asset.asset_id)


def _serialize_layer(layer: RulebaseLayerEntry, details_level: str = "standard") -> dict[str, Any]:
    """Serialize `RulebaseLayerEntry` according to `details_level`."""
    level = (details_level or "standard").strip().lower()
    if level == "uid":
        return {
            "uid": layer.uid,
            "name": layer.name,
            "type": f"{layer.rulebase_type}-layer",
            "mgmt_name": layer.mgmt_name,
            "domain_name": layer.domain_name,
        }
    base: dict[str, Any] = {
        "uid": layer.uid,
        "name": layer.name,
        "type": f"{layer.rulebase_type}-layer",
        "rulebase_type": layer.rulebase_type,
        "mgmt_name": layer.mgmt_name,
        "domain_name": layer.domain_name,
        "parent_layer_uid": layer.parent_layer_uid,
        "parent_rule_uid": layer.parent_rule_uid,
        "implicit_cleanup_action": layer.implicit_cleanup_action,
    }
    if level == "full" and layer.raw_data:
        base["raw_data"] = sanitize_mapping(layer.raw_data)
    return base


def _serialize_package(pkg: PolicyPackageInfo, details_level: str = "standard") -> dict[str, Any]:
    """Serialize `PolicyPackageInfo` according to `details_level`."""
    level = (details_level or "standard").strip().lower()
    if level == "uid":
        return {
            "uid": pkg.uid,
            "name": pkg.name,
            "type": "package",
            "mgmt_name": pkg.mgmt_name,
            "domain_name": pkg.domain_name,
        }
    dumped = pkg.model_dump(mode="json", exclude={"raw_data"} if level != "full" else set())
    dumped["type"] = "package"
    if level == "full" and pkg.raw_data:
        dumped["raw_data"] = sanitize_mapping(pkg.raw_data)
    return dumped


def _serialize_any_entity(
    entity: CPObject | CPService | Asset | RulebaseLayerEntry | PolicyPackageInfo,
    details_level: str = "standard",
) -> dict[str, Any]:
    """Serialize any cached entity (`CPObject`, `CPService`, `Asset`, `RulebaseLayerEntry`, `PolicyPackageInfo`)."""
    if isinstance(entity, CPObject):
        return _serialize_object(entity, details_level=details_level)
    if isinstance(entity, CPService):
        return _serialize_service(entity, details_level=details_level)
    if isinstance(entity, Asset):
        return _serialize_asset(entity, details_level=details_level)
    if isinstance(entity, RulebaseLayerEntry):
        return _serialize_layer(entity, details_level=details_level)
    return _serialize_package(entity, details_level=details_level)


def _entity_scope_and_type(
    entity: CPObject | CPService | Asset | RulebaseLayerEntry | PolicyPackageInfo,
) -> tuple[SyncScope, str]:
    if isinstance(entity, CPService):
        return "services", entity.type
    if isinstance(entity, Asset):
        return "assets", "*"
    if isinstance(entity, (RulebaseLayerEntry, PolicyPackageInfo)):
        return "rulebase", "*"
    return "objects", entity.type


def _build_page_envelope(
    items: Sequence[dict[str, Any]],
    *,
    limit: int,
    offset: int,
    source: Literal["cache", "live"],
    cache_age_seconds: float | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build standard Check Point / Arodonata MCP paginated envelope."""
    eff_offset = max(0, offset)
    eff_limit = max(1, min(limit, 500))
    total = len(items)
    sliced = list(items[eff_offset : eff_offset + eff_limit])
    envelope: dict[str, Any] = {
        "from": (eff_offset + 1) if sliced else 0,
        "to": eff_offset + len(sliced),
        "total": total,
        "source": source,
        "cache_age_seconds": cache_age_seconds if source == "cache" else None,
        "objects": sliced,
    }
    if extra:
        envelope.update(extra)
    return envelope


def _filter_cp_objects(objs: Sequence[CPObject], filter_text: str | None) -> list[CPObject]:
    if not filter_text or not filter_text.strip():
        return list(objs)
    term = classify_search_term(filter_text.strip())
    return [o for o in objs if matches_classified_term(o, term)]


def _filter_cp_services(svcs: Sequence[CPService], filter_text: str | None) -> list[CPService]:
    if not filter_text or not filter_text.strip():
        return list(svcs)
    needle = filter_text.strip().lower()
    out: list[CPService] = []
    for s in svcs:
        hay = [s.name, s.uid, s.port or "", s.protocol or "", s.comments or "", s.type]
        if any(needle in h.lower() for h in hay if h):
            out.append(s)
    return out


def _filter_assets(assets: Sequence[Asset], filter_text: str | None) -> list[Asset]:
    if not filter_text or not filter_text.strip():
        return list(assets)
    needle = filter_text.strip().lower()
    out: list[Asset] = []
    for a in assets:
        hay = [
            a.name,
            a.uid,
            a.ipv4_address or "",
            a.type,
            a.version or "",
            a.os_name or "",
            a.comments or "",
        ]
        if any(needle in h.lower() for h in hay if h):
            out.append(a)
    return out


async def _validate_optional_domains(
    client: ArodonataClient,
    eff_mgmt: str | None,
    domains: Sequence[str] | None,
    cache_mode: CacheMode = "smart",
    *,
    probed_servers: set[str] | None = None,
) -> None:
    if not domains:
        return
    offline = cache_mode == "cache"
    probed = probed_servers if probed_servers is not None else set()
    if eff_mgmt:
        for dom in domains:
            allow_live = not offline and eff_mgmt not in probed
            await validate_domain_or_fail(client, eff_mgmt, dom, allow_refresh=allow_live, probed_servers=probed)
        return
    mgmt_names = list(client.settings.mgmt_names) or [resolve_mgmt_name(client, None)]
    if len(mgmt_names) == 1:
        single_mgmt = resolve_mgmt_name(client, mgmt_names[0])
        for dom in domains:
            allow_live = not offline and single_mgmt not in probed
            await validate_domain_or_fail(client, single_mgmt, dom, allow_refresh=allow_live, probed_servers=probed)
        return
    for raw_dom in domains:
        clean_dom = raw_dom.strip() if raw_dom else ""
        if not clean_dom or clean_dom == "System Data":
            continue
        found = False
        known_all: list[str] = []
        for m_name in mgmt_names:
            allow_live = not offline and m_name not in probed
            if allow_live and not await client.cache.get_domains(mgmt_name=m_name, include_global=True):
                consume_live_quota_if_needed()
            names = await get_known_domain_names(client, m_name, refresh_if_empty=allow_live, probed_servers=probed)
            if clean_dom in names:
                found = True
                break
            known_all.extend(f"{m_name}:{n}" for n in names if f"{m_name}:{n}" not in known_all)
        if not found and known_all:
            raise ToolFailure(
                f"Unknown domain {clean_dom!r} across configured management servers ({', '.join(mgmt_names)}). "
                f"Known domains: {', '.join(known_all)}.",
                domain=clean_dom,
            )


async def resolve_and_validate_scope(
    client: ArodonataClient,
    mgmt_name: str | None,
    *,
    domain: str | None = None,
    domains: Sequence[str] | None = None,
    cache_mode: CacheMode = "smart",
) -> tuple[str | None, str | None, list[str] | None]:
    """Resolve optional `mgmt_name`, normalize `domain`/`domains`, and pre-validate domains once."""
    eff_mgmt = resolve_mgmt_name(client, mgmt_name) if mgmt_name else None
    eff_domain = domain.strip() if domain and domain.strip() else None
    clean_domains = [d.strip() for d in domains if d and d.strip()] if domains is not None else None

    to_validate: list[str] = []
    if eff_domain:
        to_validate.append(eff_domain)
    if clean_domains:
        for dom in clean_domains:
            if dom not in to_validate:
                to_validate.append(dom)

    await _validate_optional_domains(client, eff_mgmt, to_validate, cache_mode=cache_mode)
    return eff_mgmt, eff_domain, clean_domains


async def _fetch_live_collection(
    client: ArodonataClient,
    *,
    eff_mgmt: str,
    eff_domain: str | None,
    live_types: Sequence[str],
    command_resolver: Callable[[str], tuple[str, dict[str, Any]]],
    filter_text: str | None,
    names: Sequence[str] | None = None,
    uids: Sequence[str] | None = None,
    details_level: str,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    """Fetch live Check Point objects or services across one or more normalized types."""
    clean_names = {n.strip() for n in (names or []) if isinstance(n, str) and n.strip()}
    clean_uids = {u.strip() for u in (uids or []) if isinstance(u, str) and u.strip()}
    has_identity_filter = bool(clean_names or clean_uids)
    combined_raw: list[dict[str, Any]] = []
    for t_name in live_types:
        live_cmd, extra_payload = command_resolver(t_name)
        if has_identity_filter or len(live_types) > 1:
            query_payload: dict[str, Any] = dict(extra_payload)
            if filter_text:
                query_payload["filter"] = filter_text
            q_res = await client.api_query(
                eff_mgmt,
                live_cmd,
                domain=eff_domain,
                details_level=details_level,
                payload=query_payload,
                limit=500,
            )
            if not q_res.success:
                raise ToolFailure(
                    f"{live_cmd} failed on {eff_mgmt!r} ({eff_domain or 'default'}): {q_res.error_message or 'API error'}",
                    mgmt_name=eff_mgmt,
                    domain=eff_domain,
                )
            objs_raw = list(q_res.objects)
            if has_identity_filter:
                objs_raw = [
                    o
                    for o in objs_raw
                    if isinstance(o, dict)
                    and (not clean_names or str(o.get("name") or "") in clean_names)
                    and (not clean_uids or str(o.get("uid") or "") in clean_uids)
                ]
            combined_raw.extend(objs_raw)
            continue

        payload: dict[str, Any] = {
            **extra_payload,
            "limit": max(1, min(limit, 500)),
            "offset": max(0, offset),
            "details-level": details_level,
        }
        if filter_text:
            payload["filter"] = filter_text
        res = await client.api_call(eff_mgmt, live_cmd, payload, domain=eff_domain)
        if not res.success:
            raise ToolFailure(
                f"{live_cmd} failed on {eff_mgmt!r} ({eff_domain or 'default'}): {res.error_message or 'API error'}",
                mgmt_name=eff_mgmt,
                domain=eff_domain,
            )
        objs_raw = res.data.get("objects", []) if isinstance(res.data.get("objects"), list) else []
        return {
            "from": res.data.get("from", (offset + 1) if objs_raw else 0),
            "to": res.data.get("to", offset + len(objs_raw)),
            "total": res.data.get("total", len(objs_raw)),
            "source": "live",
            "cache_age_seconds": None,
            "mgmt_name": eff_mgmt,
            "domain": eff_domain,
            "objects": objs_raw,
        }

    return _build_page_envelope(
        combined_raw,
        limit=limit,
        offset=offset,
        source="live",
        cache_age_seconds=None,
        extra={"mgmt_name": eff_mgmt, "domain": eff_domain},
    )
