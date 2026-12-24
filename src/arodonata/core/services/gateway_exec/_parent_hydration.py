"""Shared cross-domain VSX parent-domain hydration and unresolved-VS warning helpers."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

import arlogi

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import CacheError, redact_sid
from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import RefreshOutcome
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.ports import AssetCachePort
from arodonata.core.primitives import parse_composite_id
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.gateway_exec.resolver import (
    _is_unlinked_vgw_candidate,
    _is_vs_slot_stub,
    classify_execution_role,
)
from arodonata.core.services.sync.probe import collect_active_write_sids, collect_known_sids

logger = arlogi.get_logger(__name__)

_MAX_PARENT_HYDRATION_DOMAINS = 32
_PARENT_DOMAIN_RAW_KEYS: tuple[str, ...] = (
    "vsx-gateway",
    "vsx_gateway",
    "vsx-cluster",
    "vsx_cluster",
    "contained-in",
    "contained_in",
    "parent",
    "vsx",
    "vsxGateway",
    "vsxCluster",
)


def matches_gateway_filter(asset: Asset, tokens: set[str]) -> bool:
    """Return `True` if `tokens` is empty or matches any canonical identifier of `asset`."""
    if not tokens:
        return True
    return bool(
        tokens.intersection(
            {
                asset.uid.lower(),
                asset.name.lower(),
                asset.id.lower(),
                asset.asset_id.lower(),
            }
        )
    )


def _has_control_or_nul(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _extract_domain_from_mapping(mapping: Mapping[str, Any]) -> str | None:
    dom_val = mapping.get("domain")
    if isinstance(dom_val, Mapping):
        for key in ("name", "domain-name", "domain_name"):
            sub = dom_val.get(key)
            if isinstance(sub, str) and sub.strip():
                return sub.strip()
    elif isinstance(dom_val, str) and dom_val.strip():
        return dom_val.strip()
    return None


def _slot_matches_vs_uid(slot: Asset, vs_asset: Asset) -> bool:
    for key in ("linked-target", "target-uid", "virtual-system-uid"):
        val = slot.raw_data.get(key)
        if isinstance(val, str) and val.strip() == vs_asset.uid:
            return True
        if isinstance(val, Mapping) and str(val.get("uid") or "").strip() == vs_asset.uid:
            return True
    return False


def _slot_matches_vs_name(slot: Asset, vs_asset: Asset) -> bool:
    s_cf = slot.name.casefold()
    v_cf = vs_asset.name.casefold()
    return bool(v_cf and (s_cf == v_cf or s_cf.endswith(f"_{v_cf}")))


def _hints_from_record(rec: Asset) -> list[str]:
    hints: list[str] = []
    for comp_id in (rec.parent_id, rec.parent_asset_id):
        parsed = parse_composite_id(comp_id, expected_parts=3) if comp_id else None
        if parsed is not None:
            hints.append(parsed[1])
    for key in _PARENT_DOMAIN_RAW_KEYS:
        raw_val = rec.raw_data.get(key)
        if isinstance(raw_val, Mapping):
            dom_hint = _extract_domain_from_mapping(raw_val)
            if dom_hint:
                hints.append(dom_hint)
    return hints


def _collect_asset_parent_domain_hints(asset: Asset, slot_stubs: Sequence[Asset]) -> list[str]:
    hints = _hints_from_record(asset)
    uid_matched = [slot for slot in slot_stubs if _slot_matches_vs_uid(slot, asset)]
    matched_slots = uid_matched or [slot for slot in slot_stubs if _slot_matches_vs_name(slot, asset)]
    for slot in matched_slots:
        hints.extend(_hints_from_record(slot))
    return hints


async def _raise_hydration_cache_error(
    outcome: RefreshOutcome,
    *,
    settings: ArodonataSettings,
    cache: Any,
    mgmt_names: Sequence[str],
    api: Any = None,
) -> None:
    known_secrets: list[str] = []
    seen_secrets: set[str] = set()

    def _add(val: str | None) -> None:
        if val and val not in seen_secrets:
            seen_secrets.add(val)
            known_secrets.append(val)

    for m_name in mgmt_names:
        if not m_name or m_name == "__raw__":
            continue
        for sid in collect_active_write_sids(m_name):
            _add(sid)
        for sid in await collect_known_sids(cache, m_name, api=api):
            _add(sid)
    if settings.gateway_ssh_password is not None:
        _add(settings.gateway_ssh_password.get_secret_value())
    if settings.gateway_ssh_passphrase is not None:
        _add(settings.gateway_ssh_passphrase.get_secret_value())
    details = "; ".join(
        f"{redact_sid(k, known_sids=known_secrets or None)}: {redact_sid(str(v), known_sids=known_secrets or None)}"
        for k, v in sorted(outcome.failed_domains.items())
    )
    raise CacheError(f"Failed to hydrate required domain assets: {details}")


async def hydrate_domains_and_vsx_parents(
    *,
    settings: ArodonataSettings,
    cache: AssetCachePort,
    asset_service: AssetRefreshService,
    mgmt_name: str | None,
    domain_set: set[str] | None,
    gw_tokens: set[str],
    include_global: bool,
    fail_on_parent_hydration_error: bool = False,
    require_servers_for_full_refresh: bool = True,
) -> list[Asset]:
    """Hydrate requested domains and any uncached cross-domain VSX parent domains without whole-MDS scans."""
    all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)
    if domain_set is None:
        if (
            not all_mgmt_assets
            or (mgmt_name is None and set(settings.servers.keys()) - {a.mgmt_name for a in all_mgmt_assets})
        ) and (not require_servers_for_full_refresh or settings.servers):
            outcome = await asset_service.refresh_assets(
                mgmt_name=mgmt_name,
                domains=None,
                include_global=include_global,
                mode="smart",
            )
            if fail_on_parent_hydration_error and outcome.failed_domains:
                mgmts = [mgmt_name] if mgmt_name is not None else list(settings.servers.keys())
                await _raise_hydration_cache_error(
                    outcome,
                    settings=settings,
                    cache=cache,
                    mgmt_names=mgmts,
                    api=getattr(asset_service, "_api", None),
                )
            all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)
        return all_mgmt_assets

    cached_doms_by_mgmt: dict[str, set[str]] = defaultdict(set)
    for asset in all_mgmt_assets:
        cached_doms_by_mgmt[asset.mgmt_name].add(asset.domain_name)
    target_mgmts = [mgmt_name] if mgmt_name is not None else list(settings.servers.keys())
    missing_domains = sorted(
        {d for m_name in target_mgmts for d in domain_set if d not in cached_doms_by_mgmt.get(m_name, set())}
    )
    if missing_domains:
        outcome = await asset_service.refresh_assets(
            mgmt_name=mgmt_name,
            domains=missing_domains,
            include_global=include_global or ("Global" in missing_domains),
            mode="smart",
        )
        if fail_on_parent_hydration_error and outcome.failed_domains:
            await _raise_hydration_cache_error(
                outcome,
                settings=settings,
                cache=cache,
                mgmt_names=target_mgmts,
                api=getattr(asset_service, "_api", None),
            )
        all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)
        cached_doms_by_mgmt = defaultdict(set)
        for asset in all_mgmt_assets:
            cached_doms_by_mgmt[asset.mgmt_name].add(asset.domain_name)

    known_servers = set(settings.servers.keys())
    get_domains_fn = getattr(cache, "get_domains", None)
    valid_doms_cache: dict[str, dict[str, str]] = {}
    parent_by_mgmt: dict[str, dict[str, str]] = defaultdict(dict)
    slot_stubs_by_mgmt: dict[str, list[Asset]] = defaultdict(list)
    for stub in all_mgmt_assets:
        if _is_vs_slot_stub(stub):
            slot_stubs_by_mgmt[stub.mgmt_name].append(stub)

    for asset in all_mgmt_assets:
        if asset.domain_name not in domain_set:
            continue
        m_name = asset.mgmt_name
        if not m_name or m_name == "__raw__" or (known_servers and m_name not in known_servers):
            continue
        if gw_tokens and not matches_gateway_filter(asset, gw_tokens):
            continue
        role = classify_execution_role(asset)
        if role == "virtual_switch":
            continue
        is_vs_like = (
            role == "virtual_system"
            or "virtual-system" in asset.type.lower()
            or asset.type in ("vs-netobj", "CpmiVsNetobj", "CpmiVsClusterNetobj")
            or _is_unlinked_vgw_candidate(asset)
        )
        if not is_vs_like:
            continue

        cached_keys = {d.strip().casefold() for d in cached_doms_by_mgmt.get(m_name, set())}
        for raw_hint in _collect_asset_parent_domain_hints(asset, slot_stubs_by_mgmt.get(m_name, ())):
            cand = raw_hint.strip()
            if not cand or cand == "__raw__":
                continue
            if _has_control_or_nul(cand):
                logger.warning(
                    "Ignoring parent domain candidate with control characters for %s:%s",
                    m_name,
                    asset.name,
                )
                continue
            cand_key = cand.casefold()
            if cand_key in cached_keys:
                continue

            if m_name not in valid_doms_cache:
                dom_infos = await get_domains_fn(mgmt_name=m_name) if callable(get_domains_fn) else None
                dom_outcome: Any = None
                if not dom_infos:
                    coord = getattr(asset_service, "_coordinator", None)
                    dom_svc = getattr(coord, "_domain_service", None)
                    refresh_doms = getattr(dom_svc, "refresh_domains", None)
                    if callable(refresh_doms):
                        dom_outcome = await refresh_doms(mgmt_name=m_name, mode="smart")
                        if callable(get_domains_fn):
                            dom_infos = await get_domains_fn(mgmt_name=m_name)
                inv_map = {
                    d.name.strip().casefold(): d.name.strip() for d in (dom_infos or ()) if d.name and d.name.strip()
                }
                if not inv_map:
                    if fail_on_parent_hydration_error:
                        failed_doms = getattr(dom_outcome, "failed_domains", None)
                        if dom_outcome is not None and failed_doms:
                            await _raise_hydration_cache_error(
                                dom_outcome,
                                settings=settings,
                                cache=cache,
                                mgmt_names=[m_name],
                                api=getattr(asset_service, "_api", None),
                            )
                        raise CacheError(
                            f"Cannot validate cross-domain VSX parent domain(s) for {m_name}: "
                            "domain inventory is unavailable"
                        )
                    logger.warning(
                        "Skipping cross-domain VSX parent hydration for %s: cached domain inventory is empty",
                        m_name,
                    )
                valid_doms_cache[m_name] = inv_map

            inv_map = valid_doms_cache[m_name]
            if not inv_map:
                continue
            if cand_key not in inv_map:
                logger.warning(
                    "Ignoring unknown VSX parent domain %r for %s:%s (not in cached domain inventory)",
                    redact_sid(cand),
                    m_name,
                    asset.name,
                )
                continue
            canonical = inv_map[cand_key]

            parent_by_mgmt[m_name].setdefault(cand_key, canonical)

    if not parent_by_mgmt:
        return all_mgmt_assets

    total_parent_domains = sum(len(dom_map) for dom_map in parent_by_mgmt.values())
    if fail_on_parent_hydration_error and total_parent_domains > _MAX_PARENT_HYDRATION_DOMAINS:
        raise CacheError(
            f"Cross-domain VSX parent hydration requires {total_parent_domains} domain(s), "
            f"exceeding cap {_MAX_PARENT_HYDRATION_DOMAINS}; narrow the requested domains or gateways."
        )

    remaining_budget = _MAX_PARENT_HYDRATION_DOMAINS
    for m_name in sorted(parent_by_mgmt):
        if remaining_budget <= 0:
            break
        doms = sorted(parent_by_mgmt[m_name].values())
        if len(doms) > remaining_budget:
            logger.warning(
                "Cross-domain parent hydration truncated from %d to remaining cap %d for %s",
                len(doms),
                remaining_budget,
                m_name,
            )
            doms = doms[:remaining_budget]
        remaining_budget -= len(doms)
        outcome = await asset_service.refresh_assets(
            mgmt_name=m_name,
            domains=doms,
            include_global=("Global" in doms),
            mode="smart",
        )
        if fail_on_parent_hydration_error and outcome.failed_domains:
            await _raise_hydration_cache_error(
                outcome,
                settings=settings,
                cache=cache,
                mgmt_names=[m_name],
                api=getattr(asset_service, "_api", None),
            )

    return await cache.get_assets(mgmt_name=mgmt_name)


def warn_unresolved_vs_targets(targets: Sequence[GatewayCliTarget]) -> None:
    """Log a warning for any VS target whose physical parent domain could not be resolved."""
    for target in targets:
        if target.node_domain_unresolved:
            logger.warning(
                "Virtual System %s (%s:%s) has unresolved physical VSX parent; excluding from CPRID execution domains.",
                target.gateway_name,
                target.mgmt_name,
                target.domain_name,
            )
