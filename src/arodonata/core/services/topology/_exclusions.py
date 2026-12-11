"""Pure CIDR containment helpers and cache loaders for global and per-gateway network exclusions."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from arodonata.core.models.topology import GatewayTopologyEntry, TopologyNetworkExclusion
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT


def exclusion_matches_gateway(
    exc: TopologyNetworkExclusion,
    *,
    mgmt_name: str,
    domain_name: str,
    gateway_uid: str,
    gateway_name: str,
    gateway_id: str = "",
    gateway_asset_id: str = "",
) -> bool:
    """Return True if an enabled `TopologyNetworkExclusion` applies to the given gateway."""
    if not exc.enabled:
        return False
    if exc.scope == "global":
        return True

    exc_mgmt = (exc.mgmt_name or "").strip() or "*"
    if exc_mgmt != "*" and exc_mgmt != (mgmt_name or "").strip():
        return False

    if (exc.domain_name or "").strip() != (domain_name or "").strip():
        return False

    exc_uid = (exc.gateway_uid or "").strip()
    exc_name = (exc.gateway_name or "").strip()
    if (not exc_uid or exc_uid == "*") and (not exc_name or exc_name == "*"):
        return False

    target_uid = (gateway_uid or "").strip()
    target_name = (gateway_name or "").strip()
    target_id = (gateway_id or "").strip()
    target_asset_id = (gateway_asset_id or "").strip()

    uid_candidates = {tok.lower() for tok in (target_uid, target_id, target_asset_id) if tok}
    if exc_uid and exc_uid != "*":
        if uid_candidates and exc_uid.lower() in uid_candidates:
            return True
        if exc_name and exc_uid == exc_name and target_name and exc_name.lower() == target_name.lower():
            return True
        return bool(not uid_candidates and target_name and exc_name and exc_name.lower() == target_name.lower())

    return bool(target_name and exc_name and exc_name.lower() == target_name.lower())


def is_interval_excluded(
    *,
    mgmt_name: str,
    domain_name: str,
    gateway_uid: str,
    gateway_name: str,
    ip_first_int: int,
    ip_last_int: int,
    exclusions: Sequence[TopologyNetworkExclusion],
    ip_version: Literal[4, 6] = 4,
    gateway_id: str = "",
    gateway_asset_id: str = "",
) -> bool:
    """Return True if `[ip_first_int, ip_last_int]` (excluding `0.0.0.0/0` and `::/0`) is contained in any active exclusion."""
    if not exclusions:
        return False
    if ip_version == 4 and ip_first_int == 0 and ip_last_int == MAX_IPV4_INT:
        return False
    if ip_version == 6 and ip_first_int == 0 and ip_last_int == MAX_IPV6_INT:
        return False

    for exc in exclusions:
        if not exc.enabled or exc.ip_version != ip_version:
            continue
        if (
            exc.ip_first_int <= ip_first_int
            and ip_last_int <= exc.ip_last_int
            and exclusion_matches_gateway(
                exc,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                gateway_uid=gateway_uid,
                gateway_name=gateway_name,
                gateway_id=gateway_id,
                gateway_asset_id=gateway_asset_id,
            )
        ):
            return True
    return False


def is_entry_excluded(
    entry: GatewayTopologyEntry,
    exclusions: Sequence[TopologyNetworkExclusion],
) -> bool:
    """Return True if `entry` is excluded by `exclusions` (explicit `manual` entries are never excluded)."""
    if entry.source_type == "manual":
        return False
    return is_interval_excluded(
        mgmt_name=entry.mgmt_name,
        domain_name=entry.domain_name,
        gateway_uid=entry.gateway_uid,
        gateway_name=entry.gateway_name,
        ip_first_int=entry.ip_first_int,
        ip_last_int=entry.ip_last_int,
        exclusions=exclusions,
        ip_version=entry.ip_version,
        gateway_id=entry.gateway_id,
        gateway_asset_id=entry.gateway_asset_id,
    )


def filter_excluded_topology_entries(
    entries: Sequence[GatewayTopologyEntry],
    exclusions: Sequence[TopologyNetworkExclusion],
) -> list[GatewayTopologyEntry]:
    """Filter out topology entries covered by enabled global or per-gateway network exclusions."""
    if not exclusions:
        return list(entries)
    return [entry for entry in entries if not is_entry_excluded(entry, exclusions)]


async def load_enabled_network_exclusions(
    cache: Any,
    *,
    mgmt_name: str | None = None,
    domain_name: str | None = None,
) -> list[TopologyNetworkExclusion]:
    """Safely load enabled `TopologyNetworkExclusion` records from `cache` (supporting minimal test stubs)."""
    getter = getattr(cache, "get_topology_network_exclusions", None)
    if not callable(getter):
        return []
    result = await getter(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        enabled_only=True,
        include_global=True,
    )
    return list(result or [])
