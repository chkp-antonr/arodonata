"""IP/subnet/URL value-matching and dual-stack conflict resolution for entity planning."""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from arodonata.core.errors import ServerIdentityError, redact_sid
from arodonata.core.models.objects import CPObject
from arodonata.cpcrud._planner_diff import _plan_existing_object_diff, _plan_value_conflict_action
from arodonata.cpcrud._planner_helpers import _make_error_action
from arodonata.cpcrud._state_reader_constants import (
    extract_host_ips,
    extract_network_subnets,
    extract_range_bounds,
)
from arodonata.cpcrud._validation import extract_add_url_list as _extract_add_url_list
from arodonata.cpcrud._validation import extract_strict_bool
from arodonata.cpcrud.models import ConflictPolicy, NamingPrefixes, Outcome, PlannedAction
from arodonata.cpcrud.state_reader import HybridStateReader


@dataclass(frozen=True, slots=True)
class _ObjectValueMatchResult:
    """Result of per-address-family value-conflict lookups for `host`, `network`, `address-range`, or `application-site`."""

    v4_matches: list[CPObject] = field(default_factory=list)
    v6_matches: list[CPObject] = field(default_factory=list)
    other_matches: list[CPObject] = field(default_factory=list)
    has_v4: bool = False
    has_v6: bool = False
    auto_name: str | None = None


def _complementary_af_is_empty(obj: CPObject, obj_type: str, matched_af: Literal[4, 6]) -> bool:
    """Return `True` if `obj` has no value in the complementary IP family opposite `matched_af`."""
    if matched_af == 4:
        if obj_type == "host":
            return not bool(obj.ipv6_address and obj.ipv6_address.strip())
        if obj_type == "network":
            return not bool(obj.subnet6 and obj.subnet6.strip()) and obj.mask_length6 is None
        if obj_type == "address-range":
            return not bool(obj.ipv6_address_first and obj.ipv6_address_first.strip()) and not bool(
                obj.ipv6_address_last and obj.ipv6_address_last.strip()
            )
    else:
        if obj_type == "host":
            return not bool(obj.ipv4_address and obj.ipv4_address.strip())
        if obj_type == "network":
            return (
                not bool(obj.subnet4 and obj.subnet4.strip())
                and obj.mask_length4 is None
                and not bool(obj.subnet_mask and obj.subnet_mask.strip())
            )
        if obj_type == "address-range":
            return not bool(obj.ipv4_address_first and obj.ipv4_address_first.strip()) and not bool(
                obj.ipv4_address_last and obj.ipv4_address_last.strip()
            )
    return False


async def _find_object_value_matches(
    *,
    mgmt_name: str,
    domain_name: str,
    obj_type: str,
    spec: Mapping[str, Any],
    prefixes: NamingPrefixes,
    reader: HybridStateReader,
) -> _ObjectValueMatchResult:
    if obj_type == "host":
        ip4, ip6 = extract_host_ips(spec)
        v4_matches = (
            await reader.find_objects_by_value(mgmt_name, domain_name, obj_type="host", ip_address=ip4)
            if ip4 is not None
            else []
        )
        v6_matches = (
            await reader.find_objects_by_value(mgmt_name, domain_name, obj_type="host", ip_address=ip6)
            if ip6 is not None
            else []
        )
        auto_target = ip4 or ip6
        return _ObjectValueMatchResult(
            v4_matches=v4_matches,
            v6_matches=v6_matches,
            has_v4=ip4 is not None,
            has_v6=ip6 is not None,
            auto_name=prefixes.format_host(auto_target) if auto_target else None,
        )
    if obj_type == "network":
        sub4, mask4, sub6, mask6 = extract_network_subnets(spec, strict_mask=True)
        has_v4 = sub4 is not None and mask4 is not None
        has_v6 = sub6 is not None and mask6 is not None
        v4_matches = (
            await reader.find_objects_by_value(
                mgmt_name, domain_name, obj_type="network", subnet4=sub4, mask_length4=mask4
            )
            if has_v4
            else []
        )
        v6_matches = (
            await reader.find_objects_by_value(
                mgmt_name, domain_name, obj_type="network", subnet6=sub6, mask_length6=mask6
            )
            if has_v6
            else []
        )
        auto_name: str | None = None
        if sub4 is not None and mask4 is not None:
            auto_name = prefixes.format_network(sub4, mask4)
        elif sub6 is not None and mask6 is not None:
            auto_name = prefixes.format_network(sub6, mask6)
        return _ObjectValueMatchResult(
            v4_matches=v4_matches,
            v6_matches=v6_matches,
            has_v4=has_v4,
            has_v6=has_v6,
            auto_name=auto_name,
        )
    if obj_type == "address-range":
        f4, l4, f6, l6 = extract_range_bounds(spec)
        has_v4 = f4 is not None and l4 is not None
        has_v6 = f6 is not None and l6 is not None
        v4_matches = (
            await reader.find_objects_by_value(
                mgmt_name, domain_name, obj_type="address-range", first_ip=f4, last_ip=l4
            )
            if has_v4
            else []
        )
        v6_matches = (
            await reader.find_objects_by_value(
                mgmt_name, domain_name, obj_type="address-range", first_ip6=f6, last_ip6=l6
            )
            if has_v6
            else []
        )
        auto_name = None
        if f4 is not None and l4 is not None:
            auto_name = prefixes.format_address_range(f4, l4)
        elif f6 is not None and l6 is not None:
            auto_name = prefixes.format_address_range(f6, l6)
        return _ObjectValueMatchResult(
            v4_matches=v4_matches,
            v6_matches=v6_matches,
            has_v4=has_v4,
            has_v6=has_v6,
            auto_name=auto_name,
        )
    if obj_type == "application-site":
        url_vals = _extract_add_url_list(spec)
        raw_regex = extract_strict_bool(
            spec, "urls-defined-as-regular-expression", "urls_defined_as_regular_expression"
        )
        if url_vals:
            matches = await reader.find_objects_by_value(
                mgmt_name,
                domain_name,
                obj_type="application-site",
                url_list=url_vals,
                urls_defined_as_regular_expression=bool(raw_regex),
            )
            return _ObjectValueMatchResult(other_matches=matches)
    return _ObjectValueMatchResult()


def _resolve_dual_or_single_value_conflict(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    verb: str,
    obj_type: str,
    req_name: str,
    val_res: _ObjectValueMatchResult,
    policy: ConflictPolicy,
    spec: Mapping[str, Any],
    reader: HybridStateReader,
    res_map: dict[str, str],
) -> PlannedAction | None:
    """Resolve IP/subnet/url value conflicts, including dual-stack complementary-AF upgrades."""
    if val_res.other_matches:
        return _plan_value_conflict_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=obj_type,
            req_name=req_name,
            matched=val_res.other_matches[0],
            conflict_label="IP/subnet",
            policy=policy,
            spec=spec,
            res_map=res_map,
        )

    v4_m = val_res.v4_matches
    v6_m = val_res.v6_matches
    if not v4_m and not v6_m:
        return None

    if not (val_res.has_v4 and val_res.has_v6):
        single_matched = v4_m[0] if v4_m else v6_m[0]
        return _plan_value_conflict_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=obj_type,
            req_name=req_name,
            matched=single_matched,
            conflict_label="IP/subnet",
            policy=policy,
            spec=spec,
            res_map=res_map,
        )

    # Dual-stack spec
    if v4_m and v6_m:
        v6_ids = {(o.uid or o.name) for o in v6_m}
        common = [o for o in v4_m if (o.uid or o.name) in v6_ids]
        if common:
            return _plan_value_conflict_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=obj_type,
                req_name=req_name,
                matched=common[0],
                conflict_label="IP/subnet",
                policy=policy,
                spec=spec,
                res_map=res_map,
            )
        if policy.on_ip_conflict in ("reuse", "error"):
            return _make_error_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                operation=verb,
                object_type=obj_type,
                name=req_name,
                requested_name=req_name,
                resolved_name=req_name,
                target_uid=v4_m[0].uid,
                desired_spec=spec,
                error=(
                    f"Dual-stack IP/subnet conflict for {obj_type} {req_name!r}: "
                    f"IPv4 matches {v4_m[0].name!r} ({v4_m[0].uid}) while IPv6 matches distinct "
                    f"{v6_m[0].name!r} ({v6_m[0].uid})."
                ),
            )
        return None

    # Dual-stack spec matched on exactly ONE IP family
    matched_list = v4_m if v4_m else v6_m
    matched_af: Literal[4, 6] = 4 if v4_m else 6
    if policy.on_ip_conflict == "error":
        return _plan_value_conflict_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=obj_type,
            req_name=req_name,
            matched=matched_list[0],
            conflict_label="IP/subnet",
            policy=policy,
            spec=spec,
            res_map=res_map,
        )
    if policy.on_ip_conflict != "reuse":
        return None

    empty_comp_candidates = [o for o in matched_list if _complementary_af_is_empty(o, obj_type, matched_af)]
    if not empty_comp_candidates:
        first = matched_list[0]
        comp_label = "IPv6" if matched_af == 4 else "IPv4"
        return _make_error_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            operation=verb,
            object_type=obj_type,
            name=req_name,
            requested_name=req_name,
            resolved_name=req_name,
            target_uid=first.uid,
            desired_spec=spec,
            error=(
                f"Dual-stack IP/subnet conflict for {obj_type} {req_name!r}: "
                f"matched {first.name!r} ({first.uid}) already holds a conflicting {comp_label} value."
            ),
        )

    upgrade_target = empty_comp_candidates[0]
    upgrade_act = _plan_existing_object_diff(
        action_id=action_id,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        verb=verb,
        obj_type=obj_type,
        display_name=req_name,
        spec=spec,
        existing=upgrade_target,
        policy=policy,
        reader=reader,
        res_map=res_map,
    )
    if upgrade_act.outcome != Outcome.ERROR and req_name:
        res_map[req_name] = upgrade_act.resolved_name or upgrade_target.name
    return upgrade_act


async def collect_planner_known_sids(api: Any, cache: Any, mgmt_name: str, planner_logger: Any) -> list[str]:
    """Collect cached and active SIDs for `mgmt_name` so `redact_sid` can scrub non-header tokens."""
    sids: list[str] = []
    try:
        rows = await cache.list_sids(mgmt_name=mgmt_name)
        for row in rows:
            if row.sid:
                sids.append(row.sid)
    except ServerIdentityError:
        raise
    except Exception as exc:
        planner_logger.warning(
            "Failed to list cached SIDs for planner redaction", mgmt_name=mgmt_name, error=redact_sid(str(exc))
        )
    try:
        list_known = getattr(api, "list_known_sids", None)
        if callable(list_known):
            for s in await list_known(mgmt_name=mgmt_name):
                if s and s not in sids:
                    sids.append(s)
    except ServerIdentityError:
        raise
    except Exception as exc:
        planner_logger.warning(
            "Failed to query api.list_known_sids for planner redaction",
            mgmt_name=mgmt_name,
            error=redact_sid(str(exc), known_sids=sids or None),
        )
    try:
        active = getattr(api, "active_sids", None)
        if callable(active):
            raw_active = active(mgmt_name)
            if inspect.isawaitable(raw_active):
                raw_active = await raw_active
            if isinstance(raw_active, (list, tuple, set)):
                sids.extend(str(s) for s in raw_active if s)
        elif isinstance(active, (list, tuple, set)):
            sids.extend(str(s) for s in active if s)
    except ServerIdentityError:
        raise
    except Exception as exc:
        planner_logger.warning(
            "Failed to inspect api.active_sids for planner redaction",
            mgmt_name=mgmt_name,
            error=redact_sid(str(exc), known_sids=sids or None),
        )
    return sids
