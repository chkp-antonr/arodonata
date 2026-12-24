"""Per-entity planning helpers for objects, services, and groups (`arodonata.cpcrud._planner_entity_steps`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from arodonata.core.domain_target import GlobalDomain, classify_domain_key
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.cpcrud._planner_diff import (
    _lookup_error_action,
    _plan_create_entity,
    _plan_existing_object_diff,
    _plan_existing_service_diff,
    _plan_missing_set_action,
    _plan_value_conflict_action,
)
from arodonata.cpcrud._planner_helpers import (
    _build_add_group_payload,
    _build_add_object_payload,
    _build_add_service_payload,
    _make_error_action,
    _normalize_verb,
)
from arodonata.cpcrud._planner_object_matching import (
    _find_object_value_matches,
    _resolve_dual_or_single_value_conflict,
)
from arodonata.cpcrud._planner_where_used import (
    _find_active_where_used_refs as _find_active_where_used_refs,
)
from arodonata.cpcrud._planner_where_used import (
    _plan_delete_with_where_used as _plan_delete_with_where_used,
)
from arodonata.cpcrud._validation import extract_add_url_list as _extract_add_url_list
from arodonata.cpcrud._validation import extract_strict_int
from arodonata.cpcrud.models import ConflictPolicy, NamingPrefixes, Outcome, PlannedAction
from arodonata.cpcrud.state_reader import HybridStateReader, StateLookupError


@dataclass(slots=True)
class _DomainPlanState:
    """Mutable per-domain dependency, failure, and name-resolution tracking during planning."""

    failed_refs: set[str] = field(default_factory=set)
    failed_ids: set[str] = field(default_factory=set)
    res_map: dict[str, str] = field(default_factory=dict)
    global_res: dict[str, str] = field(default_factory=dict)
    ref_action_ids: dict[str, str] = field(default_factory=dict)
    entity_action_ids: dict[tuple[str, str], str] = field(default_factory=dict)


def _record_action_outcome(act: PlannedAction, state: _DomainPlanState) -> None:
    """Update per-domain failure sets, auto-name resolutions, and dependency indices for `act`."""
    is_rule_action = act.object_type.endswith("-rule")
    if act.outcome in (Outcome.ERROR, Outcome.SKIPPED_DEPENDENCY):
        if not is_rule_action:
            if act.requested_name:
                state.failed_refs.add(act.requested_name)
            if act.name:
                state.failed_refs.add(act.name)
        state.failed_ids.add(act.action_id)
        return

    scope_prefix = f"{act.layer or act.package}:" if (act.layer or act.package) else ""
    if act.outcome == Outcome.DELETE:
        deleted_names = {n for n in (act.name, act.resolved_name) if n}
        if not is_rule_action:
            for target_map in (state.res_map, state.global_res):
                for rk in [k for k, v in target_map.items() if k in deleted_names or v in deleted_names]:
                    target_map.pop(rk, None)
        for n in deleted_names:
            if not is_rule_action:
                state.ref_action_ids.pop(n, None)
            state.entity_action_ids[(act.object_type, f"{scope_prefix}{n}")] = act.action_id
            if not scope_prefix:
                state.entity_action_ids[(act.object_type, n)] = act.action_id
        if act.target_uid:
            state.entity_action_ids.pop(("uid", act.target_uid), None)
        return

    if not is_rule_action:
        if act.resolved_name:
            state.res_map.pop(act.resolved_name, None)
            state.global_res.pop(act.resolved_name, None)
        if act.requested_name and act.resolved_name and act.requested_name != act.resolved_name:
            state.res_map[act.requested_name] = act.resolved_name
            state.global_res[act.requested_name] = act.resolved_name
        if act.outcome == Outcome.UPDATE and act.name and act.resolved_name and act.name != act.resolved_name:
            state.res_map[act.name] = act.resolved_name
            state.global_res[act.name] = act.resolved_name

    if act.outcome in (Outcome.CREATE, Outcome.UPDATE):
        for ref_key in (act.requested_name, act.resolved_name, act.name):
            if ref_key:
                if not is_rule_action:
                    state.ref_action_ids[ref_key] = act.action_id
                if scope_prefix:
                    state.entity_action_ids[(act.object_type, f"{scope_prefix}{ref_key}")] = act.action_id
                else:
                    state.entity_action_ids[(act.object_type, ref_key)] = act.action_id
        if act.target_uid:
            state.entity_action_ids[("uid", act.target_uid)] = act.action_id
        if act.outcome == Outcome.CREATE and act.name:
            if scope_prefix:
                state.entity_action_ids[("uid", f"planned:{act.object_type}:{scope_prefix}{act.name}")] = act.action_id
            else:
                state.entity_action_ids[("uid", f"planned:{act.object_type}:{act.name}")] = act.action_id


def _apply_global_auto_name_prefix(
    auto_name: str | None,
    domain_name: str,
    prefixes: NamingPrefixes,
) -> str | None:
    """Prepend `global_object_prefix` to `auto_name` when targeting the Global domain."""
    if auto_name and prefixes.global_object_prefix and isinstance(classify_domain_key(domain_name, None), GlobalDomain):
        return prefixes.apply_global_prefix(auto_name)
    return auto_name


def _make_missing_name_error_action(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    verb: str,
    entity_type: str,
    spec: Mapping[str, Any],
) -> PlannedAction:
    """Build a fail-closed `Outcome.ERROR` when neither explicit `name` nor computed `auto_name` is available."""
    return _make_error_action(
        action_id=action_id,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        operation=verb,
        object_type=entity_type,
        name="",
        requested_name="",
        resolved_name="",
        desired_spec=spec,
        error=f"Cannot create {entity_type}: 'name' is required when auto-naming is unavailable.",
    )


async def _resolve_auto_name_collision(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    verb: str,
    entity_type: str,
    req_name: str,
    auto_name: str,
    spec: Mapping[str, Any],
    policy: ConflictPolicy,
    reader: HybridStateReader,
    res_map: dict[str, str],
    is_service: bool,
) -> PlannedAction | None:
    """Look up `auto_name` in state/overlay and route collisions through existing diff, conflict, and Global guards."""
    if is_service:
        existing_svc = await reader.get_service_by_name(mgmt_name, domain_name, entity_type, auto_name)
        if existing_svc is None:
            return None
        act_auto = _plan_existing_service_diff(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            svc_type=entity_type,
            display_name=req_name or auto_name,
            spec=spec,
            existing=existing_svc,
            policy=policy,
            reader=reader,
            res_map=res_map,
        )
        # Never pollute `res_map` with an empty-key entry for unnamed specs (REQ-CPCRUD-022)
        if act_auto.outcome != Outcome.ERROR and req_name:
            res_map[req_name] = act_auto.resolved_name or existing_svc.name
        return act_auto

    existing_obj = await reader.get_object_by_name(mgmt_name, domain_name, entity_type, auto_name)
    if existing_obj is None:
        return None
    act_auto = _plan_existing_object_diff(
        action_id=action_id,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        verb=verb,
        obj_type=entity_type,
        display_name=req_name or auto_name,
        spec=spec,
        existing=existing_obj,
        policy=policy,
        reader=reader,
        res_map=res_map,
    )
    # Never pollute `res_map` with an empty-key entry for unnamed specs (REQ-CPCRUD-022)
    if act_auto.outcome != Outcome.ERROR and req_name:
        res_map[req_name] = act_auto.resolved_name or existing_obj.name
    return act_auto


async def plan_object_step(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    spec: Mapping[str, Any],
    policy: ConflictPolicy,
    prefixes: NamingPrefixes,
    reader: HybridStateReader,
    res_map: dict[str, str],
    collect_known_sids: Callable[[str], Awaitable[list[str]]],
) -> PlannedAction:
    """Plan a `host`, `network`, `address-range`, `dns-domain`, or `application-site` operation."""
    obj_type = str(spec.get("type") or "host").strip().lower()
    verb = _normalize_verb(spec)
    req_name = str(spec.get("name") or "").strip()
    req_uid = str(spec.get("uid") or "").strip()
    display_name = req_name or req_uid

    try:
        existing: CPObject | None = None
        if req_uid:
            existing = await reader.get_object_by_uid(mgmt_name, domain_name, obj_type, req_uid)
        elif req_name:
            existing = await reader.get_object_by_name(mgmt_name, domain_name, obj_type, req_name)

        if verb == "delete":
            return await _plan_delete_with_where_used(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=obj_type,
                display_name=display_name,
                spec=spec,
                existing=existing,
                reader=reader,
            )

        if existing is not None:
            return _plan_existing_object_diff(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                obj_type=obj_type,
                display_name=display_name,
                spec=spec,
                existing=existing,
                policy=policy,
                reader=reader,
                res_map=res_map,
            )

        if verb == "set":
            return _plan_missing_set_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=obj_type,
                display_name=display_name,
                spec=spec,
            )

        val_res = await _find_object_value_matches(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            obj_type=obj_type,
            spec=spec,
            prefixes=prefixes,
            reader=reader,
        )
        auto_name = _apply_global_auto_name_prefix(val_res.auto_name, domain_name, prefixes)
        target_create_name = req_name or auto_name or ""
        extra_create_flags: dict[str, Any] = {}
        has_any_match = bool(val_res.v4_matches or val_res.v6_matches or val_res.other_matches)
        check_auto_collision = not req_name
        if has_any_match:
            conflict_act = _resolve_dual_or_single_value_conflict(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                obj_type=obj_type,
                req_name=req_name,
                val_res=val_res,
                policy=policy,
                spec=spec,
                reader=reader,
                res_map=res_map,
            )
            if conflict_act is not None:
                return conflict_act
            if policy.on_ip_conflict == "create_new" and (auto_name or obj_type == "application-site"):
                target_create_name = auto_name or req_name
                extra_create_flags["ignore-warnings"] = True
                check_auto_collision = True

        if not target_create_name:
            return _make_missing_name_error_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=obj_type,
                spec=spec,
            )

        if check_auto_collision and not req_uid and existing is None and auto_name:
            act_auto = await _resolve_auto_name_collision(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=obj_type,
                req_name=req_name,
                auto_name=auto_name,
                spec=spec,
                policy=policy,
                reader=reader,
                res_map=res_map,
                is_service=False,
            )
            if act_auto is not None:
                return act_auto

        if obj_type == "application-site":
            has_urls = bool(_extract_add_url_list(spec))
            raw_sig = spec.get("application-signature") or spec.get("application_signature")
            if not has_urls and not str(raw_sig or "").strip():
                return _make_error_action(
                    action_id=action_id,
                    mgmt_name=mgmt_name,
                    domain_name=domain_name,
                    operation=verb,
                    object_type=obj_type,
                    name=target_create_name,
                    requested_name=req_name or target_create_name,
                    resolved_name=target_create_name,
                    desired_spec=spec,
                    error=(
                        f"Cannot create application-site {target_create_name!r}: "
                        "'url-list' (or 'url_list') or 'application-signature' (or 'application_signature') is required."
                    ),
                )

        add_payload = _build_add_object_payload(obj_type, target_create_name, spec, name_resolutions=res_map)
        add_payload.update(extra_create_flags)
        return _plan_create_entity(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            entity_type=obj_type,
            target_create_name=target_create_name,
            req_name=req_name,
            add_payload=add_payload,
            spec=spec,
            reader=reader,
            res_map=res_map,
            is_service=False,
        )
    except StateLookupError as exc:
        return await _lookup_error_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=obj_type,
            display_name=display_name,
            spec=spec,
            exc=exc,
            collect_known_sids=collect_known_sids,
        )


async def plan_service_step(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    spec: Mapping[str, Any],
    policy: ConflictPolicy,
    prefixes: NamingPrefixes,
    reader: HybridStateReader,
    res_map: dict[str, str],
    collect_known_sids: Callable[[str], Awaitable[list[str]]],
) -> PlannedAction:
    """Plan a `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, or `service-other` operation."""
    svc_type = str(spec.get("type") or "service-tcp").strip().lower()
    verb = _normalize_verb(spec)
    req_name = str(spec.get("name") or "").strip()
    req_uid = str(spec.get("uid") or "").strip()
    display_name = req_name or req_uid

    try:
        existing: CPService | None = None
        if req_uid:
            existing = await reader.get_service_by_uid(mgmt_name, domain_name, svc_type, req_uid)
        elif req_name:
            existing = await reader.get_service_by_name(mgmt_name, domain_name, svc_type, req_name)

        if verb == "delete":
            return await _plan_delete_with_where_used(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=svc_type,
                display_name=display_name,
                spec=spec,
                existing=existing,
                reader=reader,
            )

        if existing is not None:
            return _plan_existing_service_diff(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                svc_type=svc_type,
                display_name=display_name,
                spec=spec,
                existing=existing,
                policy=policy,
                reader=reader,
                res_map=res_map,
            )

        if verb == "set":
            return _plan_missing_set_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=svc_type,
                display_name=display_name,
                spec=spec,
            )

        port_matches: list[CPService] = []
        auto_name: str | None = None
        if svc_type in ("service-tcp", "service-udp") and spec.get("port") is not None:
            port_str = str(spec["port"]).strip()
            proto_str = str(spec["protocol"]).strip() if spec.get("protocol") is not None else None
            port_matches = await reader.find_service_by_port(mgmt_name, domain_name, svc_type, port_str, proto_str)
            auto_name = prefixes.format_tcp(port_str) if svc_type == "service-tcp" else prefixes.format_udp(port_str)
        elif svc_type in ("service-icmp", "service-icmp6"):
            icmp_t = extract_strict_int(spec, "icmp-type", "icmp_type", min_value=0, max_value=255)
            icmp_c = extract_strict_int(spec, "icmp-code", "icmp_code", min_value=0, max_value=255)
            if icmp_t is not None:
                port_matches = await reader.find_icmp_service(mgmt_name, domain_name, svc_type, icmp_t, icmp_c)
                auto_name = (
                    prefixes.format_icmp6(icmp_t, icmp_c)
                    if svc_type == "service-icmp6"
                    else prefixes.format_icmp(icmp_t, icmp_c)
                )

        auto_name = _apply_global_auto_name_prefix(auto_name, domain_name, prefixes)
        target_create_name = req_name or auto_name or ""
        extra_flags: dict[str, Any] = {}
        check_auto_collision = not req_name
        if port_matches:
            conflict_act = _plan_value_conflict_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=svc_type,
                req_name=req_name,
                matched=port_matches[0],
                conflict_label="Port/protocol",
                policy=policy,
                spec=spec,
                res_map=res_map,
            )
            if conflict_act is not None:
                return conflict_act
            if policy.on_ip_conflict == "create_new" and auto_name:
                target_create_name = auto_name
                extra_flags["ignore-warnings"] = True
                check_auto_collision = True

        if not target_create_name:
            return _make_missing_name_error_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=svc_type,
                spec=spec,
            )

        if check_auto_collision and not req_uid and existing is None and auto_name:
            act_auto = await _resolve_auto_name_collision(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=svc_type,
                req_name=req_name,
                auto_name=auto_name,
                spec=spec,
                policy=policy,
                reader=reader,
                res_map=res_map,
                is_service=True,
            )
            if act_auto is not None:
                return act_auto

        add_payload = _build_add_service_payload(svc_type, target_create_name, spec, name_resolutions=res_map)
        add_payload.update(extra_flags)
        return _plan_create_entity(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            entity_type=svc_type,
            target_create_name=target_create_name,
            req_name=req_name,
            add_payload=add_payload,
            spec=spec,
            reader=reader,
            res_map=res_map,
            is_service=True,
        )
    except StateLookupError as exc:
        return await _lookup_error_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=svc_type,
            display_name=display_name,
            spec=spec,
            exc=exc,
            collect_known_sids=collect_known_sids,
        )


async def plan_group_step(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    spec: Mapping[str, Any],
    policy: ConflictPolicy,
    reader: HybridStateReader,
    res_map: dict[str, str],
    collect_known_sids: Callable[[str], Awaitable[list[str]]],
) -> PlannedAction:
    """Plan a `group` or `service-group` operation while keeping the virtual overlay coherent."""
    grp_type = str(spec.get("type") or "group").strip().lower()
    verb = _normalize_verb(spec)
    req_name = str(spec.get("name") or "").strip()
    req_uid = str(spec.get("uid") or "").strip()
    display_name = req_name or req_uid
    is_service_group = grp_type == "service-group"

    try:
        existing: CPService | CPObject | None = None
        if is_service_group:
            if req_uid:
                existing = await reader.get_service_by_uid(mgmt_name, domain_name, "service-group", req_uid)
            elif req_name:
                existing = await reader.get_service_by_name(mgmt_name, domain_name, "service-group", req_name)
        else:
            if req_uid:
                existing = await reader.get_object_by_uid(mgmt_name, domain_name, "group", req_uid)
            elif req_name:
                existing = await reader.get_object_by_name(mgmt_name, domain_name, "group", req_name)

        if verb == "delete":
            return await _plan_delete_with_where_used(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=grp_type,
                display_name=display_name,
                spec=spec,
                existing=existing,
                reader=reader,
            )

        if existing is not None:
            if isinstance(existing, CPService):
                return _plan_existing_service_diff(
                    action_id=action_id,
                    mgmt_name=mgmt_name,
                    domain_name=domain_name,
                    verb=verb,
                    svc_type="service-group",
                    display_name=display_name,
                    spec=spec,
                    existing=existing,
                    policy=policy,
                    reader=reader,
                    res_map=res_map,
                )
            return _plan_existing_object_diff(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                obj_type="group",
                display_name=display_name,
                spec=spec,
                existing=existing,
                policy=policy,
                reader=reader,
                res_map=res_map,
            )

        if verb == "set":
            return _plan_missing_set_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                entity_type=grp_type,
                display_name=display_name,
                spec=spec,
            )

        if not req_name:
            return _make_missing_name_error_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                verb=verb,
                entity_type=grp_type,
                spec=spec,
            )

        add_payload = _build_add_group_payload(req_name, spec, name_resolutions=res_map)
        return _plan_create_entity(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            entity_type=grp_type,
            target_create_name=req_name,
            req_name=req_name,
            add_payload=add_payload,
            spec=spec,
            reader=reader,
            res_map=res_map,
            is_service=is_service_group,
        )
    except StateLookupError as exc:
        return await _lookup_error_action(
            action_id=action_id,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            verb=verb,
            entity_type=grp_type,
            display_name=display_name,
            spec=spec,
            exc=exc,
            collect_known_sids=collect_known_sids,
        )
