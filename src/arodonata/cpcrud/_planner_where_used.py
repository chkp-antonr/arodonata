"""Where-used reference inspection and delete-guard helpers (`arodonata.cpcrud._planner_where_used`)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.cpcrud._planner_diff import _plan_entity_delete
from arodonata.cpcrud._planner_helpers import _make_error_action
from arodonata.cpcrud.models import PlannedAction
from arodonata.cpcrud.state_reader import HybridStateReader


def _infer_where_used_rulebase_type(
    item: Mapping[str, Any],
    rule_obj: Mapping[str, Any],
    layer_val: Any,
    category: str,
    *,
    layer_name: str,
    pkg_name: str,
) -> str:
    """Infer canonical Check Point rulebase type (`access`/`nat`/`https`/`threat`) for a `where-used` rule entry."""
    rb_type_raw = str(item.get("rulebase-type") or item.get("rulebase_type") or "").strip().lower()
    if rb_type_raw:
        return rb_type_raw

    rule_type_hint = str(rule_obj.get("type") or "").strip().lower()
    layer_type_hint = str(layer_val.get("type") or "").strip().lower() if isinstance(layer_val, Mapping) else ""
    for hint in (rule_type_hint, layer_type_hint):
        if "https" in hint:
            return "https"
        if "threat" in hint:
            return "threat"
        if "nat" in hint:
            return "nat"
        if "access" in hint:
            return "access"

    cat_low = str(category).strip().lower()
    if "https" in cat_low:
        return "https"
    if "threat" in cat_low:
        return "threat"
    if "nat" in cat_low:
        return "nat"
    if "access" in cat_low:
        return "access"
    return "nat" if pkg_name and not layer_name else "access"


def _format_where_used_ref_label(
    item: Mapping[str, Any],
    rule_obj: Any,
    category: str,
    *,
    ref_uid: str,
    ref_name: str,
) -> str:
    """Format a human-readable reference label for a Check Point `where-used` item."""
    label = ref_name or ref_uid or f"{category}-entry"
    if isinstance(rule_obj, Mapping):
        r_name = str(rule_obj.get("name") or "").strip()
        r_uid = str(rule_obj.get("uid") or "").strip()
        r_num = item.get("position")
        return r_name or r_uid or (f"rule#{r_num}" if r_num is not None else label)
    if ref_uid and ref_name:
        return f"{ref_name} ({ref_uid})"
    return label


async def _find_active_where_used_refs(
    usage: Mapping[str, Any],
    *,
    mgmt_name: str,
    domain_name: str,
    reader: HybridStateReader,
) -> list[str]:
    """Collect active reference labels from Check Point `where-used` payload, ignoring virtually deleted entities."""
    refs: list[str] = []
    for bucket_name in ("used-directly", "used-indirectly"):
        bucket = usage.get(bucket_name)
        if not isinstance(bucket, Mapping):
            continue
        for category, items in bucket.items():
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                ref_uid = str(item.get("uid") or "").strip()
                ref_name = str(item.get("name") or "").strip()
                ref_type = str(item.get("type") or "").strip().lower() or None
                rule_obj = item.get("rule")
                rulebase_key: tuple[str, str] | None = None
                if isinstance(rule_obj, Mapping):
                    if not ref_uid:
                        ref_uid = str(rule_obj.get("uid") or "").strip()
                    if not ref_name:
                        ref_name = str(rule_obj.get("name") or "").strip()
                    if ref_type is None:
                        ref_type = "rule"
                    layer_val = item.get("layer") or rule_obj.get("layer")
                    layer_name = (
                        str(layer_val.get("name") or layer_val.get("uid") or "").strip()
                        if isinstance(layer_val, Mapping)
                        else str(layer_val or "").strip()
                    )
                    pkg_val = item.get("package") or rule_obj.get("package")
                    pkg_name = (
                        str(pkg_val.get("name") or pkg_val.get("uid") or "").strip()
                        if isinstance(pkg_val, Mapping)
                        else str(pkg_val or "").strip()
                    )
                    rb_type_raw = _infer_where_used_rulebase_type(
                        item,
                        rule_obj,
                        layer_val,
                        str(category),
                        layer_name=layer_name,
                        pkg_name=pkg_name,
                    )
                    target_key = layer_name or pkg_name
                    if target_key:
                        rulebase_key = (rb_type_raw, target_key)
                if (ref_uid or ref_name) and reader.is_entity_virtually_deleted(
                    mgmt_name,
                    domain_name,
                    uid=ref_uid or None,
                    name=ref_name or None,
                    entity_type=ref_type,
                    rulebase_key=rulebase_key,
                ):
                    continue
                label = _format_where_used_ref_label(
                    item,
                    rule_obj,
                    str(category),
                    ref_uid=ref_uid,
                    ref_name=ref_name,
                )
                if label not in refs:
                    refs.append(label)
    return refs


async def _plan_delete_with_where_used(
    *,
    action_id: str,
    mgmt_name: str,
    domain_name: str,
    entity_type: str,
    display_name: str,
    spec: Mapping[str, Any],
    existing: CPObject | CPService | None,
    reader: HybridStateReader,
) -> PlannedAction:
    """Enforce `check_where_used: true` before planning an entity delete across objects, services, and groups."""
    if existing is not None and not str(existing.uid).startswith("planned:") and spec.get("check_where_used"):
        usage = await reader.check_where_used(mgmt_name, domain_name, uid=existing.uid, name=existing.name)
        active_refs = await _find_active_where_used_refs(
            usage,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            reader=reader,
        )
        if active_refs:
            preview = ", ".join(active_refs[:5])
            if len(active_refs) > 5:
                preview = f"{preview}, +{len(active_refs) - 5} more"
            return _make_error_action(
                action_id=action_id,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                operation="delete",
                object_type=entity_type,
                name=existing.name,
                requested_name=display_name,
                resolved_name=existing.name,
                target_uid=existing.uid,
                desired_spec=spec,
                error=(
                    f"Cannot delete {entity_type} {existing.name!r}: referenced by {len(active_refs)} "
                    f"active object(s)/rule(s) ({preview}) while check_where_used=True."
                ),
            )
    return _plan_entity_delete(
        action_id=action_id,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        entity_type=entity_type,
        display_name=display_name,
        spec=spec,
        existing=existing,
        reader=reader,
    )


__all__ = [
    "_find_active_where_used_refs",
    "_format_where_used_ref_label",
    "_infer_where_used_rulebase_type",
    "_plan_delete_with_where_used",
]
