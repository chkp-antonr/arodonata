"""Policy/NAT/access/HTTPS/threat rule-specific diff helpers for `compute_rule_diff()` (split from `differ.py`)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseType,
    ThreatRuleEntry,
)
from arodonata.cpcrud._differ_rules import _compute_rule_list_cell_diff
from arodonata.cpcrud._validation import (
    DiffSafetyError as DiffSafetyError,
)
from arodonata.cpcrud._validation import (
    extract_strict_bool,
)
from arodonata.cpcrud.models import FieldChange
from arodonata.cpcrud.rule_identity import (
    normalize_nat_traffic_ref,
)


def _diff_nat_rule(
    desired: Mapping[str, Any],
    existing: NatRuleEntry,
    raw_exist: Mapping[str, Any],
    *,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    name_resolutions: Mapping[str, str] | None,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    if "method" in desired and desired["method"] is not None:
        req_method = str(desired["method"]).strip().lower()
        exist_method = str(existing.method or raw_exist.get("method") or "static").strip().lower()
        if req_method != exist_method:
            diffs["method"] = FieldChange(field="method", old_value=existing.method, new_value=req_method)
            update_payload["method"] = req_method

    nat_fields: list[tuple[str, str, str | None, bool]] = [
        ("original_source", "original-source", existing.original_source, False),
        ("original_destination", "original-destination", existing.original_destination, False),
        ("original_service", "original-service", existing.original_service, False),
        ("translated_source", "translated-source", existing.translated_source, True),
        ("translated_destination", "translated-destination", existing.translated_destination, True),
        ("translated_service", "translated-service", existing.translated_service, True),
    ]
    for snake_k, kebab_k, exist_attr, is_trans in nat_fields:
        if snake_k in desired or kebab_k in desired:
            raw_des_val = desired.get(snake_k) if snake_k in desired else desired.get(kebab_k)
            norm_des = normalize_nat_traffic_ref(
                raw_des_val,
                is_translated=is_trans,
                name_resolutions=name_resolutions,
            )
            norm_exist = normalize_nat_traffic_ref(
                exist_attr if exist_attr is not None else raw_exist.get(kebab_k),
                is_translated=is_trans,
                obj_dict=eff_obj_dict,
            )
            if norm_des != norm_exist:
                diffs[kebab_k] = FieldChange(field=kebab_k, old_value=norm_exist, new_value=norm_des)
                update_payload[kebab_k] = norm_des


def _diff_rule_action_and_track(
    desired: Mapping[str, Any],
    existing: AccessRuleEntry | HttpsRuleEntry | ThreatRuleEntry,
    raw_exist: Mapping[str, Any],
    *,
    rulebase_type: RulebaseType,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    """Diff rule `action` and `track` settings against `existing`."""
    from arodonata.cpcrud.rule_identity import (
        encode_track_for_rulebase,
        extract_explicit_rule_action,
        normalize_track_dict,
    )

    req_act = extract_explicit_rule_action(desired)
    if req_act is not None:
        exist_act = str(existing.action or "").strip()
        if req_act.lower() != exist_act.lower():
            diffs["action"] = FieldChange(field="action", old_value=existing.action, new_value=req_act)
            update_payload["action"] = req_act

    if "track" in desired and desired["track"] is not None:
        req_wire = encode_track_for_rulebase(desired["track"], rulebase_type)
        if rulebase_type == "access":
            req_norm = normalize_track_dict(req_wire)
            exist_raw_track = raw_exist.get("track") if raw_exist.get("track") is not None else existing.track
            exist_norm = normalize_track_dict(exist_raw_track, eff_obj_dict)
            track_changed = req_norm.get("type") != exist_norm.get("type") or any(
                exist_norm.get(k) != v for k, v in req_norm.items() if k != "type"
            )
            if track_changed:
                diffs["track"] = FieldChange(field="track", old_value=exist_raw_track, new_value=req_wire)
                update_payload["track"] = req_wire
        else:
            req_str = str(req_wire).strip()
            raw_t = raw_exist.get("track")
            exist_t = raw_t.get("type") if isinstance(raw_t, Mapping) else raw_t
            exist_str = str(existing.track or exist_t or "").strip()
            if req_str.lower() != exist_str.lower():
                diffs["track"] = FieldChange(field="track", old_value=existing.track, new_value=req_str)
                update_payload["track"] = req_str


def _diff_access_rule_specifics(
    desired: Mapping[str, Any],
    existing: AccessRuleEntry,
    raw_exist: Mapping[str, Any],
    *,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    """Diff access-specific negate flags and `inline-layer` references."""
    for snake_k, kebab_k, exist_neg in (
        ("source_negate", "source-negate", existing.source_negate),
        ("destination_negate", "destination-negate", existing.destination_negate),
        ("service_negate", "service-negate", existing.service_negate),
    ):
        raw_neg = extract_strict_bool(desired, kebab_k, snake_k)
        if raw_neg is not None and raw_neg != bool(exist_neg):
            diffs[kebab_k] = FieldChange(field=kebab_k, old_value=bool(exist_neg), new_value=raw_neg)
            update_payload[kebab_k] = raw_neg

    if "inline_layer" in desired or "inline-layer" in desired:
        req_inline = desired["inline_layer"] if "inline_layer" in desired else desired.get("inline-layer")
        raw_exist_inline: str | None = existing.inline_layer_name or existing.inline_layer_uid
        if not raw_exist_inline:
            raw_il_val = raw_exist.get("inline-layer")
            if isinstance(raw_il_val, Mapping):
                raw_exist_inline = str(raw_il_val.get("name") or raw_il_val.get("uid") or "") or None
            elif raw_il_val is not None:
                raw_exist_inline = str(raw_il_val)
        if raw_exist_inline and raw_exist_inline in eff_obj_dict:
            raw_exist_inline = str(eff_obj_dict[raw_exist_inline].get("name") or raw_exist_inline)
        if req_inline is not None and str(req_inline).strip() != str(raw_exist_inline or "").strip():
            req_inline_clean = str(req_inline).strip()
            diffs["inline-layer"] = FieldChange(
                field="inline-layer", old_value=raw_exist_inline, new_value=req_inline_clean
            )
            update_payload["inline-layer"] = req_inline_clean


def _diff_https_and_threat_specifics(
    desired: Mapping[str, Any],
    existing: AccessRuleEntry | HttpsRuleEntry | ThreatRuleEntry,
    raw_exist: Mapping[str, Any],
    *,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    name_resolutions: Mapping[str, str] | None,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    """Diff HTTPS (`site-category`, `certificate`) and Threat Prevention (`protected-scope`) fields."""
    if isinstance(existing, HttpsRuleEntry):
        if "site_category" in desired or "site-category" in desired:
            raw_sc = desired.get("site_category") if "site_category" in desired else desired.get("site-category")
            if raw_sc is not None:
                _compute_rule_list_cell_diff(
                    "site-category",
                    raw_sc,
                    existing.site_category,
                    raw_exist,
                    eff_obj_dict=eff_obj_dict,
                    name_resolutions=name_resolutions,
                    diffs=diffs,
                    update_payload=update_payload,
                )
        if "certificate" in desired and desired["certificate"] is not None:
            req_cert = str(desired["certificate"]).strip()
            if req_cert != str(existing.certificate or "").strip():
                diffs["certificate"] = FieldChange(
                    field="certificate", old_value=existing.certificate, new_value=req_cert
                )
                update_payload["certificate"] = req_cert

    if isinstance(existing, ThreatRuleEntry) and ("protected_scope" in desired or "protected-scope" in desired):
        raw_ps = desired.get("protected_scope") if "protected_scope" in desired else desired.get("protected-scope")
        if raw_ps is not None:
            _compute_rule_list_cell_diff(
                "protected-scope",
                raw_ps,
                existing.protected_scope,
                raw_exist,
                eff_obj_dict=eff_obj_dict,
                name_resolutions=name_resolutions,
                diffs=diffs,
                update_payload=update_payload,
            )


def _diff_policy_rule(
    desired: Mapping[str, Any],
    existing: AccessRuleEntry | HttpsRuleEntry | ThreatRuleEntry,
    raw_exist: Mapping[str, Any],
    *,
    rulebase_type: RulebaseType,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    name_resolutions: Mapping[str, str] | None,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    for field_key, exist_list in (
        ("source", existing.source),
        ("destination", existing.destination),
        ("service", existing.service),
    ):
        if field_key in desired and desired[field_key] is not None:
            _compute_rule_list_cell_diff(
                field_key,
                desired[field_key],
                exist_list,
                raw_exist,
                eff_obj_dict=eff_obj_dict,
                name_resolutions=name_resolutions,
                diffs=diffs,
                update_payload=update_payload,
            )

    _diff_rule_action_and_track(
        desired,
        existing,
        raw_exist,
        rulebase_type=rulebase_type,
        eff_obj_dict=eff_obj_dict,
        diffs=diffs,
        update_payload=update_payload,
    )
    if isinstance(existing, AccessRuleEntry):
        _diff_access_rule_specifics(
            desired,
            existing,
            raw_exist,
            eff_obj_dict=eff_obj_dict,
            diffs=diffs,
            update_payload=update_payload,
        )
    _diff_https_and_threat_specifics(
        desired,
        existing,
        raw_exist,
        eff_obj_dict=eff_obj_dict,
        name_resolutions=name_resolutions,
        diffs=diffs,
        update_payload=update_payload,
    )
