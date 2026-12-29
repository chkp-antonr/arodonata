"""Public diff entry points for CPCRUD planning (`compute_object_diff`, `compute_service_diff`, `compute_rule_diff`).

Heavy helpers live in the `_differ_*` sibling modules; public symbols are re-exported here unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseType,
    ThreatRuleEntry,
)
from arodonata.core.models.services import CPService
from arodonata.cpcrud._differ_members import (
    _compute_group_members_diff,
    _extract_existing_group_ids,
    _resolve_existing_member_names,
    parse_existing_member_entries,
    resolve_member_reference,
)
from arodonata.cpcrud._differ_objects import (
    _compute_common_metadata_diff,
    _compute_url_list_diff,
    _diff_address_range,
    _diff_application_site,
    _diff_host,
    _diff_network,
)
from arodonata.cpcrud._differ_policy_rules import (
    _diff_access_rule_specifics,
    _diff_https_and_threat_specifics,
    _diff_nat_rule,
    _diff_policy_rule,
)
from arodonata.cpcrud._differ_rules import (
    _compute_rule_list_cell_diff,
    validate_non_blank_rule_items,
)
from arodonata.cpcrud._validation import (
    DiffSafetyError as DiffSafetyError,
)
from arodonata.cpcrud._validation import (
    extract_strict_bool,
    extract_strict_int,
    reject_bool_field,
    require_strict_bool,
)
from arodonata.cpcrud.models import FieldChange
from arodonata.cpcrud.rule_identity import (
    RuleEntryUnion,
    build_effective_obj_dict,
)


def compute_object_diff(
    desired: Mapping[str, Any],
    existing: CPObject,
    *,
    name_resolutions: Mapping[str, str] | None = None,
) -> tuple[dict[str, FieldChange], dict[str, Any]]:
    """Compute field diffs and `set-<type>` update payload between `desired` spec and `existing` `CPObject`."""
    diffs: dict[str, FieldChange] = {}
    update_payload: dict[str, Any] = {}

    obj_type = existing.type
    new_name = desired.get("new_name") or desired.get("new-name")
    if isinstance(new_name, str) and new_name.strip() and new_name.strip() != existing.name:
        diffs["name"] = FieldChange(field="name", old_value=existing.name, new_value=new_name.strip())
        update_payload["new-name"] = new_name.strip()

    if obj_type == "host":
        _diff_host(desired, existing, diffs, update_payload)
    elif obj_type == "network":
        _diff_network(desired, existing, diffs, update_payload)
    elif obj_type == "address-range":
        _diff_address_range(desired, existing, diffs, update_payload)
    elif obj_type == "dns-domain":
        req_sub_dom = extract_strict_bool(desired, "is-sub-domain", "is_sub_domain")
        exist_sub_dom = existing.is_sub_domain
        if exist_sub_dom is None and isinstance(existing.raw_data, Mapping):
            raw_sub = (
                existing.raw_data.get("is-sub-domain")
                if "is-sub-domain" in existing.raw_data
                else existing.raw_data.get("is_sub_domain")
            )
            if isinstance(raw_sub, bool):
                exist_sub_dom = raw_sub
        if req_sub_dom is not None and exist_sub_dom is not None and req_sub_dom != exist_sub_dom:
            diffs["is-sub-domain"] = FieldChange(
                field="is-sub-domain",
                old_value=exist_sub_dom,
                new_value=req_sub_dom,
            )
            update_payload["is-sub-domain"] = req_sub_dom
    elif obj_type == "group":
        _compute_group_members_diff(
            desired, existing.members, existing.raw_data, diffs, update_payload, name_resolutions
        )
    elif obj_type == "application-site":
        _diff_application_site(desired, existing, diffs, update_payload)

    # Common optional metadata fields and parent groups
    _compute_group_members_diff(
        desired,
        _extract_existing_group_ids(existing.raw_data),
        existing.raw_data,
        diffs,
        update_payload,
        name_resolutions,
        field_key="groups",
    )
    _compute_common_metadata_diff(
        desired,
        existing_comments=existing.comments,
        existing_color=existing.color,
        existing_tags=existing.tags,
        diffs=diffs,
        update_payload=update_payload,
    )

    req_nat = desired.get("nat_settings") if "nat_settings" in desired else desired.get("nat-settings")
    if isinstance(req_nat, dict) and req_nat != (existing.nat_settings or {}):
        diffs["nat-settings"] = FieldChange(
            field="nat-settings",
            old_value=existing.nat_settings,
            new_value=req_nat,
        )
        update_payload["nat-settings"] = dict(req_nat)

    return diffs, update_payload


def compute_service_diff(
    desired: Mapping[str, Any],
    existing: CPService,
    *,
    name_resolutions: Mapping[str, str] | None = None,
) -> tuple[dict[str, FieldChange], dict[str, Any]]:
    """Compute field diffs and `set-<service-type>` update payload between `desired` spec and `existing` `CPService`."""
    diffs: dict[str, FieldChange] = {}
    update_payload: dict[str, Any] = {}

    new_name = desired.get("new_name") or desired.get("new-name")
    if isinstance(new_name, str) and new_name.strip() and new_name.strip() != existing.name:
        diffs["name"] = FieldChange(field="name", old_value=existing.name, new_value=new_name.strip())
        update_payload["new-name"] = new_name.strip()

    if "port" in desired and desired["port"] is not None:
        reject_bool_field(desired["port"], field_name="port")
        req_port = str(desired["port"]).strip()
        if req_port != (existing.port or ""):
            diffs["port"] = FieldChange(field="port", old_value=existing.port, new_value=req_port)
            update_payload["port"] = req_port

    for proto_key in ("protocol", "ip_protocol", "ip-protocol"):
        reject_bool_field(desired.get(proto_key), field_name=proto_key)
    req_proto = next(
        (desired[k] for k in ("protocol", "ip_protocol", "ip-protocol") if k in desired and desired[k] is not None),
        None,
    )
    if req_proto is not None:
        req_proto_str = str(req_proto).strip()
        exist_proto_str = str(existing.protocol or "").strip()
        if req_proto_str.upper() != exist_proto_str.upper():
            diffs["protocol"] = FieldChange(field="protocol", old_value=existing.protocol, new_value=req_proto)
            if existing.type == "service-other":
                update_payload["ip-protocol"] = req_proto
            else:
                update_payload["protocol"] = req_proto

    req_icmp_type = extract_strict_int(desired, "icmp-type", "icmp_type", min_value=0, max_value=255)
    if req_icmp_type is not None and req_icmp_type != existing.icmp_type:
        diffs["icmp-type"] = FieldChange(field="icmp-type", old_value=existing.icmp_type, new_value=req_icmp_type)
        update_payload["icmp-type"] = req_icmp_type

    req_icmp_code = extract_strict_int(desired, "icmp-code", "icmp_code", min_value=0, max_value=255)
    if req_icmp_code is not None and req_icmp_code != existing.icmp_code:
        diffs["icmp-code"] = FieldChange(field="icmp-code", old_value=existing.icmp_code, new_value=req_icmp_code)
        update_payload["icmp-code"] = req_icmp_code

    req_timeout = extract_strict_int(desired, "session-timeout", "session_timeout", min_value=0)
    if req_timeout is not None and req_timeout != existing.session_timeout:
        diffs["session-timeout"] = FieldChange(
            field="session-timeout",
            old_value=existing.session_timeout,
            new_value=req_timeout,
        )
        update_payload["session-timeout"] = req_timeout

    req_mfa = extract_strict_bool(desired, "match-for-any", "match_for_any")
    if req_mfa is not None and req_mfa != existing.match_for_any:
        diffs["match-for-any"] = FieldChange(
            field="match-for-any",
            old_value=existing.match_for_any,
            new_value=req_mfa,
        )
        update_payload["match-for-any"] = req_mfa

    if existing.type == "service-group":
        _compute_group_members_diff(
            desired, existing.members, existing.raw_data, diffs, update_payload, name_resolutions
        )

    _compute_group_members_diff(
        desired,
        _extract_existing_group_ids(existing.raw_data),
        existing.raw_data,
        diffs,
        update_payload,
        name_resolutions,
        field_key="groups",
    )
    _compute_common_metadata_diff(
        desired,
        existing_comments=existing.comments,
        existing_color=existing.color,
        existing_tags=existing.tags,
        diffs=diffs,
        update_payload=update_payload,
    )

    return diffs, update_payload


def compute_rule_diff(
    desired: Mapping[str, Any],
    existing: RuleEntryUnion,
    *,
    rulebase_type: RulebaseType,
    obj_dict: Mapping[str, Mapping[str, Any]] | None = None,
    name_resolutions: Mapping[str, str] | None = None,
) -> tuple[dict[str, FieldChange], dict[str, Any]]:
    """Compute field diffs and `set-*-rule` update payload between `desired` spec and `existing` rule."""
    diffs: dict[str, FieldChange] = {}
    update_payload: dict[str, Any] = {}

    raw_new_name = desired.get("new_name") if "new_name" in desired else desired.get("new-name")
    clean_new_name = raw_new_name.strip() if isinstance(raw_new_name, str) and raw_new_name.strip() else None
    if clean_new_name is not None:
        if clean_new_name != existing.name:
            diffs["name"] = FieldChange(field="name", old_value=existing.name, new_value=clean_new_name)
            update_payload["new-name"] = clean_new_name
    elif "name" in desired and desired["name"] is not None:
        req_name = str(desired["name"]).strip()
        if req_name and req_name != existing.name:
            diffs["name"] = FieldChange(field="name", old_value=existing.name, new_value=req_name)
            update_payload["new-name"] = req_name

    if "enabled" in desired and desired["enabled"] is not None:
        req_en = require_strict_bool(desired["enabled"], field_name="enabled")
        if req_en != existing.enabled:
            diffs["enabled"] = FieldChange(field="enabled", old_value=existing.enabled, new_value=req_en)
            update_payload["enabled"] = req_en

    if "comments" in desired and desired["comments"] is not None:
        req_comm = str(desired["comments"])
        if req_comm != (existing.comments or ""):
            diffs["comments"] = FieldChange(field="comments", old_value=existing.comments, new_value=req_comm)
            update_payload["comments"] = req_comm

    raw_exist = existing.raw_data or {}
    eff_obj_dict = build_effective_obj_dict(raw_exist, obj_dict)

    if rulebase_type == "nat" and isinstance(existing, NatRuleEntry):
        _diff_nat_rule(
            desired,
            existing,
            raw_exist,
            eff_obj_dict=eff_obj_dict,
            name_resolutions=name_resolutions,
            diffs=diffs,
            update_payload=update_payload,
        )
    elif isinstance(existing, (AccessRuleEntry, HttpsRuleEntry, ThreatRuleEntry)):
        _diff_policy_rule(
            desired,
            existing,
            raw_exist,
            rulebase_type=rulebase_type,
            eff_obj_dict=eff_obj_dict,
            name_resolutions=name_resolutions,
            diffs=diffs,
            update_payload=update_payload,
        )

    if "install_on" in desired or "install-on" in desired:
        raw_inst = desired.get("install_on") if "install_on" in desired else desired.get("install-on")
        if raw_inst is not None:
            _compute_rule_list_cell_diff(
                "install-on",
                raw_inst,
                existing.install_on,
                raw_exist,
                eff_obj_dict=eff_obj_dict,
                name_resolutions=name_resolutions,
                diffs=diffs,
                update_payload=update_payload,
            )

    return diffs, update_payload


# Back-compat re-export anchors: internal planner modules and tests historically import these
# helpers from `differ`; they now live in the `_differ_*` sibling modules.
_HELPER_REEXPORTS = (
    _compute_url_list_diff,
    _diff_access_rule_specifics,
    _diff_https_and_threat_specifics,
    _resolve_existing_member_names,
    parse_existing_member_entries,
    validate_non_blank_rule_items,
)


__all__ = [
    "DiffSafetyError",
    "compute_object_diff",
    "compute_rule_diff",
    "compute_service_diff",
    "resolve_member_reference",
]
