"""Cleanup-rule-aware rule positioning helper (`src/arodonata/cpcrud/position_helper.py`).

Resolves rule `position` values (`"top"`, `"bottom"`, `{"bottom": "<section>"}`, `{"above": ...}`,
`{"below": ...}`) against a layer or package rulebase, automatically anchoring `"bottom"` placements
at `{"above": "<cleanup_rule_uid>"}` when the last rule in the layer or target section is an
`Any / Any / Any` cleanup rule.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseSectionEntry,
    ThreatRuleEntry,
)
from arodonata.cpcrud.rule_identity import (
    RuleEntryUnion,
    normalize_any_sentinel,
    normalize_traffic_list,
)


def is_cleanup_rule(
    rule: RuleEntryUnion,
    obj_dict: Mapping[str, Mapping[str, Any]] | None = None,
) -> bool:
    """Return `True` if `rule` is an `Any / Any / Any` cleanup rule."""
    from arodonata.cpcrud.rule_identity import build_effective_obj_dict

    raw = rule.raw_data or {}
    eff_obj_dict = build_effective_obj_dict(raw, obj_dict)
    name_low = (rule.name or "").strip().lower()
    if "cleanup" in name_low:
        # Verify traffic is Any / Any / Any
        if isinstance(rule, (AccessRuleEntry, HttpsRuleEntry, ThreatRuleEntry)):
            src = normalize_traffic_list(rule.source or raw.get("source"), obj_dict=eff_obj_dict)
            dst = normalize_traffic_list(rule.destination or raw.get("destination"), obj_dict=eff_obj_dict)
            svc = normalize_traffic_list(rule.service or raw.get("service"), obj_dict=eff_obj_dict)
            if src == ("Any",) and dst == ("Any",) and svc == ("Any",):
                return True
        elif isinstance(rule, NatRuleEntry):
            o_src = normalize_any_sentinel(rule.original_source or raw.get("original-source"), eff_obj_dict)
            o_dst = normalize_any_sentinel(rule.original_destination or raw.get("original-destination"), eff_obj_dict)
            o_svc = normalize_any_sentinel(rule.original_service or raw.get("original-service"), eff_obj_dict)
            if o_src == "Any" and o_dst == "Any" and o_svc == "Any":
                return True
        return False

    # Even without "Cleanup" in the rule name, a trailing Any / Any / Any Drop/Accept rule at the end of a layer
    if isinstance(rule, (AccessRuleEntry, HttpsRuleEntry, ThreatRuleEntry)):
        src = normalize_traffic_list(rule.source or raw.get("source"), obj_dict=eff_obj_dict)
        dst = normalize_traffic_list(rule.destination or raw.get("destination"), obj_dict=eff_obj_dict)
        svc = normalize_traffic_list(rule.service or raw.get("service"), obj_dict=eff_obj_dict)
        if src == ("Any",) and dst == ("Any",) and svc == ("Any",):
            return True

    return False


def _above_cleanup_position(cleanup_rule: RuleEntryUnion) -> dict[str, str]:
    """Build an `above` anchor payload for `cleanup_rule` without leaking synthetic `'planned:'` UIDs."""
    uid = str(cleanup_rule.uid or "").strip()
    if uid and not uid.startswith("planned:"):
        return {"above": uid}
    if cleanup_rule.name:
        return {"above": cleanup_rule.name}
    from arodonata.cpcrud.differ import DiffSafetyError

    raise DiffSafetyError(
        f"Cannot position rule above unnamed virtual cleanup rule {uid!r} created earlier in the same plan; "
        "assign an explicit 'name' to the cleanup rule."
    )


def resolve_rule_position(
    requested_position: Any,
    rules: Sequence[RuleEntryUnion],
    sections: Sequence[RulebaseSectionEntry] = (),
    obj_dict: Mapping[str, Mapping[str, Any]] | None = None,
) -> str | int | dict[str, str]:
    """Resolve `requested_position` into the Check Point API `position` payload value.

    - When `requested_position` is `"bottom"` (or `None`, defaulting to `"bottom"`) and the last rule
      in `rules` is an `Any / Any / Any` cleanup rule, returns `{"above": "<cleanup_rule_uid_or_name>"}`.
    - When `requested_position` is `{"bottom": "<section_name_or_uid>"}` and the last rule in that
      section is a cleanup rule, returns `{"above": "<cleanup_rule_uid_or_name>"}`.
    """
    pos = "bottom" if requested_position is None else requested_position

    if isinstance(pos, int):
        return pos

    if isinstance(pos, str):
        clean = pos.strip().lower()
        if clean == "bottom":
            if rules and is_cleanup_rule(rules[-1], obj_dict=obj_dict):
                return _above_cleanup_position(rules[-1])
            return "bottom"
        if clean == "top":
            return "top"
        if clean.isdigit():
            return int(clean)
        return pos

    if isinstance(pos, dict):
        if "bottom" in pos:
            sec_target = str(pos["bottom"]).strip()
            # Find rules belonging to this section
            sec_rules: list[RuleEntryUnion] = [
                r for r in rules if r.section_name == sec_target or r.section_uid == sec_target
            ]
            if not sec_rules and sections:
                for sec in sections:
                    if sec.name == sec_target or sec.uid == sec_target:
                        uid_set = set(sec.rule_uids)
                        sec_rules = [r for r in rules if r.uid in uid_set]
                        break
            if sec_rules and is_cleanup_rule(sec_rules[-1], obj_dict=obj_dict):
                return _above_cleanup_position(sec_rules[-1])
            return {"bottom": sec_target}
        return {str(k): str(v) for k, v in pos.items()}

    return "bottom"


def infer_rule_section_metadata(
    resolved_pos: Any,
    sections: Sequence[RulebaseSectionEntry] | None,
    rules: Sequence[RuleEntryUnion],
) -> tuple[str | None, str | None]:
    """Infer `(section_uid, section_name)` for a newly planned rule from `resolved_pos`."""
    if not isinstance(resolved_pos, Mapping):
        return None, None
    sec_ref = resolved_pos.get("bottom") or resolved_pos.get("top")
    if isinstance(sec_ref, str) and sec_ref.strip():
        sec_clean = sec_ref.strip()
        for sec in sections or ():
            if sec.uid == sec_clean or sec.name == sec_clean:
                return (sec.uid or None), (sec.name or None)
        return None, sec_clean
    anchor_ref = resolved_pos.get("above") or resolved_pos.get("below")
    if isinstance(anchor_ref, str) and anchor_ref.strip():
        a_clean = anchor_ref.strip()
        for existing_r in rules:
            if existing_r.uid == a_clean or (existing_r.name and existing_r.name == a_clean):
                return (
                    getattr(existing_r, "section_uid", None),
                    getattr(existing_r, "section_name", None),
                )
    return None, None


__all__ = [
    "infer_rule_section_metadata",
    "is_cleanup_rule",
    "resolve_rule_position",
]
