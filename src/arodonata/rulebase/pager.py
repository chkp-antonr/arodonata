"""Rulebase pagination (`rulebase/pager.py`) for `show-*-rulebase` commands.

Pages `show-access-rulebase`, `show-nat-rulebase`, `show-https-rulebase`, and `show-threat-rulebase`
in chunks of up to 100 rules, merges split `rulebase-section` headers repeated across consecutive
page boundaries, resolves `objects-dictionary` references, and recovers empty trailing sections.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from arodonata.core.errors import ValidationError, is_script_permission_error, redact_sid
from arodonata.core.models.common import utc_now
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseSectionEntry,
    RulebaseType,
    ThreatRuleEntry,
)
from arodonata.core.ports import ApiPort
from arodonata.core.primitives import parse_bool_flag
from arodonata.core.telemetry import span_attrs, traced

MAX_RULEBASE_PAGE_LIMIT = 100
MAX_RULEBASE_PAGES = 10_000
MAX_RULEBASE_OBJECTS = 1_000_000
MAX_CONSECUTIVE_EMPTY_RULE_PAGES = 5


def _synthetic_rule_uid(rulebase_type: RulebaseType, scope_uid: str, position: int) -> str:
    """Return the canonical deterministic fallback UID when a rule object omits `uid`."""
    prefix_map: dict[RulebaseType, str] = {
        "access": "rule",
        "nat": "nat-rule",
        "https": "https-rule",
        "threat": "threat-rule",
    }
    return f"{prefix_map[rulebase_type]}:{scope_uid}:{position}"


RULEBASE_TYPE_TO_COMMAND: dict[RulebaseType, str] = {
    "access": "show-access-rulebase",
    "nat": "show-nat-rulebase",
    "https": "show-https-rulebase",
    "threat": "show-threat-rulebase",
}

SECTION_NODE_TYPES: frozenset[str] = frozenset(
    {
        "access-section",
        "nat-section",
        "https-section",
        "threat-section",
        "rulebase-section",
    }
)


class PagedRulebaseResult(BaseModel):
    """Normalized result of paging a single layer or package NAT rulebase."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    rulebase_type: RulebaseType
    layer_uid: str
    layer_name: str
    package_uid: str | None = None
    package_name: str | None = None
    sections: list[RulebaseSectionEntry] = Field(default_factory=list)
    access_rules: list[AccessRuleEntry] = Field(default_factory=list)
    nat_rules: list[NatRuleEntry] = Field(default_factory=list)
    https_rules: list[HttpsRuleEntry] = Field(default_factory=list)
    threat_rules: list[ThreatRuleEntry] = Field(default_factory=list)
    objects_dictionary: dict[str, dict[str, Any]] = Field(default_factory=dict)
    raw_rules: list[dict[str, Any]] = Field(default_factory=list)
    raw_sections: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0


def _is_section_node(node: dict[str, Any]) -> bool:
    node_type = str(node.get("type") or "").strip().lower()
    if node_type in SECTION_NODE_TYPES or node_type.endswith("-section"):
        return True
    return isinstance(node.get("rulebase"), list) and "rule-number" not in node


def _as_strict_int(val: Any) -> int | None:
    """Return `val` as `int` only when it is an actual integer and never a `bool`."""
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return None


def _page_has_rule_items(raw_rulebase: Any) -> bool:
    """Return `True` if `raw_rulebase` contains at least one rule node (outside or inside sections)."""
    if not isinstance(raw_rulebase, list):
        return False
    for node in raw_rulebase:
        if not isinstance(node, dict):
            continue
        if _is_section_node(node):
            nested = node.get("rulebase")
            if isinstance(nested, list) and any(isinstance(ch, dict) for ch in nested):
                return True
        else:
            return True
    return False


def _merge_obj_dict_entry(existing: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge an `objects-dictionary` entry without overwriting richer attributes with empty stubs."""
    if not existing:
        return dict(incoming)
    merged = dict(existing)
    for k, v in incoming.items():
        if v is None or v == "" or v == [] or v == {}:
            if k not in merged:
                merged[k] = v
        else:
            merged[k] = v
    return merged


def _resolve_ref_name(
    val: Any,
    obj_dict: dict[str, dict[str, Any]],
) -> str | None:
    """Resolve a single reference (dict, UID string, or name string) to its display name or UID."""
    if val is None:
        return None
    if isinstance(val, dict):
        name = val.get("name")
        if isinstance(name, str) and name:
            return name
        uid = val.get("uid")
        if isinstance(uid, str) and uid:
            resolved = obj_dict.get(uid)
            if isinstance(resolved, dict) and isinstance(resolved.get("name"), str) and resolved["name"]:
                return str(resolved["name"])
            return uid
        return None
    if isinstance(val, str):
        clean = val.strip()
        if not clean:
            return None
        resolved = obj_dict.get(clean)
        if isinstance(resolved, dict) and isinstance(resolved.get("name"), str) and resolved["name"]:
            return str(resolved["name"])
        return clean
    return str(val)


def _resolve_ref_uid(
    val: Any,
    obj_dict: dict[str, dict[str, Any]],
) -> str | None:
    """Resolve a single reference (dict or string) to its UID if known."""
    if val is None:
        return None
    if isinstance(val, dict):
        uid = val.get("uid")
        if isinstance(uid, str) and uid:
            return uid
        name = val.get("name")
        if isinstance(name, str) and name:
            for k, v in obj_dict.items():
                if v.get("name") == name:
                    return k
            return name
        return None
    if isinstance(val, str):
        clean = val.strip()
        if not clean:
            return None
        if clean in obj_dict:
            return clean
        for k, v in obj_dict.items():
            if v.get("name") == clean:
                return k
        return clean
    return None


def _resolve_ref_list(
    raw_list: Any,
    obj_dict: dict[str, dict[str, Any]],
) -> list[str]:
    """Resolve a list of object/service references to human-readable names (falling back to UIDs)."""
    if raw_list is None:
        return []
    if not isinstance(raw_list, list):
        single = _resolve_ref_name(raw_list, obj_dict)
        return [single] if single else []
    result: list[str] = []
    for item in raw_list:
        name = _resolve_ref_name(item, obj_dict)
        if name:
            result.append(name)
    return result


def _extract_track_name(raw_track: Any, obj_dict: dict[str, dict[str, Any]]) -> str | None:
    if raw_track is None:
        return None
    if isinstance(raw_track, dict):
        t_type = raw_track.get("type")
        if t_type is not None:
            resolved = _resolve_ref_name(t_type, obj_dict)
            if resolved:
                return resolved
        return _resolve_ref_name(raw_track, obj_dict)
    return _resolve_ref_name(raw_track, obj_dict)


def _enrich_rule_raw_data(
    raw_rule: dict[str, Any],
    obj_dict: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Attach resolved object names into a copy of `raw_rule` for downstream consumers."""
    enriched = dict(raw_rule)
    resolved_refs: dict[str, dict[str, Any]] = {}
    for key in (
        "source",
        "destination",
        "service",
        "install-on",
        "protected-scope",
        "site-category",
    ):
        val = raw_rule.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item in obj_dict:
                    resolved_refs[item] = obj_dict[item]
                elif isinstance(item, dict) and isinstance(item.get("uid"), str) and item["uid"] in obj_dict:
                    resolved_refs[item["uid"]] = obj_dict[item["uid"]]
    for key in (
        "action",
        "inline-layer",
        "domain-layer",
        "original-source",
        "original-destination",
        "original-service",
        "translated-source",
        "translated-destination",
        "translated-service",
        "certificate",
    ):
        val = raw_rule.get(key)
        if isinstance(val, str) and val in obj_dict:
            resolved_refs[val] = obj_dict[val]
        elif isinstance(val, dict) and isinstance(val.get("uid"), str) and val["uid"] in obj_dict:
            resolved_refs[val["uid"]] = obj_dict[val["uid"]]
    if isinstance(raw_rule.get("track"), dict):
        t_type = raw_rule["track"].get("type")
        if isinstance(t_type, str) and t_type in obj_dict:
            resolved_refs[t_type] = obj_dict[t_type]
    if resolved_refs:
        enriched["_resolved_objects"] = resolved_refs
    return enriched


def parse_access_rule_entry(
    *,
    mgmt_name: str,
    domain_name: str,
    layer_uid: str,
    layer_name: str,
    raw_rule: dict[str, Any],
    position: int,
    section_uid: str | None = None,
    section_name: str | None = None,
    obj_dict: dict[str, dict[str, Any]] | None = None,
) -> AccessRuleEntry:
    """Convert a raw Check Point access rule or `place-holder` dict into `AccessRuleEntry`."""
    od = obj_dict or {}
    uid = str(raw_rule.get("uid") or _synthetic_rule_uid("access", layer_uid, position))
    name = str(raw_rule.get("name") or "")
    rule_type = str(raw_rule.get("type") or "access-rule")
    rule_num_raw = raw_rule.get("rule-number")
    rule_number = str(rule_num_raw) if rule_num_raw is not None else None
    enabled = parse_bool_flag(raw_rule.get("enabled", True), default=True)
    action = _resolve_ref_name(raw_rule.get("action"), od)

    inline_raw = raw_rule.get("inline-layer")
    inline_uid = None if rule_type == "place-holder" else _resolve_ref_uid(inline_raw, od)
    inline_name = None if rule_type == "place-holder" else _resolve_ref_name(inline_raw, od)

    # Check Point Global placeholder rules can expose domain sub-layer under `domain-layer`,
    # `placeholder-domain-layer`, or inline/sub-layer keys when queried with `package` context.
    placeholder_raw = (
        raw_rule.get("domain-layer")
        or raw_rule.get("placeholder-domain-layer")
        or raw_rule.get("placeholder_domain_layer_uid")
        or (inline_raw if rule_type == "place-holder" else None)
    )
    placeholder_uid = _resolve_ref_uid(placeholder_raw, od)

    return AccessRuleEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        layer_uid=layer_uid,
        layer_name=layer_name,
        section_uid=section_uid,
        section_name=section_name,
        uid=uid,
        name=name,
        rule_type=rule_type,
        position=position,
        rule_number=rule_number,
        enabled=enabled,
        action=action,
        inline_layer_uid=inline_uid,
        inline_layer_name=inline_name,
        placeholder_domain_layer_uid=placeholder_uid,
        source=_resolve_ref_list(raw_rule.get("source"), od),
        destination=_resolve_ref_list(raw_rule.get("destination"), od),
        service=_resolve_ref_list(raw_rule.get("service"), od),
        source_negate=parse_bool_flag(raw_rule.get("source-negate", False), default=False),
        destination_negate=parse_bool_flag(raw_rule.get("destination-negate", False), default=False),
        service_negate=parse_bool_flag(raw_rule.get("service-negate", False), default=False),
        track=_extract_track_name(raw_rule.get("track"), od),
        install_on=_resolve_ref_list(raw_rule.get("install-on"), od),
        comments=str(raw_rule.get("comments") or ""),
        raw_data=_enrich_rule_raw_data(raw_rule, od),
        updated_at=utc_now(),
    )


def parse_nat_rule_entry(
    *,
    mgmt_name: str,
    domain_name: str,
    package_uid: str,
    package_name: str,
    raw_rule: dict[str, Any],
    position: int,
    section_uid: str | None = None,
    section_name: str | None = None,
    obj_dict: dict[str, dict[str, Any]] | None = None,
) -> NatRuleEntry:
    """Convert a raw Check Point NAT rule dict into `NatRuleEntry`."""
    od = obj_dict or {}
    uid = str(raw_rule.get("uid") or _synthetic_rule_uid("nat", package_uid, position))
    name = str(raw_rule.get("name") or "")
    rule_type = str(raw_rule.get("type") or "nat-rule")
    rule_num_raw = raw_rule.get("rule-number")
    rule_number = str(rule_num_raw) if rule_num_raw is not None else None
    enabled = parse_bool_flag(raw_rule.get("enabled", True), default=True)
    method = str(raw_rule["method"]) if raw_rule.get("method") is not None else None
    auto_generated = parse_bool_flag(raw_rule.get("auto-generated", False), default=False)

    return NatRuleEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        package_uid=package_uid,
        package_name=package_name,
        section_uid=section_uid,
        section_name=section_name,
        uid=uid,
        name=name,
        rule_type=rule_type,
        position=position,
        rule_number=rule_number,
        enabled=enabled,
        method=method,
        auto_generated=auto_generated,
        original_source=_resolve_ref_name(raw_rule.get("original-source"), od),
        original_destination=_resolve_ref_name(raw_rule.get("original-destination"), od),
        original_service=_resolve_ref_name(raw_rule.get("original-service"), od),
        translated_source=_resolve_ref_name(raw_rule.get("translated-source"), od),
        translated_destination=_resolve_ref_name(raw_rule.get("translated-destination"), od),
        translated_service=_resolve_ref_name(raw_rule.get("translated-service"), od),
        install_on=_resolve_ref_list(raw_rule.get("install-on"), od),
        comments=str(raw_rule.get("comments") or ""),
        raw_data=_enrich_rule_raw_data(raw_rule, od),
        updated_at=utc_now(),
    )


def parse_https_rule_entry(
    *,
    mgmt_name: str,
    domain_name: str,
    layer_uid: str,
    layer_name: str,
    raw_rule: dict[str, Any],
    position: int,
    section_uid: str | None = None,
    section_name: str | None = None,
    obj_dict: dict[str, dict[str, Any]] | None = None,
) -> HttpsRuleEntry:
    """Convert a raw Check Point HTTPS rule dict into `HttpsRuleEntry`."""
    od = obj_dict or {}
    uid = str(raw_rule.get("uid") or _synthetic_rule_uid("https", layer_uid, position))
    name = str(raw_rule.get("name") or "")
    rule_type = str(raw_rule.get("type") or "https-rule")
    rule_num_raw = raw_rule.get("rule-number")
    rule_number = str(rule_num_raw) if rule_num_raw is not None else None
    enabled = parse_bool_flag(raw_rule.get("enabled", True), default=True)
    action = _resolve_ref_name(raw_rule.get("action"), od)
    inline_uid = _resolve_ref_uid(raw_rule.get("inline-layer"), od)

    return HttpsRuleEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        layer_uid=layer_uid,
        layer_name=layer_name,
        section_uid=section_uid,
        section_name=section_name,
        uid=uid,
        name=name,
        rule_type=rule_type,
        position=position,
        rule_number=rule_number,
        enabled=enabled,
        action=action,
        inline_layer_uid=inline_uid,
        source=_resolve_ref_list(raw_rule.get("source"), od),
        destination=_resolve_ref_list(raw_rule.get("destination"), od),
        service=_resolve_ref_list(raw_rule.get("service"), od),
        site_category=_resolve_ref_list(raw_rule.get("site-category"), od),
        certificate=_resolve_ref_name(raw_rule.get("certificate"), od),
        track=_extract_track_name(raw_rule.get("track"), od),
        install_on=_resolve_ref_list(raw_rule.get("install-on"), od),
        comments=str(raw_rule.get("comments") or ""),
        raw_data=_enrich_rule_raw_data(raw_rule, od),
        updated_at=utc_now(),
    )


def parse_threat_rule_entry(
    *,
    mgmt_name: str,
    domain_name: str,
    layer_uid: str,
    layer_name: str,
    raw_rule: dict[str, Any],
    position: int,
    section_uid: str | None = None,
    section_name: str | None = None,
    obj_dict: dict[str, dict[str, Any]] | None = None,
) -> ThreatRuleEntry:
    """Convert a raw Check Point Threat Prevention rule dict into `ThreatRuleEntry`."""
    od = obj_dict or {}
    uid = str(raw_rule.get("uid") or _synthetic_rule_uid("threat", layer_uid, position))
    name = str(raw_rule.get("name") or "")
    rule_type = str(raw_rule.get("type") or "threat-rule")
    rule_num_raw = raw_rule.get("rule-number")
    rule_number = str(rule_num_raw) if rule_num_raw is not None else None
    enabled = parse_bool_flag(raw_rule.get("enabled", True), default=True)
    action = _resolve_ref_name(raw_rule.get("action"), od)

    return ThreatRuleEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        layer_uid=layer_uid,
        layer_name=layer_name,
        section_uid=section_uid,
        section_name=section_name,
        uid=uid,
        name=name,
        rule_type=rule_type,
        position=position,
        rule_number=rule_number,
        enabled=enabled,
        action=action,
        protected_scope=_resolve_ref_list(raw_rule.get("protected-scope"), od),
        source=_resolve_ref_list(raw_rule.get("source"), od),
        destination=_resolve_ref_list(raw_rule.get("destination"), od),
        service=_resolve_ref_list(raw_rule.get("service"), od),
        track=_extract_track_name(raw_rule.get("track"), od),
        install_on=_resolve_ref_list(raw_rule.get("install-on"), od),
        comments=str(raw_rule.get("comments") or ""),
        raw_data=_enrich_rule_raw_data(raw_rule, od),
        updated_at=utc_now(),
    )


def _build_rulebase_page_payload(
    *,
    rulebase_type: RulebaseType,
    page_limit: int,
    offset: int,
    details_level: str,
    use_object_dictionary: bool,
    target_layer_uid: str,
    target_layer_name: str,
    package_uid: str | None,
    package_name: str | None,
    extra_payload: dict[str, Any] | None,
) -> dict[str, Any]:
    """Construct the request payload for a single `show-*-rulebase` pagination query."""
    payload: dict[str, Any] = {
        "limit": page_limit,
        "offset": offset,
        "details-level": details_level,
        "use-object-dictionary": use_object_dictionary,
    }
    if rulebase_type == "nat":
        pkg_identifier = package_name or package_uid or target_layer_name or target_layer_uid
        if pkg_identifier:
            payload["package"] = pkg_identifier
    else:
        if target_layer_uid:
            payload["uid"] = target_layer_uid
        elif target_layer_name:
            payload["name"] = target_layer_name
        if package_name:
            payload["package"] = package_name
        elif package_uid:
            payload["package"] = package_uid

    if extra_payload:
        payload.update(extra_payload)
    return payload


@dataclass
class _RulebasePageAccumulator:
    """Mutable page accumulator for rulebase section headers, object dictionary entries, and rule deduplication."""

    mgmt_name: str
    domain_name: str
    rulebase_type: RulebaseType
    resolved_layer_uid: str
    resolved_layer_name: str
    combined_obj_dict: dict[str, dict[str, Any]] = field(default_factory=dict)
    sections_by_key: dict[str, RulebaseSectionEntry] = field(default_factory=dict)
    section_order: list[str] = field(default_factory=list)
    raw_sections_by_key: dict[str, dict[str, Any]] = field(default_factory=dict)
    sec_rule_indices: dict[str, list[int]] = field(default_factory=dict)
    seen_rule_uids: dict[str, int] = field(default_factory=dict)
    seen_rule_section: dict[str, str | None] = field(default_factory=dict)
    ordered_raw_rules: list[tuple[dict[str, Any], str | None, str | None]] = field(default_factory=list)
    last_page_tail_unnamed_sec: str | None = None
    last_page_tail_unnamed_declared_from: int | None = None
    last_page_tail_unnamed_declared_to: int | None = None
    last_page_tail_unnamed_max_rule_pos: int = 0

    def reset(self) -> None:
        """Clear all page accumulation collections prior to a mid-fetch drift restart."""
        self.combined_obj_dict.clear()
        self.sections_by_key.clear()
        self.section_order.clear()
        self.raw_sections_by_key.clear()
        self.sec_rule_indices.clear()
        self.seen_rule_uids.clear()
        self.seen_rule_section.clear()
        self.ordered_raw_rules.clear()
        self.last_page_tail_unnamed_sec = None
        self.last_page_tail_unnamed_declared_from = None
        self.last_page_tail_unnamed_declared_to = None
        self.last_page_tail_unnamed_max_rule_pos = 0

    def _rule_dedup_key(self, raw_rule: dict[str, Any]) -> str:
        raw_uid = raw_rule.get("uid")
        if isinstance(raw_uid, str) and raw_uid.strip():
            return raw_uid.strip()
        return f"__pos:{len(self.ordered_raw_rules) + 1}__"

    def _ingest_objects_dictionary(self, raw_obj_dict: Any) -> None:
        if isinstance(raw_obj_dict, list):
            for obj_item in raw_obj_dict:
                if isinstance(obj_item, dict) and isinstance(obj_item.get("uid"), str):
                    uid_key = obj_item["uid"]
                    self.combined_obj_dict[uid_key] = _merge_obj_dict_entry(
                        self.combined_obj_dict.get(uid_key), obj_item
                    )
        elif isinstance(raw_obj_dict, dict):
            for k, v in raw_obj_dict.items():
                if isinstance(v, dict):
                    uid_key = str(k)
                    self.combined_obj_dict[uid_key] = _merge_obj_dict_entry(self.combined_obj_dict.get(uid_key), v)

    def ingest_page(
        self,
        data: dict[str, Any],
        *,
        fallback_layer_uid: str,
        fallback_layer_name: str,
        sid: str | None = None,
    ) -> tuple[int, int]:
        """Ingest one `show-*-rulebase` page and return `(rules_seen_in_page, new_rules_in_page)`."""
        if not self.resolved_layer_uid and isinstance(data.get("uid"), str) and data["uid"]:
            self.resolved_layer_uid = str(data["uid"])
        if not self.resolved_layer_name and isinstance(data.get("name"), str) and data["name"]:
            self.resolved_layer_name = str(data["name"])

        self._ingest_objects_dictionary(data.get("objects-dictionary"))

        raw_rulebase = data.get("rulebase")
        dict_nodes = [n for n in raw_rulebase if isinstance(n, dict)] if isinstance(raw_rulebase, list) else []

        rules_seen_in_page = 0
        new_rules_in_page = 0

        tail_unnamed_sec: str | None = None
        tail_unnamed_from: int | None = None
        tail_unnamed_to: int | None = None
        tail_unnamed_max_pos = 0

        for node_idx, node in enumerate(dict_nodes):
            is_last_node = node_idx == len(dict_nodes) - 1
            if _is_section_node(node):
                raw_sec_uid = str(node.get("uid") or "").strip()
                sec_name = str(node.get("name") or "")
                from_val = _as_strict_int(node.get("from"))
                to_val = _as_strict_int(node.get("to"))
                sec_from = from_val if from_val is not None and from_val > 0 else None
                sec_to = to_val if to_val is not None and to_val > 0 else None

                is_unnamed = not raw_sec_uid and not sec_name
                if not is_unnamed:
                    sec_uid = raw_sec_uid or sec_name
                elif node_idx == 0 and self.last_page_tail_unnamed_sec is not None:
                    unclosed_span = (
                        self.last_page_tail_unnamed_declared_to is not None
                        and self.last_page_tail_unnamed_max_rule_pos < self.last_page_tail_unnamed_declared_to
                    )
                    matching_span_from = (
                        sec_from is not None
                        and self.last_page_tail_unnamed_declared_from is not None
                        and sec_from == self.last_page_tail_unnamed_declared_from
                    )
                    sec_uid = (
                        self.last_page_tail_unnamed_sec
                        if (unclosed_span or matching_span_from)
                        else f"sec:{len(self.section_order) + 1}"
                    )
                else:
                    sec_uid = f"sec:{len(self.section_order) + 1}"

                nested_items = node.get("rulebase")
                child_rules = nested_items if isinstance(nested_items, list) else []

                if sec_uid not in self.sections_by_key:
                    sec_pos = len(self.section_order) + 1
                    eff_l_uid = self.resolved_layer_uid or fallback_layer_uid
                    eff_l_name = self.resolved_layer_name or fallback_layer_name
                    sec_entry = RulebaseSectionEntry(
                        mgmt_name=self.mgmt_name,
                        domain_name=self.domain_name,
                        layer_uid=eff_l_uid,
                        layer_name=eff_l_name,
                        rulebase_type=self.rulebase_type,
                        uid=sec_uid,
                        name=sec_name,
                        position=sec_pos,
                        from_rule=sec_from,
                        to_rule=sec_to,
                        rule_uids=[],
                        raw_data=dict(node),
                        updated_at=utc_now(),
                    )
                    self.sections_by_key[sec_uid] = sec_entry
                    self.section_order.append(sec_uid)
                    self.raw_sections_by_key[sec_uid] = dict(node)
                    self.raw_sections_by_key[sec_uid]["rulebase"] = []
                    self.sec_rule_indices[sec_uid] = []
                else:
                    sec_entry = self.sections_by_key[sec_uid]
                    if sec_entry.from_rule is None and sec_from is not None:
                        sec_entry.from_rule = sec_from
                    if sec_to is not None:
                        sec_entry.to_rule = sec_to
                        self.raw_sections_by_key[sec_uid]["to"] = sec_to

                sec_max_pos = 0
                for child in child_rules:
                    if not isinstance(child, dict):
                        continue
                    rules_seen_in_page += 1
                    dedup_key = self._rule_dedup_key(child)
                    if dedup_key not in self.seen_rule_uids:
                        self.ordered_raw_rules.append((child, sec_uid, sec_name))
                        r_pos = len(self.ordered_raw_rules)
                        self.seen_rule_uids[dedup_key] = r_pos
                        self.seen_rule_section[dedup_key] = sec_uid
                        self.sec_rule_indices[sec_uid].append(r_pos)
                        self.raw_sections_by_key[sec_uid]["rulebase"].append(child)
                        new_rules_in_page += 1
                        sec_max_pos = max(sec_max_pos, r_pos)
                    else:
                        prev_sec = self.seen_rule_section.get(dedup_key)
                        if prev_sec != sec_uid:
                            raise _redacted_runtime_error(
                                f"Cross-section duplicate rule drift for rule {dedup_key!r}: "
                                f"seen in section {prev_sec!r} and {sec_uid!r}.",
                                sid=sid,
                            )
                        sec_max_pos = max(sec_max_pos, self.seen_rule_uids[dedup_key])

                if is_last_node and is_unnamed:
                    tail_unnamed_sec = sec_uid
                    tail_unnamed_from = sec_entry.from_rule
                    tail_unnamed_to = sec_entry.to_rule
                    tail_unnamed_max_pos = max(sec_max_pos, max(self.sec_rule_indices[sec_uid], default=0))
            else:
                rules_seen_in_page += 1
                dedup_key = self._rule_dedup_key(node)
                if dedup_key not in self.seen_rule_uids:
                    self.ordered_raw_rules.append((node, None, None))
                    self.seen_rule_uids[dedup_key] = len(self.ordered_raw_rules)
                    self.seen_rule_section[dedup_key] = None
                    new_rules_in_page += 1
                else:
                    prev_sec = self.seen_rule_section.get(dedup_key)
                    if prev_sec is not None:
                        raise _redacted_runtime_error(
                            f"Cross-section duplicate rule drift for rule {dedup_key!r}: "
                            f"seen in section {prev_sec!r} and top-level.",
                            sid=sid,
                        )

        self.last_page_tail_unnamed_sec = tail_unnamed_sec
        self.last_page_tail_unnamed_declared_from = tail_unnamed_from
        self.last_page_tail_unnamed_declared_to = tail_unnamed_to
        self.last_page_tail_unnamed_max_rule_pos = tail_unnamed_max_pos

        return rules_seen_in_page, new_rules_in_page


def _redacted_runtime_error(msg: str, *, sid: str | None = None) -> RuntimeError:
    """Return `RuntimeError` with any pattern-matched or explicit `sid` scrubbed."""
    return RuntimeError(redact_sid(msg, known_sids=[sid] if sid else None))


def _materialize_paged_rulebase(
    acc: _RulebasePageAccumulator,
    *,
    target_layer_uid: str,
    target_layer_name: str,
    package_uid: str | None,
    package_name: str | None,
    total_reported: int | None,
    sid: str | None = None,
) -> PagedRulebaseResult:
    """Materialize typed rules and final section ranges from a completed `_RulebasePageAccumulator`."""
    final_layer_uid = acc.resolved_layer_uid or target_layer_uid or (package_uid or "")
    final_layer_name = acc.resolved_layer_name or target_layer_name or (package_name or "")
    final_pkg_uid = package_uid or final_layer_uid
    final_pkg_name = package_name or final_layer_name

    if total_reported is not None and len(acc.ordered_raw_rules) < total_reported:
        raise _redacted_runtime_error(
            f"Incomplete rulebase pagination for {acc.rulebase_type} ({final_layer_name or final_layer_uid}): "
            f"collected {len(acc.ordered_raw_rules)} of {total_reported} reported rules.",
            sid=sid,
        )

    rule_pos_by_uid: dict[str, int] = {}
    pos_to_uid: dict[int, str] = {}
    access_rules: list[AccessRuleEntry] = []
    nat_rules: list[NatRuleEntry] = []
    https_rules: list[HttpsRuleEntry] = []
    threat_rules: list[ThreatRuleEntry] = []
    raw_rules_list: list[dict[str, Any]] = []

    for idx, (raw_rule, rule_sec_uid, rule_sec_name) in enumerate(acc.ordered_raw_rules, start=1):
        raw_rules_list.append(raw_rule)

        if acc.rulebase_type == "access":
            parsed_a = parse_access_rule_entry(
                mgmt_name=acc.mgmt_name,
                domain_name=acc.domain_name,
                layer_uid=final_layer_uid,
                layer_name=final_layer_name,
                raw_rule=raw_rule,
                position=idx,
                section_uid=rule_sec_uid,
                section_name=rule_sec_name,
                obj_dict=acc.combined_obj_dict,
            )
            access_rules.append(parsed_a)
            final_u = parsed_a.uid
        elif acc.rulebase_type == "nat":
            parsed_n = parse_nat_rule_entry(
                mgmt_name=acc.mgmt_name,
                domain_name=acc.domain_name,
                package_uid=final_pkg_uid,
                package_name=final_pkg_name,
                raw_rule=raw_rule,
                position=idx,
                section_uid=rule_sec_uid,
                section_name=rule_sec_name,
                obj_dict=acc.combined_obj_dict,
            )
            nat_rules.append(parsed_n)
            final_u = parsed_n.uid
        elif acc.rulebase_type == "https":
            parsed_h = parse_https_rule_entry(
                mgmt_name=acc.mgmt_name,
                domain_name=acc.domain_name,
                layer_uid=final_layer_uid,
                layer_name=final_layer_name,
                raw_rule=raw_rule,
                position=idx,
                section_uid=rule_sec_uid,
                section_name=rule_sec_name,
                obj_dict=acc.combined_obj_dict,
            )
            https_rules.append(parsed_h)
            final_u = parsed_h.uid
        else:
            parsed_t = parse_threat_rule_entry(
                mgmt_name=acc.mgmt_name,
                domain_name=acc.domain_name,
                layer_uid=final_layer_uid,
                layer_name=final_layer_name,
                raw_rule=raw_rule,
                position=idx,
                section_uid=rule_sec_uid,
                section_name=rule_sec_name,
                obj_dict=acc.combined_obj_dict,
            )
            threat_rules.append(parsed_t)
            final_u = parsed_t.uid

        rule_pos_by_uid[final_u] = idx
        pos_to_uid[idx] = final_u

    final_sections: list[RulebaseSectionEntry] = []
    final_raw_sections: list[dict[str, Any]] = []
    for pos, s_key in enumerate(acc.section_order, start=1):
        sec = acc.sections_by_key[s_key]
        unified_uids = [pos_to_uid[p] for p in acc.sec_rule_indices.get(s_key, []) if p in pos_to_uid]
        positions = [rule_pos_by_uid[u] for u in unified_uids if u in rule_pos_by_uid]
        from_pos = min(positions) if positions else sec.from_rule
        to_pos = max(positions) if positions else sec.to_rule
        if not unified_uids:
            from_pos = None
            to_pos = None
        updated_sec = RulebaseSectionEntry(
            mgmt_name=acc.mgmt_name,
            domain_name=acc.domain_name,
            layer_uid=final_layer_uid,
            layer_name=final_layer_name,
            rulebase_type=acc.rulebase_type,
            uid=sec.uid,
            name=sec.name,
            position=pos,
            from_rule=from_pos,
            to_rule=to_pos,
            rule_uids=unified_uids,
            raw_data=dict(acc.raw_sections_by_key.get(s_key, sec.raw_data)),
            updated_at=utc_now(),
        )
        final_sections.append(updated_sec)
        final_raw_sections.append(acc.raw_sections_by_key[s_key])

    return PagedRulebaseResult(
        mgmt_name=acc.mgmt_name,
        domain_name=acc.domain_name,
        rulebase_type=acc.rulebase_type,
        layer_uid=final_layer_uid,
        layer_name=final_layer_name,
        package_uid=package_uid,
        package_name=package_name,
        sections=final_sections,
        access_rules=access_rules,
        nat_rules=nat_rules,
        https_rules=https_rules,
        threat_rules=threat_rules,
        objects_dictionary=acc.combined_obj_dict,
        raw_rules=raw_rules_list,
        raw_sections=final_raw_sections,
        total=len(acc.ordered_raw_rules),
    )


@traced
async def fetch_paged_rulebase(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str | None,
    *,
    rulebase_type: RulebaseType,
    layer_uid: str = "",
    layer_name: str = "",
    package_uid: str | None = None,
    package_name: str | None = None,
    details_level: str = "standard",
    use_object_dictionary: bool = True,
    limit: int = MAX_RULEBASE_PAGE_LIMIT,
    extra_payload: dict[str, Any] | None = None,
    sid: str | None = None,
    server_ip: str | None = None,
    max_pages: int = MAX_RULEBASE_PAGES,
    max_objects: int = MAX_RULEBASE_OBJECTS,
) -> PagedRulebaseResult:
    """Page `show-*-rulebase` in chunks of up to 100 rules, stitching split sections and preserving empty trailing sections."""
    if isinstance(limit, bool):
        raise ValidationError("Rulebase pagination 'limit' must be an integer, not bool.")
    page_limit = max(1, min(int(limit), MAX_RULEBASE_PAGE_LIMIT))
    command = RULEBASE_TYPE_TO_COMMAND[rulebase_type]
    eff_domain = domain_name or ""

    target_layer_uid = layer_uid
    target_layer_name = layer_name
    if rulebase_type == "nat":
        target_layer_uid = target_layer_uid or (package_uid or package_name or "")
        target_layer_name = target_layer_name or (package_name or package_uid or "")

    span_attrs(
        mgmt_name=mgmt_name,
        domain=domain_name,
        rulebase_type=rulebase_type,
        layer_uid=target_layer_uid or None,
        layer_name=target_layer_name or None,
        package_name=package_name,
        limit=page_limit,
    )

    acc = _RulebasePageAccumulator(
        mgmt_name=mgmt_name,
        domain_name=eff_domain,
        rulebase_type=rulebase_type,
        resolved_layer_uid=target_layer_uid,
        resolved_layer_name=target_layer_name,
    )

    offset = 0
    total_reported: int | None = None
    did_trailing_probe = False
    pages_fetched = 0
    drift_restarts = 0
    consecutive_zero_new_pages = 0

    while True:
        if pages_fetched >= max_pages:
            raise _redacted_runtime_error(
                f"Rulebase pagination exceeded max_pages ({max_pages}) for {command} on {mgmt_name}:{eff_domain}.",
                sid=sid,
            )
        pages_fetched += 1

        payload = _build_rulebase_page_payload(
            rulebase_type=rulebase_type,
            page_limit=page_limit,
            offset=offset,
            details_level=details_level,
            use_object_dictionary=use_object_dictionary,
            target_layer_uid=target_layer_uid,
            target_layer_name=target_layer_name,
            package_uid=package_uid,
            package_name=package_name,
            extra_payload=extra_payload,
        )

        res = await api.api_call(
            mgmt_name,
            command,
            payload,
            domain=domain_name,
            sid=sid,
            server_ip=server_ip,
        )
        if not res.success:
            raise _redacted_runtime_error(
                f"Failed to fetch {command} for {target_layer_name or target_layer_uid or package_name!r} "
                f"on {mgmt_name}:{eff_domain}: {res.error_message or res.error_code or 'API error'}",
                sid=sid,
            )

        if not isinstance(res.data, dict):
            raise _redacted_runtime_error(
                f"Invalid non-dict response payload for {command} on {mgmt_name}:{eff_domain}: "
                f"got {type(res.data).__name__}.",
                sid=sid,
            )

        data = res.data
        raw_total = data.get("total")
        if (page_total := _as_strict_int(raw_total)) is not None:
            is_trailing_eof = (
                did_trailing_probe
                and total_reported is not None
                and offset >= total_reported
                and page_total == 0
                and not _page_has_rule_items(data.get("rulebase"))
            )
            if total_reported is None:
                total_reported = page_total
            elif page_total != total_reported and not is_trailing_eof:
                if drift_restarts < 1:
                    drift_restarts += 1
                    acc.reset()
                    offset = 0
                    total_reported = None
                    did_trailing_probe = False
                    consecutive_zero_new_pages = 0
                    continue
                raise _redacted_runtime_error(
                    f"Total rule count changed mid-fetch for {command} on {mgmt_name}:{eff_domain}: "
                    f"expected {total_reported}, got {page_total} at offset {offset}.",
                    sid=sid,
                )

        rules_seen_in_page, new_rules_in_page = acc.ingest_page(
            data,
            fallback_layer_uid=target_layer_uid or (package_uid or ""),
            fallback_layer_name=target_layer_name or (package_name or ""),
            sid=sid,
        )

        if len(acc.ordered_raw_rules) > max_objects:
            raise _redacted_runtime_error(
                f"Rulebase pagination exceeded max_objects ({max_objects}) for {command} on {mgmt_name}:{eff_domain}.",
                sid=sid,
            )

        if new_rules_in_page == 0:
            if rules_seen_in_page > 0:
                raise _redacted_runtime_error(
                    f"Duplicate/stalled rulebase page for {command} on {mgmt_name}:{eff_domain} "
                    f"at offset {offset}: 0 new rules in {rules_seen_in_page} item(s).",
                    sid=sid,
                )
            consecutive_zero_new_pages += 1
            if consecutive_zero_new_pages >= MAX_CONSECUTIVE_EMPTY_RULE_PAGES:
                if total_reported is not None and len(acc.ordered_raw_rules) < total_reported:
                    raise _redacted_runtime_error(
                        f"Rulebase pagination stalled after {consecutive_zero_new_pages} empty pages "
                        f"for {command} on {mgmt_name}:{eff_domain} ({len(acc.ordered_raw_rules)} of {total_reported}).",
                        sid=sid,
                    )
                break
        else:
            consecutive_zero_new_pages = 0

        to_index = _as_strict_int(data.get("to"))
        if to_index is not None and to_index > offset:
            next_offset = to_index
        elif new_rules_in_page > 0:
            next_offset = offset + new_rules_in_page
        else:
            break

        if total_reported is not None:
            if next_offset < total_reported and next_offset > offset:
                offset = next_offset
                continue
            if (
                not did_trailing_probe
                and total_reported > 0
                and next_offset == total_reported
                and rules_seen_in_page >= page_limit
            ):
                did_trailing_probe = True
                offset = next_offset
                continue
            break

        if rules_seen_in_page == 0 and to_index is not None and to_index > offset:
            offset = next_offset
            continue
        if rules_seen_in_page < page_limit:
            break
        offset = next_offset

    return _materialize_paged_rulebase(
        acc,
        target_layer_uid=target_layer_uid,
        target_layer_name=target_layer_name,
        package_uid=package_uid,
        package_name=package_name,
        total_reported=total_reported,
        sid=sid,
    )


def _is_permission_denial(
    error_code: str | None,
    error_message: str | None,
    *,
    status_code: int | None = None,
) -> bool:
    """Return `True` for explicit Check Point RBAC/permission denial errors (HTTP 403 or permission codes)."""
    if status_code == 403:
        return True
    low_code = (error_code or "").strip().lower()
    low_msg = (error_message or "").strip().lower()
    if low_code in {"err_permissions", "err_permission_denied", "generic_err_no_permissions"}:
        return True
    if "permission" in low_msg and any(tok in low_msg for tok in ("denied", "no ", "insufficient", "lacks")):
        return True
    return is_script_permission_error(error_code, error_message)


async def list_collection_with_fallback(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    command: str,
    *,
    sid: str | None = None,
    server_ip: str | None = None,
    strict: bool = True,
    rbac_denied_out: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Query a paginated list command strictly via `api_query`, honoring RBAC softening when `strict=False`."""
    q_res = await api.api_query(
        mgmt_name,
        command,
        domain=domain_name,
        details_level="full",
        sid=sid,
        server_ip=server_ip,
    )
    if q_res.success:
        return [item for item in q_res.objects if isinstance(item, dict)]

    if q_res.code == "paging_inconsistent":
        err = q_res.error_message or "paging_inconsistent"
        raise _redacted_runtime_error(
            f"Failed to fetch {command} on {mgmt_name}:{domain_name}: paging_inconsistent ({err})",
            sid=sid,
        )

    if not strict and _is_permission_denial(q_res.code, q_res.error_message):
        if rbac_denied_out is not None and command not in rbac_denied_out:
            rbac_denied_out.append(command)
        return []

    err = q_res.error_message or q_res.code or f"{command} failed"
    raise _redacted_runtime_error(f"Failed to fetch {command} on {mgmt_name}:{domain_name}: {err}", sid=sid)


__all__ = [
    "MAX_RULEBASE_PAGE_LIMIT",
    "PagedRulebaseResult",
    "RULEBASE_TYPE_TO_COMMAND",
    "fetch_paged_rulebase",
    "list_collection_with_fallback",
    "parse_access_rule_entry",
    "parse_https_rule_entry",
    "parse_nat_rule_entry",
    "parse_threat_rule_entry",
]
