"""PQC, HTTPS Inspection, VPN Community, CA, and Interoperable Device read handlers & reference helpers."""

from __future__ import annotations

import copy
from collections.abc import Iterator, Mapping
from typing import Any, Final

from arodonata.core.models.common import ApiCallResult

from ._emulator_models import cp_error, cp_ok
from ._emulator_projection import (
    extract_resolved_ref_uids,
    is_section_node,
    paginate_items,
    project_replay_details_level,
)

VPN_COMMUNITY_SHOW_CMDS: Final[tuple[str, ...]] = (
    "show-vpn-communities-meshed",
    "show-vpn-communities-star",
    "show-vpn-communities-remote-access",
)

PQC_PLURAL_SPECS: Final[dict[str, str]] = {
    "show-https-layers": "https-layers",
    "show-multiple-key-exchanges-objects": "objects",
    "show-vpn-communities-meshed": "objects",
    "show-vpn-communities-star": "objects",
    "show-vpn-communities-remote-access": "objects",
    "show-trusted-cas": "objects",
    "show-external-trusted-cas": "objects",
    "show-opsec-trusted-cas": "objects",
    "show-interoperable-devices": "objects",
}

PQC_SINGULAR_SPECS: Final[dict[str, tuple[str, str, str]]] = {
    "show-https-layer": ("show-https-layers", "https-layers", "HTTPS layer"),
    "show-multiple-key-exchanges": (
        "show-multiple-key-exchanges-objects",
        "objects",
        "Multiple Key Exchanges object",
    ),
    "show-vpn-community-meshed": ("show-vpn-communities-meshed", "objects", "Meshed VPN community"),
    "show-vpn-community-star": ("show-vpn-communities-star", "objects", "Star VPN community"),
    "show-vpn-community-remote-access": (
        "show-vpn-communities-remote-access",
        "objects",
        "Remote Access VPN community",
    ),
    "show-external-trusted-ca": ("show-external-trusted-cas", "objects", "External trusted CA"),
    "show-opsec-trusted-ca": ("show-opsec-trusted-cas", "objects", "OPSEC trusted CA"),
    "show-interoperable-device": ("show-interoperable-devices", "objects", "Interoperable device"),
}

_PQC_FILTER_FIELDS: Final[tuple[str, ...]] = (
    "name",
    "uid",
    "comments",
    "ipv4-address",
    "ipv6-address",
    "subject",
    "issuer",
    "encryption-method",
    "encryption-suite",
    "key-exchange-methods",
    "additional-key-exchange-1-methods",
)


def matches_pqc_filter(item: Mapping[str, Any], filter_needle: str) -> bool:
    """Case-insensitive substring match for PQC, HTTPS layer, VPN, CA, and interoperable listings."""
    if not filter_needle:
        return True
    for field in _PQC_FILTER_FIELDS:
        val = item.get(field)
        if val is not None and filter_needle in str(val).lower():
            return True
    enc = item.get("encryption")
    if isinstance(enc, Mapping):
        enc_method = enc.get("encryption-method")
        if enc_method is not None and filter_needle in str(enc_method).lower():
            return True
    tags = item.get("tags")
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, Mapping) and filter_needle in str(tag.get("name") or "").lower():
                return True
            if isinstance(tag, str) and filter_needle in tag.lower():
                return True
    return False


def filter_https_rulebase_payload(layer_payload: Mapping[str, Any], filter_needle: str) -> dict[str, Any]:
    """Filter HTTPS rulebase rules by substring while preserving section containers."""
    if not filter_needle:
        return copy.deepcopy(dict(layer_payload))
    obj_names_by_uid: dict[str, str] = {}
    for entry in layer_payload.get("objects-dictionary", []):
        if isinstance(entry, Mapping) and entry.get("uid"):
            obj_names_by_uid[str(entry["uid"])] = str(entry.get("name") or "").lower()

    def _rule_matches(rule: Mapping[str, Any]) -> bool:
        for field in ("name", "comments", "action"):
            val = rule.get(field)
            if val is not None and filter_needle in str(val).lower():
                return True
        for list_field in ("blade", "site-category"):
            vals = rule.get(list_field)
            if isinstance(vals, list) and any(filter_needle in str(v).lower() for v in vals):
                return True
        for ref_field in ("certificate", "source", "destination", "service", "install-on"):
            raw = rule.get(ref_field)
            refs = raw if isinstance(raw, list) else ([raw] if raw is not None else [])
            for ref in refs:
                if isinstance(ref, Mapping):
                    if filter_needle in str(ref.get("name") or "").lower():
                        return True
                elif isinstance(ref, str) and (
                    filter_needle in ref.lower() or filter_needle in obj_names_by_uid.get(ref, "")
                ):
                    return True
        return False

    filtered_nodes: list[dict[str, Any]] = []
    for node in layer_payload.get("rulebase", []):
        if not isinstance(node, Mapping):
            continue
        if is_section_node(node):
            kept_children = [
                copy.deepcopy(c) for c in node.get("rulebase", []) if isinstance(c, Mapping) and _rule_matches(c)
            ]
            if kept_children:
                sec_copy = copy.deepcopy(dict(node))
                sec_copy["rulebase"] = kept_children
                filtered_nodes.append(sec_copy)
        elif _rule_matches(node):
            filtered_nodes.append(copy.deepcopy(dict(node)))

    out = copy.deepcopy(dict(layer_payload))
    out["rulebase"] = filtered_nodes
    return out


def handle_pqc_and_policy_read(
    clean_cmd: str,
    req: Mapping[str, Any],
    *,
    dom_name: str,
    dom_files: Mapping[str, Any],
    global_files: Mapping[str, Any],
) -> ApiCallResult | None:
    """Serve plural and singular PQC, HTTPS layer, VPN community, CA, and interoperable reads."""
    if clean_cmd in PQC_PLURAL_SPECS:
        col_key = PQC_PLURAL_SPECS[clean_cmd]
        bucket = dom_files.get(clean_cmd)
        raw_items = bucket.get(col_key, []) if isinstance(bucket, Mapping) else []
        items = [item for item in raw_items if isinstance(item, dict)] if isinstance(raw_items, list) else []
        raw_filter = req.get("filter")
        needle = str(raw_filter).strip().lower() if raw_filter is not None else ""
        filtered = [item for item in items if matches_pqc_filter(item, needle)] if needle else items
        page = paginate_items(
            filtered,
            req,
            collection_key=col_key,
            default_limit=50,
            default_details_level="standard",
            min_limit=0,
            projector=project_replay_details_level,
        )
        return cp_ok(page)

    if clean_cmd in PQC_SINGULAR_SPECS:
        plural_cmd, col_key, label = PQC_SINGULAR_SPECS[clean_cmd]
        lookup = str(req.get("uid") or req.get("name") or "").strip()
        details_lvl = str(req.get("details-level") or "full")
        scopes = (dom_files, global_files) if dom_name != "Global" and global_files else (dom_files,)
        for scope in scopes:
            bucket = scope.get(plural_cmd)
            raw_items = bucket.get(col_key, []) if isinstance(bucket, Mapping) else []
            if not isinstance(raw_items, list):
                continue
            for item in raw_items:
                if isinstance(item, Mapping) and (item.get("uid") == lookup or item.get("name") == lookup):
                    return cp_ok(project_replay_details_level(item, details_lvl))
        return cp_error(
            "generic_err_object_not_found",
            f"{label} [{lookup}] not found in {dom_name}",
            status_code=404,
        )

    return None


def iter_vpn_community_refs(
    scope_files: Mapping[str, Any],
    ref_to_uid: Mapping[str, str],
) -> Iterator[tuple[Mapping[str, Any], set[str]]]:
    """Yield `(community_dict, referenced_uids)` across meshed, star, and remote-access VPN communities."""
    for cmd in VPN_COMMUNITY_SHOW_CMDS:
        bucket = scope_files.get(cmd)
        items = bucket.get("objects", []) if isinstance(bucket, Mapping) else []
        if not isinstance(items, list):
            continue
        for comm in items:
            if not isinstance(comm, Mapping):
                continue
            refs: set[str] = set()
            for list_field in ("gateways", "center-gateways", "satellite-gateways", "user-groups"):
                refs.update(extract_resolved_ref_uids(comm.get(list_field), ref_to_uid))
            phase_containers: list[Mapping[str, Any]] = [comm]
            enc = comm.get("encryption")
            if isinstance(enc, Mapping):
                phase_containers.append(enc)
            for container in phase_containers:
                for phase_key in ("ike-phase-1", "ike-phase-2"):
                    phase = container.get(phase_key)
                    if isinstance(phase, Mapping) and phase.get("use-multiple-key-exchanges") is True:
                        refs.update(extract_resolved_ref_uids(phase.get("multiple-key-exchanges"), ref_to_uid))
            if refs:
                yield comm, refs


__all__ = [
    "PQC_PLURAL_SPECS",
    "PQC_SINGULAR_SPECS",
    "VPN_COMMUNITY_SHOW_CMDS",
    "filter_https_rulebase_payload",
    "handle_pqc_and_policy_read",
    "iter_vpn_community_refs",
    "matches_pqc_filter",
]
