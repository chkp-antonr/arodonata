"""Private rulebase metadata parsing and normalization helpers (`arodonata.rulebase._helpers`)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from arodonata.core.models.rulebase import RulebaseType

_TRUTHY_FLAG_STRINGS: frozenset[str] = frozenset({"true", "1", "yes", "on", "enabled"})
_FALSY_FLAG_STRINGS: frozenset[str] = frozenset({"", "false", "0", "no", "off", "disabled", "none"})


def _parse_bool_flag(val: Any) -> bool | None:
    """Parse strict boolean or boolean-like string (`"true"`/`"false"`); return `None` when unrecognized."""
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in _TRUTHY_FLAG_STRINGS:
            return True
        if low in _FALSY_FLAG_STRINGS:
            return False
    return None


def _extract_ordered_layers_from_package(pkg: Mapping[str, Any], key: str) -> list[dict[str, Any]]:
    """Extract ordered layer dicts from a `show-packages` item under `key` (e.g. `access-layers`)."""
    val = pkg.get(key)
    if isinstance(val, list):
        return [item for item in val if isinstance(item, dict)]
    if isinstance(val, dict):
        for sub_key in ("layers", "objects", "value"):
            sub = val.get(sub_key)
            if isinstance(sub, list):
                return [item for item in sub if isinstance(item, dict)]
    return []


def _has_nat_policy_value(val: Any) -> bool:
    """Interpret a Check Point `nat-policy` field value strictly without truthy-string traps."""
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return _parse_bool_flag(val) is True
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, Mapping):
        for flag_key in ("enabled", "is-enabled", "is_enabled"):
            if flag_key in val:
                return _has_nat_policy_value(val[flag_key])
        return bool(val)
    return bool(val)


def _has_nat_policy(pkg: Mapping[str, Any]) -> bool:
    """Return `True` if a package dict indicates an enabled/present NAT policy."""
    if "nat-policy" in pkg:
        return _has_nat_policy_value(pkg["nat-policy"])
    if "nat_policy" in pkg:
        return _has_nat_policy_value(pkg["nat_policy"])
    return False


def _parse_layer_position(raw_pos: Any, default: int) -> int:
    """Parse a positive 1-based layer position without accepting `bool` or raising `ValueError`."""
    if raw_pos is None or isinstance(raw_pos, bool):
        return default
    if isinstance(raw_pos, int):
        return raw_pos if raw_pos > 0 else default
    if isinstance(raw_pos, str):
        clean = raw_pos.strip()
        if clean.isdigit():
            parsed = int(clean)
            return parsed if parsed > 0 else default
    return default


def _is_global_layer(raw_layer: Mapping[str, Any], domain_name: str) -> bool:
    """Determine whether a layer dict belongs to the `Global` domain."""
    if domain_name.strip().lower() == "global":
        return True
    for flag_key in ("is-global", "is_global"):
        parsed = _parse_bool_flag(raw_layer.get(flag_key))
        if parsed is not None:
            return parsed
    dom_meta = raw_layer.get("domain")
    if isinstance(dom_meta, Mapping):
        d_type = str(dom_meta.get("domain-type") or dom_meta.get("type") or "").strip().lower()
        d_name = str(dom_meta.get("name") or "").strip()
        if d_type or d_name:
            return "global" in d_type or d_name.lower() == "global"
    elif isinstance(dom_meta, str) and dom_meta.strip():
        d_str = dom_meta.strip().lower()
        return d_str == "global" or "global domain" in d_str
    return str(raw_layer.get("name") or "").strip().lower().startswith("global")


def _find_layer_dict_in_package_raw(
    pkg_raw: Mapping[str, Any],
    rulebase_type: RulebaseType,
    layer_uid: str,
    layer_name: str,
) -> dict[str, Any]:
    """Extract the layer metadata dict embedded inside `pkg_raw[<type>-layers]` when available."""
    field_map: dict[RulebaseType, str] = {
        "access": "access-layers",
        "https": "https-layers",
        "threat": "threat-layers",
        "nat": "nat-policy",
    }
    items = _extract_ordered_layers_from_package(pkg_raw, field_map.get(rulebase_type, ""))
    if layer_uid:
        for item in items:
            if str(item.get("uid") or "") == layer_uid:
                return dict(item)
    if layer_name:
        for item in items:
            i_uid = str(item.get("uid") or "")
            if (not layer_uid or not i_uid) and str(item.get("name") or "") == layer_name:
                return dict(item)
    return {"uid": layer_uid, "name": layer_name}


def failed_domain_key(mgmt_name: str, domain_name: str) -> str:
    """Return canonical `RefreshOutcome.failed_domains` key for `(mgmt_name, domain_name)`."""
    return f"{mgmt_name}:{domain_name}"


__all__ = [
    "_extract_ordered_layers_from_package",
    "_find_layer_dict_in_package_raw",
    "_has_nat_policy",
    "_is_global_layer",
    "_parse_layer_position",
    "failed_domain_key",
]
