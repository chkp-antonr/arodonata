"""Offline JSON Schema validator and template normalizer (`src/arodonata/cpcrud/validator.py`).

Validates YAML or JSON declarative templates against `checkpoint_ops_schema.json`
(or an explicit `schema_path` override) using `jsonschema.Draft7Validator` without
making any network or database calls.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from arodonata.core.errors import ConfigurationError, ValidationError
from arodonata.cpcrud._state_reader_constants import (
    extract_host_ips,
    extract_network_subnets,
    extract_range_bounds,
)
from arodonata.cpcrud._validation import extract_strict_int
from arodonata.cpcrud.rule_identity import extract_raw_verb, rule_spec_has_delta_mapping

_DEFAULT_SCHEMA_PATH = Path(__file__).with_name("checkpoint_ops_schema.json")
_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def load_cpcrud_schema(schema_path: str | Path | None = None) -> dict[str, Any]:
    """Load and cache the CPCRUD Draft-07 JSON Schema from disk."""
    target = Path(schema_path) if schema_path is not None else _DEFAULT_SCHEMA_PATH
    cache_key = str(target.resolve())
    if cache_key in _SCHEMA_CACHE:
        return _SCHEMA_CACHE[cache_key]

    if not target.is_file():
        raise ConfigurationError(f"CPCRUD JSON Schema file not found at {str(target)!r}.")

    try:
        raw_text = target.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except Exception as exc:
        raise ConfigurationError(f"Failed to parse CPCRUD JSON Schema at {str(target)!r}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ConfigurationError(f"CPCRUD JSON Schema at {str(target)!r} must be a JSON object.")

    _SCHEMA_CACHE[cache_key] = parsed
    return parsed


def parse_template_input(template: dict[str, Any] | str) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse a dictionary or YAML/JSON string into a template dict, returning `(parsed, errors)`."""
    if isinstance(template, dict):
        return dict(template), []
    if isinstance(template, str):
        stripped = template.strip()
        if not stripped:
            return None, ["Template string is empty."]
        try:
            loaded = yaml.safe_load(stripped)
        except Exception as exc:
            return None, [f"Failed to parse YAML/JSON template: {exc}"]
        if not isinstance(loaded, dict):
            return None, [f"Template root must be a mapping/object, got {type(loaded).__name__}."]
        return dict(loaded), []
    return None, [f"Template must be a dict or YAML/JSON string, got {type(template).__name__}."]


def _format_error_path(error: jsonschema.ValidationError) -> str:
    if not error.absolute_path:
        return "<root>"
    parts: list[str] = []
    for elem in error.absolute_path:
        if isinstance(elem, int):
            parts.append(f"[{elem}]")
        else:
            if parts:
                parts.append(f".{elem}")
            else:
                parts.append(str(elem))
    return "".join(parts)


def validate_template(
    template: dict[str, Any] | str,
    *,
    schema_path: str | Path | None = None,
) -> list[str]:
    """Validate `template` against `checkpoint_ops_schema.json` using `jsonschema.Draft7Validator`.

    Returns:
        Empty list `[]` when valid, or a non-empty list of human-readable validation error strings.
        Performs zero network or database calls.
    """
    parsed, parse_errors = parse_template_input(template)
    if parse_errors or parsed is None:
        return parse_errors

    schema = load_cpcrud_schema(schema_path)
    validator = jsonschema.Draft7Validator(schema)

    errors = sorted(
        validator.iter_errors(parsed),
        key=lambda e: ([str(p) for p in e.absolute_path], e.message),
    )

    formatted: list[str] = []
    for err in errors:
        path_str = _format_error_path(err)
        formatted.append(f"{path_str}: {err.message}")

    formatted.extend(_validate_semantic_rules(parsed))
    return formatted


def _resolve_rule_semantic_verb(item: dict[str, Any]) -> str:
    return extract_raw_verb(item, is_rule=True)


_ROOT_ITEM_BUCKETS: tuple[str, ...] = ("objects", "services", "groups", "rules", "operations")
_RULE_SEMANTIC_TYPES: tuple[str, ...] = (
    "access-rule",
    "nat-rule",
    "https-rule",
    "threat-rule",
    "access",
    "nat",
    "https",
    "threat",
)


def validate_bucket_exclusivity(parsed: Mapping[str, Any]) -> list[str]:
    """Validate mutual exclusivity across `'targets'`/`'domains'`, root buckets, and `'operations'`."""
    errors: list[str] = []
    has_targets = parsed.get("targets") is not None if "targets" in parsed else False
    has_domains = parsed.get("domains") is not None if "domains" in parsed else False
    if "targets" in parsed and "domains" in parsed:
        errors.append("<root>: template cannot specify both 'targets' and 'domains'.")
    has_root_buckets = any(b in parsed and parsed.get(b) is not None for b in _ROOT_ITEM_BUCKETS)
    if (has_targets or has_domains) and has_root_buckets:
        errors.append("<root>: template cannot combine 'targets'/'domains' with root item buckets.")
    if (
        "operations" in parsed
        and parsed.get("operations") is not None
        and any(b in parsed and parsed.get(b) is not None for b in ("objects", "services", "groups", "rules"))
    ):
        errors.append(
            "<root>: template cannot combine 'operations' with typed buckets ('objects', 'services', 'groups', 'rules')."
        )
    for target_key in ("targets", "domains"):
        targets = parsed.get(target_key)
        if isinstance(targets, list):
            for t_idx, target in enumerate(targets):
                if (
                    isinstance(target, Mapping)
                    and "operations" in target
                    and target.get("operations") is not None
                    and any(
                        b in target and target.get(b) is not None for b in ("objects", "services", "groups", "rules")
                    )
                ):
                    errors.append(f"{target_key}[{t_idx}]: target cannot combine 'operations' with typed buckets.")
    return errors


def _infer_operation_type(item: Mapping[str, Any], path_prefix: str) -> str:
    """Infer canonical semantic entity type for validator checks from explicit `type` or enclosing bucket."""
    item_type = str(item.get("type") or "").strip().lower()
    if item_type:
        return item_type
    if "rules" in path_prefix or "layer" in item or "package" in item or "rulebase_type" in item:
        return str(item.get("rulebase_type") or "access-rule").strip().lower()
    if "groups" in path_prefix:
        return "group"
    if "objects" in path_prefix:
        return "host"
    if "services" in path_prefix:
        return "service-tcp"
    return ""


def _validate_network_prefix(item: Mapping[str, Any], path_prefix: str, idx: int) -> list[str]:
    gen_mask = item.get("mask_length") if "mask_length" in item else item.get("mask-length")
    if not (isinstance(gen_mask, int) and not isinstance(gen_mask, bool) and gen_mask > 32):
        return []
    has_v6_sub = bool(str(item.get("subnet6") or "").strip())
    raw_gen_sub = str(item.get("subnet") or "").strip()
    is_v4_only = bool(str(item.get("subnet4") or "").strip()) and not has_v6_sub
    if raw_gen_sub and not has_v6_sub:
        try:
            if ipaddress.ip_address(raw_gen_sub).version == 4:
                is_v4_only = True
        except ValueError:
            pass
    if is_v4_only:
        return [f"{path_prefix}[{idx}]: IPv4 network prefix length {gen_mask} exceeds 32."]
    return []


def _validate_app_site_add(item: Mapping[str, Any], path_prefix: str, idx: int, verb: str) -> list[str]:
    if verb != "add":
        return []
    raw_urls = item.get("url-list") if "url-list" in item else item.get("url_list")
    if isinstance(raw_urls, list):
        has_urls = any(str(u).strip() for u in raw_urls)
    elif isinstance(raw_urls, dict):
        raw_add = raw_urls.get("add")
        has_urls = isinstance(raw_add, list) and any(str(u).strip() for u in raw_add)
    else:
        has_urls = False
    raw_sig = item.get("application-signature") or item.get("application_signature")
    if not has_urls and not bool(str(raw_sig or "").strip()):
        return [
            f"{path_prefix}[{idx}]: 'application-site' with action {verb!r} requires "
            "'url-list' (or 'url_list') or 'application-signature' (or 'application_signature')."
        ]
    return []


def _validate_incremental_add_guards(
    item: Mapping[str, Any],
    item_type: str,
    verb: str,
    path_prefix: str,
    idx: int,
) -> list[str]:
    if verb != "add":
        return []
    if item_type in _RULE_SEMANTIC_TYPES and rule_spec_has_delta_mapping(item):
        return [
            f"{path_prefix}[{idx}]: {item_type!r} with action 'add' cannot use incremental "
            "{'add', 'remove'} cell deltas; use operation 'set' / 'update' (or 'present' for existing rules)."
        ]
    if item_type in ("group", "service-group"):
        raw_members = item.get("members")
        if isinstance(raw_members, dict) and "remove" in raw_members:
            return [f"{path_prefix}[{idx}]: {item_type!r} with action 'add' cannot specify 'remove' in 'members'."]
    if item_type == "application-site":
        raw_urls = item.get("url-list") if "url-list" in item else item.get("url_list")
        if isinstance(raw_urls, dict) and "remove" in raw_urls:
            return [f"{path_prefix}[{idx}]: {item_type!r} with action 'add' cannot specify 'remove' in 'url-list'."]
    return []


_AUTO_NAMABLE_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "host",
        "network",
        "address-range",
        "service-tcp",
        "service-udp",
        "service-icmp",
        "service-icmp6",
    }
)

_NON_RULE_ENTITY_TYPES: frozenset[str] = _AUTO_NAMABLE_ENTITY_TYPES | frozenset(
    {
        "dns-domain",
        "group",
        "application-site",
        "service-other",
        "service-group",
    }
)

_UNNAMED_ALLOWED_VERBS: frozenset[str] = frozenset({"present", "add"})


def _has_canonical_auto_name_value(item: Mapping[str, Any], item_type: str) -> bool:
    """Return `True` when `item` carries non-blank canonical value fields needed to derive an auto-name."""
    if item_type == "host":
        ip4, ip6 = extract_host_ips(item)
        return ip4 is not None or ip6 is not None
    if item_type == "network":
        try:
            sub4, mask4, sub6, mask6 = extract_network_subnets(item, strict_mask=True)
        except ValidationError:
            return False
        return (sub4 is not None and mask4 is not None) or (sub6 is not None and mask6 is not None)
    if item_type == "address-range":
        f4, l4, f6, l6 = extract_range_bounds(item)
        return (f4 is not None and l4 is not None) or (f6 is not None and l6 is not None)
    if item_type in ("service-tcp", "service-udp"):
        raw_port = item.get("port")
        if raw_port is None or isinstance(raw_port, bool):
            return False
        return bool(str(raw_port).strip())
    if item_type in ("service-icmp", "service-icmp6"):
        try:
            icmp_t = extract_strict_int(item, "icmp-type", "icmp_type", min_value=0, max_value=255)
        except ValidationError:
            return False
        return icmp_t is not None
    return False


def _validate_unnamed_entity_identity(
    item: Mapping[str, Any],
    item_type: str,
    verb: str,
    path_prefix: str,
    idx: int,
) -> list[str]:
    """Enforce fail-closed allowlist rules for entity operations omitting both `name` and `uid`."""
    if item_type not in _NON_RULE_ENTITY_TYPES:
        return []
    has_name = isinstance(item.get("name"), str) and bool(item["name"].strip())
    has_uid = isinstance(item.get("uid"), str) and bool(item["uid"].strip())
    if has_name or has_uid:
        return []
    if verb not in _UNNAMED_ALLOWED_VERBS:
        return [
            f"{path_prefix}[{idx}]: unnamed {item_type!r} operation with action {verb!r} is not allowed; "
            "provide 'name' or 'uid' (omitting identity is only permitted for 'present'/'add' on auto-namable types)."
        ]
    if item_type not in _AUTO_NAMABLE_ENTITY_TYPES:
        return [f"{path_prefix}[{idx}]: {item_type!r} requires 'name' or 'uid' (auto-naming is not supported)."]
    if not _has_canonical_auto_name_value(item, item_type):
        return [
            f"{path_prefix}[{idx}]: unnamed {item_type!r} operation requires valid non-blank canonical value fields "
            "for auto-naming."
        ]
    return []


def _validate_semantic_rules(parsed: dict[str, Any]) -> list[str]:
    """Perform semantic validation on normalized operations (e.g. `application-site` required fields and deltas)."""
    errors: list[str] = validate_bucket_exclusivity(parsed)
    seen_ids: set[str] = set()

    def _check_bucket(items: Any, path_prefix: str) -> None:
        if not isinstance(items, list):
            return
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            if "id" in item and item["id"] is not None:
                raw_id = item["id"]
                if not isinstance(raw_id, str) or not raw_id.strip():
                    errors.append(f"{path_prefix}[{idx}]: 'id' must be a non-empty string.")
                else:
                    clean_id = raw_id.strip()
                    if clean_id in seen_ids:
                        errors.append(f"{path_prefix}[{idx}]: duplicate operation id {clean_id!r}.")
                    else:
                        seen_ids.add(clean_id)
            item_type = _infer_operation_type(item, path_prefix)
            verb = _resolve_rule_semantic_verb(item)
            errors.extend(_validate_unnamed_entity_identity(item, item_type, verb, path_prefix, idx))
            if item_type == "network":
                errors.extend(_validate_network_prefix(item, path_prefix, idx))
            if item_type == "application-site":
                errors.extend(_validate_app_site_add(item, path_prefix, idx, verb))
            errors.extend(_validate_incremental_add_guards(item, item_type, verb, path_prefix, idx))

    for bucket in _ROOT_ITEM_BUCKETS:
        _check_bucket(parsed.get(bucket), bucket)

    for target_key in ("targets", "domains"):
        targets = parsed.get(target_key)
        if isinstance(targets, list):
            for t_idx, target in enumerate(targets):
                if isinstance(target, dict):
                    for bucket in _ROOT_ITEM_BUCKETS:
                        _check_bucket(target.get(bucket), f"{target_key}[{t_idx}].{bucket}")

    return errors


__all__ = [
    "load_cpcrud_schema",
    "parse_template_input",
    "validate_bucket_exclusivity",
    "validate_template",
]
