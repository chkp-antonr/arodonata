"""Local cache-backed rulebase filtering and formatting (`rulebase/filter.py`).

Evaluates search/filter expressions locally against a numbered rulebase (`PackageRulebase`
or `NumberedLayerRulebase`) and cached `CPObject` / `CPService` dictionaries without
Check Point Management API round-trips, formatting output as `"markdown"`,
`"model_friendly"`, `"raw"`, or `"cpcrud"`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, assert_never

from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    ThreatRuleEntry,
)
from arodonata.core.models.sentinels import (
    ANY_UID,
    normalize_any_sentinel,
    normalize_nat_original_sentinel,
)
from arodonata.core.models.services import CPService
from arodonata.core.primitives import (
    IPInterval,
    canonicalize_ipv6,
    escape_markdown_cell,
    escape_markdown_code,
    object_ip_bounds,
)
from arodonata.rulebase.models import (
    FilteredRulebaseResult,
    NumberedLayerRulebase,
    NumberedRule,
    NumberedSection,
    PackageRulebase,
    RuleFormat,
)

_ICMP_FILTER_TOKEN_RE = re.compile(r"^(icmp6|icmpv6|icmp)(?:/(\d+))?$")


@dataclass(frozen=True, slots=True)
class IpAddressQuery:
    """Exact IPv4 or IPv6 host address filter query."""

    address: ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True, slots=True)
class IpCidrQuery:
    """IPv4 or IPv6 CIDR network filter query."""

    network: ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class IpRangeQuery:
    """Normalized same-family IPv4 or IPv6 inclusive integer range `[lo, hi]`."""

    ip_version: Literal[4, 6]
    lo: int
    hi: int


IpFilterQuery = IpAddressQuery | IpCidrQuery | IpRangeQuery


def _unwrap_ipv6_brackets(token: str) -> str | None:
    """Unwrap `[ipv6]`, `[ipv6]/prefix`, or `[ipv6/prefix]`, rejecting zone IDs."""
    if "%" in token:
        return None
    if not token.startswith("["):
        return token
    if token.endswith("]"):
        inner = token[1:-1].strip()
        return inner if ":" in inner else None
    if "]/" in token:
        addr_part, prefix_part = token[1:].split("]/", 1)
        addr_clean = addr_part.strip()
        prefix_clean = prefix_part.strip()
        if ":" in addr_clean and prefix_clean:
            return f"{addr_clean}/{prefix_clean}"
        return None
    return None


def _parse_ip_query(query_term: str) -> IpFilterQuery | None:
    """Pre-parse an IPv4/IPv6 address, CIDR (including bracketed IPv6), or `first-last` range."""
    clean = query_term.strip()
    if not clean or "%" in clean:
        return None

    if "-" in clean and "/" not in clean:
        left_raw, right_raw = clean.split("-", 1)
        left = _unwrap_ipv6_brackets(left_raw.strip())
        right = _unwrap_ipv6_brackets(right_raw.strip())
        if left is None or right is None:
            return None
        try:
            ip1 = ipaddress.ip_address(left)
            ip2 = ipaddress.ip_address(right)
        except ValueError:
            return None
        if ip1.version != ip2.version:
            return None
        lo = min(int(ip1), int(ip2))
        hi = max(int(ip1), int(ip2))
        ver: Literal[4, 6] = 6 if ip1.version == 6 else 4
        return IpRangeQuery(ip_version=ver, lo=lo, hi=hi)

    unwrapped = _unwrap_ipv6_brackets(clean)
    if unwrapped is None:
        return None
    try:
        if "/" in unwrapped:
            return IpCidrQuery(network=ipaddress.ip_network(unwrapped, strict=False))
        return IpAddressQuery(address=ipaddress.ip_address(unwrapped))
    except ValueError:
        return None


def _interval_matches_ip_query(iv: IPInterval, query: IpFilterQuery) -> bool:
    """Return `True` if `iv` overlaps `query` strictly within the same address family."""
    match query:
        case IpAddressQuery(address=addr):
            return iv.ip_version == addr.version and iv.lo <= int(addr) <= iv.hi
        case IpCidrQuery(network=net):
            q_first = int(net.network_address)
            q_last = int(net.broadcast_address)
            return iv.ip_version == net.version and iv.lo <= q_last and q_first <= iv.hi
        case IpRangeQuery(ip_version=ver, lo=lo, hi=hi):
            return iv.ip_version == ver and iv.lo <= hi and lo <= iv.hi
        case _ as unreachable:
            assert_never(unreachable)


def _cell_matches_ip_query(cell: str, query: IpFilterQuery) -> bool:
    """Return `True` if a literal IP/CIDR/range token in a rule cell overlaps `query`."""
    cell_q = _parse_ip_query(cell)
    if cell_q is None:
        return False
    match cell_q:
        case IpAddressQuery(address=addr):
            ver: Literal[4, 6] = 6 if addr.version == 6 else 4
            iv = IPInterval(ip_version=ver, lo=int(addr), hi=int(addr), prefix_len=128 if ver == 6 else 32)
        case IpCidrQuery(network=net):
            ver = 6 if net.version == 6 else 4
            iv = IPInterval(
                ip_version=ver,
                lo=int(net.network_address),
                hi=int(net.broadcast_address),
                prefix_len=net.prefixlen,
            )
        case IpRangeQuery(ip_version=ver, lo=lo, hi=hi):
            iv = IPInterval(ip_version=ver, lo=lo, hi=hi, prefix_len=0)
        case _ as unreachable:
            assert_never(unreachable)
    return _interval_matches_ip_query(iv, query)


def _object_matches_ip_or_subnet(
    obj: CPObject,
    query_term: str,
    *,
    parsed_query: IpFilterQuery | None = None,
) -> bool:
    """Return `True` if `obj` matches an IPv4/IPv6 address, CIDR, or range query within the same address family."""
    eff_query = parsed_query if parsed_query is not None else _parse_ip_query(query_term)
    if eff_query is None:
        return False
    return any(_interval_matches_ip_query(iv, eff_query) for iv in object_ip_bounds(obj))


def _port_matches_str(port_str: str, candidate: str) -> bool:
    """Return `True` if `candidate` matches an exact port string or numeric port range."""
    if candidate == port_str:
        return True
    if "-" in port_str and candidate.isdigit():
        parts = port_str.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            q_port = int(candidate)
            return int(parts[0]) <= q_port <= int(parts[1])
    return False


def _service_matches_term(svc: CPService, term_lower: str) -> bool:
    """Return `True` if `svc` matches a service name, UID, type, port, protocol, or ICMP/ICMPv6 token."""
    icmp_m = _ICMP_FILTER_TOKEN_RE.fullmatch(term_lower)
    if icmp_m is not None:
        proto_tok, type_tok = icmp_m.group(1), icmp_m.group(2)
        expected_type = "service-icmp" if proto_tok == "icmp" else "service-icmp6"
        if svc.type != expected_type:
            return False
        if type_tok is not None:
            return svc.icmp_type == int(type_tok)
        return True

    if term_lower in svc.name.lower() or term_lower == svc.uid.lower() or term_lower == svc.type.lower():
        return True
    eff_proto = (
        (svc.protocol or ("tcp" if svc.type == "service-tcp" else "udp" if svc.type == "service-udp" else ""))
        .strip()
        .lower()
    )
    if eff_proto and term_lower == eff_proto:
        return True
    if svc.port:
        port_str = svc.port.strip().lower()
        if "/" in term_lower:
            proto_part, port_part = term_lower.split("/", 1)
            return bool(eff_proto and proto_part == eff_proto and _port_matches_str(port_str, port_part))
        if _port_matches_str(port_str, term_lower):
            return True
    return False


def _build_reverse_parents(
    items: Sequence[CPObject] | Sequence[CPService],
) -> tuple[dict[str, Any], dict[str, set[str]]]:
    """Build `by_uid` and member->parent-group-UID adjacency maps once for a sequence of objects or services."""
    by_uid: dict[str, Any] = {item.uid: item for item in items}
    by_name: dict[str, Any] = {item.name.lower(): item for item in items}
    reverse_parents: dict[str, set[str]] = {}
    for item in items:
        if item.members:
            for member in item.members:
                reverse_parents.setdefault(member, set()).add(item.uid)
                m_obj = by_name.get(member.lower())
                if m_obj is not None:
                    reverse_parents.setdefault(m_obj.uid, set()).add(item.uid)
    return by_uid, reverse_parents


def _expand_parent_identifiers(
    direct_uids: set[str],
    by_uid: Mapping[str, Any],
    reverse_parents: Mapping[str, set[str]],
    matched_identifiers: set[str],
) -> set[str]:
    """Expand direct matching UIDs to all transitive ancestor group names/UIDs (cycle-safe)."""
    if not direct_uids:
        return matched_identifiers
    frontier = set(direct_uids)
    visited = set(direct_uids)
    while frontier:
        next_frontier: set[str] = set()
        for u in frontier:
            for p_uid in reverse_parents.get(u, ()):
                if p_uid not in visited:
                    visited.add(p_uid)
                    next_frontier.add(p_uid)
                    p_obj = by_uid.get(p_uid)
                    if p_obj is not None:
                        matched_identifiers.add(p_obj.name.lower())
                        matched_identifiers.add(p_obj.uid.lower())
        if not next_frontier:
            break
        frontier = next_frontier
    return matched_identifiers


def _build_matching_object_identifiers(
    term: str,
    objects: Sequence[CPObject],
    *,
    by_uid: Mapping[str, CPObject] | None = None,
    reverse_parents: Mapping[str, set[str]] | None = None,
) -> set[str]:
    """Resolve all object names and UIDs (including parent groups) matching `term`."""
    term_clean = term.strip()
    term_lower = term_clean.lower()
    if not term_lower:
        return set()

    parsed_query = _parse_ip_query(term_clean)
    direct_uids: set[str] = set()
    matched_identifiers: set[str] = set()

    for obj in objects:
        if parsed_query is not None:
            is_match = term_lower == obj.uid.lower() or _object_matches_ip_or_subnet(
                obj, term_clean, parsed_query=parsed_query
            )
        else:
            v6_candidates = (
                obj.ipv6_address or "",
                canonicalize_ipv6(obj.ipv6_address) or "",
                obj.subnet6 or "",
                canonicalize_ipv6(obj.subnet6) or "",
                obj.ipv6_address_first or "",
                obj.ipv6_address_last or "",
            )
            is_match = (
                term_lower in obj.name.lower()
                or term_lower == obj.uid.lower()
                or (obj.ipv4_address is not None and term_lower in obj.ipv4_address.lower())
                or (obj.subnet4 is not None and term_lower in obj.subnet4.lower())
                or (obj.fqdn is not None and term_lower in obj.fqdn.lower())
                or any(c and term_lower in c.lower() for c in v6_candidates)
            )
        if is_match:
            direct_uids.add(obj.uid)
            matched_identifiers.add(obj.name.lower())
            matched_identifiers.add(obj.uid.lower())

    if not direct_uids:
        return matched_identifiers

    if by_uid is None or reverse_parents is None:
        by_uid, reverse_parents = _build_reverse_parents(objects)
    return _expand_parent_identifiers(direct_uids, by_uid, reverse_parents, matched_identifiers)


def _build_matching_service_identifiers(
    term: str,
    services: Sequence[CPService],
    *,
    by_uid: Mapping[str, CPService] | None = None,
    reverse_parents: Mapping[str, set[str]] | None = None,
) -> set[str]:
    """Resolve all service names and UIDs (including service-groups) matching `term`."""
    term_lower = term.strip().lower()
    if not term_lower:
        return set()

    direct_uids: set[str] = set()
    matched_identifiers: set[str] = set()

    for svc in services:
        if _service_matches_term(svc, term_lower):
            direct_uids.add(svc.uid)
            matched_identifiers.add(svc.name.lower())
            matched_identifiers.add(svc.uid.lower())

    if not direct_uids:
        return matched_identifiers

    if by_uid is None or reverse_parents is None:
        by_uid, reverse_parents = _build_reverse_parents(services)
    return _expand_parent_identifiers(direct_uids, by_uid, reverse_parents, matched_identifiers)


@dataclass(frozen=True, slots=True)
class _RulebaseFilterIndex:
    """Precomputed group-membership graphs and per-token matching identifier sets for `filter_numbered_rulebase`."""

    obj_matches_by_term: dict[str, set[str]] = field(default_factory=dict)
    svc_matches_by_term: dict[str, set[str]] = field(default_factory=dict)


def _build_rulebase_filter_index(
    tokens: Sequence[tuple[str | None, str]],
    objects: Sequence[CPObject],
    services: Sequence[CPService],
) -> _RulebaseFilterIndex:
    """Build object/service reverse-parent graphs once and precompute per-token match sets."""
    if not tokens:
        return _RulebaseFilterIndex()

    obj_tokens = [val for qual, val in tokens if qual in ("src", "source", "dst", "destination", None)]
    svc_tokens = [val for qual, val in tokens if qual in ("svc", "service", None)]

    obj_matches: dict[str, set[str]] = {}
    if obj_tokens and objects:
        obj_by_uid, obj_rev = _build_reverse_parents(objects)
        for val in obj_tokens:
            key = val.strip().lower()
            if key not in obj_matches:
                obj_matches[key] = _build_matching_object_identifiers(
                    val,
                    objects,
                    by_uid=obj_by_uid,
                    reverse_parents=obj_rev,
                )

    svc_matches: dict[str, set[str]] = {}
    if svc_tokens and services:
        svc_by_uid, svc_rev = _build_reverse_parents(services)
        for val in svc_tokens:
            key = val.strip().lower()
            if key not in svc_matches:
                svc_matches[key] = _build_matching_service_identifiers(
                    val,
                    services,
                    by_uid=svc_by_uid,
                    reverse_parents=svc_rev,
                )

    return _RulebaseFilterIndex(obj_matches_by_term=obj_matches, svc_matches_by_term=svc_matches)


def _parse_filter_tokens(filter_text: str) -> list[tuple[str | None, str]]:
    """Split a filter string into `(field_qualifier, value)` tokens."""
    clean = filter_text.strip()
    if not clean:
        return []
    try:
        parts = shlex.split(clean)
    except ValueError:
        parts = clean.split()

    tokens: list[tuple[str | None, str]] = []
    for part in parts:
        if ":" in part and not part.startswith(":"):
            prefix, val = part.split(":", 1)
            qual = prefix.strip().lower()
            if qual in {
                "name",
                "src",
                "source",
                "dst",
                "destination",
                "svc",
                "service",
                "action",
                "enabled",
                "comment",
                "comments",
                "track",
                "install",
                "install-on",
                "uid",
                "rule",
                "number",
            }:
                tokens.append((qual, val.strip()))
                continue
        tokens.append((None, part.strip()))
    return [t for t in tokens if t[1]]


def _rule_ref_values(rule: NumberedRule, field: str) -> list[str]:
    """Return lowercase string tokens for a rule field (`source`, `destination`, `service`, including raw UIDs)."""
    values: list[str] = []
    if field == "source":
        values.extend(s.lower() for s in rule.source)
        if rule.original_source:
            values.append(rule.original_source.lower())
        if rule.translated_source:
            values.append(rule.translated_source.lower())
    elif field == "destination":
        values.extend(d.lower() for d in rule.destination)
        if rule.original_destination:
            values.append(rule.original_destination.lower())
        if rule.translated_destination:
            values.append(rule.translated_destination.lower())
    elif field == "service":
        values.extend(s.lower() for s in rule.service)
        if rule.original_service:
            values.append(rule.original_service.lower())
        if rule.translated_service:
            values.append(rule.translated_service.lower())

    raw_keys = [field]
    if field in ("source", "destination", "service"):
        raw_keys.extend((f"original-{field}", f"translated-{field}"))
    for raw_key in raw_keys:
        raw_val = rule.raw_data.get(raw_key)
        raw_items = raw_val if isinstance(raw_val, list) else ([raw_val] if raw_val is not None else ())
        for item in raw_items:
            if isinstance(item, str):
                values.append(item.lower())
            elif isinstance(item, dict):
                if isinstance(item.get("uid"), str):
                    values.append(item["uid"].lower())
                if isinstance(item.get("name"), str):
                    values.append(item["name"].lower())

    any_uid_low = ANY_UID.lower()
    is_implicit_any = False
    if field in ("source", "destination", "service"):
        if rule.rulebase_type == "nat":
            orig_val = getattr(rule, f"original_{field}", None)
            raw_orig = rule.raw_data.get(f"original-{field}")
            if (orig_val is None or not str(orig_val).strip()) and not raw_orig:
                is_implicit_any = True
        else:
            cell_items = getattr(rule, field, ())
            raw_cell = rule.raw_data.get(field)
            if not cell_items and not raw_cell:
                is_implicit_any = True

    if is_implicit_any or "any" in values or any_uid_low in values:
        if "any" not in values:
            values.append("any")
        if any_uid_low not in values:
            values.append(any_uid_low)
    return values


def rule_matches_filter(
    rule: NumberedRule,
    tokens: Sequence[tuple[str | None, str]],
    *,
    objects: Sequence[CPObject] = (),
    services: Sequence[CPService] = (),
    _precomputed: _RulebaseFilterIndex | None = None,
) -> bool:
    """Return `True` if `rule` satisfies all `(qualifier, value)` filter tokens."""
    if not tokens:
        return True

    def _obj_ids(term: str) -> set[str]:
        if _precomputed is not None:
            return _precomputed.obj_matches_by_term.get(term.strip().lower(), set())
        return _build_matching_object_identifiers(term, objects)

    def _svc_ids(term: str) -> set[str]:
        if _precomputed is not None:
            return _precomputed.svc_matches_by_term.get(term.strip().lower(), set())
        return _build_matching_service_identifiers(term, services)

    for qual, val in tokens:
        v_low = val.lower()
        if qual == "enabled":
            want = v_low in ("true", "1", "yes", "on")
            if rule.enabled != want:
                return False
        elif qual in ("uid",):
            if v_low not in rule.uid.lower():
                return False
        elif qual in ("rule", "number"):
            if rule.rule_number.lower() != v_low:
                return False
        elif qual == "name":
            if v_low not in rule.name.lower():
                return False
        elif qual == "action":
            act = (rule.action or rule.method or "").lower()
            if v_low not in act:
                return False
        elif qual in ("comment", "comments"):
            if v_low not in rule.comments.lower():
                return False
        elif qual == "track":
            if v_low not in (rule.track or "").lower():
                return False
        elif qual in ("install", "install-on"):
            if not any(v_low in inst.lower() for inst in rule.install_on):
                return False
        elif qual in ("src", "source"):
            refs = _rule_ref_values(rule, "source")
            obj_ids = _obj_ids(val)
            parsed_ip = _parse_ip_query(val)
            if parsed_ip is not None:
                if not any(r in obj_ids or _cell_matches_ip_query(r, parsed_ip) for r in refs):
                    return False
            elif not any(v_low in r or r in obj_ids for r in refs):
                return False
        elif qual in ("dst", "destination"):
            refs = _rule_ref_values(rule, "destination")
            obj_ids = _obj_ids(val)
            parsed_ip = _parse_ip_query(val)
            if parsed_ip is not None:
                if not any(r in obj_ids or _cell_matches_ip_query(r, parsed_ip) for r in refs):
                    return False
            elif not any(v_low in r or r in obj_ids for r in refs):
                return False
        elif qual in ("svc", "service"):
            refs = _rule_ref_values(rule, "service")
            svc_ids = _svc_ids(val)
            is_icmp_tok = _ICMP_FILTER_TOKEN_RE.fullmatch(v_low) is not None
            has_svc_catalog = bool(services) or (_precomputed is not None and bool(_precomputed.svc_matches_by_term))
            if is_icmp_tok and has_svc_catalog:
                if not any(r in svc_ids for r in refs):
                    return False
            elif not any(v_low in r or r in svc_ids for r in refs):
                return False
        else:
            # Unqualified token: IP queries match strictly via catalog objects or literal cell IPs (no substring fallback)
            parsed_ip = _parse_ip_query(val)
            if parsed_ip is not None:
                obj_ids = _obj_ids(val)
                src_dst_refs = _rule_ref_values(rule, "source") + _rule_ref_values(rule, "destination")
                if not any(r in obj_ids or _cell_matches_ip_query(r, parsed_ip) for r in src_dst_refs):
                    return False
                continue

            is_icmp_tok = _ICMP_FILTER_TOKEN_RE.fullmatch(v_low) is not None
            has_svc_catalog = bool(services) or (_precomputed is not None and bool(_precomputed.svc_matches_by_term))
            haystack_parts = [
                rule.uid.lower(),
                rule.name.lower(),
                rule.rule_number.lower(),
                rule.comments.lower(),
                (rule.action or "").lower(),
                (rule.method or "").lower(),
                (rule.track or "").lower(),
                (rule.section_name or "").lower(),
                *_rule_ref_values(rule, "source"),
                *_rule_ref_values(rule, "destination"),
                *([] if (is_icmp_tok and has_svc_catalog) else _rule_ref_values(rule, "service")),
                *(inst.lower() for inst in rule.install_on),
            ]
            if any(v_low in part for part in haystack_parts if part):
                continue

            obj_ids = _obj_ids(val)
            svc_ids = _svc_ids(val)
            all_refs = set(
                _rule_ref_values(rule, "source")
                + _rule_ref_values(rule, "destination")
                + _rule_ref_values(rule, "service")
            )
            if not (all_refs & (obj_ids | svc_ids)):
                return False

    return True


def _esc_rule_md(val: Any) -> str:
    """Escape HTML tags, newlines, backslashes, pipes, and Markdown link/code delimiters in rulebase table cells."""
    return escape_markdown_cell(val)


def _esc_rule_code(val: Any) -> str:
    """Neutralize newlines, pipes, and backticks inside inline Markdown code spans."""
    return escape_markdown_code(val)


def format_rules_markdown(
    target_name: str,
    rulebase_type: str,
    rules: Sequence[NumberedRule],
    sections: Sequence[NumberedSection] | None = None,
) -> str:
    """Format numbered rules (and optional sections) into a Markdown table."""
    lines: list[str] = [f"# Rulebase: {_esc_rule_md(target_name)} ({_esc_rule_md(rulebase_type)})", ""]
    if sections:
        lines.append("## Sections")
        lines.append("")
        for sec in sections:
            lines.append(f"- **{_esc_rule_md(sec.name)}** (`{_esc_rule_code(sec.range_label)}`)")
        lines.append("")

    if rulebase_type == "nat":
        lines.append(
            "| # | Name | Enabled | Method | Orig Src | Orig Dst | Orig Svc | Trans Src | Trans Dst | Trans Svc | Comments |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for r in rules:
            en = "yes" if r.enabled else "no"
            lines.append(
                f"| {_esc_rule_md(r.rule_number)} | {_esc_rule_md(r.name)} | {en} | {_esc_rule_md(r.method or '')} | "
                f"{_esc_rule_md(r.original_source or 'Any')} | {_esc_rule_md(r.original_destination or 'Any')} | "
                f"{_esc_rule_md(r.original_service or 'Any')} | {_esc_rule_md(r.translated_source or 'Original')} | "
                f"{_esc_rule_md(r.translated_destination or 'Original')} | "
                f"{_esc_rule_md(r.translated_service or 'Original')} | {_esc_rule_md(r.comments)} |"
            )
    else:
        lines.append("| # | Name | Enabled | Source | Destination | Service | Action | Track | Comments |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for r in rules:
            en = "yes" if r.enabled else "no"
            src = ", ".join(_esc_rule_md(x) for x in r.source) if r.source else "Any"
            dst = ", ".join(_esc_rule_md(x) for x in r.destination) if r.destination else "Any"
            svc = ", ".join(_esc_rule_md(x) for x in r.service) if r.service else "Any"
            if r.source_negate:
                src = f"NOT ({src})"
            if r.destination_negate:
                dst = f"NOT ({dst})"
            if r.service_negate:
                svc = f"NOT ({svc})"
            lines.append(
                f"| {_esc_rule_md(r.rule_number)} | {_esc_rule_md(r.name)} | {en} | {src} | {dst} | {svc} | "
                f"{_esc_rule_md(r.action or '')} | {_esc_rule_md(r.track or '')} | {_esc_rule_md(r.comments)} |"
            )
    return "\n".join(lines)


def format_rules_model_friendly(
    target_name: str,
    rulebase_type: str,
    rules: Sequence[NumberedRule],
) -> str:
    """Format numbered rules into compact, LLM-friendly one-line entries."""
    lines: list[str] = [f"Rulebase {target_name} ({rulebase_type}) — {len(rules)} rule(s):"]
    for r in rules:
        status = "" if r.enabled else " [DISABLED]"
        sec = f" [Section: {r.section_name}]" if r.section_name else ""
        if rulebase_type == "nat":
            lines.append(
                f"#{r.rule_number}{status} {r.name!r} (uid={r.uid}){sec}: "
                f"method={r.method or 'static'} "
                f"orig=({r.original_source or 'Any'} -> {r.original_destination or 'Any'} : {r.original_service or 'Any'}) "
                f"xlate=({r.translated_source or 'Original'} -> {r.translated_destination or 'Original'} : {r.translated_service or 'Original'})"
            )
        else:
            src = ", ".join(r.source) if r.source else "Any"
            dst = ", ".join(r.destination) if r.destination else "Any"
            svc = ", ".join(r.service) if r.service else "Any"
            if r.source_negate:
                src = f"NOT ({src})"
            if r.destination_negate:
                dst = f"NOT ({dst})"
            if r.service_negate:
                svc = f"NOT ({svc})"
            lines.append(
                f"#{r.rule_number}{status} {r.name!r} (uid={r.uid}){sec}: "
                f"{src} -> {dst} [{svc}] => {r.action or r.rule_type}"
            )
    return "\n".join(lines)


def rule_to_cpcrud_operation(
    rule: AccessRuleEntry | NatRuleEntry | HttpsRuleEntry | ThreatRuleEntry | NumberedRule,
    *,
    operation: Literal["add", "set", "delete", "present", "absent"] = "set",
    package: str | None = None,
    layer: str | None = None,
) -> dict[str, Any]:
    """Convert a cached or numbered rule into a schema-valid `cpcrud` `RuleOperation` dict.

    Normalizes Check Point NAT `"Original"` (`NAT_ORIGINAL_OBJECT_UID`) and `"Any"`
    (`NAT_ANY_OBJECT_UID`) sentinel UIDs so the resulting dict passes
    `CPCRUDService.validate()` and `Planner.decide()` without false diffs.
    """
    if getattr(rule, "rule_type", None) == "place-holder":
        raise ValidationError(
            f"Cannot export Global placeholder rule {rule.name or rule.uid!r} as an executable CPCRUD rule operation."
        )

    is_nat = isinstance(rule, NatRuleEntry) or (isinstance(rule, NumberedRule) and rule.rulebase_type == "nat")
    is_https = isinstance(rule, HttpsRuleEntry) or (isinstance(rule, NumberedRule) and rule.rulebase_type == "https")
    is_threat = isinstance(rule, ThreatRuleEntry) or (isinstance(rule, NumberedRule) and rule.rulebase_type == "threat")

    if is_nat:
        rb_type = "nat"
        rule_type = "nat-rule"
    elif is_https:
        rb_type = "https"
        rule_type = "https-rule"
    elif is_threat:
        rb_type = "threat"
        rule_type = "threat-rule"
    else:
        rb_type = "access"
        rule_type = "access-rule"

    op: dict[str, Any] = {
        "operation": operation,
        "type": rule_type,
        "rulebase_type": rb_type,
        "uid": rule.uid,
        "name": rule.name,
        "enabled": rule.enabled,
    }

    if rule.rule_number:
        op["rule_number"] = rule.rule_number
    if rule.position > 0:
        op["position"] = rule.position
    if rule.comments:
        op["comments"] = rule.comments

    if is_nat:
        eff_pkg = package
        if not eff_pkg:
            if isinstance(rule, NatRuleEntry):
                eff_pkg = rule.package_name or rule.package_uid
            elif isinstance(rule, NumberedRule):
                eff_pkg = rule.package_name or rule.layer_name or rule.package_uid or rule.layer_uid
        if not eff_pkg or not str(eff_pkg).strip():
            raise ValidationError("NAT rule CPCRUD export requires non-empty package metadata.")
        op["package"] = str(eff_pkg).strip()

        raw = rule.raw_data or {}
        method_raw = getattr(rule, "method", None) or raw.get("method") or "static"
        method_str = str(method_raw).strip().lower()
        op["method"] = method_str if method_str in {"static", "hide", "nat64", "nat46", "cgnat"} else "static"

        orig_src = getattr(rule, "original_source", None)
        if orig_src is None:
            orig_src = raw.get("original-source")
        orig_dst = getattr(rule, "original_destination", None)
        if orig_dst is None:
            orig_dst = raw.get("original-destination")
        orig_svc = getattr(rule, "original_service", None)
        if orig_svc is None:
            orig_svc = raw.get("original-service")

        trans_src = getattr(rule, "translated_source", None)
        if trans_src is None:
            trans_src = raw.get("translated-source")
        trans_dst = getattr(rule, "translated_destination", None)
        if trans_dst is None:
            trans_dst = raw.get("translated-destination")
        trans_svc = getattr(rule, "translated_service", None)
        if trans_svc is None:
            trans_svc = raw.get("translated-service")

        op["original-source"] = normalize_any_sentinel(orig_src)
        op["original-destination"] = normalize_any_sentinel(orig_dst)
        op["original-service"] = normalize_any_sentinel(orig_svc)
        op["translated-source"] = normalize_nat_original_sentinel(trans_src)
        op["translated-destination"] = normalize_nat_original_sentinel(trans_dst)
        op["translated-service"] = normalize_nat_original_sentinel(trans_svc)
    else:
        eff_layer = next(
            (
                cand.strip()
                for cand in (layer, getattr(rule, "layer_name", None), getattr(rule, "layer_uid", None))
                if isinstance(cand, str) and cand.strip()
            ),
            "",
        )
        if not eff_layer:
            raise ValidationError("Non-NAT rule CPCRUD export requires non-empty layer metadata.")
        op["layer"] = eff_layer
        eff_pkg_opt = package or getattr(rule, "package_name", None)
        if eff_pkg_opt:
            op["package"] = eff_pkg_opt

        src_list = [normalize_any_sentinel(s) for s in (getattr(rule, "source", None) or [])]
        dst_list = [normalize_any_sentinel(d) for d in (getattr(rule, "destination", None) or [])]
        svc_list = [normalize_any_sentinel(s) for s in (getattr(rule, "service", None) or [])]
        op["source"] = src_list if src_list else ["Any"]
        op["destination"] = dst_list if dst_list else ["Any"]
        op["service"] = svc_list if svc_list else ["Any"]

        rule_act = getattr(rule, "action", None)
        if rule_act:
            op["rule_action"] = rule_act
        track_val = getattr(rule, "track", None)
        if track_val:
            op["track"] = track_val

        if isinstance(rule, (AccessRuleEntry, NumberedRule)):
            if getattr(rule, "source_negate", False):
                op["source-negate"] = True
            if getattr(rule, "destination_negate", False):
                op["destination-negate"] = True
            if getattr(rule, "service_negate", False):
                op["service-negate"] = True
            inline_layer = getattr(rule, "inline_layer_name", None) or getattr(rule, "inline_layer_uid", None)
            if inline_layer:
                op["inline-layer"] = inline_layer

        if is_https:
            site_cat = getattr(rule, "site_category", None)
            if site_cat:
                op["site-category"] = list(site_cat)
            cert = getattr(rule, "certificate", None)
            if cert:
                op["certificate"] = cert

        if is_threat:
            prot_scope = getattr(rule, "protected_scope", None)
            if prot_scope:
                op["protected-scope"] = list(prot_scope)

    if rule.install_on:
        op["install-on"] = list(rule.install_on)

    return op


def filter_numbered_rulebase(
    rulebase: PackageRulebase | NumberedLayerRulebase,
    *,
    filter_query: str = "",
    output_format: RuleFormat = "model_friendly",
    objects: Sequence[CPObject] = (),
    services: Sequence[CPService] = (),
    cache_age_seconds: float | None = None,
) -> FilteredRulebaseResult:
    """Evaluate `filter_query` locally against `rulebase` and format the matching rules."""
    tokens = _parse_filter_tokens(filter_query)
    all_rules = rulebase.flat_rules
    precomputed = _build_rulebase_filter_index(tokens, objects, services)
    matched_rules = [
        r
        for r in all_rules
        if rule_matches_filter(r, tokens, objects=objects, services=services, _precomputed=precomputed)
    ]

    if isinstance(rulebase, PackageRulebase):
        target_name = rulebase.package_name
        target_uid = rulebase.package_uid
        pkg_ctx: str | None = rulebase.package_name
        layer_ctx: str | None = None
    else:
        target_name = rulebase.layer_name
        target_uid = rulebase.layer_uid
        pkg_ctx = rulebase.package_name
        layer_ctx = (rulebase.layer_name or rulebase.layer_uid or "").strip() or None

    if output_format == "cpcrud":
        raw_items = [
            rule_to_cpcrud_operation(
                r,
                package=pkg_ctx,
                layer=(getattr(r, "layer_name", None) or getattr(r, "layer_uid", None) or layer_ctx),
            )
            for r in matched_rules
            if getattr(r, "rule_type", None) != "place-holder"
        ]
        rendered = json.dumps(raw_items, indent=2)
    else:
        if output_format == "markdown":
            rendered = format_rules_markdown(
                target_name,
                rulebase.rulebase_type,
                matched_rules,
                sections=rulebase.sections if not tokens else None,
            )
        elif output_format == "raw":
            rendered = ""
        else:
            rendered = format_rules_model_friendly(target_name, rulebase.rulebase_type, matched_rules)
        raw_items = [r.model_dump(mode="json") for r in matched_rules]

    return FilteredRulebaseResult(
        mgmt_name=rulebase.mgmt_name,
        domain_name=rulebase.domain_name,
        target_name=target_name,
        target_uid=target_uid,
        rulebase_type=rulebase.rulebase_type,
        query=filter_query,
        format=output_format,
        total_rules=len(all_rules),
        matched_count=len(matched_rules),
        rules=matched_rules,
        rendered_text=rendered,
        raw_items=raw_items,
        source="cache",
        cache_age_seconds=cache_age_seconds,
        snapshot_session_uid=rulebase.snapshot_session_uid,
        snapshot_published_at=rulebase.snapshot_published_at,
    )


__all__ = [
    "IpAddressQuery",
    "IpCidrQuery",
    "IpFilterQuery",
    "IpRangeQuery",
    "filter_numbered_rulebase",
    "format_rules_markdown",
    "format_rules_model_friendly",
    "rule_matches_filter",
    "rule_to_cpcrud_operation",
]
