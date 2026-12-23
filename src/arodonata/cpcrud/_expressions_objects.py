"""Object and group expression parsing (mutually recursive; kept in one module) for CPCRUD templates (split from `expressions.py`)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from arodonata.core.errors import ValidationError
from arodonata.cpcrud._expressions_common import (
    _CUSTOM_NAME_OBJECT_TYPES,
    _PARENS_EXPR_RE,
    _is_bare_ipv6_expression,
    _is_parenthesized_app_site,
    _split_top_level_csv,
    _validate_custom_name,
)
from arodonata.cpcrud._expressions_domains import _validate_domain_name, parse_app_site_expression
from arodonata.cpcrud._expressions_ranges import parse_range_token
from arodonata.cpcrud.models import NamingPrefixes


def expand_group_expression(
    expr: str,
    *,
    prefixes: NamingPrefixes | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse `GroupName(m1, m2)` into `(member_object_specs, group_spec)` formatted with `NamingPrefixes`."""
    if not isinstance(expr, str):
        raise ValidationError(f"Group expression must be a string, got {type(expr).__name__}.")
    eff = prefixes or NamingPrefixes()
    clean = expr.strip()
    match = _PARENS_EXPR_RE.fullmatch(clean)
    if match is None:
        raise ValidationError(f"Invalid inline group expression {expr!r}.")

    raw_name = match.group(1).strip()
    raw_members = match.group(2).strip()
    if not raw_name or "*" in raw_name or any(ch.isspace() for ch in raw_name):
        raise ValidationError(f"Invalid group name {raw_name!r} in {expr!r}.")
    if not raw_members:
        raise ValidationError(f"Inline group expression {expr!r} requires at least one member.")

    member_tokens = _split_top_level_csv(raw_members)
    if any(not tok for tok in member_tokens):
        raise ValidationError(f"Empty member entry in group expression {expr!r}.")

    member_names: list[str] = []
    member_objects: list[dict[str, Any]] = []
    seen_members: set[str] = set()
    seen_obj_keys: set[tuple[str, str]] = set()

    def _append_member_object(obj_spec: dict[str, Any]) -> None:
        obj_key = (str(obj_spec["type"]), str(obj_spec["name"]))
        if obj_key not in seen_obj_keys:
            seen_obj_keys.add(obj_key)
            member_objects.append(obj_spec)

    for tok in member_tokens:
        if "(" in tok or ")" in tok:
            inner_match = _PARENS_EXPR_RE.fullmatch(tok)
            if inner_match is None:
                raise ValidationError(f"Malformed parenthesized expression {tok!r} in {expr!r}.")
            inner_name = inner_match.group(1).strip()
            inner_raw_args = inner_match.group(2).strip()
            inner_args = _split_top_level_csv(inner_raw_args) if inner_raw_args else []
            if _is_parenthesized_app_site(inner_name, inner_args, eff):
                parsed_app = parse_app_site_expression(tok, prefixes=eff)
                _append_member_object(parsed_app)
                resolved_name = str(parsed_app["name"])
            else:
                nested_objs, nested_grp = expand_group_expression(tok, prefixes=eff)
                for nested_obj in nested_objs:
                    _append_member_object(nested_obj)
                _append_member_object(nested_grp)
                resolved_name = str(nested_grp["name"])
        else:
            try:
                parsed_obj = parse_object_expression(tok, prefixes=eff)
            except ValidationError:
                resolved_name = tok
            else:
                resolved_name = str(parsed_obj["name"])
                _append_member_object(parsed_obj)

        if resolved_name not in seen_members:
            seen_members.add(resolved_name)
            member_names.append(resolved_name)

    group_spec: dict[str, Any] = {
        "type": "group",
        "name": eff.format_group(raw_name),
        "members": member_names,
    }
    return member_objects, group_spec


def parse_group_expression(expr: str, *, prefixes: NamingPrefixes | None = None) -> dict[str, Any]:
    """Parse `GroupName(m1, m2)` into a schema-valid CPCRUD `group` dictionary."""
    _, group_spec = expand_group_expression(expr, prefixes=prefixes)
    return group_spec


def _parse_object_expression_inner(
    clean: str,
    *,
    eff: NamingPrefixes,
    raw_expr: str,
    allow_custom_name: bool,
) -> dict[str, Any]:
    """Internal object shorthand parser supporting non-recursive `<CustomName>:<Value>` resolution."""
    # 1. Wildcard application-site (`*domain` / `*.domain`)
    if clean.startswith("*"):
        return parse_app_site_expression(clean, prefixes=eff)

    # 2. Parenthesized expression (`SiteName(*d1, *.d2)` vs `GroupName(m1, m2)`)
    if "(" in clean or ")" in clean:
        if not allow_custom_name:
            raise ValidationError(f"Invalid custom-named value in shorthand expression {raw_expr!r}.")
        match = _PARENS_EXPR_RE.fullmatch(clean)
        if match is None:
            raise ValidationError(f"Malformed parenthesized expression {raw_expr!r}.")
        raw_name = match.group(1).strip()
        raw_args = match.group(2).strip()
        arg_tokens = _split_top_level_csv(raw_args) if raw_args else []
        if _is_parenthesized_app_site(raw_name, arg_tokens, eff):
            return parse_app_site_expression(clean, prefixes=eff)
        return parse_group_expression(clean, prefixes=eff)

    # 3. Leading-dot DNS domain (`.abc.com`)
    if clean.startswith("."):
        _validate_domain_name(clean[1:], raw_expr=raw_expr)
        return {
            "type": "dns-domain",
            "name": clean,
            "is_sub_domain": True,
        }

    # 4. Explicit `<CustomName>:<Value>` shorthand (guarded against IPv6 addresses, CIDRs, ranges, and URLs)
    if allow_custom_name and ":" in clean and "://" not in clean and not _is_bare_ipv6_expression(clean, eff):
        custom_name, raw_value = clean.split(":", 1)
        _validate_custom_name(custom_name, raw_expr=raw_expr)
        if not raw_value or raw_value != raw_value.strip():
            raise ValidationError(f"Invalid custom-named value in shorthand expression {raw_expr!r}.")
        parsed = _parse_object_expression_inner(
            raw_value,
            eff=eff,
            raw_expr=raw_expr,
            allow_custom_name=False,
        )
        if parsed.get("type") not in _CUSTOM_NAME_OBJECT_TYPES:
            raise ValidationError(f"Custom-name shorthand is not supported for {parsed.get('type')!r} in {raw_expr!r}.")
        return {**parsed, "name": custom_name}

    # 5. Network CIDR (`10.1.1.0/24`, `2001:db8::/32`) or prefixed network (`Net_10.1.1.0_24`, `Net_2001_db8___32`)
    if "/" in clean:
        try:
            net = ipaddress.ip_network(clean, strict=True)
        except ValueError as exc:
            raise ValidationError(f"Invalid network CIDR expression {raw_expr!r}: {exc}") from exc
        if net.version == 4:
            subnet_str = str(net.network_address)
            return {
                "type": "network",
                "name": eff.format_network(subnet_str, net.prefixlen),
                "subnet4": subnet_str,
                "mask-length4": net.prefixlen,
            }
        subnet6_str = net.network_address.compressed
        return {
            "type": "network",
            "name": eff.format_network(subnet6_str, net.prefixlen),
            "subnet6": subnet6_str,
            "mask-length6": net.prefixlen,
        }

    net_prefixes = sorted({p for p in (eff.network, "Net_") if p and p != eff.address_range}, key=len, reverse=True)
    for n_prefix in net_prefixes:
        if clean.startswith(n_prefix):
            net_body = clean[len(n_prefix) :]
            net_match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})_(\d{1,2})", net_body)
            if net_match is not None:
                try:
                    net4 = ipaddress.IPv4Network(f"{net_match.group(1)}/{net_match.group(2)}", strict=True)
                except ValueError as exc:
                    raise ValidationError(f"Invalid IPv4 network expression {raw_expr!r}: {exc}") from exc
                subnet_str = str(net4.network_address)
                return {
                    "type": "network",
                    "name": eff.format_network(subnet_str, net4.prefixlen),
                    "subnet4": subnet_str,
                    "mask-length4": net4.prefixlen,
                }
            if "_" in net_body:
                sub_raw, plen_raw = net_body.rsplit("_", 1)
                if plen_raw.isdigit() and sub_raw.count("_") >= 2:
                    try:
                        net6 = ipaddress.IPv6Network(f"{sub_raw.replace('_', ':')}/{plen_raw}", strict=True)
                    except ValueError as exc:
                        raise ValidationError(f"Invalid IPv6 network expression {raw_expr!r}: {exc}") from exc
                    subnet6_str = net6.network_address.compressed
                    return {
                        "type": "network",
                        "name": eff.format_network(subnet6_str, net6.prefixlen),
                        "subnet6": subnet6_str,
                        "mask-length6": net6.prefixlen,
                    }
            raise ValidationError(f"Invalid prefixed network expression {raw_expr!r}.")

    # 6. Address range (`10.1.1.1-9`, `10.1.1.1-10.1.1.9`, `2001:db8::1-2001:db8::ff`, `IPR_...`)
    range_prefixes = tuple(p for p in (eff.address_range, "Range_", "IPR_") if p)
    seps = sorted({s for s in ("-", "_", eff.range_separator) if s}, key=len, reverse=True)
    sep_pattern = "|".join(re.escape(s) for s in seps)
    v6_seps = [s for s in ("-", eff.range_separator) if s and s not in (":", "_")]
    is_v6_range_candidate = ":" in clean and any(s in clean for s in v6_seps)
    if (
        clean.startswith(range_prefixes)
        or re.fullmatch(rf"\d+(?:\.\d+){{3}}(?:{sep_pattern})\d+(?:\.\d+)*", clean)
        or is_v6_range_candidate
    ):
        first_ip, last_ip = parse_range_token(clean, prefixes=eff)
        if ipaddress.ip_address(first_ip).version == 6:
            return {
                "type": "address-range",
                "name": eff.format_address_range(first_ip, last_ip),
                "ipv6-address-first": first_ip,
                "ipv6-address-last": last_ip,
            }
        return {
            "type": "address-range",
            "name": eff.format_address_range(first_ip, last_ip),
            "ipv4-address-first": first_ip,
            "ipv4-address-last": last_ip,
        }

    # 7. Host (`10.1.1.1`, `Host_10.1.1.1`, IPv6)
    host_body = clean
    host_prefixes = sorted({p for p in (eff.host, "Host_") if p}, key=len, reverse=True)
    for h_prefix in host_prefixes:
        if host_body.startswith(h_prefix):
            host_body = host_body[len(h_prefix) :]
            break

    ip_candidate = host_body.replace("_", ":") if ":" not in host_body and host_body.count("_") >= 2 else host_body
    try:
        addr = ipaddress.ip_address(ip_candidate)
    except ValueError as exc:
        raise ValidationError(f"Unrecognized CPCRUD object expression {raw_expr!r}.") from exc

    ip_str = str(addr)
    if addr.version == 4:
        return {
            "type": "host",
            "name": eff.format_host(ip_str),
            "ipv4-address": ip_str,
        }
    return {
        "type": "host",
        "name": eff.format_host(ip_str),
        "ipv6-address": ip_str,
    }


def parse_object_expression(expr: str, *, prefixes: NamingPrefixes | None = None) -> dict[str, Any]:
    """Parse a shorthand host, CIDR, range, `.domain`, wildcard app-site, `<CustomName>:<Value>`, or inline group expression."""
    if not isinstance(expr, str):
        raise ValidationError(f"Object expression must be a string, got {type(expr).__name__}.")
    eff = prefixes or NamingPrefixes()
    clean = expr.strip()
    if not clean:
        raise ValidationError("Object expression cannot be empty.")
    return _parse_object_expression_inner(clean, eff=eff, raw_expr=expr, allow_custom_name=True)
