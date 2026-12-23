"""Shared constants and validation/splitting helpers for CPCRUD expression parsing (split from `expressions.py`)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence

from arodonata.core.errors import ValidationError
from arodonata.cpcrud.models import NamingPrefixes

_PARENS_EXPR_RE = re.compile(r"^([^(]+)\((.*)\)$")
_RESERVED_CUSTOM_NAME_KEYWORDS: frozenset[str] = frozenset({"tcp", "udp", "icmp", "icmp6", "icmpv6"})
_INVALID_CUSTOM_NAME_CHARS: frozenset[str] = frozenset({"/", "*", "(", ")", ":"})
_CUSTOM_NAME_OBJECT_TYPES: frozenset[str] = frozenset({"host", "network", "address-range", "application-site"})


def _validate_custom_name(raw_name: str, *, raw_expr: str) -> str:
    """Validate the `<CustomName>` prefix in `<CustomName>:<Value>` shorthand expressions."""
    if (
        not raw_name
        or raw_name.startswith(".")
        or any(ch.isspace() or ch in _INVALID_CUSTOM_NAME_CHARS for ch in raw_name)
        or raw_name.lower() in _RESERVED_CUSTOM_NAME_KEYWORDS
    ):
        raise ValidationError(f"Invalid custom name {raw_name!r} in shorthand expression {raw_expr!r}.")
    return raw_name


def _validate_port_spec(raw_port: str, *, raw_expr: str) -> str:
    clean = raw_port.strip()
    if re.fullmatch(r"\d+", clean):
        port_num = int(clean)
        if not (1 <= port_num <= 65535):
            raise ValidationError(f"Port {port_num} out of range 1..65535 in {raw_expr!r}.")
        return str(port_num)
    range_match = re.fullmatch(r"(\d+)-(\d+)", clean)
    if range_match is not None:
        low, high = int(range_match.group(1)), int(range_match.group(2))
        if not (1 <= low <= high <= 65535):
            raise ValidationError(f"Port range {clean!r} out of range 1..65535 in {raw_expr!r}.")
        return f"{low}-{high}"
    raise ValidationError(f"Invalid port specification {raw_port!r} in {raw_expr!r}.")


def _split_top_level_csv(raw_args: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw_args:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValidationError(f"Unbalanced parentheses in group members {raw_args!r}.")
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if depth != 0:
        raise ValidationError(f"Unbalanced parentheses in group members {raw_args!r}.")
    parts.append("".join(buf).strip())
    return parts


def _looks_like_app_site_url_or_domain(token: str, eff: NamingPrefixes) -> bool:
    clean = token.strip()
    if not clean or clean.startswith("."):
        return False
    reserved_prefixes = {p for p in (eff.host, eff.network, eff.address_range, "Host_", "Net_", "IPR_") if p}
    if any(clean.startswith(pref) for pref in reserved_prefixes):
        return False
    if "://" in clean:
        return True
    return "." in clean and any(ch.isalpha() for ch in clean)


def _is_parenthesized_app_site(
    raw_name: str,
    arg_tokens: Sequence[str],
    eff: NamingPrefixes,
) -> bool:
    if not arg_tokens or any("(" in tok or ")" in tok for tok in arg_tokens):
        return False
    if any(tok.startswith("*") for tok in arg_tokens):
        return True
    if all("://" in tok for tok in arg_tokens):
        return True
    if bool(eff.app_site) and raw_name.startswith(eff.app_site):
        return all(_looks_like_app_site_url_or_domain(tok, eff) for tok in arg_tokens)
    return False


def _is_bare_ipv6_expression(clean: str, eff: NamingPrefixes) -> bool:
    """Return `True` if `clean` is a bare/prefixed IPv6 address, CIDR, or range (preventing custom-name split)."""
    host_probe = clean
    for h_prefix in sorted({p for p in (eff.host, "Host_") if p}, key=len, reverse=True):
        if host_probe.startswith(h_prefix):
            host_probe = host_probe[len(h_prefix) :]
            break
    try:
        ipaddress.IPv6Address(host_probe)
        return True
    except ValueError:
        pass

    if "/" in clean:
        try:
            ipaddress.IPv6Network(clean, strict=False)
            return True
        except ValueError:
            pass

    rng_probe = clean
    for r_prefix in sorted({p for p in (eff.address_range, "Range_", "IPR_") if p}, key=len, reverse=True):
        if rng_probe.startswith(r_prefix):
            rng_probe = rng_probe[len(r_prefix) :]
            break
    for sep in sorted({s for s in ("-", eff.range_separator) if s and s not in (":", "_")}, key=len, reverse=True):
        if rng_probe.count(sep) == 1:
            left_p, right_p = (part.strip() for part in rng_probe.split(sep, 1))
            try:
                ipaddress.IPv6Address(left_p)
                ipaddress.IPv6Address(right_p)
                return True
            except ValueError:
                pass
    return False
