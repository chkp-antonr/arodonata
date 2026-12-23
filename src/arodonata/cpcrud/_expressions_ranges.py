"""IP range token parsing (`parse_range_token`) for CPCRUD templates (split from `expressions.py`)."""

from __future__ import annotations

import ipaddress
import re

from arodonata.core.errors import ValidationError
from arodonata.cpcrud.models import NamingPrefixes


def _parse_ipv6_range_body(
    body: str,
    *,
    eff: NamingPrefixes,
    had_range_prefix: bool,
    raw_token: str,
) -> tuple[str, str] | None:
    """Parse an IPv6 `first-last` range body (no compressed tail for IPv6), raising on inverted bounds."""
    seps = sorted(
        {s for s in ("-", eff.range_separator) if s and s not in (":", "_")},
        key=len,
        reverse=True,
    )
    for sep in seps:
        if body.count(sep) != 1:
            continue
        left_raw, right_raw = (part.strip() for part in body.split(sep, 1))
        if not left_raw or not right_raw:
            continue
        pairs: list[tuple[str, str]] = [(left_raw, right_raw)]
        if had_range_prefix and ":" not in body and left_raw.count("_") >= 2 and right_raw.count("_") >= 2:
            pairs.append((left_raw.replace("_", ":"), right_raw.replace("_", ":")))
        for cand_l, cand_r in pairs:
            try:
                first6 = ipaddress.IPv6Address(cand_l)
                last6 = ipaddress.IPv6Address(cand_r)
            except ValueError:
                continue
            if int(first6) > int(last6):
                raise ValidationError(f"Address range start {first6} exceeds end {last6} in {raw_token!r}.")
            return first6.compressed, last6.compressed
    return None


def parse_range_token(token: str, *, prefixes: NamingPrefixes | None = None) -> tuple[str, str]:
    """Parse full or compressed IPv4 or full IPv6 range expressions into `(first_ip, last_ip)`."""
    if not isinstance(token, str):
        raise ValidationError(f"Address range expression must be a string, got {type(token).__name__}.")
    eff = prefixes or NamingPrefixes()
    clean = token.strip()
    if not clean or "/" in clean or "(" in clean or ")" in clean or "*" in clean:
        raise ValidationError(f"Invalid address range expression {token!r}.")

    non_range_prefixes = {p for p in ("Net_", "Host_", eff.network, eff.host) if p and p != eff.address_range}
    for bad_prefix in non_range_prefixes:
        if clean.startswith(bad_prefix):
            raise ValidationError(f"Expression {token!r} is not an address range.")

    body = clean
    had_range_prefix = False
    range_prefixes = sorted({p for p in (eff.address_range, "Range_", "IPR_") if p}, key=len, reverse=True)
    for r_prefix in range_prefixes:
        if body.startswith(r_prefix):
            body = body[len(r_prefix) :]
            had_range_prefix = True
            break

    seps = sorted({s for s in ("-", "_", eff.range_separator) if s}, key=len, reverse=True)
    sep_pattern = "|".join(re.escape(s) for s in seps)
    match = re.fullmatch(
        rf"(\d{{1,3}}(?:\.\d{{1,3}}){{3}})(?:{sep_pattern})(\d{{1,3}}(?:\.\d{{1,3}}){{3}}|\d{{1,3}})",
        body,
    )
    if match is None:
        v6_pair = _parse_ipv6_range_body(
            body,
            eff=eff,
            had_range_prefix=had_range_prefix,
            raw_token=token,
        )
        if v6_pair is not None:
            return v6_pair
        raise ValidationError(f"Invalid address range expression {token!r}.")

    first_raw, last_raw = match.group(1), match.group(2)
    try:
        first_addr = ipaddress.IPv4Address(first_raw)
    except ValueError as exc:
        raise ValidationError(f"Invalid start IPv4 address in range {token!r}: {exc}") from exc

    if "." not in last_raw:
        octet_val = int(last_raw)
        if not (0 <= octet_val <= 255):
            raise ValidationError(f"Invalid compressed end octet {last_raw!r} in range {token!r}.")
        prefix3 = str(first_addr).rsplit(".", 1)[0]
        last_candidate = f"{prefix3}.{octet_val}"
    else:
        last_candidate = last_raw

    try:
        last_addr = ipaddress.IPv4Address(last_candidate)
    except ValueError as exc:
        raise ValidationError(f"Invalid end IPv4 address in range {token!r}: {exc}") from exc

    if int(first_addr) > int(last_addr):
        raise ValidationError(f"Address range start {first_addr} exceeds end {last_addr} in {token!r}.")

    return str(first_addr), str(last_addr)
