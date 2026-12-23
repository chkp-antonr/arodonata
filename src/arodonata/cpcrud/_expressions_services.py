"""Service expression parsing (`parse_service_expression`) for CPCRUD templates (split from `expressions.py`)."""

from __future__ import annotations

import re
from typing import Any

from arodonata.core.errors import ValidationError
from arodonata.cpcrud._expressions_common import _validate_custom_name, _validate_port_spec
from arodonata.cpcrud.models import NamingPrefixes


def _parse_service_value(clean: str, *, eff: NamingPrefixes, raw_expr: str) -> dict[str, Any] | None:
    """Parse standard TCP, UDP, or ICMP shorthand service values without `<CustomName>:` prefix."""
    # tcp/443, tcp:443, udp/53, udp:53, tcp/8080-8090
    proto_port = re.fullmatch(r"(tcp|udp)[/:](\d+(?:-\d+)?)", clean, flags=re.IGNORECASE)
    if proto_port is not None:
        proto = proto_port.group(1).lower()
        port_str = _validate_port_spec(proto_port.group(2), raw_expr=raw_expr)
        if proto == "tcp":
            return {"type": "service-tcp", "name": eff.format_tcp(port_str), "port": port_str}
        return {"type": "service-udp", "name": eff.format_udp(port_str), "port": port_str}

    # 443/tcp, 53/udp, 8080-8090/tcp
    port_proto = re.fullmatch(r"(\d+(?:-\d+)?)/(tcp|udp)", clean, flags=re.IGNORECASE)
    if port_proto is not None:
        port_str = _validate_port_spec(port_proto.group(1), raw_expr=raw_expr)
        proto = port_proto.group(2).lower()
        if proto == "tcp":
            return {"type": "service-tcp", "name": eff.format_tcp(port_str), "port": port_str}
        return {"type": "service-udp", "name": eff.format_udp(port_str), "port": port_str}

    # Named TCP_<port> / tcp_<port> / UDP_<port> / udp_<port> or custom prefix
    for prefix in sorted({p for p in (eff.tcp, "TCP_") if p}, key=len, reverse=True):
        if clean.startswith(prefix) and ":" not in clean[len(prefix) :]:
            port_str = _validate_port_spec(clean[len(prefix) :], raw_expr=raw_expr)
            return {"type": "service-tcp", "name": eff.format_tcp(port_str), "port": port_str}
    if clean.lower().startswith("tcp_") and ":" not in clean[4:]:
        port_str = _validate_port_spec(clean[4:], raw_expr=raw_expr)
        return {"type": "service-tcp", "name": eff.format_tcp(port_str), "port": port_str}

    for prefix in sorted({p for p in (eff.udp, "UDP_") if p}, key=len, reverse=True):
        if clean.startswith(prefix) and ":" not in clean[len(prefix) :]:
            port_str = _validate_port_spec(clean[len(prefix) :], raw_expr=raw_expr)
            return {"type": "service-udp", "name": eff.format_udp(port_str), "port": port_str}
    if clean.lower().startswith("udp_") and ":" not in clean[4:]:
        port_str = _validate_port_spec(clean[4:], raw_expr=raw_expr)
        return {"type": "service-udp", "name": eff.format_udp(port_str), "port": port_str}

    # ICMPv6: icmp6/128, icmp6/128/0, icmp6:128, icmp6:128:0, icmpv6/128/0, ICMP6_128_0, icmp6_128_0, icmpv6_128_0
    icmp6_match = re.fullmatch(r"(?:icmp6|icmpv6)[/:](\d+)(?:[/:](\d+))?", clean, flags=re.IGNORECASE)
    if icmp6_match is None:
        for prefix in sorted({p for p in (eff.icmp6, "ICMP6_") if p}, key=len, reverse=True):
            if clean.startswith(prefix) and ":" not in clean[len(prefix) :]:
                icmp6_match = re.fullmatch(r"(\d+)(?:_(\d+))?", clean[len(prefix) :])
                if icmp6_match is not None:
                    break
                raise ValidationError(f"Invalid ICMPv6 service expression {raw_expr!r}.")
    if icmp6_match is None:
        low_clean = clean.lower()
        for lower_pref in ("icmp6_", "icmpv6_"):
            if low_clean.startswith(lower_pref) and ":" not in clean[len(lower_pref) :]:
                icmp6_match = re.fullmatch(r"(\d+)(?:_(\d+))?", clean[len(lower_pref) :])
                if icmp6_match is not None:
                    break
                raise ValidationError(f"Invalid ICMPv6 service expression {raw_expr!r}.")

    if icmp6_match is not None:
        icmp_type = int(icmp6_match.group(1))
        icmp_code = int(icmp6_match.group(2)) if icmp6_match.group(2) is not None else None
        if not (0 <= icmp_type <= 255):
            raise ValidationError(f"ICMPv6 type {icmp_type} out of range 0..255 in {raw_expr!r}.")
        if icmp_code is not None and not (0 <= icmp_code <= 255):
            raise ValidationError(f"ICMPv6 code {icmp_code} out of range 0..255 in {raw_expr!r}.")
        spec6: dict[str, Any] = {
            "type": "service-icmp6",
            "name": eff.format_icmp6(icmp_type, icmp_code),
            "icmp-type": icmp_type,
        }
        if icmp_code is not None:
            spec6["icmp-code"] = icmp_code
        return spec6

    # ICMP: icmp/8, icmp/8/0, icmp:8, icmp:8:0, ICMP_8, icmp_8, ICMP_8_0, icmp_8_0
    icmp_match = re.fullmatch(r"icmp[/:](\d+)(?:[/:](\d+))?", clean, flags=re.IGNORECASE)
    if icmp_match is None:
        for prefix in sorted({p for p in (eff.icmp, "ICMP_") if p}, key=len, reverse=True):
            if clean.startswith(prefix) and ":" not in clean[len(prefix) :]:
                icmp_match = re.fullmatch(r"(\d+)(?:_(\d+))?", clean[len(prefix) :])
                if icmp_match is not None:
                    break
                raise ValidationError(f"Invalid ICMP service expression {raw_expr!r}.")
    if icmp_match is None and clean.lower().startswith("icmp_") and ":" not in clean[5:]:
        icmp_match = re.fullmatch(r"(\d+)(?:_(\d+))?", clean[5:])
        if icmp_match is None:
            raise ValidationError(f"Invalid ICMP service expression {raw_expr!r}.")

    if icmp_match is not None:
        icmp_type = int(icmp_match.group(1))
        icmp_code = int(icmp_match.group(2)) if icmp_match.group(2) is not None else None
        if not (0 <= icmp_type <= 255):
            raise ValidationError(f"ICMP type {icmp_type} out of range 0..255 in {raw_expr!r}.")
        if icmp_code is not None and not (0 <= icmp_code <= 255):
            raise ValidationError(f"ICMP code {icmp_code} out of range 0..255 in {raw_expr!r}.")
        spec: dict[str, Any] = {
            "type": "service-icmp",
            "name": eff.format_icmp(icmp_type, icmp_code),
            "icmp-type": icmp_type,
        }
        if icmp_code is not None:
            spec["icmp-code"] = icmp_code
        return spec

    return None


def parse_service_expression(expr: str, *, prefixes: NamingPrefixes | None = None) -> dict[str, Any]:
    """Parse TCP, UDP, or ICMP shorthand service expressions (including `<CustomName>:<Value>`) into CPCRUD dicts."""
    if not isinstance(expr, str):
        raise ValidationError(f"Service expression must be a string, got {type(expr).__name__}.")
    eff = prefixes or NamingPrefixes()
    clean = expr.strip()
    if not clean:
        raise ValidationError("Service expression cannot be empty.")

    parsed = _parse_service_value(clean, eff=eff, raw_expr=expr)
    if parsed is not None:
        return parsed

    if ":" in clean and "://" not in clean:
        custom_name, raw_value = clean.split(":", 1)
        _validate_custom_name(custom_name, raw_expr=expr)
        if not raw_value or raw_value != raw_value.strip():
            raise ValidationError(f"Invalid custom-named service value in {expr!r}.")
        custom_parsed = _parse_service_value(raw_value, eff=eff, raw_expr=expr)
        if custom_parsed is not None:
            return {**custom_parsed, "name": custom_name}

    raise ValidationError(f"Unrecognized CPCRUD service expression: {expr!r}.")
