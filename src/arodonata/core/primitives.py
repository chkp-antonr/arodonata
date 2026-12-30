"""Shared pure core primitives for UUID matching, composite IDs, string sequences, and IP bounds."""

from __future__ import annotations

import html
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, Self, overload

from arodonata.core.errors import ValidationError

if TYPE_CHECKING:
    from arodonata.core.models.objects import CPObject

UUID_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

MAX_IPV4_INT: Final[int] = 4294967295
MAX_IPV6_INT: Final[int] = (1 << 128) - 1


@dataclass(frozen=True, slots=True)
class AddressSpan:
    """Validated address-family-tagged integer IP interval `(lo, hi)` with effective prefix length."""

    ip_version: Literal[4, 6]
    lo: int
    hi: int
    prefix_len: int

    def __post_init__(self) -> None:
        for field_name, val in (
            ("ip_version", self.ip_version),
            ("lo", self.lo),
            ("hi", self.hi),
            ("prefix_len", self.prefix_len),
        ):
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValidationError(f"AddressSpan.{field_name} must be an int (not bool), got {val!r}.")
        if self.ip_version not in (4, 6):
            raise ValidationError(f"AddressSpan.ip_version must be 4 or 6, got {self.ip_version!r}.")
        max_ip = MAX_IPV6_INT if self.ip_version == 6 else MAX_IPV4_INT
        max_bits = 128 if self.ip_version == 6 else 32
        if self.lo < 0 or self.hi < 0 or self.lo > max_ip or self.hi > max_ip:
            raise ValidationError(f"AddressSpan bounds [{self.lo}, {self.hi}] out of range for IPv{self.ip_version}.")
        if self.lo > self.hi:
            raise ValidationError(f"AddressSpan requires lo <= hi, got [{self.lo}, {self.hi}].")
        if self.prefix_len < 0 or self.prefix_len > max_bits:
            raise ValidationError(
                f"AddressSpan.prefix_len must be in 0..{max_bits} for IPv{self.ip_version}, got {self.prefix_len!r}."
            )

    def contains(self, other: Self) -> bool:
        """Return `True` if `other` shares the same `ip_version` and lies completely within `[lo, hi]`."""
        return self.ip_version == other.ip_version and self.lo <= other.lo and other.hi <= self.hi

    def overlaps(self, other: Self) -> bool:
        """Return `True` if `other` shares the same `ip_version` and intersects `[lo, hi]`."""
        return self.ip_version == other.ip_version and not (self.hi < other.lo or self.lo > other.hi)

    def span_len(self) -> int:
        """Return the inclusive address count `hi - lo + 1` covered by this span."""
        return self.hi - self.lo + 1

    def is_default_route(self) -> bool:
        """Return `True` if this span covers the entire IPv4 (`0.0.0.0/0`) or IPv6 (`::/0`) space."""
        max_ip = MAX_IPV6_INT if self.ip_version == 6 else MAX_IPV4_INT
        return self.prefix_len == 0 and self.lo == 0 and self.hi == max_ip


IPInterval = AddressSpan


READONLY_EXACT_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "where-used",
        "keepalive",
    }
)

_COMMAND_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def is_readonly_command(command: str) -> bool:
    """Return `True` if `command` is a read-only Check Point Web API command (`C8`)."""
    clean = command.strip().lower().lstrip("/")
    return clean.startswith("show-") or clean in READONLY_EXACT_COMMANDS


def is_retryable_readonly_command(command: str) -> bool:
    """Return `True` only for strictly idempotent read-only `show-*` commands safe to retry on truncated reads."""
    try:
        clean = validate_command_name(command)
    except ValidationError:
        return False
    return clean.startswith("show-")


def validate_command_name(command: str) -> str:
    """Validate and normalize a Check Point Web API command name against `^[a-z0-9]+(-[a-z0-9]+)*$`."""
    if not isinstance(command, str):
        raise ValidationError(f"Invalid Check Point API command type: {type(command).__name__}")
    if command != command.strip():
        raise ValidationError(
            f"Invalid Check Point Web API command {command!r}: leading or trailing whitespace is forbidden."
        )
    raw = command
    if raw.startswith("/web_api/"):
        raw = raw.removeprefix("/web_api/")
    elif raw.startswith("web_api/"):
        raw = raw.removeprefix("web_api/")
    if not raw or not _COMMAND_NAME_RE.fullmatch(raw):
        raise ValidationError(
            f"Invalid Check Point Web API command {command!r}: must match '^[a-z0-9]+(-[a-z0-9]+)*$'."
        )
    return raw


def strip_ipv6_scope(value: str) -> str:
    """Strip any `%<zone_id>` scope suffix from an IPv6 literal or CIDR string while preserving `/prefix`."""
    cleaned = value.strip()
    if "%" not in cleaned or ":" not in cleaned:
        return cleaned
    bracketed = cleaned.startswith("[") and cleaned.endswith("]")
    inner = cleaned[1:-1].strip() if bracketed else cleaned
    if "/" in inner:
        addr_part, prefix_part = inner.split("/", 1)
        addr_inner = addr_part.strip()
        if addr_inner.startswith("[") and addr_inner.endswith("]"):
            addr_inner = addr_inner[1:-1].strip()
        addr_clean = addr_inner.split("%", 1)[0].strip()
        prefix_clean = prefix_part.split("%", 1)[0].strip()
        stripped = f"{addr_clean}/{prefix_clean}"
    else:
        stripped = inner.split("%", 1)[0].strip()
    return f"[{stripped}]" if bracketed else stripped


def canonicalize_cidr_or_range(value: str) -> str:
    """Canonicalize IPv4/IPv6 CIDR, host IP, or `lo-hi` range (stripping `%scope`), preserving `"*"` or unknown text."""
    cleaned = (value or "").strip()
    if not cleaned or cleaned == "*":
        return "*" if cleaned == "*" else ""
    if "-" in cleaned and "/" not in cleaned:
        left_raw, right_raw = cleaned.split("-", 1)
        left_s = strip_ipv6_scope(left_raw)
        right_s = strip_ipv6_scope(right_raw)
        try:
            ip1 = ipaddress.ip_address(left_s)
            ip2 = ipaddress.ip_address(right_s)
            if ip1.version == ip2.version:
                lo = min(int(ip1), int(ip2))
                hi = max(int(ip1), int(ip2))
                addr_cls = ipaddress.IPv6Address if ip1.version == 6 else ipaddress.IPv4Address
                return f"{addr_cls(lo).compressed}-{addr_cls(hi).compressed}"
        except ValueError:
            return cleaned
        return cleaned
    no_scope = strip_ipv6_scope(cleaned)
    if no_scope.startswith("[") and no_scope.endswith("]"):
        no_scope = no_scope[1:-1].strip()
    try:
        net = ipaddress.ip_network(no_scope, strict=False)
        return str(net)
    except ValueError:
        return cleaned


def canonicalize_ipv6(value: str | None) -> str | None:
    """Return RFC-5952 compressed lowercase IPv6 literal (stripping `%scope`), or `None` if invalid/empty."""
    if not isinstance(value, str):
        return None
    cleaned = strip_ipv6_scope(value)
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return None
    try:
        return ipaddress.IPv6Address(cleaned).compressed
    except ValueError:
        return None


def canonicalize_ip_str(value: str | None) -> str:
    """Normalize IPv6 to RFC-5952 compressed lowercase, IPv4 to standard dotted-quad, else stripped string."""
    if not isinstance(value, str):
        return ""
    cleaned = value.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("[") and cleaned.endswith("]"):
        unwrapped = cleaned[1:-1].strip()
        try:
            addr6 = ipaddress.IPv6Address(unwrapped)
            return addr6.compressed
        except ValueError:
            pass
    try:
        return ipaddress.ip_address(cleaned).compressed
    except ValueError:
        return cleaned


def canonicalize_host(host: str) -> str:
    """Normalize an IPv4/IPv6 literal (unbracketed, RFC-5952 compressed) or DNS hostname (lowercase, no trailing dot)."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    try:
        return ipaddress.ip_address(cleaned).compressed
    except ValueError:
        return cleaned.rstrip(".").lower()


def is_ip_literal(host: str) -> bool:
    """Return `True` if `host` is a valid IPv4 or IPv6 literal (with optional brackets)."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def format_host_attr_for_url(host: str) -> str:
    """Wrap raw IPv6 literal in brackets `[...]` for URL/key construction."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned
    try:
        addr = ipaddress.ip_address(cleaned)
        if addr.version == 6:
            return f"[{addr.compressed}]"
    except ValueError:
        if ":" in cleaned:
            return f"[{cleaned}]"
    return cleaned


def is_uuid(value: Any) -> bool:
    """Return `True` if `value` is a canonical 8-4-4-4-12 hexadecimal UUID string."""
    if not isinstance(value, str):
        return False
    return bool(UUID_RE.fullmatch(value.strip()))


def format_composite_id(*parts: str | int) -> str:
    """Join key segments into a colon-delimited composite cache identifier."""
    return ":".join(str(part) for part in parts)


def parse_composite_id(
    composite_id: str,
    *,
    expected_parts: int = 3,
) -> tuple[str, ...] | None:
    """Split a colon-delimited composite identifier into `expected_parts` non-empty segments."""
    if not isinstance(composite_id, str) or expected_parts < 1:
        return None
    raw = composite_id.strip()
    parts = [raw] if expected_parts == 1 else [segment.strip() for segment in raw.split(":", expected_parts - 1)]
    if len(parts) != expected_parts or any(not segment for segment in parts):
        return None
    return tuple(parts)


def normalize_str_sequence(
    value: Sequence[str] | str | None,
    *,
    split_csv: bool = True,
    lowercase: bool = False,
    deduplicate: bool = False,
) -> list[str]:
    """Normalize a string, CSV string, or sequence of strings into a clean list of non-empty tokens."""
    if value is None:
        return []
    raw_items: Sequence[Any]
    if isinstance(value, str):
        raw_items = value.split(",") if split_csv else [value]
    else:
        raw_items = [str(item) for item in value]

    cleaned: list[str] = []
    for item in raw_items:
        token = str(item).strip()
        if not token:
            continue
        if lowercase:
            token = token.lower()
        cleaned.append(token)
    if deduplicate:
        return list(dict.fromkeys(cleaned))
    return cleaned


def mask_to_prefix_len(
    mask_val: str | int | float | None,
    *,
    allow_hostmask: bool = False,
    allow_prefix_int: bool = True,
    max_prefix_len: int = 32,
) -> int | None:
    """Convert a dotted-quad IPv4 netmask or prefix length (`0..max_prefix_len`) into an integer prefix length.

    By default only contiguous IPv4 netmasks (e.g. `'255.255.255.0'`) and prefix lengths `0..32`
    are accepted; wildcard/hostmasks such as `'0.0.0.255'` return `None` unless `allow_hostmask=True`.
    Pass `max_prefix_len=128` for IPv6 prefix lengths (`0..128`); dotted-quad netmasks are only
    accepted when `max_prefix_len == 32`.
    Integral floats (e.g. `24.0`) are accepted when `allow_prefix_int=True`.
    """
    if mask_val is None or mask_val == "" or isinstance(mask_val, bool):
        return None
    if isinstance(mask_val, int):
        return mask_val if allow_prefix_int and 0 <= mask_val <= max_prefix_len else None
    if isinstance(mask_val, float):
        if not allow_prefix_int or not mask_val.is_integer():
            return None
        plen = int(mask_val)
        return plen if 0 <= plen <= max_prefix_len else None
    clean = str(mask_val).strip()
    if not clean:
        return None
    if clean.isdigit():
        if not allow_prefix_int:
            return None
        plen = int(clean)
        return plen if 0 <= plen <= max_prefix_len else None
    if max_prefix_len != 32:
        return None
    try:
        mask_int = int(ipaddress.IPv4Address(clean))
    except ValueError:
        return None
    inv = MAX_IPV4_INT ^ mask_int
    if (inv & (inv + 1)) == 0:
        return 32 - inv.bit_length()
    if allow_hostmask and (mask_int & (mask_int + 1)) == 0:
        return 32 - mask_int.bit_length()
    return None


def prefix_len_to_mask(prefix_len: int | str | None) -> str | None:
    """Convert an integer prefix length (`0..32`) into a dotted-quad IPv4 subnet mask string."""
    if prefix_len is None or isinstance(prefix_len, bool):
        return None
    try:
        plen = int(prefix_len)
    except (TypeError, ValueError):
        return None
    if plen < 0 or plen > 32:
        return None
    mask_int = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0
    return ".".join(str((mask_int >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def ip_int_to_hex(val: int) -> str:
    """Encode an IPv4 or IPv6 integer (`0..MAX_IPV6_INT`) as a 32-char zero-padded lowercase hex string."""
    return f"{int(val):032x}"


def effective_range_prefix_len(ip_first_int: int, ip_last_int: int, *, bits: int = 32) -> int:
    """Compute an effective specificity (`0..bits`) from an IPv4 or IPv6 integer interval span."""
    span = max(0, ip_last_int - ip_first_int)
    if span == 0:
        return bits
    return max(0, bits - span.bit_length())


def _object_ipv4_interval(obj: CPObject) -> IPInterval | None:
    """Extract an IPv4 `IPInterval` from `obj` if valid IPv4 host/network/range attributes are present."""
    if obj.ipv4_address:
        try:
            val = int(ipaddress.IPv4Address(obj.ipv4_address.strip()))
            return IPInterval(ip_version=4, lo=val, hi=val, prefix_len=32)
        except ValueError:
            return None

    if obj.subnet4:
        mask_part: str | int | None = obj.mask_length4 if obj.mask_length4 is not None else obj.subnet_mask
        if mask_part is not None:
            plen = mask_to_prefix_len(mask_part)
            if plen is None:
                return None
            cidr_str = f"{obj.subnet4.strip()}/{plen}"
        else:
            cidr_str = obj.subnet4.strip()
        try:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
            return IPInterval(
                ip_version=4,
                lo=int(net.network_address),
                hi=int(net.broadcast_address),
                prefix_len=net.prefixlen,
            )
        except ValueError:
            return None

    if obj.ipv4_address_first and obj.ipv4_address_last:
        try:
            first_int = int(ipaddress.IPv4Address(obj.ipv4_address_first.strip()))
            last_int = int(ipaddress.IPv4Address(obj.ipv4_address_last.strip()))
            lo = min(first_int, last_int)
            hi = max(first_int, last_int)
            return IPInterval(ip_version=4, lo=lo, hi=hi, prefix_len=effective_range_prefix_len(lo, hi, bits=32))
        except ValueError:
            return None

    return None


def _object_ipv6_interval(obj: CPObject) -> AddressSpan | None:
    """Extract an IPv6 `AddressSpan` from `obj` if valid IPv6 host/network/range attributes are present."""
    if obj.ipv6_address:
        raw_ip6 = strip_ipv6_scope(obj.ipv6_address)
        try:
            if "/" in raw_ip6:
                net6 = ipaddress.IPv6Network(raw_ip6, strict=False)
                return AddressSpan(
                    ip_version=6,
                    lo=int(net6.network_address),
                    hi=int(net6.broadcast_address),
                    prefix_len=net6.prefixlen,
                )
            val = int(ipaddress.IPv6Address(raw_ip6))
            return AddressSpan(ip_version=6, lo=val, hi=val, prefix_len=128)
        except (ValueError, ValidationError):
            return None

    subnet6 = getattr(obj, "subnet6", None)
    if subnet6:
        sub6_clean = strip_ipv6_scope(str(subnet6))
        mask6 = getattr(obj, "mask_length6", None)
        if mask6 is not None:
            plen6 = mask_to_prefix_len(mask6, max_prefix_len=128)
            if plen6 is None:
                return None
            cidr_str = f"{sub6_clean}/{plen6}"
        else:
            cidr_str = sub6_clean
        try:
            net6 = ipaddress.IPv6Network(cidr_str, strict=False)
            return AddressSpan(
                ip_version=6,
                lo=int(net6.network_address),
                hi=int(net6.broadcast_address),
                prefix_len=net6.prefixlen,
            )
        except (ValueError, ValidationError):
            return None

    first6 = getattr(obj, "ipv6_address_first", None)
    last6 = getattr(obj, "ipv6_address_last", None)
    if first6 and last6:
        try:
            first_int = int(ipaddress.IPv6Address(strip_ipv6_scope(str(first6))))
            last_int = int(ipaddress.IPv6Address(strip_ipv6_scope(str(last6))))
            lo = min(first_int, last_int)
            hi = max(first_int, last_int)
            return AddressSpan(ip_version=6, lo=lo, hi=hi, prefix_len=effective_range_prefix_len(lo, hi, bits=128))
        except (ValueError, ValidationError):
            return None

    return None


def object_ip_bounds(obj: CPObject) -> list[AddressSpan]:
    """Return address-family-tagged `AddressSpan` bounds for IPv4, IPv6, or dual-stack `CPObject` entries."""
    intervals: list[AddressSpan] = []
    v4 = _object_ipv4_interval(obj)
    if v4 is not None:
        intervals.append(v4)
    v6 = _object_ipv6_interval(obj)
    if v6 is not None:
        intervals.append(v6)
    return intervals


def object_ipv4_bounds(obj: CPObject) -> tuple[int, int] | None:
    """Return `(min_ip_int, max_ip_int)` for an IPv4 `host`, `network`, or `address-range` `CPObject`."""
    iv4 = _object_ipv4_interval(obj)
    return (iv4.lo, iv4.hi) if iv4 is not None else None


def parse_ip_interval(cidr_or_range: str) -> AddressSpan | None:
    """Parse an IPv4 or IPv6 address, CIDR, or `first-last` range (stripping `%scope`) into an `AddressSpan`."""
    raw = cidr_or_range.strip()
    if not raw or raw == "*":
        return None
    if "-" in raw and "/" not in raw:
        parts = raw.split("-", 1)
        left, right = strip_ipv6_scope(parts[0]), strip_ipv6_scope(parts[1])
        try:
            ip1 = ipaddress.ip_address(left)
            ip2 = ipaddress.ip_address(right)
            if ip1.version == ip2.version:
                lo = min(int(ip1), int(ip2))
                hi = max(int(ip1), int(ip2))
                bits = 128 if ip1.version == 6 else 32
                ver: Literal[4, 6] = 6 if ip1.version == 6 else 4
                return AddressSpan(
                    ip_version=ver,
                    lo=lo,
                    hi=hi,
                    prefix_len=effective_range_prefix_len(lo, hi, bits=bits),
                )
        except (ValueError, ValidationError):
            pass
    clean = strip_ipv6_scope(raw)
    if not clean or clean == "*":
        return None
    if clean.lower() == "default" or clean == "0.0.0.0/0":
        return AddressSpan(ip_version=4, lo=0, hi=MAX_IPV4_INT, prefix_len=0)
    if clean == "::/0":
        return AddressSpan(ip_version=6, lo=0, hi=MAX_IPV6_INT, prefix_len=0)
    try:
        net = ipaddress.ip_network(clean, strict=False)
        ver_net: Literal[4, 6] = 6 if net.version == 6 else 4
        return AddressSpan(
            ip_version=ver_net,
            lo=int(net.network_address),
            hi=int(net.broadcast_address),
            prefix_len=net.prefixlen,
        )
    except (ValueError, ValidationError):
        return None


def parse_cidr_or_range_bounds(
    cidr_or_range: str,
    *,
    allow_ipv6: bool = False,
) -> tuple[int, int, int] | None:
    """Parse a CIDR (`10.0.0.0/24`), single IP (`10.0.0.1`), or range (`10.0.0.1-10.0.0.10`) into `(lo, hi, prefix_len)`.

    IPv6 is rejected unless `allow_ipv6=True` so IPv4-only topology callers never mix 32-bit and 128-bit spaces.
    """
    interval = parse_ip_interval(cidr_or_range)
    if interval is None:
        return None
    if interval.ip_version == 6 and not allow_ipv6:
        return None
    return interval.lo, interval.hi, interval.prefix_len


_TRUTHY_FLAG_STRINGS: Final[frozenset[str]] = frozenset({"true", "1", "yes", "on", "enabled"})
_FALSY_FLAG_STRINGS: Final[frozenset[str]] = frozenset({"", "false", "0", "no", "off", "disabled", "none"})


@overload
def parse_bool_flag(val: Any, *, default: bool) -> bool: ...


@overload
def parse_bool_flag(val: Any, *, default: bool | None = None) -> bool | None: ...


def parse_bool_flag(val: Any, *, default: bool | None = None) -> bool | None:
    """Parse a Check Point boolean flag strictly without truthy-string traps (`REQ-RULE-019` / `REQ-REPORT-016`).

    Accepts `bool` (pass-through), numeric `0`/`1`-style values (`bool(val)`), and canonical
    boolean strings (`"true"`/`"false"`/`"yes"`/`"no"`/`"on"`/`"off"`/`"enabled"`/`"disabled"`/
    `"1"`/`"0"`/`"none"`/`""`, case-insensitive with surrounding whitespace stripped). Every
    unrecognized value (`None`, objects, unknown strings) returns `default`, which is `None`
    unless supplied, preserving the tri-state fallback callers such as `_is_global_layer()` rely on.
    """
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in _TRUTHY_FLAG_STRINGS:
            return True
        if norm in _FALSY_FLAG_STRINGS:
            return False
    return default


def escape_markdown_cell(val: Any) -> str:
    """Escape HTML tags, newlines, backslashes, pipes, and Markdown link/code delimiters in table cells."""
    if val is None:
        return ""
    raw = ", ".join(str(x) for x in val) if isinstance(val, list) else str(val)
    escaped = html.escape(raw, quote=False)
    return (
        escaped.replace("\\", "\\\\")
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("`", "\\`")
    )


def escape_markdown_code(val: Any) -> str:
    """Neutralize newlines, backticks, and GFM table pipes inside inline Markdown code spans without mangling paths."""
    if val is None:
        return ""
    cleaned = str(val).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("`", "'")
    return re.sub(r"(\\*)\|", lambda m: (m.group(1) * 2) + r"\|", cleaned)


__all__ = [
    "AddressSpan",
    "IPInterval",
    "MAX_IPV4_INT",
    "MAX_IPV6_INT",
    "READONLY_EXACT_COMMANDS",
    "UUID_RE",
    "canonicalize_cidr_or_range",
    "canonicalize_host",
    "canonicalize_ip_str",
    "canonicalize_ipv6",
    "effective_range_prefix_len",
    "escape_markdown_cell",
    "escape_markdown_code",
    "format_composite_id",
    "format_host_attr_for_url",
    "ip_int_to_hex",
    "is_ip_literal",
    "is_readonly_command",
    "is_retryable_readonly_command",
    "is_uuid",
    "mask_to_prefix_len",
    "normalize_str_sequence",
    "object_ip_bounds",
    "object_ipv4_bounds",
    "parse_bool_flag",
    "parse_cidr_or_range_bounds",
    "parse_composite_id",
    "parse_ip_interval",
    "prefix_len_to_mask",
    "strip_ipv6_scope",
    "validate_command_name",
]
