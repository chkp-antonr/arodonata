"""Unit tests for pure core IPv4/IPv6 primitives (`arodonata.core.primitives`)."""

from __future__ import annotations

import ipaddress

from arodonata.core.models.objects import CPObject
from arodonata.core.primitives import (
    MAX_IPV4_INT,
    MAX_IPV6_INT,
    IPInterval,
    canonicalize_ip_str,
    canonicalize_ipv6,
    effective_range_prefix_len,
    mask_to_prefix_len,
    object_ip_bounds,
    object_ipv4_bounds,
    parse_cidr_or_range_bounds,
    parse_ip_interval,
)


def test_ipv6_constants_and_canonicalization() -> None:
    """Verify `MAX_IPV6_INT` and RFC-5952 canonicalization helpers."""
    assert MAX_IPV6_INT == (1 << 128) - 1
    assert canonicalize_ipv6("2001:0DB8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert canonicalize_ipv6(" [2001:0DB8::0:1] ") == "2001:db8::1"
    assert canonicalize_ipv6("10.0.0.1") is None
    assert canonicalize_ipv6("") is None
    assert canonicalize_ipv6(None) is None

    assert canonicalize_ip_str("2001:0DB8:0000::1") == "2001:db8::1"
    assert canonicalize_ip_str("[2001:0db8::1]") == "2001:db8::1"
    assert canonicalize_ip_str(" 10.0.0.1 ") == "10.0.0.1"
    assert canonicalize_ip_str("  not-an-ip  ") == "not-an-ip"
    assert canonicalize_ip_str(None) == ""


def test_ipv6_mask_and_range_prefix_length() -> None:
    """Verify `mask_to_prefix_len(..., max_prefix_len=128)` and `effective_range_prefix_len(..., bits=128)`."""
    assert mask_to_prefix_len(64, max_prefix_len=128) == 64
    assert mask_to_prefix_len("128", max_prefix_len=128) == 128
    assert mask_to_prefix_len(0.0, max_prefix_len=128) == 0
    assert mask_to_prefix_len(129, max_prefix_len=128) is None
    assert mask_to_prefix_len(-1, max_prefix_len=128) is None
    assert mask_to_prefix_len("255.255.255.0", max_prefix_len=128) is None
    assert mask_to_prefix_len(64) is None

    lo = int(ipaddress.IPv6Address("2001:db8::1"))
    hi = int(ipaddress.IPv6Address("2001:db8::ff"))
    assert effective_range_prefix_len(lo, lo, bits=128) == 128
    assert effective_range_prefix_len(lo, hi, bits=128) == 120


def test_object_ip_bounds_ipv4_ipv6_and_dual_stack() -> None:
    """Verify `object_ip_bounds` for IPv4, IPv6, and dual-stack objects while keeping `object_ipv4_bounds` intact."""
    host_ds = CPObject(
        uid="h-ds",
        name="Host_DS",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
        ipv4_address="10.0.0.5",
        ipv6_address="2001:0DB8::5",
    )
    bounds_ds = object_ip_bounds(host_ds)
    v4_int = int(ipaddress.IPv4Address("10.0.0.5"))
    v6_int = int(ipaddress.IPv6Address("2001:db8::5"))
    assert bounds_ds == [
        IPInterval(ip_version=4, lo=v4_int, hi=v4_int, prefix_len=32),
        IPInterval(ip_version=6, lo=v6_int, hi=v6_int, prefix_len=128),
    ]
    assert object_ipv4_bounds(host_ds) == (v4_int, v4_int)

    net6 = CPObject(
        uid="n-6",
        name="Net_6",
        type="network",
        mgmt_name="mds1",
        domain_name="Corp",
        subnet6="2001:db8::",
        mask_length6=32,
    )
    net6_obj = ipaddress.IPv6Network("2001:db8::/32")
    assert object_ip_bounds(net6) == [
        IPInterval(
            ip_version=6,
            lo=int(net6_obj.network_address),
            hi=int(net6_obj.broadcast_address),
            prefix_len=32,
        )
    ]
    assert object_ipv4_bounds(net6) is None

    bad_net6 = CPObject(
        uid="n-bad",
        name="Net_Bad6",
        type="network",
        mgmt_name="mds1",
        domain_name="Corp",
        subnet6="2001:db8::",
        mask_length6=129,
    )
    assert object_ip_bounds(bad_net6) == []

    rng_ds = CPObject(
        uid="r-ds",
        name="Rng_DS",
        type="address-range",
        mgmt_name="mds1",
        domain_name="Corp",
        ipv4_address_first="10.0.0.10",
        ipv4_address_last="10.0.0.20",
        ipv6_address_first="2001:db8::10",
        ipv6_address_last="2001:db8::20",
    )
    assert [iv.ip_version for iv in object_ip_bounds(rng_ds)] == [4, 6]


def test_parse_cidr_or_range_bounds_and_af_isolation() -> None:
    """Verify AF isolation between IPv4 `10.0.0.1` and IPv6 `::/96`, and `allow_ipv6` gating."""
    assert parse_cidr_or_range_bounds("2001:db8::/32") is None
    assert parse_cidr_or_range_bounds("::1-::ff") is None

    v6_cidr = parse_cidr_or_range_bounds("2001:db8::/32", allow_ipv6=True)
    net6 = ipaddress.IPv6Network("2001:db8::/32")
    assert v6_cidr == (int(net6.network_address), int(net6.broadcast_address), 32)
    assert parse_cidr_or_range_bounds("::/0", allow_ipv6=True) == (0, MAX_IPV6_INT, 0)

    v6_rng = parse_cidr_or_range_bounds("2001:db8::1-2001:db8::ff", allow_ipv6=True)
    assert v6_rng == (
        int(ipaddress.IPv6Address("2001:db8::1")),
        int(ipaddress.IPv6Address("2001:db8::ff")),
        120,
    )

    # IPv4 10.0.0.1 integer equals ::10.0.0.1 inside ::/96, but ip_version isolates them.
    iv4 = parse_ip_interval("10.0.0.1")
    iv6_96 = parse_ip_interval("::/96")
    assert iv4 is not None and iv6_96 is not None
    assert iv4.ip_version == 4
    assert iv6_96.ip_version == 6
    assert iv6_96.lo <= iv4.lo <= iv6_96.hi
    assert iv4.ip_version != iv6_96.ip_version
    assert parse_ip_interval("10.0.0.1-2001:db8::1") is None
    assert parse_ip_interval("*") is None
    assert parse_ip_interval("default") == IPInterval(ip_version=4, lo=0, hi=MAX_IPV4_INT, prefix_len=0)
