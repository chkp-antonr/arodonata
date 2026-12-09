"""Unit tests for CPCRUD shorthand expression parsing (`src/arodonata/cpcrud/expressions.py`)."""

from __future__ import annotations

import pytest

from arodonata.core.errors import ValidationError
from arodonata.cpcrud import (
    NamingPrefixes,
    expand_group_expression,
    normalize_wildcard_domain,
    parse_app_site_expression,
    parse_group_expression,
    parse_object_expression,
    parse_range_token,
    parse_service_expression,
    validate_template,
    wildcard_domain_to_cp_regex_urls,
)


@pytest.mark.spec("SCN-CPCRUD-002-1", "SCN-CPCRUD-002-4")
def test_parse_object_expression_hosts_networks_ranges_and_domains() -> None:
    """Hosts, CIDRs, full/compressed ranges, and `.domain` expressions parse under default and customer profiles."""
    default_prefixes = NamingPrefixes()
    custom_prefixes = NamingPrefixes(
        address_range="Range_",
        range_separator="_",
        compress_range_same_subnet=True,
        group="",
        group_suffix="_Grp",
        app_site="Site_",
        app_site_wildcard_marker="_",
    )

    # Hosts (IPv4, prefixed IPv4, IPv6)
    assert parse_object_expression("10.1.1.1") == {
        "type": "host",
        "name": "Host_10.1.1.1",
        "ipv4-address": "10.1.1.1",
    }
    assert parse_object_expression("Host_10.1.1.2") == {
        "type": "host",
        "name": "Host_10.1.1.2",
        "ipv4-address": "10.1.1.2",
    }
    assert parse_object_expression("2001:db8::1") == {
        "type": "host",
        "name": "Host_2001_db8__1",
        "ipv6-address": "2001:db8::1",
    }

    # Networks (CIDR and Net_* prefixed)
    assert parse_object_expression("10.1.1.0/24") == {
        "type": "network",
        "name": "Net_10.1.1.0_24",
        "subnet4": "10.1.1.0",
        "mask-length4": 24,
    }
    assert parse_object_expression("Net_10.2.0.0_16") == {
        "type": "network",
        "name": "Net_10.2.0.0_16",
        "subnet4": "10.2.0.0",
        "mask-length4": 16,
    }

    # Ranges (full, compressed shorthand, prefixed)
    assert parse_range_token("10.1.1.1-9") == ("10.1.1.1", "10.1.1.9")
    assert parse_range_token("10.1.1.1-10.1.1.9") == ("10.1.1.1", "10.1.1.9")
    assert parse_range_token("Range_10.1.1.1_9", prefixes=custom_prefixes) == ("10.1.1.1", "10.1.1.9")
    assert parse_range_token("IPR_10.1.1.1-10.1.2.9", prefixes=default_prefixes) == ("10.1.1.1", "10.1.2.9")

    assert parse_object_expression("10.1.1.1-9", prefixes=default_prefixes) == {
        "type": "address-range",
        "name": "IPR_10.1.1.1-10.1.1.9",
        "ipv4-address-first": "10.1.1.1",
        "ipv4-address-last": "10.1.1.9",
    }
    assert parse_object_expression("10.1.1.1-9", prefixes=custom_prefixes) == {
        "type": "address-range",
        "name": "Range_10.1.1.1_9",
        "ipv4-address-first": "10.1.1.1",
        "ipv4-address-last": "10.1.1.9",
    }
    assert parse_object_expression("10.1.1.1-10.1.2.9", prefixes=custom_prefixes) == {
        "type": "address-range",
        "name": "Range_10.1.1.1_10.1.2.9",
        "ipv4-address-first": "10.1.1.1",
        "ipv4-address-last": "10.1.2.9",
    }

    # DNS domain
    assert parse_object_expression(".abc.com") == {
        "type": "dns-domain",
        "name": ".abc.com",
        "is_sub_domain": True,
    }


@pytest.mark.spec("SCN-CPCRUD-002-3")
def test_parse_app_site_expressions_wildcards_and_multi_domain() -> None:
    """Wildcard `*domain`, `*.domain`, and `SiteName(*d1, *.d2)` produce Check Point-safe names and regex URLs."""
    assert normalize_wildcard_domain("*chinacloudapi.cn") == "chinacloudapi.cn"
    assert normalize_wildcard_domain("*.chinacloudapi.cn") == "chinacloudapi.cn"
    assert wildcard_domain_to_cp_regex_urls("*chinacloudapi.cn") == [
        r"\/chinacloudapi\.cn",
        r"\.chinacloudapi\.cn",
    ]
    assert wildcard_domain_to_cp_regex_urls("*.my-app.example.com") == [
        r"\/my-app\.example\.com",
        r"\.my-app\.example\.com",
    ]

    expected = {
        "type": "application-site",
        "name": "Site__chinacloudapi.cn",
        "primary-category": "Custom_Application_Site",
        "urls-defined-as-regular-expression": True,
        "url-list": [r"\/chinacloudapi\.cn", r"\.chinacloudapi\.cn"],
    }
    assert parse_app_site_expression("*chinacloudapi.cn") == expected
    assert parse_app_site_expression("*.chinacloudapi.cn") == expected
    assert parse_object_expression("*chinacloudapi.cn") == expected
    assert parse_object_expression("*.chinacloudapi.cn") == expected

    multi = parse_app_site_expression("Site_ChinaCloud(*chinacloudapi.cn, *.partner.cn)")
    assert multi == {
        "type": "application-site",
        "name": "Site_ChinaCloud",
        "primary-category": "Custom_Application_Site",
        "urls-defined-as-regular-expression": True,
        "url-list": [
            r"\/chinacloudapi\.cn",
            r"\.chinacloudapi\.cn",
            r"\/partner\.cn",
            r"\.partner\.cn",
        ],
    }
    assert parse_object_expression("Site_ChinaCloud(*chinacloudapi.cn, *.partner.cn)") == multi

    plain_site = parse_app_site_expression("Site_Static(https://portal.example.com, api.example.com)")
    assert plain_site == {
        "type": "application-site",
        "name": "Site_Static",
        "primary-category": "Custom_Application_Site",
        "urls-defined-as-regular-expression": False,
        "url-list": ["https://portal.example.com", "api.example.com"],
    }


def test_parse_service_and_group_expressions_and_validate_template() -> None:
    """Service and inline group expressions produce valid CPCRUD template dicts accepted by `validate_template`."""
    custom_prefixes = NamingPrefixes(
        address_range="Range_",
        range_separator="_",
        compress_range_same_subnet=True,
        group="",
        group_suffix="_Grp",
    )

    tcp_svc = parse_service_expression("tcp/8443")
    udp_svc = parse_service_expression("5353/udp")
    tcp_rng = parse_service_expression("TCP_8080-8090")
    icmp_svc = parse_service_expression("icmp/8/0")
    icmp_short = parse_service_expression("ICMP_8")

    assert tcp_svc == {"type": "service-tcp", "name": "TCP_8443", "port": "8443"}
    assert udp_svc == {"type": "service-udp", "name": "UDP_5353", "port": "5353"}
    assert tcp_rng == {"type": "service-tcp", "name": "TCP_8080-8090", "port": "8080-8090"}
    assert icmp_svc == {"type": "service-icmp", "name": "ICMP_8_0", "icmp-type": 8, "icmp-code": 0}
    assert icmp_short == {"type": "service-icmp", "name": "ICMP_8", "icmp-type": 8}

    objs, grp = expand_group_expression(
        "AppAccess(10.1.1.1, 10.1.1.0/24, 10.1.1.2-9, Existing_Host)",
        prefixes=custom_prefixes,
    )
    assert grp == {
        "type": "group",
        "name": "AppAccess_Grp",
        "members": ["Host_10.1.1.1", "Net_10.1.1.0_24", "Range_10.1.1.2_9", "Existing_Host"],
    }
    assert [o["name"] for o in objs] == ["Host_10.1.1.1", "Net_10.1.1.0_24", "Range_10.1.1.2_9"]

    # Already-suffixed group expression avoids double suffixing
    assert parse_group_expression("AppAccess_Grp(10.1.1.1)", prefixes=custom_prefixes) == {
        "type": "group",
        "name": "AppAccess_Grp",
        "members": ["Host_10.1.1.1"],
    }

    # Schema compatibility check for all generated dicts
    template = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            *objs,
            parse_object_expression(".abc.com", prefixes=custom_prefixes),
            parse_object_expression("*chinacloudapi.cn", prefixes=custom_prefixes),
        ],
        "services": [tcp_svc, udp_svc, tcp_rng, icmp_svc, icmp_short],
        "groups": [grp],
    }
    assert validate_template(template) == []


@pytest.mark.parametrize(
    ("fn", "bad_input"),
    [
        (parse_range_token, ""),
        (parse_range_token, "Net_10.1.1.0_24"),
        (parse_range_token, "Host_10.1.1.1"),
        (parse_range_token, "10.1.1.0/24"),
        (parse_range_token, "10.1.1.10-5"),
        (parse_range_token, "10.1.1.1-256"),
        (parse_range_token, "10.1.2.1-10.1.1.1"),
        (normalize_wildcard_domain, ""),
        (normalize_wildcard_domain, "*"),
        (normalize_wildcard_domain, "*localhost"),
        (normalize_wildcard_domain, "sub.*.example.com"),
        (parse_app_site_expression, "SiteName()"),
        (parse_app_site_expression, "SiteName(*a.com, plain.com)"),
        (parse_app_site_expression, "Bad*Name(*a.com)"),
        (parse_service_expression, "tcp/0"),
        (parse_service_expression, "tcp/70000"),
        (parse_service_expression, "tcp/9000-8000"),
        (parse_service_expression, "icmp/300"),
        (parse_service_expression, "sctp/80"),
        (parse_group_expression, "EmptyGroup()"),
        (parse_group_expression, "Group(10.1.1.1, )"),
        (parse_object_expression, ""),
        (parse_object_expression, "10.1.1.5/24"),
        (parse_object_expression, ".invalid_single_label"),
        (parse_object_expression, "not_an_ip_or_expr"),
    ],
)
def test_expression_parsers_reject_invalid_inputs(fn: object, bad_input: str) -> None:
    """All invalid shorthand expressions raise `ValidationError` cleanly."""
    with pytest.raises(ValidationError):
        fn(bad_input)  # type: ignore[operator]


def test_nested_inline_groups_and_site_group_disambiguation() -> None:
    """Nested inline groups preserve leaf member specs and `Site_*` host groups are not misrouted."""
    nested_objs, outer_grp = expand_group_expression("Outer(Inner(10.1.1.1), 10.2.2.2)")
    assert outer_grp == {"type": "group", "name": "grpOuter", "members": ["grpInner", "Host_10.2.2.2"]}
    assert [o["name"] for o in nested_objs] == ["Host_10.1.1.1", "grpInner", "Host_10.2.2.2"]
    assert nested_objs[1] == {"type": "group", "name": "grpInner", "members": ["Host_10.1.1.1"]}

    # Parenthesized Site_* containing IP hosts must parse as a group, not an application-site
    grp_default = parse_object_expression("Site_A_Servers(10.1.1.1, 10.1.1.2)")
    assert grp_default == {"type": "group", "name": "grpSite_A_Servers", "members": ["Host_10.1.1.1", "Host_10.1.1.2"]}

    custom_pref = NamingPrefixes(app_site="App_", group="", group_suffix="_Grp")
    grp_custom = parse_object_expression("Site_A_Servers(10.1.1.1, 10.1.1.2)", prefixes=custom_pref)
    assert grp_custom == {"type": "group", "name": "Site_A_Servers_Grp", "members": ["Host_10.1.1.1", "Host_10.1.1.2"]}

    # Explicit URL scheme or configured app_site prefix with domain/URL arguments still parses as application-site
    site_url = parse_object_expression("PortalSite(https://portal.example.com)")
    assert site_url["type"] == "application-site"
    assert site_url["url-list"] == ["https://portal.example.com"]


@pytest.mark.spec("SCN-CPCRUD-026-1")
def test_custom_name_shorthand_for_objects_and_services() -> None:
    """`<CustomName>:<Value>` assigns explicit names across hosts, ranges, networks, wildcard app-sites, and services."""
    host_v4 = parse_object_expression("MyHost:10.1.1.1")
    host_v6 = parse_object_expression("MyHostV6:2001:db8::1")
    rng_short = parse_object_expression("MyRange:192.168.1.1-3")
    rng_full = parse_object_expression("MyRange:192.168.1.1-192.168.1.3")
    net_cidr = parse_object_expression("MyNet:10.1.1.0/24")
    site_star = parse_object_expression("MySite:*example.com")
    site_stardot = parse_object_expression("MySite:*.example.com")

    assert host_v4 == {"type": "host", "name": "MyHost", "ipv4-address": "10.1.1.1"}
    assert host_v6 == {"type": "host", "name": "MyHostV6", "ipv6-address": "2001:db8::1"}
    assert rng_short == {
        "type": "address-range",
        "name": "MyRange",
        "ipv4-address-first": "192.168.1.1",
        "ipv4-address-last": "192.168.1.3",
    }
    assert rng_full == rng_short
    assert net_cidr == {"type": "network", "name": "MyNet", "subnet4": "10.1.1.0", "mask-length4": 24}
    assert site_star == {
        "type": "application-site",
        "name": "MySite",
        "primary-category": "Custom_Application_Site",
        "urls-defined-as-regular-expression": True,
        "url-list": [r"\/example\.com", r"\.example\.com"],
    }
    assert site_stardot == site_star

    svc_https_slash = parse_service_expression("MyHTTPS:tcp/8443")
    svc_https_under = parse_service_expression("MyHTTPS:tcp_8443")
    svc_dns = parse_service_expression("MyDNS:udp/53")
    svc_dns_under = parse_service_expression("MyDNS:udp_53")
    svc_ping = parse_service_expression("MyPing:icmp/8")
    svc_ping_code = parse_service_expression("MyPing:icmp/8/0")
    svc_ping_under = parse_service_expression("MyPing:icmp_8_0")

    assert svc_https_slash == {"type": "service-tcp", "name": "MyHTTPS", "port": "8443"}
    assert svc_https_under == svc_https_slash
    assert svc_dns == {"type": "service-udp", "name": "MyDNS", "port": "53"}
    assert svc_dns_under == svc_dns
    assert svc_ping == {"type": "service-icmp", "name": "MyPing", "icmp-type": 8}
    assert svc_ping_code == {"type": "service-icmp", "name": "MyPing", "icmp-type": 8, "icmp-code": 0}
    assert svc_ping_under == svc_ping_code

    template = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [host_v4, host_v6, rng_short, net_cidr, site_star],
        "services": [svc_https_slash, svc_dns, svc_ping, svc_ping_code],
    }
    assert validate_template(template) == []


@pytest.mark.spec("SCN-CPCRUD-026-2")
def test_expand_group_expression_with_custom_named_and_mixed_members() -> None:
    """`expand_group_expression` and `parse_group_expression` handle mixed custom-named, standard, and existing members."""
    objs, grp = expand_group_expression("AppGrp(MyRange:192.168.1.1-3, Existing_Host, 10.1.1.1)")
    assert grp == {
        "type": "group",
        "name": "grpAppGrp",
        "members": ["MyRange", "Existing_Host", "Host_10.1.1.1"],
    }
    assert objs == [
        {
            "type": "address-range",
            "name": "MyRange",
            "ipv4-address-first": "192.168.1.1",
            "ipv4-address-last": "192.168.1.3",
        },
        {
            "type": "host",
            "name": "Host_10.1.1.1",
            "ipv4-address": "10.1.1.1",
        },
    ]
    assert parse_group_expression("AppGrp(MyRange:192.168.1.1-3, Existing_Host, 10.1.1.1)") == grp
    assert validate_template({"version": 1, "mgmt_name": "mds1", "objects": objs, "groups": [grp]}) == []


@pytest.mark.spec("SCN-CPCRUD-026-3")
def test_custom_name_shorthand_collision_guards_and_invalid_names() -> None:
    """Collision guards preserve IPv6, protocol shorthand, and colon-containing refs while rejecting invalid custom names."""
    # IPv6 literals remain auto-named IPv6 hosts
    assert parse_object_expression("2001:db8::1") == {
        "type": "host",
        "name": "Host_2001_db8__1",
        "ipv6-address": "2001:db8::1",
    }
    assert parse_object_expression("::1") == {
        "type": "host",
        "name": "Host___1",
        "ipv6-address": "::1",
    }
    assert parse_object_expression("fe80::1") == {
        "type": "host",
        "name": "Host_fe80__1",
        "ipv6-address": "fe80::1",
    }
    assert parse_object_expression("Host_2001:db8::1") == {
        "type": "host",
        "name": "Host_2001_db8__1",
        "ipv6-address": "2001:db8::1",
    }

    # Standard protocol shorthand remains auto-named
    assert parse_service_expression("tcp:443") == {"type": "service-tcp", "name": "TCP_443", "port": "443"}
    assert parse_service_expression("udp:53") == {"type": "service-udp", "name": "UDP_53", "port": "53"}
    assert parse_service_expression("icmp:8") == {"type": "service-icmp", "name": "ICMP_8", "icmp-type": 8}
    assert parse_service_expression("icmp:8:0") == {
        "type": "service-icmp",
        "name": "ICMP_8_0",
        "icmp-type": 8,
        "icmp-code": 0,
    }

    # Colon-containing existing references whose RHS is not a shorthand expression fall back cleanly inside groups
    objs, grp = expand_group_expression("LegacyGrp(Legacy:WebServer, MyHost:10.1.1.1)")
    assert grp == {"type": "group", "name": "grpLegacyGrp", "members": ["Legacy:WebServer", "MyHost"]}
    assert objs == [{"type": "host", "name": "MyHost", "ipv4-address": "10.1.1.1"}]

    # URLs, invalid custom names, reserved keywords, nested custom names, and custom-named dns-domain are rejected
    for bad_obj in (
        "https://example.com",
        "http://10.1.1.1",
        ":10.1.1.1",
        "   :10.1.1.1",
        "My Host:10.1.1.1",
        "MyHost :10.1.1.1",
        "MyHost: 10.1.1.1",
        ".bad:10.1.1.1",
        "bad/name:10.1.1.1",
        "bad*name:10.1.1.1",
        "bad(name):10.1.1.1",
        "tcp:10.1.1.1",
        "UDP:10.1.1.1",
        "icmp:10.1.1.1",
        "MyDom:.example.com",
        "A:B:10.1.1.1",
        "Legacy:NotAnIp",
    ):
        with pytest.raises(ValidationError):
            parse_object_expression(bad_obj)

    for bad_svc in (
        "https://example.com",
        ":tcp/443",
        "My Svc:tcp/443",
        "MySvc: tcp/443",
        ".bad:tcp/443",
        "bad/name:tcp/443",
        "bad*name:tcp/443",
        "bad(name):tcp/443",
        "tcp:tcp/443",
        "udp:udp/53",
        "icmp:icmp/8",
        "icmp_bad",
        "MySvc:not_a_service",
    ):
        with pytest.raises(ValidationError):
            parse_service_expression(bad_svc)


@pytest.mark.spec("SCN-CPCRUD-028-1")
def test_ipv6_cidr_range_custom_names_and_inline_groups() -> None:
    """SCN-CPCRUD-028-1: Shorthand parsers handle IPv6 CIDRs, IPv6 ranges, custom names, and inline groups without colon collisions."""
    assert parse_object_expression("2001:db8::/32") == {
        "type": "network",
        "name": "Net_2001_db8___32",
        "subnet6": "2001:db8::",
        "mask-length6": 32,
    }
    assert parse_object_expression("Net_2001_db8___32") == {
        "type": "network",
        "name": "Net_2001_db8___32",
        "subnet6": "2001:db8::",
        "mask-length6": 32,
    }
    assert parse_range_token("2001:db8::1-2001:db8::ff") == ("2001:db8::1", "2001:db8::ff")
    assert parse_range_token("IPR_2001_db8__1-2001_db8__ff") == ("2001:db8::1", "2001:db8::ff")
    assert parse_object_expression("2001:db8::1-2001:db8::ff") == {
        "type": "address-range",
        "name": "IPR_2001_db8__1-2001_db8__ff",
        "ipv6-address-first": "2001:db8::1",
        "ipv6-address-last": "2001:db8::ff",
    }

    assert parse_object_expression("MyNet6:2001:db8::/32") == {
        "type": "network",
        "name": "MyNet6",
        "subnet6": "2001:db8::",
        "mask-length6": 32,
    }
    assert parse_object_expression("MyRange6:2001:db8::1-2001:db8::ff") == {
        "type": "address-range",
        "name": "MyRange6",
        "ipv6-address-first": "2001:db8::1",
        "ipv6-address-last": "2001:db8::ff",
    }

    members, grp = expand_group_expression("Grp6(2001:db8::/32, MyHost6:2001:db8::1)")
    assert grp == {"type": "group", "name": "grpGrp6", "members": ["Net_2001_db8___32", "MyHost6"]}
    assert members == [
        {"type": "network", "name": "Net_2001_db8___32", "subnet6": "2001:db8::", "mask-length6": 32},
        {"type": "host", "name": "MyHost6", "ipv6-address": "2001:db8::1"},
    ]

    for bad_v6 in ("2001:db8::ff-2001:db8::1", "2001:db8::1/32", "2001:db8::1-9"):
        with pytest.raises(ValidationError):
            parse_object_expression(bad_v6)


@pytest.mark.spec("SCN-CPCRUD-028-2")
def test_naming_prefixes_ipv6_sanitization_and_icmp6_env_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-CPCRUD-028-2: NamingPrefixes sanitizes IPv6 colons in ranges and configures icmp6 prefix/aliases/env vars."""
    from arodonata.core.config import ArodonataSettings

    prefixes = NamingPrefixes()
    assert prefixes.icmp6 == "ICMP6_"
    assert prefixes.format_host("2001:db8::1") == "Host_2001_db8__1"
    assert prefixes.format_network("2001:db8::", 32) == "Net_2001_db8___32"
    assert prefixes.format_address_range("2001:db8::1", "2001:db8::ff") == "IPR_2001_db8__1-2001_db8__ff"
    assert prefixes.format_icmp6(128) == "ICMP6_128"
    assert prefixes.format_icmp6(128, 0) == "ICMP6_128_0"

    mapped = NamingPrefixes.from_mapping({"service-icmp6": "V6ICMP_"})
    assert mapped.icmp6 == "V6ICMP_"
    assert mapped.format_icmp6(128, 0) == "V6ICMP_128_0"

    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_ICMP6", "ENV_ICMP6_")
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    assert settings.cpcrud_naming_prefixes.icmp6 == "ENV_ICMP6_"


@pytest.mark.spec("SCN-CPCRUD-028-3")
def test_service_shorthand_icmp6_and_reserved_keywords() -> None:
    """SCN-CPCRUD-028-3: parse_service_expression parses icmp6/icmpv6 shorthands and rejects reserved custom names."""
    assert parse_service_expression("icmp6/128") == {
        "type": "service-icmp6",
        "name": "ICMP6_128",
        "icmp-type": 128,
    }
    assert parse_service_expression("icmp6/128/0") == {
        "type": "service-icmp6",
        "name": "ICMP6_128_0",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    assert parse_service_expression("icmp6:128") == {
        "type": "service-icmp6",
        "name": "ICMP6_128",
        "icmp-type": 128,
    }
    assert parse_service_expression("icmp6:128:0") == {
        "type": "service-icmp6",
        "name": "ICMP6_128_0",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    assert parse_service_expression("icmpv6/128/0") == {
        "type": "service-icmp6",
        "name": "ICMP6_128_0",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    assert parse_service_expression("ICMP6_128_0") == {
        "type": "service-icmp6",
        "name": "ICMP6_128_0",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    assert parse_service_expression("MyPing6:icmp6/128/0") == {
        "type": "service-icmp6",
        "name": "MyPing6",
        "icmp-type": 128,
        "icmp-code": 0,
    }

    for bad_svc6 in ("icmp6:tcp/443", "icmpv6:tcp/443", "icmp6/256", "icmp6_bad"):
        with pytest.raises(ValidationError):
            parse_service_expression(bad_svc6)


@pytest.mark.spec("SCN-CPCRUD-029-3")
def test_prefixed_custom_service_expressions_parse_cleanly_while_invalid_bare_rejected() -> None:
    """SCN-CPCRUD-029-3: Prefixed custom names (`TCP_App:tcp/8443`, `ICMP6_...`) parse without triggering prefix validation."""
    assert parse_service_expression("TCP_App_HTTPS:tcp/8443") == {
        "type": "service-tcp",
        "name": "TCP_App_HTTPS",
        "port": "8443",
    }
    assert parse_service_expression("UDP_App_DNS:udp/53") == {
        "type": "service-udp",
        "name": "UDP_App_DNS",
        "port": "53",
    }
    assert parse_service_expression("ICMP_Custom:icmp/8/0") == {
        "type": "service-icmp",
        "name": "ICMP_Custom",
        "icmp-type": 8,
        "icmp-code": 0,
    }
    assert parse_service_expression("ICMP6_Custom:icmp6/128/0") == {
        "type": "service-icmp6",
        "name": "ICMP6_Custom",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    assert parse_service_expression("tcp_app:tcp/8080") == {
        "type": "service-tcp",
        "name": "tcp_app",
        "port": "8080",
    }
    assert parse_service_expression("icmpv6_app:icmpv6/128/0") == {
        "type": "service-icmp6",
        "name": "icmpv6_app",
        "icmp-type": 128,
        "icmp-code": 0,
    }
    with pytest.raises(ValidationError):
        parse_service_expression("TCP_70000")
