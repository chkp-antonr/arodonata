"""Shared Hypothesis strategies and async runner helper for `tests/property/`."""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from hypothesis import strategies as st

from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
    RulebaseType,
    ThreatRuleEntry,
)
from arodonata.core.models.services import CPService
from arodonata.core.models.topology import (
    AnnotationDisposition,
    AntiSpoofingMode,
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyNetworkExclusion,
    TopologySourceType,
    TopologyZone,
)

_SAFE_TOKEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
_FIRST_TOKEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_."

_NAIVE_DATETIMES = st.datetimes(
    min_value=datetime(2020, 1, 1),
    max_value=datetime(2030, 12, 31),
)
_AWARE_OR_NAIVE_DATETIMES = st.one_of(
    _NAIVE_DATETIMES,
    st.datetimes(
        min_value=datetime(2020, 1, 1),
        max_value=datetime(2030, 12, 31),
        timezones=st.just(UTC),
    ),
)

_RULEBASE_TYPES: tuple[RulebaseType, ...] = ("access", "nat", "https", "threat")
_COLORS = ("black", "blue", "crete blue", "dark green", "gold", "orange", "red")
_SYNC_SCOPES = ("objects", "services", "assets", "domains", "rulebase", "topology")
_SYNC_STATUSES = ("idle", "syncing", "ok", "failed")
_TOPOLOGY_SOURCES: tuple[TopologySourceType, ...] = (
    "interface_connected",
    "interface_specific",
    "vpn_domain",
    "vs_static_route",
    "external_interface",
    "connected_route",
    "gaia_static_route",
    "clish_route",
    "bgp_route",
    "ospf_route",
    "manual",
)
_TOPOLOGY_ZONES: tuple[TopologyZone, ...] = ("internal", "external")
_ANTISPOOFING_MODES: tuple[AntiSpoofingMode, ...] = ("prevent", "detect", "off", "unknown")
_DISPOSITIONS: tuple[AnnotationDisposition, ...] = ("confirmed", "standby_dynamic", "ignore", "manual")


def run_async_isolated[T](coro_factory: Callable[[], Awaitable[T]]) -> T:
    """Execute a coroutine in a dedicated event loop created and closed for one example."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro_factory())
    finally:
        pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.run_until_complete(loop.shutdown_asyncgens())
        loop.close()


def safe_names(*, min_size: int = 1, max_size: int = 32) -> st.SearchStrategy[str]:
    """Generate non-empty Check Point-style ASCII identifiers starting cleanly."""
    if min_size <= 1:
        return st.builds(
            lambda first, rest: first + rest,
            st.sampled_from(_FIRST_TOKEN_CHARS),
            st.text(alphabet=_SAFE_TOKEN_CHARS, min_size=0, max_size=max(0, max_size - 1)),
        )
    return st.builds(
        lambda first, rest: first + rest,
        st.sampled_from(_FIRST_TOKEN_CHARS),
        st.text(alphabet=_SAFE_TOKEN_CHARS, min_size=min_size - 1, max_size=max_size - 1),
    )


def uid_strings() -> st.SearchStrategy[str]:
    """Generate canonical UUID strings suitable as Check Point object UIDs."""
    return st.uuids(version=4).map(lambda u: str(uuid.UUID(bytes=u.bytes)))


def domain_names() -> st.SearchStrategy[str]:
    """Generate realistic domain names (excluding blank strings)."""
    return st.one_of(
        st.just("Global"),
        st.just("SMC User"),
        safe_names(min_size=2, max_size=24),
    )


def non_empty_texts(*, max_size: int = 40) -> st.SearchStrategy[str]:
    """Generate printable non-empty strings without NUL or surrogate characters."""
    return st.text(
        alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"),
        min_size=1,
        max_size=max_size,
    )


def json_scalars() -> st.SearchStrategy[str | int | bool]:
    """Generate JSON-safe scalar values."""
    return st.one_of(
        non_empty_texts(max_size=20),
        st.integers(min_value=-1000, max_value=10000),
        st.booleans(),
    )


def json_flat_dicts(*, max_size: int = 4) -> st.SearchStrategy[dict[str, str | int | bool]]:
    """Generate small flat JSON-serializable metadata dictionaries."""
    return st.dictionaries(
        keys=safe_names(min_size=1, max_size=16),
        values=json_scalars(),
        min_size=0,
        max_size=max_size,
    )


@st.composite
def cp_objects(draw: st.DrawFn, *, include_raw_data: bool = False) -> CPObject:
    """Build valid `CPObject` instances across host, network, range, dns-domain, group, and application-site."""
    mgmt = draw(safe_names(min_size=2, max_size=16))
    dom = draw(domain_names())
    uid = draw(uid_strings())
    name = draw(safe_names(min_size=2, max_size=32))
    obj_type = draw(
        st.sampled_from(["host", "network", "address-range", "dns-domain", "group", "application-site", "CpmiHostCkp"])
    )
    ipv4 = str(draw(st.ip_addresses(v=4))) if obj_type in ("host", "CpmiHostCkp") else None
    ipv6 = draw(st.one_of(st.none(), st.ip_addresses(v=6).map(str))) if obj_type == "host" else None
    subnet4 = str(draw(st.ip_addresses(v=4))) if obj_type == "network" else None
    mask4 = draw(st.integers(min_value=8, max_value=32)) if obj_type == "network" else None
    subnet_mask = str(ipaddress.IPv4Network(f"0.0.0.0/{mask4}").netmask) if mask4 is not None else None
    description = draw(st.one_of(st.just(""), non_empty_texts(max_size=60)))
    groups = draw(st.lists(safe_names(min_size=2, max_size=20), max_size=4))
    members = draw(st.lists(uid_strings(), max_size=4)) if obj_type == "group" else []
    tags = draw(st.lists(safe_names(min_size=2, max_size=16), max_size=4))
    primary_cat = draw(st.one_of(st.none(), non_empty_texts(max_size=24))) if obj_type == "application-site" else None
    additional_cats = draw(st.lists(non_empty_texts(max_size=20), max_size=3)) if obj_type == "application-site" else []
    url_list = draw(st.lists(non_empty_texts(max_size=30), max_size=4)) if obj_type == "application-site" else []
    urls_regex = draw(st.one_of(st.none(), st.booleans())) if obj_type == "application-site" else None
    raw_data = draw(json_flat_dicts(max_size=3)) if include_raw_data else {}
    return CPObject(
        uid=uid,
        name=name,
        type=obj_type,
        mgmt_name=mgmt,
        domain_name=dom,
        original_domain=draw(st.one_of(st.none(), domain_names())),
        ipv4_address=ipv4,
        ipv6_address=ipv6,
        subnet4=subnet4,
        mask_length4=mask4,
        subnet_mask=subnet_mask,
        ipv4_address_first="10.0.0.1" if obj_type == "address-range" else None,
        ipv4_address_last="10.0.0.10" if obj_type == "address-range" else None,
        fqdn=f"{name}.example.com" if obj_type == "dns-domain" else None,
        is_sub_domain=draw(st.one_of(st.none(), st.booleans())) if obj_type == "dns-domain" else None,
        primary_category=primary_cat,
        additional_categories=additional_cats,
        url_list=url_list,
        urls_defined_as_regular_expression=urls_regex,
        description=description,
        groups=groups,
        members=members,
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=40))),
        color=draw(st.one_of(st.none(), st.sampled_from(_COLORS))),
        tags=tags,
        nat_settings=draw(json_flat_dicts(max_size=2)),
        raw_data=raw_data,
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def cp_services(draw: st.DrawFn) -> CPService:
    """Build valid `CPService` instances."""
    svc_type = draw(st.sampled_from(["service-tcp", "service-udp", "service-icmp", "service-other", "service-group"]))
    return CPService(
        uid=draw(uid_strings()),
        name=draw(safe_names(min_size=2, max_size=24)),
        type=svc_type,
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        original_domain=draw(st.one_of(st.none(), domain_names())),
        port=str(draw(st.integers(min_value=1, max_value=65535)))
        if svc_type in ("service-tcp", "service-udp")
        else None,
        protocol=draw(st.one_of(st.none(), st.sampled_from(["TCP", "UDP", "ICMP"]))),
        icmp_type=draw(st.integers(min_value=0, max_value=255)) if svc_type == "service-icmp" else None,
        icmp_code=draw(st.integers(min_value=0, max_value=255)) if svc_type == "service-icmp" else None,
        members=draw(st.lists(uid_strings(), max_size=3)) if svc_type == "service-group" else [],
        session_timeout=draw(st.one_of(st.none(), st.integers(min_value=10, max_value=86400))),
        match_for_any=draw(st.one_of(st.none(), st.booleans())),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=40))),
        color=draw(st.one_of(st.none(), st.sampled_from(_COLORS))),
        tags=draw(st.lists(safe_names(min_size=2, max_size=16), max_size=3)),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def assets(draw: st.DrawFn) -> Asset:
    """Build valid `Asset` instances."""
    mgmt = draw(safe_names(min_size=2, max_size=16))
    dom = draw(domain_names())
    return Asset(
        uid=draw(uid_strings()),
        name=draw(safe_names(min_size=2, max_size=24)),
        type=draw(
            st.sampled_from(["simple-gateway", "simple-cluster", "vsx-gateway", "CpmiHostCkp", "virtual-system"])
        ),
        mgmt_name=mgmt,
        domain_name=dom,
        ipv4_address=draw(st.one_of(st.none(), st.ip_addresses(v=4).map(str))),
        ipv6_address=draw(st.one_of(st.none(), st.ip_addresses(v=6).map(str))),
        version=draw(st.one_of(st.none(), st.sampled_from(["R81.10", "R81.20", "R82"]))),
        os_name=draw(st.one_of(st.none(), st.sampled_from(["Gaia", "Gaia Embedded"]))),
        hardware=draw(st.one_of(st.none(), st.sampled_from(["Open server", "Quantum 6600"]))),
        sic_status=draw(st.one_of(st.none(), st.sampled_from(["communicating", "not-communicating"]))),
        parent_uid=draw(st.one_of(st.none(), uid_strings())),
        parent_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        member_uids=draw(st.lists(uid_strings(), max_size=2)),
        virtual_system_uids=draw(st.lists(uid_strings(), max_size=2)),
        interfaces=draw(st.lists(json_flat_dicts(max_size=2), max_size=2)),
        network_security_blades=draw(st.dictionaries(safe_names(max_size=12), st.booleans(), max_size=2)),
        management_blades=draw(st.dictionaries(safe_names(max_size=12), st.booleans(), max_size=2)),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        color=draw(st.one_of(st.none(), st.sampled_from(_COLORS))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def domain_infos(draw: st.DrawFn) -> DomainInfo:
    """Build valid `DomainInfo` instances."""
    name = draw(domain_names())
    is_global = name == "Global" or draw(st.booleans())
    return DomainInfo(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        uid=draw(uid_strings()),
        name=name,
        domain_type="global" if is_global else draw(st.sampled_from(["domain", "global-domain"])),
        active_ip=draw(st.one_of(st.none(), st.ip_addresses(v=4).map(str))),
        active_mds_ip=draw(st.one_of(st.none(), st.ip_addresses(v=4).map(str))),
        standby_ips=draw(st.lists(st.ip_addresses(v=4).map(str), max_size=2)),
        servers=draw(st.lists(json_flat_dicts(max_size=2), max_size=2)),
        is_global=is_global,
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def sid_cache_entries(draw: st.DrawFn) -> SIDCacheEntry:
    """Build valid `SIDCacheEntry` instances."""
    return SIDCacheEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        sid=draw(safe_names(min_size=8, max_size=24)),
        server_ip=str(draw(st.ip_addresses(v=4))),
        tls_identity_host=draw(st.one_of(st.none(), safe_names(min_size=3, max_size=24))),
        session_uid=draw(st.one_of(st.none(), uid_strings())),
        auth_identity=draw(st.one_of(st.none(), safe_names(min_size=3, max_size=24))),
        created_at=draw(_AWARE_OR_NAIVE_DATETIMES),
        last_used_at=draw(_AWARE_OR_NAIVE_DATETIMES),
        expires_at=draw(st.one_of(st.none(), _AWARE_OR_NAIVE_DATETIMES)),
    )


@st.composite
def domain_sync_states(draw: st.DrawFn) -> DomainSyncState:
    """Build valid `DomainSyncState` instances."""
    return DomainSyncState(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        scope=draw(st.sampled_from(_SYNC_SCOPES)),  # type: ignore[arg-type]
        item_type=draw(st.sampled_from(["*", "host", "network", "access"])),
        last_published_at=draw(st.one_of(st.none(), _AWARE_OR_NAIVE_DATETIMES)),
        last_session_uid=draw(st.one_of(st.none(), uid_strings())),
        synced_at=draw(st.one_of(st.none(), _AWARE_OR_NAIVE_DATETIMES)),
        status=draw(st.sampled_from(_SYNC_STATUSES)),  # type: ignore[arg-type]
        object_count=draw(st.integers(min_value=0, max_value=5000)),
        last_error=draw(st.one_of(st.none(), non_empty_texts(max_size=40))),
    )


@st.composite
def gateway_topology_entries(draw: st.DrawFn) -> GatewayTopologyEntry:
    """Build valid IPv4 or IPv6 `GatewayTopologyEntry` instances."""
    ip_ver = draw(st.sampled_from([4, 6]))
    if ip_ver == 4:
        a = draw(st.integers(min_value=1, max_value=223))
        b = draw(st.integers(min_value=0, max_value=255))
        net4 = ipaddress.IPv4Network(f"{a}.{b}.0.0/24")
        cidr = str(net4)
        first_int = int(net4.network_address)
        last_int = int(net4.broadcast_address)
        prefix_len = net4.prefixlen
        iface_v4: str | None = f"{a}.{b}.0.1"
        iface_mask4: int | None = 24
        iface_v6: str | None = None
        iface_mask6: int | None = None
    else:
        hextet = draw(st.integers(min_value=1, max_value=65534))
        net6 = ipaddress.IPv6Network(f"2001:db8:{hextet:x}::/64")
        cidr = str(net6)
        first_int = int(net6.network_address)
        last_int = int(net6.broadcast_address)
        prefix_len = net6.prefixlen
        iface_v4 = None
        iface_mask4 = None
        iface_v6 = f"2001:db8:{hextet:x}::1"
        iface_mask6 = 64
    return GatewayTopologyEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        gateway_uid=draw(uid_strings()),
        gateway_name=draw(safe_names(min_size=2, max_size=20)),
        gateway_type=draw(st.sampled_from(["simple-gateway", "simple-cluster", "virtual-system"])),
        interface_name=draw(st.sampled_from(["eth0", "eth1", "bond0.10"])),
        ip_version=ip_ver,  # type: ignore[arg-type]
        interface_ipv4=iface_v4,
        interface_mask_length=iface_mask4,
        interface_ipv6=iface_v6,
        interface_ipv6_mask_length=iface_mask6,
        topology_zone=draw(st.sampled_from(_TOPOLOGY_ZONES)),
        leads_to_dmz=draw(st.booleans()),
        anti_spoofing_mode=draw(st.sampled_from(_ANTISPOOFING_MODES)),
        source_type=draw(st.sampled_from(_TOPOLOGY_SOURCES)),
        source_ref=draw(safe_names(min_size=2, max_size=20)),
        cidr_or_range=cidr,
        ip_first_int=first_int,
        ip_last_int=last_int,
        prefix_len=prefix_len,
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def topology_annotations(draw: st.DrawFn) -> TopologyAnnotation:
    """Build valid `TopologyAnnotation` instances."""
    return TopologyAnnotation(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        gateway_uid=draw(uid_strings()),
        gateway_name=draw(safe_names(min_size=2, max_size=20)),
        interface_name=draw(st.sampled_from(["*", "eth0", "eth1"])),
        cidr_or_range=draw(st.sampled_from(["*", "10.0.0.0/8", "192.168.1.0/24"])),
        trust_static_topology=draw(st.booleans()),
        disposition=draw(st.sampled_from(_DISPOSITIONS)),
        topology_zone=draw(st.one_of(st.none(), st.sampled_from(_TOPOLOGY_ZONES))),
        zone=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=12))),
        site=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=12))),
        comment=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        custom_metadata=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def topology_network_exclusions(draw: st.DrawFn) -> TopologyNetworkExclusion:
    """Build valid global or gateway `TopologyNetworkExclusion` instances."""
    scope = draw(st.sampled_from(["global", "gateway"]))
    oct1 = draw(st.integers(min_value=1, max_value=223))
    oct2 = draw(st.integers(min_value=0, max_value=255))
    cidr = draw(
        st.one_of(
            st.just(f"{oct1}.{oct2}.0.0/16"),
            st.just(f"2001:db8:{oct1:x}::/48"),
        )
    )
    if scope == "global":
        return TopologyNetworkExclusion(
            scope="global",
            cidr_or_range=cidr,
            enabled=draw(st.booleans()),
            comment=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
            updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
        )
    return TopologyNetworkExclusion(
        scope="gateway",
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        gateway_uid=draw(uid_strings()),
        gateway_name=draw(safe_names(min_size=2, max_size=20)),
        cidr_or_range=cidr,
        enabled=draw(st.booleans()),
        comment=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def rulebase_package_layer_entries(draw: st.DrawFn) -> RulebasePackageLayerEntry:
    """Build valid `RulebasePackageLayerEntry` instances."""
    return RulebasePackageLayerEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        package_uid=draw(uid_strings()),
        package_name=draw(safe_names(min_size=2, max_size=20)),
        rulebase_type=draw(st.sampled_from(_RULEBASE_TYPES)),
        layer_uid=draw(uid_strings()),
        layer_name=draw(safe_names(min_size=2, max_size=20)),
        position=draw(st.integers(min_value=0, max_value=50)),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def rulebase_layer_entries(draw: st.DrawFn) -> RulebaseLayerEntry:
    """Build valid `RulebaseLayerEntry` instances."""
    return RulebaseLayerEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        uid=draw(uid_strings()),
        name=draw(safe_names(min_size=2, max_size=20)),
        rulebase_type=draw(st.sampled_from(_RULEBASE_TYPES)),
        parent_layer_uid=draw(st.one_of(st.none(), uid_strings())),
        parent_rule_uid=draw(st.one_of(st.none(), uid_strings())),
        is_global=draw(st.booleans()),
        shared=draw(st.booleans()),
        implicit_cleanup_action=draw(st.one_of(st.none(), st.sampled_from(["drop", "accept"]))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def rulebase_section_entries(draw: st.DrawFn) -> RulebaseSectionEntry:
    """Build valid `RulebaseSectionEntry` instances."""
    return RulebaseSectionEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        layer_uid=draw(uid_strings()),
        layer_name=draw(safe_names(min_size=2, max_size=20)),
        rulebase_type=draw(st.sampled_from(_RULEBASE_TYPES)),
        uid=draw(uid_strings()),
        name=draw(safe_names(min_size=2, max_size=20)),
        position=draw(st.integers(min_value=0, max_value=100)),
        from_rule=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=100))),
        to_rule=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=200))),
        rule_uids=draw(st.lists(uid_strings(), max_size=3)),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def access_rule_entries(draw: st.DrawFn) -> AccessRuleEntry:
    """Build valid `AccessRuleEntry` instances."""
    return AccessRuleEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        layer_uid=draw(uid_strings()),
        layer_name=draw(safe_names(min_size=2, max_size=20)),
        section_uid=draw(st.one_of(st.none(), uid_strings())),
        section_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        uid=draw(uid_strings()),
        name=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=20))),
        rule_type=draw(st.sampled_from(["access-rule", "place-holder"])),
        position=draw(st.integers(min_value=1, max_value=200)),
        rule_number=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=200).map(str))),
        enabled=draw(st.booleans()),
        action=draw(st.one_of(st.none(), st.sampled_from(["Accept", "Drop", "Reject", "Inner Layer"]))),
        inline_layer_uid=draw(st.one_of(st.none(), uid_strings())),
        inline_layer_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        placeholder_domain_layer_uid=draw(st.one_of(st.none(), uid_strings())),
        source=draw(st.lists(uid_strings(), max_size=3)),
        destination=draw(st.lists(uid_strings(), max_size=3)),
        service=draw(st.lists(uid_strings(), max_size=3)),
        source_negate=draw(st.booleans()),
        destination_negate=draw(st.booleans()),
        service_negate=draw(st.booleans()),
        track=draw(st.one_of(st.none(), st.sampled_from(["None", "Log", "Detailed Log"]))),
        install_on=draw(st.lists(uid_strings(), max_size=2)),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def nat_rule_entries(draw: st.DrawFn) -> NatRuleEntry:
    """Build valid `NatRuleEntry` instances."""
    return NatRuleEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        package_uid=draw(uid_strings()),
        package_name=draw(safe_names(min_size=2, max_size=20)),
        section_uid=draw(st.one_of(st.none(), uid_strings())),
        section_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        uid=draw(uid_strings()),
        name=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=20))),
        position=draw(st.integers(min_value=1, max_value=200)),
        rule_number=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=200).map(str))),
        enabled=draw(st.booleans()),
        method=draw(st.one_of(st.none(), st.sampled_from(["static", "hide", "nat64"]))),
        auto_generated=draw(st.booleans()),
        original_source=draw(st.one_of(st.none(), uid_strings())),
        original_destination=draw(st.one_of(st.none(), uid_strings())),
        original_service=draw(st.one_of(st.none(), uid_strings())),
        translated_source=draw(st.one_of(st.none(), uid_strings())),
        translated_destination=draw(st.one_of(st.none(), uid_strings())),
        translated_service=draw(st.one_of(st.none(), uid_strings())),
        install_on=draw(st.lists(uid_strings(), max_size=2)),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def https_rule_entries(draw: st.DrawFn) -> HttpsRuleEntry:
    """Build valid `HttpsRuleEntry` instances."""
    return HttpsRuleEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        layer_uid=draw(uid_strings()),
        layer_name=draw(safe_names(min_size=2, max_size=20)),
        section_uid=draw(st.one_of(st.none(), uid_strings())),
        section_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        uid=draw(uid_strings()),
        name=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=20))),
        position=draw(st.integers(min_value=1, max_value=200)),
        rule_number=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=200).map(str))),
        enabled=draw(st.booleans()),
        action=draw(st.one_of(st.none(), st.sampled_from(["Inspect", "Bypass"]))),
        inline_layer_uid=draw(st.one_of(st.none(), uid_strings())),
        source=draw(st.lists(uid_strings(), max_size=3)),
        destination=draw(st.lists(uid_strings(), max_size=3)),
        service=draw(st.lists(uid_strings(), max_size=3)),
        site_category=draw(st.lists(safe_names(min_size=2, max_size=16), max_size=2)),
        certificate=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=16))),
        track=draw(st.one_of(st.none(), st.sampled_from(["None", "Log"]))),
        install_on=draw(st.lists(uid_strings(), max_size=2)),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )


@st.composite
def threat_rule_entries(draw: st.DrawFn) -> ThreatRuleEntry:
    """Build valid `ThreatRuleEntry` instances."""
    return ThreatRuleEntry(
        mgmt_name=draw(safe_names(min_size=2, max_size=16)),
        domain_name=draw(domain_names()),
        layer_uid=draw(uid_strings()),
        layer_name=draw(safe_names(min_size=2, max_size=20)),
        section_uid=draw(st.one_of(st.none(), uid_strings())),
        section_name=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=20))),
        uid=draw(uid_strings()),
        name=draw(st.one_of(st.just(""), safe_names(min_size=2, max_size=20))),
        position=draw(st.integers(min_value=1, max_value=200)),
        rule_number=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=200).map(str))),
        enabled=draw(st.booleans()),
        action=draw(st.one_of(st.none(), safe_names(min_size=2, max_size=16))),
        protected_scope=draw(st.lists(uid_strings(), max_size=2)),
        source=draw(st.lists(uid_strings(), max_size=3)),
        destination=draw(st.lists(uid_strings(), max_size=3)),
        service=draw(st.lists(uid_strings(), max_size=3)),
        track=draw(st.one_of(st.none(), st.sampled_from(["None", "Log"]))),
        install_on=draw(st.lists(uid_strings(), max_size=2)),
        comments=draw(st.one_of(st.just(""), non_empty_texts(max_size=30))),
        raw_data=draw(json_flat_dicts(max_size=2)),
        updated_at=draw(_AWARE_OR_NAIVE_DATETIMES),
    )
