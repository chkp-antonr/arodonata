"""Gateway interface topology, live routing reconciliation, annotations, and candidate matching models."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from arodonata.core.errors import redact_sid
from arodonata.core.models.common import to_naive_utc, utc_now
from arodonata.core.primitives import (
    MAX_IPV4_INT,
    MAX_IPV6_INT,
    canonicalize_cidr_or_range,
    canonicalize_ipv6,
    effective_range_prefix_len,
    format_composite_id,
    parse_ip_interval,
    strip_ipv6_scope,
)


class AddressFamily(IntEnum):
    """Closed IP address-family enum (`4` or `6`)."""

    IPV4 = 4
    IPV6 = 6


class TopologySourceKind(StrEnum):
    """Closed topology evidence source discriminator compatible with `TopologySourceType`."""

    INTERFACE_CONNECTED = "interface_connected"
    INTERFACE_SPECIFIC = "interface_specific"
    VPN_DOMAIN = "vpn_domain"
    VS_STATIC_ROUTE = "vs_static_route"
    EXTERNAL_INTERFACE = "external_interface"
    CONNECTED_ROUTE = "connected_route"
    GAIA_STATIC_ROUTE = "gaia_static_route"
    CLISH_ROUTE = "clish_route"
    BGP_ROUTE = "bgp_route"
    OSPF_ROUTE = "ospf_route"
    MANUAL = "manual"


class TopologyZoneKind(StrEnum):
    """Closed interface topology zone discriminator (`internal` or `external`)."""

    INTERNAL = "internal"
    EXTERNAL = "external"


class AntiSpoofingKind(StrEnum):
    """Closed Check Point interface anti-spoofing enforcement mode."""

    PREVENT = "prevent"
    DETECT = "detect"
    OFF = "off"
    UNKNOWN = "unknown"


class FlowMatchKind(StrEnum):
    """Closed traffic-flow match classification."""

    INTERNAL_TO_INTERNAL = "internal_to_internal"
    INTERNAL_TO_EXTERNAL = "internal_to_external"
    EXTERNAL_TO_INTERNAL = "external_to_internal"
    POLICY_INFERRED = "policy_inferred"


class AnnotationDispositionKind(StrEnum):
    """Closed administrator annotation disposition."""

    CONFIRMED = "confirmed"
    STANDBY_DYNAMIC = "standby_dynamic"
    IGNORE = "ignore"
    MANUAL = "manual"


class ExclusionScopeKind(StrEnum):
    """Closed topology network exclusion scope."""

    GLOBAL = "global"
    GATEWAY = "gateway"


class DiagnosticCodeKind(StrEnum):
    """Closed static topology diagnostic code."""

    NOT_DEFINED = "not_defined"
    ROUTING_DEFINED_WITHOUT_ROUTES = "routing_defined_without_routes"
    ANTI_SPOOFING_DETECT_OR_OFF = "anti_spoofing_detect_or_off"
    UNRESOLVED_SPECIFIC = "unresolved_specific"
    EMPTY_SPECIFIC = "empty_specific"
    MISSING_IP_MASK = "missing_ip_mask"
    NO_INTERFACES = "no_interfaces"
    ONE_ARM_TOPOLOGY = "one_arm_topology"


class DiscrepancyKind(StrEnum):
    """Closed static-vs-live reconciliation discrepancy type."""

    STALE_IN_TOPOLOGY = "stale_in_topology"
    MISSING_IN_TOPOLOGY = "missing_in_topology"
    INTERFACE_MISMATCH = "interface_mismatch"
    DEFAULT_ROUTE_MISMATCH = "default_route_mismatch"
    CLUSTER_MEMBER_DRIFT = "cluster_member_drift"
    RESOLVED_BY_ROUTING = "resolved_by_routing"
    POLICY_TOPOLOGY_MISMATCH = "policy_topology_mismatch"


TopologySourceType = Literal[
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
]

STATIC_TOPOLOGY_SOURCES: frozenset[str] = frozenset(
    {
        "interface_connected",
        "interface_specific",
        "vpn_domain",
        "vs_static_route",
        "external_interface",
    }
)

LIVE_ROUTE_SOURCES: frozenset[str] = frozenset(
    {
        "connected_route",
        "gaia_static_route",
        "clish_route",
        "bgp_route",
        "ospf_route",
    }
)

AntiSpoofingMode = Literal["prevent", "detect", "off", "unknown"]

TopologyZone = Literal["internal", "external"]

FlowMatchType = Literal[
    "internal_to_internal",
    "internal_to_external",
    "external_to_internal",
    "policy_inferred",
]

TopologyDiagnosticCode = Literal[
    "not_defined",
    "routing_defined_without_routes",
    "anti_spoofing_detect_or_off",
    "unresolved_specific",
    "empty_specific",
    "missing_ip_mask",
    "no_interfaces",
    "one_arm_topology",
]

TopologyDiagnosticSeverity = Literal["warning", "info"]

TopologyDiscrepancyType = Literal[
    "stale_in_topology",
    "missing_in_topology",
    "interface_mismatch",
    "default_route_mismatch",
    "cluster_member_drift",
    "resolved_by_routing",
    "policy_topology_mismatch",
]

AnnotationDisposition = Literal[
    "confirmed",
    "standby_dynamic",
    "ignore",
    "manual",
]


class ConfidenceDelta(BaseModel):
    """Single signed evidence delta contributing to an endpoint or traffic flow confidence score."""

    model_config = ConfigDict(extra="ignore")

    code: str
    delta: float
    detail: str = ""


class GatewayTopologyEntry(BaseModel):
    """Normalized IPv4 or IPv6 interval behind a specific Check Point gateway/cluster/VS interface."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str = ""
    mgmt_name: str
    domain_name: str
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    interface_name: str
    ip_version: Literal[4, 6] = 4
    interface_ipv4: str | None = None
    interface_mask_length: int | None = None
    interface_ipv6: str | None = None
    interface_ipv6_mask_length: int | None = None
    topology_zone: TopologyZone = "internal"
    leads_to_dmz: bool = False
    anti_spoofing_mode: AntiSpoofingMode = "unknown"
    source_type: TopologySourceType
    source_ref: str = ""
    cidr_or_range: str
    ip_first_int: int
    ip_last_int: int
    prefix_len: int = 32
    installed_access_policy: str | None = None
    policy_packages: list[str] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "ip_version",
        "ip_first_int",
        "ip_last_int",
        "prefix_len",
        "interface_mask_length",
        "interface_ipv6_mask_length",
        mode="before",
    )
    @classmethod
    def _reject_bool_numeric_fields(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError(f"Boolean value {value!r} is not valid for numeric topology fields.")
        return value

    def model_post_init(self, __context: Any) -> None:
        if "ip_version" not in self.model_fields_set and (":" in self.cidr_or_range or self.ip_last_int > MAX_IPV4_INT):
            self.ip_version = 6
        if self.ip_version not in (4, 6):
            raise ValueError(f"ip_version must be 4 or 6, got {self.ip_version!r}.")

        max_ip = MAX_IPV6_INT if self.ip_version == 6 else MAX_IPV4_INT
        max_bits = 128 if self.ip_version == 6 else 32

        if self.ip_version == 4 and (":" in self.cidr_or_range or self.ip_last_int > MAX_IPV4_INT):
            raise ValueError(
                f"IPv4 GatewayTopologyEntry cannot carry IPv6 cidr_or_range={self.cidr_or_range!r} "
                f"or ip_last_int={self.ip_last_int}."
            )

        parsed_span = parse_ip_interval(self.cidr_or_range)
        if parsed_span is not None and parsed_span.ip_version != self.ip_version:
            raise ValueError(
                f"GatewayTopologyEntry ip_version={self.ip_version} mismatches cidr_or_range={self.cidr_or_range!r}."
            )

        if self.ip_first_int < 0 or self.ip_last_int < 0 or self.ip_first_int > max_ip or self.ip_last_int > max_ip:
            raise ValueError(
                f"GatewayTopologyEntry bounds [{self.ip_first_int}, {self.ip_last_int}] out of range for IPv{self.ip_version}."
            )
        if self.ip_first_int > self.ip_last_int:
            raise ValueError(
                f"GatewayTopologyEntry requires ip_first_int <= ip_last_int, got [{self.ip_first_int}, {self.ip_last_int}]."
            )

        if "prefix_len" not in self.model_fields_set:
            self.prefix_len = effective_range_prefix_len(self.ip_first_int, self.ip_last_int, bits=max_bits)
        if self.prefix_len < 0 or self.prefix_len > max_bits:
            raise ValueError(
                f"GatewayTopologyEntry prefix_len must be in 0..{max_bits} for IPv{self.ip_version}, got {self.prefix_len!r}."
            )

        if self.interface_ipv6:
            cleaned_if6 = strip_ipv6_scope(self.interface_ipv6)
            self.interface_ipv6 = canonicalize_ipv6(cleaned_if6) or cleaned_if6
        if ":" in self.cidr_or_range and "%" in self.cidr_or_range:
            self.cidr_or_range = strip_ipv6_scope(self.cidr_or_range)

        if not self.gateway_id:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)
        if not self.id:
            self.id = format_composite_id(
                self.mgmt_name,
                self.domain_name,
                self.gateway_uid,
                self.interface_name,
                self.source_type,
                self.cidr_or_range,
            )
        self.updated_at = to_naive_utc(self.updated_at) or utc_now()


class GatewayInterfaceSummary(BaseModel):
    """Aggregated topology view for a single gateway interface."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str
    gateway_asset_id: str
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    interface_name: str
    interface_ipv4: str | None = None
    interface_mask_length: int | None = None
    interface_ipv6: str | None = None
    interface_ipv6_mask_length: int | None = None
    topology_zone: TopologyZone
    leads_to_dmz: bool = False
    anti_spoofing_mode: AntiSpoofingMode = "unknown"
    source_types: list[str] = Field(default_factory=list)
    cidrs_and_ranges: list[str] = Field(default_factory=list)


class TrafficFlowMatch(BaseModel):
    """Evidence of a `(source, destination)` pair traversing two distinct interfaces on a gateway."""

    model_config = ConfigDict(extra="ignore")

    source_query: str
    destination_query: str
    source_cidr_or_range: str
    destination_cidr_or_range: str
    src_interface: str
    dst_interface: str
    src_topology_zone: TopologyZone
    dst_topology_zone: TopologyZone
    src_matched_cidr: str
    dst_matched_cidr: str
    src_source_type: str
    dst_source_type: str
    src_source_ref: str = ""
    dst_source_ref: str = ""
    match_type: FlowMatchType
    src_confidence: float = 1.0
    dst_confidence: float = 1.0
    confidence: float = 1.0
    is_standby_path: bool = False
    confidence_factors: list[ConfidenceDelta] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class AffectedGatewayCandidate(BaseModel):
    """Policy-enforcing gateway/cluster/VS candidate positioned on the path between sources and destinations."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str
    gateway_asset_id: str
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    ipv4_address: str | None = None
    ipv6_address: str | None = None
    parent_id: str | None = None
    parent_asset_id: str | None = None
    installed_access_policy: str | None = None
    policy_packages: list[str] = Field(default_factory=list)
    access_layers: list[str] = Field(default_factory=list)
    match_types: list[str] = Field(default_factory=list)
    matched_sources: list[str] = Field(default_factory=list)
    matched_destinations: list[str] = Field(default_factory=list)
    confidence: float = 1.0
    is_standby_path: bool = False
    confidence_factors: list[ConfidenceDelta] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    matched_flows: list[TrafficFlowMatch] = Field(default_factory=list)


class GatewayCliTarget(BaseModel):
    """Target node specification for executing CLI commands via SSH DI or Check Point `cprid` `run-script`."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    node_domain_name: str = ""
    node_domain_unresolved: bool = False
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    node_uid: str
    node_name: str
    node_ipv4: str | None = None
    vsid: int | None = None
    vs_name: str | None = None
    is_sic_managed: bool = True
    target_role: str = ""
    ssh_port: int | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.node_domain_name.strip():
            self.node_domain_name = self.domain_name
        if not self.gateway_id:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)


class GatewayCliResult(BaseModel):
    """Result of executing a CLI command/script on a gateway node."""

    model_config = ConfigDict(extra="ignore")

    success: bool = True
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    executor: str = "ssh"
    error_code: str | None = None
    error_message: str | None = None
    bundle_stdout: str | None = None
    dispatch_phase: Literal["pre_dispatch", "post_dispatch", "unknown"] = "unknown"

    def model_post_init(self, __context: Any) -> None:
        if self.stdout:
            self.stdout = redact_sid(self.stdout)
        if self.stderr:
            self.stderr = redact_sid(self.stderr)
        if self.error_message:
            self.error_message = redact_sid(self.error_message)
        if self.bundle_stdout:
            self.bundle_stdout = redact_sid(self.bundle_stdout)


class GatewayRouteCollectionStatus(BaseModel):
    """Per-gateway execution summary from `collect_gateway_routes`."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    success: bool
    executor: str = ""
    routes_collected: int = 0
    member_drift_detected: bool = False
    warnings: list[str] = Field(default_factory=list)
    error_code: str | None = None
    error: str | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.gateway_id:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)
        if self.warnings:
            self.warnings = [redact_sid(w) for w in self.warnings]
        if self.error:
            self.error = redact_sid(self.error)


class RouteCollectionOutcome(BaseModel):
    """Aggregated outcome of `collect_gateway_routes` across target gateways."""

    model_config = ConfigDict(extra="ignore")

    total_gateways: int = 0
    succeeded_gateways: int = 0
    failed_gateways: int = 0
    total_routes: int = 0
    gateways: list[GatewayRouteCollectionStatus] = Field(default_factory=list)


class TopologyDiagnostic(BaseModel):
    """Completeness, trust, or topology mode diagnostic for a gateway or interface."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    interface_name: str | None = None
    code: TopologyDiagnosticCode
    severity: TopologyDiagnosticSeverity = "warning"
    behind_mode: str = ""
    anti_spoofing_mode: AntiSpoofingMode = "unknown"
    specific_network_ref: str | None = None
    message: str

    def model_post_init(self, __context: Any) -> None:
        if not self.gateway_id:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)


class TopologyDiscrepancy(BaseModel):
    """Discrepancy between SmartConsole static topology, live routing tables, and cluster members."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    discrepancy_type: TopologyDiscrepancyType
    severity: TopologyDiagnosticSeverity = "warning"
    interface_name: str
    routed_interface_name: str | None = None
    cidr_or_range: str
    static_sources: list[str] = Field(default_factory=list)
    route_sources: list[str] = Field(default_factory=list)
    annotation_disposition: str | None = None
    suppressed_by_annotation: bool = False
    confidence_delta: float = 0.0
    member_details: dict[str, list[str]] = Field(default_factory=dict)
    message: str

    def model_post_init(self, __context: Any) -> None:
        if not self.gateway_id:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)

    @property
    def is_actionable(self) -> bool:
        """Return `True` when this discrepancy represents an unsuppressed, non-informational drift item."""
        return (
            self.severity != "info"
            and not self.suppressed_by_annotation
            and self.discrepancy_type != "resolved_by_routing"
        )


class TopologyReconciliationReport(BaseModel):
    """Combined static topology diagnostics and static-vs-live route reconciliation report."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str | None = None
    domain_name: str | None = None
    gateway_count: int = 0
    diagnostics: list[TopologyDiagnostic] = Field(default_factory=list)
    discrepancies: list[TopologyDiscrepancy] = Field(default_factory=list)

    @property
    def actionable_discrepancies(self) -> list[TopologyDiscrepancy]:
        """Return only actionable (unsuppressed, non-informational) discrepancies."""
        return [d for d in self.discrepancies if d.is_actionable]

    @property
    def active_discrepancies_count(self) -> int:
        """Return the count of actionable (unsuppressed, non-informational) discrepancies."""
        return sum(1 for d in self.discrepancies if d.is_actionable)


class TopologyAnnotation(BaseModel):
    """Persistent administrator override, standby route marker, or IPAM metadata annotation."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str = ""
    mgmt_name: str
    domain_name: str
    gateway_uid: str
    gateway_name: str = ""
    interface_name: str = "*"
    cidr_or_range: str = "*"
    trust_static_topology: bool | None = None
    disposition: AnnotationDisposition | None = None
    topology_zone: TopologyZone | None = None
    zone: str = ""
    site: str = ""
    comment: str = ""
    custom_metadata: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=utc_now)

    def model_post_init(self, __context: Any) -> None:
        self.interface_name = (self.interface_name or "*").strip() or "*"
        raw_cidr = (self.cidr_or_range or "*").strip() or "*"
        self.cidr_or_range = "*" if raw_cidr == "*" else canonicalize_cidr_or_range(raw_cidr)
        if not self.id:
            self.id = format_composite_id(
                self.mgmt_name,
                self.domain_name,
                self.gateway_uid,
                self.interface_name,
                self.cidr_or_range,
            )
        self.updated_at = to_naive_utc(self.updated_at) or utc_now()


TopologyExclusionScope = Literal["global", "gateway"]

DEFAULT_TOPOLOGY_EXCLUDED_CIDRS: tuple[tuple[str, str], ...] = (
    (
        "192.0.2.0/24",
        "Default Check Point Maestro / ElasticXL / VSX internal SGM network (RFC 5737 TEST-NET-1)",
    ),
)


def _canonicalize_exclusion_cidr_or_range(raw: str) -> tuple[str, Literal[4, 6], int, int]:
    """Validate and canonicalize an IPv4 or IPv6 CIDR, host IP, or range (stripping `%scope`) into `(canonical, ip_version, lo, hi)`."""
    raw_clean = (raw or "").strip()
    if not raw_clean or raw_clean == "*" or raw_clean.lower() == "default":
        raise ValueError("Network exclusion CIDR or IP range must be a concrete IPv4/IPv6 prefix, host, or range.")

    if "-" in raw_clean and "/" not in raw_clean:
        interval = parse_ip_interval(raw_clean)
        if interval is None:
            raise ValueError(f"Invalid IP range for network exclusion: {raw!r}")
        addr_cls = ipaddress.IPv6Address if interval.ip_version == 6 else ipaddress.IPv4Address
        canonical = f"{addr_cls(interval.lo).compressed}-{addr_cls(interval.hi).compressed}"
        ver: Literal[4, 6] = interval.ip_version
        lo, hi = interval.lo, interval.hi
    else:
        clean = strip_ipv6_scope(raw_clean)
        try:
            net = ipaddress.ip_network(clean, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid IP CIDR or address for network exclusion: {raw!r}") from exc
        ver = 6 if net.version == 6 else 4
        lo = int(net.network_address)
        hi = int(net.broadcast_address)
        canonical = str(net)

    if ver == 4 and lo == 0 and hi == MAX_IPV4_INT:
        raise ValueError("Cannot exclude 0.0.0.0/0 (entire IPv4 address space).")
    if ver == 6 and lo == 0 and hi == MAX_IPV6_INT:
        raise ValueError("Cannot exclude ::/0 (entire IPv6 address space).")
    return canonical, ver, lo, hi


class TopologyNetworkExclusion(BaseModel):
    """Persistent global or per-gateway IPv4/IPv6 network exclusion with CIDR containment matching."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str = ""
    scope: TopologyExclusionScope = "global"
    mgmt_name: str = "*"
    domain_name: str = "*"
    gateway_uid: str = "*"
    gateway_name: str = ""
    ip_version: Literal[4, 6] = 4
    cidr_or_range: str
    ip_first_int: int = 0
    ip_last_int: int = 0
    enabled: bool = True
    comment: str = ""
    updated_at: datetime = Field(default_factory=utc_now)

    def model_post_init(self, __context: Any) -> None:
        canonical, ver, lo, hi = _canonicalize_exclusion_cidr_or_range(self.cidr_or_range)
        self.cidr_or_range = canonical
        self.ip_version = ver
        self.ip_first_int = lo
        self.ip_last_int = hi

        if self.scope == "global":
            self.mgmt_name = "*"
            self.domain_name = "*"
            self.gateway_uid = "*"
            self.gateway_name = ""
        else:
            self.mgmt_name = (self.mgmt_name or "").strip() or "*"
            self.domain_name = (self.domain_name or "").strip()
            self.gateway_uid = (self.gateway_uid or "").strip()
            self.gateway_name = (self.gateway_name or "").strip()
            if not self.domain_name or self.domain_name == "*":
                raise ValueError("Gateway-scoped network exclusions require a non-empty domain_name.")
            if (not self.gateway_uid or self.gateway_uid == "*") and (
                not self.gateway_name or self.gateway_name == "*"
            ):
                raise ValueError("Gateway-scoped network exclusions require a non-empty gateway_uid or gateway_name.")
            if not self.gateway_uid or self.gateway_uid == "*":
                self.gateway_uid = self.gateway_name
            if not self.gateway_name or self.gateway_name == "*":
                self.gateway_name = self.gateway_uid

        if not self.id:
            self.id = format_composite_id(
                self.scope,
                self.mgmt_name,
                self.domain_name,
                self.gateway_uid,
                self.cidr_or_range,
            )
        self.updated_at = to_naive_utc(self.updated_at) or utc_now()


def build_default_topology_network_exclusions() -> list[TopologyNetworkExclusion]:
    """Return the built-in default global topology network exclusions seeded on initial schema creation."""
    return [
        TopologyNetworkExclusion(
            scope="global",
            cidr_or_range=cidr,
            enabled=True,
            comment=comment,
        )
        for cidr, comment in DEFAULT_TOPOLOGY_EXCLUDED_CIDRS
    ]


class ExportedTopologyPrefix(BaseModel):
    """Enriched gateway/interface prefix record for IPAM export and reconciliation."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str
    gateway_asset_id: str
    gateway_uid: str
    gateway_name: str
    gateway_type: str
    interface_name: str
    ip_version: Literal[4, 6] = 4
    interface_ipv4: str | None = None
    interface_mask_length: int | None = None
    interface_ipv6: str | None = None
    interface_ipv6_mask_length: int | None = None
    cidr_or_range: str
    prefix_len: int
    topology_zone: TopologyZone
    leads_to_dmz: bool = False
    source_types: list[str] = Field(default_factory=list)
    source_refs: list[str] = Field(default_factory=list)
    anti_spoofing_mode: AntiSpoofingMode = "unknown"
    disposition: AnnotationDisposition | None = None
    is_standby_path: bool = False
    confidence: float = 1.0
    confidence_factors: list[ConfidenceDelta] = Field(default_factory=list)
    zone: str = ""
    site: str = ""
    comment: str = ""
    custom_metadata: dict[str, Any] = Field(default_factory=dict)
