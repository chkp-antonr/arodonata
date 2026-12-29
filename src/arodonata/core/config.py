"""Configuration and topology settings for Arodonata v2."""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_serializer,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ConfigurationError,
    MissingConfigurationError,
    is_sensitive_key,
)
from arodonata.core.models.common import DEFAULT_OBJECT_TYPES, partition_entity_types
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.telemetry import apply_trace_modules, parse_trace_modules

AuthMode = Literal["api_key", "credential", "dynamic"]
TlsTrustMode = Literal["pinned", "tofu", "lab-memory"]
SshHostKeyPolicy = Literal["known_hosts", "tofu", "strict"]

DEFAULT_TLS_KNOWN_HOSTS_PATH: str = str(Path.home() / ".config" / "arodonata" / "tls_known_hosts.json")
DEFAULT_SSH_KNOWN_HOSTS_PATH: str = str(Path.home() / ".config" / "arodonata" / "ssh_known_hosts")


def mask_database_url(url: str) -> str:
    """Mask passwords and sensitive query parameters embedded in a database connection URL."""
    if not url or "://" not in url:
        return url
    try:
        parsed = urllib.parse.urlsplit(url)
        query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
        has_sensitive_query = any(is_sensitive_key(k) and v for k, v in query_pairs)
        if parsed.password is None and not has_sensitive_query:
            return url
        netloc = parsed.netloc
        if parsed.password is not None:
            user = urllib.parse.quote(parsed.username or "", safe="")
            host_part = parsed.hostname or ""
            if ":" in host_part and not host_part.startswith("["):
                host_part = f"[{host_part}]"
            port_suffix = f":{parsed.port}" if parsed.port is not None else ""
            netloc = f"{user}:{REDACTED_PLACEHOLDER}@{host_part}{port_suffix}"
        query_str = parsed.query
        if has_sensitive_query:
            query_str = "&".join(
                f"{urllib.parse.quote(k, safe='')}={REDACTED_PLACEHOLDER if (is_sensitive_key(k) and v) else urllib.parse.quote(v, safe='')}"
                for k, v in query_pairs
            )
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, query_str, parsed.fragment))
    except Exception:
        return REDACTED_PLACEHOLDER


def _split_csv(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Normalize a comma-separated string, JSON array string, or sequence into a list of stripped strings."""
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return [str(item).strip() for item in parsed if str(item).strip()]
            except json.JSONDecodeError:
                pass
        return [item.strip() for item in stripped.split(",") if item.strip()]
    return [str(item).strip() for item in value if str(item).strip()]


CsvStrList = Annotated[list[str], NoDecode]


class ServerEndpointConfig(BaseModel):
    """Resolved connection configuration for a single Check Point management server."""

    model_config = ConfigDict(frozen=True)

    name: str
    host: str
    port: int = Field(default=443, ge=1, le=65535)
    api_key: str | None = Field(default=None, repr=False)
    api_version: str | None = Field(default=None)

    @field_serializer("api_key")
    def _mask_api_key(self, value: str | None) -> str | None:
        """Mask `api_key` during Pydantic serialization without hiding the Python attribute."""
        return REDACTED_PLACEHOLDER if value else value

    def __repr__(self) -> str:
        key_state = REDACTED_PLACEHOLDER if self.api_key else None
        if self.api_version is not None:
            return (
                f"ServerEndpointConfig(name={self.name!r}, host={self.host!r}, port={self.port!r}, "
                f"api_key={key_state!r}, api_version={self.api_version!r})"
            )
        return (
            f"ServerEndpointConfig(name={self.name!r}, host={self.host!r}, port={self.port!r}, api_key={key_state!r})"
        )


class TopologyConfidenceWeights(BaseModel):
    """Configurable signed evidence deltas for gateway topology and route confidence calculation."""

    model_config = ConfigDict(extra="ignore")

    # Positive evidence deltas
    route_connected: float = 0.65
    route_static: float = 0.55
    route_dynamic: float = 0.50
    topology_connected: float = 0.50
    topology_specific_prevent: float = 0.40
    topology_specific_detect: float = 0.15
    topology_external_fallback: float = 0.30
    admin_confirmed: float = 0.50
    admin_manual: float = 0.60
    admin_standby_dynamic: float = 0.35

    # Extensible future source hooks (Stages 2–4)
    policy_rule_evidence: float = 0.25
    vpn_encryption_domain: float = 0.45
    policy_rule_match: float = 0.25
    vpn_domain_match: float = 0.45
    bridge_arp_mac_match: float = 0.40

    @model_validator(mode="before")
    @classmethod
    def _sync_stage2_weight_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        copied = dict(data)
        if "policy_rule_evidence" in copied and "policy_rule_match" not in copied:
            copied["policy_rule_match"] = copied["policy_rule_evidence"]
        elif "policy_rule_match" in copied and "policy_rule_evidence" not in copied:
            copied["policy_rule_evidence"] = copied["policy_rule_match"]
        if "vpn_encryption_domain" in copied and "vpn_domain_match" not in copied:
            copied["vpn_domain_match"] = copied["vpn_encryption_domain"]
        elif "vpn_domain_match" in copied and "vpn_encryption_domain" not in copied:
            copied["vpn_encryption_domain"] = copied["vpn_domain_match"]
        return copied

    # Negative conflict / anomaly deltas
    conflict_missing_in_live_routes: float = -0.35
    conflict_routed_to_other_interface_static: float = -0.50
    conflict_routed_to_other_interface_route: float = -0.10
    conflict_cluster_member_drift: float = -0.20


class NamingPrefixes(BaseModel):
    """Convention prefixes and formatting rules used when CPCRUD auto-names objects or services."""

    model_config = ConfigDict(extra="ignore")

    host: str = "Host_"
    network: str = "Net_"
    address_range: str = Field(default="IPR_", validation_alias="address_range")
    range_separator: str = "-"
    compress_range_same_subnet: bool = False
    group: str = "grp"
    group_suffix: str = ""
    tcp: str = "TCP_"
    udp: str = "UDP_"
    icmp: str = "ICMP_"
    icmp6: str = "ICMP6_"
    app_site: str = "Site_"
    app_site_wildcard_marker: str = "_"
    global_object_prefix: str | None = None

    def model_post_init(self, __context: Any) -> None:
        # Support optional alias keys passed via model_validate
        pass

    @classmethod
    def _normalize_mapping_keys(cls, data: Mapping[str, Any]) -> dict[str, Any]:
        norm: dict[str, Any] = dict(data)
        alias_pairs = (
            ("address-range", "address_range"),
            ("range-separator", "range_separator"),
            ("compress-range-same-subnet", "compress_range_same_subnet"),
            ("group-suffix", "group_suffix"),
            ("app-site", "app_site"),
            ("app-site-wildcard-marker", "app_site_wildcard_marker"),
            ("global-object-prefix", "global_object_prefix"),
            ("service_tcp", "tcp"),
            ("service-tcp", "tcp"),
            ("service_udp", "udp"),
            ("service-udp", "udp"),
            ("service_icmp", "icmp"),
            ("service-icmp", "icmp"),
            ("service_icmp6", "icmp6"),
            ("service-icmp6", "icmp6"),
            ("icmpv6", "icmp6"),
        )
        for src_key, dst_key in alias_pairs:
            if src_key in norm:
                if dst_key not in norm:
                    norm[dst_key] = norm[src_key]
                norm.pop(src_key, None)
        return norm

    @classmethod
    def from_mapping(cls, data: Any, *, base: NamingPrefixes | None = None) -> NamingPrefixes:
        """Construct `NamingPrefixes` accepting short, kebab-case, and `service_*` keys."""
        if isinstance(data, cls):
            return data
        if not isinstance(data, Mapping):
            return base if base is not None else cls()
        merged: dict[str, Any] = base.model_dump() if base is not None else {}
        merged.update(cls._normalize_mapping_keys(data))
        return cls.model_validate(merged)

    def format_host(self, ip_address: str) -> str:
        """Generate convention-compliant host name (`Host_<ip>`)."""
        clean = ip_address.strip().replace(":", "_")
        return f"{self.host}{clean}"

    def format_network(self, subnet: str, mask_length: int | str) -> str:
        """Generate convention-compliant network name (`Net_<subnet>_<mask_len>`)."""
        clean_sub = subnet.strip().replace(":", "_")
        return f"{self.network}{clean_sub}_{mask_length}"

    def format_address_range(self, first_ip: str, last_ip: str) -> str:
        """Generate convention-compliant address range name (`IPR_<first>-<last>` or compressed same-`/24`)."""
        f_raw = first_ip.strip()
        l_raw = last_ip.strip()
        if self.compress_range_same_subnet:
            try:
                f_addr = ipaddress.IPv4Address(f_raw)
                l_addr = ipaddress.IPv4Address(l_raw)
                f_octets = f_addr.exploded.split(".")
                l_octets = l_addr.exploded.split(".")
                if f_octets[:3] == l_octets[:3]:
                    return f"{self.address_range}{f_addr.exploded}{self.range_separator}{l_octets[3]}"
            except ValueError:
                pass
        f_clean = f_raw.replace(":", "_")
        l_clean = l_raw.replace(":", "_")
        return f"{self.address_range}{f_clean}{self.range_separator}{l_clean}"

    def format_group(self, base_name: str) -> str:
        """Generate convention-compliant group name applying configured prefix and suffix without duplication."""
        clean = base_name.strip()
        if self.group and not clean.startswith(self.group):
            clean = f"{self.group}{clean}"
        if self.group_suffix and not clean.endswith(self.group_suffix):
            clean = f"{clean}{self.group_suffix}"
        return clean

    def format_tcp(self, port: str | int) -> str:
        """Generate convention-compliant TCP service name (`TCP_<port>`)."""
        return f"{self.tcp}{str(port).strip()}"

    def format_udp(self, port: str | int) -> str:
        """Generate convention-compliant UDP service name (`UDP_<port>`)."""
        return f"{self.udp}{str(port).strip()}"

    def format_icmp(self, icmp_type: int | str, icmp_code: int | None = None) -> str:
        """Generate convention-compliant ICMP service name (`ICMP_<type>` or `ICMP_<type>_<code>`)."""
        if icmp_code is not None:
            return f"{self.icmp}{icmp_type}_{icmp_code}"
        return f"{self.icmp}{icmp_type}"

    def format_icmp6(self, icmp_type: int | str, icmp_code: int | None = None) -> str:
        """Generate convention-compliant ICMPv6 service name (`ICMP6_<type>` or `ICMP6_<type>_<code>`)."""
        if icmp_code is not None:
            return f"{self.icmp6}{icmp_type}_{icmp_code}"
        return f"{self.icmp6}{icmp_type}"

    def format_app_site(self, domain: str, *, is_wildcard: bool = False) -> str:
        """Generate Check Point-safe application-site name (replacing wildcard `*` with marker)."""
        clean = domain.strip()
        if clean.startswith("*."):
            clean = clean[2:]
            eff_wild = True
        elif clean.startswith("*"):
            clean = clean[1:]
            eff_wild = True
        else:
            clean = clean.lstrip(".")
            eff_wild = is_wildcard
        clean = clean.replace("*", "").lstrip(".")
        marker = self.app_site_wildcard_marker if eff_wild else ""
        return f"{self.app_site}{marker}{clean}"

    def apply_global_prefix(self, name: str) -> str:
        """Prepend global_object_prefix when set, return name unchanged when None."""
        if self.global_object_prefix:
            return f"{self.global_object_prefix}{name}"
        return name


_CPCRUD_NAMING_STRING_ENV_VARS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "host",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_HOST",
            "ARODONATA_CPCRUD_PREFIX_HOST",
            "CPCRUD_AUTO_NAME_PREFIX_HOST",
            "CPCRUD_PREFIX_HOST",
        ),
    ),
    (
        "network",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_NETWORK",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_NET",
            "ARODONATA_CPCRUD_PREFIX_NETWORK",
            "CPCRUD_AUTO_NAME_PREFIX_NETWORK",
            "CPCRUD_AUTO_NAME_PREFIX_NET",
            "CPCRUD_PREFIX_NETWORK",
        ),
    ),
    (
        "address_range",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_ADDRESS_RANGE",
            "ARODONATA_CPCRUD_PREFIX_RANGE",
            "CPCRUD_AUTO_NAME_PREFIX_RANGE",
            "CPCRUD_AUTO_NAME_PREFIX_ADDRESS_RANGE",
            "CPCRUD_PREFIX_RANGE",
        ),
    ),
    ("range_separator", ("ARODONATA_CPCRUD_RANGE_SEPARATOR", "CPCRUD_RANGE_SEPARATOR")),
    (
        "group",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_GROUP",
            "ARODONATA_CPCRUD_PREFIX_GROUP",
            "CPCRUD_AUTO_NAME_PREFIX_GROUP",
            "CPCRUD_PREFIX_GROUP",
        ),
    ),
    (
        "group_suffix",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_SUFFIX_GROUP",
            "ARODONATA_CPCRUD_GROUP_SUFFIX",
            "CPCRUD_AUTO_NAME_SUFFIX_GROUP",
            "CPCRUD_GROUP_SUFFIX",
        ),
    ),
    (
        "tcp",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_TCP",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_SERVICE_TCP",
            "CPCRUD_AUTO_NAME_PREFIX_TCP",
            "CPCRUD_AUTO_NAME_PREFIX_SERVICE_TCP",
        ),
    ),
    (
        "udp",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_UDP",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_SERVICE_UDP",
            "CPCRUD_AUTO_NAME_PREFIX_UDP",
            "CPCRUD_AUTO_NAME_PREFIX_SERVICE_UDP",
        ),
    ),
    (
        "icmp",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_ICMP",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_SERVICE_ICMP",
            "CPCRUD_AUTO_NAME_PREFIX_ICMP",
            "CPCRUD_AUTO_NAME_PREFIX_SERVICE_ICMP",
        ),
    ),
    (
        "icmp6",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_ICMP6",
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_SERVICE_ICMP6",
            "ARODONATA_CPCRUD_PREFIX_ICMP6",
            "CPCRUD_AUTO_NAME_PREFIX_ICMP6",
            "CPCRUD_AUTO_NAME_PREFIX_SERVICE_ICMP6",
            "CPCRUD_PREFIX_ICMP6",
        ),
    ),
    (
        "app_site",
        (
            "ARODONATA_CPCRUD_AUTO_NAME_PREFIX_APP_SITE",
            "ARODONATA_CPCRUD_PREFIX_APP_SITE",
            "CPCRUD_AUTO_NAME_PREFIX_APP_SITE",
            "CPCRUD_PREFIX_APP_SITE",
        ),
    ),
    ("app_site_wildcard_marker", ("ARODONATA_CPCRUD_APP_SITE_WILDCARD_MARKER", "CPCRUD_APP_SITE_WILDCARD_MARKER")),
    ("global_object_prefix", ("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "CPCRUD_GLOBAL_OBJECT_PREFIX")),
)

_CPCRUD_NAMING_BOOL_ENV_VARS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "compress_range_same_subnet",
        (
            "ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS",
            "ARODONATA_CPCRUD_COMPRESS_RANGE_SAME_SUBNET",
            "CPCRUD_RANGE_COMPRESS_OCTETS",
            "CPCRUD_COMPRESS_RANGE_SAME_SUBNET",
        ),
    ),
)


def _parse_env_bool(var_name: str, raw: str) -> bool:
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    raise ConfigurationError(f"Invalid boolean value for {var_name!r}: {raw!r}.")


def _resolve_cpcrud_naming_prefixes_env_overrides() -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    for field_name, env_names in _CPCRUD_NAMING_STRING_ENV_VARS:
        for var_name in env_names:
            if var_name in os.environ:
                overrides[field_name] = os.environ[var_name]
                break
    for field_name, env_names in _CPCRUD_NAMING_BOOL_ENV_VARS:
        for var_name in env_names:
            if var_name in os.environ:
                overrides[field_name] = _parse_env_bool(var_name, os.environ[var_name])
                break
    return overrides


class ArodonataSettings(BaseSettings):
    """Type-safe configuration for Arodonata resolved from kwargs and `os.environ`.

    Never loads `.env` files implicitly.
    """

    model_config = SettingsConfigDict(
        env_file=None,
        extra="ignore",
        populate_by_name=False,
    )

    # Multi-server positional topology
    mgmt_names: CsvStrList = Field(
        default_factory=list,
        validation_alias=AliasChoices("ARODONATA_MGMT_NAMES", "MGMT_NAMES"),
    )
    mgmt_servers: CsvStrList = Field(
        default_factory=list,
        validation_alias=AliasChoices("ARODONATA_MGMT_SERVERS", "MGMT_SERVERS"),
    )
    api_keys: CsvStrList = Field(
        default_factory=list,
        repr=False,
        validation_alias=AliasChoices("ARODONATA_API_KEYS", "API_KEYS"),
    )
    api_key_vars: CsvStrList = Field(
        default_factory=list,
        validation_alias=AliasChoices("ARODONATA_API_KEY_VARS", "API_KEY_VARS"),
    )
    api_versions: CsvStrList = Field(
        default_factory=list,
        validation_alias=AliasChoices("ARODONATA_API_VERSIONS", "MGMT_API_VERSIONS"),
    )

    # Single-server convenience fields
    mgmt_name: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_MGMT_NAME", "MGMT_NAME"),
    )
    mgmt_ip: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_MGMT_IP", "MGMT_IP"),
    )
    mgmt_port: int = Field(
        default=443,
        ge=1,
        le=65535,
        validation_alias=AliasChoices("ARODONATA_MGMT_PORT", "MGMT_PORT"),
    )
    max_response_bytes: int = Field(
        default=67_108_864,
        ge=1024,
        validation_alias=AliasChoices("ARODONATA_MAX_RESPONSE_BYTES"),
    )
    api_version: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_API_VERSION", "MGMT_API_VERSION"),
    )
    api_key: str | None = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("ARODONATA_API_KEY", "MGMT_API_KEY"),
    )
    username: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_USERNAME", "MGMT_USER", "MGMT_USERNAME"),
    )
    password: str | None = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("ARODONATA_PASSWORD", "MGMT_PASSWORD"),
    )

    # Resolved authentication mode
    auth_mode: AuthMode = Field(
        default="dynamic",
        validation_alias=AliasChoices("ARODONATA_AUTH_MODE"),
    )

    # Operational timeout budgets (seconds)
    connect_timeout: float = Field(
        default=30.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_CONNECT_TIMEOUT"),
    )
    api_timeout: float = Field(
        default=120.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_API_TIMEOUT"),
    )
    login_timeout: float = Field(
        default=120.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_LOGIN_TIMEOUT"),
    )
    task_timeout: float = Field(
        default=900.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_TASK_TIMEOUT"),
    )
    rate_limit_slot_timeout: float = Field(
        default=90.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_RATE_LIMIT_SLOT_TIMEOUT"),
    )
    readonly_transport_retries: int = Field(
        default=2,
        ge=0,
        le=5,
        validation_alias=AliasChoices("ARODONATA_READONLY_TRANSPORT_RETRIES"),
    )
    sync_lock_wait_timeout: float = Field(
        default=0.0,
        ge=0.0,
        le=600.0,
        validation_alias=AliasChoices("ARODONATA_SYNC_LOCK_WAIT_TIMEOUT"),
    )

    # Session, concurrency, and rate limiting
    session_timeout: int = Field(
        default=600,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_SESSION_TIMEOUT"),
    )
    session_expire_seconds: int = Field(
        default=540,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_SESSION_EXPIRE_SECONDS", "ARODONATA_SESSION_EXPIRE"),
    )
    concurrent_limit: int = Field(
        default=4,
        ge=1,
        le=20,
        validation_alias=AliasChoices("ARODONATA_CONCURRENT_LIMIT"),
    )
    domain_sync_concurrency: int = Field(
        default=0,
        ge=0,
        le=20,
        validation_alias=AliasChoices("ARODONATA_DOMAIN_SYNC_CONCURRENCY"),
    )
    route_collect_concurrency: int = Field(
        default=0,
        ge=0,
        le=32,
        validation_alias=AliasChoices("ARODONATA_ROUTE_COLLECT_CONCURRENCY"),
    )
    max_routes_per_gateway: int = Field(
        default=50000,
        ge=100,
        le=500000,
        validation_alias=AliasChoices("ARODONATA_MAX_ROUTES_PER_GATEWAY"),
    )
    max_query_pages: int = Field(
        default=5000,
        ge=1,
        le=100_000,
        validation_alias=AliasChoices("ARODONATA_MAX_QUERY_PAGES"),
    )
    max_query_objects: int = Field(
        default=1_000_000,
        ge=1,
        le=10_000_000,
        validation_alias=AliasChoices("ARODONATA_MAX_QUERY_OBJECTS"),
    )
    login_throttle_window: float = Field(
        default=70.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_LOGIN_THROTTLE_WINDOW"),
    )
    login_max_wait: float = Field(
        default=900.0,
        gt=0,
        validation_alias=AliasChoices("ARODONATA_LOGIN_MAX_WAIT"),
    )

    # Cache and sync parameters
    cache_ttl: int = Field(
        default=300,
        ge=0,
        validation_alias=AliasChoices("ARODONATA_CACHE_TTL"),
    )
    domain_list_ttl: int = Field(
        default=3600,
        ge=0,
        validation_alias=AliasChoices("ARODONATA_DOMAIN_LIST_TTL"),
    )
    max_incremental_changes: int = Field(
        default=500,
        ge=1,
        validation_alias=AliasChoices("ARODONATA_MAX_INCREMENTAL_CHANGES"),
    )
    max_cache_scan_rows: int = Field(
        default=100_000,
        ge=100,
        validation_alias=AliasChoices("ARODONATA_MAX_CACHE_SCAN_ROWS"),
    )
    default_object_types: CsvStrList = Field(
        default_factory=lambda: list(DEFAULT_OBJECT_TYPES),
        validation_alias=AliasChoices("ARODONATA_DEFAULT_OBJECT_TYPES"),
    )

    # TLS identity verification
    tls_trust: TlsTrustMode = Field(
        default="tofu",
        validation_alias=AliasChoices("ARODONATA_TLS_TRUST"),
    )
    tls_known_hosts_path: str = Field(
        default_factory=lambda: str(Path.home() / ".config" / "arodonata" / "tls_known_hosts.json"),
        validation_alias=AliasChoices("ARODONATA_TLS_KNOWN_HOSTS_PATH"),
    )
    tls_fingerprints: str = Field(
        default="",
        validation_alias=AliasChoices("ARODONATA_TLS_FINGERPRINTS"),
    )

    # Storage defaults
    database_url: str = Field(
        default="sqlite+aiosqlite:///:memory:",
        validation_alias=AliasChoices("ARODONATA_DATABASE_URL"),
    )
    sqlite_busy_timeout_ms: int = Field(
        default=30000,
        ge=0,
        validation_alias=AliasChoices("ARODONATA_SQLITE_BUSY_TIMEOUT_MS"),
    )
    sid_cache_encryption_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_SID_CACHE_KEY"),
    )
    persist_sid_cache: bool = Field(
        default=True,
        validation_alias=AliasChoices("ARODONATA_PERSIST_SID_CACHE"),
    )

    # Optional CPCRUD schema override and default naming profile
    cpcrud_schema_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_CPCRUD_SCHEMA_PATH"),
    )
    cpcrud_naming_prefixes: Annotated[NamingPrefixes, NoDecode] = Field(
        default_factory=NamingPrefixes,
        validation_alias=AliasChoices("ARODONATA_CPCRUD_NAMING_PREFIXES", "CPCRUD_NAMING_PREFIXES"),
    )

    # OpenTelemetry module span gating
    trace_modules: str = Field(
        default="",
        validation_alias=AliasChoices("ARODONATA_TRACE_MODULES"),
    )

    # Topology & route evidence delta confidence weights
    topology_confidence_weights: Annotated[TopologyConfidenceWeights, NoDecode] = Field(
        default_factory=TopologyConfidenceWeights,
        validation_alias=AliasChoices("ARODONATA_TOPOLOGY_CONFIDENCE_WEIGHTS"),
    )

    # CPRID script execution mode & canonical repository script name
    cprid_script_mode: CpridScriptMode = Field(
        default="inline",
        validation_alias=AliasChoices("ARODONATA_CPRID_SCRIPT_MODE"),
    )
    cprid_repository_script_name: str = Field(
        default="arodonata-collect-routes-v1",
        validation_alias=AliasChoices("ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME"),
    )
    deduplicate_ha_mds_domains: bool = Field(
        default=True,
        validation_alias=AliasChoices("ARODONATA_DEDUPLICATE_HA_MDS_DOMAINS"),
    )
    vsnext_smo_map: Annotated[dict[str, str], NoDecode] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("ARODONATA_VSNEXT_SMO_MAP"),
    )

    # Unified gateway execution & optional pooled SSH parameters
    gateway_ssh_concurrency: int = Field(
        default=10,
        ge=1,
        le=64,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_CONCURRENCY"),
    )
    gateway_cprid_concurrency: int = Field(
        default=0,
        ge=0,
        le=16,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_CPRID_CONCURRENCY"),
    )
    gateway_ssh_connect_timeout: float = Field(
        default=10.0,
        gt=0,
        le=120.0,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_CONNECT_TIMEOUT"),
    )
    gateway_ssh_pool_idle_ttl: float = Field(
        default=300.0,
        ge=0.0,
        le=86400.0,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_POOL_IDLE_TTL"),
    )
    gateway_gexec_timeout: int = Field(
        default=30,
        ge=5,
        le=600,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_GEXEC_TIMEOUT"),
    )
    gateway_ssh_username: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_USERNAME"),
    )
    gateway_ssh_port: int = Field(
        default=22,
        ge=1,
        le=65535,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_PORT"),
    )
    gateway_ssh_key_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_KEY_PATH"),
    )
    gateway_ssh_password: SecretStr | None = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_PASSWORD"),
    )
    gateway_ssh_passphrase: SecretStr | None = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_PASSPHRASE"),
    )
    gateway_ssh_host_key_policy: SshHostKeyPolicy = Field(
        default="known_hosts",
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY"),
    )
    gateway_ssh_known_hosts_path: str = Field(
        default_factory=lambda: str(Path.home() / ".config" / "arodonata" / "ssh_known_hosts"),
        validation_alias=AliasChoices("ARODONATA_GATEWAY_SSH_KNOWN_HOSTS_PATH"),
    )

    def __init__(self, **data: Any) -> None:
        model_fields = type(self).model_fields
        remapped: dict[str, Any] = {}
        for key, value in data.items():
            field = model_fields.get(key)
            if (
                field is not None
                and isinstance(field.validation_alias, AliasChoices)
                and field.validation_alias.choices
            ):
                first_alias = field.validation_alias.choices[0]
                if isinstance(first_alias, str):
                    remapped[first_alias] = value
                    continue
            remapped[key] = value
        super().__init__(**remapped)

    @field_validator("mgmt_names", "mgmt_servers", "api_keys", "api_key_vars", "api_versions", mode="before")
    @classmethod
    def _parse_csv_list(cls, value: Any) -> list[str]:
        return _split_csv(value)

    @field_validator("default_object_types", mode="before")
    @classmethod
    def _parse_default_object_types(cls, value: Any) -> list[str]:
        if value is None:
            return list(DEFAULT_OBJECT_TYPES)
        if isinstance(value, str) and not value.strip():
            return list(DEFAULT_OBJECT_TYPES)
        raw_tokens = _split_csv(value)
        if not raw_tokens:
            raise ConfigurationError("default_object_types must not be empty.")
        part = partition_entity_types(raw_tokens)
        rejected = [*part.service_types, *part.asset_types]
        if rejected:
            raise ConfigurationError(
                "default_object_types only accepts network/object types, not service or asset types: "
                f"{', '.join(rejected)}."
            )
        if not part.object_types:
            raise ConfigurationError("default_object_types must contain at least one valid object type.")
        return part.object_types

    @field_validator("cprid_repository_script_name", mode="after")
    @classmethod
    def _validate_cprid_repository_script_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("cprid_repository_script_name must not be blank.")
        return cleaned

    @field_validator("topology_confidence_weights", mode="before")
    @classmethod
    def _parse_topology_confidence_weights(cls, value: Any) -> Any:
        if value is None:
            return TopologyConfidenceWeights()
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return TopologyConfidenceWeights()
            try:
                decoded = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ConfigurationError(f"Invalid JSON for topology_confidence_weights: {exc}") from exc
            if not isinstance(decoded, Mapping):
                raise ConfigurationError("topology_confidence_weights JSON value must decode to an object.")
            return decoded
        return value

    @field_validator("vsnext_smo_map", mode="before")
    @classmethod
    def _parse_vsnext_smo_map(cls, value: Any) -> dict[str, str]:
        if value is None:
            return {}
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return {}
            if raw.startswith("{"):
                try:
                    decoded = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ConfigurationError(f"Invalid JSON for vsnext_smo_map: {exc}") from exc
                if not isinstance(decoded, Mapping):
                    raise ConfigurationError("vsnext_smo_map JSON value must decode to an object.")
                value = decoded
            else:
                parsed: dict[str, str] = {}
                for item in raw.split(","):
                    part = item.strip()
                    if not part:
                        continue
                    if "=" not in part:
                        raise ConfigurationError(
                            f"Invalid vsnext_smo_map entry {part!r}; expected 'gateway=smo_chassis' or JSON object."
                        )
                    k, v = part.split("=", 1)
                    if k.strip() and v.strip():
                        parsed[k.strip()] = v.strip()
                return parsed
        if isinstance(value, Mapping):
            return {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip() and str(v).strip()}
        raise ConfigurationError(
            "vsnext_smo_map must be a mapping, JSON object string, or comma-separated key=value pairs."
        )

    @model_validator(mode="before")
    @classmethod
    def _resolve_cpcrud_naming_prefixes(cls, values: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(values, dict):
            return values
        copied = dict(values)
        env_overrides = _resolve_cpcrud_naming_prefixes_env_overrides()

        raw_key: str | None = None
        for cand_key in ("ARODONATA_CPCRUD_NAMING_PREFIXES", "CPCRUD_NAMING_PREFIXES", "cpcrud_naming_prefixes"):
            if cand_key in copied:
                raw_key = cand_key
                break

        if raw_key is None:
            copied["ARODONATA_CPCRUD_NAMING_PREFIXES"] = NamingPrefixes.from_mapping(env_overrides)
            return copied

        raw_val = copied[raw_key]
        if isinstance(raw_val, NamingPrefixes):
            return copied
        if isinstance(raw_val, str):
            raw_stripped = raw_val.strip()
            if not raw_stripped:
                copied[raw_key] = NamingPrefixes.from_mapping(env_overrides)
                return copied
            try:
                parsed = json.loads(raw_stripped)
            except json.JSONDecodeError as exc:
                raise ConfigurationError(f"Invalid JSON for {raw_key}: {exc}") from exc
            if not isinstance(parsed, Mapping):
                raise ConfigurationError(f"{raw_key} must decode to a JSON object.")
            merged = {**env_overrides, **NamingPrefixes._normalize_mapping_keys(parsed)}
            copied[raw_key] = NamingPrefixes.from_mapping(merged)
        elif isinstance(raw_val, Mapping):
            merged = {**env_overrides, **NamingPrefixes._normalize_mapping_keys(raw_val)}
            copied[raw_key] = NamingPrefixes.from_mapping(merged)
        elif raw_val is None:
            copied[raw_key] = NamingPrefixes.from_mapping(env_overrides)
        return copied

    @model_validator(mode="after")
    def _validate_topology_and_auth_mode(self) -> ArodonataSettings:
        # 1. Normalize single-server fallback into mgmt_servers / mgmt_names if needed
        if not self.mgmt_servers and self.mgmt_ip:
            self.mgmt_servers = [self.mgmt_ip.strip()]
        if not self.mgmt_names and self.mgmt_servers:
            if len(self.mgmt_servers) == 1 and self.mgmt_name:
                self.mgmt_names = [self.mgmt_name.strip()]
            elif len(self.mgmt_servers) == 1 and self.mgmt_ip:
                self.mgmt_names = [self.mgmt_name.strip() if self.mgmt_name else self.mgmt_ip.strip()]

        # 2. Resolve API keys with strict precedence: explicit api_keys > single api_key > api_key_vars
        #    When username/password credentials are provided (and no explicit api_keys), do not absorb ambient api_key.
        has_credentials = bool(self.username or self.password)
        if not self.api_keys and not has_credentials:
            if self.api_key:
                self.api_keys = [self.api_key.strip()]
            elif self.api_key_vars:
                resolved_keys: list[str] = []
                for var_name in self.api_key_vars:
                    env_val = os.environ.get(var_name, "").strip()
                    if not env_val:
                        raise ConfigurationError(
                            f"Environment variable {var_name!r} referenced in API_KEY_VARS is not set or empty."
                        )
                    resolved_keys.append(env_val)
                self.api_keys = resolved_keys

        # 3. Validate positional counts between mgmt_names and mgmt_servers
        if self.mgmt_names and self.mgmt_servers and len(self.mgmt_names) != len(self.mgmt_servers):
            raise ConfigurationError(
                f"Mismatched server topology counts: mgmt_names has {len(self.mgmt_names)} entries "
                f"while mgmt_servers has {len(self.mgmt_servers)} entries."
            )
        if self.mgmt_names and not self.mgmt_servers:
            raise ConfigurationError(
                f"Mismatched server topology counts: mgmt_names has {len(self.mgmt_names)} entries "
                "while mgmt_servers is empty."
            )
        if self.mgmt_servers and not self.mgmt_names:
            raise ConfigurationError(
                f"Mismatched server topology counts: mgmt_servers has {len(self.mgmt_servers)} entries "
                "while mgmt_names is empty."
            )

        # 4. Determine auth_mode and validate mode-specific requirements
        has_api_keys = bool(self.api_keys)

        if has_credentials and not has_api_keys:
            if not (self.username and self.password):
                raise MissingConfigurationError(
                    "Both username and password are required for credential authentication."
                )
            if not self.mgmt_servers:
                raise MissingConfigurationError(
                    "A target management server address (mgmt_ip or mgmt_servers) is required for credential mode."
                )
            self.auth_mode = "credential"
        elif has_api_keys:
            if len(self.api_keys) != len(self.mgmt_servers) or len(self.api_keys) != len(self.mgmt_names):
                raise ConfigurationError(
                    f"Mismatched server and API key counts: mgmt_names={len(self.mgmt_names)}, "
                    f"mgmt_servers={len(self.mgmt_servers)}, api_keys={len(self.api_keys)}."
                )
            self.auth_mode = "api_key"
        else:
            self.auth_mode = "dynamic"

        # 5. Normalize tls_known_hosts_path & SSH paths (~ expansion)
        if self.tls_known_hosts_path:
            self.tls_known_hosts_path = str(Path(self.tls_known_hosts_path).expanduser())
        if self.gateway_ssh_known_hosts_path:
            self.gateway_ssh_known_hosts_path = str(Path(self.gateway_ssh_known_hosts_path).expanduser())
        if self.gateway_ssh_key_path:
            self.gateway_ssh_key_path = str(Path(self.gateway_ssh_key_path).expanduser())

        # 6. Validate trace_modules syntax eagerly (without overwriting global host rules if empty)
        if self.trace_modules:
            _ = parse_trace_modules(self.trace_modules)

        # 7. Resolve default domain_sync_concurrency capped at 2 unless explicitly overridden
        if self.domain_sync_concurrency == 0:
            self.domain_sync_concurrency = min(2, max(1, self.concurrent_limit - 1))

        # 8. Resolve default route_collect_concurrency so cprid/SSH route collection leaves API headroom
        if self.route_collect_concurrency == 0:
            self.route_collect_concurrency = min(4, max(1, self.concurrent_limit // 2))

        return self

    @property
    def servers(self) -> dict[str, ServerEndpointConfig]:
        """Return positional mapping of `mgmt_name -> ServerEndpointConfig`."""
        registry: dict[str, ServerEndpointConfig] = {}
        for idx, (name, raw_server) in enumerate(zip(self.mgmt_names, self.mgmt_servers)):
            host, port = _parse_host_port(raw_server, default_port=self.mgmt_port)
            key = self.api_keys[idx] if idx < len(self.api_keys) else None
            ver = self.api_versions[idx] if idx < len(self.api_versions) else self.api_version
            registry[name] = ServerEndpointConfig(name=name, host=host, port=port, api_key=key, api_version=ver)
        return registry

    @property
    def effective_gateway_cprid_concurrency(self) -> int:
        """Resolved per-MDS CPRID concurrency (`gateway_cprid_concurrency` or fallback to `route_collect_concurrency`)."""
        if self.gateway_cprid_concurrency > 0:
            return self.gateway_cprid_concurrency
        return max(1, int(self.route_collect_concurrency))

    @property
    def trace_modules_rules(self) -> dict[str, bool]:
        """Parsed OpenTelemetry module span gating rules."""
        return parse_trace_modules(self.trace_modules)

    def configure_tracing(self) -> dict[str, bool]:
        """Apply `trace_modules` rules if non-empty; preserve host rules when empty."""
        return apply_trace_modules(self.trace_modules)

    def resolve_read_timeout(self, budget: float | None = None) -> float:
        """Compute socket read timeout for an API call (`budget + 5` or `max(api, login) + 5`)."""
        if budget is not None:
            return float(budget) + 5.0
        return float(max(self.api_timeout, self.login_timeout)) + 5.0

    @field_serializer("password", "api_key")
    def _mask_optional_secret(self, value: str | None) -> str | None:
        """Mask optional string credentials during Pydantic serialization."""
        return REDACTED_PLACEHOLDER if value else value

    @field_serializer("sid_cache_encryption_key", "gateway_ssh_password", "gateway_ssh_passphrase")
    def _mask_secret_str(self, value: SecretStr | None) -> str | None:
        """Mask optional `SecretStr` credentials during Pydantic serialization."""
        return REDACTED_PLACEHOLDER if (value is not None and value.get_secret_value()) else None

    @field_serializer("api_keys")
    def _mask_api_keys(self, value: list[str]) -> list[str]:
        """Mask configured API keys during Pydantic serialization."""
        return [REDACTED_PLACEHOLDER for _ in value] if value else value

    @field_serializer("database_url")
    def _mask_database_url_field(self, value: str) -> str:
        """Mask embedded database URL passwords during Pydantic serialization."""
        return mask_database_url(value)

    def __repr__(self) -> str:
        fields_repr: list[str] = []
        for name in type(self).model_fields:
            val = getattr(self, name)
            if name in (
                "api_keys",
                "api_key",
                "password",
                "sid_cache_encryption_key",
                "gateway_ssh_password",
                "gateway_ssh_passphrase",
            ):
                raw_secret = val.get_secret_value() if isinstance(val, SecretStr) else val
                masked: Any = (
                    [REDACTED_PLACEHOLDER for _ in raw_secret]
                    if isinstance(raw_secret, list) and raw_secret
                    else (REDACTED_PLACEHOLDER if raw_secret else None if isinstance(val, SecretStr) else val)
                )
                fields_repr.append(f"{name}={masked!r}")
            elif name == "database_url" and isinstance(val, str):
                fields_repr.append(f"{name}={mask_database_url(val)!r}")
            else:
                fields_repr.append(f"{name}={val!r}")
        return f"ArodonataSettings({', '.join(fields_repr)})"

    def __str__(self) -> str:
        return self.__repr__()


def parse_host_port(raw_server: str, *, default_port: int = 443) -> tuple[str, int]:
    """Split `host`, `host:port`, `[ipv6]:port`, or bare IPv6 `2001:db8::1` into `(host, port)`."""
    cleaned = raw_server.strip()
    if not cleaned:
        return "", default_port

    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket == -1:
            raise ConfigurationError(f"Malformed bracketed IPv6 address {raw_server!r}: missing closing ']'.")
        host_inner = cleaned[1:end_bracket].strip()
        remainder = cleaned[end_bracket + 1 :].strip()
        try:
            addr = ipaddress.ip_address(host_inner)
            normalized_host = addr.compressed
        except ValueError:
            normalized_host = host_inner
        if not remainder:
            return normalized_host, default_port
        if remainder.startswith(":") and remainder[1:].isdigit():
            port_val = int(remainder[1:])
            if not (1 <= port_val <= 65535):
                raise ConfigurationError(f"Port out of range in {raw_server!r}: {port_val}")
            return normalized_host, port_val
        raise ConfigurationError(f"Malformed port suffix in bracketed address {raw_server!r}.")

    # Check if cleaned is a bare IPv6 literal (contains >= 2 colons or valid ip_address v6)
    try:
        addr = ipaddress.ip_address(cleaned)
        if addr.version == 6:
            return addr.compressed, default_port
    except ValueError:
        pass

    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            port_val = int(port_part)
            if not (1 <= port_val <= 65535):
                raise ConfigurationError(f"Port out of range in {raw_server!r}: {port_val}")
            return host_part.strip(), port_val
    elif cleaned.count(":") > 1:
        # Unbracketed multi-colon string that wasn't a bare IPv6 address: check if it's ipv6:port or invalid
        raise ConfigurationError(
            f"Ambiguous IPv6 address/port {raw_server!r}: wrap IPv6 addresses with ports in brackets '[ipv6]:port'."
        )

    return cleaned, default_port


_parse_host_port = parse_host_port
