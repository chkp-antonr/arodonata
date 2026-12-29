"""Unit tests for ArodonataSettings configuration resolution and topology validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ConfigurationError,
    MissingConfigurationError,
)
from arodonata.core.telemetry import set_trace_modules


@pytest.mark.spec("SCN-CONFIG-001-1")
def test_constructor_kwarg_overrides_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """Constructor keyword argument must override ARODONATA_* environment variable."""
    monkeypatch.setenv("ARODONATA_CONCURRENT_LIMIT", "4")
    settings = ArodonataSettings(concurrent_limit=8)
    assert settings.concurrent_limit == 8
    assert settings.domain_sync_concurrency == 2

    low_settings = ArodonataSettings(concurrent_limit=2)
    assert low_settings.domain_sync_concurrency == 1

    monkeypatch.setenv("ARODONATA_DOMAIN_SYNC_CONCURRENCY", "4")
    env_override_settings = ArodonataSettings(concurrent_limit=8)
    assert env_override_settings.domain_sync_concurrency == 4

    explicit_override = ArodonataSettings(concurrent_limit=8, domain_sync_concurrency=3)
    assert explicit_override.domain_sync_concurrency == 3
    assert explicit_override.route_collect_concurrency == 4
    assert explicit_override.max_routes_per_gateway == 50000

    low_route_settings = ArodonataSettings(concurrent_limit=4)
    assert low_route_settings.route_collect_concurrency == 2

    monkeypatch.setenv("ARODONATA_ROUTE_COLLECT_CONCURRENCY", "3")
    monkeypatch.setenv("ARODONATA_MAX_ROUTES_PER_GATEWAY", "25000")
    route_env_settings = ArodonataSettings(concurrent_limit=8)
    assert route_env_settings.route_collect_concurrency == 3
    assert route_env_settings.max_routes_per_gateway == 25000


@pytest.mark.spec("SCN-CONFIG-001-2")
def test_env_var_populates_field_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment variable populates field when omitted from constructor."""
    monkeypatch.setenv("ARODONATA_SESSION_TIMEOUT", "900")
    settings = ArodonataSettings()
    assert settings.session_timeout == 900


@pytest.mark.spec("SCN-CONFIG-002-1")
def test_positional_topology_via_api_key_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """Positional MGMT_NAMES, MGMT_SERVERS, and API_KEY_VARS resolve and pair by index."""
    monkeypatch.setenv("MGMT_NAMES", "mds1,sms2")
    monkeypatch.setenv("MGMT_SERVERS", "10.0.0.1,10.0.0.2:8443")
    monkeypatch.setenv("API_KEY_VARS", "KEY_MDS1,KEY_MDS2")
    monkeypatch.setenv("KEY_MDS1", "secret1")
    monkeypatch.setenv("KEY_MDS2", "secret2")

    settings = ArodonataSettings()
    assert settings.mgmt_names == ["mds1", "sms2"]
    assert settings.mgmt_servers == ["10.0.0.1", "10.0.0.2:8443"]
    assert settings.api_keys == ["secret1", "secret2"]
    assert settings.auth_mode == "api_key"

    servers = settings.servers
    assert servers["mds1"].host == "10.0.0.1"
    assert servers["mds1"].port == 443
    assert servers["mds1"].api_key == "secret1"
    assert servers["sms2"].host == "10.0.0.2"
    assert servers["sms2"].port == 8443
    assert servers["sms2"].api_key == "secret2"

    # Secret hygiene: repr must never expose api_keys
    assert "secret1" not in repr(settings)
    assert "secret2" not in repr(settings)
    assert "secret1" not in repr(servers["mds1"])
    assert REDACTED_PLACEHOLDER in repr(servers["mds1"])


def test_api_keys_precedence_over_api_key_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit API_KEYS must take precedence over API_KEY_VARS."""
    monkeypatch.setenv("MGMT_NAMES", "mds1,sms2")
    monkeypatch.setenv("MGMT_SERVERS", "10.0.0.1,10.0.0.2")
    monkeypatch.setenv("API_KEYS", "explicit_k1,explicit_k2")
    monkeypatch.setenv("API_KEY_VARS", "KEY_MDS1,KEY_MDS2")
    monkeypatch.setenv("KEY_MDS1", "var_k1")
    monkeypatch.setenv("KEY_MDS2", "var_k2")

    settings = ArodonataSettings()
    assert settings.api_keys == ["explicit_k1", "explicit_k2"]
    assert settings.servers["mds1"].api_key == "explicit_k1"
    assert settings.servers["sms2"].api_key == "explicit_k2"


@pytest.mark.spec("SCN-CONFIG-002-3")
def test_mismatched_server_and_key_counts_raises() -> None:
    """Mismatched counts across mgmt_names, mgmt_servers, and api_keys raise ConfigurationError."""
    with pytest.raises(ConfigurationError, match="Mismatched"):
        ArodonataSettings(
            mgmt_names=["mds1", "sms2"],
            mgmt_servers=["10.0.0.1", "10.0.0.2"],
            api_keys=["only_one_key"],
        )

    with pytest.raises(ConfigurationError, match="Mismatched"):
        ArodonataSettings(
            mgmt_names=["mds1"],
            mgmt_servers=["10.0.0.1", "10.0.0.2"],
        )


@pytest.mark.spec("SCN-CONFIG-003-1", "SCN-CONFIG-008-1")
def test_credential_mode_validation() -> None:
    """Credential mode requires target server IP/topology and both username and password."""
    with pytest.raises(MissingConfigurationError, match="management server address"):
        ArodonataSettings(username="admin", password="secret_password")

    with pytest.raises(MissingConfigurationError, match="username and password"):
        ArodonataSettings(mgmt_ip="10.0.0.1", username="admin")

    settings = ArodonataSettings(mgmt_ip="10.0.0.1", username="admin", password="secret_password")
    assert settings.auth_mode == "credential"
    assert settings.mgmt_servers == ["10.0.0.1"]
    assert settings.mgmt_names == ["10.0.0.1"]
    assert "secret_password" not in repr(settings)


@pytest.mark.spec("SCN-CONFIG-003-3")
def test_dynamic_mode_initializes_without_static_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Servers configured without static API keys or credentials resolve auth_mode == 'dynamic'."""
    monkeypatch.setenv("MGMT_NAMES", "mds1")
    monkeypatch.setenv("MGMT_SERVERS", "10.0.0.1")

    settings = ArodonataSettings()
    assert settings.auth_mode == "dynamic"
    assert settings.mgmt_names == ["mds1"]
    assert settings.mgmt_servers == ["10.0.0.1"]
    assert settings.servers["mds1"].api_key is None


def test_timeout_budgets_and_read_timeout_calculation() -> None:
    """Verify separate timeout budgets and socket read timeout calculation."""
    settings = ArodonataSettings()
    assert settings.connect_timeout == 30.0
    assert settings.api_timeout == 120.0
    assert settings.login_timeout == 120.0
    assert settings.task_timeout == 900.0
    assert settings.rate_limit_slot_timeout == 90.0

    # Explicit per-call budget adds 5s
    assert settings.resolve_read_timeout(45.0) == 50.0
    # Unspecified per-call budget uses max(api_timeout, login_timeout) + 5s
    assert settings.resolve_read_timeout(None) == 125.0


@pytest.mark.spec("SCN-CONFIG-007-1", "SCN-CONFIG-007-2")
def test_trace_modules_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify ARODONATA_TRACE_MODULES parsing and host tracing rule preservation."""
    import arlogi.otel.decorator as otel_dec

    set_trace_modules({"existing.host": False})
    try:
        default_settings = ArodonataSettings()
        assert default_settings.trace_modules == ""
        assert default_settings.trace_modules_rules == {}
        default_settings.configure_tracing()
        # Host rules must remain untouched when trace_modules is empty
        assert otel_dec._trace_modules == {"existing.host": False}

        monkeypatch.setenv("ARODONATA_TRACE_MODULES", "arodonata:on,arodonata.api.client:off")
        configured = ArodonataSettings()
        assert configured.trace_modules_rules == {
            "arodonata": True,
            "arodonata.api.client": False,
        }
        configured.configure_tracing()
        assert otel_dec._trace_modules == {
            "arodonata": True,
            "arodonata.api.client": False,
        }
    finally:
        set_trace_modules(None)


@pytest.mark.spec("SCN-CONFIG-001-3", "SCN-CONFIG-008-1")
def test_secret_masking_in_dump_repr_database_url_and_cwd_independent_known_hosts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adversarial test for W3, W24, I9:
    - model_dump() and model_dump_json() mask password, api_key, api_keys, and database_url password
    - repr() and str() mask database_url password
    - Default tls_known_hosts_path is anchored to user home config dir and invariant across chdir()
    - IPv6 mgmt_servers parse cleanly into ServerEndpointConfig
    """
    settings = ArodonataSettings(
        mgmt_names=["mds_v6", "sms_v4"],
        mgmt_servers=["[2001:db8::10]:8443", "2001:db8::20"],
        api_keys=["super_secret_key_1", "super_secret_key_2"],
        database_url="postgresql+asyncpg://dbadmin:top_secret_db_pw@pg.internal:5432/arodonata",
    )

    for text in (repr(settings), str(settings), settings.model_dump_json()):
        assert "super_secret_key_1" not in text
        assert "super_secret_key_2" not in text
        assert "top_secret_db_pw" not in text
        assert REDACTED_PLACEHOLDER in text

    dumped = settings.model_dump()
    assert dumped["api_keys"] == [REDACTED_PLACEHOLDER, REDACTED_PLACEHOLDER]
    assert "top_secret_db_pw" not in dumped["database_url"]
    assert f"dbadmin:{REDACTED_PLACEHOLDER}@pg.internal:5432/arodonata" in dumped["database_url"]

    # Internal servers registry still receives the real keys for authentication
    assert settings.servers["mds_v6"].host == "2001:db8::10"
    assert settings.servers["mds_v6"].port == 8443
    assert settings.servers["mds_v6"].api_key == "super_secret_key_1"
    assert settings.servers["sms_v4"].host == "2001:db8::20"
    assert settings.servers["sms_v4"].port == 443

    # Default tls_known_hosts_path is invariant across working directories
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    monkeypatch.chdir(dir_a)
    path_a = ArodonataSettings().tls_known_hosts_path
    monkeypatch.chdir(dir_b)
    path_b = ArodonataSettings().tls_known_hosts_path
    assert path_a == path_b
    assert Path(path_a).is_absolute()


@pytest.mark.spec("SCN-CONFIG-006-1", "SCN-CONFIG-006-2")
def test_cpcrud_naming_prefixes_from_arodonata_env_and_no_dotenv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`ArodonataSettings.cpcrud_naming_prefixes` reads `ARODONATA_CPCRUD_*` from `os.environ` without loading `.env`."""
    (tmp_path / ".env").write_text("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_HOST=IgnoredDotEnv_\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE", "Range_")
    monkeypatch.setenv("ARODONATA_CPCRUD_RANGE_SEPARATOR", "_")
    monkeypatch.setenv("ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS", "true")
    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_GROUP", "")
    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_SUFFIX_GROUP", "_Grp")
    monkeypatch.setenv("ARODONATA_CPCRUD_AUTO_NAME_PREFIX_APP_SITE", "Site_")
    monkeypatch.setenv("ARODONATA_CPCRUD_APP_SITE_WILDCARD_MARKER", "_")
    # Secondary CPCRUD_* must lose to ARODONATA_CPCRUD_*
    monkeypatch.setenv("CPCRUD_AUTO_NAME_PREFIX_RANGE", "SecondaryRange_")

    settings = ArodonataSettings()
    prefixes = settings.cpcrud_naming_prefixes
    assert prefixes.host == "Host_"
    assert prefixes.address_range == "Range_"
    assert prefixes.range_separator == "_"
    assert prefixes.compress_range_same_subnet is True
    assert prefixes.group == ""
    assert prefixes.group_suffix == "_Grp"
    assert prefixes.app_site == "Site_"
    assert prefixes.app_site_wildcard_marker == "_"
    assert prefixes.format_address_range("10.1.1.1", "10.1.1.9") == "Range_10.1.1.1_9"
    assert prefixes.format_group("AppAccess") == "AppAccess_Grp"
    assert prefixes.format_app_site("*chinacloudapi.cn") == "Site__chinacloudapi.cn"


@pytest.mark.spec("SCN-CONFIG-006-2")
def test_cpcrud_naming_prefixes_secondary_cpcrud_fallback_and_constructor_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Secondary `CPCRUD_*` vars apply when `ARODONATA_CPCRUD_*` are absent; constructor args and validation work."""
    monkeypatch.setenv("CPCRUD_AUTO_NAME_PREFIX_RANGE", "Range_")
    monkeypatch.setenv("CPCRUD_RANGE_COMPRESS_OCTETS", "true")

    fallback_settings = ArodonataSettings()
    assert fallback_settings.cpcrud_naming_prefixes.address_range == "Range_"
    assert fallback_settings.cpcrud_naming_prefixes.compress_range_same_subnet is True

    # Constructor partial dict overrides env vars
    dict_override = ArodonataSettings(cpcrud_naming_prefixes={"address_range": "CustomRange_"})
    assert dict_override.cpcrud_naming_prefixes.address_range == "CustomRange_"
    assert dict_override.cpcrud_naming_prefixes.compress_range_same_subnet is True

    # Constructor NamingPrefixes instance wins cleanly
    from arodonata.cpcrud.models import NamingPrefixes

    explicit_override = ArodonataSettings(cpcrud_naming_prefixes=NamingPrefixes(host="H_"))
    assert explicit_override.cpcrud_naming_prefixes.host == "H_"
    assert explicit_override.cpcrud_naming_prefixes.address_range == "IPR_"

    # Invalid boolean raises ConfigurationError
    monkeypatch.setenv("ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS", "maybe")
    with pytest.raises(ConfigurationError, match="Invalid boolean"):
        ArodonataSettings()


@pytest.mark.spec("SCN-CONFIG-005-1", "SCN-CONFIG-005-2", "SCN-CONFIG-005-3")
def test_cprid_repository_script_settings_precedence_and_validation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify cprid_script_mode and cprid_repository_script_name defaults, precedence, no-.env, and validation."""
    from pydantic import ValidationError as PydanticValidationError

    # Create a .env file in cwd that must NOT be loaded implicitly
    (tmp_path / ".env").write_text(
        'ARODONATA_CPRID_SCRIPT_MODE="repository"\nARODONATA_CPRID_REPOSITORY_SCRIPT_NAME="dotenv-ignored"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    defaults = ArodonataSettings()
    assert defaults.cprid_script_mode == "inline"
    assert defaults.cprid_repository_script_name == "arodonata-collect-routes-v1"

    monkeypatch.setenv("ARODONATA_CPRID_SCRIPT_MODE", "repository")
    monkeypatch.setenv("ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME", "custom-routes-script")
    from_env = ArodonataSettings()
    assert from_env.cprid_script_mode == "repository"
    assert from_env.cprid_repository_script_name == "custom-routes-script"

    from_kwargs = ArodonataSettings(cprid_script_mode="auto", cprid_repository_script_name="  corp-routes  ")
    assert from_kwargs.cprid_script_mode == "auto"
    assert from_kwargs.cprid_repository_script_name == "corp-routes"

    with pytest.raises(PydanticValidationError):
        ArodonataSettings(cprid_script_mode="ssh-only")  # type: ignore[arg-type]

    with pytest.raises(PydanticValidationError):
        ArodonataSettings(cprid_repository_script_name="")

    with pytest.raises(PydanticValidationError):
        ArodonataSettings(cprid_repository_script_name="   ")

    monkeypatch.setenv("ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME", "   ")
    with pytest.raises(PydanticValidationError):
        ArodonataSettings()


@pytest.mark.spec("SCN-CONFIG-010-1")
def test_nested_pydantic_models_serialize_settings_without_exposing_secrets() -> None:
    """SCN-CONFIG-010-1: Enclosing Pydantic models mask secrets via @field_serializer."""
    from pydantic import BaseModel

    from arodonata.mcp.config import ArodonataMCPSettings

    class AppConfig(BaseModel):
        core_cred: ArodonataSettings
        core_keys: ArodonataSettings
        mcp: ArodonataMCPSettings

    core_cred = ArodonataSettings(
        mgmt_ip="10.0.0.1",
        username="admin",
        password="super-secret-password",
        database_url="postgresql+asyncpg://dbuser:secret-db-pass@db.internal:5432/arodonata",
    )
    core_keys = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["10.0.0.2"],
        api_key="single-secret-api-key",
    )
    mcp = ArodonataMCPSettings(
        tokens=["client_a=top-secret-bearer-token-0123456789abcdef"],
    )

    wrapper = AppConfig(core_cred=core_cred, core_keys=core_keys, mcp=mcp)
    dumped = wrapper.model_dump()
    dumped_json = wrapper.model_dump_json()

    assert dumped["core_cred"]["password"] == REDACTED_PLACEHOLDER
    assert "secret-db-pass" not in dumped["core_cred"]["database_url"]
    assert REDACTED_PLACEHOLDER in dumped["core_cred"]["database_url"]
    assert dumped["core_keys"]["api_key"] == REDACTED_PLACEHOLDER
    assert dumped["core_keys"]["api_keys"] == [REDACTED_PLACEHOLDER]
    assert dumped["mcp"]["tokens"] == [REDACTED_PLACEHOLDER]

    for secret in ("super-secret-password", "secret-db-pass", "single-secret-api-key", "top-secret-bearer-token"):
        assert secret not in dumped_json
        assert secret not in core_cred.model_dump_json()
        assert secret not in core_keys.model_dump_json()
        assert secret not in mcp.model_dump_json()


@pytest.mark.spec("SCN-CONFIG-012-1", "SCN-CONFIG-012-2")
def test_readonly_transport_retries_and_sync_lock_wait_timeout_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CONFIG-012-1 / SCN-CONFIG-012-2: Resilience defaults, env/kwarg precedence, and range validation."""
    from pydantic import ValidationError as PydanticValidationError

    monkeypatch.delenv("ARODONATA_READONLY_TRANSPORT_RETRIES", raising=False)
    monkeypatch.delenv("ARODONATA_SYNC_LOCK_WAIT_TIMEOUT", raising=False)

    defaults = ArodonataSettings()
    assert defaults.readonly_transport_retries == 2
    assert defaults.sync_lock_wait_timeout == 0.0

    monkeypatch.setenv("ARODONATA_READONLY_TRANSPORT_RETRIES", "3")
    monkeypatch.setenv("ARODONATA_SYNC_LOCK_WAIT_TIMEOUT", "30.0")
    from_env = ArodonataSettings()
    assert from_env.readonly_transport_retries == 3
    assert from_env.sync_lock_wait_timeout == 30.0

    from_kwargs = ArodonataSettings(readonly_transport_retries=0, sync_lock_wait_timeout=15.5)
    assert from_kwargs.readonly_transport_retries == 0
    assert from_kwargs.sync_lock_wait_timeout == 15.5

    for bad_retries in (-1, 6):
        with pytest.raises(PydanticValidationError):
            ArodonataSettings(readonly_transport_retries=bad_retries)

    for bad_wait in (-0.1, 600.1):
        with pytest.raises(PydanticValidationError):
            ArodonataSettings(sync_lock_wait_timeout=bad_wait)


@pytest.mark.spec("SCN-CONFIG-013-1", "SCN-CONFIG-013-2")
def test_default_object_types_env_kwarg_normalization_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-CONFIG-013-1 / SCN-CONFIG-013-2: default_object_types env/kwarg parsing, aliases, and validation."""
    from arodonata import APPLICATION_SITE_OBJECT_TYPES, DEFAULT_OBJECT_TYPES

    monkeypatch.delenv("ARODONATA_DEFAULT_OBJECT_TYPES", raising=False)

    defaults = ArodonataSettings()
    assert defaults.default_object_types == list(DEFAULT_OBJECT_TYPES)
    for app_type in APPLICATION_SITE_OBJECT_TYPES:
        assert app_type not in defaults.default_object_types

    for blank in ("", "   "):
        monkeypatch.setenv("ARODONATA_DEFAULT_OBJECT_TYPES", blank)
        assert ArodonataSettings().default_object_types == list(DEFAULT_OBJECT_TYPES)

    monkeypatch.setenv(
        "ARODONATA_DEFAULT_OBJECT_TYPES",
        "host, network, range, group, dns, app-site, site-category, site-group, host",
    )
    from_csv = ArodonataSettings()
    assert from_csv.default_object_types == [
        "host",
        "network",
        "address-range",
        "group",
        "dns-domain",
        "application-site",
        "application-site-category",
        "application-site-group",
    ]

    monkeypatch.setenv("ARODONATA_DEFAULT_OBJECT_TYPES", '["host", "group", "application-site"]')
    from_json = ArodonataSettings()
    assert from_json.default_object_types == ["host", "group", "application-site"]

    from_kwargs = ArodonataSettings(default_object_types=["host", "dns"])
    assert from_kwargs.default_object_types == ["host", "dns-domain"]

    with pytest.raises(ConfigurationError, match="must not be empty"):
        ArodonataSettings(default_object_types=[])

    monkeypatch.setenv("ARODONATA_DEFAULT_OBJECT_TYPES", "[]")
    with pytest.raises(ConfigurationError, match="must not be empty"):
        ArodonataSettings()

    monkeypatch.setenv("ARODONATA_DEFAULT_OBJECT_TYPES", " , , ")
    with pytest.raises(ConfigurationError, match="must not be empty"):
        ArodonataSettings()

    for bad_type in ("service-tcp", "gateway"):
        with pytest.raises(ConfigurationError, match="network/object types"):
            ArodonataSettings(default_object_types=["host", bad_type])


@pytest.mark.spec("SCN-CONFIG-014-1", "SCN-CONFIG-014-2")
def test_sid_cache_encryption_key_and_persist_sid_cache_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-CONFIG-014-1 / SCN-CONFIG-014-2: sid_cache_encryption_key masking and persist_sid_cache flag."""
    monkeypatch.delenv("ARODONATA_SID_CACHE_KEY", raising=False)
    monkeypatch.delenv("ARODONATA_PERSIST_SID_CACHE", raising=False)

    defaults = ArodonataSettings()
    assert defaults.sid_cache_encryption_key is None
    assert defaults.persist_sid_cache is True

    settings = ArodonataSettings(
        sid_cache_encryption_key="super-secret-sid-enc-key",  # type: ignore[arg-type]
        persist_sid_cache=False,
    )
    assert settings.persist_sid_cache is False
    assert settings.sid_cache_encryption_key is not None
    assert settings.sid_cache_encryption_key.get_secret_value() == "super-secret-sid-enc-key"
    assert "super-secret-sid-enc-key" not in repr(settings)
    assert "super-secret-sid-enc-key" not in settings.model_dump_json()
    assert settings.model_dump()["sid_cache_encryption_key"] == REDACTED_PLACEHOLDER


@pytest.mark.spec("SCN-CLIENT-023-1")
def test_mask_database_url_redacts_query_secrets() -> None:
    """SCN-CLIENT-023-1: mask_database_url scrubs password/api_key/token query parameters even without userinfo."""
    from arodonata.core.config import mask_database_url

    masked = mask_database_url(
        "postgresql+asyncpg://db.internal:5432/cache?sslmode=verify-full&password=pgpw&token=t123"
    )
    assert "pgpw" not in masked
    assert "t123" not in masked
    assert "sslmode=verify-full" in masked
    assert masked.count(REDACTED_PLACEHOLDER) == 2

    masked_both = mask_database_url("postgresql+asyncpg://:userpw@db.internal/cache?api_key=k999")
    assert "userpw" not in masked_both
    assert "k999" not in masked_both
    assert masked_both.count(REDACTED_PLACEHOLDER) == 2


@pytest.mark.spec("SCN-CONFIG-015-1")
def test_gateway_execution_and_ssh_settings_defaults_env_and_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-CONFIG-015-1: Gateway execution & SSH settings resolve defaults, env overrides, and bounds."""
    from pydantic import ValidationError as PydanticValidationError

    for var in (
        "ARODONATA_GATEWAY_SSH_CONCURRENCY",
        "ARODONATA_GATEWAY_CPRID_CONCURRENCY",
        "ARODONATA_GATEWAY_SSH_CONNECT_TIMEOUT",
        "ARODONATA_GATEWAY_SSH_POOL_IDLE_TTL",
        "ARODONATA_GATEWAY_GEXEC_TIMEOUT",
        "ARODONATA_GATEWAY_SSH_PORT",
        "ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY",
    ):
        monkeypatch.delenv(var, raising=False)

    defaults = ArodonataSettings()
    assert defaults.gateway_ssh_concurrency == 10
    assert defaults.gateway_cprid_concurrency == 0
    assert defaults.effective_gateway_cprid_concurrency == defaults.route_collect_concurrency
    assert defaults.gateway_gexec_timeout == 30
    assert defaults.gateway_ssh_connect_timeout == 10.0
    assert defaults.gateway_ssh_pool_idle_ttl == 300.0
    assert defaults.gateway_ssh_port == 22
    assert defaults.gateway_ssh_host_key_policy == "known_hosts"

    monkeypatch.setenv("ARODONATA_GATEWAY_SSH_CONCURRENCY", "16")
    monkeypatch.setenv("ARODONATA_GATEWAY_CPRID_CONCURRENCY", "3")
    monkeypatch.setenv("ARODONATA_GATEWAY_GEXEC_TIMEOUT", "45")
    monkeypatch.setenv("ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY", "strict")
    monkeypatch.setenv("ARODONATA_GATEWAY_SSH_KEY_PATH", "~/.ssh/id_ed25519")
    monkeypatch.setenv("ARODONATA_GATEWAY_SSH_KNOWN_HOSTS_PATH", "~/.config/arodonata/custom_hosts")

    overridden = ArodonataSettings()
    assert overridden.gateway_ssh_concurrency == 16
    assert overridden.gateway_cprid_concurrency == 3
    assert overridden.effective_gateway_cprid_concurrency == 3
    assert overridden.gateway_gexec_timeout == 45
    assert overridden.gateway_ssh_host_key_policy == "strict"
    assert overridden.gateway_ssh_key_path == str(Path("~/.ssh/id_ed25519").expanduser())
    assert overridden.gateway_ssh_known_hosts_path == str(Path("~/.config/arodonata/custom_hosts").expanduser())

    for bad_kwargs in (
        {"gateway_ssh_concurrency": 0},
        {"gateway_ssh_concurrency": 65},
        {"gateway_cprid_concurrency": -1},
        {"gateway_cprid_concurrency": 17},
        {"gateway_gexec_timeout": 4},
        {"gateway_gexec_timeout": 601},
        {"gateway_ssh_connect_timeout": 0},
        {"gateway_ssh_pool_idle_ttl": -1},
        {"gateway_ssh_port": 70000},
        {"gateway_ssh_host_key_policy": "insecure"},
    ):
        with pytest.raises(PydanticValidationError):
            ArodonataSettings(**bad_kwargs)


@pytest.mark.spec("SCN-CONFIG-015-2")
def test_gateway_ssh_password_and_passphrase_secret_str_masking() -> None:
    """SCN-CONFIG-015-2: SSH password and passphrase SecretStr fields remain masked in all serializations."""
    from pydantic import BaseModel

    class _Wrapper(BaseModel):
        cfg: ArodonataSettings

    settings = ArodonataSettings(
        gateway_ssh_password="ssh-secret-password-99",  # type: ignore[arg-type]
        gateway_ssh_passphrase="ssh-key-passphrase-77",  # type: ignore[arg-type]
    )
    wrapper = _Wrapper(cfg=settings)

    for rendered in (
        repr(settings),
        str(settings),
        settings.model_dump_json(),
        repr(wrapper),
        wrapper.model_dump_json(),
    ):
        assert "ssh-secret-password-99" not in rendered
        assert "ssh-key-passphrase-77" not in rendered

    dumped = settings.model_dump()
    assert dumped["gateway_ssh_password"] == REDACTED_PLACEHOLDER
    assert dumped["gateway_ssh_passphrase"] == REDACTED_PLACEHOLDER
    assert wrapper.model_dump()["cfg"]["gateway_ssh_password"] == REDACTED_PLACEHOLDER
    assert wrapper.model_dump()["cfg"]["gateway_ssh_passphrase"] == REDACTED_PLACEHOLDER


@pytest.mark.spec("SCN-CONFIG-015-2")
def test_nodecode_env_vars_accept_csv_and_blank_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """DA-013: NoDecode env vars decode CSV maps and blank strings without JSON parse crashes."""
    monkeypatch.setenv("ARODONATA_VSNEXT_SMO_MAP", "gw1=smo1,gw2=smo2")
    monkeypatch.setenv("ARODONATA_CPCRUD_NAMING_PREFIXES", "")
    monkeypatch.setenv("ARODONATA_TOPOLOGY_CONFIDENCE_WEIGHTS", "")
    cfg = ArodonataSettings()
    from arodonata.core.config import NamingPrefixes, TopologyConfidenceWeights

    assert cfg.vsnext_smo_map == {"gw1": "smo1", "gw2": "smo2"}
    assert cfg.cpcrud_naming_prefixes == NamingPrefixes()
    assert cfg.topology_confidence_weights == TopologyConfidenceWeights()

    monkeypatch.setenv("ARODONATA_VSNEXT_SMO_MAP", "")
    cfg_blank = ArodonataSettings()
    assert cfg_blank.vsnext_smo_map == {}
