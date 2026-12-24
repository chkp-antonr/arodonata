# Configuration and Settings Specification

## Purpose

Defines explicit, type-safe configuration resolution for Arodonata (`ArodonataSettings`) and its MCP server (`ArodonataMCPSettings`), supporting static API-key multi-server topologies, static credential authentication, and dynamic/deferred authentication without ever reading `.env` files implicitly inside the library.

## Requirements

### Requirement: Explicit Settings Precedence Without Implicit Dotenv Loading

**ID**: REQ-CONFIG-001\
**Intent**: Keep library configuration deterministic and predictable across working directories without hidden `.env` side effects.\
**Non-goals**: Standalone test harness `.env.test` loading (`REQ-ITEST-003`) or MCP token validation (`REQ-MCP-001`).

`ArodonataSettings` SHALL resolve configuration from explicit constructor keyword arguments over `os.environ` without reading `.env` files automatically, compute derived concurrency and route-limit defaults, and anchor default `tls_known_hosts_path` to `~/.config/arodonata/tls_known_hosts.json` rather than the working directory.

#### Scenario: SCN-CONFIG-001-1 — Constructor keyword overrides environment variable

- **GIVEN** `ARODONATA_CONCURRENT_LIMIT=4` is set in `os.environ`
- **WHEN** `ArodonataSettings` is instantiated with `concurrent_limit=8` (and without `domain_sync_concurrency`, `route_collect_concurrency`, or `max_routes_per_gateway` overrides)
- **THEN** `settings.concurrent_limit` SHALL equal `8`
- **AND** default `domain_sync_concurrency` SHALL be capped at `min(2, max(1, concurrent_limit - 1)) == 2` unless overridden via constructor or `ARODONATA_DOMAIN_SYNC_CONCURRENCY`
- **AND** default `route_collect_concurrency` SHALL be capped at `min(4, max(1, concurrent_limit // 2)) == 4` unless overridden via constructor or `ARODONATA_ROUTE_COLLECT_CONCURRENCY`
- **AND** default `max_routes_per_gateway` SHALL equal `50000` unless overridden via constructor or `ARODONATA_MAX_ROUTES_PER_GATEWAY`

#### Scenario: SCN-CONFIG-001-2 — Environment variable populates field by default

- **GIVEN** `ARODONATA_SESSION_TIMEOUT=900` is present in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated without keyword arguments
- **THEN** `settings.session_timeout` SHALL equal `900`

#### Scenario: SCN-CONFIG-001-3 — Default TLS known-hosts path is independent of working directory

- **GIVEN** different process working directories (`os.getcwd()`)
- **WHEN** `ArodonataSettings()` is instantiated without an explicit `tls_known_hosts_path`
- **THEN** `tls_known_hosts_path` SHALL resolve to the same absolute user-scoped path (`~/.config/arodonata/tls_known_hosts.json`) so changing `os.getcwd()` never resets TOFU trust state

### Requirement: Positional Multi-Server Topology Configuration

**ID**: REQ-CONFIG-002\
**Intent**: Support multi-server and MDSM topologies consistently via positional lists across both library and CLI entry points.\
**Non-goals**: Runtime CMA failover resolution (`REQ-SESS-001`).

The system SHALL support configuring multiple Check Point management servers via comma-separated `mgmt_names` and `mgmt_servers`, optionally paired by position with `api_keys` (or `API_KEY_VARS`), using a single consistent precedence order (`api_keys` keyword/env over `API_KEY_VARS`) across both library and CLI entry points.

#### Scenario: SCN-CONFIG-002-1 — Valid positional server and API key resolution via API_KEY_VARS

- **GIVEN** `MGMT_NAMES="mds1,sms2"`, `MGMT_SERVERS="10.0.0.1,10.0.0.2"`, `API_KEY_VARS="KEY_MDS1,KEY_MDS2"`, `KEY_MDS1="secret1"`, and `KEY_MDS2="secret2"`
- **WHEN** `ArodonataSettings()` resolves the multi-server registry
- **THEN** `mgmt_names` SHALL resolve to `["mds1", "sms2"]` and `mgmt_servers` to `["10.0.0.1", "10.0.0.2"]`
- **AND** `"mds1"` SHALL pair with `"secret1"` and `"sms2"` SHALL pair with `"secret2"`

#### Scenario: SCN-CONFIG-002-2 — Precedence of API_KEYS vs API_KEY_VARS in library vs MCP CLI

- **GIVEN** both `API_KEYS` and `API_KEY_VARS` are present in the environment
- **WHEN** configuration is loaded in library or MCP CLI mode
- **THEN** `ArodonataSettings` SHALL consistently prioritize explicit `API_KEYS` over `API_KEY_VARS` in both modes

#### Scenario: SCN-CONFIG-002-3 — Mismatched server and key counts

- **GIVEN** static API keys whose count disagrees with the number of entries in `mgmt_names` and `mgmt_servers`
- **WHEN** `ArodonataSettings` validates the server registry
- **THEN** validation SHALL raise `ConfigurationError` describing the count mismatch

### Requirement: Authentication Mode and Default Engine Resolution

**ID**: REQ-CONFIG-003\
**Intent**: Support static API keys, static credentials, and deferred dynamic auth uniformly with an auto-owned SQLite default when no engine is supplied.\
**Non-goals**: Runtime session caching and credential eviction (`REQ-SESS-002`, `REQ-SESS-003`).

The system SHALL resolve `auth_mode` to `"api_key"`, `"credential"`, or `"dynamic"` (deferred credentials when servers are configured without static keys or passwords), and SHALL default `engine=None` to an auto-owned in-memory SQLite engine (`sqlite+aiosqlite:///:memory:`) across all authentication modes.

#### Scenario: SCN-CONFIG-003-1 — Credential mode requires management server IP or topology

- **GIVEN** `username` and `password` without `mgmt_ip` or `mgmt_servers`
- **WHEN** settings initialization validates server endpoints
- **THEN** initialization SHALL raise `MissingConfigurationError` stating that a target management server address is required

#### Scenario: SCN-CONFIG-003-2 — Omitted engine auto-creates in-memory SQLite in any authentication mode

- **GIVEN** `"api_key"`, `"credential"`, or `"dynamic"` authentication mode
- **WHEN** `AMgmtClient` or `ArodonataClient` is initialized with `engine=None`
- **THEN** the client SHALL create and own an in-memory `sqlite+aiosqlite:///:memory:` engine
- **AND** `client.close()` SHALL dispose of that auto-created engine

#### Scenario: SCN-CONFIG-003-3 — Dynamic mode initializes cleanly without static credentials

- **GIVEN** `MGMT_NAMES="mds1"` and `MGMT_SERVERS="10.0.0.1"` without `api_keys` or `username`/`password`
- **WHEN** `ArodonataSettings()` initializes
- **THEN** `auth_mode` SHALL resolve to `"dynamic"` without raising `MissingConfigurationError`, deferring credentials to runtime `AuthContext` or `AuthProvider`

### Requirement: Separate Operational Timeout Budgets

**ID**: REQ-CONFIG-004\
**Intent**: Isolate connect, standard RPC, login, task-poll, and rate-limiter wait budgets so slow operations do not starve fast calls.\
**Non-goals**: Transport resend prohibition and phase classification (`REQ-TRANS-007`).

The configuration SHALL maintain distinct timeout settings for TCP/TLS connection establishment (`connect_timeout`, default 30s), standard API calls (`api_timeout`, default 120s), login attempts (`login_timeout`, default 120s), long-running server tasks (`task_timeout`, default 900s), and rate-limiter slot acquisition (`rate_limit_slot_timeout`, default 90s).

#### Scenario: SCN-CONFIG-004-1 — Default read timeout calculation on transport socket

- **GIVEN** an HTTP transport configured from `ArodonataSettings`
- **WHEN** TCP/TLS connects and executes calls with or without an explicit per-call budget
- **THEN** the TCP/TLS connect and handshake timeout SHALL equal `connect_timeout`
- **AND** calls with an explicit per-call budget SHALL use `budget + 5` seconds as the socket read timeout
- **AND** calls without an explicit per-call budget (such as `show-task` polls) SHALL use `max(api_timeout, login_timeout) + 5` seconds

### Requirement: CPRID Repository Script Execution Configuration

**ID**: REQ-CONFIG-005\
**Intent**: Configure repository-script execution mode and script naming cleanly while keeping inline execution as the backward-compatible default.\
**Non-goals**: Script provisioning and execution behavior on management servers (`REQ-CLIENT-010`, `REQ-TOPO-008`).

`ArodonataSettings` SHALL resolve `cprid_script_mode` (`"inline" | "repository" | "auto"`, default `"inline"`, env alias `ARODONATA_CPRID_SCRIPT_MODE`) and `cprid_repository_script_name` (default `"arodonata-collect-routes-v1"`, env alias `ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME`, rejecting blank strings) from constructor arguments and `os.environ` without implicitly loading `.env` files.

#### Scenario: SCN-CONFIG-005-1 — Default mode preserves backward-compatible inline execution

- **WHEN** `ArodonataSettings()` is instantiated without `cprid_script_mode` or `cprid_repository_script_name` overrides
- **THEN** `cprid_script_mode` SHALL equal `"inline"`
- **AND** `cprid_repository_script_name` SHALL equal `"arodonata-collect-routes-v1"`

#### Scenario: SCN-CONFIG-005-2 — Constructor and environment overrides resolve repository mode settings

- **GIVEN** `ARODONATA_CPRID_SCRIPT_MODE="repository"` and `ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME="custom-routes-script"` in `os.environ`
- **WHEN** `ArodonataSettings()` loads from env or receives `ArodonataSettings(cprid_script_mode="auto", cprid_repository_script_name="corp-routes")`
- **THEN** explicit constructor arguments SHALL override `os.environ` without reading `.env` files from disk

#### Scenario: SCN-CONFIG-005-3 — Invalid mode or blank repository script name rejected on settings initialization

- **WHEN** `ArodonataSettings` receives an unsupported `cprid_script_mode` (e.g., `"ssh-only"`) or a blank/whitespace-only `cprid_repository_script_name`
- **THEN** settings validation SHALL fail immediately with `pydantic.ValidationError`

### Requirement: Environment-Backed CPCRUD Naming Profile Configuration

**ID**: REQ-CONFIG-006\
**Intent**: Allow operators to standardize CPCRUD auto-naming prefixes and suffixes via environment variables without passing overrides on every call, including domain-specific overrides for the `Global` domain.\
**Non-goals**: Shorthand parsing and conflict resolution logic (`REQ-CPCRUD-002`, `REQ-CPCRUD-003`).

`ArodonataSettings` SHALL resolve a default `cpcrud_naming_prefixes` profile from constructor arguments and `ARODONATA_CPCRUD_*` (falling back to `CPCRUD_*`) environment variables without loading `.env` files, covering host, network, range, group, service, and application-site formatting. The system SHALL support optional `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` that, when set, prepends the prefix to all auto-generated object names in the `Global` domain.

#### Scenario: SCN-CONFIG-006-1 — Environment variables populate CPCRUD naming profile defaults

- **GIVEN** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"`, `ARODONATA_CPCRUD_RANGE_SEPARATOR="_"`, and `ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ`
- **AND** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_GROUP=""`, `ARODONATA_CPCRUD_AUTO_NAME_SUFFIX_GROUP="_Grp"`, `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_APP_SITE="Site_"`, and `ARODONATA_CPCRUD_APP_SITE_WILDCARD_MARKER="_"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes` SHALL reflect those configured prefixes, suffixes, range separator, compression flag, and wildcard marker without reading `.env` files

#### Scenario: SCN-CONFIG-006-2 — Secondary CPCRUD environment aliases are accepted when ARODONATA_CPCRUD variables are absent

- **GIVEN** `CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"` and `CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ` without `ARODONATA_CPCRUD_*` counterparts
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `cpcrud_naming_prefixes` SHALL resolve those `CPCRUD_*` values as fallback defaults while prioritizing `ARODONATA_CPCRUD_*` and explicit constructor arguments

#### Scenario: SCN-CONFIG-006-3 — CPCRUDService planning uses ArodonataSettings naming profile by default

- **GIVEN** an `ArodonataClient` configured with `settings.cpcrud_naming_prefixes`
- **WHEN** `client.cpcrud.plan(template)` runs without an explicit `naming_prefixes` argument or template `naming_prefixes` block
- **THEN** `CPCRUDService.plan()` SHALL apply `settings.cpcrud_naming_prefixes` when auto-naming newly created objects and services

#### Scenario: SCN-CONFIG-006-4 — Global domain object prefix applies to all objects when configured

- **GIVEN** `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX="g_"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes.global_object_prefix` SHALL equal `"g_"`
- **AND** when planning any object in the `Global` domain, the system SHALL prepend `"g_"` to the auto-generated name (e.g., `g_Host_1.1.1.1`, `g_Net_10.1.1.0_24`, `g_grpMyGroup`)

#### Scenario: SCN-CONFIG-006-5 — Global domain object prefix is disabled by default

- **GIVEN** `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` is **not set** in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes.global_object_prefix` SHALL be `None`
- **AND** planning objects in the `Global` domain SHALL use the same naming as local domains (no prefix added)

### Requirement: OpenTelemetry Module Span Gating Configuration

**ID**: REQ-CONFIG-007\
**Intent**: Allow selective OpenTelemetry span filtering by module prefix without clobbering a host application's existing telemetry configuration.\
**Non-goals**: Span attribute sanitization and secret redaction (`REQ-CLIENT-015`).

The system SHALL support hierarchical dotted-prefix span gating via `ARODONATA_TRACE_MODULES` (`trace_modules`) without owning or resetting the host application's global `TracerProvider` unless rules are explicitly configured.

#### Scenario: SCN-CONFIG-007-1 — Empty trace_modules preserves host tracing rules

- **WHEN** `ArodonataClient` is initialized with `trace_modules=""` (the default)
- **THEN** it SHALL preserve and never overwrite any existing process-global trace gating configuration set by the host application

#### Scenario: SCN-CONFIG-007-2 — Explicit trace_modules applies longest-prefix rules

- **WHEN** `ARODONATA_TRACE_MODULES="arodonata:on,arodonata.api.client:off"` is configured
- **THEN** `trace_modules_rules` SHALL parse into `{"arodonata": True, "arodonata.api.client": False}` and apply to `@traced` spans

### Requirement: Secret and Database Credential Masking in Settings Representations

**ID**: REQ-CONFIG-008\
**Intent**: Prevent accidental credential leakage when settings objects are logged, printed, or serialized.\
**Non-goals**: Runtime `sid` redaction in call results, spans, and reports (`REQ-CLIENT-015`, `REQ-CPCRUD-011`).

`ArodonataSettings` (and `ArodonataMCPSettings.tokens`) SHALL mask all secret fields (`password`, `api_key`, `api_keys`, `tokens`, and `database_url` credentials) across `repr()`, `str()`, `model_dump()`, and `model_dump_json()` unless an explicit secret getter is invoked internally.

#### Scenario: SCN-CONFIG-008-1 — Secrets and database URL passwords masked in repr and serialization

- **GIVEN** an `ArodonataSettings` instance configured with `password`, `api_keys`, or `database_url="postgresql+asyncpg://user:secretpass@db.internal:5432/app"` (or `ArodonataMCPSettings` with `tokens`)
- **WHEN** `repr(settings)`, `str(settings)`, `settings.model_dump()`, or `settings.model_dump_json()` is called
- **THEN** all passwords, API keys, MCP tokens, and the password component of `database_url` SHALL be masked (`"***"`)

### Requirement: Operational Timeout, Cache TTL, and Sync Tuning Configuration

**ID**: REQ-CONFIG-009\
**Intent**: Expose typed, validated settings fields for multi-server API versions, ports, session TTLs, login throttling, cache windows, SQLite busy timeouts, CPCRUD schema path overrides, and topology confidence weights.\
**Non-goals**: Core required `mgmt_names`/`mgmt_servers` parsing (`REQ-CONFIG-001`) or timeout calculation rules (`REQ-CONFIG-004`).

`ArodonataSettings` SHALL expose and validate `api_versions`, `api_version`, `mgmt_port` (`1..65535`), `max_response_bytes` (`>= 1024`, default `67108864`), `max_query_pages` (`>= 1`, default `5000`), `max_query_objects` (`>= 1`, default `1000000`), `session_expire_seconds`, `login_throttle_window`, `login_max_wait`, `domain_list_ttl`, `max_incremental_changes`, `sqlite_busy_timeout_ms`, `cpcrud_schema_path`, and `topology_confidence_weights` with safe defaults and per-server resolution.

#### Scenario: SCN-CONFIG-009-1 — Operational and per-server version settings resolve with validated defaults and overrides

- **WHEN** `ArodonataSettings` is constructed with defaults or overrides (including `mgmt_port <= 0` / `> 65535`, `max_response_bytes < 1024`, `api_versions`, `api_version`, `session_expire_seconds`, `login_throttle_window`, `login_max_wait`, `domain_list_ttl`, `max_incremental_changes`, `sqlite_busy_timeout_ms`, `cpcrud_schema_path`, and `topology_confidence_weights`)
- **THEN** all fields SHALL enforce their Pydantic numeric bounds (`mgmt_port` within `1..65535`, `max_response_bytes >= 1024`) and per-server `api_versions` resolution SHALL fall back to `api_version` when a server entry is omitted

#### Scenario: SCN-CONFIG-009-2 — Pagination page and object caps bound api_query and rulebase paging

- **WHEN** `AMgmtClient.api_query()` exceeds `max_query_pages` or `max_query_objects`, OR `fetch_paged_rulebase()` exceeds `MAX_RULEBASE_OBJECTS`
- **THEN** `api_query()` SHALL return `ApiQueryResult(success=False, code="paging_limit_exceeded")` before unbounded accumulation, and rulebase paging SHALL stop cleanly at the configured object cap

### Requirement: Nested Pydantic Secret Serialization Masking

**ID**: REQ-CONFIG-010\
**Intent**: Prevent settings credentials and database passwords from leaking in plaintext when settings objects are nested inside parent Pydantic v2 models.\
**Non-goals**: Changing top-level `ArodonataSettings` or `ArodonataMCPSettings` environment variable parsing.

`ArodonataSettings` and `ArodonataMCPSettings` MUST enforce secret redaction via Pydantic field serializers so sensitive fields (`password`, `api_key`, `api_keys`, `database_url`, and `tokens`) remain masked in both direct and enclosing-model `model_dump()` and `model_dump_json()` serialization.

#### Scenario: SCN-CONFIG-010-1 — Enclosing Pydantic models serialize nested settings without exposing secrets

- **GIVEN** an `ArodonataSettings` or `ArodonataMCPSettings` instance containing credentials, API keys, bearer tokens, or a database URL password
- **WHEN** an enclosing Pydantic `BaseModel` serializes the nested settings via `model_dump()` or `model_dump_json()`
- **THEN** all sensitive fields SHALL be emitted as redacted placeholders or masked URLs in both Python dicts and JSON output
- **AND** direct `model_dump()` and `model_dump_json()` calls on the settings models SHALL continue masking those fields

### Requirement: Prefixed-Only MCP Environment Resolution

**ID**: REQ-CONFIG-011\
**Intent**: Prevent ambient OS environment variables such as PATH, HOST, PORT, or AUTH_MODE from overriding ARODONATA_MCP_* settings.\
**Non-goals**: Changing ArodonataSettings field names or enabling implicit `.env` file loading (`REQ-CONFIG-001`).

`ArodonataMCPSettings` MUST resolve environment variables strictly from the `ARODONATA_MCP_` prefix and MUST NOT match unprefixed OS environment variables such as `PATH`, `HOST`, `PORT`, `AUTH_MODE`, `TOKENS`, `ALLOW_WRITE_API`, `CPCRUD`, or `ALLOW_INSECURE_UNAUTHENTICATED`. Explicit Python keyword arguments passed to `ArodonataMCPSettings(...)` SHALL remain supported.

#### Scenario: SCN-CONFIG-011-1 — Ambient OS environment variables do not shadow ARODONATA_MCP_* settings

- **GIVEN** `os.environ` contains ambient `PATH`, `HOST=0.0.0.0`, `PORT=9999`, `AUTH_MODE=none`, `ALLOW_WRITE_API=true`, `CPCRUD=true`, and `ALLOW_INSECURE_UNAUTHENTICATED=true`
- **WHEN** `ArodonataMCPSettings()` is instantiated without explicit overrides or with `ARODONATA_MCP_*` variables set
- **THEN** `path` SHALL default to `"/mcp"` (never `os.environ["PATH"]`), `host` SHALL remain `"127.0.0.1"` (or `ARODONATA_MCP_HOST`), and `auth_mode`, `port`, `allow_write_api`, `cpcrud`, and `allow_insecure_unauthenticated` SHALL ignore all unprefixed ambient OS variables
- **AND** explicit Python constructor keyword arguments such as `ArodonataMCPSettings(path="/custom", host="127.0.0.1")` SHALL still apply

### Requirement: Read-Only Transport Retry and Cross-Worker Sync Lock Wait Configuration

**ID**: REQ-CONFIG-012\
**Intent**: Provide bounded, type-validated knobs for read-only transport recovery retries and cross-worker sync lock wait timeouts with backward-compatible defaults.\
**Non-goals**: Changing existing socket connect/read/task timeout budgets (`REQ-CONFIG-004`) or per-MDS concurrency defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `readonly_transport_retries` (`int`, default `2`, range `0..5`, env `ARODONATA_READONLY_TRANSPORT_RETRIES`) and `sync_lock_wait_timeout` (`float`, default `0.0`, range `0.0..600.0`, env `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`), resolving explicit constructor keyword arguments over `os.environ` without implicitly loading `.env` files.

#### Scenario: SCN-CONFIG-012-1 — Resilience defaults and constructor-over-env precedence

- **GIVEN** default environment vs `ARODONATA_READONLY_TRANSPORT_RETRIES="3"` and `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT="30.0"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated without overrides, from `os.environ`, or with explicit constructor keyword arguments
- **THEN** defaults SHALL resolve to `readonly_transport_retries == 2` and `sync_lock_wait_timeout == 0.0`
- **AND** explicit constructor keyword arguments SHALL override `os.environ` without reading `.env` files from disk

#### Scenario: SCN-CONFIG-012-2 — Out-of-range retry or sync lock wait values fail validation

- **WHEN** `ArodonataSettings` receives `readonly_transport_retries < 0` or `> 5`, OR `sync_lock_wait_timeout < 0.0` or `> 600.0`
- **THEN** settings initialization SHALL fail immediately with `pydantic.ValidationError`

### Requirement: Configurable Default Synchronized Object Types

**ID**: REQ-CONFIG-013\
**Intent**: Allow host applications to opt into additional Check Point object types (such as `application-site*`) or narrow default object synchronization via `.env` / `os.environ` without mutating the safe 5-type library fallback.\
**Non-goals**: Service (`DEFAULT_SERVICE_TYPES`) or asset synchronization defaults (`REQ-CACHE-007`, `REQ-CACHE-008`), or implicit `.env` file loading (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose `default_object_types` (`CsvStrList`, default `list(DEFAULT_OBJECT_TYPES)` i.e. `["host", "network", "address-range", "group", "dns-domain"]`, env alias `ARODONATA_DEFAULT_OBJECT_TYPES`), accepting CSV strings, JSON arrays, or Python sequences with `normalize_object_type()` alias normalization and deduplication while rejecting explicit empty lists or service/asset types with `ConfigurationError`.

#### Scenario: SCN-CONFIG-013-1 — Default object types resolve to core network types and accept env/constructor overrides with alias normalization

- **GIVEN** an unset or blank `ARODONATA_DEFAULT_OBJECT_TYPES` vs CSV/JSON values containing aliases (e.g., `"host, network, range, group, dns, app-site, site-category, site-group, host"`)
- **WHEN** `ArodonataSettings()` resolves defaults from `os.environ` or explicit `default_object_types=[...]` constructor keyword arguments
- **THEN** unset or blank `ARODONATA_DEFAULT_OBJECT_TYPES` SHALL resolve to `["host", "network", "address-range", "group", "dns-domain"]` (excluding `APPLICATION_SITE_OBJECT_TYPES`)
- **AND** CSV, JSON array, and keyword overrides SHALL normalize aliases (`range` -> `address-range`, `dns` -> `dns-domain`, `app-site` -> `application-site`, `site-category` -> `application-site-category`, `site-group` -> `application-site-group`) and deduplicate while preserving order, with constructor kwargs overriding `os.environ` without reading `.env` files

#### Scenario: SCN-CONFIG-013-2 — Explicit empty list or non-object types in default_object_types fail validation

- **WHEN** `ArodonataSettings` receives `default_object_types=[]`, JSON `"[]"`, comma-only `" , , "`, or non-object types such as `"service-tcp"` or `"gateway"`
- **THEN** settings initialization SHALL fail immediately with `ConfigurationError`

### Requirement: Optional At-Rest SID Cache Encryption, Non-Persistent SID Mode, and Identity Pepper

**ID**: REQ-CONFIG-014\
**Intent**: Protect cached read-only SIDs and credential digests at rest in shared PostgreSQL or SQLite deployments and allow opting out of persistent SID storage.\
**Non-goals**: Changing SQLite `0700`/`0600` file-permission hardening (`SCN-CACHE-001-4`) or transport TLS pinning (`REQ-TRANS-002`).

`ArodonataSettings` SHALL expose optional `sid_cache_encryption_key` (`SecretStr`, `ARODONATA_SID_CACHE_KEY`), `persist_sid_cache` (`bool = True`), and masked `repr()`/`model_dump()`, failing closed without `cryptography` or on decrypt error, keeping SIDs in memory when `persist_sid_cache=False`, and routing programmatic `sid_cache_encryption_key` into `AuthContext` identity derivation over ambient `ARODONATA_SID_CACHE_KEY`.

#### Scenario: SCN-CONFIG-014-1 — Optional AES-256-GCM encryption protects arodonata_sid_cache at rest and fails closed on decrypt error

- **GIVEN** `ArodonataSettings(sid_cache_encryption_key=...)` with `arodonata[crypto]` installed
- **WHEN** a read-only SID is cached in `arodonata_sid_cache` and subsequently read back or tampered with
- **THEN** the persisted `sid` column SHALL store an encrypted ciphertext envelope (never plaintext `sid`), decrypt cleanly with the matching key, and raise a non-secret configuration/cache error (without returning corrupted SIDs or leaking keys) if decryption fails or `cryptography` is missing
- **AND** `repr(settings)` and `settings.model_dump()` SHALL mask `sid_cache_encryption_key`

#### Scenario: SCN-CONFIG-014-2 — Non-persistent SID mode keeps SIDs in memory only and identity_key binds optional key

- **GIVEN** `ArodonataSettings(persist_sid_cache=False)` or programmatic `ArodonataSettings(sid_cache_encryption_key=...)` (even when `ARODONATA_SID_CACHE_KEY` is unset or holds a different value in `os.environ`)
- **WHEN** read-only sessions, `SessionCleaner`, and CPCRUD executor owner keys derive `auth_identity`
- **THEN** `arodonata_sid_cache` database rows SHALL NOT be written when `persist_sid_cache=False` while in-process read-only SID reuse and logout remain operational
- **AND** `AuthContext.identity_key_for(pepper=...)` (used with `settings.sid_cache_encryption_key`) SHALL incorporate the constructor-supplied installation key without falling back to a stale ambient `ARODONATA_SID_CACHE_KEY`, while the zero-arg `AuthContext.identity_key` property preserves backward compatibility with `ARODONATA_SID_CACHE_KEY`

### Requirement: Gateway Execution Concurrency, gexec Timeout, and Optional SSH Pool Configuration

**ID**: REQ-CONFIG-015\
**Intent**: Provide validated configuration knobs for independent SSH/CPRID concurrency, pooled SSH connections, host-key policy, and `gexec` timeouts with strict secret masking.\
**Non-goals**: Implicitly loading `.env` files (`REQ-CONFIG-001`) or altering `route_collect_concurrency` defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `gateway_ssh_concurrency` (default `10`, `1..64`), `gateway_cprid_concurrency` (default `0`, `0..16`), `gateway_ssh_connect_timeout` (default `10.0`), `gateway_ssh_pool_idle_ttl` (default `300.0`), `gateway_gexec_timeout` (default `30`, `5..600`), and optional SSH credential/host-key settings with `ARODONATA_*` aliases and `SecretStr` masking.

#### Scenario: SCN-CONFIG-015-1 — Gateway execution and SSH settings resolve defaults, env overrides, and bounds validation

- **GIVEN** default environment vs. `ARODONATA_GATEWAY_SSH_CONCURRENCY="16"`, `ARODONATA_GATEWAY_CPRID_CONCURRENCY="3"`, `ARODONATA_GATEWAY_GEXEC_TIMEOUT="45"`, and `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY="strict"`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** defaults SHALL resolve to `gateway_ssh_concurrency == 10`, `gateway_cprid_concurrency == 0` (deferring to `route_collect_concurrency`), `gateway_gexec_timeout == 30`, `gateway_ssh_connect_timeout == 10.0`, `gateway_ssh_pool_idle_ttl == 300.0`, and `gateway_ssh_port == 22`
- **AND** out-of-range concurrency or timeout values SHALL fail immediately with `pydantic.ValidationError`

#### Scenario: SCN-CONFIG-015-2 — SSH password and passphrase SecretStr fields remain masked in all serialization outputs

- **GIVEN** `ArodonataSettings` configured with `gateway_ssh_password` and `gateway_ssh_passphrase`
- **WHEN** `repr(settings)`, `settings.model_dump()`, or `settings.model_dump_json()` is invoked (directly or inside a nesting model)
- **THEN** neither plaintext SSH secret SHALL appear in Python dicts, JSON strings, or `repr()` output
