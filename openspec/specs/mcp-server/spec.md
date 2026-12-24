# Model Context Protocol (MCP) Server Specification

## Purpose

Defines the Streamable-HTTP Model Context Protocol server (`arodonata-mcp` CLI and `arodonata.mcp` embeddable ASGI application under `arodonata[mcp]`), authentication and security guards, tool surface (native, cached, structured query/aggregation, rulebase, change report, API reference, and opt-in CPCRUD tools), and prompt templates.

## Requirements

### Requirement: Standalone CLI and Embeddable ASGI Server Modes

**ID**: REQ-MCP-001\
**Intent**: Expose Arodonata securely over Streamable-HTTP MCP in both standalone and embedded ASGI deployments with unified fail-closed security policy, IPv6 support, and Host/Origin checks.\
**Non-goals**: Tool-level domain validation, per-client tool rate limiting (`REQ-MCP-012`), and write-API allowlisting (`REQ-MCP-010`).

The `arodonata.mcp` package SHALL provide `arodonata-mcp`, `create_mcp_server`, and `create_asgi_app`, enforcing unified fail-closed `validate_security_policy()` across all entry points (rejecting wildcards under DNS rebinding protection and unsafe `auth_mode="none"` unless opted in), IPv6 `issuer_url` bracketing, constant-time SHA-256 bearer auth, and `create_asgi_app(mcp_server=...)` parity.

#### Scenario: SCN-MCP-001-1 — Standalone startup validates TLS trust store and auth mode

- **WHEN** `arodonata-mcp` starts up
- **THEN** it SHALL verify the TLS trust store configuration before serving traffic
- **AND** it SHALL exit with code `2` and a clear error if `ARODONATA_MCP_AUTH_MODE=host` or `jwt` (without a verifier) or an invalid ASGI configuration is encountered
- **AND** it SHALL fail closed with exit code `2` when `auth_mode="none"` is paired with non-loopback `--host` (`0.0.0.0`), disabled DNS rebinding protection, non-loopback `allowed_hosts`/`allowed_origins`, or `ALLOWED_HOSTS=*` unless `allow_insecure_unauthenticated=True` (emitting `SECURITY WARNING` once and closing the owned client cleanly)

#### Scenario: SCN-MCP-001-2 — Static bearer token authentication maps token variable name to client_id

- **GIVEN** `ARODONATA_MCP_AUTH_MODE=static` with `ARODONATA_MCP_TOKEN_VARS="TEAM_A_TOKEN,TEAM_B_TOKEN"` or `ARODONATA_MCP_TOKENS` (`c2Vj...=` or `team_a=c2Vj...==`)
- **WHEN** static tokens are parsed and verified
- **THEN** the parser SHALL split on the first `=` or `:` ONLY when the prefix matches `^[A-Za-z_][A-Za-z0-9_-]*$` and the secret is `>= 32` chars (keeping unprefixed base64 whole under a non-secret `client_id` like `token_1`)
- **AND** any secret shorter than 32 characters SHALL raise `ConfigurationError`
- **AND** token comparison SHALL use constant-time SHA-256 digest matching without exposing any secret prefix in `client_id` or `repr()`

#### Scenario: SCN-MCP-001-3 — Embedded JWT mode without token_verifier fails closed on startup

- **WHEN** `create_mcp_server` or `create_asgi_app` is called with `auth_mode="jwt"` and `token_verifier=None`
- **THEN** initialization SHALL raise `ConfigurationError` immediately rather than falling back to unauthenticated access

#### Scenario: SCN-MCP-001-4 — Host authentication mode in embedded ASGI applications

- **WHEN** `create_mcp_server` is called with `auth_mode="host"` for embedding inside an authenticating ASGI host
- **THEN** Arodonata SHALL disable its internal token verifier and rely on the enclosing ASGI host middleware for request authentication

#### Scenario: SCN-MCP-001-5 — DNS rebinding and Origin header protection

- **WHEN** a request arrives with a `Host` header not in `allowed_hosts` (including malformed ports on `host:*` like `localhost:abc`) or a browser `Origin` header not in `allowed_origins`
- **THEN** the server SHALL reject an unlisted or malformed-port `Host` with HTTP `421` and an unlisted `Origin` with HTTP `403`

#### Scenario: SCN-MCP-001-6 — Unified fail-closed security policy rejects unsafe unauthenticated and wildcard configurations across all entry points

- **WHEN** `run_cli`, `create_mcp_server`, or `create_asgi_app` evaluates `validate_security_policy()` on wildcard entries in `allowed_hosts`/`allowed_origins` with `enable_dns_rebinding_protection=True` OR on `auth_mode="none"` paired with non-loopback `host`, disabled DNS rebinding protection, wildcard or non-loopback `allowed_hosts`/`allowed_origins`, `allow_write_api=True`, or `cpcrud=True`
- **THEN** all three entry points SHALL fail closed with `ConfigurationError` (or exit code `2` in CLI) unless `allow_insecure_unauthenticated=True` is explicitly configured for unsafe `auth_mode="none"` (while always permitting loopback read-only `auth_mode="none"` with DNS rebinding protection)

#### Scenario: SCN-MCP-001-7 — IPv6 issuer URL bracketing and create_asgi_app parity prevent split-brain drift

- **WHEN** `create_mcp_server` is constructed with an IPv6 `host` (`"::1"`, `"::"`, `"fe80::1"`) under `auth_mode="static"` or `"jwt"`, OR `create_asgi_app(mcp_server=srv, ...)` is called with an injected server
- **THEN** `AuthSettings.issuer_url` SHALL bracket IPv6 literals cleanly without `ValidationError`
- **AND** `create_asgi_app(mcp_server=srv, ...)` SHALL enforce `validate_security_policy()` on the effective settings and raise `ConfigurationError` whenever runtime overrides (`allow_write_api`, `cpcrud`, `auth_mode`, `client`, conflicting `settings`, `trust_policy`, `token_verifier`, `quota_manager`) conflict with `srv` (while accepting identical `settings`)

### Requirement: Cache-Aligned Tool Surface, Envelopes, and Single-Entity Lookup

**ID**: REQ-MCP-002\
**Intent**: Provide uniform paginated JSON envelopes with cold-cache upgrades and predictable exact/ambiguous/wildcard/substring `show_object` resolution.\
**Non-goals**: Structured SQL-backed aggregation (`REQ-MCP-004`) or cross-domain `get_group_members` (`REQ-MCP-003`).

The MCP server SHALL expose a cache-aligned tool surface (`list_domains`, `list_objects`, `list_services`, `list_assets`, `show_object`, `show_rulebase`, `locate_rules`, `search_objects`, `get_group_members`, `query_objects`, `cache_control`, `locate_gateways`, `api_reference`, `change_report`, `api_call`, and opt-in CPCRUD tools) returning consistent cache-backed JSON envelopes and multi-domain `show_object` resolution.

#### Scenario: SCN-MCP-002-1 — List and search tool response envelope includes source, accurate cache age, and cold-cache auto-upgrade

- **WHEN** `list_domains`, `list_objects`, `list_services`, `list_assets`, `search_objects`, or `query_objects` executes
- **THEN** the JSON text response SHALL return `from`, `to`, `total`, `source` (`"cache"` or `"live"`), `cache_age_seconds` (`null` when no `synced_at` timestamp exists rather than `0.0`), and sliced `objects`
- **AND** when `cache_mode="cache"` runs on an uninitialized scope (`0` sync states for that scope, or `0` cached domain rows for `domains`), it SHALL auto-upgrade to `"smart"`
- **AND** when `mgmt_name` is omitted in `search_objects`, the search SHALL span all configured `mgmt_names` rather than only `mgmt_names[0]`

#### Scenario: SCN-MCP-002-2 — Single-entity show_object resolves across objects, services, assets, and layers with wildcard and substring fallback

- **WHEN** `show_object(uid_or_name=..., mgmt_name=..., domain=..., limit=20, offset=0)` runs across `arodonata_objects`, `arodonata_services`, `arodonata_assets`, and cached rulebase layers (`cache_mode="cache"`, including `"Global"` when `domain` is omitted)
- **THEN** an exact non-wildcard match in one domain SHALL return that entity with `match_type="exact"` and full details
- **AND** an exact non-wildcard match across multiple domains when `domain` is omitted SHALL return `match_type="ambiguous"` with `object=None` and candidate `objects`
- **AND** an explicit `*` or `?` wildcard query SHALL evaluate `fnmatchcase` (`match_type="wildcard"`), returning the full object when `total == 1` or a paginated slice when `total > 1`
- **AND** a non-wildcard query with no exact match SHALL return up to `limit` compact case-insensitive substring candidates (`match_type="substring_candidates"`)

### Requirement: Cache-Only Cross-Domain Group Lookup and Ambiguity Reporting in MCP

**ID**: REQ-MCP-003\
**Intent**: Avoid expensive multi-domain logins when MCP clients inspect a group name without specifying a domain.\
**Non-goals**: Underlying `SearchService` group ambiguity rules (`REQ-CACHE-014`).

When `get_group_members` is called without `domain` (and `group_name_or_uid` is not a `mgmt:domain:name` composite ID), the MCP server SHALL resolve the target group across cached domains including `"Global"` using `cache_mode="cache"` without triggering whole-MDS logins, and SHALL return a structured `match_type="ambiguous"` candidate response when matching groups exist in more than one domain.

#### Scenario: SCN-MCP-003-1 — Cross-domain MCP get_group_members reports ambiguity without whole-MDS sync

- **GIVEN** a cache where `"SharedAdmins"` exists in multiple cached domains
- **WHEN** `get_group_members(group_name_or_uid="SharedAdmins")` is invoked without `domain`
- **THEN** the tool SHALL perform zero remote domain refreshes
- **AND** it SHALL return `match_type="ambiguous"` with candidate domain and composite-ID entries for caller disambiguation

### Requirement: Structured Object Querying, Aggregation, and Type/Field Alias Normalization

**ID**: REQ-MCP-004\
**Intent**: Give MCP agents fast parameterized filtering, counting, and schema discovery with consistent field and `Cpmi*` asset aliases.\
**Non-goals**: Single-entity text search (`REQ-MCP-002`).

`query_objects` (`aggregate="list" | "count" | "describe"`) SHALL support parameterized filtering, grouping, and counting across `arodonata_objects`, `arodonata_services`, and `arodonata_assets` without raw SQL, normalizing `group_by` field aliases and expanding short asset type aliases to Check Point `Cpmi*` classes case-insensitively across `list_assets`, `search_objects`, and `query_objects`.

#### Scenario: SCN-MCP-004-1 — Aggregate object counts across domains in a single tool call

- **WHEN** `query_objects(types=["host", "network"], group_by=["domain_name", "type"], aggregate="count")` (or with `group_by=["domain", "type"]` and `types=["cluster", "vsx", "vs"]`) is called
- **THEN** the tool SHALL run a parameterized cached query distinguishing domain-owned vs `Global` objects via `original_domain`
- **AND** it SHALL return grouped counts in one response, populating both requested alias keys and canonical keys when an alias is used

#### Scenario: SCN-MCP-004-2 — Progressive-disclosure schema description via query_objects

- **WHEN** `query_objects(mgmt_name=..., domain=..., aggregate="describe")` is called (defaulting to `cache_mode="smart"`)
- **THEN** if the target `scope="objects"` has `0` sync states (even if partial topology objects exist) and `cache_mode != "cache"`, it SHALL warm `arodonata_objects` first
- **AND** it SHALL return available domains, management servers, per-type object/service/asset counts, and filterable/groupable field lists

#### Scenario: SCN-MCP-004-3 — Field and asset type aliases normalize consistently across query and search tools

- **WHEN** callers supply `group_by` aliases (`domain` -> `domain_name`, `mgmt`/`server`/`management` -> `mgmt_name`, `object_type`/`asset_type`/`service_type` -> `type`, `orig_domain` -> `original_domain`)
- **AND** callers pass short asset types (`gateway`, `cluster`, `member`, `vsx`, `vs`, `server`) to `list_assets`, `search_objects`, or `query_objects`
- **THEN** the server SHALL normalize field names case-insensitively across `list_assets`, `search_objects`, and `query_objects`
- **AND** it SHALL expand short types to Check Point `Cpmi*` classes (`CpmiGatewayPlain`, `CpmiGatewayCluster`, `CpmiClusterMember`, `CpmiVsxClusterMember`, `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`, `CpmiVsNetobj`, `CpmiVsClusterNetobj`, `CpmiHostCkp`)

### Requirement: Unified Cache Status and Scoped Refresh Control Tool

**ID**: REQ-MCP-005\
**Intent**: Give MCP agents visibility into cache freshness and controlled refresh execution across all scopes.\
**Non-goals**: Background warm-up coalescing in Python client code (`REQ-CLIENT-002`).

The `arodonata[mcp]` server SHALL expose `cache_control` (`action="status" | "refresh"`) reporting per-domain and per-`item_type` freshness from `arodonata_domain_sync_state` and triggering scoped synchronization across `"domains"`, `"objects"`, `"services"`, `"assets"`, `"rulebase"`, and `"topology"` (`gateways`, `collect_routes`). `scope="domains"` merges, strips, and deduplicates `domain` + `domains` upfront before caps and quota.

#### Scenario: SCN-MCP-005-1 — Cache status inspection and refresh across core and topology scopes

- **WHEN** `cache_control(mgmt_name=..., action="status")` or `cache_control(mgmt_name=..., domain=..., action="refresh", scope="objects" | "topology", gateways=..., collect_routes=...)` is called
- **THEN** `action="status"` SHALL return per-domain and per-`item_type` status, `last_published_at`, `last_session_uid`, `synced_at`, and `cache_age_seconds` across all six scopes
- **AND** `action="refresh"` SHALL synchronize the requested scope (forwarding `gateways` and `collect_routes` for `"topology"`), returning `RefreshOutcome` (or `{"scope": "domains", "mgmt_name": ..., "refreshed_count": ..., "domains": [...]}` for `scope="domains"`)

#### Scenario: SCN-MCP-005-2 — scope="domains" refresh validates selectors and charges proportional live quota with rollback

- **GIVEN** `cache_control(action="refresh", scope="domains")` invoked with a singular `domain`, a plural `domains` list (including combined `domain` + `domains` inputs and duplicates), an explicit fan-out count exceeding `live_tool_rate_limit_per_minute` or `MAX_MCP_EXPLICIT_DOMAINS=50`, or an unknown selector, and separately with `mode="cache"`
- **WHEN** the tool executes the domains scope
- **THEN** the singular `domain` and plural `domains` selectors SHALL be merged, stripped, and deduplicated upfront BEFORE explicit fan-out cap validation (`MAX_MCP_EXPLICIT_DOMAINS=50`), proportional live quota charging (`C > L` rejection), and scope validation execute; unknown selectors SHALL be rejected with `ToolFailure` naming the known domains before execution (on a cold domain cache in a live-capable `mode`, the pre-validation refresh path defined by `REQ-MCP-016` resolves the known-domain set, while `mode="cache"` rejects unknown selectors against cached rows without any live call per `REQ-MCP-013`), and fan-out `C > L` SHALL be rejected upfront with `error_code="rate_limit_exceeded"`, `retry_after_seconds=0.0`, and zero remaining consumed quota slots
- **AND** non-cache modes SHALL charge proportional live quota (`merged domain selector count × server count`, implicit refresh capped per `REQ-MCP-014` on an empty bucket) with rollback on failure, while `mode="cache"` SHALL consume zero live quota and issue zero live `show-domains` calls (`REQ-MCP-013`)

### Requirement: Rulebase Inspection and Local Filtering Tool

**ID**: REQ-MCP-006\
**Intent**: Allow MCP agents to inspect package catalogs and filter SmartConsole rulebases offline while falling back to live API for live-only flags.\
**Non-goals**: Underlying hierarchical rule numbering (`REQ-RULE-004`).

`show_rulebase` SHALL inspect cached rulebase catalogs (`arodonata_rulebase_package_layer`, `arodonata_rulebase_layer`) and evaluate local filters against fresh snapshots (`markdown`, `model_friendly`, `raw`, or `cpcrud` format), switching to live Management API queries when `cache_mode="live"` or live-only parameters are requested.

#### Scenario: SCN-MCP-006-1 — Rulebase tool switches between cached SmartConsole view and live query

- **WHEN** `show_rulebase(mgmt_name=..., domain=..., rulebase_type="access" | "nat" | "https" | "threat", ...)` is called
- **THEN** when `package` and `layer` are omitted (or the requested target is not in cache), it SHALL return the domain's cached `packages` and `layers` (including inline layers, parent links, and `implicit_cleanup_action`)
- **AND** when a valid `package` or `layer` has a fresh snapshot without live-only flags, it SHALL filter locally in `markdown`, `model_friendly`, `raw`, or `cpcrud` format
- **AND** `cache_mode="live"` or live-only flags (`show_hits`, `order`, `show_as_ranges`, `show_expiration_settings`, `filter_settings`, `hits_settings`, `dereference_group_members`, `show_membership`) SHALL query the live rulebase API
- **AND** live queries SHALL call `show-access-rulebase`, `show-nat-rulebase`, `show-https-rulebase`, or `show-threat-rulebase`

### Requirement: Affected Gateway Discovery Tool

**ID**: REQ-MCP-007\
**Intent**: Expose Check Point affected-gateway and policy-package flow matching directly as an MCP tool.\
**Non-goals**: Internal LPM and evidence-delta confidence math (`REQ-TOPO-011`..`REQ-TOPO-014`).

The `arodonata[mcp]` server SHALL expose `locate_gateways(sources, destinations, mgmt_name=..., domain=..., min_confidence=..., include_standby=..., include_policy_inferred=..., cache_mode="smart")` returning affected Check Point gateways, domains, policy packages, matched interfaces, delta-based `confidence` scores, `confidence_factors`, `is_standby_path` flags, and `topology_warnings`.

#### Scenario: SCN-MCP-007-1 — MCP client locates candidate gateways and policy packages for a traffic flow

- **WHEN** an MCP client invokes `locate_gateways(sources=["10.10.1.5"], destinations=["172.16.20.10"], mgmt_name="mds1", include_policy_inferred=True)`
- **THEN** the tool SHALL return affected gateways (both cross-interface L3 matches and `policy_inferred` matches when enabled)
- **AND** each candidate SHALL include `domain_name`, `installed_access_policy`, `policy_packages`, `access_layers`, `confidence`, `is_standby_path`, and `confidence_factors`
- **AND** each candidate SHALL include per-flow `(src_interface -> dst_interface)` matches, `include_policy_inferred`, and `topology_warnings`

### Requirement: Unified Progressive-Disclosure MCP API Reference Tool

**ID**: REQ-MCP-008\
**Intent**: Keep LLM agent context lean by consolidating Check Point API command search, schema inspection, and payload validation into one tool.\
**Non-goals**: Direct Web API execution (`REQ-MCP-010`).

The `arodonata[mcp]` server SHALL expose a consolidated `api_reference` tool (`action="search" | "describe" | "validate"`, inferring `version` from `mgmt_name` when omitted) so clients can search commands, inspect version-filtered parameters, nested objects, and examples, and validate payloads offline before calling `api_call`.

#### Scenario: SCN-MCP-008-1 — Two-step MCP discovery and payload validation via api_reference tool

- **WHEN** an MCP client calls `api_reference` for `action="search"` (`query="host"`, `crud_type="add"`), `action="describe"` (`command="add-host"`, `version="v2.2"`), and `action="validate"` (`"add-host"`, `{"name": "web-01", "ip-address": "192.0.2.10"}`)
- **THEN** `action="search"` SHALL return compact matching summaries, `action="describe"` SHALL return the `v2.2` field schema, `field_alternatives`, `nested_objects`, and example, and `action="validate"` SHALL return `valid=True` with `errors=[]`

### Requirement: Tamper-Proof MCP CPCRUD Plan Execution and Staged Session Lifecycle Tools

**ID**: REQ-MCP-009\
**Intent**: Prevent LLM-tampered plans or cross-caller/foreign session takeovers when write-capable CPCRUD tools are enabled on the MCP server.\
**Non-goals**: Direct Python SDK staged-session adoption options (`REQ-CPCRUD-011`).

When `ARODONATA_MCP_CPCRUD=true`, the MCP server SHALL verify caller-bound HMAC plans in `cpcrud_apply`/`cpcrud_inverse`, omit `force`/`validate_schema`/`server_ip`, cap `retry_remaining` (`<= 3`), isolate `plan_store`, `last_report`, and `staged_session_store` by resolved caller identity (`client_id[:user_id]`), and discard+logout evicted staged sessions on capacity overflow.

#### Scenario: SCN-MCP-009-1 — Model-forged or modified plan rejected by cpcrud_apply

- **WHEN** `cpcrud_apply` receives an unknown `plan_id` or a `plan` whose signature fails or whose `command` / `object_type` / `payload` was altered after `cpcrud_plan`
- **THEN** `cpcrud_apply` SHALL reject the request before opening a Check Point session or executing any API call

#### Scenario: SCN-MCP-009-2 — Staged CPCRUD session published or discarded via dedicated MCP tools

- **GIVEN** a session staged by `cpcrud_apply(..., no_publish=True, keep_session=True)` and registered under `(mgmt_name, domain_key, session_uid)` in this server process
- **WHEN** `cpcrud_staged_session(session_uid=..., action="publish" | "discard", mgmt_name=..., domain=...)` is called
- **THEN** the tool SHALL verify `session_uid` is in this server's staged registry and adopt it non-disruptively without exposing `server_ip` or `force_disconnect`
- **AND** it SHALL publish (invalidating the domain cache) or discard uncommitted changes, remove the registry entry, and log out cleanly

#### Scenario: SCN-MCP-009-3 — Unregistered or foreign session UID rejected by cpcrud_staged_session

- **WHEN** `cpcrud_staged_session` is called with a `session_uid` not created by `cpcrud_apply(..., no_publish=True, keep_session=True)` in this MCP server instance (such as a human administrator's SmartConsole UID)
- **THEN** `cpcrud_staged_session` SHALL raise `ToolFailure` immediately without opening a Check Point session or calling `take-over-session`, `switch-session`, `publish`, or `discard`

#### Scenario: SCN-MCP-009-4 — CPCRUD plans, ApplyReports, and staged sessions isolate per caller and discard cleanly on eviction

- **GIVEN** two authenticated MCP callers (`TEAM_A` and `TEAM_B`) sharing one server instance
- **WHEN** `TEAM_A` creates a CPCRUD `plan`, `ApplyReport`, or staged session, and `TEAM_B` attempts to reference `TEAM_A`'s `plan_id`, replay `TEAM_A`'s signed `plan`, read `TEAM_A`'s `last_report` in `cpcrud_inverse`, or publish/discard `TEAM_A`'s `session_uid`, OR when `staged_session_store` exceeds `MAX_STORED_PLANS`
- **THEN** all cross-caller plan and staged-session accesses SHALL fail before executing Check Point API calls
- **AND** capacity eviction of an oldest staged session SHALL discard uncommitted changes, log out its session cleanly, and emit a SID-redacted `WARNING` audit log

### Requirement: Domain Pre-Validation, Write API Guardrails, and SID-Redacted Tool Failures

**ID**: REQ-MCP-010\
**Intent**: Give callers actionable domain-validation errors, block unauthorized `api_call` writes, and keep `sid`s from all configured management servers out of all MCP outputs and failures.\
**Non-goals**: Transport-level command-name validation (`REQ-TRANS-001`) or ASGI auth (`REQ-MCP-001`).

MCP tools SHALL pre-validate explicit `domain` arguments against `arodonata_domains`, return actionable `ToolFailure` responses on unknown domains or `InvalidCredentialsError`, restrict `api_call` to read-only `show-*`, `where-used`, and `keepalive` unless `ARODONATA_MCP_ALLOW_WRITE_API=true` (isolated dedicated sessions), and redact active/cached `sid`s across all servers (`mgmt_name=None`) in `change_report` and `mcp_tool_guard`.

#### Scenario: SCN-MCP-010-1 — Unknown domain or rejected login returns actionable ToolFailure

- **WHEN** a tool is called with a `domain` absent from `arodonata_domains` (after one domain-list refresh) or login raises `InvalidCredentialsError`
- **THEN** the server SHALL log the `ToolFailure` at `WARNING` without arguments or secrets
- **AND** it SHALL return an actionable error listing known domains on that management server rather than `"internal error: InvalidCredentialsError"`

#### Scenario: SCN-MCP-010-2 — Write API protection and SID masking on error

- **WHEN** `api_call` is invoked with `ARODONATA_MCP_ALLOW_WRITE_API=false`, or with a write command while `ARODONATA_MCP_ALLOW_WRITE_API=true`, or when a multi-server `change_report` payload or any `mcp_tool_guard` error path contains a bare opaque SID from any configured management server (including secondary servers such as `mds2` and `LoginCoordinator.active_dedicated_sids`)
- **THEN** with `ALLOW_WRITE_API=false`, `api_call` SHALL permit ONLY `show-*` commands plus `where-used` and `keepalive` (rejecting traversal, writes, `publish`, `discard`, `logout`, `verify-policy`, and unlisted commands)
- **AND** with `ALLOW_WRITE_API=true`, mutating `api_call` calls SHALL run in an isolated dedicated session (never shared `arodonata_sid_cache`) with bounded `timeout`
- **AND** active, cached, and dedicated `sid` values collected across all configured management servers (`mgmt_name=None`) SHALL be redacted before logging or returning to the MCP client

### Requirement: Built-In MCP Domain Prompt Templates

**ID**: REQ-MCP-011\
**Intent**: Provide reusable workflow prompts guiding LLM clients to combine Arodonata read, topology, change-report, and API-reference tools effectively.\
**Non-goals**: Underlying MCP tool execution (`REQ-MCP-002`..`REQ-MCP-010`).

The `arodonata[mcp]` server (`arodonata.mcp.prompts`) SHALL register four reusable MCP prompt templates (`audit_access_rulebase`, `investigate_ip_exposure`, `summarize_recent_changes`, `lookup_api_command`) returning structured user-role guidance tailored to optional domain, package, IP, and command arguments.

#### Scenario: SCN-MCP-011-1 — MCP server registers all four domain workflow prompts with argument substitution

- **WHEN** `register_prompts(mcp)` registers prompt templates on a server (via `create_mcp_server`)
- **THEN** `audit_access_rulebase`, `investigate_ip_exposure`, `summarize_recent_changes`, and `lookup_api_command` SHALL be registered and callable
- **AND** invoking each prompt with domain, package, IP, or command arguments SHALL interpolate those parameters into workflow instructions without touching the network or database

### Requirement: Per-Client MCP Tool Rate Limiting and Quota Isolation

**ID**: REQ-MCP-012\
**Intent**: Protect management servers and cache databases from abusive tool bursts with independent per-caller sliding-window throttling.\
**Non-goals**: HTTP transport DNS rebinding protection (`REQ-MCP-001`).

The `arodonata.mcp` server SHALL enforce per-caller (`client_id[:user_id]` or `"anonymous"`) sliding-window quotas via `MCPToolQuotaManager` inside `mcp_tool_guard` and deferred live-sync checks (charging both explicit live calls and cold/stale `smart` syncs against `live` quota while keeping warm cache hits on `general` quota), returning protected `rate_limit_exceeded` JSON `ToolFailure` responses without secret leakage.

#### Scenario: SCN-MCP-012-1 — Independent per-client tool throttling emits audit warning, span attrs, and structured rejection without secret leakage

- **WHEN** a caller (`client_id` from `UserContext` or `"anonymous"`) invokes MCP tools exceeding `tool_rate_limit_per_minute` or `live_tool_rate_limit_per_minute`
- **THEN** `mcp_tool_guard` SHALL reject only the exhausted caller (leaving other clients unaffected) with `is_error=True` and JSON `error_code="rate_limit_exceeded"` + positive `retry_after_seconds`
- **AND** live-bucket rejections SHALL NOT consume general quota, quotas SHALL recover cleanly after sliding-window expiry, `0` SHALL disable enforcement, and `arlogi` `WARNING` logs + `arodonata.mcp_rate_limited` span attributes SHALL never expose bearer tokens or SIDs

#### Scenario: SCN-MCP-012-2 — Composite caller identity isolation and deferred smart-sync live quota enforcement

- **WHEN** distinct `user_id` principals share one OAuth `client_id`, OR read tools execute in `cache_mode="smart"` across cold/stale syncs vs warm cached hits, OR domain pre-validation / `show_object` triggers a live fallback call
- **THEN** quota accounting SHALL isolate `client_id:user_id` pairs independently, charge cold/stale syncs, domain-miss refreshes, and `show_object` live fallbacks to `live` quota once per invocation, and keep warm `smart`/`cache` hits strictly on the `general` quota

### Requirement: Cache-Only Domain Pre-Validation Without Live Refresh or Quota Charge

**ID**: REQ-MCP-013\
**Intent**: Keep MCP tool calls using `cache_mode="cache"` (or `mode="cache"`) free of forced live domain discovery calls and live quota charges during domain pre-validation.\
**Non-goals**: Smart-mode domain-miss refresh fallback (`REQ-MCP-010`) or rate-limit bucket accounting (`REQ-MCP-012`).

When an MCP tool is invoked with `cache_mode="cache"` or `cache_control(action="refresh", mode="cache")` (with or without explicit `mgmt_name`), domain pre-validation and refresh routing SHALL inspect cached `arodonata_domains` rows only without invoking live `show-domains` refreshes or consuming `live` quota slots.

#### Scenario: SCN-MCP-013-1 — Cache-only multi-server and single-server domain pre-validation performs zero live calls or quota charges

- **GIVEN** single- or multi-management MCP configuration where one or more servers have an empty `arodonata_domains` cache while another server has cached domains and initialized objects
- **WHEN** `locate_gateways(..., cache_mode="cache")`, `cache_control(action="refresh", mode="cache", ...)`, or `query_objects(..., cache_mode="cache", domains=[...])` runs domain pre-validation and tool execution (with or without `mgmt_name`)
- **THEN** the invocation SHALL execute zero live `get_domains(cache_mode="force")` or `show-domains` API calls and charge zero `live` quota slots
- **AND** when cached domains are present for the evaluated server(s) and do not contain the requested domain, pre-validation SHALL fail with `ToolFailure` listing the cached known domains

### Requirement: Bounded Multi-Domain Fan-Out Quota Charging and Slot Rollback

**ID**: REQ-MCP-014\
**Intent**: Allow a single full-MDS `cache_control` refresh per idle window at default rate limits while rejecting oversize explicit fan-out calls cleanly without leaking quota slots.\
**Non-goals**: Base per-caller sliding-window rate-limit enforcement (`REQ-MCP-012`) or offline domain pre-validation (`REQ-MCP-013`).

When `live_tool_rate_limit_per_minute > 0`, implicit all-domain `cache_control(action="refresh")` (`domain=None`, `domains=None`) SHALL cap single-call live cost at `live_tool_rate_limit_per_minute` on an empty live bucket, while explicit `cache_control(domains=...)` or `change_report(scopes=...)` requests exceeding `live_tool_rate_limit_per_minute` SHALL fail upfront with `error_code="rate_limit_exceeded"`, zero consumed quota slots, and batching guidance.

#### Scenario: SCN-MCP-014-1 — Implicit all-domain cache_control refresh succeeds once per idle window when domain count exceeds live_tool_rate_limit_per_minute

- **GIVEN** a management server with more cached domains (e.g., `40`) than `live_tool_rate_limit_per_minute` (e.g., `30`) and an empty caller `live` quota bucket
- **WHEN** the caller invokes `cache_control(action="refresh", scope="objects")` with `domain=None` and `domains=None`
- **THEN** single-call live quota consumption SHALL cap at `live_tool_rate_limit_per_minute` so the refresh executes once on the idle bucket
- **AND** any second live tool call within the same 60-second window SHALL be rejected with `error_code="rate_limit_exceeded"`

#### Scenario: SCN-MCP-014-2 — Explicit multi-domain or multi-scope fan-out exceeding per-minute live limit rejects upfront without leaking general or live slots

- **GIVEN** `live_tool_rate_limit_per_minute` set to `L > 0`
- **WHEN** a caller invokes `cache_control(action="refresh", domains=[...])` or `change_report(scopes=[...])` with explicit fan-out count `C > L` (or a multi-unit fan-out exceeding remaining live slots)
- **THEN** the server SHALL reject the call with `is_error=True`, `error_code="rate_limit_exceeded"`, and actionable guidance to pass batches of `<= L` items when `C > L` (with `retry_after_seconds=0.0` rather than a misleading retry timer)
- **AND** neither `general` nor `live` quota slots SHALL remain consumed by the rejected invocation

#### Scenario: SCN-MCP-014-3 — Invocation-owned rollback removes only the rolling-back invocation's slots under same-client concurrency

- **GIVEN** two concurrent MCP tool invocations A and B sharing one `client_id`, each consuming a `live` quota slot under its own invocation owner token, with B's slot consumed after A's
- **WHEN** invocation A rolls back its warm-hit live slot with its owner token while B's slot is the newest entry
- **THEN** only A's slot SHALL be removed, B's newer slot SHALL survive, and the active live bucket count SHALL remain accurate
- **AND** `rollback_consumed` without an owner token SHALL keep removing the most-recent slots by count for backward compatibility

### Requirement: Stalest-Scope Cache Age Reporting Across Multi-Scope Queries

**ID**: REQ-MCP-015\
**Intent**: Prevent multi-scope MCP queries from understating data staleness when combined scopes were synchronized at different times.\
**Non-goals**: Single-scope `list_*` envelope pagination (`REQ-MCP-002`).

When `query_objects` or `search_objects` evaluates cached entities across multiple cache scopes (`objects`, `services`, `assets`), the returned `cache_age_seconds` envelope field SHALL report the maximum (`max`) age across all touched scopes that have a persisted `synced_at` timestamp (or `null` when none are synchronized).

#### Scenario: SCN-MCP-015-1 — Multi-scope query_objects and search_objects report maximum cache_age_seconds across touched scopes

- **GIVEN** `objects` synchronized `7200` seconds ago and `services` (or `assets`) synchronized `120` seconds ago on the same domain
- **WHEN** `query_objects(types=["host", "service-tcp"], cache_mode="cache")` or `search_objects(query="gw", types=["host", "gateway"], cache_mode="cache")` executes
- **THEN** the response envelope `cache_age_seconds` SHALL reflect the stalest touched scope (`>= 7200` seconds) rather than only the first or last scope evaluated

### Requirement: Pre-Validation Fan-Out Quota Ordering, Unified Multi-MDS Scoping, Stalest Cache Age, and Guardrail Hardening

**ID**: REQ-MCP-016\
**Intent**: Enforce explicit fan-out quota before live domain discovery, unify multi-MDS scope resolution, report true stalest cache ages, harden error guards and staged SID/plan isolation, and fix typed `show_object` and `show_rulebase` bounds.\
**Non-goals**: `REQ-MCP-004` `group_by` asset routing in `query_objects` (tracked separately).

MCP tools SHALL charge explicit fan-out quotas before live domain pre-validation, unify multi-MDS scope validation across `search_objects` and siblings, report `min(synced_at)` stalest ages, guard error-handler cache lookups, protect staged SIDs and `plan_store`, handle typed UUID/`Cpmi*` `show_object` calls, and clamp cached `show_rulebase` paging.

#### Scenario: SCN-MCP-016-1 — Upfront fan-out quota rejection, unified multi-MDS scoping, and stalest cache_age_seconds

- **GIVEN** an oversize `cache_control(domains=...)` / `change_report(scopes=...)` fan-out, a multi-MDS `search_objects(mgmt_name=None, domain=...)` call, or multi-type/multi-domain caches with differing `synced_at` ages
- **WHEN** the MCP tool validates quota, resolves management scope, or computes `cache_age_seconds`
- **THEN** oversize fan-out SHALL fail quota checks BEFORE executing live `show-domains` pre-validation (probing failing servers at most once per call)
- **AND** `search_objects` SHALL span all configured servers when `mgmt_name` is omitted, and `cache_age_seconds` SHALL report the stalest (`min(synced_at)`) age across touched scopes, domains, and item types

#### Scenario: SCN-MCP-016-2 — Defensive error-guard lookups, staged SID redaction, and owner-fair plan_store eviction

- **GIVEN** an uninitialized cache DB during offline `api_reference` `ValidationError`, an exception during `cpcrud_staged_session`, or >256 `cpcrud_plan` calls by a second caller
- **WHEN** `mcp_tool_guard` handles the error or `cpcrud` tools manage staged SIDs and stored plans
- **THEN** `mcp_tool_guard` SHALL never leak unhandled `OperationalError` (and offline `api_reference` errors SHALL skip domain cache queries)
- **AND** `cpcrud_staged_session` SHALL register `stored_staged.sid` before execution, and `plan_store` SHALL evict same-owner entries first before cross-caller entries

#### Scenario: SCN-MCP-016-3 — Typed UUID live show_object lookups, Cpmi*/underscore type normalization, and clamped cached show_rulebase

- **GIVEN** a typed UUID `show_object(uid_or_name=<uuid>, obj_type='host')`, `obj_type='CpmiGatewayCluster'` / `'simple_gateway'`, or cached `show_rulebase(offset=-2, limit=100000)`
- **WHEN** `show_object` or `show_rulebase` executes
- **THEN** `live_show_object` SHALL send `uid` rather than `name` for UUIDs and `validate_show_object_type` SHALL normalize `Cpmi*`/underscore aliases safely
- **AND** cached `show_rulebase` SHALL clamp `offset >= 0` and `1 <= limit <= 500`

### Requirement: Accurate Tool Naming Hints, Multi-Domain Cold Upgrade, Asset Classification MCP Filters, and Peer-Safe Staged Registry

**ID**: REQ-MCP-017\
**Intent**: Keep MCP error hints accurate to consolidated tool names, evaluate multi-domain `domains` cold-cache upgrades reliably, expose asset role/platform filtering on MCP tools alongside shared list helpers, and prevent third-caller staged session exhaustion of peer callers.\
**Non-goals**: Initial MCP quota enforcement (`REQ-MCP-016`) or HMAC plan verification (`REQ-MCP-009`).

MCP error hints SHALL reference `list_domains` rather than `show_domains`, `_upgrade_uninitialized_cache_mode()` SHALL evaluate multi-domain `domains` scopes, `list_assets`/`query_objects` SHALL expose role/platform classification filters alongside shared typed-list execution, and `staged_session_store` SHALL protect single-session peers.

#### Scenario: SCN-MCP-017-1 — Accurate list_domains guidance, multi-domain cold-cache upgrade, asset role/platform MCP filters, and owner-fair staged session capacity

- **GIVEN** empty cached domain errors, a multi-domain `domains` list containing an uncached domain under `cache_mode="cache"`, `list_objects`/`list_services`/`list_assets`/`query_objects` classification queries, or a saturated `staged_session_store`
- **WHEN** `format_invalid_credentials_failure()`, `_upgrade_uninitialized_cache_mode()`, object/asset tools, or `_store_staged_session()` executes
- **THEN** credential errors SHALL instruct callers to run `list_domains`, `_upgrade_uninitialized_cache_mode()` SHALL upgrade when any requested domain is cold, `list_assets` and `query_objects` SHALL filter by `roles`/`platforms` (and target flags on `query_objects`), and `_store_staged_session()` SHALL evict greedy multi-slot owners first or discard and fail cleanly rather than evicting single-session peers

### Requirement: Bounded MCP Report Scopes, Atomic Multi-Domain Staging, and Live Asset Filtering

**ID**: REQ-MCP-018\
**Intent**: Close MCP quota-amplification, caller-supplied session injection, multi-domain staged session leaks, and silent filter drops on live asset queries.\
**Non-goals**: Changing MCP bearer authentication middleware or HMAC plan token signing (`REQ-MCP-009`).

MCP `change_report` MUST cap total `session_uids`, charge live quota proportionally, and strip caller-supplied `owned_sessions` entries. Multi-domain `cpcrud_apply` staging MUST verify or roll back capacity atomically without self-evicting sibling domains or leaking unstored sessions, and `list_assets(..., cache_mode="live")` MUST honor `types`, `roles`, `platforms`, `parent`, and `filter`.

#### Scenario: SCN-MCP-018-1 — Bounded session_uids quota and sanitized change_report scopes

- **GIVEN** an MCP `change_report` request specifying many `session_uids` or caller-supplied `owned_sessions` entries in `scopes`
- **WHEN** MCP validates arguments, charges live quota, and builds `SessionScope` inputs
- **THEN** `change_report` SHALL reject requests exceeding the `session_uids` cap and charge live quota proportionally to requested session/scope fan-out
- **AND** untrusted caller-supplied `owned_sessions` (`sid`/`server_ip`) SHALL be stripped before `collect_change_report()` runs

#### Scenario: SCN-MCP-018-2 — Atomic multi-domain cpcrud_apply staging and live list_assets filtering

- **GIVEN** a multi-domain `cpcrud_apply(no_publish=True, keep_session=True)` hitting `staged_session_store` capacity limits, or a `list_assets(..., cache_mode="live")` call with `types`, `roles`, `platforms`, `parent`, or `filter`
- **WHEN** MCP registers staged sessions or executes `list_assets` in `live` mode
- **THEN** `cpcrud_apply` SHALL pre-check or atomically roll back all staged sessions in the batch using shielded eviction without self-evicting sibling domains
- **AND** `list_assets(..., cache_mode="live")` SHALL filter live hydrated assets locally by all supplied filter arguments

### Requirement: Scope-Deduplicated Quota Accounting, Full Live Filtering, and Serialized Staged Store

**ID**: REQ-MCP-019\
**Intent**: Close cross-scope quota amplification, silent live-filter drops, premature probe suppression, and async staged-store TOCTOU races.\
**Non-goals**: Changing MCP bearer auth verification (`REQ-MCP-002`).
`change_report` MUST dedup by `(mgmt, domain, session_uid)` and validate `scopes` before fan-out charges. `list_objects`/`list_services` MUST cap `types` with proportional live quota. `search_objects`/`query_objects` MUST compute the final effective mode across all scopes (incl. uninitialized upgrades) and charge EVERY scope against it, all charging before execution, rolling back on charge failure. Probe tracking MUST mark servers only on live refresh; staged-store ops MUST be lock-serialized.

#### Scenario: SCN-MCP-019-1 — change_report and list_objects/list_services prevent quota amplification and slot leaks

- **GIVEN** an MCP `change_report` request reusing 30 `session_uids` across 20 scopes or exceeding `len(scopes) > 20`, or a `list_objects` live request with repeated or many `types`
- **WHEN** MCP validates arguments and charges live quota
- **THEN** `change_report` SHALL count unique `(mgmt, domain, session_uid)` targets, reject `len(scopes) > 20` before charging fan-out quota, and roll back pre-charged slots on upfront cap errors
- **AND** `list_objects`/`list_services` SHALL deduplicate/cap `types` and charge live quota proportional to live backend types queried

#### Scenario: SCN-MCP-019-2 — Live filters honor names/uids/full-details and probe tracking refreshes on miss

- **GIVEN** a multi-domain request where the first domain hits cache and the second misses, or live calls to `list_assets`, `list_objects`, and `list_services` with filter parameters
- **WHEN** MCP executes domain pre-validation or live collection tools
- **THEN** the first cache hit SHALL NOT suppress the one-time `show-domains` refresh on the subsequent cache miss
- **AND** live `list_assets` SHALL fetch `details_level="full"` before local projection, and live `list_objects`/`list_services` SHALL filter by `names` and `uids`

#### Scenario: SCN-MCP-019-3 — Async staged_session_store eviction and cpcrud_staged_session are serialized

- **GIVEN** concurrent `cpcrud_apply(..., no_publish=True, keep_session=True)` calls at capacity or concurrent `cpcrud_staged_session` calls on the same key
- **WHEN** MCP updates `staged_session_store` and `plan_store`
- **THEN** capacity checks, eviction selection, and slot reservation SHALL execute atomically without `MAX_STORED_PLANS` overflow or `KeyError`
- **AND** `plan_store` / `last_report_by_caller` SHALL only be written after staging succeeds, and concurrent operations on an in-flight staged key SHALL be rejected

#### Scenario: SCN-MCP-019-4 — search_objects and query_objects charge every scope against the final effective mode

- **GIVEN** a `search_objects` or `query_objects` call under `cache_mode="cache"` (or `"smart"`) where one requested scope is uninitialized (upgraded to live sync) while another requested scope is initialized but stale, or where the first scope's upgrade would leave the second scope's per-scope check charging `"cache"`
- **WHEN** MCP resolves per-scope upgrades and charges live quota before executing the search/query
- **THEN** MCP SHALL compute the final effective mode across all requested scopes first, charge EVERY scope's live-quota enforcement against that effective mode, and complete all charging before executing any scope (rolling back pre-charged slots on charge failure)
- **AND** a stale scope executing live under the upgraded effective mode SHALL be charged (never under-charged at `"cache"`), while an all-warm `"cache"` call SHALL charge nothing

### Requirement: Pre-Validation Quota Enforcement, Global Smart Quota Accounting, Dynamic Rulebase Discovery, and Paginated Live Collections

**ID**: REQ-MCP-020\
**Intent**: Close MCP live quota bypasses before domain validation and on include_global=True smart calls, enable domain-omitted show_rulebase discovery/sync, and paginate live object/service lookups.\
**Non-goals**: Changing configured `general_tool_rate_limit_per_minute` or `live_tool_rate_limit_per_minute` defaults (`REQ-MCP-012`).

MCP `list_objects` and `list_services` MUST enforce type caps (`<= 20`) and live fan-out quotas before live domain refresh, and `cache_control` MUST deduplicate domains and roll back quota on `> 50` domains. Smart quota checks MUST include `'Global'` when `include_global=True`. `show_rulebase` MUST resolve domains dynamically when `domain` is omitted, and live `list_objects` / `list_services` MUST paginate via `api_query()` for `names`/`uids` or multi-type queries.

#### Scenario: SCN-MCP-020-1 — Upfront caps precede live domain refresh and include_global=True smart calls charge exhausted live quota

- **GIVEN** a cold DB or a cache where local domains are warm while `'Global'` is cold and `live` quota is exhausted
- **WHEN** a caller invokes `list_objects` with `> 20` types / `live` quota overflow, `cache_control` with `> 50` domains, or `list_objects(..., include_global=True, cache_mode="smart")`
- **THEN** `list_objects` SHALL reject before executing live `show-domains`, `cache_control` SHALL roll back pre-charged quota, and `include_global=True` smart calls SHALL enforce `live` quota for cold `'Global'`; `cache_control(scope="domains")` selectors pass the same shared explicit fan-out cap and dedup checks as every other scope

#### Scenario: SCN-MCP-020-2 — Domain-omitted show_rulebase resolves real domains and live collections paginate cleanly

- **GIVEN** cached or cold domains on an MDSM or single-domain SmartCenter and a domain with `> 500` objects
- **WHEN** `show_rulebase()` is called with `domain=None` (catalog or package/layer mode) or `list_objects(..., cache_mode="live")` queries `names`/`uids` or multiple types
- **THEN** `show_rulebase()` SHALL discover real domains or resolve the target package/layer domain without querying nonexistent `"default"`
- **AND** live `list_objects` / `list_services` SHALL paginate via `api_query()` so objects past index 500 and multi-type offset pages are returned accurately

### Requirement: Host-Mode Principal Binding, Catalog Quota Parity, Logout Cleanup, and Single-Process Contract

**ID**: REQ-MCP-021\
**Intent**: Prevent cross-tenant principal misattribution in `auth_mode="host"` ASGI apps, eliminate silent live-flag drops and uncharged/overcharged quota edges, stop dedicated session leaks on failed `logout` calls, and formalize single-process state boundaries.\
**Non-goals**: Base MCP bearer authentication (`REQ-MCP-001`) or per-client quota bucket limits (`REQ-MCP-012`).

In `auth_mode="host"`, `create_asgi_app()` SHALL default to `stateless_http=True`, reject `stateless_http=False` unless `allow_stateful_host_auth=True`, and reject unbound HTTP `UserContext` requests with `401`. `show_rulebase` catalog mode SHALL report ignored live-only flags and roll back unused live quota; `get_known_domain_names(refresh_if_empty=True)` SHALL charge live quota internally; failed `api_call("logout")` SHALL still run `logout_sid()`.

#### Scenario: SCN-MCP-021-1 — Host-mode ASGI defaults to stateless_http=True and preserves per-request principal attribution

- **GIVEN** an ASGI application created via `create_asgi_app(auth_mode="host")` behind host authentication middleware binding different `UserContext` principals per HTTP request
- **WHEN** two distinct principals invoke MCP tools over the endpoint, OR a caller explicitly passes `stateless_http=False` without `allow_stateful_host_auth=True`
- **THEN** default `auth_mode="host"` SHALL run with `stateless_http=True` so each request attributes quotas and CPCRUD ownership to its own `UserContext` principal rather than an initialize-time principal
- **AND** explicit `stateless_http=False` with `auth_mode="host"` SHALL raise `ConfigurationError` unless `allow_stateful_host_auth=True` is configured

#### Scenario: SCN-MCP-021-2 — show_rulebase catalog mode emits live-flag hint with warm-cache quota rollback and domain-miss helper charges live quota

- **GIVEN** a warm rulebase cache where `show_rulebase` is invoked without `package` or `layer` alongside live-only flags (e.g., `show_hits=True`), OR `get_known_domain_names(..., refresh_if_empty=True)` triggers a cold force domain refresh inside an active tool guard
- **WHEN** the tool and helper execute
- **THEN** `show_rulebase` SHALL return the cached catalog with an explicit `hint_message` explaining that live-only flags were ignored and SHALL roll back the unused live-quota slot when no live sync occurred
- **AND** `get_known_domain_names(refresh_if_empty=True)` SHALL invoke `consume_live_quota_if_needed()` internally before triggering `client.get_domains(cache_mode="force")`

#### Scenario: SCN-MCP-021-3 — Failed mutating api_call logout still cleans up its dedicated session and cross-worker plan rejection clarifies process-local scope

- **GIVEN** a write-enabled MCP server executing `api_call("logout")` where the command returns `success=False` or raises an exception, OR `_resolve_verified_plan()` rejecting a plan signed by another process/restart
- **WHEN** the handler unwinds or rejects the plan
- **THEN** `api_call("logout")` SHALL still execute shielded `logout_sid()` on failure or exception rather than leaking the dedicated session
- **AND** `_resolve_verified_plan()` rejection text and MCP documentation SHALL state clearly that CPCRUD plan HMAC keys, staged registries, and tool quotas are process-local (single-worker deployment contract)

### Requirement: Force-Mode Fan-Out Quotas, Warm Global Isolation, Staged Cancellation Safety, and Quota-Preserving Eviction

**ID**: REQ-MCP-022\
**Intent**: Close MCP force-mode quota/cap bypasses, false Global staleness charges, pre-ownership live domain leaks, staged key leaks, and quota eviction resets.\
**Non-goals**: Changing MCP tool signatures or introducing distributed cross-process MCP quota storage.

Force-mode MCP collection and search tools SHALL enforce proportional multi-server, multi-domain, and multi-type live quota and list caps, warm `include_global=False` calls SHALL ignore stale `Global` sync states, staged-session validation SHALL reject foreign UIDs without live API calls, and MCP quota/staged cleanup SHALL preserve in-window rate limits and clear in-flight keys on cancellation.

#### Scenario: SCN-MCP-022-1 — Force-mode MCP collection and search tools enforce proportional multi-server, multi-domain, and multi-type live quota and list caps

- **GIVEN** an authenticated MCP caller invoking `list_objects`, `list_services`, `list_assets`, `search_objects`, `query_objects`, or `locate_gateways` with `cache_mode="force"` (or `"live"` mapped to force-refresh)
- **WHEN** multiple servers, domains, or types are targeted or explicit lists exceed `domains <= 50` / `types <= 20`
- **THEN** excessive explicit lists SHALL fail closed with `ToolFailure` before consuming quota and proportional fan-out live quota SHALL be charged across servers, domains, and types

#### Scenario: SCN-MCP-022-2 — Warm include_global=False MCP calls ignore stale Global sync state and staged session validation rejects foreign UIDs without live API calls

- **GIVEN** fresh local domains alongside a stale `Global` slice during warm `include_global=False` queries, or an unregistered/cross-caller `session_uid` passed to `cpcrud_staged_session`
- **WHEN** `list_objects(cache_mode="smart")` or `cpcrud_staged_session()` executes
- **THEN** warm `include_global=False` hits SHALL NOT consume live quota or report `Global` staleness in `cache_age_seconds`
- **AND** `cpcrud_staged_session()` SHALL reject unregistered or cross-caller `session_uid` values before performing any live `show-domains` API call

#### Scenario: SCN-MCP-022-3 — Staged-session cancellation clears in-flight keys, live show_object avoids name-as-uid payloads, and quota eviction preserves active in-window rate limits

- **GIVEN** cancellation during `cpcrud_staged_session`, a non-UUID name passed to live `show_object`, or client-ID churn beyond `max_tracked_clients` within one rate-limit window
- **WHEN** cleanup runs, `show_object` resolves the live lookup, or the quota tracker reaches capacity
- **THEN** `in_flight_staged_keys` SHALL be cleared even if cancellation occurs before lock re-acquisition
- **AND** `show_object` SHALL route name lookups through name-capable commands or fail closed before charging live quota, while quota capacity eviction SHALL evict only idle buckets and reject unknown clients with `rate_limit_exceeded` once all tracked buckets hold active consumption

### Requirement: Staged-Session Registration Cancellation Safety, Host-Mode Unbound Rejection, and Registry Modularity

**ID**: REQ-MCP-023\
**Intent**: Prevent orphaned server sessions when `cpcrud_apply` cancels during staged registration or eviction, enforce fail-closed ASGI principal binding in `auth_mode="host"`, and centralize CPCRUD registry and SID-redaction helpers.\
**Non-goals**: Changing direct in-process `create_mcp_server` `"anonymous"` fallback (`REQ-MCP-012`) or cross-process distributed state (`REQ-MCP-021`).

`cpcrud_apply(no_publish=True, keep_session=True)` SHALL shield new-batch rollback and every popped eviction/capacity discard against `CancelledError` and `ServerIdentityError`, `create_asgi_app(auth_mode="host")` SHALL return HTTP `401` when `UserContext` has neither `client_id` nor `user_id`, and docs SHALL omit `verify-policy` from read-only examples.

#### Scenario: SCN-MCP-023-1 — Cancellation or ServerIdentityError during staged registration or eviction discards all affected server sessions

- **GIVEN** `staged_session_store` at `MAX_STORED_PLANS` or contended `staged_store_lock` when `cpcrud_apply(no_publish=True, keep_session=True)` completes `apply()`
- **WHEN** the caller is cancelled or hits `ServerIdentityError` while waiting on the lock or mid-way through popped eviction/cap-error discards
- **THEN** every newly created or popped staged session SHALL be discarded via shielded cleanup rather than remaining open and unregistered on the management server

#### Scenario: SCN-MCP-023-2 — Host-mode ASGI app fails closed with 401 when UserContext is unbound while direct in-process calls retain fallback

- **GIVEN** `create_asgi_app(auth_mode="host")` receiving an HTTP request where enclosing middleware failed to bind `UserContext` (`client_id=None, user_id=None`)
- **WHEN** the ASGI app processes the MCP endpoint request
- **THEN** it SHALL return HTTP `401` before executing any MCP tool rather than merging callers under `"anonymous"`
- **AND** direct in-process `create_mcp_server` / `mcp_tool_guard` callers without HTTP transport SHALL continue defaulting to `"anonymous"`, while `docs/mcp/index.md` omits `verify-policy` from read-only `api_call` examples

### Requirement: MCP Cache Refresh Type Quota, Rulebase Quota Retention, and Non-UUID Generic-Object Lookup

**ID**: REQ-MCP-024\
**Intent**: Prevent unbounded `types` fan-out in `cache_control(action="refresh")`, prevent `show_rulebase` from refunding quota after executing live `show-domains` or DB queries, and fix non-UUID `generic-object` live lookups.\
**Non-goals**: Changing `cache_control` default implicit-type `type_count=1` batching when `types=None` (`REQ-MCP-014`).

`cache_control(action="refresh")` SHALL normalize/deduplicate explicit `types`, enforce `types` fan-out caps before execution, and charge `type_count=len(normalized_types)` proportional live quota; `show_rulebase` SHALL retain `general` quota on DB reads and `live` quota whenever `live_domain_refresh` executed; and `live_show_object()` SHALL route non-UUID `obj_type="generic-object"` queries through `show-generic-objects(name=...)`.

#### Scenario: SCN-MCP-024-1 — cache_control(action="refresh") enforces explicit types caps and type_count live quota

- **GIVEN** an MCP caller invoking `cache_control(action="refresh", scope="objects", types=[...])` with more than 20 explicit types or multiple normalized object types
- **WHEN** `cache_control` validates inputs and accounts live quota
- **THEN** exceeding the explicit `types` cap SHALL be rejected upfront before remote API calls
- **AND** valid explicit `types` lists SHALL be charged proportionally by `type_count=len(normalized_types)` (while `types=None` preserves `type_count=1`)

#### Scenario: SCN-MCP-024-2 — show_rulebase preserves live quota on live domain refresh and general quota on DB queries

- **GIVEN** an MCP caller invoking `show_rulebase` where `live_domain_refresh` runs `show-domains` or local DB rulebase queries execute
- **WHEN** `show_rulebase` reaches its quota accounting exit paths
- **THEN** `show_rulebase` SHALL NOT call full `rollback_active_quota_if_needed()` and SHALL only refund `live_only=True` when `not live_domain_refresh`

#### Scenario: SCN-MCP-024-3 — live_show_object routes non-UUID generic-object lookups via show-generic-objects

- **GIVEN** an MCP caller invoking `show_object(name="my_generic_obj", obj_type="generic-object")` (or `live_show_object` with non-UUID identifier and `obj_type="generic-object"`)
- **WHEN** `live_show_object()` queries Check Point Management API
- **THEN** it SHALL call `show-generic-objects` with `filter`/`name` lookup instead of `show-generic-object(name=...)` while keeping `show-generic-object(uid=...)` for UUID queries
