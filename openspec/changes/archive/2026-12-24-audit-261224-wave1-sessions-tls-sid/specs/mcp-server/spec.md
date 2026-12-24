# Delta Specification: mcp-server

## MODIFIED Requirements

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
