# Spec Delta

## MODIFIED Requirements

### Requirement: Domain Pre-Validation, Write API Guardrails, and SID-Redacted Tool Failures

**ID**: REQ-MCP-010\
**Intent**: Give callers actionable domain-validation errors, block unauthorized `api_call` writes, and keep `sid`s out of all MCP failures.\
**Non-goals**: Transport-level command-name validation (`REQ-TRANS-001`) or ASGI auth (`REQ-MCP-001`).

MCP tools SHALL pre-validate explicit `domain` arguments against `arodonata_domains`, return actionable `ToolFailure` responses on unknown domains or `InvalidCredentialsError`, restrict `api_call` to read-only `show-*` commands plus `where-used` and `keepalive` unless `ARODONATA_MCP_ALLOW_WRITE_API=true` (running allowed writes in isolated dedicated sessions), and redact active `sid` values and secrets from all error messages.

#### Scenario: SCN-MCP-010-1 — Unknown domain or rejected login returns actionable ToolFailure

- **WHEN** a tool is called with a `domain` absent from `arodonata_domains` (after one domain-list refresh) or login raises `InvalidCredentialsError`
- **THEN** the server SHALL log the `ToolFailure` at `WARNING` without arguments or secrets
- **AND** it SHALL return an actionable error listing known domains on that management server rather than `"internal error: InvalidCredentialsError"`

#### Scenario: SCN-MCP-010-2 — Write API protection and SID masking on error

- **WHEN** `api_call` is invoked with `ARODONATA_MCP_ALLOW_WRITE_API=false`, or with a write command while `ARODONATA_MCP_ALLOW_WRITE_API=true`, or when an error contains an active or just-closed dedicated session SID (including `LoginCoordinator.active_dedicated_sids`)
- **THEN** with `ALLOW_WRITE_API=false`, `api_call` SHALL permit ONLY `show-*` commands plus `where-used` and `keepalive` (rejecting traversal, writes, `publish`, `discard`, `logout`, `verify-policy`, and unlisted commands)
- **AND** with `ALLOW_WRITE_API=true`, mutating `api_call` calls SHALL run in an isolated dedicated session (never shared `arodonata_sid_cache`) with bounded `timeout`
- **AND** any active or dedicated `sid` collected via `ArodonataClient.get_active_dedicated_sids()` or tracked by `api_call` SHALL be redacted before logging or returning to the MCP client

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

## ADDED Requirements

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
