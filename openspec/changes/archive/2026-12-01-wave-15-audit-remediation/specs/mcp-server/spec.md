# Spec Delta

## ADDED Requirements

### Requirement: Host-Mode Principal Binding, Catalog Quota Parity, Logout Cleanup, and Single-Process Contract

**ID**: REQ-MCP-021\
**Intent**: Prevent cross-tenant principal misattribution in `auth_mode="host"` ASGI apps, eliminate silent live-flag drops and uncharged/overcharged quota edges, stop dedicated session leaks on failed `logout` calls, and formalize single-process state boundaries.\
**Non-goals**: Base MCP bearer authentication (`REQ-MCP-001`) or per-client quota bucket limits (`REQ-MCP-012`).

In `auth_mode="host"`, `create_asgi_app()` SHALL default to `stateless_http=True` and reject explicit `stateless_http=False` unless `allow_stateful_host_auth=True`. `show_rulebase` catalog mode SHALL report ignored live-only flags and roll back unused live quota on warm hits; `get_known_domain_names(refresh_if_empty=True)` SHALL charge live quota internally; failed `api_call("logout")` SHALL still run shielded `logout_sid()`; process-local state boundaries SHALL be explicit.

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
