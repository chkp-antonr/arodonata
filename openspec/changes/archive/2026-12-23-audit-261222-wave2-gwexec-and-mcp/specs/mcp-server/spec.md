# Spec Delta: Audit 261222 Wave 2 – MCP cache_control Domains Scope & Invocation-Owned Quota Rollback

## MODIFIED Requirements

### Requirement: Unified Cache Status and Scoped Refresh Control Tool

**ID**: REQ-MCP-005\
**Intent**: Give MCP agents visibility into cache freshness and controlled refresh execution across all scopes.\
**Non-goals**: Background warm-up coalescing in Python client code (`REQ-CLIENT-002`).

The `arodonata[mcp]` server SHALL expose `cache_control` (`action="status" | "refresh"`) reporting per-domain and per-`item_type` freshness (`last_published_at`, `last_session_uid`, `synced_at`, `cache_age_seconds`) from `arodonata_domain_sync_state` and triggering scoped synchronization across `"domains"`, `"objects"`, `"services"`, `"assets"`, `"rulebase"`, and `"topology"` (with `gateways` and `collect_routes`). `scope="domains"` uses the shared selector pipeline and quota charging.

#### Scenario: SCN-MCP-005-1 — Cache status inspection and refresh across core and topology scopes

- **WHEN** `cache_control(mgmt_name=..., action="status")` or `cache_control(mgmt_name=..., domain=..., action="refresh", scope="objects" | "topology", gateways=..., collect_routes=...)` is called
- **THEN** `action="status"` SHALL return per-domain and per-`item_type` status, `last_published_at`, `last_session_uid`, `synced_at`, and `cache_age_seconds` across all six scopes
- **AND** `action="refresh"` SHALL synchronize the requested scope (forwarding `gateways` and `collect_routes` for `"topology"`), returning `RefreshOutcome` (or `{"scope": "domains", "mgmt_name": ..., "refreshed_count": ..., "domains": [...]}` for `scope="domains"`)

#### Scenario: SCN-MCP-005-2 — scope="domains" refresh validates selectors and charges proportional live quota with rollback

- **GIVEN** `cache_control(action="refresh", scope="domains")` invoked with a singular `domain`, a plural `domains` list containing duplicates, an explicit fan-out count exceeding `live_tool_rate_limit_per_minute`, or an unknown selector, and separately with `mode="cache"`
- **WHEN** the tool executes the domains scope
- **THEN** the singular and plural selectors SHALL be merged, stripped, and deduplicated before the scoped `get_domains(...)` refresh executes, unknown selectors SHALL be rejected with `ToolFailure` naming the known domains before execution (on a cold domain cache in a live-capable `mode`, the pre-validation refresh path defined by `REQ-MCP-016` resolves the known-domain set, while `mode="cache"` rejects unknown selectors against cached rows without any live call per `REQ-MCP-013`), and fan-out `C > L` SHALL be rejected upfront with `error_code="rate_limit_exceeded"`, `retry_after_seconds=0.0`, and zero remaining consumed quota slots
- **AND** non-cache modes SHALL charge proportional live quota (`domain selector count × server count`, implicit refresh capped per `REQ-MCP-014` on an empty bucket) with rollback on failure, while `mode="cache"` SHALL consume zero live quota and issue zero live `show-domains` calls (`REQ-MCP-013`)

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
