# Spec Delta

## ADDED Requirements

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
