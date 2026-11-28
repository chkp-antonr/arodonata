# Spec Delta

## ADDED Requirements

### Requirement: Pre-Validation Quota Enforcement, Global Smart Quota Accounting, Dynamic Rulebase Discovery, and Paginated Live Collections

**ID**: REQ-MCP-020\
**Intent**: Close MCP live quota bypasses before domain validation and on include_global=True smart calls, enable domain-omitted show_rulebase discovery/sync, and paginate live object/service lookups.\
**Non-goals**: Changing configured `general_tool_rate_limit_per_minute` or `live_tool_rate_limit_per_minute` defaults (`REQ-MCP-012`).

MCP `list_objects` and `list_services` MUST enforce type caps (`<= 20`) and live fan-out quotas before live domain refresh, and `cache_control` MUST deduplicate domains and roll back quota on `> 50` domains. Smart quota checks MUST include `'Global'` when `include_global=True`. `show_rulebase` MUST resolve domains dynamically when `domain` is omitted, and live `list_objects` / `list_services` MUST paginate via `api_query()` for `names`/`uids` or multi-type queries.

#### Scenario: SCN-MCP-020-1 — Upfront caps precede live domain refresh and include_global=True smart calls charge exhausted live quota

- **GIVEN** a cold DB or a cache where local domains are warm while `'Global'` is cold and `live` quota is exhausted
- **WHEN** a caller invokes `list_objects` with `> 20` types / `live` quota overflow, `cache_control` with `> 50` domains, or `list_objects(..., include_global=True, cache_mode="smart")`
- **THEN** `list_objects` SHALL reject before executing live `show-domains`, `cache_control` SHALL roll back pre-charged quota, and `include_global=True` smart calls SHALL enforce `live` quota for cold `'Global'`

#### Scenario: SCN-MCP-020-2 — Domain-omitted show_rulebase resolves real domains and live collections paginate cleanly

- **GIVEN** cached or cold domains on an MDSM or single-domain SmartCenter and a domain with `> 500` objects
- **WHEN** `show_rulebase()` is called with `domain=None` (catalog or package/layer mode) or `list_objects(..., cache_mode="live")` queries `names`/`uids` or multiple types
- **THEN** `show_rulebase()` SHALL discover real domains or resolve the target package/layer domain without querying nonexistent `"default"`
- **AND** live `list_objects` / `list_services` SHALL paginate via `api_query()` so objects past index 500 and multi-type offset pages are returned accurately
