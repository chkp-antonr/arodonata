# Spec Delta

## ADDED Requirements

### Requirement: Scope-Deduplicated Quota Accounting, Full Live Filtering, and Serialized Staged Store

**ID**: REQ-MCP-019\
**Intent**: Close cross-scope quota amplification, silent live-filter drops, premature probe suppression, and async staged-store TOCTOU races.\
**Non-goals**: Changing MCP bearer auth verification (`REQ-MCP-002`).

`change_report` MUST deduplicate sessions by `(mgmt, domain, session_uid)` and validate `scopes` before fan-out quota charges, rolling back pre-charged slots on upfront cap errors. `list_objects`/`list_services` MUST deduplicate/cap `types`, charge proportional live quota, and honor `names`/`uids` in `live` mode; `list_assets(..., cache_mode="live")` MUST query `details_level="full"`. Probe tracking MUST mark servers only on live refresh, and staged-store operations MUST be lock-serialized.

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
