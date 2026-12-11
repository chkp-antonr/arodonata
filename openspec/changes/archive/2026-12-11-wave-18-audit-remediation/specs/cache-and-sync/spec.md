# Spec Delta

## ADDED Requirements

### Requirement: Discovery Failure Visibility, SQL-Pushed Inventory Filters, SQLite Listener Cleanup, and Lossless CPObject Mapping

**ID**: REQ-CACHE-030\
**Intent**: Prevent partial/cached domain rows from hiding `show-domains` failures, ensure `limit` applies after SQL filtering and `WriteSession` overlay merges, avoid leaking SQLAlchemy `connect` listeners on external engines, and preserve `CPObject` application-site/metadata fields on direct cache writes.\
**Non-goals**: Altering `DomainSyncCoordinator` smart TTL calculations (`REQ-CACHE-004`).

`collect_discovery_failures()` SHALL surface failed System Data discovery unless all requested domains resolved cleanly; inventory getters SHALL push filters into SQL and apply `limit` after overlay merges; `DatabaseManager.close()` SHALL detach its SQLite `connect` listener; and `_cp_object_to_row()` SHALL preserve `CPObject` fields in `raw_data`.

#### Scenario: SCN-CACHE-030-1 — collect_discovery_failures reports failed show-domains even with preserved cached domains

- **GIVEN** an MDS server whose System Data `domains` sync state is `status="failed"` while previously cached or partial page-1 domains remain in `arodonata_domains`
- **WHEN** a non-`"cache"` sync calls `collect_discovery_failures()` without an all-satisfied explicit domain subset
- **THEN** `collect_discovery_failures()` SHALL include `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` in `failed_domains` and emit `DomainSyncFailedEvent` while still allowing sync over preserved domains

#### Scenario: SCN-CACHE-030-2 — Inventory getters push filters into SQL and defer limit until after WriteSession overlay merge

- **GIVEN** cached assets/objects/services across multiple roles, platforms, and `"Global"` alongside an active `WriteSession` overlay
- **WHEN** `get_assets(roles=..., platforms=..., limit=...)` or `get_objects(include_global=False, limit=...)` / `get_services(...)` runs
- **THEN** `roles`, `platforms`, and `exclude_global` SHALL be evaluated in SQL before `LIMIT` and final `limit` truncation SHALL happen after merging active `WriteSession` overlay entries

#### Scenario: SCN-CACHE-030-3 — DatabaseManager detaches SQLite connect listener on close and CPObject round-trips losslessly

- **GIVEN** an external SQLite `AsyncEngine` shared across multiple `DatabaseManager` lifecycles, or a `CPObject` constructed directly with `primary_category`/`url_list`/`description`/`groups` without `raw_data`
- **WHEN** `DatabaseManager.close()` executes or `_cp_object_to_row()` / `_row_to_cp_object()` round-trips the object
- **THEN** `DatabaseManager.close()` SHALL remove its registered SQLite `connect` listener cleanly without disturbing sibling listeners
- **AND** `_cp_object_to_row()` SHALL populate canonical Check Point `raw_data` keys so all application-site and metadata fields survive cache round-trips
