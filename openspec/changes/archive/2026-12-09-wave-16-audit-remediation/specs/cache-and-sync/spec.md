# Spec Delta

## ADDED Requirements

### Requirement: Multi-MDS Domain Set Resolution, Race-Safe Probe Refresh, Bounded Local Search, and Legacy Asset Parity

**ID**: REQ-CACHE-027\
**Intent**: Prevent missing-domain omissions on multi-MDS syncs, probe-race sync regressions, unbounded local search hydration, and dropped legacy migrated assets.\
**Non-goals**: Changing remote Check Point sync pagination limits or adding new cache tables.

Multi-MDS target domain resolution SHALL trigger forced discovery whenever any requested domain name is absent across matched domains, unlocked fresh-slice probe refreshes SHALL update sync timestamps conditionally without regressing concurrent worker state, and local search/lookup paths SHALL push filters to SQL and enforce `max_cache_scan_rows` while preserving filter parity for migrated legacy asset rows with NULL classification columns.

#### Scenario: SCN-CACHE-027-1 — Multi-MDS target domain resolution triggers forced discovery whenever any requested domain name is absent

- **GIVEN** two MDS servers both caching a shared domain name (`Global`) while a newly added domain is absent from cache
- **WHEN** a smart sync targets both the shared domain name and the uncached domain name with `mgmt_name=None`
- **THEN** target domain resolution SHALL detect the missing domain name by set membership and trigger `cache_mode="force"` discovery

#### Scenario: SCN-CACHE-027-2 — Unlocked fresh-slice probe timestamp refresh never regresses a newer concurrent worker sync state

- **GIVEN** an unlocked staleness probe observing a fresh slice while another worker concurrently completes a locked sync for a newer published session
- **WHEN** the probe records its verified timestamp
- **THEN** the conditional state update SHALL NOT overwrite the newer worker's `last_published_at`, `last_session_uid`, or `object_count`

#### Scenario: SCN-CACHE-027-3 — Local search and lookup paths push filters to SQL and enforce max_cache_scan_rows while preserving migrated legacy asset filters

- **GIVEN** a cache exceeding `max_cache_scan_rows` or containing legacy `arodonata_assets` rows migrated in place before classification columns existed
- **WHEN** `search_objects()`, `find_object()`, `resolve_group_with_members()`, or `query_objects()` runs
- **THEN** local search and lookup paths SHALL push domain/type filters to SQL, enforce `max_cache_scan_rows` fail-closed (using a lightweight distinct-domain probe for implicit domain detection), and return migrated legacy asset rows matching role/platform/target filters
