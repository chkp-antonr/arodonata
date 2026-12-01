# Spec Delta

## ADDED Requirements

### Requirement: Sync Lock-Loss Abort, Bounded Local Cache Queries, and Formal VSX Port Contract

**ID**: REQ-CACHE-024\
**Intent**: Prevent unlocked concurrent cache writes after lock-renewal loss, prevent unbounded full-table memory exhaustion in local search/query paths, and enforce formal port boundaries for conditional VSX link updates.\
**Non-goals**: Base lock acquisition retries (`REQ-CACHE-003`) or VSX reconciliation linking rules (`REQ-CACHE-017`, `REQ-CACHE-021`).

The sync coordinator SHALL cancel an in-flight domain sync immediately when lock renewal returns `False` or raises a non-transient error and record a failed sync outcome. Local `query_objects`/`describe_objects` paths SHALL push SQL-expressible filters down to cache adapters, use a lightweight existence probe for cold-cache checks, and enforce a bounded local scan cap. `AssetCachePort` SHALL declare conditional VSX link updates formally and fail closed when unsupported.

#### Scenario: SCN-CACHE-024-1 — Sync heartbeat aborts in-flight handler on lock renewal failure or non-transient DB error

- **GIVEN** an active locked domain sync whose periodic `LockPort.renew()` call returns `False` or raises a non-transient database error
- **WHEN** the heartbeat loop observes the renewal failure
- **THEN** the coordinator SHALL cancel the in-flight sync handler before unlocked cache writes complete
- **AND** it SHALL emit a `DomainSyncFailedEvent` and record the domain as failed without stamping `status="ok"`

#### Scenario: SCN-CACHE-024-2 — Local cache queries push down SQL filters, avoid full-table cold probes, and cap unbounded scans

- **GIVEN** cached objects, services, and assets across multiple domains or management servers
- **WHEN** `query_objects()` or `describe_objects()` executes with domain sets, object/service/asset types, or asset role/platform/policy flags, OR probes an empty cache
- **THEN** the cache adapter SHALL filter matching domains, types, and asset columns in SQL and use a lightweight `EXISTS` probe instead of hydrating full tables
- **AND** an unfiltered local scan exceeding the configured safety cap SHALL fail closed with a `ValidationError` instructing the caller to narrow filters

#### Scenario: SCN-CACHE-024-3 — Conditional VSX link reconciliation uses formal AssetCachePort and LockPort contracts

- **GIVEN** `AssetService` performing cross-domain VSX reconciliation with an `AssetCachePort` and explicit `LockPort`
- **WHEN** the cache adapter implements `AssetCachePort.update_assets_vsx_links` vs when a custom test double lacks it
- **THEN** reconciliation SHALL acquire the explicit `LockPort` without private-attribute `getattr` duck-typing and invoke `update_assets_vsx_links`
- **AND** if conditional VSX updating is unavailable, reconciliation SHALL fail closed by skipping the write with a warning instead of falling back to full-row `upsert_assets()`
