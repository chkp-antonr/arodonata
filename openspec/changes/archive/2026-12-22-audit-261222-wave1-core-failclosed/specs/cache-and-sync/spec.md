# Spec Delta: Audit Wave 1 – Cross-Worker Sync-State Regression Guard and Overlay Case-Insensitive Prefilter

## MODIFIED Requirements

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

#### Scenario: SCN-CACHE-024-4 — Delayed post-lock failure recording never regresses a newer cross-worker ok sync state

- **GIVEN** two workers syncing the same domain slice where Worker A loses or releases its distributed lock and records its failure late, while Worker B commits a newer `status="ok"` `DomainSyncState` in between
- **WHEN** Worker A persists its `status="failed"` slice metadata after the lock was released or lost
- **THEN** failures observed while still holding the distributed lock SHALL be recorded inside the lock before release
- **AND** any post-release or lock-lost failure upsert SHALL skip overwriting a persisted slice whose `status="ok"` carries a `synced_at` at or after the failing run's start timestamp, preserving Worker B's newer successful state
- **AND** the failing worker SHALL still report the domain as failed in its own event stream and result bookkeeping, and single-worker failure recording for slices without a newer `ok` state SHALL behave exactly as before

### Requirement: Case-Insensitive Exact Query Filtering and Streaming Chunked Object Hydration

**ID**: REQ-CACHE-036\
**Intent**: Support case-insensitive exact `names`/`uids` lookup across SQLite and PostgreSQL without adding functional indexes and eliminate simultaneous ORM-plus-Pydantic RAM doubling on large `get_objects()` and `get_services()` reads.\
**Non-goals**: Changing default case-sensitive `ObjectQuery`/`ServiceQuery` matching when `case_insensitive=False` (`REQ-CACHE-033`) or adding functional database indexes.

`ObjectQuery` and `ServiceQuery` SHALL accept `case_insensitive: bool = False` (rejecting non-`bool` with `ValidationError`) compiling `LOWER(...) IN (...)` for PostgreSQL/ASCII SQLite tokens and `arodonata_lower(...) IN (...)` for non-ASCII SQLite tokens. Both `ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` MUST stream `1000`-row chunks, expunging each record, applying post-filter pagination inline, and closing via `shielded_best_effort`.

#### Scenario: SCN-CACHE-036-1 — Case-insensitive ObjectQuery and ServiceQuery match mixed-case names and UIDs across SQLite execution and PostgreSQL SQL compilation

- **GIVEN** cached objects and services with mixed-case ASCII and Unicode `name` and `uid` values and callers passing `case_insensitive=True` or invalid non-`bool` values
- **WHEN** `ObjectQuery` / `ServiceQuery` validates, compiles for PostgreSQL, and executes on SQLite (including pre-warmed external `StaticPool` and `NullPool` engines)
- **THEN** SQLite SHALL keep SQL `IN` filtering via `lower(...) IN (...)` (ASCII) and lazily registered per-connection `arodonata_lower(...) IN (...)` (non-ASCII, with zero engine-level listener attachment) without hydrating unrelated rows in Python, and PostgreSQL SHALL emit parameterized `lower(...) IN (...)` clauses
- **AND** non-`bool` `case_insensitive` inputs SHALL fail closed with `ValidationError`

#### Scenario: SCN-CACHE-036-2 — Streaming chunked get_objects keeps ORM identity-map bounded and preserves post-filter offset and limit semantics

- **GIVEN** `2,500+` cached objects queried with `get_objects()` (both full scans and post-filtered `tags` / `raw_filters` with `offset` and `limit`)
- **WHEN** `get_objects()` streams results in `1,000`-row partitions across `aiosqlite` and `asyncpg`
- **THEN** each ORM record SHALL be expunged immediately after hydration without clearing the active session identity map prematurely, and `stream.close()` SHALL run inside `shielded_best_effort(...)` in `finally:` even on mid-stream `CancelledError` or early `limit` break
- **AND** post-filtered `offset` and `limit` results SHALL match unlimited hydration sliced identically

#### Scenario: SCN-CACHE-036-3 — Streaming chunked get_services keeps ORM identity-map bounded and preserves post-filter pagination

- **GIVEN** `2,500+` cached services (including shared `data domain` and local services) queried with `get_services()`
- **WHEN** `get_services()` streams results in `1,000`-row partitions with `tags` / `raw_filters`, `offset`, `limit`, or mid-stream `CancelledError`
- **THEN** each ORM record SHALL be expunged individually so `session.identity_map` stays empty, `stream.close()` SHALL execute inside `shielded_best_effort(...)`, and post-filtered `offset`/`limit` results SHALL match unlimited hydration sliced identically

#### Scenario: SCN-CACHE-036-4 — Active WriteSession overlay prefilter honors case_insensitive names and uids

- **GIVEN** an active `WriteSession` in the query scope with a cached object or service named `web` (or UID `AbC-1`) and a typed query passing `names=["Web"]` (or `uids=["ABC-1"]`) with `case_insensitive=True`
- **WHEN** `ObjectService.get_objects(query=...)` or `ServiceCacheService.get_services(query=...)` merges the `WriteSession` overlay before filtering
- **THEN** the overlay `names`/`uids` prefilter SHALL match case-insensitively so mixed-case rows survive the merge and the case-aware matcher evaluates them
- **AND** with `case_insensitive=False` (including flat-kwarg callers) the prefilter SHALL keep exact case-sensitive matching unchanged
