# Spec Delta: cache-and-sync

## MODIFIED Requirements

### Requirement: Fail-Fast Non-Transient Lock Errors, Bounded Incremental Sync, Cooldown Preservation, and Multi-Domain Queries

**ID**: REQ-CACHE-023\
**Intent**: Prevent non-transient DB faults from causing lock spin-waits, prevent detached DB/lock cleanup on cancellation, bound smart-fast show-changes polling, honor discovery failure cooldowns, and honor domains filters in query_objects.\
**Non-goals**: Altering distributed lock table DDL (`REQ-CACHE-003`) or smart-fast object-type change detection rules (`REQ-CACHE-005`).

Distributed lock operations MUST re-raise non-transient database errors immediately and complete release/reconciliation cleanup within a bounded cancel-resilient wait without detaching DB writes or swallowing `CancelledError`. Per-server domain invalidation MUST honor the 5-second failure cooldown. `smart-fast` incremental sync MUST enforce a bounded `show-changes` page ceiling. `query_objects()` MUST apply `domains=[...]` across `describe` and list/count queries.

#### Scenario: SCN-CACHE-023-1 — Non-transient lock DB errors fail fast and post-invalidation discovery errors honor cooldown

- **GIVEN** a non-transient database error on `arodonata_distributed_locks` or a failing `show-domains` call immediately following `invalidate_domain(mgmt_name, None)`
- **WHEN** `LockPort.lock()` runs or subsequent `smart` calls invoke `DomainService` within 5 seconds
- **THEN** non-transient lock database errors SHALL propagate immediately without spinning for `login_max_wait` or masking sync errors as `skipped_domains`
- **AND** `DomainListRefreshTracker` SHALL honor the 5-second failure cooldown even while the server was previously invalidated

#### Scenario: SCN-CACHE-023-2 — Smart-fast show-changes pagination enforces a page ceiling and falls back to full reload

- **GIVEN** a warm domain where concurrent publishing of untracked entities produces many `show-changes` pages keeping tracked delta count below `max_incremental_changes`
- **WHEN** `refresh_objects(..., mode="smart-fast")` or `refresh_services(..., mode="smart-fast")` runs
- **THEN** incremental sync SHALL abort pagination once the `show-changes` page cap is reached and fall back to an atomic type-scoped full reload

#### Scenario: SCN-CACHE-023-3 — query_objects honors domains filter in describe and when domain_name is also supplied

- **GIVEN** cached inventory across `"Domain1"`, `"Domain2"`, and `"Domain3"`
- **WHEN** `query_objects()` is called with `domains=["Domain1", "Domain2"]` and `aggregate="describe"`, or with `domain_name="Domain1", domains=["Domain1", "Domain2"]`
- **THEN** `describe` SHALL evaluate cold-cache state and aggregate totals strictly across `"Domain1"` and `"Domain2"`
- **AND** list/count queries SHALL return rows from both `"Domain1"` and `"Domain2"` rather than dropping sibling domains

#### Scenario: SCN-CACHE-023-4 — Cancel-resilient bounded cleanup prevents detached DB writes in lock release, VSX reconciliation, and rate-limiter slots

- **GIVEN** an active `SqlLockAdapter.lock()`, `AssetRefreshService.refresh_assets()`/`stream_refresh_assets()` VSX reconciliation cleanup, or `RateLimiter.slot()` releasing a DB slot lock when `asyncio.CancelledError` arrives during cleanup
- **WHEN** the coroutine unwinds through its `finally` block
- **THEN** the inner release or reconciliation task SHALL complete within its bounded deadline before unwinding (never detaching a live DB write)
- **AND** pending `CancelledError` SHALL propagate cleanly while non-transient lock release errors still propagate when `body_err is None` and never mask an active `body_err`

### Requirement: Structured Predicate Pushdown Before the Cache Scan Cap in `query_objects`

**ID**: REQ-CACHE-040\
**Intent**: Selective filters and `include_global=False` exclusions must not trigger false scan-cap failures.\
**Non-goals**: Asset pushdown (`REQ-CACHE-024`) or the scan-cap ceiling value.

`query_objects()`, `describe_objects()`, `search_objects()`, and `SearchService` fallback find helpers SHALL forward pushdown-safe structured predicates and `exclude_global=True` (when `include_global=False` and no explicit domain filter is given) to typed cache queries before scan-cap enforcement. Cache `name_pattern` SHALL match `name` or composite identifier columns identically in SQL and Python.

#### Scenario: SCN-CACHE-040-1 — Selective predicate over a cache larger than the scan cap returns the match

- **GIVEN** a cache with `max_cache_scan_rows=100` containing more than 100 non-matching
  objects/services and exactly one row matching `port="443"` (or `protocol`, `name_pattern`, or
  `tags`)
- **WHEN** `query_objects()` runs with that single selective predicate
- **THEN** the query SHALL return the single matching row instead of raising `ValidationError`
- **AND** the scan cap SHALL count only rows that survive the pushed predicates
- **AND** post-filtered streams SHALL enforce a bounded examined-row budget
  (`max_scanned_rows`) and fail closed with `ValidationError` on sparse matches instead of
  scanning arbitrarily

#### Scenario: SCN-CACHE-040-2 — Scan cap still fails closed when genuinely matching rows exceed it

- **GIVEN** a cache with `max_cache_scan_rows=100` containing more than 100 rows that all match the
  selective predicate
- **WHEN** `query_objects()` runs with that predicate
- **THEN** the query SHALL raise `ValidationError` instructing the caller to narrow filters
  (fail-closed bounded scan preserved)

#### Scenario: SCN-CACHE-040-3 — `name_pattern` identifier parity between SQL compilation and the Python evaluator

- **GIVEN** cached objects and services whose `name` does not contain a pattern but whose composite
  `id` or `object_id`/`service_id` does
- **WHEN** `ObjectQuery`/`ServiceQuery` executes with that `name_pattern` and `query_objects()`
  pushes it down
- **THEN** the SQL result SHALL match the pure-Python evaluator 1-to-1, including composite
  identifier matches, and `query_objects()` SHALL keep returning composite-ID matches it returned
  before pushdown
- **AND** patterns whose `fnmatch` character-class or backslash semantics would diverge from SQL
  `LIKE` SHALL stay Python-only (never under-fetched)

#### Scenario: SCN-CACHE-040-4 — WriteSession staged items stay visible and filtered under pushdown

- **GIVEN** an active `WriteSession` staging additions/edits and more cached DB rows than the scan
  cap
- **WHEN** `query_objects()` runs with pushed `tags`/`name_pattern`/`port`/`protocol` predicates
- **THEN** staged overlay items SHALL remain visible in the result, SHALL be filtered by the same
  Python predicates, and SHALL not be dropped or double-counted by the scan cap

#### Scenario: SCN-CACHE-040-5 — SQL exclude_global pushdown prevents Global rows from tripping scan-cap errors

- **GIVEN** a cache with `max_cache_scan_rows=100` where `"Global"` contains more than 100 objects, services, or assets and local CMA `"Corp"` contains a few rows
- **WHEN** `query_objects(include_global=False)`, `describe_objects(include_global=False)`, or `search_objects(..., include_global=False)` runs with no explicit domain filter
- **THEN** SQL queries SHALL push `exclude_global=True` before applying `limit = scan_cap + 1` and `max_scanned_rows`
- **AND** all three calls SHALL succeed and return only `"Corp"` data without raising a false scan-cap `ValidationError`
