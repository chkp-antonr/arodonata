# Spec Delta: Audit 261222 Wave 4 – Search SQL Pushdown & CPCRUD Module LOC Compliance

## ADDED Requirements

### Requirement: Structured Predicate Pushdown Before the Cache Scan Cap in `query_objects`

**ID**: REQ-CACHE-040\
**Intent**: Selective filters must not trigger false scan-cap failures.\
**Non-goals**: Asset pushdown (`REQ-CACHE-024`) or the scan-cap ceiling value.

`query_objects()` SHALL always forward pushdown-safe structured predicates to typed cache queries
with `limit = max_cache_scan_rows + 1` before the scan-cap check, never under-fetching the Python
post-filter. Cache `name_pattern` SHALL match `name` or the composite identifier columns
identically in SQL and Python.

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
- **AND** edited staged items SHALL surface with their final state even when the SQL pushdown
  excluded the stale pre-edit base row
