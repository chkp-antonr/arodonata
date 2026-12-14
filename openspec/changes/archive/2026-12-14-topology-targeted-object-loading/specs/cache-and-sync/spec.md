# Spec Delta

## ADDED Requirements

### Requirement: Case-Insensitive Exact Query Filtering and Streaming Chunked Object Hydration

**ID**: REQ-CACHE-036\
**Intent**: Support case-insensitive exact `names`/`uids` lookup across SQLite and PostgreSQL without DDL changes and eliminate simultaneous ORM-plus-Pydantic RAM doubling on large `get_objects()` reads.\
**Non-goals**: Changing default case-sensitive `ObjectQuery`/`ServiceQuery` matching when `case_insensitive=False` (`REQ-CACHE-033`) or adding functional database indexes.

`ObjectQuery` and `ServiceQuery` SHALL accept `case_insensitive: bool = False` (rejecting non-`bool` with `ValidationError`) compiling `LOWER(...) IN (...)` for PostgreSQL or ASCII SQLite tokens and deterministic UDF `arodonata_lower(...) IN (...)` for non-ASCII SQLite tokens without full-table hydration. `ObjectCachePort.get_objects()` MUST stream in `1000`-row chunks, expunging each record individually, applying post-filter `offset`/`limit` inline, and closing via `shielded_best_effort`.

#### Scenario: SCN-CACHE-036-1 — Case-insensitive ObjectQuery and ServiceQuery match mixed-case names and UIDs across SQLite execution and PostgreSQL SQL compilation

- **GIVEN** cached objects and services with mixed-case ASCII and Unicode `name` and `uid` values and callers passing `case_insensitive=True` or invalid non-`bool` values
- **WHEN** `ObjectQuery` / `ServiceQuery` validates, compiles for PostgreSQL, and executes on SQLite
- **THEN** SQLite SHALL keep SQL `IN` filtering via `lower(...) IN (...)` (ASCII) and `arodonata_lower(...) IN (...)` (non-ASCII) without scanning unrelated rows, and PostgreSQL SHALL emit parameterized `lower(...) IN (...)` clauses
- **AND** non-`bool` `case_insensitive` inputs SHALL fail closed with `ValidationError`

#### Scenario: SCN-CACHE-036-2 — Streaming chunked get_objects keeps ORM identity-map bounded and preserves post-filter offset and limit semantics

- **GIVEN** `2,500+` cached objects queried with `get_objects()` (both full scans and post-filtered `tags` / `raw_filters` with `offset` and `limit`)
- **WHEN** `get_objects()` streams results in `1,000`-row partitions across `aiosqlite` and `asyncpg`
- **THEN** each ORM record SHALL be expunged immediately after hydration without clearing the active session identity map prematurely, and `stream.close()` SHALL run inside `shielded_best_effort(...)` in `finally:` even on mid-stream `CancelledError` or early `limit` break
- **AND** post-filtered `offset` and `limit` results SHALL match unlimited hydration sliced identically
