# ADR-004: Cache Query Isolation via ObjectQuery, ServiceQuery, and RawFilter

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-CACHE-001, REQ-CACHE-032, REQ-CACHE-033, REQ-CACHE-034, ObjectCachePort, ServiceCachePort

## Context

`ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` previously accepted a growing list of flat optional keyword arguments (`mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `limit`). As downstream search, rulebase, and MCP consumers requested richer predicates (tags, name patterns, pagination offsets, custom ordering, and unindexed Check Point `raw_data` JSON attributes), continuing to add ad-hoc kwargs bloated the port protocols, risked leaking dialect-specific SQLAlchemy expressions out of `adapters/storage`, and made query parity between SQLite and PostgreSQL hard to test.

## Decision

Encapsulate cache read predicates behind frozen Pydantic value objects in `arodonata.core.models.query` (re-exported from `arodonata`):

- **`RawFilter(path, op, value=None)`**: enforces a strict dot-separated Check Point JSON path allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and fail-closed `ValidationError` across nine operators: `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, and `any_icontains`.
- **`ObjectQuery` and `ServiceQuery` (`CacheQueryBase`)**: own typed scope (`mgmt_name`, `domain_name`, `domains`, `exclude_global`), entity filters (`types`, `names`, `uids`, `tags` with case-insensitive `ANY` semantics, `name_pattern` with escaped `LIKE` / `*`/`?` globs), `raw_filters`, pagination (`limit`, `offset`), and allow-listed `order_by` (plus `port` and `protocol` on `ServiceQuery`), rejecting conflicting scope fields fail-closed.
- **Backward-compatible ports and facade**: `ObjectCachePort.get_objects`, `ServiceCachePort.get_services`, `ObjectService.get_objects`, `ServiceCacheService.get_services`, and `ArodonataClient.{get_objects, get_services}` accept keyword-only `query` (and `raw_filters` on `ObjectService`, `ServiceCacheService`, `ArodonataClient`, and `SearchService` read methods) alongside existing flat kwargs, raising `ValidationError` when `query` is combined with conflicting flat filter arguments.
- **Dialect isolation inside `adapters/storage/cache/query_compiler.py`**: SQLite compiles `RawFilter` via JSON1 (`json_type` + `json_extract` + `instr` / escaped `LIKE`) with strict `bool`/`int`/`str` type discrimination; PostgreSQL compiles via parameterized `CAST(raw_data AS JSONB)` / `jsonb_extract_path` / `jsonb_extract_path_text` without altering table DDL or `arodonata_schema_version`. `tags`, `any_*`, non-ASCII case-insensitive SQLite predicates, and active `WriteSession` overlays defer `offset`/`limit` until after Python post-filtering (`DA-021`).

## Rejected Alternatives

- **Expose SQLAlchemy `ColumnElement` / `Select` hooks on `ObjectCachePort`**: simplest way to support arbitrary queries, but breaks hexagonal isolation by coupling `core` services and downstream callers directly to SQLAlchemy and table schemas.
- **Keep adding optional kwargs to `get_objects()` / `get_services()`**: avoids new models today, but creates combinatorial parameter drift across `ObjectCachePort`, `ServiceCachePort`, and test doubles, with no single place to validate conflicting filters.
- **Filter everything in Python after fetching all rows for a domain**: avoids SQL translation, but fails memory and latency budgets on large MDSM domains with tens of thousands of objects.
- **Migrate `raw_data` columns from `JSON` to `JSONB` immediately**: changes `arodonata_schema_version` hash and forces table rebuilds on existing PostgreSQL caches; runtime `CAST(raw_data AS JSONB)` achieves strict JSONB typing with zero DDL migration.

## Consequences

- `core` and downstream consumers express complex cache queries without importing SQLAlchemy or storage tables.
- SQLite parity, security fuzzing, and `WriteSession` overlay pagination are formally verified by Hypothesis differential oracle tests (`INV-CACHE-001..003` in `openspec/contracts/InventoryCacheMixin.yaml`) alongside PostgreSQL dialect compilation unit tests.
- Rulebase cache queries remain intentionally out of scope for this ADR and will be addressed in a separate change.
