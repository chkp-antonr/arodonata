# Proposal

## Why

`ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` currently rely on a growing list of flat optional keyword arguments (`mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `limit`), forcing richer predicates (tags, name patterns, pagination offsets, custom ordering, and unindexed Check Point `raw_data` JSON attributes) to be filtered in Python after full-domain cache scans or tempting callers to leak SQLAlchemy expressions out of `adapters/storage`. Implementing ADR-004 (`cache-query-isolation`) introduces typed `ObjectQuery`, `ServiceQuery`, and `RawFilter` models in `arodonata.core`, keeps all SQLite/PostgreSQL SQL compilation isolated inside `adapters/storage`, preserves 100% backward compatibility for existing flat kwargs, and verifies dialect parity and security via Hypothesis differential and fuzzing tests.

## What Changes

- **Typed Cache Query Models (`arodonata.core.models.query`, re-exported from `arodonata`):**
  - Introduce frozen Pydantic models `RawFilter`, `CacheQueryBase`, `ObjectQuery`, and `ServiceQuery`.
  - `RawFilter(path, op, value=None)` enforces a strict Check Point JSON path allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and fail-closed `arodonata.core.errors.ValidationError` validation across nine operators: `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, `any_icontains`.
  - `ObjectQuery` and `ServiceQuery` encapsulate scope (`mgmt_name`, `domain_name`, `domains`, `exclude_global`), entity filters (`types`, `names`, `uids`, `tags`, `name_pattern`), `raw_filters`, pagination (`limit`, `offset`), and allow-listed `order_by` (plus `port` and `protocol` on `ServiceQuery`), rejecting conflicting scope fields fail-closed.
- **Backward-Compatible Ports, Services, and Client Facade:**
  - Extend `ObjectCachePort.get_objects`, `ServiceCachePort.get_services`, `ObjectService.get_objects`, `ServiceCacheService.get_services`, and `ArodonataClient.{get_objects, get_services}` to accept keyword-only `query: ObjectQuery | None = None` / `query: ServiceQuery | None = None` (plus `raw_filters` on `ArodonataClient.{get_objects, get_services, query_objects}` and `SearchService.query_objects`) while preserving all existing flat kwargs and raising `ValidationError` when `query` is combined with conflicting flat filter kwargs.
- **Dialect-Aware SQL Compilation & `WriteSession` Overlay Parity (`adapters/storage`):**
  - Add `src/arodonata/adapters/storage/cache/query_compiler.py` as the sole owner of SQLite and PostgreSQL query compilation with parameterized bind variables (zero SQL interpolation), strict JSON type discrimination (`json_type` + `json_extract` on SQLite; `jsonb_extract_path(cast(raw_data, JSONB), ...)` and `#>>` on PostgreSQL without altering table DDL or `arodonata_schema_version`), properly escaped `LIKE ... ESCAPE '\'` for `name_pattern`, and safe Python post-filtering before `offset`/`limit` for `tags`, `any_*` operators, and active `WriteSession` overlays (`DA-021`).
- **Formal Property Verification, ADR Promotion, & Class Contract:**
  - Add Hypothesis property tests (`tests/property/test_cache_query_oracle.py`) verifying 1-to-1 differential oracle parity on SQLite (including active `WriteSession` overlays, `limit`, `offset`, missing keys, nested dicts, arrays, and `bool`/`int`/`str` types), `st.text()` security fuzzing on `RawFilter.path` and `value`, and PostgreSQL dialect SQL compilation unit tests.
  - Promote `docs/adr/ADR-004-cache-query-isolation.md` from `Proposed` to `Accepted`, add `openspec/contracts/InventoryCacheMixin.yaml` with `INV-CACHE-001..003`, and rebuild `docs-notebooklm/` + plugin references.
- **Out of Scope:** `RulebaseCachePort` / rulebase tables (deferred to a separate change due to section and inline-layer semantics).

## Capabilities

### New Capabilities

<!-- None – extends the existing `cache-and-sync` capability. -->

### Modified Capabilities

- `cache-and-sync`: Add typed `ObjectQuery`, `ServiceQuery`, and `RawFilter` cache query isolation (`REQ-CACHE-032`), dialect-aware SQL compilation with strict JSON typing and `WriteSession` overlay parity (`REQ-CACHE-033`), and backward-compatible `ArodonataClient` / `SearchService` query forwarding (`REQ-CACHE-034`).

## Impact

- **Affected code:** `src/arodonata/core/models/query.py`, `src/arodonata/core/models/__init__.py`, `src/arodonata/__init__.py`, `src/arodonata/core/ports/__init__.py`, `src/arodonata/adapters/storage/cache/query_compiler.py`, `src/arodonata/adapters/storage/cache/inventory.py`, `src/arodonata/core/services/object_service.py`, `src/arodonata/core/services/service_cache.py`, `src/arodonata/core/services/search/{service,query}.py`, `src/arodonata/client/inventory.py`.
- **Governance & docs:** `docs/adr/ADR-004-cache-query-isolation.md`, `openspec/contracts/InventoryCacheMixin.yaml`, `docs-notebooklm/*`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Database schema:** No DDL changes (`arodonata_schema_version` hash remains unchanged).
- **Backward compatibility:** 100% additive; existing flat kwargs on `ArodonataClient`, `ObjectService`, `ServiceCacheService`, `ObjectCachePort`, and `ServiceCachePort` remain supported.
- **External assumptions:** None (purely local cache query isolation over already-cached `arodonata_objects` and `arodonata_services` tables; no new Check Point API commands or server assumptions).
