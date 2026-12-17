# Proposal: Resumable SQL-Pushed Legacy Shared-Cache Migration

## Why

Production upgrades of large multi-domain Check Point MDSM PostgreSQL databases hit startup timeout and rollback loops inside `DatabaseManager.initialize()` (`_migrate_legacy_shared_caches_sync`). Running the entire legacy shared-cache migration inside a single `pg_advisory_xact_lock` transaction while pulling every local CMA `raw_data` JSON blob into Python causes timeouts that discard all progress on every restart, and subsequent `schema_hash` bumps re-scan local tables unnecessarily.

## What Changes

- **SQL-Pushed Shared Candidate Predicate (`src/arodonata/adapters/storage/_legacy_migration.py`)**: Extract legacy shared-cache migration helpers and push the `ADR-013` shared-row predicate into SQL (`(raw_data -> 'domain') ->> 'domain-type'` on PostgreSQL; `json_valid()`-guarded `json_extract()` on SQLite) with Python-side `is_shared_row_dict()` retained as defense-in-depth.
- **3-Phase Resumable `DatabaseManager.initialize()` (`src/arodonata/adapters/storage/database.py`)**: Split initialization into Phase 1 (DDL + fast-path), Phase 2 (per-batch committed legacy migration), and Phase 3 (`arodonata_schema_version` finalization) under session-level `pg_advisory_lock` on PostgreSQL (with `shielded_best_effort` rollback-before-unlock and fail-closed `conn.invalidate()` on unlock failure/timeout) and per-batch `BEGIN IMMEDIATE` on SQLite (preserving `ADR-016` zero-listener lazy init).
- **O(1) Completion Marker (`src/arodonata/adapters/storage/tables.py`)**: Add nullable `legacy_shared_migrated_at` to `SchemaVersionRecord` (`arodonata_schema_version`), evolved in place on pre-`v2.10.2` databases before any `SELECT`, so future `schema_hash` bumps skip legacy shared-cache scanning in O(1) while keeping `len(ARODONATA_TABLE_NAMES) == 22`.
- **DX & Documentation Polish**: Document the async-generator (`yield` / SSE) `ContextVar.reset(token)` `ValueError` warning in `auth_context()` / `user_context()` docstrings (`core/context.py`, `client/lifecycle.py`) and `sdk-quickref.md` (`docs/scripts/build_notebooklm_docs.py`), update `docs/architecture/database-schema.md`, accept `ADR-018`, and link `ADR-018` in `openspec/contracts/InventoryCacheMixin.yaml`.

## Capabilities

### Modified Capabilities

- `cache-and-sync`: Update `REQ-CACHE-001` (session-level `pg_advisory_lock` with fail-closed `pg_advisory_unlock` and `conn.invalidate()`) and `REQ-CACHE-038` (SQL-pushed shared candidate predicate, 3-phase resumable per-batch commits, pre-`v2.10.2` `arodonata_schema_version` evolution, and O(1) future skip via `legacy_shared_migrated_at`).

## Impact

- `src/arodonata/adapters/storage/tables.py`, `src/arodonata/adapters/storage/_legacy_migration.py`, `src/arodonata/adapters/storage/database.py`
- `src/arodonata/core/context.py`, `src/arodonata/client/lifecycle.py`
- `docs/adr/ADR-018-resumable-sql-pushed-legacy-shared-cache-migration.md`, `docs/adr/README.md`, `docs/architecture/database-schema.md`, `docs/scripts/build_notebooklm_docs.py`, synced `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`
- `openspec/contracts/InventoryCacheMixin.yaml`, `openspec/specs/cache-and-sync/spec.md`
- `tests/unit/test_legacy_shared_migration.py`
