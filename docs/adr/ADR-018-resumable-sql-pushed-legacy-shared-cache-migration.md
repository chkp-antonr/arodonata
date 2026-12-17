# ADR-018: Resumable SQL-Pushed Legacy Shared-Cache Migration

**Status:** Accepted · **Date:** 2026-12-17 · **Related:** REQ-CACHE-001, REQ-CACHE-038, ADR-013, ADR-016

## Context

In production multi-domain Check Point MDSM deployments backed by PostgreSQL, upgrading an existing pre-`ADR-013` database with `DatabaseManager.initialize()` previously executed `_migrate_legacy_shared_caches_sync()` inside a single long-running transaction guarded by `pg_advisory_xact_lock`, fetching every `5,000`-row batch of `arodonata_objects` and `arodonata_services` (including multi-kilobyte local CMA `raw_data` JSON blobs) into Python memory before filtering via `is_shared_row_dict()`. On large databases (`~1.6M+` rows), this caused statement/startup timeouts that rolled back the entire migration transaction and trapped workers in a repeated rollback loop, and future `schema_hash` changes unnecessarily re-scanned local tables.

## Decision

Adopt a 3-phase resumable, SQL-pushed legacy migration architecture in `DatabaseManager.initialize()` and `src/arodonata/adapters/storage/_legacy_migration.py`:

- **SQL-Pushed Shared Candidate Predicate (`build_legacy_shared_candidate_where`)**: Push the `ADR-013` shared routing predicate into SQL so local CMA `raw_data` blobs are never transferred to Python during migration. Pass 1 selects `domain_name = 'Global'`; Pass 2 selects `domain_name != 'Global'` matching either a non-blank `original_domain != domain_name` or a dialect-safe JSON `domain.domain-type` in `('global domain', 'data domain')` – using native PostgreSQL `(raw_data -> 'domain') ->> 'domain-type'` (compatible with both `JSON` and `JSONB` without `CAST(... AS JSONB)`) and `json_valid(raw_data) = 1`-guarded `json_extract(raw_data, '$.domain."domain-type"')` on SQLite (preventing `OperationalError: malformed JSON` on corrupted legacy text). Retain Python-side `is_shared_row_dict()` as defense-in-depth on fetched candidates.
- **3-Phase Resumable Commit Flow**:
  - **Phase 1 (Fast-path + DDL):** Ensure `arodonata_schema_version` exists (adding nullable `legacy_shared_migrated_at` via savepoint-guarded `ALTER TABLE` on pre-`v2.10.2` databases before any `SELECT`), check `schema_hash` + table existence fast-path, apply DDL evolution (`_apply_ddl_evolution_sync`), check `legacy_shared_migrated_at` and non-empty legacy tables, and commit Phase 1 without writing `schema_hash`.
  - **Phase 2 (Per-Batch Committed Migration):** Only when `legacy_shared_migrated_at` is absent across `arodonata_schema_version`, migrate Pass 1 (`global_authoritative`) then Pass 2 (`cma_inferred`) in `<= _LEGACY_MIGRATION_BATCH_SIZE` (`5,000`) keyset-paginated (`id > :last_id`) committed transactions, preserving exact `ADR-013` `(updated_at, id)` tie-breaking and `arodonata_domain_sync_state`.
  - **Phase 3 (Finalize `arodonata_schema_version`):** Only after Phase 2 completes, stamp `schema_hash`, `applied_at`, and `legacy_shared_migrated_at` in `arodonata_schema_version` and commit.
- **Fail-Closed PostgreSQL Session-Level `pg_advisory_lock`**: Acquire `pg_advisory_lock(PG_ADVISORY_MIGRATION_LOCK_KEY)` before Phase 1 so cross-worker serialization spans all 3 phases. In `finally:`, run `shielded_best_effort` cleanup that rolls back any failed transaction first (preventing PostgreSQL `25P02 InFailedSQLTransactionError`), executes `pg_advisory_unlock(...)` + `commit()`, and calls `conn.invalidate()` fail-closed whenever rollback/unlock raises, times out, or returns `False` while acquired – guaranteeing no pooled connection ever returns holding the advisory lock.
- **O(1) Future `schema_hash` Skip**: Add nullable `legacy_shared_migrated_at: datetime | None` to `SchemaVersionRecord` (`arodonata_schema_version`) without adding a 23rd table (`len(ARODONATA_TABLE_NAMES) == 22`) or sentinel rows, so subsequent `schema_hash` bumps skip legacy table scanning in O(1).

## Rejected Alternatives

- **Keeping single-transaction migration under `pg_advisory_xact_lock`**: Any timeout, OOM, or pod restart discards all prior progress and traps startup in an infinite rollback loop.
- **Python-side full table scan of `arodonata_objects` / `arodonata_services`**: Pulls gigabytes of local CMA `raw_data` blobs over the network only to discard them in Python.
- **Adding a 23rd migration-state table or sentinel row in `arodonata_schema_version`**: Breaks `len(ARODONATA_TABLE_NAMES) == 22` and existing single-row `SchemaVersionRecord` invariants.
- **Using `CAST(raw_data AS JSONB)` on PostgreSQL**: Forces full JSONB parsing/allocation per row on `JSON` columns, whereas `(raw_data -> 'domain') ->> 'domain-type'` works natively on both `JSON` and `JSONB` and returns `NULL` safely on non-object values.
- **Per-batch `pg_advisory_xact_lock` on PostgreSQL**: Releasing the migration lock between DDL and batches would allow a second upgrading PostgreSQL worker to observe half-migrated tables or race Pass 1/Pass 2; session-level `pg_advisory_lock` serializes all three phases cleanly on direct/session-mode PostgreSQL connections.

## Consequences

- Large PostgreSQL upgrades avoid transferring local CMA `raw_data` payloads and make durable forward progress per `5,000`-row batch, resuming cleanly after interruption without losing completed batches or resetting `arodonata_domain_sync_state`.
- Subsequent `schema_hash` upgrades skip legacy shared-cache scanning in O(1) with zero queries against `arodonata_objects` or `arodonata_services`.
- **Operational & Evolution Constraints**: Session-level `pg_advisory_lock` requires PostgreSQL `DatabaseManager.initialize()` to run over a direct or session-mode connection (not PgBouncer/pgpool transaction-mode pooling). Because `_cp_object_to_row()` / `_cp_service_to_row()` always persist JSON objects (`dict[str, Any]`) with canonical ASCII `domain-type` values, the SQL predicate matches all Arodonata-persisted shared rows; if a future release ever widens the `ADR-013` shared routing predicate, it must clear or version `legacy_shared_migrated_at` to trigger a re-scan.
- Enforced by `SCN-CACHE-001-5`, `SCN-CACHE-038-3`, `SCN-CACHE-038-4`, and `SCN-CACHE-038-5` regression and barrier tests covering resumable SQLite crash recovery, SQL pushdown + malformed JSON safety, PostgreSQL SQL compilation, O(1) skip, pre-`v2.10.2` schema version upgrade, and PostgreSQL `pg_advisory_lock` / `CancelledError` / `conn.invalidate()` cleanup.
