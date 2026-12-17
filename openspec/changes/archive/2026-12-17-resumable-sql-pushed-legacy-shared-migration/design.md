# Design

## Context

`DatabaseManager.initialize()` currently runs `_migrate_legacy_shared_caches_sync()` inside a single transaction under `pg_advisory_xact_lock`, scanning all rows of `arodonata_objects` and `arodonata_services` into Python before evaluating `is_shared_row_dict()`. On large multi-domain PostgreSQL MDSM databases, pulling local CMA `raw_data` blobs into Python inside one long transaction causes startup timeouts and full rollbacks, and future `schema_hash` bumps unnecessarily re-scan local tables.

## Goals / Non-Goals

**Goals:**

- Push the `ADR-013` shared-row candidate predicate into SQL on PostgreSQL (`->`/`->>`) and SQLite (`json_valid()`-guarded `json_extract()`) while retaining Python-side `is_shared_row_dict()` as defense-in-depth.
- Split `DatabaseManager.initialize()` into a 3-phase resumable flow (Phase 1 DDL -> Phase 2 per-batch committed migration -> Phase 3 `arodonata_schema_version` finalization) serialized by session-level `pg_advisory_lock` on PostgreSQL (with fail-closed `pg_advisory_unlock` + `conn.invalidate()`) and per-batch `BEGIN IMMEDIATE` on SQLite.
- Add nullable `legacy_shared_migrated_at` to `SchemaVersionRecord` (`arodonata_schema_version`) with in-place pre-`v2.10.2` `ALTER TABLE` evolution so future `schema_hash` changes skip legacy migration in O(1) without adding tables or sentinel rows.
- Document the `auth_context()` / `user_context()` async-generator (`yield` / SSE) `ContextVar.reset(token)` `ValueError` warning in docstrings and `sdk-quickref.md`.

**Non-Goals:**

- Altering `ADR-013` shared routing semantics, `source_authority` precedence, `(updated_at, id)` tie-breaking, or `arodonata_domain_sync_state`.
- Altering `ADR-016` (`REQ-CACHE-039`) zero-listener external SQLite lazy connection initialization.
- Changing `InventoryCacheMixin`'s transaction-scoped `pg_advisory_xact_lock` in `cache/_base.py`.
- Adding a 23rd table (`len(ARODONATA_TABLE_NAMES) == 22`), inserting sentinel rows into `arodonata_schema_version`, swallowing `ValueError` in `auth_context()`/`user_context()`, or bumping package version / `CHANGELOG.md`.

## Decisions

1. **SQL-Pushed Shared Candidate Predicate (`_legacy_migration.py`):**
   - `build_legacy_shared_candidate_where(local_table, *, dialect_name, global_pass)` compiles `domain_name = 'Global'` for Pass 1 and `domain_name != 'Global' AND ((original_domain IS NOT NULL AND trim(original_domain) != '' AND trim(original_domain) != domain_name) OR lower(trim(<domain_type_expr>)) IN ('global domain', 'data domain'))` for Pass 2.
   - PostgreSQL uses `local_table.c.raw_data.op("->")("domain").op("->>", return_type=String)("domain-type")` (works on both `JSON` and `JSONB`, returns `NULL` safely on non-object values, zero `CAST(... AS JSONB)`).
   - SQLite uses `case((func.json_valid(local_table.c.raw_data) == 1, func.json_extract(local_table.c.raw_data, '$.domain."domain-type"')), else_=None)` so malformed JSON never raises `OperationalError`.
   - `_cp_object_to_row()` and `_cp_service_to_row()` always persist JSON objects (`dict[str, Any]`, never double-encoded JSON strings) and Check Point `domain-type` values are canonical ASCII strings (`"global domain"`, `"data domain"`), so the SQL predicate is exact on Arodonata-persisted rows while Python-side `is_shared_row_dict()` provides defense-in-depth on fetched candidates.
   - `migrate_legacy_shared_table_batch_sync(...) -> tuple[int, str | None]` processes one keyset-paginated batch (`<= batch_size`) and returns `(migrated_in_batch, next_last_id)` where `next_last_id` is `None` when exhausted (`not batch_rows` or `len(batch_rows) < limit`). The caller loop terminates strictly on `next_last_id is None`.
2. **3-Phase Resumable `DatabaseManager.initialize()` (`database.py`):**
   - **PostgreSQL session-level lock:** Acquire `SELECT pg_advisory_lock(PG_ADVISORY_MIGRATION_LOCK_KEY)` + `commit()` before Phase 1. In `finally:`, run `shielded_best_effort` cleanup that rolls back any open transaction first, executes `SELECT pg_advisory_unlock(...)` + `commit()`, and calls `conn.invalidate()` whenever rollback/unlock raises, times out (`released is None`), or returns `False` while `pg_lock_acquired` is `True`.
   - **SQLite:** Preserve `ADR-016` lazy `_ensure_sqlite_connection_ready_sync` strictly before the first `BEGIN IMMEDIATE`, with zero `event.listen` mutations. Wrap each phase/batch in `_phase_transaction` (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`).
   - **Phase 1:** `_ensure_schema_version_table_sync` (adding missing nullable columns like `legacy_shared_migrated_at` via savepoint-guarded `ALTER TABLE ... NULL` before any `SELECT`), `schema_hash` + `_all_managed_tables_exist_sync` fast-path, `_apply_ddl_evolution_sync`, check `legacy_already_migrated` via any-row existence (`EXISTS(SELECT 1 FROM arodonata_schema_version WHERE legacy_shared_migrated_at IS NOT NULL)`) and non-empty legacy tables, commit Phase 1.
   - **Phase 2:** If `not legacy_already_migrated`, migrate Pass 1 then Pass 2 per non-empty legacy table, committing each batch in its own `_phase_transaction` and logging progress.
   - **Phase 3:** Wrap `INSERT INTO arodonata_schema_version (schema_hash, applied_at, legacy_shared_migrated_at)` inside `async with conn.begin_nested():` tolerating `IntegrityError` (so concurrent SQLite workers racing on the `schema_hash` primary key never fail); when `not inserted and not legacy_already_migrated`, execute a fallback `UPDATE arodonata_schema_version SET legacy_shared_migrated_at = :now WHERE schema_hash = :schema_hash AND legacy_shared_migrated_at IS NULL`, then commit Phase 3.

## External Assumptions

None – this change relies on PostgreSQL/SQLite SQL and SQLAlchemy/asyncpg/aiosqlite driver behavior rather than Check Point Management API behavior.

## Red-Zone Threat Model

- **Assets:** PostgreSQL advisory migration lock and pooled database connections, cached Check Point inventory integrity, and `arodonata_schema_version` state.
- **Trust Boundaries:** Multi-worker application pool to shared PostgreSQL/SQLite database, and legacy `raw_data` JSON payloads stored in cache tables.
- **Top 2 Abuse Cases:**
  1. *Advisory-lock pool leak causing cluster-wide startup deadlock:* If a worker fails or is cancelled mid-migration and returns a PostgreSQL connection to the pool while still holding session-level `pg_advisory_lock`, every subsequent worker hangs indefinitely. Mitigated by `shielded_best_effort` rollback-before-unlock and fail-closed `conn.invalidate()` on any exception, timeout, or `False` unlock result.
  2. *Malformed legacy JSON or oversized local CMA blobs causing migration crash/timeout loop:* Corrupted `raw_data` strings or millions of local CMA rows could crash JSON extraction or exhaust transaction timeouts. Mitigated by `json_valid()`-guarded SQLite extraction, native PostgreSQL `->`/`->>` (returning `NULL` on non-objects), and per-batch committed resumability.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | PostgreSQL `finally:` rolls back active transactions before `pg_advisory_unlock` under `shielded_best_effort` and calls `conn.invalidate()` on any error, timeout, or `False` unlock; `schema_hash` is only recorded in Phase 3 after Phase 2 succeeds. |
| Trust / Secret / Auth Boundary | Zero SQL string interpolation of user data (parameterized SQLAlchemy expressions only); `auth_context()`/`user_context()` continue failing closed on cross-context `ContextVar.reset(token)` `ValueError` with explicit async-generator warnings. |
| Concurrency / Cleanup / Idempotency | Session-level `pg_advisory_lock` serializes all 3 phases on PostgreSQL; SQLite uses per-batch `BEGIN IMMEDIATE` with idempotent `ON CONFLICT` upserts and `global_authoritative` unconditional precedence; interrupted migrations resume cleanly. |
| Real Seam Verification | Real SQLite seam tests for multi-batch crash/resume, SQL pushdown + malformed JSON, O(1) skip, and pre-`v2.10.2` `ALTER TABLE` upgrade; PostgreSQL `postgresql.dialect()` SQL compilation check; async fake PG connection test for lock/rollback/cancel/invalidate lifecycle. |
| ADR Trigger | ADR-018 (`docs/adr/ADR-018-resumable-sql-pushed-legacy-shared-cache-migration.md`) – alters cross-worker migration locking and 3-phase resumable commit boundary. |

## Risks / Trade-offs

- **Session-level advisory lock held across commits (session-pinned backend requirement):** Requires strict fail-closed `pg_advisory_unlock` + `conn.invalidate()` cleanup in `finally:` so a pooled connection never leaks the lock, and requires PostgreSQL `DatabaseManager.initialize()` to run over a direct or session-mode connection (not PgBouncer/pgpool transaction-mode pooling).
- **SQLite concurrent multi-process initialization between batches:** Because SQLite releases `BEGIN IMMEDIATE` between batches, two processes could interleave Pass 1 and Pass 2; `global_authoritative` unconditional upserts and `cma_inferred` conditional upserts guarantee identical final state.
