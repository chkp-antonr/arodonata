# Spec Delta

## MODIFIED Requirements

### Requirement: Schema Hash Auto-Migration and Multi-Backend Persistence

**ID**: REQ-CACHE-001\
**Intent**: Initialize and evolve Arodonata SQL tables safely across concurrent workers sharing a host PostgreSQL or SQLite database.\
**Non-goals**: Cache synchronization policies (`REQ-CACHE-004`, `REQ-CACHE-005`) or distributed work locks (`REQ-CACHE-003`).

The SQL persistence layer SHALL support PostgreSQL (`asyncpg`) and SQLite (`aiosqlite`), prefix all Arodonata tables with `arodonata_` (`ARODONATA_TABLE_NAMES`), serialize migration across workers (session-level `pg_advisory_lock` with fail-closed `pg_advisory_unlock` and connection invalidation on PostgreSQL, or `BEGIN IMMEDIATE` on SQLite) with double-checked `schema_hash` and table verification, and drop legacy v1 tables ONLY on positive column fingerprints (`mdm_dmn` or `mgmt_dmn_key`).

#### Scenario: SCN-CACHE-001-1 — Unchanged schema hash skips table inspection

- **GIVEN** the cross-worker initialization lock (`pg_advisory_lock` or `BEGIN IMMEDIATE`) is acquired
- **WHEN** `arodonata_schema_version` already contains the current `schema_hash` and all tables in `ARODONATA_TABLE_NAMES` exist
- **THEN** schema initialization SHALL skip per-table column/index migration inspection and mark the cache initialized immediately
- **AND** if any table in `ARODONATA_TABLE_NAMES` was dropped out-of-band, it SHALL re-run table creation even when `schema_hash` matched

#### Scenario: SCN-CACHE-001-2 — Schema evolution applies missing columns and records new hash

- **GIVEN** a database shared with host application tables (`SQLModel.metadata`) where Arodonata's schema hash is absent from `arodonata_schema_version`
- **WHEN** database initialization runs inside the serialized migration lock
- **THEN** it SHALL inspect only `arodonata_*` tables in `ARODONATA_TABLE_NAMES`, create new Arodonata tables with naive UTC timestamp columns, and apply missing columns/indexes (or recreate `arodonata_*` tables when column types or `NOT NULL` constraints change)
- **AND** it SHALL insert the new `schema_hash` row into `arodonata_schema_version`

#### Scenario: SCN-CACHE-001-3 — Legacy v1 cache table with incompatible primary key is dropped and recreated

- **GIVEN** an incompatible `arodonata_*` table or a legacy v1 table (`domains` / `sid_cache`) matching `mdm_dmn` or `mgmt_dmn_key`
- **AND** an unprefixed host table (`domains`, `sid_cache`, `distributed_locks`, `domain_sync_state`) lacking that v1 fingerprint
- **WHEN** database initialization runs
- **THEN** it SHALL drop only positively fingerprinted legacy v1 tables and recreate incompatible `arodonata_*` tables
- **AND** it SHALL leave unprefixed host tables completely untouched

#### Scenario: SCN-CACHE-001-4 — Local SQLite cache directory and database file enforce owner-only permissions

- **WHEN** `DatabaseManager` initializes a file-backed local SQLite cache database (`sqlite+aiosqlite:///...`, non-memory)
- **THEN** its parent directory SHALL be created with mode `0700` and the database file SHALL enforce owner-only read/write permissions (`0600`) to protect cached `arodonata_sid_cache` rows at rest

#### Scenario: SCN-CACHE-001-5 — PostgreSQL migration advisory lock releases cleanly and invalidates pooled connection fail-closed

- **GIVEN** `DatabaseManager.initialize()` executing on PostgreSQL across Phase 1 DDL, Phase 2 per-batch legacy migration, and Phase 3 `arodonata_schema_version` finalization
- **WHEN** initialization completes normally, raises a mid-migration exception or `asyncio.CancelledError`, or encounters `pg_advisory_unlock` returning `False` or raising
- **THEN** it SHALL acquire session-level `pg_advisory_lock` before Phase 1 and release `pg_advisory_unlock` + `commit()` in `finally:` under `shielded_best_effort`, rolling back any active transaction before unlock
- **AND** it SHALL call `conn.invalidate()` fail-closed whenever rollback/unlock raises, times out, or returns `False` while acquired so no pooled connection returns holding the lock

### Requirement: Shared-Cache Authority, Mutual Exclusion, Orphan GC, and In-Place Legacy Migration

**ID**: REQ-CACHE-038\
**Intent**: Keep canonical shared payloads authoritative, prevent CMA syncs from polluting `"Global"` state or leaking orphaned rows, and upgrade existing legacy databases without data loss or timeout loops.\
**Non-goals**: Resetting `arodonata_domain_sync_state` or forcing cold re-syncs during schema upgrades (`REQ-CACHE-001`).

Authoritative `"Global"` syncs SHALL take precedence over CMA-inferred shared rows, and CMA syncs with `include_global=False` SHALL NOT pollute `"Global"` presence or offline `"Global"` queries. All write paths MUST maintain atomic local-vs-reference mutual exclusion and orphan GC, and schema initialization SHALL migrate legacy shared rows via SQL-pushed filtering in resumable committed `5000`-row batches while stamping `legacy_shared_migrated_at` for O(1) future skips.

#### Scenario: SCN-CACHE-038-1 — CMA sync with include_global=False auto-seeds cma_inferred shared rows without polluting Global presence or overwriting global_authoritative rows

- **GIVEN** a management server whose `"Global"` domain has not yet been synced
- **WHEN** a CMA domain syncs with `include_global=False` carrying inherited `Global` or `data domain` objects/services
- **THEN** canonical shared rows SHALL be auto-seeded with `cma_inferred` authority and updated by subsequent CMA syncs while `has_cached_objects(mgmt, "Global")` stays `False` and `get_objects(mgmt, "Global", cache_mode="cache")` returns `[]`
- **AND** once `"Global"` syncs (`global_authoritative`), subsequent CMA syncs SHALL NOT overwrite `global_authoritative` canonical payloads with older CMA revisions
- **AND** if deleting or replacing `"Global"` references leaves non-Global CMA references for the same `uid`, `source_authority` SHALL be demoted to `cma_inferred` atomically in the same locked transaction so future CMA syncs can refresh the canonical row

#### Scenario: SCN-CACHE-038-2 — Atomic write paths enforce local and ref mutual exclusion and garbage-collect unreferenced shared rows

- **GIVEN** local and shared entities updated or deleted across `replace_domain_*`, `upsert_*`, `apply_*_diff`, and `delete_*_by_uids` (including multi-domain duplicate-UID batches)
- **WHEN** an entity transitions between local and shared ownership or its last domain reference is removed
- **THEN** `(mgmt_name, domain_name, uid)` SHALL never exist simultaneously in both local and reference tables
- **AND** unreferenced shared rows with zero remaining references SHALL be deleted atomically (orphan GC)

#### Scenario: SCN-CACHE-038-3 — Upgrading a pre-populated legacy SQLite database migrates duplicated rows in 5000-row batches without dropping tables or resetting sync state

- **GIVEN** a pre-existing legacy database containing duplicated `"Global"`, `"Check Point Data"`/`"IPS Data"` (`data domain`), and CMA inherited rows alongside local CMA rows (including malformed JSON strings, JSON arrays, `null`, or non-object `domain` payloads) and populated `arodonata_domain_sync_state`
- **WHEN** `DatabaseManager.initialize()` runs on SQLite or compiles the candidate predicate for PostgreSQL
- **THEN** local CMA rows SHALL be filtered out in SQL (`(raw_data -> 'domain') ->> 'domain-type'` without `CAST(... AS JSONB)` on PostgreSQL; `json_valid()`-guarded `json_extract()` on SQLite) without raising on malformed JSON, and shared rows SHALL migrate in two-pass keyset-paginated `5000`-row committed batches preserving `global_authoritative` precedence and `(updated_at, id)` tie-breaking
- **AND** existing `arodonata_domain_sync_state` entries SHALL remain intact and subsequent cache queries SHALL return identical hydrated objects and services without re-syncing

#### Scenario: SCN-CACHE-038-4 — Interrupted multi-batch legacy migration preserves committed batches and resumes cleanly

- **GIVEN** a pre-existing legacy database whose shared rows span multiple migration batches
- **WHEN** `DatabaseManager.initialize()` fails after committing batch 1 and is subsequently retried
- **THEN** batch 1 rows SHALL already be committed in shared/reference tables and removed from the local table while `arodonata_schema_version` does not yet record the new `schema_hash`
- **AND** the retry `initialize()` SHALL complete all remaining batches with exact `ADR-013` parity, untouched `arodonata_domain_sync_state`, and final `schema_hash` + `legacy_shared_migrated_at` stamping

#### Scenario: SCN-CACHE-038-5 — Pre-v2.10.2 schema version upgrades add legacy_shared_migrated_at and skip future legacy scans in O(1)

- **GIVEN** a pre-`v2.10.2` database whose `arodonata_schema_version` table has only `(schema_hash, applied_at)` or a migrated database where any `arodonata_schema_version` row has `legacy_shared_migrated_at IS NOT NULL` (even alongside marker-less rows)
- **WHEN** `DatabaseManager.initialize()` runs during upgrade or on a subsequent `schema_hash` change
- **THEN** pre-`v2.10.2` upgrades SHALL add nullable `legacy_shared_migrated_at` via savepoint-guarded `ALTER TABLE` before querying `SchemaVersionRecord`, preserve existing `schema_hash` rows, and stamp `legacy_shared_migrated_at` upon completion
- **AND** subsequent `schema_hash` changes SHALL evaluate `EXISTS(SELECT 1 FROM arodonata_schema_version WHERE legacy_shared_migrated_at IS NOT NULL)` and skip legacy shared-cache scanning in O(1) with zero queries against `arodonata_objects` or `arodonata_services`
