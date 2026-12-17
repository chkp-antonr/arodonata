# Tasks

## 1. Schema Marker & SQL-Pushed Legacy Migration

- [x] 1.1 Add nullable `legacy_shared_migrated_at: datetime | None` (`DateTime(timezone=False)`) to `SchemaVersionRecord` in `src/arodonata/adapters/storage/tables.py` while keeping `len(ARODONATA_TABLE_NAMES) == 22`.
- [x] 1.2 Create `src/arodonata/adapters/storage/_legacy_migration.py` implementing `build_legacy_shared_candidate_where` (PostgreSQL `->`/`->>`, SQLite `json_valid()`-guarded `json_extract()`), `migrate_legacy_shared_table_batch_sync`, and extracted upsert/chunk helpers.
- [x] 1.3 Refactor `DatabaseManager.initialize()` and `_ensure_schema_version_table_sync()` in `src/arodonata/adapters/storage/database.py` into the 3-phase resumable flow with pre-`v2.10.2` `ALTER TABLE` evolution, session-level `pg_advisory_lock` + `shielded_best_effort` rollback-before-unlock + fail-closed `conn.invalidate()`, and SQLite per-batch `BEGIN IMMEDIATE` preserving `ADR-016`.

## 2. DX Docstrings, Docs, ADR-018 & Contract

- [x] 2.1 Add async-generator (`yield` / SSE) `ContextVar.reset(token)` `ValueError` warnings to `auth_context()` and `user_context()` docstrings in `src/arodonata/core/context.py` and `src/arodonata/client/lifecycle.py`, and to `build_sdk_quickref()` in `docs/scripts/build_notebooklm_docs.py`.
- [x] 2.2 Update `docs/architecture/database-schema.md`, flip `docs/adr/ADR-018-resumable-sql-pushed-legacy-shared-cache-migration.md` to `Accepted`, index `ADR-018` in `docs/adr/README.md`, and add `ADR-018` to `openspec/contracts/InventoryCacheMixin.yaml`.

## 3. Regression & Barrier Tests

- [x] 3.1 Add `tests/unit/test_legacy_shared_migration.py` with `@pytest.mark.spec(...)` tests covering resumable SQLite crash/retry (`SCN-CACHE-038-4`), SQL pushdown + malformed JSON + PostgreSQL SQL compilation (`SCN-CACHE-038-3`), O(1) future `schema_hash` skip (`SCN-CACHE-038-5`), pre-`v2.10.2` `arodonata_schema_version` upgrade (`SCN-CACHE-038-5`), and PostgreSQL `pg_advisory_lock` / `CancelledError` / `conn.invalidate()` lifecycle (`SCN-CACHE-001-5`).

## 4. Verification & Quality Rails

- [x] 4.1 Run `docs/scripts/build_notebooklm_docs.py`, `ruff check`, `ruff format --check`, `markdownlint-cli`, `mypy src`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `scripts/check_spec_traceability.py`, `scripts/check_api_contract_doubles.py`, `scripts/check_external_assumptions.py`, `scripts/check_contracts.py`, `scripts/check_outbound_boundary.py`, and `./pytest.sh cov`.
