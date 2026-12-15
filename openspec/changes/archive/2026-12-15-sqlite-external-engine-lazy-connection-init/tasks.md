# Tasks

## 1. Storage Adapter Lazy Per-Connection SQLite Initialization

- [x] 1.1 Update `src/arodonata/adapters/storage/database.py` to remove `_attach_sqlite_lower_checkout_listener()`, `self._sqlite_connect_listener`, `self._sqlite_checkout_listener`, and all `event.listen()` / `event.remove()` calls on external SQLite engines (`_owns_engine=False`), keeping `_attach_sqlite_busy_timeout()` strictly in `_create_engine()` for owned engines (`_owns_engine=True`), and verify with `uv run mypy src` and `uv run ruff check src/arodonata/adapters/storage/database.py`.
- [x] 1.2 Implement `_ensure_sqlite_connection_ready_sync(self, sync_conn: Connection) -> None` in `DatabaseManager` using `sync_conn.connection` / `_connection_record` / `dbapi_connection` directly (no `sync_conn.execute(...)`), registering `arodonata_lower` once per physical connection and enforcing non-downgrading `PRAGMA busy_timeout` with `conn_record.info` caching and `NullPool` (`conn_record is None`) safety; wire `await conn.run_sync(self._ensure_sqlite_connection_ready_sync)` into `initialize()` (before `BEGIN IMMEDIATE`) and `session()` (via `async with self._session_lock, self._engine.connect() as conn:` and `self._session_factory(bind=conn)`). Verify with `uv run pytest tests/unit/test_storage.py tests/unit/test_storage_cache.py`.
- [x] 1.3 Update existing external-engine listener tests in `tests/unit/test_storage.py` (`SCN-CACHE-030-3`), `tests/unit/test_shared_db_coexistence.py` (`SCN-CACHE-035-1`, `SCN-CACHE-035-2`), and `tests/unit/test_cache_streaming_hydration.py` (`SCN-CACHE-036-1`, `SCN-CACHE-035-2`) to remove private `_sqlite_connect_listener` coupling and `+ 1` listener assertions, asserting zero listener delta before, during, and after lifecycles plus functional `arodonata_lower` and `busy_timeout` behavior; verify all three test files pass.

## 2. Post-Incident Automated Barriers

- [x] 2.1 Add unit tests with `@pytest.mark.spec("SCN-CACHE-039-1")` and `@pytest.mark.spec("SCN-CACHE-039-2")` covering non-downgrading `PRAGMA busy_timeout` (preserving higher host `60000` ms timeout and raising lower timeout when a later `DatabaseManager` requests higher `busy_timeout_ms`), `StaticPool`, `NullPool`, connection invalidation/reconnect re-registering `arodonata_lower`, direct `_ensure_sqlite_connection_ready_sync` unit tests for `conn_record is None` and empty `fetchone() is None`, clean transaction state (`conn.in_transaction() == False`, `session.in_transaction() == False`, `async with session.begin():`, `rulebase._begin_snapshot_read()`), `pool.checkedout()` returning to baseline after session exit/exception, and `initialize()` running lazy setup before `BEGIN IMMEDIATE`; verify with `uv run pytest`.
- [x] 2.2 Add Barrier 1 concurrency stress regression test (`@pytest.mark.spec("SCN-CACHE-039-3")`) running concurrent `DatabaseManager(engine=shared_engine)` and `ArodonataClient(engine=shared_engine)` create/initialize/query (non-ASCII `arodonata_lower` + `session.begin()`) / close lifecycles alongside parallel host `shared_engine.connect()` queries with a host `PRAGMA journal_mode = WAL` connect listener across file-backed WAL `QueuePool` and pre-warmed `StaticPool`, verifying zero `RuntimeError: deque mutated during iteration`, zero listener delta, and preserved higher host `busy_timeout`; verify with `uv run pytest tests/unit/test_shared_db_coexistence.py`.
- [x] 2.3 Add Barrier 2 whole-module static AST barrier test (`@pytest.mark.spec("SCN-CACHE-039-1")`) inspecting `src/arodonata/adapters/storage/database.py` to guarantee `event.listen` appears ONLY inside `_attach_sqlite_busy_timeout`, `_attach_sqlite_busy_timeout` is called ONLY from `_create_engine`, `event.remove`, `listens_for`, and `from sqlalchemy.event import ...` never appear anywhere in `database.py`, and `_attach_sqlite_lower_checkout_listener`, `_sqlite_connect_listener`, and `_sqlite_checkout_listener` are absent; verify with `uv run pytest`.

## 3. Governance – ADR-016 Ratification & Contract Update

- [x] 3.1 Promote `docs/adr/ADR-016-zero-listener-external-sqlite-connection-init.md` from `Proposed` to `Accepted`, update its row in `docs/adr/README.md` to `Accepted`, add `ADR-016` to `openspec/contracts/InventoryCacheMixin.yaml`, and verify with `uv run python scripts/check_contracts.py` and `npx markdownlint-cli "docs/adr/*.md" --fix`.

## 4. Final Local Quality Gates

- [x] 4.1 Run all deterministic local verification rails and confirm exit code `0`: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh cov`, `openspec validate --all --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `uv run python scripts/check_external_assumptions.py`, `uv run python scripts/check_contracts.py`, and `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.

## Workflow follow-up

- Archive the change via `/opsx:archive` after all tasks and local gates pass.
- Rebuild knowledge bundles and plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`, verify `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/` are clean, and re-run `markdownlint-cli` and `scripts/check_contracts.py`.
- Run `/openspec-gate pr` once against `master_v2`, verify every finding against source, fix confirmed defects, and re-verify local rails.
- Stop without running `git commit`, `git push`, creating a PR, bumping version, or publishing to PyPI, and return the 5-line Completion Receipt.
