# Proposal

## Why

Host applications (`MMP_v2`, `FPCR_v2`) sharing an external SQLite `AsyncEngine` with concurrent `DatabaseManager` / `ArodonataClient` lifecycles crash with `RuntimeError: deque mutated during iteration` inside `sqlalchemy/event/attr.py`. This occurs because `DatabaseManager.__init__()` and `DatabaseManager.close()` call `event.listen()` and `event.remove()` on the shared `engine.sync_engine` while `aiosqlite` suspends inside `greenlet_spawn` during `connect` / `checkout` listener dispatch.

## What Changes

- **Zero engine-level listeners on external SQLite engines (`_owns_engine=False`)**: Remove `_attach_sqlite_lower_checkout_listener()`, `self._sqlite_connect_listener`, `self._sqlite_checkout_listener`, and all `event.listen()` / `event.remove()` calls on caller-supplied engines across `__init__()`, `initialize()`, `session()`, and `close()`.
- **Retain owned-engine setup**: Keep `_attach_sqlite_busy_timeout(engine, busy_timeout_ms)` strictly inside `DatabaseManager._create_engine()` for owned SQLite engines (`_owns_engine=True`), attached once before first use and never removed prior to `dispose()`.
- **Lazy per-connection initialization on external SQLite engines**: Add an idempotent sync helper `_ensure_sqlite_connection_ready_sync(self, sync_conn: Connection) -> None` invoked via `await conn.run_sync(...)` in both `DatabaseManager.initialize()` (strictly before `BEGIN IMMEDIATE`) and `DatabaseManager.session()` (via `async with self._engine.connect() as conn:` and `self._session_factory(bind=conn)`), registering `arodonata_lower` once per physical DBAPI connection and enforcing non-downgrading `PRAGMA busy_timeout` without triggering transaction autobegin.
- **Governance & Post-Incident Loop barriers**: Record the boundary in `docs/adr/ADR-016-zero-listener-external-sqlite-connection-init.md` (indexed in `docs/adr/README.md`), update existing external-engine listener tests, and add a concurrency churn stress regression test plus a static AST barrier test on `src/arodonata/adapters/storage/database.py`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cache-and-sync`: Update `REQ-CACHE-030`, `REQ-CACHE-035`, and `REQ-CACHE-036` and add `REQ-CACHE-039` to require zero SQLAlchemy listener attachment/mutation on external SQLite engines and lazy per-connection `arodonata_lower` + non-downgrading `PRAGMA busy_timeout` initialization with clean transaction state.

## Impact

- **Code**: `src/arodonata/adapters/storage/database.py`
- **Governance & Docs**: `docs/adr/ADR-016-zero-listener-external-sqlite-connection-init.md`, `docs/adr/README.md`, `openspec/contracts/InventoryCacheMixin.yaml`
- **Tests**: `tests/unit/test_storage.py`, `tests/unit/test_shared_db_coexistence.py`, `tests/unit/test_cache_streaming_hydration.py`
- **External assumptions**: none
