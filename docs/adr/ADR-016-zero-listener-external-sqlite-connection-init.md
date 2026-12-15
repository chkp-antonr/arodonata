# ADR-016: Zero-Listener Lazy Per-Connection Initialization on External SQLite Engines

**Status:** Accepted · **Date:** 2026-12-15 · **Related:** REQ-CACHE-030, REQ-CACHE-035, REQ-CACHE-036, REQ-CACHE-039

## Context

Host applications (`MMP_v2`, `FPCR_v2`) share a single long-lived SQLite `AsyncEngine` with concurrent `DatabaseManager` / `ArodonataClient` lifecycles. Previously, `DatabaseManager.__init__()` registered SQLAlchemy `connect` and `checkout` event listeners on `engine.sync_engine` and `DatabaseManager.close()` removed them. Under `aiosqlite`, SQLAlchemy dispatches pool event listeners inside `greenlet_spawn`; when a listener executes `PRAGMA journal_mode = WAL` or `PRAGMA busy_timeout`, the greenlet suspends to the asyncio event loop. If another coroutine concurrently constructs or closes a `DatabaseManager` on the same shared engine, `event.listen()` / `event.remove()` mutates SQLAlchemy's internal listener `deque` while another coroutine is iterating it, crashing host queries with `RuntimeError: deque mutated during iteration` in `sqlalchemy/event/attr.py`.

## Decision

Eliminate all engine-level and pool-level SQLAlchemy event listener mutations on caller-supplied external SQLite `AsyncEngine` instances (`_owns_engine=False`) and replace them with lazy, idempotent per-connection initialization inside `await conn.run_sync(...)`:

- **Zero Listeners on External Engines**: Remove `_attach_sqlite_lower_checkout_listener()`, `self._sqlite_connect_listener`, `self._sqlite_checkout_listener`, and all `event.listen()` / `event.remove()` calls on external engines across `__init__()`, `initialize()`, `session()`, and `close()`. Keep `_attach_sqlite_busy_timeout()` strictly inside `DatabaseManager._create_engine()` for owned engines (`_owns_engine=True`), where it is registered once before first use and never removed prior to `dispose()`.
- **Lazy Per-Connection Helper (`_ensure_sqlite_connection_ready_sync`)**: Invoked via `await conn.run_sync(...)` (ensuring `aiosqlite`'s greenlet context is active). Accesses `fairy = sync_conn.connection`, `conn_record = getattr(fairy, "_connection_record", None)`, and `dbapi_conn = getattr(fairy, "dbapi_connection", fairy)` directly without calling `sync_conn.execute(...)` so SQLAlchemy never triggers transaction autobegin. Registers `arodonata_lower` once per physical DBAPI connection in `conn_record.info["_arodonata_lower_registered"] = True` (never `record_info`, so SQLAlchemy clears it on connection invalidation) and enforces non-downgrading `PRAGMA busy_timeout` by reading current `PRAGMA busy_timeout` (`current_ms = int(row[0]) if row and row[0] is not None else 0`) only when `conn_record.info.get("_arodonata_busy_timeout_ms")` is unset or `< target_ms`, setting `PRAGMA busy_timeout = {target_ms}` only when `current_ms < target_ms`, and caching `effective_ms = max(current_ms, target_ms)`. Handles both fresh `NullPool` records per checkout and defensive `conn_record is None` fairies cleanly.
- **Entry Points & Clean Transaction State**: Call `await conn.run_sync(self._ensure_sqlite_connection_ready_sync)` in `DatabaseManager.initialize()` strictly before `await conn.exec_driver_sql("BEGIN IMMEDIATE")`, and in `DatabaseManager.session()` inside `async with self._session_lock, self._engine.connect() as conn:` followed by `async with self._session_factory(bind=conn) as session: yield session`, keeping `conn.in_transaction() == False` and `session.in_transaction() == False` on yield.

## Rejected Alternatives

- **Ref-counted `event.listen()` / `event.remove()` keyed by `engine.sync_engine`**: Still mutates SQLAlchemy's listener `deque` on `0 -> 1` and `1 -> 0` transitions while host application connections are opening and suspending in `aiosqlite` `greenlet_spawn`.
- **Calling `await session.connection()` inside `DatabaseManager.session()` before `yield`**: Triggers SQLAlchemy `AsyncSession` autobegin, breaking callers that use `async with session.begin():` and interfering with `rulebase._begin_snapshot_read()`.
- **Executing `PRAGMA busy_timeout` via `sync_conn.execute(...)` inside `run_sync`**: Triggers `Connection` autobegin before `BEGIN IMMEDIATE` or `session.begin()`.
- **Skipping `arodonata_lower` or `PRAGMA busy_timeout` on external engines**: Breaks non-ASCII case-insensitive `ObjectQuery`/`ServiceQuery` (`REQ-CACHE-036`) and exposes schema migration / cache writes to immediate `SQLITE_BUSY` failures on host engines with low default timeouts.

## Consequences

- External SQLite `AsyncEngine` instances experience zero listener mutations before, during, or after any number of concurrent `DatabaseManager` / `ArodonataClient` lifecycles, eliminating `RuntimeError: deque mutated during iteration` by construction.
- Higher host-configured `PRAGMA busy_timeout` values (e.g. `60000` ms) are preserved while lower timeouts are raised safely, and `conn_record.info` is automatically cleared by SQLAlchemy on connection invalidation/reconnect.
- External SQLite `session()` holds its checked-out pooled connection for the entire `session()` scope (bounded to one connection per `DatabaseManager` via `self._session_lock`) and returns it cleanly on exit, exception, or cancellation.
- Enforced by `REQ-CACHE-039`, a concurrent lifecycle churn stress regression test (`tests/unit/test_shared_db_coexistence.py`), and a whole-module static AST barrier test restricting `event.listen` in `src/arodonata/adapters/storage/database.py` strictly to `_attach_sqlite_busy_timeout` called solely from `_create_engine()` while banning `event.remove`, `listens_for`, and `from sqlalchemy.event import ...`.
