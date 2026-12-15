# Design

## Context

See `proposal.md` (Why) for the root cause of `RuntimeError: deque mutated during iteration` on shared external SQLite `AsyncEngine` instances. In `src/arodonata/adapters/storage/database.py`, `DatabaseManager` currently attaches `connect` and `checkout` listeners in `__init__()` and removes them in `close()` whenever `_owns_engine=False`. All database operations in Arodonata enter through either `DatabaseManager.initialize()` or `DatabaseManager.session()`, and SQLite sessions are already serialized per `DatabaseManager` via `self._session_lock` (`_serialize_sessions = self._engine.dialect.name == "sqlite"`).

## Goals / Non-Goals

**Goals:**

- Guarantee zero `event.listen()` or `event.remove()` calls on external SQLite `AsyncEngine` instances (`_owns_engine=False`) across `__init__()`, `initialize()`, `session()`, and `close()`.
- Lazily initialize `arodonata_lower` (once per physical DBAPI connection) and non-downgrading `PRAGMA busy_timeout` inside `await conn.run_sync(...)` before migration `BEGIN IMMEDIATE` and before yielding sessions.
- Preserve clean transaction state (`conn.in_transaction() == False`, `session.in_transaction() == False`) so `async with session.begin():`, `session.commit()`, `session.rollback()`, `stream_scalars()`, and `rulebase._begin_snapshot_read()` work identically across `QueuePool`, `StaticPool`, and `NullPool`.
- Add Post-Incident Loop automated barriers (concurrency churn stress test + static AST barrier test).

**Non-Goals:**

- Modifying SQLite or PostgreSQL table DDL, `ARODONATA_TABLE_NAMES`, or `compute_schema_hash()`.
- Removing `_attach_sqlite_busy_timeout()` from `DatabaseManager._create_engine()` for owned SQLite engines (`_owns_engine=True`).
- Altering PostgreSQL engine behavior (`_serialize_sessions=False`).
- Bumping package version in `pyproject.toml`, editing `CHANGELOG.md`, or publishing to PyPI.

## Decisions

1. **Zero engine-level listeners on external SQLite engines (`_owns_engine=False`)**:
   - Remove `_attach_sqlite_lower_checkout_listener()`, `self._sqlite_connect_listener`, `self._sqlite_checkout_listener`, and `event.remove(...)` in `DatabaseManager.close()`.
   - Retain `_attach_sqlite_busy_timeout(engine, busy_timeout_ms)` exclusively in `DatabaseManager._create_engine()` for owned engines (`_owns_engine=True`), where it is registered once before first use and never removed prior to `dispose()`.
   - *Alternative rejected*: Ref-counted `event.listen`/`event.remove` still mutates SQLAlchemy's listener `deque` on `0 -> 1` and `1 -> 0` transitions while host connections are opening inside `aiosqlite` `greenlet_spawn`.

2. **Lazy per-connection sync helper `_ensure_sqlite_connection_ready_sync(self, sync_conn: Connection) -> None`**:
   - Invoked exclusively via `await conn.run_sync(self._ensure_sqlite_connection_ready_sync)` so `aiosqlite`'s `AsyncAdapt_aiosqlite_connection` executes inside SQLAlchemy's greenlet (preventing `MissingGreenlet`).
   - Obtains `fairy = sync_conn.connection`, `conn_record = getattr(fairy, "_connection_record", None)`, and `dbapi_conn = getattr(fairy, "dbapi_connection", fairy)` directly (never calls `sync_conn.execute(...)`, so SQLAlchemy never triggers transaction autobegin).
   - Calls `_register_sqlite_arodonata_lower(dbapi_conn, conn_record)`, caching `conn_record.info["_arodonata_lower_registered"] = True` (strictly `conn_record.info` – NEVER `record_info` – so SQLAlchemy clears it automatically on connection invalidation/reconnect; also safe when `conn_record is None` on detached fairies or custom wrappers, while `NullPool` allocates a fresh `_ConnectionRecord` per checkout so setup runs cleanly on every checkout).
   - Enforces non-downgrading `PRAGMA busy_timeout`: computes `target_ms = max(0, int(self._busy_timeout_ms))`; checks `conn_record.info.get("_arodonata_busy_timeout_ms")` when `conn_record is not None`; if unset or `< target_ms`, queries `PRAGMA busy_timeout` via `dbapi_conn.cursor()`, parses `current_ms = int(row[0]) if row and row[0] is not None else 0` (fail-safe fallback when `fetchone()` returns `None`), executes `PRAGMA busy_timeout = {target_ms}` only if `current_ms < target_ms`, and caches `effective_ms = max(current_ms, target_ms)` in `conn_record.info["_arodonata_busy_timeout_ms"]`.

3. **Connection entry points (`initialize()` and `session()`)**:
   - `DatabaseManager.initialize()`: inside `async with self._engine.connect() as conn:`, when `dialect_name == "sqlite" and not self._owns_engine`, call `await conn.run_sync(self._ensure_sqlite_connection_ready_sync)` strictly **before** `await conn.exec_driver_sql("BEGIN IMMEDIATE")` so `busy_timeout` protects schema migration lock acquisition.
   - `DatabaseManager.session()`: when `self._serialize_sessions and not self._owns_engine`, acquire `async with self._session_lock, self._engine.connect() as conn:`, run `await conn.run_sync(self._ensure_sqlite_connection_ready_sync)`, and yield `async with self._session_factory(bind=conn) as session: yield session`. Because `conn.in_transaction()` is `False`, SQLAlchemy's `AsyncSession(bind=conn)` starts with `session.in_transaction() == False` and commits/rolls back real database transactions identically to engine-bound sessions.
   - *Alternative rejected*: Calling `await session.connection()` before `yield` triggers `Session` autobegin and breaks `async with session.begin():`.

4. **Post-Incident Automated Barriers**:
   - **Barrier 1 (Concurrency Stress Regression Test)**: Concurrent `DatabaseManager(engine=shared_engine)` and `ArodonataClient(engine=shared_engine)` create/initialize/query (non-ASCII `arodonata_lower` + `session.begin()`) / close churn alongside parallel host `shared_engine.connect()` queries with a host `PRAGMA journal_mode = WAL` connect listener across file-backed WAL `QueuePool` and pre-warmed `StaticPool`, verifying zero `RuntimeError: deque mutated during iteration`, zero listener delta at every stage, and preserved higher host `busy_timeout`.
   - **Barrier 2 (Static AST Barrier Test)**: Whole-module AST inspection of `src/arodonata/adapters/storage/database.py` asserting that `event.listen` appears ONLY inside `_attach_sqlite_busy_timeout`, `_attach_sqlite_busy_timeout` is called ONLY from `_create_engine`, `event.remove`, `listens_for`, and `from sqlalchemy.event import ...` never appear anywhere in `database.py`, and `_attach_sqlite_lower_checkout_listener`, `_sqlite_connect_listener`, and `_sqlite_checkout_listener` are absent.

## External Assumptions

None – this change relies on no Check Point server behavior.

## Red-Zone Threat Model

- **Assets:** Shared host SQLite database integrity (`app_*` and `arodonata_*` tables), host `PRAGMA busy_timeout` / WAL concurrency SLA, and cached `arodonata_sid_cache` / inventory state.
- **Trust Boundaries:** Host application `AsyncEngine` <-> `DatabaseManager` adapter boundary, SQLAlchemy pool connection handoff (`_ConnectionFairy` / `_ConnectionRecord`), and `aiosqlite` `greenlet_spawn` boundary.
- **Top 2 Abuse Cases:**
  1. *Concurrent lifecycle churn crashing host queries*: Multiple `DatabaseManager` / `ArodonataClient` lifecycles mutating `engine.sync_engine` listener deques while host `connect` listeners suspend in `aiosqlite` -> mitigated by zero engine-level listener mutation on external engines (`_owns_engine=False`) and enforced by static AST + concurrency stress barriers.
  2. *Silent `busy_timeout` downgrade or transaction autobegin corruption*: Overwriting a higher host `busy_timeout` (causing spurious `SQLITE_BUSY` failures) or triggering `Session`/`Connection` autobegin (breaking `session.begin()` / `BEGIN IMMEDIATE`) -> mitigated by non-downgrading `max(current_ms, target_ms)` PRAGMA logic and direct DBAPI cursor access inside `conn.run_sync(...)` before `self._session_factory(bind=conn)`.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `PRAGMA` cursor closes in `finally:`; `CancelledError` during `run_sync` or `yield` exits `self._engine.connect()` cleanly and releases `self._session_lock` without dangling transactions; `conn_record is None` (`NullPool`) is handled safely without skipping setup. |
| Trust / Secret / Auth Boundary | No secrets, SIDs, or credentials are logged or interpolated; `target_ms` is coerced via `max(0, int(...))` before PRAGMA execution; host `app_*` tables and listeners remain untouched. |
| Concurrency / Cleanup / Idempotency | Zero listener mutations eliminate `deque mutated during iteration` races; `_ensure_sqlite_connection_ready_sync` is idempotent and cached per physical connection in `conn_record.info` (auto-cleared by SQLAlchemy on invalidation/reconnect); `close()` on external engines is a safe no-op. |
| Real Seam Verification | Verified against real `aiosqlite` + SQLAlchemy `AsyncEngine` (`QueuePool` WAL file-backed, pre-warmed `StaticPool`, `NullPool`), `ArodonataClient` + `FileReplayApiMock`, `SqlCacheAdapter`, and `rulebase._begin_snapshot_read()`. |
| ADR Trigger | ADR-016 (`docs/adr/ADR-016-zero-listener-external-sqlite-connection-init.md`, `Status: Proposed` -> `Accepted` on apply). |

## Risks / Trade-offs

- [Per-session `conn.run_sync(...)` overhead on external SQLite engines] → Fast-path checks two `dict` entries in `conn_record.info` (`_arodonata_lower_registered` and `_arodonata_busy_timeout_ms >= target_ms`), returning in O(1) without issuing any SQLite PRAGMA or `create_function` calls after the first checkout per physical connection.
- [`NullPool` allocates a fresh `_ConnectionRecord` per checkout] → `_ensure_sqlite_connection_ready_sync` runs `create_function` and `PRAGMA busy_timeout` cleanly on each new connection; detached fairies with `conn_record is None` are also handled defensively without crashing.
- [External SQLite `session()` holds its checked-out pooled connection for the entire `session()` scope rather than returning it between `commit()` calls] → Bounded to at most one connection per `DatabaseManager` via `self._session_lock`, and `async with self._engine.connect() as conn:` guarantees the connection is returned to the pool on normal exit, exception, or `CancelledError`.
- [Host application deliberately lowers `PRAGMA busy_timeout` on an already-pooled connection mid-life] → `conn_record.info["_arodonata_busy_timeout_ms"]` caches the high-water mark so Arodonata avoids a `PRAGMA busy_timeout` round-trip on every session; if a host intentionally lowers its own timeout mid-connection, Arodonata respects that choice until a higher `busy_timeout_ms` is requested.
