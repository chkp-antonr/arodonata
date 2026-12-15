# Spec Delta

## MODIFIED Requirements

### Requirement: Discovery Failure Visibility, SQL-Pushed Inventory Filters, SQLite Listener Cleanup, and Lossless CPObject Mapping

**ID**: REQ-CACHE-030\
**Intent**: Prevent partial/cached domain rows from hiding `show-domains` failures, ensure `limit` applies after SQL filtering and `WriteSession` overlay merges, avoid mutating SQLAlchemy listeners on external SQLite engines, and preserve `CPObject` application-site/metadata fields on direct cache writes.\
**Non-goals**: Altering `DomainSyncCoordinator` smart TTL calculations (`REQ-CACHE-004`).

`collect_discovery_failures()` SHALL surface failed System Data discovery unless all requested domains resolved cleanly; inventory getters SHALL push filters into SQL and apply `limit` after overlay merges; `DatabaseManager` SHALL NEVER attach or remove SQLAlchemy `connect` or `checkout` listeners on external SQLite engines; and `_cp_object_to_row()` SHALL preserve `CPObject` fields in `raw_data`.

#### Scenario: SCN-CACHE-030-1 — collect_discovery_failures reports failed show-domains even with preserved cached domains

- **GIVEN** an MDS server whose System Data `domains` sync state is `status="failed"` while previously cached or partial page-1 domains remain in `arodonata_domains`
- **WHEN** a non-`"cache"` sync calls `collect_discovery_failures()` without an all-satisfied explicit domain subset
- **THEN** `collect_discovery_failures()` SHALL include `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` in `failed_domains` and emit `DomainSyncFailedEvent` while still allowing sync over preserved domains

#### Scenario: SCN-CACHE-030-2 — Inventory getters push filters into SQL and defer limit until after WriteSession overlay merge

- **GIVEN** cached assets/objects/services across multiple roles, platforms, and `"Global"` alongside an active `WriteSession` overlay
- **WHEN** `get_assets(roles=..., platforms=..., limit=...)` or `get_objects(include_global=False, limit=...)` / `get_services(...)` runs
- **THEN** `roles`, `platforms`, and `exclude_global` SHALL be evaluated in SQL before `LIMIT` and final `limit` truncation SHALL happen after merging active `WriteSession` overlay entries

#### Scenario: SCN-CACHE-030-3 — DatabaseManager detaches SQLite connect listener on close and CPObject round-trips losslessly

- **GIVEN** an external SQLite `AsyncEngine` shared across multiple `DatabaseManager` lifecycles with a sibling `connect` listener, or a `CPObject` constructed directly with `primary_category`/`url_list`/`description`/`groups` without `raw_data`
- **WHEN** `DatabaseManager` initializes, executes queries, and closes, or `_cp_object_to_row()` / `_row_to_cp_object()` round-trips the object
- **THEN** `DatabaseManager` SHALL attach and remove zero `connect`/`checkout` listeners on `external_engine.sync_engine` before, during, and after its lifecycle without disturbing sibling listeners
- **AND** `_cp_object_to_row()` SHALL populate canonical Check Point `raw_data` keys so all application-site and metadata fields survive cache round-trips

### Requirement: Shared-DB Coexistence with External SQLite WAL Engines and Listener Cleanup

**ID**: REQ-CACHE-035\
**Intent**: Guarantee that host applications sharing a SQLite WAL `AsyncEngine` with `ArodonataClient(engine=...)` can safely evolve foreign `app_*` tables alongside `ARODONATA_TABLE_NAMES` without schema interference or SQLAlchemy listener mutation across client lifecycles.\
**Non-goals**: Managing or migrating host application tables outside `ARODONATA_TABLE_NAMES` (`REQ-CACHE-001`).

When operating on a caller-supplied external SQLite WAL `AsyncEngine` with foreign `app_*` tables, `DatabaseManager.initialize()` SHALL manage strictly the tables in `ARODONATA_TABLE_NAMES`, leave foreign `app_*` tables and WAL mode untouched, perform zero SQLAlchemy `connect`/`checkout` listener attachment or removal across the client lifecycle, and leave the caller's engine open upon `close()`.

#### Scenario: SCN-CACHE-035-1 — External SQLite WAL engine preserves foreign app_* tables and matches ARODONATA_TABLE_NAMES exactly

- **GIVEN** a caller-owned file-based SQLite WAL `AsyncEngine` containing pre-existing foreign tables (`app_tenants`, `app_jobs`) populated with rows
- **WHEN** `ArodonataClient(engine=external_engine)` initializes, executes cache writes/reads, and closes
- **THEN** the set of `arodonata_*` tables created in the database SHALL equal `ARODONATA_TABLE_NAMES` exactly
- **AND** `app_tenants` and `app_jobs` schemas, data rows, and SQLite WAL journal mode SHALL remain completely untouched

#### Scenario: SCN-CACHE-035-2 — Closing ArodonataClient on an external SQLite engine leaves zero leaked SQLAlchemy connect listeners

- **GIVEN** a caller-owned SQLite `AsyncEngine` with recorded baseline counts of SQLAlchemy `connect` and `checkout` event listeners on `external_engine.sync_engine`
- **WHEN** one or more `ArodonataClient(engine=external_engine)` instances are created, initialized, queried, and closed
- **THEN** before, during, and after every client lifecycle, both `connect` and `checkout` listener counts on `external_engine.sync_engine` SHALL remain strictly equal to the baseline counts
- **AND** `external_engine` SHALL remain open and usable for subsequent host-application queries

### Requirement: Case-Insensitive Exact Query Filtering and Streaming Chunked Object Hydration

**ID**: REQ-CACHE-036\
**Intent**: Support case-insensitive exact `names`/`uids` lookup across SQLite and PostgreSQL without adding functional indexes and eliminate simultaneous ORM-plus-Pydantic RAM doubling on large `get_objects()` and `get_services()` reads.\
**Non-goals**: Changing default case-sensitive `ObjectQuery`/`ServiceQuery` matching when `case_insensitive=False` (`REQ-CACHE-033`) or adding functional database indexes.

`ObjectQuery` and `ServiceQuery` SHALL accept `case_insensitive: bool = False` (rejecting non-`bool` with `ValidationError`) compiling `LOWER(...) IN (...)` for PostgreSQL/ASCII SQLite tokens and `arodonata_lower(...) IN (...)` for non-ASCII SQLite tokens. Both `ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` MUST stream `1000`-row chunks, expunging each record, applying post-filter pagination inline, and closing via `shielded_best_effort`.

#### Scenario: SCN-CACHE-036-1 — Case-insensitive ObjectQuery and ServiceQuery match mixed-case names and UIDs across SQLite execution and PostgreSQL SQL compilation

- **GIVEN** cached objects and services with mixed-case ASCII and Unicode `name` and `uid` values and callers passing `case_insensitive=True` or invalid non-`bool` values
- **WHEN** `ObjectQuery` / `ServiceQuery` validates, compiles for PostgreSQL, and executes on SQLite (including pre-warmed external `StaticPool` and `NullPool` engines)
- **THEN** SQLite SHALL keep SQL `IN` filtering via `lower(...) IN (...)` (ASCII) and lazily registered per-connection `arodonata_lower(...) IN (...)` (non-ASCII, with zero engine-level listener attachment) without hydrating unrelated rows in Python, and PostgreSQL SHALL emit parameterized `lower(...) IN (...)` clauses
- **AND** non-`bool` `case_insensitive` inputs SHALL fail closed with `ValidationError`

#### Scenario: SCN-CACHE-036-2 — Streaming chunked get_objects keeps ORM identity-map bounded and preserves post-filter offset and limit semantics

- **GIVEN** `2,500+` cached objects queried with `get_objects()` (both full scans and post-filtered `tags` / `raw_filters` with `offset` and `limit`)
- **WHEN** `get_objects()` streams results in `1,000`-row partitions across `aiosqlite` and `asyncpg`
- **THEN** each ORM record SHALL be expunged immediately after hydration without clearing the active session identity map prematurely, and `stream.close()` SHALL run inside `shielded_best_effort(...)` in `finally:` even on mid-stream `CancelledError` or early `limit` break
- **AND** post-filtered `offset` and `limit` results SHALL match unlimited hydration sliced identically

#### Scenario: SCN-CACHE-036-3 — Streaming chunked get_services keeps ORM identity-map bounded and preserves post-filter pagination

- **GIVEN** `2,500+` cached services (including shared `data domain` and local services) queried with `get_services()`
- **WHEN** `get_services()` streams results in `1,000`-row partitions with `tags` / `raw_filters`, `offset`, `limit`, or mid-stream `CancelledError`
- **THEN** each ORM record SHALL be expunged individually so `session.identity_map` stays empty, `stream.close()` SHALL execute inside `shielded_best_effort(...)`, and post-filtered `offset`/`limit` results SHALL match unlimited hydration sliced identically

## ADDED Requirements

### Requirement: Zero-Listener External SQLite Lazy Connection Initialization

**ID**: REQ-CACHE-039\
**Intent**: Eliminate `RuntimeError: deque mutated during iteration` races on shared external SQLite engines while preserving `arodonata_lower`, non-downgrading `PRAGMA busy_timeout`, and clean transaction semantics.\
**Non-goals**: Changing owned SQLite engine setup (`_owns_engine=True`), PostgreSQL session behavior, or table DDL (`REQ-CACHE-001`).

When bound to a caller-supplied external SQLite `AsyncEngine`, `DatabaseManager` SHALL NEVER attach or remove SQLAlchemy engine or pool event listeners and SHALL lazily initialize `arodonata_lower` and non-downgrading `PRAGMA busy_timeout` per connection inside `run_sync` prior to migration `BEGIN IMMEDIATE` and session yield while preserving clean transaction state (`in_transaction() == False`).

#### Scenario: SCN-CACHE-039-1 — External SQLite engines perform zero listener mutation and enforce non-downgrading busy_timeout

- **GIVEN** an external SQLite `AsyncEngine` (`StaticPool`, `NullPool`, or file-backed `QueuePool`) optionally pre-configured with a higher host `PRAGMA busy_timeout` (e.g. `60000` ms)
- **WHEN** `DatabaseManager` instances with default (`30000` ms) or higher (`45000` ms) `busy_timeout_ms` initialize, query, and close
- **THEN** zero `connect` or `checkout` listeners SHALL be attached or removed on the external engine (enforced both at runtime and via static AST checks restricting `event.listen`/`event.remove` to owned engine creation)
- **AND** `arodonata_lower` SHALL work on every checked-out connection (including `NullPool`, reconnected/invalidated connections, and defensive `conn_record is None` fairies), higher host `busy_timeout` SHALL never be downgraded, and a later `DatabaseManager` with a higher `busy_timeout_ms` SHALL raise a lower timeout cleanly

#### Scenario: SCN-CACHE-039-2 — External SQLite session initialization preserves clean transaction state across session.begin() and rulebase snapshot reads

- **GIVEN** an external SQLite `AsyncEngine` (`StaticPool` or `NullPool`) bound to `DatabaseManager`
- **WHEN** `DatabaseManager.initialize()` runs migration lock acquisition or callers enter `async with db.session() as session:` and execute `async with session.begin():` or rulebase snapshot reads
- **THEN** lazy per-connection initialization SHALL run strictly before `BEGIN IMMEDIATE` in `initialize()` and without triggering SQLAlchemy transaction autobegin (`conn.in_transaction() == False` and `session.in_transaction() == False` on `session()` entry)
- **AND** `async with session.begin():`, `session.commit()`, and rulebase snapshot reads SHALL succeed cleanly without autobegin conflicts

#### Scenario: SCN-CACHE-039-3 — Concurrent external SQLite client lifecycle churn and host queries complete without listener deque mutation races

- **GIVEN** a shared external SQLite `AsyncEngine` (file-backed WAL `QueuePool` and pre-warmed `StaticPool`) with a host `connect` listener executing `PRAGMA journal_mode = WAL`
- **WHEN** multiple `DatabaseManager(engine=shared_engine)` and `ArodonataClient(engine=shared_engine)` instances concurrently create, initialize, execute non-ASCII `arodonata_lower` queries and `session.begin()` transactions, and close alongside parallel host `shared_engine.connect()` queries
- **THEN** all concurrent tasks SHALL complete with zero `RuntimeError: deque mutated during iteration` errors, zero listener count delta at every lifecycle stage, and preserved higher host `busy_timeout`
