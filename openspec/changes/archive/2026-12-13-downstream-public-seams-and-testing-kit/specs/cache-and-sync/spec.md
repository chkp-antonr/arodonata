# Spec Delta

## ADDED Requirements

### Requirement: Shared-DB Coexistence with External SQLite WAL Engines and Listener Cleanup

**ID**: REQ-CACHE-035\
**Intent**: Guarantee that host applications sharing a SQLite WAL `AsyncEngine` with `ArodonataClient(engine=...)` can safely evolve foreign `app_*` tables alongside `ARODONATA_TABLE_NAMES` without schema interference or SQLAlchemy `connect` listener leaks across client lifecycles.\
**Non-goals**: Managing or migrating host application tables outside `ARODONATA_TABLE_NAMES` (`REQ-CACHE-001`).

When operating on a caller-supplied external SQLite WAL `AsyncEngine` with foreign `app_*` tables, `DatabaseManager.initialize()` SHALL manage strictly the tables in `ARODONATA_TABLE_NAMES`, leave foreign `app_*` tables and WAL mode untouched, and detach every SQLAlchemy `connect` listener it registered upon `close()` without disposing the caller's engine.

#### Scenario: SCN-CACHE-035-1 — External SQLite WAL engine preserves foreign app_* tables and matches ARODONATA_TABLE_NAMES exactly

- **GIVEN** a caller-owned file-based SQLite WAL `AsyncEngine` containing pre-existing foreign tables (`app_tenants`, `app_jobs`) populated with rows
- **WHEN** `ArodonataClient(engine=external_engine)` initializes, executes cache writes/reads, and closes
- **THEN** the set of `arodonata_*` tables created in the database SHALL equal `ARODONATA_TABLE_NAMES` exactly
- **AND** `app_tenants` and `app_jobs` schemas, data rows, and SQLite WAL journal mode SHALL remain completely untouched

#### Scenario: SCN-CACHE-035-2 — Closing ArodonataClient on an external SQLite engine leaves zero leaked SQLAlchemy connect listeners

- **GIVEN** a caller-owned SQLite `AsyncEngine` with a recorded baseline count of SQLAlchemy `connect` event listeners on `external_engine.sync_engine`
- **WHEN** one or more `ArodonataClient(engine=external_engine)` instances are created, initialized, and closed sequentially
- **THEN** after every `await client.close()`, the SQLAlchemy `connect` listener count on `external_engine.sync_engine` SHALL return to the exact baseline count
- **AND** `external_engine` SHALL remain open and usable for subsequent host-application queries
