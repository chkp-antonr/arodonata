# ADR-004: Cache Query Isolation via ObjectQuery and RawFilter

**Status:** Proposed · **Date:** 2026-12-13 · **Related:** REQ-CACHE-001, ObjectCachePort

## Context

`ObjectCachePort.get_objects()` currently accepts a growing list of flat optional keyword arguments (`mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `limit`). As downstream search, rulebase, and MCP consumers request richer predicates (tags, CIDR/IP matching, name substrings, raw JSON attributes), continuing to add ad-hoc kwargs bloats the port protocol, encourages dialect-specific SQLAlchemy expressions to leak out of `adapters/storage`, and makes query parity between SQLite and PostgreSQL hard to test.

## Decision

Encapsulate cache read predicates behind a typed `ObjectQuery` value object in `arodonata.core` (owning typed scope, type, name, UID, tag, and pagination filters) paired with an explicit `RawFilter` escape hatch for unindexed JSON/attribute predicates. `ObjectCachePort` accepts `ObjectQuery`, while `adapters/storage` remains the sole owner of SQL compilation and dialect differences (SQLite JSON1 vs. PostgreSQL JSONB).

## Rejected Alternatives

- **Expose SQLAlchemy `ColumnElement` / `Select` hooks on `ObjectCachePort`**: simplest way to support arbitrary queries, but breaks hexagonal isolation by coupling `core` services and downstream callers directly to SQLAlchemy and table schemas.
- **Keep adding optional kwargs to `get_objects()`**: avoids a new model today, but creates combinatorial parameter drift across `ObjectCachePort`, `ServiceCachePort`, and test doubles, with no single place to validate conflicting filters.
- **Filter everything in Python after fetching all rows for a domain**: avoids SQL translation, but fails memory and latency budgets on large MDSM domains with tens of thousands of objects.

## Consequences

- `core` and downstream consumers express complex cache queries without importing SQLAlchemy or storage tables.
- SQLite/PostgreSQL parity can be property-tested directly over generated `ObjectQuery` instances.
- This ADR starts as `Proposed` and will be promoted to `Accepted` in the follow-up cache-query-isolation change.
