# Spec Delta

## ADDED Requirements

### Requirement: Typed Cache Query Models and Fail-Closed RawFilter Validation

**ID**: REQ-CACHE-032\
**Intent**: Express rich object and service cache predicates in `arodonata.core` without leaking SQLAlchemy or dialect syntax into callers.\
**Non-goals**: Rulebase cache queries or arbitrary SQL expression passthrough (`REQ-RULE-001`).

`arodonata` SHALL export frozen `RawFilter`, `ObjectQuery`, and `ServiceQuery` models in `arodonata.core` (re-exported from `arodonata`). `RawFilter(path, op, value=None)` SHALL enforce a strict dot-separated JSON path allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and validate value types fail-closed with `ValidationError` across `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, and `any_icontains`.

#### Scenario: SCN-CACHE-032-1 — Valid RawFilter paths and typed operator payloads construct cleanly

- **WHEN** a caller constructs `RawFilter` instances with allow-listed Check Point paths (including hyphenated keys such as `nat-settings.auto-rule` or `ipv4-address`) and valid payloads for `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, or `any_icontains`
- **THEN** each `RawFilter` SHALL validate cleanly as an immutable model
- **AND** `ObjectQuery` and `ServiceQuery` SHALL accept `mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `tags`, `name_pattern`, `exclude_global`, `raw_filters`, `limit`, `offset`, and allow-listed `order_by` (plus `port` and `protocol` on `ServiceQuery`)

#### Scenario: SCN-CACHE-032-2 — Invalid RawFilter paths, operators, or value types fail closed with ValidationError

- **WHEN** a caller passes an empty path, SQL/JSONPath metacharacters (such as quotes, `$`, `[0]`, whitespace, or `..`), a path exceeding 128 characters or 8 segments, an unknown operator, or an incompatible `value` type (such as `str` for `in` or non-`str` for `contains`)
- **THEN** `RawFilter` construction SHALL raise `ValidationError` fail-closed

#### Scenario: SCN-CACHE-032-3 — ObjectQuery and ServiceQuery reject conflicting scopes and invalid pagination or ordering

- **WHEN** a caller constructs `ObjectQuery` or `ServiceQuery` with both `domain_name` and `domains`, a negative `limit` or `offset`, or a non-allow-listed `order_by` column
- **THEN** query construction SHALL raise `ValidationError` fail-closed

### Requirement: Dialect-Isolated Cache Query Compilation and WriteSession Overlay Parity

**ID**: REQ-CACHE-033\
**Intent**: Guarantee identical, SQL-injection-free query results across SQLite, PostgreSQL, and active `WriteSession` overlays without modifying database table DDL.\
**Non-goals**: Database schema migration (`REQ-CACHE-001`) or live Check Point API refresh modes (`REQ-CACHE-005`).

`ObjectCachePort` and `ServiceCachePort` implementations SHALL compile `ObjectQuery`, `ServiceQuery`, and `RawFilter` strictly inside the storage adapter using parameterized bind values, strict JSON type discrimination (`bool` vs `int` vs `str`), escaped `LIKE` patterns for `name_pattern`, and safe post-filtering prior to `offset`/`limit` for `tags`, `any_*` array operators, and active `WriteSession` overlays.

#### Scenario: SCN-CACHE-033-1 — SQLite query execution matches pure-Python reference oracle across generated queries

- **GIVEN** arbitrary cached `CPObject` and `CPService` datasets containing nested dicts, scalar arrays, missing keys, `null` values, tags, and wildcard characters in names
- **WHEN** `ObjectCachePort.get_objects(query=...)` and `ServiceCachePort.get_services(query=...)` execute on SQLite
- **THEN** the returned ordered entity lists SHALL match an independent pure-Python reference evaluator 1-to-1 across all operators, `tags` (`ANY` case-insensitive), `name_pattern` (escaped `LIKE` with `*`/`?`), `order_by`, `offset`, and `limit`

#### Scenario: SCN-CACHE-033-2 — Strict JSON type discrimination prevents bool, int, and str coercion

- **GIVEN** cached objects whose `raw_data` holds JSON `true`, integer `1`, and string `"true"` at queried paths
- **WHEN** `RawFilter` evaluates `eq`, `ne`, or `in` with `True`, `1`, or `"true"`, or `exists` / `eq(None)` / `ne(None)` on missing or `null` paths
- **THEN** `True` SHALL match only JSON boolean `true` (never integer `1` or string `"true"`), `eq(None)` and `exists(False)` SHALL match missing or `null` paths, and `ne(x)` for non-`None` `x` SHALL require the path to exist (non-`null`) and differ from `x`

#### Scenario: SCN-CACHE-033-3 — Active WriteSession overlay merges before filtering, ordering, and pagination

- **GIVEN** an active `WriteSession` with pending object or service additions, edits, and deletions matching the query scope
- **WHEN** `ObjectService.get_objects(query=...)` or `ServiceCacheService.get_services(query=...)` executes with `tags`, `name_pattern`, `raw_filters`, `order_by`, `offset`, and `limit`
- **THEN** `offset` and `limit` SHALL be applied strictly after merging the `WriteSession` overlay, evaluating all query predicates on merged items, and sorting by `order_by`

#### Scenario: SCN-CACHE-033-4 — PostgreSQL dialect compilation uses parameterized JSONB expressions without DDL changes

- **WHEN** the storage query compiler renders `ObjectQuery` and `ServiceQuery` statements for the PostgreSQL dialect
- **THEN** every `RawFilter` predicate SHALL emit parameterized `CAST(raw_data AS JSONB)` / `jsonb_extract_path` / `#>>` expressions with bind parameters and zero user-value string interpolation
- **AND** existing `arodonata_objects` and `arodonata_services` table DDL and `arodonata_schema_version` hash SHALL remain unchanged

### Requirement: Backward-Compatible Typed Query Forwarding Across Ports, Services, and Client Facade

**ID**: REQ-CACHE-034\
**Intent**: Allow downstream consumers to adopt typed cache queries incrementally without breaking existing flat-kwarg callers.\
**Non-goals**: Removing or deprecating existing flat keyword arguments on `ArodonataClient` (`REQ-CLIENT-003`).

`ObjectCachePort.get_objects`, `ServiceCachePort.get_services`, `ObjectService.get_objects`, `ServiceCacheService.get_services`, and `ArodonataClient.{get_objects, get_services}` SHALL accept keyword-only `query` (and `raw_filters` on client/search read methods) alongside existing flat kwargs, preserving flat-kwarg behavior when `query` is omitted and failing closed with `ValidationError` when `query` is combined with conflicting flat filter arguments.

#### Scenario: SCN-CACHE-034-1 — Existing flat keyword arguments preserve identical behavior

- **WHEN** callers invoke `ArodonataClient.get_objects(...)`, `ArodonataClient.get_services(...)`, `ObjectCachePort.get_objects(...)`, or `ServiceCachePort.get_services(...)` using only existing flat keyword arguments
- **THEN** each call SHALL return identical results to pre-change behavior without requiring `ObjectQuery` or `ServiceQuery`

#### Scenario: SCN-CACHE-034-2 — Client and SearchService forward query and raw_filters and reject conflicting arguments

- **WHEN** callers pass `query=ObjectQuery(...)` or `raw_filters=[...]` to `ArodonataClient.get_objects`, `ArodonataClient.get_services`, or `ArodonataClient.query_objects` (`SearchService.query_objects`)
- **THEN** the typed query and `raw_filters` SHALL be forwarded and enforced consistently with `WriteSession` overlays
- **AND** passing `query=...` together with any conflicting flat filter argument (such as `mgmt_name`, `domain`, `domains`, `types`, `names`, `uids`, `include_global`, `exclude_global`, `limit`, or `raw_filters`) SHALL raise `ValidationError`
