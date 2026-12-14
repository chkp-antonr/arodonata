# Spec Delta

## MODIFIED Requirements

### Requirement: Dialect-Isolated Cache Query Compilation and WriteSession Overlay Parity

**ID**: REQ-CACHE-033\
**Intent**: Guarantee identical, SQL-injection-free query results across SQLite, PostgreSQL, and active `WriteSession` overlays across local and deduplicated shared tables.\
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
- **THEN** every `RawFilter` predicate SHALL emit parameterized `CAST(...raw_data AS JSONB)` / `jsonb_extract_path` / `jsonb_extract_path_text` expressions across local and shared/reference branches with bind parameters and zero user-value string interpolation
- **AND** existing `arodonata_objects` and `arodonata_services` table DDL SHALL remain unchanged (deduplication uses additive tables in `ARODONATA_TABLE_NAMES`)

### Requirement: Case-Insensitive Exact Query Filtering and Streaming Chunked Object Hydration

**ID**: REQ-CACHE-036\
**Intent**: Support case-insensitive exact `names`/`uids` lookup across SQLite and PostgreSQL without adding functional indexes and eliminate simultaneous ORM-plus-Pydantic RAM doubling on large `get_objects()` and `get_services()` reads.\
**Non-goals**: Changing default case-sensitive `ObjectQuery`/`ServiceQuery` matching when `case_insensitive=False` (`REQ-CACHE-033`) or adding functional database indexes.

`ObjectQuery` and `ServiceQuery` SHALL accept `case_insensitive: bool = False` (rejecting non-`bool` with `ValidationError`) compiling `LOWER(...) IN (...)` for PostgreSQL/ASCII SQLite tokens and `arodonata_lower(...) IN (...)` for non-ASCII SQLite tokens. Both `ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` MUST stream `1000`-row chunks, expunging each record, applying post-filter pagination inline, and closing via `shielded_best_effort`.

#### Scenario: SCN-CACHE-036-1 — Case-insensitive ObjectQuery and ServiceQuery match mixed-case names and UIDs across SQLite execution and PostgreSQL SQL compilation

- **GIVEN** cached objects and services with mixed-case ASCII and Unicode `name` and `uid` values and callers passing `case_insensitive=True` or invalid non-`bool` values
- **WHEN** `ObjectQuery` / `ServiceQuery` validates, compiles for PostgreSQL, and executes on SQLite
- **THEN** SQLite SHALL keep SQL `IN` filtering via `lower(...) IN (...)` (ASCII) and `arodonata_lower(...) IN (...)` (non-ASCII, including already-open external `StaticPool` engines) without hydrating unrelated rows in Python, and PostgreSQL SHALL emit parameterized `lower(...) IN (...)` clauses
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

### Requirement: Cross-CMA Shared Object and Service Deduplication Storage

**ID**: REQ-CACHE-037\
**Intent**: Eliminate N-domain payload and index duplication of inherited `Global` and built-in `Check Point Data` / `IPS Data` objects and services while preserving 100% transparent domain-scoped read models.\
**Non-goals**: Changing public `CPObject`/`CPService` schemas, altering `exclude_global` semantics, or modifying Check Point live API queries (`REQ-CACHE-005`, `REQ-CACHE-007`).

`ObjectCachePort` and `ServiceCachePort` SHALL deduplicate `Global` (`global domain`) and built-in (`data domain`) objects and services into canonical shared rows plus per-domain reference rows across `"Global"` and CMAs. Reads SHALL project `domain_name`, `id`, `object_id`/`service_id`, and `original_domain` identically to flat storage while preserving `exclude_global`, single-UID lookups, `has_cached_objects`, and `list_distinct_object_domains`.

#### Scenario: SCN-CACHE-037-1 — Shared Global and data domain objects and services deduplicate to one canonical row across CMAs and Global

- **GIVEN** objects and services from `"Global"` (`domain.domain-type == "global domain"`) and built-in `data domain` catalogs (`"Check Point Data"`, `"IPS Data"`) persisted across `"Global"` and multiple CMAs
- **WHEN** `replace_domain_objects`, `replace_domain_services`, `upsert_objects`, or `upsert_services` persists those entities
- **THEN** only one canonical payload row per `(mgmt_name, uid)` SHALL exist in the shared object/service tables alongside one lightweight reference row per visible `(mgmt_name, domain_name, uid)`
- **AND** querying each CMA or `"Global"` SHALL return hydrated `CPObject` / `CPService` models with `domain_name`, `id = "{mgmt_name}:{domain_name}:{uid}"`, `object_id`/`service_id = "{mgmt_name}:{domain_name}:{name}"`, and `original_domain` preserved
- **AND** `exclude_global=True` with `domain_name=None` SHALL omit only `"Global"` rows while explicit `domain_name="<cma>"` SHALL continue returning both local and inherited CMA rows

#### Scenario: SCN-CACHE-037-2 — Deduplicated queries match pure-Python reference oracle across mixed local and shared datasets

- **GIVEN** mixed local CMA, `"Global"`, `"Check Point Data"`, and `"IPS Data"` `CPObject` and `CPService` datasets persisted across multiple domains and management servers
- **WHEN** generated `ObjectQuery` and `ServiceQuery` requests execute with `raw_filters`, `name_pattern`, `case_insensitive`, `tags`, `exclude_global`, `order_by`, `offset`, `limit`, and active `WriteSession` overlays
- **THEN** SQLite execution results SHALL match the independent pure-Python reference oracle 1-to-1

#### Scenario: SCN-CACHE-037-3 — Single-UID lookups, cache presence checks, and distinct domain listings remain consistent across local and shared tables

- **GIVEN** domains holding only local objects, only shared references, or a mixture of both
- **WHEN** callers invoke `get_object_by_uid`, `get_service_by_uid`, `has_cached_objects`, or `list_distinct_object_domains`
- **THEN** single-UID lookups SHALL resolve both local and shared entities with exact domain projection
- **AND** `has_cached_objects` and `list_distinct_object_domains` SHALL reflect domains present in either local or reference tables accurately

### Requirement: Shared-Cache Authority, Mutual Exclusion, Orphan GC, and In-Place Legacy Migration

**ID**: REQ-CACHE-038\
**Intent**: Keep canonical shared payloads authoritative, prevent CMA syncs from polluting `"Global"` state or leaking orphaned rows, and upgrade existing legacy databases without data loss.\
**Non-goals**: Resetting `arodonata_domain_sync_state` or forcing cold re-syncs during schema upgrades (`REQ-CACHE-001`).

Authoritative `"Global"` syncs SHALL take precedence over CMA-inferred shared rows, and CMA syncs with `include_global=False` SHALL NOT pollute `"Global"` presence or offline `"Global"` queries. All write paths MUST maintain atomic local-vs-reference mutual exclusion and delete orphaned shared rows, and schema initialization SHALL migrate legacy duplicated rows in `5000`-row batches without dropping tables or resetting `arodonata_domain_sync_state`.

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

- **GIVEN** a pre-existing legacy SQLite cache database containing duplicated `"Global"`, `"Check Point Data"`/`"IPS Data"` (`data domain`), and CMA inherited rows in `arodonata_objects` / `arodonata_services` alongside populated `arodonata_domain_sync_state`
- **WHEN** `DatabaseManager.initialize()` runs on the legacy database
- **THEN** all legacy shared rows matching the shared routing predicate SHALL be migrated in two-pass keyset-paginated `5000`-row batches (`id > :last_id`) into the shared and reference tables (preserving `"Global"` rows as `global_authoritative` ahead of deterministic `(updated_at, id)` `cma_inferred` CMA rows) and removed from the base tables
- **AND** existing `arodonata_domain_sync_state` entries SHALL remain intact and subsequent cache queries SHALL return identical hydrated objects and services without re-syncing
