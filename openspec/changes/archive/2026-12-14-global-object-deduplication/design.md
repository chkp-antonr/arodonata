# Design

## Context

See [proposal.md](proposal.md) for motivation and scope. An empirical read-only probe on live MDSM `192.168.5.140` (`Global`, assigned CMA `Domain4`, and unassigned CMA `General`) verified:

- Inherited `global domain` (`"Global"`) objects in `Domain4` (`show-hosts`, `show-groups`) share 100% identical `uid` and 100% identical full JSON payloads with `"Global"` (zero shadow-UIDs, zero CMA-specific field differences).
- Built-in `data domain` objects (`"Check Point Data"` and `"IPS Data"` – `1` network, `218` TCP services, `54` service groups) share 100% identical `uid` and full JSON payloads across `"Global"`, assigned CMAs (`Domain4`), and unassigned CMAs (`General`).
- In `Domain4`, `raw_data` JSON accounts for `72.7%` of `arodonata_objects` row bytes (`~915 B/row`) and `77.5%` of `arodonata_services` row bytes (`~1,316 B/row`).

Currently `arodonata_objects` and `arodonata_services` (`src/arodonata/adapters/storage/tables.py`) store full copies of every shared entity inside every CMA domain, `InventoryCacheMixin.get_services()` still calls `.scalars().all()` instead of chunked streaming (`INV-CACHE-004`), and `DatabaseManager` manages `18` tables in `ARODONATA_TABLE_NAMES`.

## Goals / Non-Goals

**Goals:**

- Deduplicate both `global domain` (`"Global"`) and `data domain` (`"Check Point Data"`, `"IPS Data"`) payloads across `"Global"` and all CMAs in four additive SQLModel tables (`ARODONATA_TABLE_NAMES` `18` → `22`) without changing `arodonata_objects` or `arodonata_services` DDL.
- Preserve 100% backward compatibility of hydrated `CPObject` / `CPService` models, `exclude_global` semantics, `WriteSession` overlays (`INV-CACHE-003`), and all downstream services (`ObjectService`, `ServiceCacheService`, `CPCRUDService`, `CachedRulebaseSource`, `SearchService`, `TopologyService`).
- Enforce `global_authoritative` vs `cma_inferred` authority, local/ref mutual exclusion, PostgreSQL advisory-lock-safe orphan GC, `1,000`-row chunked streaming on `get_services()` (`INV-CACHE-004`), and zero-loss `LIMIT 5000` batched legacy DB migration.

**Non-Goals:**

- Changing `CPObject` / `CPService` public Pydantic fields, `ArodonataClient` signatures, or `exclude_global` query semantics.
- Adding functional `LOWER(name)` DB indexes (`REQ-CACHE-036`) or deduplicating `arodonata_assets` / `arodonata_rulebase_*`.
- Modifying `TopologyService`, `RulebaseService`, `CPCRUDService`, or `SearchService` business logic beyond verifying parity against the deduplicated storage adapter.

## Decisions

### D1 – Variant C: Four Additive Deduplication Tables (`tables.py`)

Add four SQLModel tables to `ARODONATA_TABLE_NAMES` (`18` → `22`) while keeping `CPObjectRecord` (`arodonata_objects`) and `CPServiceRecord` (`arodonata_services`) DDL completely untouched:

1. `SharedObjectRecord` (`arodonata_shared_objects`):
   - `id: str` PK (`f"{mgmt_name}:{uid}"`)
   - All `CPObjectRecord` scalar, JSON, and indexed columns (`uid`, `name`, `type`, `mgmt_name`, `original_domain`, `ipv4_address`, `ipv6_address`, `subnet4`, `mask_length4`, `subnet_mask`, `ipv4_address_first`, `ipv4_address_last`, `subnet6`, `mask_length6`, `ipv6_address_first`, `ipv6_address_last`, `fqdn`, `is_sub_domain`, `members`, `comments`, `color`, `tags`, `nat_settings`, `raw_data`, `updated_at` with `DateTime(timezone=False)`), omitting per-domain `domain_name` / `object_id`, plus `source_authority: str` (`"global_authoritative"` | `"cma_inferred"`, indexed).
   - Composite index `ix_arodonata_shared_objects_mgmt_type_name` on `(mgmt_name, type, name)`.
2. `ObjectRefRecord` (`arodonata_object_refs`):
   - `id: str` PK (`f"{mgmt_name}:{domain_name}:{uid}"`)
   - Columns: `mgmt_name`, `domain_name`, `uid`, `type`, `original_domain`, `updated_at: datetime` (`DateTime(timezone=False)`).
   - Composite indexes: `ix_arodonata_object_refs_mgmt_dom_type` on `(mgmt_name, domain_name, type)` and `ix_arodonata_object_refs_mgmt_uid` on `(mgmt_name, uid)`.
3. `SharedServiceRecord` (`arodonata_shared_services`) & `ServiceRefRecord` (`arodonata_service_refs`):
   - Exact mirror of the object tables carrying `CPServiceRecord` columns (`port`, `protocol`, `icmp_type`, `icmp_code`, `members`, `session_timeout`, `match_for_any`, `comments`, `color`, `tags`, `raw_data`, `updated_at`, `source_authority`) and composite indexes `ix_arodonata_shared_services_mgmt_type_name`, `ix_arodonata_service_refs_mgmt_dom_type`, and `ix_arodonata_service_refs_mgmt_uid`.

**Alternative rejected:** Storing canonical rows in `arodonata_objects` under `domain_name="Global"` (Variant A) or sentinel `domain_name="__shared__"` pollutes `has_cached_objects(mgmt, "Global")`, breaks `SearchService.query_objects(aggregate="describe")` warm-up detection, and mixes `data domain` objects into `"Global"`. Truncated stub rows inside `arodonata_objects` (Variant B) leaves `1.67M` rows and 12+ B-tree indexes bloated across all CMAs.

### D2 – Deterministic Shared Routing Predicate (`mappers.py`)

An entity (`CPObject` or `CPService`, or a row mapping during migration) routes to `(arodonata_shared_*, arodonata_*_refs)` iff any of the following holds:

1. `domain_name == "Global"`, OR
2. `(original_domain or "").strip() != ""` and `(original_domain or "").strip() != domain_name`, OR
3. `isinstance(raw_data.get("domain"), Mapping)` and `str(raw_data["domain"].get("domain-type") or "").strip().lower() in {"global domain", "data domain"}`.

All other entities (local CMA objects and Standalone SMS objects where `domain_name == original_domain != "Global"`) stay in `arodonata_objects` / `arodonata_services`. Syncing `"Global"` itself routes into `arodonata_shared_*` + `arodonata_*_refs(domain_name="Global")`, guaranteeing `1x` storage even between `"Global"` and CMAs. Persistent syncs always fetch `details-level="full"`; read-only CMA views assume identical object definitions at `"full"` granularity (session-specific flags such as `read-only` or `meta-info` lock state are not expected to diverge across read-only synced snapshots, as verified by `EA-021`).

### D3 – Authority-Preserving Auto-Seed, Mutual Exclusion, & Concurrency-Safe Orphan GC (`_base.py`, `inventory.py`)

- **Authority precedence & multi-domain PK deduplication**:
  - Entities with `domain_name == "Global"` write `source_authority = "global_authoritative"` unconditionally via `ON CONFLICT (id) DO UPDATE`.
  - Entities from CMAs (`domain_name != "Global"`) write refs strictly for `domain_name = <cma>` (always `ON CONFLICT (id) DO UPDATE SET type=..., original_domain=..., updated_at=...`, never `DO NOTHING` and never creating `domain_name = "Global"` refs) and upsert `arodonata_shared_*` with `source_authority = "cma_inferred"` using conditional conflict resolution:
    - PostgreSQL & SQLite: `ON CONFLICT (id) DO UPDATE SET ... WHERE arodonata_shared_*.source_authority != 'global_authoritative'`.
  - Before batching shared writes, deduplicate incoming shared rows by PK `f"{mgmt_name}:{uid}"` preferring `global_authoritative > cma_inferred` (then max `updated_at`, then last in batch), and execute two separate PK-sorted (`ORDER BY id`) upsert statements (`_BATCH_ROWS = 500`): first unconditional for `global_authoritative`, then conditional (`WHERE source_authority != 'global_authoritative'`) for `cma_inferred`. This guarantees PostgreSQL `ON CONFLICT DO UPDATE` never receives duplicate PKs or mixed authority rules in one statement.
  - Thus `include_global=False` CMA syncs auto-seed missing shared payloads and refresh stale `cma_inferred` copies on reassign, while never clobbering authoritative `"Global"` state and never polluting `has_cached_objects(mgmt, "Global")` or `get_objects(mgmt, "Global", cache_mode="cache")`.
  - **Authority demotion on `"Global"` deletion**: When deleting or replacing `"Global"` references leaves non-Global CMA references for the same `uid` (so the shared row is not GC'd), demote `source_authority` from `"global_authoritative"` to `"cma_inferred"` inside the same locked transaction so subsequent CMA syncs can refresh the row.
- **Mutual exclusion**: Every write path (`replace_domain_*`, `upsert_*`, `apply_*_diff`, `delete_*_by_uids`) executes in one transaction and deletes any opposite-side rows (`local` rows for `shared` PKs and `ref` rows for `local` PKs, chunking all `IN (...)` predicates to `<= 500` items under SQLite's 999-parameter ceiling; `replace_domain_*` deletes `type IN type_list` across BOTH local and ref tables for `(mgmt_name, domain_name)`). Single-version writers are assumed during deployment rollouts.
- **Concurrency safety & Orphan GC**:
  - On PostgreSQL, transactions that write or GC `arodonata_shared_*` / `arodonata_*_refs` acquire a transaction-scoped `pg_advisory_xact_lock(key)` as the **first statement of the transaction** (never held across HTTP I/O). Key derivation: `int.from_bytes(hashlib.blake2b(f"arodonata:shared:{mgmt_name}:{entity_kind}".encode("utf-8"), digest_size=8).digest(), "big", signed=True)`, acquired in deterministic sorted order `(sorted mgmt_name, "objects" before "services")`. This eliminates `READ COMMITTED` insert-vs-GC races and cross-kind lock-order deadlocks.
  - Orphan GC runs after ref deletions (`delete_*_by_uids`, `apply_*_diff`, `upsert_*` transitions) in `<= 500`-UID chunks using `DELETE FROM arodonata_shared_* WHERE mgmt_name = :m AND uid IN (...) AND NOT EXISTS (SELECT 1 FROM arodonata_*_refs r WHERE r.mgmt_name = arodonata_shared_*.mgmt_name AND r.uid = arodonata_shared_*.uid)`. Inside `replace_domain_*`, orphan GC scopes by `(mgmt_name, ref.type)` (`WHERE mgmt_name = :m AND type IN :types AND NOT EXISTS (...)`) instead of materializing giant UID `IN` lists.

### D4 – `UNION ALL` + `JOIN` Query Compilation & Streaming `get_services()` (`query_compiler.py`, `inventory.py`)

- **Two-Branch `UNION ALL` Compilation**:
  - Branch 1 (Local): `SELECT ... FROM arodonata_objects WHERE NOT EXISTS (SELECT 1 FROM arodonata_object_refs r WHERE r.id = arodonata_objects.id)` (and mirrored `arodonata_service_refs` guard on `arodonata_services`) as a PK-indexed rolling-deploy safeguard against duplicate rows if a stale writer briefly touches local tables. Omitted entirely when `query.domain_name == "Global"` or `query.domains == ("Global",)` because `"Global"` rows live exclusively in shared+refs.
  - Branch 2 (Shared): `SELECT ... FROM arodonata_object_refs INNER JOIN arodonata_shared_objects ON ref.mgmt_name = shared.mgmt_name AND ref.uid = shared.uid` (and mirrored service join), projecting `ref.id`, `literal("").label("object_id")` (or `"service_id"` – recomputed cleanly by `_record_to_cp_object` / `_record_to_cp_service`), `ref.uid`, `shared.name`, `ref.type.label("type")`, `ref.mgmt_name`, `ref.domain_name`, `ref.original_domain`, and all payload columns from `shared.*`. Filtering on `types` uses `ref.type` (matched by `ix_arodonata_*_refs_mgmt_dom_type`), matching `replace_domain_*`.
  - Push all SQL predicates (`mgmt_name`, `domain_name`, `domains`, `exclude_global`, `types`, `names`, `uids`, `name_pattern`, `raw_filters`, `port`, `protocol`) into each branch BEFORE `UNION ALL` so B-tree indexes and branch-specific JSON1/JSONB predicates execute before combining rows.
  - Wrap with `union_all(local_stmt, shared_stmt).subquery()` (or single-branch query when local is omitted), select `aliased(CPObjectRecord | CPServiceRecord, combined_subq)`, and apply outer `ORDER BY` + `OFFSET` / `LIMIT` (when `not needs_post_filter`).
  - Keep `exclude_global` semantics unchanged: `exclude_global=True` with `domain_name=None` applies `domain_name != "Global"` on both branches, while explicit `domain_name="Domain4"` returns both local and inherited `Domain4` rows.
- **Single-UID, Presence, Domain Listing & Streaming Services**:
  - `get_object_by_uid(mgmt, dom, uid)` / `get_service_by_uid`: check `select(RefRecord, SharedRecord).join(...).where(RefRecord.id == key)` first (projecting `ref.type` and `ref.domain_name`), falling back to `session.get(LocalRecord, key)` when `dom != "Global"`.
  - `has_cached_objects`: check `SELECT id FROM arodonata_objects ... LIMIT 1` (unless Global-only), falling back to `SELECT id FROM arodonata_object_refs ... LIMIT 1`.
  - `list_distinct_object_domains`: SQL `UNION` over `arodonata_objects.domain_name` and `arodonata_object_refs.domain_name` with `exclude_global` and `limit`.
  - `InventoryCacheMixin.get_services()`: replace `.scalars().all()` with `session.stream_scalars(compiled.stmt, execution_options={"yield_per": 1000})` + `partitions(1000)` + per-record `session.expunge(rec)` + `shielded_best_effort(stream.close())` (`INV-CACHE-004`).

### D5 – Idempotent Two-Pass Keyset `LIMIT 5000` In-Place Legacy Migration (`database.py`)

Inside `DatabaseManager._apply_schema_evolution_sync()` (already serialized under `pg_advisory_xact_lock` on PostgreSQL and `BEGIN IMMEDIATE` on SQLite), after creating missing tables:

1. Short-circuit in O(1) when `SELECT id FROM arodonata_objects LIMIT 1` and `SELECT id FROM arodonata_services LIMIT 1` return `None`.
2. Migrate legacy rows in **two keyset-paginated passes** (`AND id > :last_id ORDER BY id ASC LIMIT 5000`, `O(N)` without repeated unindexed sorts):
   - **Pass 1 (`domain_name = 'Global'`):** Every row matches D2 Rule 1. Deduplicate batch by `f"{mgmt_name}:{uid}"` choosing max `(_ensure_utc(updated_at), id)`, sort by PK `id`, upsert unconditionally (`500`-row chunks) into `arodonata_shared_*` with `source_authority = 'global_authoritative'`, upsert (`500`-row chunks, `DO UPDATE`) into `arodonata_*_refs`, and delete migrated `id`s (`<= 500`-chunked `IN`) from `arodonata_objects` / `arodonata_services`.
   - **Pass 2 (`domain_name != 'Global'`):** Scan keyset `LIMIT 5000` chunks and filter rows through the **exact Python predicate** `is_shared_row_dict(row)` (1-to-1 parity with `is_shared_object` / `is_shared_service` across all 3 D2 rules, including `raw_data.domain.domain-type` and whitespace `original_domain`). Deduplicate matching rows by `f"{mgmt_name}:{uid}"` picking deterministic winner `max((_ensure_utc(updated_at) or datetime.min, id))`, sort by PK `id`, conditionally upsert into `arodonata_shared_*` (`source_authority = 'cma_inferred'`, `WHERE source_authority != 'global_authoritative' AND updated_at <= excluded.updated_at`), upsert into `arodonata_*_refs` (`DO UPDATE`), delete migrated `id`s in `<= 500` chunks, and log batch migration progress.
3. Never modify or clear `arodonata_domain_sync_state`.

### D6 – `EA-021` & `EA-034` Live Probes and Quirks Documentation

Add strictly read-only live probe tests (`@pytest.mark.read_only`) in `tests/integration/b1/test_external_assumptions_probe.py` verifying `EA-021` (`details-level="full"` per-field + UID parity for `Global` and `Check Point Data` / `IPS Data` in CMA vs `"Global"`, plus `never_assigned` CMA visibility, noting the `read-only` / `meta-info` lock assumption) and `EA-034` (`show-group` on existing `host` returning HTTP `404` / `generic_err_object_not_found`, plus CMA `show-host` resolving assigned Global host by name), promote both to `live-verified` in `openspec/external-assumptions.yaml`, and document `data domain` (`Check Point Data`, `IPS Data`) duplication in `docs/troubleshooting/checkpoint-api-quirks.md`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-021 | Local CMA sessions expose assigned Global objects read-only across rulebase objects-dictionary and bulk listings with identical `uid` and `details-level="full"` payload (`domain.domain-type == "global domain"`), while `data domain` (`Check Point Data`, `IPS Data`) appears in all CMAs; local CMA writes fail with `generic_err_object_read_only`. | unverified | Live MDSM `192.168.5.140` probe confirmed 100% UID/JSON parity at `details-level="full"` for `global domain` and `data domain`; automated B1 probe test + registry promotion in Group 5 (`EA-021`). |
| EA-034 | Typed singular Check Point object lookups (`show-group`, `show-host`, etc.) return HTTP `404` / `generic_err_object_not_found` when an object is absent or of another type, and CMA sessions resolve assigned Global objects by name. | unverified | Live MDSM `192.168.5.140` probe confirmed HTTP `404` / `generic_err_object_not_found` on `show-group(host)` and HTTP `200` Global resolution; automated B1 probe test + registry promotion in Group 5 (`EA-034`). |

## Red-Zone Threat Model

- **Assets:** Shared cache integrity (`arodonata_shared_objects`, `arodonata_object_refs`, `arodonata_shared_services`, `arodonata_service_refs`), multi-tenant `mgmt_name` / `domain_name` isolation, `global_authoritative` payload integrity, SQL query engine safety (`RawFilter`, `ObjectQuery`, `ServiceQuery`), and zero-loss in-place upgrade of production FPCR v2 databases.
- **Trust Boundaries:** Caller filter inputs (`RawFilter`, `names`, `uids`, `name_pattern`) → `query_compiler.py` → SQLite/PostgreSQL; CMA vs `"Global"` API responses → `InventoryCacheMixin` write paths → shared tables; concurrent workers → `DatabaseManager` and PostgreSQL advisory locks.
- **Top 2 Abuse Cases:**
  1. **SQL / JSON-Path Injection Across `UNION ALL` + `JOIN` Branches or Legacy Migration:** Crafted `RawFilter` paths/values or object names with SQL quotes/wildcards attempt injection through the new shared/ref query branches or batched migration SQL. *Mitigation:* `RawFilter` strict regex/depth/length allow-list (`INV-CACHE-002`), 100% SQLAlchemy bound parameters in both `UNION ALL` branches and `LIMIT 5000` migration batches, and Hypothesis fuzzing + PostgreSQL SQL compilation assertions (`SCN-CACHE-033-4`).
  2. **Cross-CMA Cache Poisoning, `"Global"` Warm-Up Bypass, or Concurrent GC Dangling-Ref Corruption:** A stale CMA sync (`include_global=False`) overwrites authoritative `"Global"` payloads, tricks `has_cached_objects(mgmt, "Global")` into skipping warm-up, or races under PostgreSQL `READ COMMITTED` with a sibling CMA's orphan GC to delete an active shared payload. *Mitigation:* conditional `WHERE source_authority != 'global_authoritative'` upserts, separate PK-sorted unconditional/conditional upserts, isolated `arodonata_shared_*` tables (never writing `domain_name="Global"` refs from CMA syncs), strict `ref.mgmt_name == shared.mgmt_name` join predicates, and first-statement `blake2b` `pg_advisory_xact_lock` serialization (`objects` before `services`) during shared write/GC commits.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Empty sequences / `limit=0` short-circuit before SQL; unknown/invalid `RawFilter` or `case_insensitive` inputs raise `ValidationError`; `stream.close()` runs in `finally` via `shielded_best_effort` on `CancelledError`; mixed-domain batches split unconditional/conditional PK-sorted upserts; `UNION ALL` local branch guards with `NOT EXISTS` against `refs`; migration failures roll back inside the migration transaction without modifying `arodonata_domain_sync_state`. |
| Trust / Secret / Auth Boundary | Storage layer handles zero credentials or `sid` values; all SQL queries use parameterized SQLAlchemy binds (`INV-CACHE-002`); `mgmt_name` scopes every join, lookup, advisory lock, and GC predicate; `cma_inferred` cannot overwrite `global_authoritative` until `"Global"` refs are removed. |
| Concurrency / Cleanup / Idempotency | Shared upserts deduplicate by PK preferring `global_authoritative > cma_inferred` and sort deterministically by PK `id` (`_BATCH_ROWS=500`); PostgreSQL shared write/GC commits acquire `blake2b` `pg_advisory_xact_lock` first (`objects` before `services`, never across HTTP); all `IN (...)` clauses chunk to `<= 500` items; `DatabaseManager` two-pass keyset (`id > :last_id LIMIT 5000`) migration is `O(N)` and idempotent under `pg_advisory_xact_lock` / `BEGIN IMMEDIATE`. |
| Real Seam Verification | Proven against real SQLite + SQLAlchemy `async` sessions plus PostgreSQL SQL dialect compilation checks (including conditional `ON CONFLICT ... WHERE`) via extended Hypothesis differential oracle (`tests/property/test_cache_query_oracle.py`), pre-populated legacy SQLite upgrade test, `FileReplayApiMock` downstream tests, and live read-only B1 MDSM probes (`EA-021`, `EA-034`). |
| ADR Trigger | `ADR-013` (`docs/adr/ADR-013-shared-object-and-service-deduplication.md`) – adds 4 persistence tables, alters `InventoryCacheMixin` storage contract, and rejects simpler Variant A/B/sentinel designs. |

## Risks / Trade-offs

- **Eventual consistency on `"not up to date"` CMA Global Assignments** → Once `"Global"` is synced (`global_authoritative`), CMAs referencing a `Global` UID observe the `"Global"` revision immediately even before `reassign-global-assignments` runs (and `"Global"` ref deletion demotes `source_authority` back to `"cma_inferred"`). Accepted trade-off documented in `ADR-013` because `24x` payload duplication causes production OOM.
- **Single-version writer requirement during rollout** → Because schema hashes are recorded once per release and older workers lack shared-table awareness, rolling deploys should quiesce old writers before running the new schema, while PK-indexed `NOT EXISTS` on the local `UNION ALL` branch prevents duplicate rows during brief overlap.
- **`UNION ALL` outer sort / SQLite `aliased(Record, subq)` hydration** → Pushing all predicates into both branches keeps `UNION ALL` inputs small; verify during Group 3 that `aliased(CPObjectRecord, union_subq)` preserves SQLAlchemy `JSON` type deserialization (`members`, `tags`, `nat_settings`, `raw_data`) identically across both `aiosqlite` and `asyncpg` dialect compilation.
- **Large legacy database first-upgrade latency** → Two-pass keyset (`id > :last_id LIMIT 5000`) keeps migration strictly `O(N)` without unindexed re-sorts while bounding Python RAM; clean databases skip in `O(1)`.

## Migration Plan

- `DatabaseManager.initialize()` automatically creates the 4 new `arodonata_shared_*` / `arodonata_*_refs` tables and runs the idempotent two-pass keyset `LIMIT 5000` batched migration under the existing migration lock without dropping `arodonata_objects` / `arodonata_services` or clearing `arodonata_domain_sync_state`.
- **Rollback:** Because `arodonata_objects` and `arodonata_services` schemas remain unchanged, rolling back to a prior release requires dropping the 4 additive tables and clearing object/service sync state so the prior release re-populates flat local rows cleanly:

  ```sql
  DELETE FROM arodonata_domain_sync_state WHERE scope IN ('objects', 'services');
  DROP TABLE IF EXISTS arodonata_object_refs;
  DROP TABLE IF EXISTS arodonata_shared_objects;
  DROP TABLE IF EXISTS arodonata_service_refs;
  DROP TABLE IF EXISTS arodonata_shared_services;
  ```
