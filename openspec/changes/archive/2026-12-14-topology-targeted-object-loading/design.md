# Design

## Context

See [proposal.md](proposal.md) for the production OOM incident on 24-domain MDSM `US-AZE-FWMDS-01` (`FPCR v2 2.12.0` / `arodonata 2.9.1`). Current baseline LOC of affected modules:

- `src/arodonata/core/services/topology/objects.py` (`977` LOC)
- `src/arodonata/core/services/topology/extractor.py` (`958` LOC)
- `src/arodonata/core/services/topology/refresh.py` (`777` LOC)
- `src/arodonata/core/services/topology/policy_rules.py` (`712` LOC)
- `src/arodonata/adapters/storage/cache/inventory.py` (`710` LOC)
- `src/arodonata/core/services/topology/reconciler.py` (`690` LOC – hard `<= 700` LOC gate in `tests/unit/test_topology_reconcile_perf.py`)
- `src/arodonata/core/services/topology/diagnostics.py` (`644` LOC)
- `src/arodonata/core/services/topology/policy_matcher.py` (`589` LOC)
- `src/arodonata/adapters/storage/cache/query_compiler.py` (`269` LOC)

Architectural constraints (`openspec/contracts/TopologyService.yaml`, `openspec/contracts/InventoryCacheMixin.yaml`, `ADR-004`, `ADR-009`): `arodonata.core.services.topology` MUST NOT import `sqlalchemy`, `sqlmodel`, `aiohttp`, or `arodonata.adapters`; SQL dialect compilation lives strictly inside `query_compiler.py`; `reconciler.py` and `_interval_index.py` MUST stay `<= 700` LOC; and `arodonata_schema_version` / table DDL MUST remain untouched in Wave 4A.

## Goals / Non-Goals

**Goals:**

- Eliminate every production call to `_load_domain_scoped_objects()` across all 5 `topology/` entry points (`_sync_domain_topology`, `_stream_targeted_gateway_refresh`, `_DomainRulebaseContext.get_domain_index`, `get_topology_diagnostics`, `_load_fallback_topology_entries`).
- Bound hydrated objects and peak RAM strictly to `O(referenced + transitive members)` (`< 25 MB` on `20,000+` host caches), and execute zero `arodonata_objects` DB reads when `force_object_refresh=True`.
- Reorder `_fetch_single_topology_object_raw()` so exact O(1) typed singular commands precede universal `show-objects` (`details_level="standard"`, `stop_when` early stop, `5`-page cap, followed by one `show-object(uid=..., details-level="full")`).
- Stream and chunk `InventoryCacheMixin.get_objects()` in `1000`-row partitions without holding ORM + Pydantic lists simultaneously or breaking SQLAlchemy `identity_map` / `aiosqlite` / `asyncpg`.
- Enforce deterministic post-incident barriers (spy tests on all 5 sites, `20,000+` host `tracemalloc` test, case-insensitive/`WriteSession`/`> 500`-chunk SQLite tests, `ADR-012`, `EA-021`).

**Non-Goals:**

- Database schema migration or cross-CMA `Global` deduplication in `arodonata_objects` (explicitly deferred to Wave 4B after live MDSM probing of `Global` UIDs).
- Changing default case-sensitive matching when `ObjectQuery.case_insensitive=False`.
- Removing `_load_domain_scoped_objects` from `objects.py` or `TopologyService` (retained for backward-compatible direct test imports with zero production callers).

## Decisions

### 1. Targeted DB+Overlay BFS Loader (`_object_loader.py`)

Create a cohesive core module `src/arodonata/core/services/topology/_object_loader.py` (`~240` LOC, keeping `objects.py` `< 1,000` LOC and respecting `TopologyService.yaml` forbidden imports) exposing `_TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE = 500`, `_TOPOLOGY_HYDRATED_WARNING_THRESHOLD = 5000`, and `_load_targeted_objects_from_cache(...)`:

- **Token classification & composite IDs**: Extract clean `(uids, names)` tokens from `(ref_uid, ref_name)` pairs (including non-UUID fixture UIDs when `ref_name` is omitted). When a token starts (case-insensitively) with `f"{mgmt_name}:{domain_name}:"` or `f"{mgmt_name}:Global:"`, query **both** the raw token and the prefix-stripped tail so literal object names containing `:` stay unambiguous.
- **`WriteSession` overlay integration (`apply_overlay=True`)**: Read `ws_local = get_write_session(mgmt_name=mgmt_name, domain_name=domain_name)` and `ws_global = get_write_session(mgmt_name=mgmt_name, domain_name="Global")` (when `domain_name != "Global"`). Index active overlay upserts by `.lower()` (`uid`, `name`, `object_id`, `id`) first, and discard DB rows whose `uid` is in `overlay.upserted_objects` or matches `overlay._is_object_deleted(db_obj)` **before** name matching so overlay renames (`OldName` -> `NewName`) shadow stale DB `OldName`. Enforce strict precedence (`ws_local` > local DB > `ws_global` > Global DB) and continue BFS expansion across mixed overlay + DB group chains.
- **Chunked ASCII/non-ASCII SQLite-safe queries**: Partition ASCII tokens separately from non-ASCII tokens (`t.isascii()`) and slice each bucket into `<= 500`-item chunks (`<= 503` bind parameters, strictly under SQLite's `999` limit) using `ObjectQuery(..., case_insensitive=True)` so one non-ASCII token never alters ASCII SQL `IN` predicates.
- **Cycle-safe transitive BFS & closure telemetry**: Maintain expanded `(domain_name, uid)` and queried lowercase token sets so cycles or missing objects never loop or re-query. Expand `obj.members` and `group-with-exclusion` `include`/`except` (`_extract_clause_refs`) across waves until no unseen child references remain, recording `span_attrs(topology_hydrated_objects_count=...)` and emitting `logger.warning` if the closure exceeds `5000` objects.
- **Alternative rejected**: Querying `CPObjectRecord` via SQLAlchemy directly in `topology/` violates `TopologyService.yaml` hexagonal boundaries; adding `case_insensitive: bool = False` to `ObjectQuery` preserves `ADR-004` dialect isolation.

### 2. Reversing `_prepare_domain_gateways()` and Wiring All 5 `topology/` Sites

- **Sites 1 & 2 (`extractor.py:_sync_domain_topology`, `refresh.py:_stream_targeted_gateway_refresh`) and Site 5 (`policy_matcher.py:_load_fallback_topology_entries`)**: Remove `_load_domain_scoped_objects()` calls and pass `objects=None` into `_extract_domain_topology_entries(..., objects: Sequence[CPObject] | None = None)`.
- Inside `_extract_domain_topology_entries()`:
  1. **Fail-closed contradiction guard**: If `objects is None and force_object_refresh and not allow_live_detail`, raise `ValidationError` immediately instead of silently degrading into cache reads or skipping required API refresh.
  2. Call `_prepare_domain_gateways(...)` **first** (before any `arodonata_objects` read) to run on-demand gateway detail fallback (`_fetch_asset_detail_on_demand`), normalize interfaces, and partition gateway object references into:
     - `direct_seed_refs`: non-external `"specific"` interfaces without `specific_inline_cidr` (or all `"specific"` interfaces when `force_object_refresh=True`) plus all `(vpn_uid, vpn_name)` refs.
     - `inline_candidate_refs`: non-external `"specific"` interfaces that carry `specific_inline_cidr` when `not force_object_refresh`.
  3. If `objects is not None` (explicit caller-supplied list in unit tests): preserve `list(objects)` as before.
  4. Else if `force_object_refresh`: set `base_objects = []` (**zero `cache.get_objects()` calls**!) and resolve `direct_seed_refs` strictly via live API BFS (`_resolve_topology_objects_on_demand(..., force_refresh=True)`).
  5. Else (`not force_object_refresh`): if `direct_seed_refs or inline_candidate_refs` is non-empty, load **only** those references and their transitive members via `_load_targeted_objects_from_cache(..., apply_overlay=apply_overlay)`. If both lists are empty, perform **zero** `cache.get_objects()` calls.
  6. Evaluate `trusted_object_domains` for `inline_candidate_refs` strictly on the tiny `(pre_by_uid, pre_by_name)` index built from `base_objects`; any `specific` ref whose cached entry lives outside `trusted_object_domains` is appended to `seed_object_refs` for live API refresh.
  7. In `_run_object_resolution_waves()` (`objects.py`), when `not force_refresh` and an API-fetched group yields `child_refs` absent from `(obj_by_uid, obj_by_name)`, run a targeted `_load_targeted_objects_from_cache()` lookup for those missing `child_refs` before calling the API if `trusted_object_domains` allows cached objects, preserving warm-member reuse without full scans.
- **Site 3 (`policy_rules.py:_DomainRulebaseContext.get_domain_index`)**:
  - Add `_extract_rulebase_object_terms(snap, domain_assets)` to gather only non-empty terms from enabled, non-negated, non-placeholder `access_rules` (`source`, `destination`, plus non-generic `install_on` tokens not matching `assets_by_uid`) and enabled `nat_rules` (`original_*`, `translated_*`, plus non-generic `install_on`), discarding `ANY_RULE_TOKENS`, `ORIGINAL_NAT_TOKENS`, `POLICY_TARGETS_TOKENS`, and inline IP/CIDR/range literals (`classify_search_term(t).kind in ("ipv4", "ipv6", "cidr", "range")`).
  - Maintain per-domain incremental state in `_DomainRulebaseContext` (cleared in `activate_domain()`): `_indexed_objs_by_dom[dom_key]` (mutated via `_index_objects_into`), `_resolved_seed_keys_by_dom[dom_key]`, and `_snap_loaded_by_dom`.
  - When `seed_terms` is passed (e.g., from `_evaluate_gateway_candidate()`): resolve only the delta of `seed_terms` not yet in `_resolved_seed_keys_by_dom[dom_key]` via `_load_targeted_objects_from_cache` (plus `_resolve_topology_objects_on_demand` when `self._api is not None and self._cache_mode != "cache"`). When `dom_snapshot` (or no `seed_terms`) is requested: ensure snapshot rulebase terms are extracted and hydrated once via `_load_targeted_objects_from_cache`. If the resulting delta is empty, perform **zero** `cache.get_objects()` calls.
- **Site 4 (`diagnostics.py:get_topology_diagnostics`)**:
  - Pre-normalize interfaces across `policy_gateways` grouped by `(mgmt_name, domain_name)`, collect `(nif.specific_network_uid, nif.specific_network_ref)` for every non-external `"specific"` interface in the domain, and call `_load_targeted_objects_from_cache(..., apply_overlay=True)` once per domain only if at least one `"specific"` ref exists (zero API calls, zero unfiltered DB calls).

### 3. Safe O(1)-First Fallback in `_fetch_single_topology_object_raw()` (`objects.py`)

- Keep UID lookup via `show-object(uid=uid_target, details-level="full")` first, propagating fatal errors (`ServerIdentityError`, `AuthenticationError`, `TransportError`, `SessionError`).
- For `name_target`:
  1. First try exact O(1) typed commands: `("show-group", "show-network", "show-address-range", "show-host", "show-group-with-exclusion")` with `{"name": name_target, "details-level": "full"}` (`EA-034`), enriching group members via `_enrich_group_raw_if_needed`. Cascade to the next typed command **strictly** on HTTP 404 or not-found / command-not-recognized error codes (`generic_err_object_not_found`, `err_object_not_found`, `generic_err_command_not_recognized`, `generic_err_command_not_found`, `generic_err_wrong_object_type`); propagate fatal errors and abort on non-not-found HTTP/server errors (401/403/5xx) with a structured warning.
  2. Only if all five typed singular lookups return not-found/command-not-recognized, fall back to `api.api_query(mgmt_name, "show-objects", domain=search_dom, details_level="standard", payload={"filter": name_target}, stop_when=...)` with a hard `_TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES = 5` page cap (`stop_when` stops on exact match or once `pages_seen >= 5`).
  3. Distinguish `paging_limit_exceeded` (`q_res.code == "paging_limit_exceeded"` or exhausting `5` pages without matching while `q_res.total > len(q_res.objects)`) from plain 404: emit `logger.warning` with `code="paging_limit_exceeded"`, `name_target`, `domain=search_dom`, and `max_pages=5`, and do **not** negatively cache the miss.
  4. On match, fetch **only** the single matched UID via `show-object(uid=matched_uid, details-level="full")` (falling back to `_enrich_group_raw_if_needed(..., matched_item)` only if `show-object` fails with a non-fatal error).
- **Test impact**: `tests/unit/test_topology_service.py:3642` (`test_smart_refresh_topology_revalidates_cached_group_after_publish_and_uses_show_objects_first`) specifically asserts the old `show-objects`-first behavior and will be updated in `/opsx:apply` to assert singular-first + bounded `show-objects` fallback.

### 4. Case-Insensitive `ObjectQuery`/`ServiceQuery`, SQLite `arodonata_lower` UDF & Streaming `InventoryCacheMixin.get_objects()`

- **`src/arodonata/core/models/query.py`**: Add `case_insensitive: bool = False` to `CacheQueryBase` (rejecting non-`bool` with `ValidationError`); update `_matches_base_query()` to compare `.lower()` sets when `query.case_insensitive` is `True`.
- **`src/arodonata/adapters/storage/database.py`**: In `_attach_sqlite_busy_timeout()` `connect` listener, register deterministic SQLite UDF `arodonata_lower` (`val.lower() if isinstance(val, str) else val`) on every SQLite connection without modifying table schemas or `arodonata_schema_version`.
- **`src/arodonata/adapters/storage/cache/query_compiler.py`**: When `query.case_insensitive` is `True`:
  - Compile `names` / `uids` via `func.lower(col).in_([x.lower() for x in values])` on PostgreSQL or when all tokens are ASCII (`all(x.isascii() for x in values)`).
  - Compile via `func.arodonata_lower(col).in_([x.lower() for x in values])` on SQLite when any token is non-ASCII, keeping `needs_post_filter = False` so SQLite never falls back to scanning `100k+` rows.
  - **PostgreSQL collation note**: PostgreSQL `lower()` folds full Unicode under UTF-8 locales (`C.UTF-8` / `en_US.UTF-8`), whereas legacy `C`/`POSIX` collations fold ASCII only; `_object_loader.py` partitions non-ASCII tokens into separate chunks from ASCII tokens.
- **`src/arodonata/adapters/storage/cache/inventory.py` (`get_objects`)**:
  - Replace `(await session.execute(compiled.stmt)).scalars().all()` with:

    ```python
    stream = await session.stream_scalars(
        compiled.stmt,
        execution_options={"yield_per": _GET_OBJECTS_STREAM_CHUNK_SIZE},
    )
    ```

    where `_GET_OBJECTS_STREAM_CHUNK_SIZE = 1000`.
  - Iterate `async for chunk in stream.partitions(_GET_OBJECTS_STREAM_CHUNK_SIZE):`, converting each `rec` with `_record_to_cp_object(rec)` and immediately calling `session.expunge(rec)`.
  - **Critical SQLAlchemy 2.1.5 invariant**: Do **NOT** call `session.expunge_all()` inside `stream.partitions(...)` – verified directly against SQLAlchemy 2.1.5 (`sqlalchemy/orm/loading.py:1131`) that `expunge_all()` kills the active `identity_map` captured by the chunk loader and raises `InvalidRequestError` on the next partition, whereas per-record `session.expunge(rec)` safely keeps `len(session.identity_map) == 0` across both `aiosqlite` and `asyncpg` (`supports_server_side_cursors=True` and `AsyncSession` autobegin handle server-side cursors cleanly on both).
  - When `compiled.needs_post_filter` is `True`, evaluate `matches_object_query(obj, resolved)` and track `matched_seen` vs `resolved.offset` and `resolved.limit` inline inside the partition loop, breaking early once `len(items) >= resolved.limit`, and closing `stream.close()` inside `finally:` wrapped in `shielded_best_effort(...)` (`arodonata.core.context`).

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-021 | Local CMA sessions expose assigned Global objects read-only across both `objects-dictionary` and bulk listings (`show-hosts`, `show-networks`, etc.), while CMA writes to Global objects fail with `generic_err_object_read_only`. | unverified | Production MDSM `US-AZE-FWMDS-01` observation; Wave 4B live MDSM probe scheduled |
| EA-034 | Typed singular commands (`show-group`, `show-network`, `show-address-range`, `show-host`, `show-group-with-exclusion`) return HTTP 404 / `generic_err_object_not_found` (or `generic_err_command_not_recognized`) on type mismatch or absence, and CMA sessions resolve assigned Global objects by name. | unverified | Offline `FileReplayApiMock` + bundled API v1.9..v2.2 ref; Wave 4B live MDSM probe scheduled |
| EA-013 | Older or RBAC-restricted Management API versions may lack universal `show-objects` (`generic_err_command_not_recognized`), requiring typed `show-*` queries. | unverified | Bundled schema `v1.9..v2.2` |
| EA-015 | Access rules use `Any` sentinel and NAT rules additionally use `Original` sentinel. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_015_sentinel_any_and_original_uuids` |
| EA-016 | Gateway interface details and VSX bindings may require `show-generic-objects` / `show-simple-*` fallback. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_016_show_generic_objects_gateways_and_vsx` |
| EA-017 | Check Point `filter` performs substring text matching rather than exact or prefix matching. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_017_show_networks_substring_filter` |

## Red-Zone Threat Model

- **Assets:** Shared SQLite/PostgreSQL `arodonata_objects` integrity, worker process RSS budget (OOM DoS resistance), `WriteSession` uncommitted isolation boundaries, and Management API session credentials/SIDs.
- **Trust Boundaries:** Caller / Check Point API object identifiers -> `ObjectQuery` validation -> `query_compiler.py` SQL bind-parameter compilation -> `aiosqlite`/`asyncpg` execution; `WriteSession` contextvars overlay -> shared `arodonata_objects` persistence boundary.
- **Top 2 Abuse Cases:**
  1. *SQL injection or bind-parameter DoS via hostile object names or deep group fan-out*: Mitigated by strict SQLAlchemy bind parameters (`func.lower(col).in_(...)` with zero string interpolation), strict `bool` validation on `case_insensitive`, hard `<= 500` chunking per SQL query (under SQLite's `999` limit), and `show-objects` `5`-page cap with `details_level="standard"`.
  2. *Uncommitted `WriteSession` state leaking into shared topology tables or stale `Global` objects shadowing local CMA objects*: Mitigated by `apply_overlay=False` on shared `refresh_topology` paths, `apply_overlay=True` read-your-own-writes isolation on read/diagnostics/matching paths, and strict local-over-Global precedence (`ws_local` > local DB > `ws_global` > Global DB).

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Empty/blank seed refs execute 0 DB/API calls; non-`bool` `case_insensitive` raises `ValidationError`; `ServerIdentityError` propagates immediately across every typed `show-*` and `show-objects` call; `CancelledError` mid-stream closes cursors via `finally: await stream.close()`. |
| Trust / Secret / Auth Boundary | All SQL predicates use strict parameterized binds (`query_compiler.py`); SIDs never enter `ObjectQuery` or diagnostic/log strings; `apply_overlay=False` prevents uncommitted `WriteSession` mutations from leaking into shared `arodonata_gateway_topology` / `arodonata_objects`. |
| Concurrency / Cleanup / Idempotency | Fresh per-call `AsyncSession` with per-record `session.expunge(rec)` and `finally: await stream.close()` prevents identity-map bloat and cursor leaks under `domain_sync_concurrency`; visited-set BFS guards guarantee cycle termination; `global_lock` serializes shared `Global` cache merges. |
| Real Seam Verification | Real `SqlCacheAdapter` + `DatabaseManager` on SQLite (`> 500` chunking, `20,000+` host `tracemalloc` scale test), PostgreSQL SQL compilation inspection (`postgresql.dialect()`), and `FileReplayApiMock` (`ContractCheckingApiPort`-compatible) for singular-first / bounded `show-objects` lookup. |
| ADR Trigger | `ADR-012` (`docs/adr/ADR-012-topology-targeted-bfs-object-loading.md`, `Status: Accepted`) – alters topology cache-access isolation boundary, defers DB schema migration/Global deduplication to Wave 4B, and records the SQLAlchemy `expunge(rec)` streaming decision. |

## Risks / Trade-offs

- **[Risk] PostgreSQL `LOWER(col) IN (...)` without a functional index** → `PostgreSQL` executes a sequential or bitmap scan in C inside DB memory and returns only the `~20` matching rows over the wire, keeping Arodonata Python RSS `< 5 MB` vs. `> 4.05 GiB`; Wave 4B `Global` deduplication will also shrink per-CMA table size by `~20x`.
- **[Risk] Rare object type with `> 5` pages of substring matches in `show-objects`** → Exact typed commands (`show-group`, `show-network`, `show-address-range`, `show-host`, `show-group-with-exclusion`) resolve standard gateway/policy object types in O(1) before `show-objects` is ever reached; capping `show-objects` at `5` pages prevents multi-hundred-page API stalls while `stop_when` exits immediately on exact match.
- **[Risk] `asyncpg` server-side cursor transaction lifecycle in `stream_scalars()`** → `AsyncSession.stream_scalars()` operates inside `async with self._db.session() as session:` with `finally: await stream.close()`, guaranteeing cursor closure on normal completion, early `limit` break, exceptions, and `CancelledError`.
