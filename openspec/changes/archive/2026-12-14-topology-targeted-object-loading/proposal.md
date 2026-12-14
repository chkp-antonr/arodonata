# Proposal

## Why

A live production OOM incident on the 24-domain MDSM `US-AZE-FWMDS-01` (`FPCR v2 2.12.0` / `arodonata 2.9.1`) revealed `1,667,742` rows in `arodonata_objects` because `~54k` `Global` objects are returned and cached inside each of 23 CMA domains (`~105k` rows/domain). A single `stream_refresh_topology(mode="force", collect_routes=False)` with `domain_sync_concurrency=2` ballooned to `> 4.05 GiB RSS` and `520s` CPU for only `81` gateways, `710` interfaces, and `2,226` topology intervals (`< 5 MB` RAM). This urgent Wave 4A change delivers strictly the P0 memory/lookup fixes, deferring `arodonata_objects` schema migration and cross-CMA `Global` deduplication to Wave 4B after live lab verification of `Global` UIDs in CMA.

## What Changes

- **Eliminate unconditional full-domain object loading across all 5 `topology/` call sites (Block A)**: Remove `_load_domain_scoped_objects()` calls from `_sync_domain_topology`, `_stream_targeted_gateway_refresh`, `_DomainRulebaseContext.get_domain_index`, `get_topology_diagnostics`, and `_load_fallback_topology_entries`. Reverse `_prepare_domain_gateways()` to gather `specific` and `vpn` `seed_object_refs` before any DB object read; bypass `arodonata_objects` completely on `force_object_refresh=True` (direct API BFS); on `force_object_refresh=False`, run chunked (`<= 500`) case-insensitive DB + active `WriteSession` overlay BFS (`members`, `group-with-exclusion` `include`/`except`), checking `trusted_object_domains` for `specific_inline_cidr` strictly on the small loaded subset. Update `_DomainRulebaseContext.get_domain_index()` to extract only rulebase-referenced non-`Any`/non-`Original`/non-IP tokens plus `seed_terms` with incremental hydration across repeated calls. Keep `_load_domain_scoped_objects` importable for existing tests with zero production calls in `topology/`.
- **Safe O(1)-first API name lookup order in `_fetch_single_topology_object_raw()` (Block B)**: Query exact typed commands (`show-group`, `show-network`, `show-address-range`, `show-host`, `show-group-with-exclusion`, `details-level="full"`) before falling back to universal `show-objects` as a last resort (`details_level="standard"`, `stop_when` early stop on exact match, hard `5`-page cap, followed by one `show-object(uid=..., details-level="full")`).
- **Case-insensitive `ObjectQuery`/`ServiceQuery` and streaming chunked hydration in `InventoryCacheMixin.get_objects()` (Block C)**: Add `case_insensitive: bool = False` to `ObjectQuery`/`ServiceQuery` (`query_compiler.py`) and replace `.scalars().all()` in `InventoryCacheMixin.get_objects()` with `stream_scalars` + `partitions(1000)` + per-record `session.expunge()` and inline post-filter `offset`/`limit` with early cursor closure.
- **Post-incident barriers, `ADR-012`, and `EA-021` correction (Block D)**: Add deterministic spy tests on all 5 topology entry points (asserting `AssertionError` on any unfiltered `get_objects()` call), a `20,000+` host `tracemalloc` (`< 25 MB`) scale test, case-insensitive/`WriteSession`/`> 500`-chunk SQLite tests, `ADR-012` (`Proposed` -> `Accepted` upon implementation), contract invariants (`INV-TOPO-006`, `INV-CACHE-004`), and corrected `EA-021` / `checkpoint-api-quirks.md` documentation.

## Capabilities

### New Capabilities

<!-- None: Wave 4A strengthens existing topology and cache/query capabilities without adding a new top-level capability. -->

### Modified Capabilities

- `gateway-topology`: Enforce `O(referenced)` targeted BFS object loading across all topology operations (`force` DB bypass, `<= 500` chunked case-insensitive cache + `WriteSession` overlay BFS, incremental rulebase hydration) and singular-first typed API name lookup with bounded `standard` `show-objects` fallback.
- `cache-and-sync`: Add optional `case_insensitive: bool = False` exact `names`/`uids` filtering on `ObjectQuery`/`ServiceQuery` and streaming `1000`-row chunked hydration with per-record `expunge()` in `ObjectCachePort.get_objects()`.

## Impact

- **Affected modules**: `src/arodonata/core/services/topology/` (new `_object_loader.py`, plus `extractor.py`, `refresh.py`, `objects.py`, `policy_rules.py`, `diagnostics.py`, `policy_matcher.py`), `src/arodonata/core/models/query.py`, `src/arodonata/adapters/storage/cache/query_compiler.py`, `src/arodonata/adapters/storage/cache/inventory.py`, `openspec/contracts/TopologyService.yaml`, `openspec/contracts/InventoryCacheMixin.yaml`, `docs/adr/ADR-012-topology-targeted-bfs-object-loading.md`, `docs/troubleshooting/checkpoint-api-quirks.md`.
- **Database schema**: Zero DDL or `arodonata_schema_version` changes (Wave 4A P0; `Global` deduplication deferred to Wave 4B).
- **External assumptions**: `EA-021` (updated; `unverified` pending Wave 4B live MDSM probe), `EA-013`, `EA-015`, `EA-016`, `EA-017`.
