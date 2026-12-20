# Tasks: Audit Remediation Wave 3 – Search Typing, Overlay-Pagination Deduplication & Dead-Code Cleanup

## 1. DA-002 – Strict `mypy` Typing Across the Search Package

- [x] 1.1 Add `if TYPE_CHECKING: from arodonata.core.services.search.service import SearchService` to `resolver.py`, `query.py`, `finder.py`, and `terms.py`, and replace all 15 `svc: Any` parameters (resolver L77/L120/L169/L228/L286/L334, query L319/L458/L699, finder L106/L218/L238/L445, terms L33/L398) with `svc: SearchService`; keep `_resolve_max_cache_scan_rows`'s defensive `getattr` chain and all unrelated `Any` uses; remove now-unused `Any` imports only where safe.
- [x] 1.2 Run `uv run mypy src` and resolve every surfaced strict issue cleanly – zero new `type: ignore` comments in the search package; run `uv run ruff check .` and `uv run ruff format --check .` on the touched modules.

## 2. DA-027 – Explicit `DomainService` Injection for Search

- [x] 2.1 Add keyword-only `domain_service: DomainService | None = None` to `SearchService.__init__` (TYPE_CHECKING import, stored as `self._domain_service`), forward it from `SearchService.resolve_implicit_domain_mode()` into `resolve_implicit_domain_mode_impl(..., domain_service=...)`, delete the two-hop `getattr` private chain in the resolver, and pass `domain_service=self._domain_service` from `client/_base.py`.
- [x] 2.2 Rewire the `DA-013` `ServerIdentityError` barrier test in `tests/unit/test_search_service.py` from the `_object_service._coordinator` chain to constructor injection, keeping the same assertion; run the full search unit suite plus `tests/unit/test_topology_service.py` (SearchService construction sites).

## 3. DA-019 – Shared Overlay-Pagination Orchestration

- [x] 3.1 Create `src/arodonata/core/services/_overlay_pagination.py` with the generic async helper (constrained `TypeVar` over `CPObject`/`CPService`, `_Q` bound to `CacheQueryBase`) parameterized by `fetch_cached`, `apply_overlay`, and `matches_query`, owning the `has_matching_write_overlay` probe, `model_copy` cache query, overlay merge, matcher filter, `sort_entities_by_order`, and `[offset : offset + limit]` slice verbatim.
- [x] 3.2 Delegate the `query is not None` path of `ObjectService.get_objects()` and `ServiceCacheService.get_services()` to the helper (one call each); leave the `defer_limit` path inline; verify with `uv run pytest tests/unit/test_cache_query_facade.py tests/property/test_limit_overlay.py tests/property/test_cache_query_oracle.py tests/unit/test_object_service.py tests/unit/test_service_cache.py` (SCN-CACHE-031-3 / SCN-CACHE-033-3 parity, no test edits expected).

## 4. DA-017 – Remove Dead `data_keys` Parameter

- [x] 4.1 Remove the keyword-only `data_keys` parameter and the `_ = data_keys` line from `list_collection_with_fallback()` in `src/arodonata/rulebase/pager.py`; update the two call sites in `src/arodonata/rulebase/collector.py` and the two invocations in `tests/unit/test_rulebase_pager.py`; confirm `scripts/api_contract_baseline.json` needs no edit and run `uv run pytest tests/unit/test_rulebase_pager.py tests/unit/test_rulebase_refresh.py`.

## 5. DA-018 / DA-024 – Dead Compatibility Pins & Unreachable Fallback

- [x] 5.1 Delete `_COMPAT_CHANGE_HELPERS` plus the `unwrap_change_item` import from `object_service.py` and `_REEXPORTED_LINKING_HELPERS` plus the seven sole-purpose private `_asset_linking` imports from `asset_service.py`, keeping all legitimate `__all__` exports (`extract_changes_from_show_changes`, public `CLUSTER_*`/`VSX_*` constants, relationship managers); delete the `coord_cache` branch of `AssetRefreshService._sync_state_store()`; run `uv run pytest tests/unit/test_object_service.py tests/unit/test_asset_service.py tests/unit/test_branch_cov_sync_rulebase_topology.py tests/unit/test_mcp_tools.py`.

## 6. DA-025 – Disambiguate Divergent `validate_positive_int` Helpers

- [x] 6.1 Rename `validate_positive_int` to `validate_strictly_positive_int` in `src/arodonata/core/services/scripts/_validation.py` (message and semantics byte-identical), update its `__all__` entry and the two `scripts/service.py` call sites; leave `gateway_exec/_hydration.validate_positive_int` untouched; run `uv run pytest tests/unit/test_script_repository.py tests/unit/test_wave5_domain_engines.py tests/unit/test_gateway_exec_orchestrator.py`.

## 7. DA-026 – Simplify Tautological Disjunct + Boundary Test

- [x] 7.1 Simplify the `'targets'`/`'domains'` exclusivity condition in `validate_bucket_exclusivity()` (`src/arodonata/cpcrud/validator.py`) to bare key presence, keeping `has_targets`/`has_domains` for the root-bucket check; add a focused unit test in `tests/unit/test_cpcrud_validator.py` pinning the boundary (both keys present → error; one key → none; `None`-valued keys still error); run `uv run pytest tests/unit/test_cpcrud_validator.py tests/unit/test_cpcrud_planner.py`.

## 8. Full Quality Rails & Wave Closure

- [x] 8.1 Run all 12 deterministic quality rails in the worktree (notebooklm build + deterministic re-run, `ruff check`, `ruff format --check`, markdownlint, `mypy src`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, spec traceability, external assumptions, API contract doubles, contracts, outbound boundary) and `./pytest.sh cov` (>= 90% combined, >= 85% pure branch).
- [x] 8.2 Archive the change via the OpenSpec archive workflow, re-verify OpenSpec validation + traceability + markdownlint + notebooklm determinism after archiving, and leave the working tree ready (uncommitted) with the Completion Receipt.
