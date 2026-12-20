# Proposal: Audit Remediation Wave 3 – Search Typing, Overlay-Pagination Deduplication & Dead-Code Cleanup

## Why

The Wave 3 audit (base `v2.11.0` @ `b76cd2d`, post-#186/#187/#188) confirmed a cluster of maintainability findings with zero observed behavior drift: all 15 search-package helper entry points take `svc: Any`, silently disabling strict `mypy` checking across the largest service-module group (`DA-002`, MEDIUM); `resolve_implicit_domain_mode_impl()` reaches `DomainService` through a two-hop cross-service private chain (`svc._object_service._coordinator._domain_service`) instead of an explicit dependency (`DA-027`); `ObjectService.get_objects()` and `ServiceCacheService.get_services()` carry a near-verbatim WriteSession overlay + filter + sort + pagination orchestration (`DA-019`); `list_collection_with_fallback()` accepts a dead `data_keys` parameter that is immediately discarded (`DA-017`); two dead compatibility pin tuples plus an unreachable `_coordinator._cache` fallback linger in `object_service.py`/`asset_service.py` (`DA-018`, `DA-024`); two divergent `validate_positive_int` helpers with the same name live in `scripts/_validation.py` and `gateway_exec/_hydration.py` (`DA-025`); and `validate_bucket_exclusivity()` carries a tautological disjunct (`DA-026`).

## What Changes

- **Strict `mypy` typing across the search package (`DA-002`, MEDIUM)**: replace all 15 `svc: Any` parameters in `src/arodonata/core/services/search/{resolver,query,finder,terms}.py` with `svc: SearchService` behind `if TYPE_CHECKING` imports (zero runtime circular imports thanks to `from __future__ import annotations`), resolving any strict `mypy src` issues they surface cleanly – no `type: ignore` crutches.
- **Explicit `DomainService` injection for search (`DA-027`, LOW)**: add an optional keyword-only `domain_service: DomainService | None = None` parameter to `SearchService.__init__` (backward compatible; wired from `client/_base.py`), pass it explicitly to `resolve_implicit_domain_mode_impl()`, and delete the two-hop private chain; rewire the `DA-013` `ServerIdentityError` barrier test to the new seam.
- **Shared overlay-pagination orchestration (`DA-019`, LOW)**: extract the near-verbatim WriteSession overlay + filter + sort + pagination orchestration shared by `ObjectService.get_objects()` and `ServiceCacheService.get_services()` into a single generic helper module `src/arodonata/core/services/_overlay_pagination.py`, parameterized by cached-fetch callable, overlay applier, and query matcher; `SCN-CACHE-031-3` / `SCN-CACHE-033-3` behavior is preserved 100% (existing unit + property suites stay green unchanged).
- **Dead `data_keys` parameter removal (`DA-017`, LOW)**: remove the unused keyword-only `data_keys` parameter from `list_collection_with_fallback()` in `src/arodonata/rulebase/pager.py` (the function stays exported and behavior-identical) and update its call sites in `src/arodonata/rulebase/collector.py` and `tests/unit/test_rulebase_pager.py`.
- **Dead compatibility pins & unreachable fallback (`DA-018`, `DA-024`, LOW)**: delete the `_COMPAT_CHANGE_HELPERS` pin tuple plus its sole-purpose `unwrap_change_item` private import from `object_service.py`, and the `_REEXPORTED_LINKING_HELPERS` pin tuple plus its seven sole-purpose private `_asset_linking` imports from `asset_service.py` – keeping legitimate `__all__` exports such as `extract_changes_from_show_changes` and the public linking constants/managers – and remove the unreachable `getattr(self._coordinator, "_cache", None)` branch from `AssetRefreshService._sync_state_store()`.
- **Disambiguate divergent `validate_positive_int` helpers (`DA-025`, LOW)**: rename the strictly-positive variant in `src/arodonata/core/services/scripts/_validation.py` to `validate_strictly_positive_int` (updating `__all__` and the two `scripts/service.py` call sites) so the bounded `gateway_exec/_hydration.py` variant keeps the `validate_positive_int` name and two same-named functions never carry divergent signatures.
- **Tautology simplification + boundary test (`DA-026`, LOW)**: simplify the `'targets'`/`'domains'` exclusivity condition in `validate_bucket_exclusivity()` (`src/arodonata/cpcrud/validator.py`) to the key-presence semantics its docstring and the JSON schema document (behavior-identical – the removed disjunct is implied by its own conjuncts), and add a focused unit test pinning the exact `None`-vs-present-key boundary.

## Capabilities

### New Capabilities

(none – pure refactoring wave; no new system behavior is introduced)

### Modified Capabilities

(none – no spec-level requirement changes; this change sets `skip_specs: true` in `.openspec.yaml`)

## Impact

- **Code**: `src/arodonata/core/services/search/{resolver,query,finder,terms,service}.py`; `src/arodonata/core/services/{object_service,service_cache,asset_service}.py`; new `src/arodonata/core/services/_overlay_pagination.py`; `src/arodonata/core/services/scripts/{_validation,service}.py`; `src/arodonata/rulebase/{pager,collector}.py`; `src/arodonata/cpcrud/validator.py`; `src/arodonata/client/_base.py`.
- **Tests**: `tests/unit/test_search_service.py` (barrier rewire to the injected seam), `tests/unit/test_rulebase_pager.py` (call-site updates), `tests/unit/test_cpcrud_validator.py` (new focused boundary test).
- **External assumptions**: none.
- **Public API**: none – no `ArodonataClient`, port, or Pydantic model signature changes; `SearchService.__init__` gains one optional keyword-only parameter (backward compatible).
- **Docs/bundles**: `docs-notebooklm/*` and plugin references are regenerated via `docs/scripts/build_notebooklm_docs.py` (generated API-reference surface changes for the renamed/removed internal symbols only); no `docs/troubleshooting/*`, `pyproject.toml` version, or `CHANGELOG.md` edits.
