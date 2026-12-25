# Tasks: Audit Remediation Wave 3 – Rulebase, Change Reports, Pager, Locks & Search

## 1. Change Reports Placement & RefreshOutcome Handling (`DA-006`, `DA-024`)

- [x] 1.1 Update `_resolve_fallback_placement_decision()` in `src/arodonata/reports/placement.py` to inspect `RefreshOutcome` (`failed_domains`, cold-cache `skipped_domains`) and failed empty `sync_state`, keeping `warmed_via_coordinator = False` for live fallback and appending SID-redacted `ReportWarningCode.RULEBASE_REFRESH_FAILED` warnings on failure (`DA-006`).
- [x] 1.2 Extract `_select_best_layer_prefix()` in `src/arodonata/reports/placement.py` and apply it at both `locations.layer_prefixes` lookups in `_apply_snapshot_locations_to_rules()` (`DA-024`).
- [x] 1.3 Add regression tests in `tests/unit/test_change_reports.py` under `@pytest.mark.spec("SCN-REPORT-012-1")` and `@pytest.mark.spec("SCN-REPORT-016-3")` covering `RefreshOutcome(failed_domains=...)`, cold-cache `RefreshOutcome(skipped_domains=...)`, and multi-package shared-layer deleted/modified prefix selection.

## 2. Rulebase Collector Metadata Enrichment & Self-Parenting Guard (`DA-007`)

- [x] 2.1 Fetch and UID-index `show-access-layers`, `show-https-layers`, and `show-threat-layers` metadata before `_extract_package_layers_and_seeds()` in `src/arodonata/rulebase/collector.py` to enrich package-attached layer stubs prior to `pkg_domain_layers` computation.
- [x] 2.2 Merge non-empty `raw_meta` fields on duplicate `(rulebase_type, key_id)` in `_traverse_rulebase_layers._enqueue_layer()` (including already-built `layers_by_key` entries) and guard placeholder fallback/parenting against `eff_uid` self-assignment.
- [x] 2.3 Add regression tests in `tests/unit/test_rulebase_refresh.py` under `@pytest.mark.spec("SCN-RULE-012-3")` covering compact `show-packages` stubs paired with rich `show-*-layers` metadata under `EA-022` / `EA-052`, verifying `is_global`, `shared`, `implicit_cleanup_action`, no self-parenting, and accurate `number_layer_rulebase()` expansion of Local `"Network"`.
- [x] 2.4 Verify `EA-052` against `openspec/external-assumptions.yaml` via `scripts/check_external_assumptions.py` and keep live-lab probe follow-up tracked as `unverified`.

## 3. Pagination Fail-Closed Integer Coercion (`DA-011`)

- [x] 3.1 Generalize `_coerce_page_total()` into `_coerce_page_int()` in `src/arodonata/adapters/checkpoint/pager.py` and apply it to `total`, `raw_from`, `raw_to`, and boundary-recovery `win_total`, reusing `parsed_to` for `effective_to`.
- [x] 3.2 Add unit tests in `tests/unit/test_pager.py` under `@pytest.mark.spec("SCN-TRANS-006-6")` covering non-numeric, `dict`/`list`, `bool`, negative, and fractional float values for `from`, `to`, and boundary-recovery `total`.

## 4. Cancel-Resilient Bounded Cleanup (`DA-021`)

- [x] 4.1 Replace raw `asyncio.shield()` cleanup in `AssetRefreshService.stream_refresh_assets()` / `refresh_assets()` (`src/arodonata/core/services/asset_service.py`) and `RateLimiter.slot()` (`src/arodonata/adapters/checkpoint/rate_limiter.py`) with `shielded_best_effort()`.
- [x] 4.2 Replace raw `asyncio.shield(self.release(...))` in `SqlLockAdapter.lock()` (`src/arodonata/adapters/storage/lock_adapter.py`) with a bounded cancel-resilient wait helper preserving `SCN-CACHE-023-1` release error propagation, non-masking of `body_err`, and clean `CancelledError` propagation.
- [x] 4.3 Add unit tests in `tests/unit/test_locks.py` and `tests/unit/test_asset_service.py` under `@pytest.mark.spec("SCN-CACHE-023-4")` verifying cancellation during `SqlLockAdapter.lock()` release and `AssetRefreshService.refresh_assets()` / `stream_refresh_assets()` VSX reconciliation cleanup completes the inner task before unwinding and propagates `CancelledError`.

## 5. SearchService SQL `exclude_global=True` Pushdown (`DA-018`)

- [x] 5.1 Pass `exclude_global=eff_exclude_global` at all 11 cache query callsites across `src/arodonata/core/services/search/query.py`, `src/arodonata/core/services/search/terms.py`, and `src/arodonata/core/services/search/service.py`.
- [x] 5.2 Add unit tests in `tests/unit/test_search_service.py` under `@pytest.mark.spec("SCN-CACHE-040-5")` verifying `query_objects(include_global=False)`, `describe_objects(include_global=False)`, and `search_objects(..., include_global=False)` succeed when `"Global"` holds more than `max_cache_scan_rows` rows.

## 6. Verification & Archival

- [x] 6.1 Run all 12 deterministic quality rails (NotebookLM bundle sync, ruff, markdownlint, mypy, pytest + branch coverage, openspec schema/strict validation, spec traceability, external assumptions, contracts, api contract doubles, outbound boundary).
- [x] 6.2 Sync delta specs and archive `audit-261224-wave3-rulebase-reports-pager-locks`, then re-verify NotebookLM docs, markdownlint, `openspec validate --all --strict`, and `check_spec_traceability.py`.
