# Proposal: Audit Remediation Wave 3 – Rulebase, Change Reports, Pager, Locks & Search

## Why

Deep audit `2612241938` identified six confirmed defects (`DA-006`, `DA-007`, `DA-011`, `DA-018`, `DA-021`, `DA-024`) forming two High-severity cross-module failure chains (`CHAIN-01` and `CHAIN-03`) plus a SQL scan-cap pushdown omission in `SearchService`:

- **`CHAIN-01` (`DA-011` + `DA-021` + `DA-006`)**: Malformed `from`/`to`/boundary-recovery `total` fields in `pager.py` crash with uncaught `ValueError`/`TypeError` or silently coerce `bool`/fractional floats; raw `asyncio.shield()` in `SqlLockAdapter.lock()`, `AssetRefreshService`, and `RateLimiter.slot()` detaches DB/lock writes on cancellation and can leak distributed locks or swallow `CancelledError`; and `_resolve_fallback_placement_decision()` discards `RefreshOutcome` from `refresh_rulebase_fn()`, skipping cold-cache live fallback and suppressing `RULEBASE_REFRESH_FAILED` warnings.
- **`CHAIN-03` (`DA-007` + `DA-024`)**: `collect_domain_rulebase_snapshot()` seeds compact `show-packages` layer stubs ahead of full `show-*-layers` responses and discards `raw_meta` on duplicate keys in `_enqueue_layer()`, misclassifying Global layers under `EA-022` and self-parenting placeholders; downstream, `_apply_snapshot_locations_to_rules()` picks `layer_prefixes[0]` without package/layer context filtering, misattributing prefixes and `package_uid` on deleted rules and falsely marking unmoved top-level rules as `MOVED`.
- **`DA-018`**: `query_objects_impl()`, `describe_objects_impl()`, `search_objects_impl()`, and `SearchService` fallback find helpers omit SQL `exclude_global=True` pushdown when `include_global=False` and no explicit domain filter is given, allowing `Global` rows to trigger false `ValidationError` scan-cap failures.

## What Changes

1. **Change Reports – Cold-Cache Refresh Outcome & Context-Aware Prefix Selection (`DA-006`, `DA-024`)**:
   - Capture `RefreshOutcome` in `_resolve_fallback_placement_decision()`, detect failed domains / failed empty sync state / cold-cache lock-contention skips, keep `warmed_via_coordinator = False` to run read-only live fallback, and emit SID-redacted `ReportWarningCode.RULEBASE_REFRESH_FAILED` warnings on failure.
   - Extract `_select_best_layer_prefix()` mirroring `_select_best_rule_location()` and apply it at both `layer_prefixes` lookup sites in `_apply_snapshot_locations_to_rules()`.
2. **Rulebase Collector – Full Layer Metadata Enrichment & Self-Parenting Guard (`DA-007`)**:
   - Fetch and index `show-access-layers`, `show-https-layers`, and `show-threat-layers` metadata before computing `pkg_domain_layers` so package-attached stubs are enriched prior to Global/Local classification.
   - Merge non-empty `raw_meta` fields on duplicate `(rulebase_type, key_id)` in `_enqueue_layer()` (and into already-built `layers_by_key` entries).
   - Filter out `eff_uid` when selecting fallback local domain layers from `pkg_domain_layers` and guard `dom_layer_uid != eff_uid` before enqueuing or setting `parent_layer_uid`.
3. **Pagination – Fail-Closed Integer Coercion (`DA-011`)**:
   - Generalize `_coerce_page_total()` into `_coerce_page_int()` rejecting `bool`, fractional floats, negative/out-of-range integers, and non-numeric types as `_DiscontinuityError`, and apply it to `total`, `raw_from`, `raw_to`, and boundary-recovery `win_total`.
4. **Concurrency – Cancel-Resilient Bounded Cleanup (`DA-021`)**:
   - Replace raw `asyncio.shield()` cleanup in `AssetRefreshService` (`stream_refresh_assets` and `refresh_assets`) and `RateLimiter.slot()` with `shielded_best_effort()`.
   - Replace raw `asyncio.shield(self.release(...))` in `SqlLockAdapter.lock()` with a bounded cancel-resilient wait loop that completes release without detaching DB writes, preserves non-transient release errors when `body_err is None`, never masks `body_err`, and propagates pending `CancelledError`.
5. **Search – SQL `exclude_global=True` Pushdown (`DA-018`)**:
   - Compute and pass `exclude_global=eff_exclude_global` at all 11 cache query callsites across `query.py`, `terms.py`, and `service.py`.

## Capabilities

### Modified Capabilities

- `change-reports`: Handle `RefreshOutcome` failures/cold-cache skips in placement warming (`REQ-REPORT-012`) and filter `layer_prefixes` by package/layer context (`REQ-REPORT-016`).
- `rulebase-and-numbering`: Enrich package stubs with `show-*-layers` metadata before `pkg_domain_layers` classification, merge duplicate `raw_meta`, and prevent placeholder self-parenting (`REQ-RULE-012`).
- `transport-and-tls`: Enforce fail-closed integer coercion on `from`, `to`, and boundary-recovery `total` (`REQ-TRANS-006`).
- `cache-and-sync`: Enforce bounded cancel-resilient cleanup for distributed lock release and VSX reconciliation (`REQ-CACHE-023`) and SQL `exclude_global=True` pushdown before scan-cap enforcement (`REQ-CACHE-040`).

## Impact

- **Files modified**: `src/arodonata/reports/placement.py`, `src/arodonata/rulebase/collector.py`, `src/arodonata/adapters/checkpoint/pager.py`, `src/arodonata/adapters/storage/lock_adapter.py`, `src/arodonata/core/services/asset_service.py`, `src/arodonata/adapters/checkpoint/rate_limiter.py`, `src/arodonata/core/services/search/query.py`, `src/arodonata/core/services/search/terms.py`, `src/arodonata/core/services/search/service.py`, plus targeted unit tests.
- **Hexagonal boundaries**: Preserved (`core/` imports only `core` modules; adapters may import `arodonata.core.context`).
- **Breaking changes**: None. All changes harden fail-closed error handling, metadata accuracy, and cancellation safety within existing public APIs.
