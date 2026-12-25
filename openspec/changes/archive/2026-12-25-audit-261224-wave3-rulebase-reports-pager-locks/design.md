# Design: Audit Remediation Wave 3 – Rulebase, Change Reports, Pager, Locks & Search

## Context

This change remediates six confirmed findings from deep audit `2612241938` (`DA-006`, `DA-007`, `DA-011`, `DA-018`, `DA-021`, `DA-024`), closing cross-module failure chains `CHAIN-01` and `CHAIN-03` plus a SQL pushdown gap in `SearchService`. All edits are strictly scoped to the nine affected source modules and their unit tests without modifying Wave 4 subsystems (`topology/`, `gateway_exec/`, `scripts/check_contracts.py`, `testing/_replay_log_filter.py`).

## Goals / Non-Goals

- **Goals**:
  1. Ensure cold-cache rulebase warming failures (`RefreshOutcome.failed_domains`, `sync_state.status == "failed"`) and cold-cache lock-contention skips (`RefreshOutcome.skipped_domains` with empty snapshot and `sync_state is None` or non-`"ok"` sync state) fall through to read-only live rulebase fallback and emit SID-redacted `RULEBASE_REFRESH_FAILED` warnings on failure (`DA-006`).
  2. Preserve full `show-*-layers` metadata (`domain`, `is-global`, `shared`, `implicit-cleanup-action`, `parent-layer`) on package-attached layers before `pkg_domain_layers` classification, merge `raw_meta` in `_enqueue_layer()`, and prevent placeholder self-assignment / self-parenting (`DA-007`).
  3. Select package- and layer-appropriate `LayerPrefixLocation` entries in `_apply_snapshot_locations_to_rules()` for both live modified and deleted/unmatched rules (`DA-024`).
  4. Parse `total`, `from`, `to`, and boundary-recovery `total` fail-closed via a shared `_coerce_page_int()` helper (`DA-011`).
  5. Eliminate detached DB/lock writes and swallowed `CancelledError` from raw `asyncio.shield()` in `SqlLockAdapter.lock()`, `AssetRefreshService`, and `RateLimiter.slot()` (`DA-021`).
  6. Push `exclude_global=True` into SQL cache queries across `SearchService` when `include_global=False` and no explicit domain filter is provided (`DA-018`).
- **Non-Goals**:
  - Refactoring Wave 4 modules (`topology/`, `gateway_exec/`, `scripts/check_contracts.py`, `testing/_replay_log_filter.py`).
  - Changing public SDK method signatures, database schema DDL, or `CachePort` protocols.

## Decisions

### 1. Cold-Cache RefreshOutcome Inspection in `placement.py` (`DA-006`)

In `_resolve_fallback_placement_decision()`:

- Capture `outcome = await refresh_rulebase_fn(mgmt_name, clean_domain)`.
- Re-read `cached_snapshot`, `sync_state`, and `has_cached_rules`.
- Inspect failure and skip conditions fail-closed:
  - **Failed**: `(isinstance(outcome, RefreshOutcome) and bool(outcome.failed_domains))` OR `(sync_state is not None and sync_state.status == "failed" and not has_cached_rules)`.
    - Keep `warmed_via_coordinator = False`.
    - Format a SID-redacted failure detail (using `known_sids`) and append `ReportWarning(code=ReportWarningCode.RULEBASE_REFRESH_FAILED, ...)`.
    - Note: if `has_cached_rules` is `True` (warm cache despite failed refresh), line 476 still returns `CachedSnapshot` with the recorded `RULEBASE_REFRESH_FAILED` warning rather than discarding the cached snapshot; if `not has_cached_rules` (cold cache), execution falls through to live published fallback.
  - **Cold-cache lock-contention skip**: `isinstance(outcome, RefreshOutcome) and bool(outcome.skipped_domains) and not has_cached_rules and (sync_state is None or sync_state.status != "ok")`.
    - Keep `warmed_via_coordinator = False` (no `RULEBASE_REFRESH_FAILED` warning; falls through to read-only live fallback).
  - **Warmed**: otherwise (refresh completed cleanly with no failed domains, no failed empty sync state, and no cold-cache skip – including custom `None`-returning callbacks or legitimately empty domains), set `warmed_via_coordinator = True` to prevent redundant live fallback (preserving existing `SCN-REPORT-012-1` empty-domain behavior).

### 2. Layer Metadata Enrichment, Merge, and Self-Parenting Guard in `collector.py` (`DA-007`)

- Add a private `_merge_layer_meta(target: dict[str, Any], incoming: Mapping[str, Any]) -> None` helper that copies non-empty values (`v is not None and v != "" and v != {} and v != []`) from `incoming` into `target` whenever the key is absent or empty in `target`.
- In `collect_domain_rulebase_snapshot()`, fetch `show-access-layers`, `show-https-layers`, and `show-threat-layers` before `_extract_package_layers_and_seeds()` and index them into `layer_meta_by_uid: dict[tuple[RulebaseType, str], dict[str, Any]]` keyed strictly by `(r_type, uid)` (never colliding by name under `EA-022`).
- Pass `layer_meta_by_uid` to `_extract_package_layers_and_seeds()` so each package-attached layer stub is enriched with its full `show-*-layers` metadata before `_is_global_layer()` populates `pkg_domain_layers` and before `_QueuedLayer` seeds are created.
- In `_traverse_rulebase_layers._enqueue_layer()`, on duplicate `(rulebase_type, key_id)`:
  - Merge `item.raw_meta` into `queued_by_key[q_key].raw_meta`.
  - If `existing_entry := layers_by_key.get(q_key)` already exists, merge `item.raw_meta` into `existing_entry.raw_data` and recompute `existing_entry.is_global = existing_entry.is_global or _is_global_layer(existing_entry.raw_data, domain_name)`, `existing_entry.shared = bool(existing_entry.raw_data.get("shared", False))`, `existing_entry.implicit_cleanup_action = str(existing_entry.raw_data["implicit-cleanup-action"]) if existing_entry.raw_data.get("implicit-cleanup-action") else None`, and `existing_entry.parent_layer_uid` (guarding `!= existing_entry.uid`) directly from the merged `raw_data`.
- In placeholder resolution (`collector.py:358-376`):
  - Filter out `cand_uid == eff_uid` when selecting fallback local domain layers from `pkg_domain_layers[pkg_lookup_key]`.
  - Guard `if dom_layer_uid and dom_layer_uid != eff_uid:` before calling `_enqueue_layer()` and before mutating `existing_dom_layer.parent_layer_uid = eff_uid`.
  - `ar = ar.model_copy(update={"placeholder_domain_layer_uid": dom_layer_uid})` is already persisted into `access_rules_by_key[(ar.layer_uid, ar.uid)] = ar` at the end of the loop body.

### 3. Context-Aware Layer Prefix Selection in `placement.py` (`DA-024`)

- Add `_select_best_layer_prefix(rc, prefixes, *, preferred_package_uid=None, preferred_package_name=None) -> LayerPrefixLocation` mirroring `_select_best_rule_location()`:
  1. Filter by `eff_pkg_uid = preferred_package_uid or rc.package_uid` if non-empty and matches exist.
  2. Filter by `eff_pkg_name = preferred_package_name or rc.package_name` (case-insensitive stripped) if non-empty and matches exist.
  3. Filter by `rc.layer_uid` if non-empty and matches exist.
  4. Prefer `LocationContext.PACKAGE`, falling back to `candidates[0]`.
- Use `_select_best_layer_prefix()` at both `locations.layer_prefixes` lookup sites in `_apply_snapshot_locations_to_rules()` (passing `preferred_package_uid=best.package_uid, preferred_package_name=best.package_name` on the live-matched rule branch).

### 4. Shared Fail-Closed Integer Coercion in `pager.py` (`DA-011`)

- Generalize `_coerce_page_total()` into `_coerce_page_int(raw_value, *, field_name, command, offset, min_value=0) -> int` accepting `int`, integer-valued `float`, or exact integer `str` (preserving backward compatibility with existing `_coerce_page_total` string tests), and rejecting `bool`, fractional `float`, negative/out-of-range values, and all other types (`dict`, `list`, `None`, non-numeric `str`) by raising `_DiscontinuityError`.
- Keep `_coerce_page_total()` as a thin delegating wrapper for backward compatibility with direct unit tests.
- Parse `raw_total`, `raw_from`, `raw_to`, and boundary-recovery `win_total` via `_coerce_page_int()`, reusing `parsed_to` for `effective_to`.

### 5. Bounded Cancel-Resilient Cleanup (`DA-021`)

- `AssetRefreshService` (`stream_refresh_assets()` and `refresh_assets()`): replace `with contextlib.suppress(Exception, asyncio.CancelledError): await asyncio.shield(self._reconcile_cross_domain_vsx(mgmt_name))` with `await shielded_best_effort(self._reconcile_cross_domain_vsx(mgmt_name), label=...)`.
- `RateLimiter.slot()` (`rate_limiter.py:189`): replace `with suppress(Exception): await asyncio.shield(self._lock_port.release(...))` with `await shielded_best_effort(self._lock_port.release(...), label=...)`, keeping `self._release_local_fifo_slot()` in the outer `finally` block.
- `SqlLockAdapter.lock()` (`lock_adapter.py:355`): add a bounded cancel-resilient helper `_await_cancel_resilient_release(awaitable, *, lock_key, timeout=30.0) -> tuple[BaseException | None, asyncio.CancelledError | None]` that wraps `self.release()` in a task and awaits it in a cancel-capturing loop until completion or bounded deadline. On deadline expiry, it cancels and drains the task and returns `TimeoutError(...)` as `rel_err` (fail-closed rather than silently reporting release success). Precedence in `lock()`'s `finally`:
  1. Non-cancel `rel_err` (including `TimeoutError`): never masks `body_err` – logged as warning when `body_err is not None` or `pending_cancel is not None`; raised when `body_err is None and pending_cancel is None` (preserving `SCN-CACHE-023-1`).
  2. Incoming `pending_cancel` (`asyncio.CancelledError`): always propagated after release completes/drains so structured concurrency cancellation is never swallowed (chained via `raise pending_cancel from body_err` if `body_err is not None and not isinstance(body_err, asyncio.CancelledError)`).

### 6. SQL `exclude_global=True` Pushdown in `SearchService` (`DA-018`)

- `query.py` (`describe_objects_impl` and `query_objects_impl`): compute `eff_exclude_global = not want_global_dom and target_domains is None` and pass `exclude_global=eff_exclude_global` to all 6 callsites (`get_objects`, `get_services`, `get_assets`, `ObjectQuery`, `ServiceQuery`, `get_assets`).
- `terms.py` (`search_objects_impl`): compute `eff_exclude_global = not want_global and domain_list is None` and pass `exclude_global=eff_exclude_global` to all 3 callsites (`get_objects`, `get_assets`, group `get_objects`).
- `service.py` (`_get_services_for_find` and `_get_assets_for_find`): pass `exclude_global=(not include_global and domain is None)` at both fallback callsites.

## External Assumptions

| EA ID | Status | Summary |
| --- | --- | --- |
| `EA-022` | `live-verified` | Domains with an assigned Global Policy expose both local and Global access layers named `Network`, requiring UID or `domain-type` disambiguation. |
| `EA-052` | `unverified` | Check Point `show-packages` embeds compact layer stubs (`uid`, `name`, `type`, `position`) omitting `domain`/`is-global`/`shared`/`implicit-cleanup-action`, whereas `show-*-layers` returns full layer metadata keyed by the same `uid`. |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | `_coerce_page_int` rejects `bool`, fractional floats, negative values, and non-numeric types as `_DiscontinuityError`; `placement.py` sets `warmed_via_coordinator=True` only on clean warm/ok outcomes; `SqlLockAdapter.lock()` raises `TimeoutError` if bounded release times out with `body_err is None`; SQL `exclude_global=True` pushdown retains the authoritative Python post-filter. |
| Trust / Secret / Auth Boundary | `RULEBASE_REFRESH_FAILED` warnings redact `RefreshOutcome.failed_domains` and `sync_state.last_error` through `redact_sid(..., known_sids=known_sids)`. Lock release warnings redact error strings via `redact_sid()`. No new credentials, endpoints, or auth surfaces are introduced. |
| Concurrency / Cleanup / Idempotency | Raw `asyncio.shield()` is replaced by bounded cancel-resilient cleanup (`shielded_best_effort` and `_await_cancel_resilient_release`), preventing detached DB/lock writes on cancellation while enforcing deterministic precedence (`rel_err` never masks `body_err`; `pending_cancel` propagates cleanly; timeout fails closed). |
| Real Seam Verification | Unit tests exercise `collect_domain_rulebase_snapshot()` + `number_layer_rulebase()` with compact `show-packages` stubs and rich `show-*-layers` payloads (`EA-022` / `EA-052`), `apply_session_rule_placement()` with real `RefreshOutcome` and multi-package `locate_rules_in_snapshot()`, `paginate_objects()` with malformed fields, real SQLite `SqlLockAdapter.lock()` / `AssetRefreshService` under task cancellation, and real SQLite `SearchService` with >`max_cache_scan_rows` Global rows. |
| ADR Trigger | Not required – this change remediates internal bug/drift defects within existing public contracts (`RulebaseRefreshService`, `ChangeReportService`, `SqlLockAdapter`, `SearchService`, `pager.py`), follows the existing `_await_shielded_step` / `shielded_best_effort` pattern, and does not alter isolation boundaries or reverse any prior ADR. |

## Risks / Trade-offs

- **API call order in `collect_domain_rulebase_snapshot()`**: Moving `show-*-layers` fetches ahead of NAT rulebase fetches does not change the total number of API calls or RBAC handling (`strict=False, rbac_denied_out=rbac_denied`); any mock asserting unordered command presence remains compatible.
- **Lock release timeout in `SqlLockAdapter.lock()`**: Bounded at 30s (matching `_await_shielded_step` in `core/context.py`), preventing indefinite hangs on wedged DB connections while failing closed with `TimeoutError` when `body_err is None`.
