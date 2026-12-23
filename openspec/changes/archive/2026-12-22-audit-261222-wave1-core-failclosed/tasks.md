# Tasks: Audit Wave 1 – Core Security, Concurrency & Fail-Closed Pagination

## 1. DA-007 – Explicit SID scrubbing for repository script outcome args

- [x] 1.1 Scrub `args_str` with `redact_sid(args_str, known_sids=known_sids)` once at the top of `_decode_run_script_tasks()` in `src/arodonata/core/services/scripts/execution.py` so both `RepositoryScriptExecutionOutcome` construction sites receive scrubbed `args`.
- [x] 1.2 Verify no other `RepositoryScriptExecutionOutcome(...)` constructor site passes unscrubbed `args` (grep audit of `src/`).
- [x] 1.3 Add regression test: bare explicit SID (not matching any regex pattern) passed positionally and via `--sid <explicit>` never appears in `outcome.args` on both decode paths, marked `@pytest.mark.spec("SCN-GWEXEC-013-3")`.

## 2. DA-008 – Cross-worker sync-state regression guard

- [x] 2.1 Add lock-aware failure recording to `SyncCoordinator`: `_run_locked_domain_sync()` records handler failures through an injected callback while still holding the distributed lock (when the lock is not lost) and marks the shared `failure_ctx` so the outer generic exception path does not re-record.
- [x] 2.2 Add atomic guarded persistence to `_record_domain_failure()`: on post-release / lock-lost paths re-acquire the slice's distributed lock key with zero wait (skip the upsert on `LockAcquisitionError`) and apply the `failure_run_started_at` timestamp guard (skip any slice whose persisted row is `status="ok"` with `synced_at >= failure_run_started_at`); keep `failed_domains` bookkeeping and `DomainSyncFailedEvent` emission unchanged.
- [x] 2.3 Add two-worker interleaving regression (`SCN-CACHE-024-4`): Worker A loses the lock / fails late while Worker B commits `status="ok"`; Worker B's `status="ok"` survives Worker A's delayed failure recording; single-worker failure recording still persists.

## 3. DA-002 – Exact requested task-ID coverage in TaskWaiter

- [x] 3.1 Replace the `len(task_dicts) >= len(ids)` success shortcut in `TaskWaiter.wait_for_tasks()` with explicit coverage verification: every requested ID present among succeeded entries (multi-ID), or the single returned `task-id` matching the requested ID when present (single-ID; legacy task-id-less single-item responses stay accepted).
- [x] 3.2 Keep `INV-TASK-001` fast-fail (`_is_permanent_task_not_found`) and `task_partial_failure_indeterminate` paths unchanged; missing coverage continues polling and fails closed via `TaskTimeoutError`.
- [x] 3.3 Add regressions (`SCN-TRANS-005-4`): duplicate-ID all-succeeded response and unrelated-ID all-succeeded response for `ids=["a","b"]` do not return `success=True`; single-ID mismatch does not return success; existing suite (including task-id-less legacy mocks) stays green.

## 4. DA-004 – Fail-closed pagination metadata in pager.py

- [x] 4.1 Reject `bool`, unparseable, fractional-float, and negative `raw_total` with `_DiscontinuityError`; accept integer-valued floats via `is_integer()` and numeric strings only when they parse to exact integers.
- [x] 4.2 Replace the `page_total == 0` success early-return: non-empty `items` with `total == 0` raises `_DiscontinuityError`; empty `items` with `total == 0` remains a successful empty listing.
- [x] 4.3 Restrict the `raw_total is None` fast return to `offset == initial_offset`, `expected_total is None`, both `raw_from` and `raw_to` absent, and a non-full page (`len(items) < limit`); otherwise raise `_DiscontinuityError`.
- [x] 4.4 Add typed-cache reload and metadata regressions (`SCN-TRANS-006-6`) proving `success=True, objects=[], total=0` never masks non-empty pages and incomplete sets never reach cache replacement.

## 5. DA-003 + DA-006 – Fail-closed show-domains totals and unique-coverage reconciliation

- [x] 5.1 In `discover_mds_domains()`, detect malformed (`bool`/non-int/negative), contradictory (`total > 0` with empty `objects`; `total == 0` with non-empty `objects`), and missing-but-suspect `total` (absent while `from`/`to` present or full page `len(objects) == limit`) on the first page and set `is_partial=True` with a `partial_error`.
- [x] 5.2 In `_paginate_remaining_domains()`, reconcile `len(seen_domain_keys)` against `total_domains` after normal loop termination and return `(True, ...)` when unique coverage is below the advertised total.
- [x] 5.3 Add mixed-duplicate-page and missing/contradictory-`total` regressions (`SCN-SESS-021-4`, `SCN-SESS-021-5`) verifying `DomainService` performs upsert-only persistence and cached domains survive (no destructive `replace_domains`).

## 6. DA-012 + DA-003/DA-006 – Fail-closed SessionCleaner counters and pagination

- [x] 6.1 Change `_safe_int()` so blank/whitespace-only strings return `None`; keep `None`/`bool`/malformed as `None`.
- [x] 6.2 Change `_is_discardable()` to read `changes`/`locks` without `0` defaults so omitted, blank, bool, or malformed counters classify as non-discardable (`SCN-SESS-022-4`).
- [x] 6.3 Gate `show-sessions` completion on unique-UID coverage: empty pages and `offset >= total_sessions` complete only when `len(seen_uids) >= total_sessions`; otherwise mark truncated, suppress all `discard_targets` execution, warn, and return `False` (`SCN-SESS-024-4`).
- [x] 6.4 Add blank/missing-counter and mixed-duplicate-page regressions verifying no `discard` calls fire on incomplete pagination and full-coverage runs keep discarding correctly.

## 7. DA-016 – WriteSession overlay case-insensitive name/UID matches

- [x] 7.1 Add `case_insensitive: bool = False` to `apply_typed_context_overlay()` with lowercased `names`/`uids` membership when enabled.
- [x] 7.2 Thread `query.case_insensitive` through `query_with_overlay_pagination()` and forward it from `ObjectService.apply_context_overlay()` / `ServiceCacheService.apply_context_overlay()`.
- [x] 7.3 Add object and service regressions (`SCN-CACHE-036-4`) with an active `WriteSession` and mixed-case `names`/`uids` under `case_insensitive=True`, plus a case-sensitive control.

## 8. Verification

- [x] 8.1 Run `uv run python docs/scripts/build_notebooklm_docs.py` and verify `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references` determinism.
- [x] 8.2 Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`.
- [x] 8.3 Run `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.
- [x] 8.4 Run `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`.
- [x] 8.5 Run `uv run python scripts/check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_api_contract_doubles.py`, `check_outbound_boundary.py`.
- [x] 8.6 Run `./pytest.sh cov` (combined >= 90%, pure branch >= 85%).
- [x] 8.7 No new `EA-*` assumptions were introduced; final verification still runs `scripts/check_external_assumptions.py` clean.
- [x] 8.8 No ADR is required (design ADR Trigger row: `Not required`); `scripts/check_contracts.py` remains green.
