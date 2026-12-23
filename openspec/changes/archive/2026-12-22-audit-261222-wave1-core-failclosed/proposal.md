# Proposal: Audit Wave 1 – Core Security, Concurrency & Fail-Closed Pagination

## Why

Deep Audit `2612221203` (`docs/_audit_/2612221203-deep-audit.md`) confirmed eight P0/HIGH/MEDIUM findings on `master_v2 @ 3d330b6` where core fail-open paths can corrupt cached state, discard live sessions, report false task success, or leak session identifiers:

- `DA-007`: `RepositoryScriptExecutionOutcome.args` retains a bare explicit SID because `_decode_run_script_tasks()` constructs the outcome with raw `args_str` (model-level regex scrubbing never receives `known_sids`).
- `DA-008`: `SyncCoordinator._record_domain_failure()` performs an unguarded `DomainSyncState` upsert after the distributed lock was released or lost, so a delayed failing worker can regress a newer `status="ok"` state committed by another worker.
- `DA-002`: `TaskWaiter.wait_for_tasks()` returns `success=True` when the returned task count merely matches the requested count without verifying that every requested `task-id` is explicitly present with a succeeded status (duplicate or unrelated IDs satisfy the count check).
- `DA-004`: `pager.py` returns `success=True, objects=[], total=0` for `total == 0` with non-empty items, accepts negative/bool/non-integer totals, and fast-returns non-paginated results whenever `total` is missing even when `from`/`to` markers or mid-listing state exist; typed full reloads then replace cache rows with an incomplete set.
- `DA-003` / `DA-006`: `show-domains` accepts malformed, contradictory, or missing `total` on page 1, and `_paginate_remaining_domains()` terminates on `page_offset >= total_domains` even when duplicate-heavy pages leave unique coverage below `total_domains`; `DomainService` then prunes cached domains via `replace_domains` from an incomplete listing.
- `DA-012`: `SessionCleaner._safe_int("")` coerces blank strings to `0`, `_is_discardable()` defaults omitted `changes`/`locks` counters to `0`, and duplicate-heavy `show-sessions` pages falsely complete pagination while accumulated `discard_targets` still execute against live sessions.
- `DA-016`: the active `WriteSession` overlay prefilter drops `case_insensitive=True` `names`/`uids` matches before the case-aware matcher can recover them.

Attack chains `CHAIN-02`, `CHAIN-03`, and `CHAIN-04` amplify these into cache pruning, live-session discards, and SID disclosure.

## What Changes

- Scrub `args_str` with `redact_sid(args_str, known_sids=known_sids)` once at the top of `_decode_run_script_tasks()` so every `RepositoryScriptExecutionOutcome.args` path (empty-`target_results` and normal) is scrubbed; verify no other constructor site passes unscrubbed `args`.
- Make `SyncCoordinator` failure recording lock-aware: record failures while still holding the distributed lock where possible, and guard post-release / lock-lost `DomainSyncState` persistence so it never regresses a newer `status="ok"` row (compare `prev.status` / `prev.synced_at` against the failing run start).
- Require exact requested task-ID coverage in `TaskWaiter.wait_for_tasks()` before returning `success=True`: for multiple IDs every requested `task-id` must appear with a succeeded status; for a single ID a returned `task-id` must match (legacy single-item mocks omitting `task-id` stay compatible). `INV-TASK-001` semantics (404 fast-fail, `task_partial_failure_indeterminate`) stay intact.
- Fail closed in `pager.py`: non-empty items with `total == 0` raise `_DiscontinuityError`; negative / bool / non-integer `total` rejected; the missing-`total` single-shot fast return is restricted to page 1 with no `from`/`to` markers and no established expected total; the existing final distinct-count reconciliation remains the terminal guard.
- Fail closed in domain discovery: detect malformed/contradictory/missing-but-suspect `total` on the first `show-domains` page and reconcile unique coverage after pagination (`len(seen_domain_keys) < total_domains` ⇒ `is_partial=True`), keeping `DomainService` on upsert-only persistence so `replace_domains` pruning never runs on incomplete discovery.
- Fail closed in `SessionCleaner`: blank/whitespace counters coerce to `None` (non-discardable), omitted `changes`/`locks` counters are non-discardable, empty or `offset >= total` termination only counts as complete when unique coverage matches `total`, and `discard_targets` execution is suppressed when pagination is incomplete.
- Thread `case_insensitive` from `ObjectQuery` / `ServiceQuery` through `query_with_overlay_pagination()` into `apply_typed_context_overlay()` so overlay `names`/`uids` prefilters apply case-insensitive matching when requested.

## Impact

- Affected specs: `transport-and-tls` (`REQ-TRANS-005`, `REQ-TRANS-006`), `sessions-and-mdm` (`REQ-SESS-021`, `REQ-SESS-022`, `REQ-SESS-024`), `cache-and-sync` (`REQ-CACHE-024`, `REQ-CACHE-036`), `gateway-execution` (`REQ-GWEXEC-013`).
- Affected contracts: none changed; `INV-SCRIPT-003` and `INV-TASK-001/002` already forbid these behaviors (the code becomes compliant, contracts unchanged).
- Affected code: `core/services/scripts/execution.py`, `core/services/sync/coordinator.py`, `adapters/checkpoint/task_waiter.py`, `adapters/checkpoint/pager.py`, `core/services/_domain_discovery.py`, `adapters/checkpoint/session_cleaner.py`, `core/services/_typed_cache_sync.py`, `core/services/_overlay_pagination.py`, `core/services/object_service.py`, `core/services/service_cache.py`.
- Breaking changes: none for public SDK signatures. Stricter validation only rejects responses that previously produced corrupt success results (fail-closed).
