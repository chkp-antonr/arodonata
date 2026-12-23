# Design: Audit Wave 1 – Core Security, Concurrency & Fail-Closed Pagination

## Context

Eight confirmed deep-audit findings (`DA-002`, `DA-003`, `DA-004`, `DA-006`, `DA-007`, `DA-008`, `DA-012`, `DA-016`) share one failure pattern: external Check Point responses (or cross-worker interleavings) that should be treated as untrusted are trusted enough to return success, prune caches, discard live sessions, or leak SIDs. Each fix below keeps the public API surface identical and only tightens internal decision logic (fail-closed), preserving all Class Contracts v2 boundaries.

## Goals / Non-Goals

**Goals**

- Every pagination, task-verification, failure-recording, and cleanup decision fails closed when server metadata is missing, contradictory, or duplicate-heavy.
- No post-lock-release write path can regress a newer `status="ok"` `DomainSyncState`.
- Explicit SIDs in `known_sids` are scrubbed from `RepositoryScriptExecutionOutcome.args` on every construction path.
- `WriteSession` overlay prefilters honor `query.case_insensitive`.

**Non-Goals**

- Wave 2/3 findings (`DA-005`, `DA-009`–`DA-011`, `DA-013`, `DA-015`, `DA-001`, `DA-014`, `DA-017`–`DA-023`) are explicitly out of scope.
- No public signature changes, no version bump, no contract YAML changes (existing `INV-SCRIPT-003`, `INV-TASK-001/002` already prohibit the observed behavior).

## Decisions

### D1 – DA-007: single scrub point for `args_str`

`_decode_run_script_tasks()` scrubs `args_str = redact_sid(args_str, known_sids=known_sids)` once on entry, before any `RepositoryScriptExecutionOutcome` construction. Both constructor sites (empty-`target_results` failure outcome and normal outcome) live in this one function, so a single top-of-function scrub covers them; the model-level `model_post_init` regex scrub remains as defense-in-depth. Regression: a bare explicit SID passed positionally and via `--sid <explicit>` never appears in `outcome.args`.

Alternative rejected: passing `known_sids` into the Pydantic model (models are pure data; scrubbing belongs at the decode boundary).

### D2 – DA-008: lock-aware failure recording (two mechanisms)

1. **Record while holding the lock**: `_run_locked_domain_sync()` gains an optional `record_failure` callback plus a `failure_ctx` flag dict. When the handler raises while the lock is still held (`heartbeat_error is None`), the failure is recorded inside the `async with self._lock_port.lock(...)` block before release under `asyncio.wait_for(..., timeout<=5s)` inside `_suppress(Exception)` (a slow failure-recording write can never itself extend the hold time enough to trip the same worker's heartbeat renewal), and `failure_ctx["recorded"] = True`. The outer `except Exception` path skips re-recording when the flag is set; the `_MidFlightLockLostError` path always records via the guarded path (lock already lost).
2. **Atomic guarded post-release persistence**: `_record_domain_failure()` gains `failure_run_started_at` and the slice's `distributed_lock_key`. When a key is supplied (post-release / lock-lost paths), persistence re-acquires the same domain-sync distributed lock with zero wait before the read-compare-upsert; a competing worker currently syncing holds the key, so `LockAcquisitionError` means "another worker owns the outcome" and the upsert is skipped (debug-logged) instead of racing its commit. When the key is re-acquired (or unavailable as port context), the timestamp guard applies: per `item_type`, if the persisted row has `status == "ok"` and `synced_at >= failure_run_started_at`, the upsert is skipped (a newer successful sync exists). The re-acquisition closes the check-then-act window because all cross-worker sync writers for the same slice serialize on the same `lock_key`; the timestamp guard remains as defense-in-depth for writers outside that key (and for clock-consistent single-host stores). `failed_domains` bookkeeping and the `DomainSyncFailedEvent` still happen (failure stays visible; only the state regression is prevented). Single-worker invariants are unchanged: a solo worker's prior `ok` rows always carry `synced_at` from earlier probes, strictly older than the current run start, and re-acquiring a free key succeeds.

Alternative rejected: compare-and-set inside the storage adapter – `SyncStatePort` is a port protocol and adding CAS semantics would widen eight ISP sub-protocols for one race; the coordinator owns sync-state transitions. Re-acquiring the *existing* distributed lock key is strictly simpler than port-level CAS (no schema, no port surface, same mutual-exclusion primitive the sync path already relies on), so this is not a rejection of the obvious simpler solution but the selection of an even simpler one.

### D3 – DA-002: exact task-ID coverage in `wait_for_tasks()`

Before the success return, compute the set of returned succeeded `task-id` strings. For `len(ids) > 1` every requested ID must be present; for `len(ids) == 1`, any returned `task-id` must equal `ids[0]` (a single-item response omitting `task-id` stays accepted for legacy mocks). Missing coverage continues polling with backoff (same as the existing short-count path) and eventually fails closed via `TaskTimeoutError`; it never returns `success=True`. `INV-TASK-001` 404 fast-fail and `task_partial_failure_indeterminate` paths are untouched.

Accepted trade-off (Gate A NOTE 7): all-succeeded responses missing requested IDs poll until `TaskTimeoutError` instead of failing fast with an indeterminate code. This is deliberate: the mission preserves `INV-TASK-001`'s existing indeterminate classification (which is keyed on failed peers) and a purely succeeded-but-incomplete payload is still legally a pre-registration race the server may resolve on a later poll; failing closed on timeout is correct, just slower.

### D4 – DA-004: fail-closed pagination metadata in `pager.py`

- `raw_total` validation: `bool`, unparseable, and negative values raise `_DiscontinuityError` (restart-once, then `paging_inconsistent`). Integer-valued floats (`5.0`) are accepted via `float.is_integer()`; fractional floats (`5.5`) are rejected; numeric strings are accepted only when they parse to exact integers (`"12"` yes, `"12.5"`/`"abc"` no).
- `page_total == 0` with non-empty `items` raises `_DiscontinuityError`; `page_total == 0` with empty `items` stays a legitimate empty listing.
- `raw_total is None`: the non-paginated single-shot fast return applies only on the first page (`offset == initial_offset`, `expected_total is None`), when both `raw_from` and `raw_to` are absent, **and** when the page is not full (`len(items) < limit`); otherwise (markers present, mid-listing, or a full page without `total` which is indistinguishable from a truncated first page) raise `_DiscontinuityError`. Gate A WARNING 1 confirmed this full-page window; the guard closes it consistently with the `show-domains` full-page heuristic (D5).
- The existing final distinct-count reconciliation (`len(collected) == expected_total - initial_offset`) remains the terminal guarantee for typed full reloads.

### D5 – DA-003 / DA-006: fail-closed `show-domains` page 1 + coverage reconciliation

In `discover_mds_domains()` after the successful first page, mark `is_partial=True` (with `partial_error`) when the reported `total` is malformed (bool / non-int / negative), contradictory (`total > 0` with empty `objects`, or `total == 0` with non-empty `objects`), or missing while `from`/`to` pagination markers are present or the page is full (`len(objects) == limit 500`). `coerce_total_domains()` keeps its fallback behavior for loop bounds. After `_paginate_remaining_domains()` terminates normally, reconcile `len(seen_domain_keys)` against `total_domains`; unique coverage below the advertised total returns `(True, ...)`. `DomainService` already routes `is_partial=True` to upsert-only persistence, so `replace_domains` pruning never sees an incomplete set.

### D6 – DA-012 + DA-003: fail-closed `SessionCleaner` counters and pagination

- `_safe_int("")` / whitespace-only strings return `None` (malformed, not zero).
- `_is_discardable()` reads `sess_obj.get("changes")` / `sess_obj.get("locks")` without defaulting; missing, blank, bool, or malformed counters yield `(False, None)`.
- Pagination loop: an empty page while `total_sessions` is known completes only when `len(seen_uids) >= total_sessions`, else truncated; `offset >= total_sessions` completes only when `len(seen_uids) >= total_sessions`, else truncated (duplicate-inflated offsets no longer prove completion).
- `discard_targets` execute only after `completed_pages` is reached; truncated runs (fetch failure, duplicate stall, page ceiling, coverage shortfall) skip all discards and return `False`, honoring `SCN-SESS-024-2` ("collect first, then mutate") and `SCN-SESS-021-3` ("warn and return `False` on truncation").

### D7 – DA-016: `case_insensitive` through the overlay prefilter

`apply_typed_context_overlay()` gains `case_insensitive: bool = False`; when `True`, `names`/`uids` membership tests compare lowercased values. `ObjectService.apply_context_overlay()` / `ServiceCacheService.apply_context_overlay()` forward the flag, and `query_with_overlay_pagination()` passes `query.case_insensitive`. Flat-kwarg paths (no typed query) keep the default `False`, matching `REQ-CACHE-036` non-goals.

Gate A WARNING 5 (SQL `LOWER()`/`arodonata_lower()` parity) was verified as a false positive for this seam: after an overlay merge, `query_with_overlay_pagination()` filters via the Python matcher `_matches_base_query()`, which itself folds with `str.lower()` on both sides; the overlay prefilter mirrors exactly that folding so prefilter and matcher cannot disagree. The SQL case-folding path only runs on cache queries where no overlay is merged, so no match-drop class is reintroduced.

## Risks / Trade-offs

- Stricter pagination/task verification converts previously "successful" incomplete results into `False`/indeterminate outcomes. This is the intended fail-closed trade-off; live-lab behavior for well-formed responses is unchanged, guarded by the existing regression suite.
- The D2 post-release persistence re-acquires the same distributed lock key, closing the read-compare-upsert race against any worker currently syncing the slice; the `synced_at` timestamp guard remains defense-in-depth and compares worker-local clocks – uniform naive-UTC timestamps (`config` invariant) plus the in-lock recording mechanism bound the residual skew window.
- `SessionCleaner` coverage is measured in unique session UIDs (`len(seen_uids) < total_sessions` per the audit mandate), so servers that report uid-less session rows will permanently classify cleanup as coverage-short and skip all discards (return `False` with a warning). Discards are the dangerous direction, so warn-and-skip is the correct fail-closed posture; a future wave may add a tuple fallback identity if live labs show this is common.

## External Assumptions

None (no `EA-*` registry additions). This change tightens internal trust decisions only; each Gate-A-flagged response-shape touchpoint is a defensive decision rather than a new server assumption:

- Full `show-domains` page without `total` treated as suspect (D5): fail-closed hardening of the already-registered listing behavior (precedent: `EA-S2` documents standalone-SMS `show-domains` shapes); no lab injection is required to enforce a stricter internal boundary.
- Full first pager page without `total` rejected (D4): refuses to *trust* an ambiguous shape (fail-closed), the opposite polarity of an EA (EAs register what the library relies the server to do; here the library refuses to rely on anything).
- Single-item `show-task` responses omitting `task-id` stay accepted (D3): explicit backward-compatibility concession for legacy offline mocks, never for multi-ID waits; live servers always echo `task-id` (precedent: `EA-011`, `EA-T2`).

## Adversarial Checklist

| Axis | Result |
| --- | --- |
| Fail-Closed | Core of the change: every modified decision path converts "unknown/contradictory metadata" from trust into failure (`_DiscontinuityError`, `is_partial=True`, truncated cleanup, non-success task wait, guarded state upsert), including the full-page-without-total window confirmed by Gate A WARNING 1. |
| Trust / Secret / Auth Boundary | `DA-007` closes the last unscrubbed `args` path with `known_sids`; no new secret surface; `redact_sid` remains the single scrubber; SIDs never enter logs or span attributes. |
| Concurrency / Cleanup / Idempotency | `DA-008` closes the post-release regression race (bounded in-lock recording + lock-re-acquired guarded upsert, idempotent repeat recording harmless); `DA-012` suppresses live discards under incomplete discovery; `TaskWaiter` keeps `INV-TASK-001` no-resend semantics. |
| Real Seam Verification | New regressions attach to the exact seams where the defects live: `paginate_objects` `PageCaller`, `TaskWaiter` `PollCallable`, `discover_mds_domains` execute-command callable, the existing live HTTP `server.handlers` SessionCleaner rig, a fake `LockPort` with a real `asyncio` interleaving, and SQLite-backed typed-cache/object/service stores. No new test module defines a hand-written `api_call` double, so `scripts/check_api_contract_doubles.py` (AST gate over `api_call` classes) is not entered; payloads mirror recorded `show-task`/`show-domains`/`show-sessions` JSON shapes. |
| ADR Trigger | Not required. Gate A WARNING 3 reviewed: D2 does not reject the obvious simpler solution; it selects lock re-acquisition on the existing `LockPort` primitive, which is simpler than the rejected port-level CAS. No public contract or isolation boundary changes; `INV-SCRIPT-003`, `INV-TASK-001/002`, `REQ-CACHE-*`/`REQ-SESS-*`/`REQ-TRANS-*` deltas only tighten compliance with existing invariants; contract YAMLs unchanged. |
