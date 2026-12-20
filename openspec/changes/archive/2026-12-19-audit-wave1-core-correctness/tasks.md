# Tasks: Audit Wave 1 – Core Correctness Remediation

## 1. Topology reconciler & scoring

- [x] 1.1 Narrow `reconciler.py` Phase 3 external skip to full-span default routes only (`prefix_len == 0` and `ip_first_int == 0` and `ip_last_int ==` per-version max), so non-default external live routes reach the `same_if_static_idx.covers(...)` check and emit `missing_in_topology` – verify: `uv run pytest tests/unit/test_topology_routing_defined_semantics.py` passes after task 1.2 de-masks the fixture.
- [x] 1.2 De-mask the `SCN-TOPO-044-1` fixture in `tests/unit/test_topology_routing_defined_semantics.py` (eth6 live route `zone="external"`, on an interface WITHOUT a covering full-span static entry so `covers()` cannot absorb it) and add an external `0.0.0.0/0` default-route skip case – verify: updated test passes with unchanged actionable counts and proves the external non-default route now emits `missing_in_topology` with `severity="warning"` / `is_actionable=True` while the default route adds no discrepancy.
- [x] 1.3 Move `has_live_routes` computation in `scoring.py::_build_effective_gateway_entries` below the annotation-`ignore` filter – verify: new unit test (all-ignored live routes → `has_live_routes=False`; surviving live route → `True`) marked `@pytest.mark.spec("SCN-TOPO-013-2")` passes.
- [x] 1.4 Make `_make_leader_error` in `route_collection.py` call `redact_sid(raw_leader_err, known_sids=known_sids)` unconditionally – verify: unit test with empty `known_sids` and a header-shaped SID in the raw leader error shows redaction applied, marked under `SCN-TOPO-028-3`.

## 2. WriteSession & context.py integrity

- [x] 2.1 Add `self._has_uncommitted_writes = False` (and checkpoint-stack clear, task 2.2) to `WriteSession.mark_publish_indeterminate()` – verify: unit test asserts dirty flag cleared + `PUBLISH_INDETERMINATE` state kept + no discard, marked `@pytest.mark.spec("SCN-SESS-028-2")`.
- [x] 2.2 Add single `_checkpoint_before_mutation` snapshot (+ captured guard): capture `_last_checkpoint` in `begin_mutation()` only on the `_pending_mutations` 0→1 transition, restore + clear in the `finish_mutation(presend_failed=True)` rollback branch, clear on success-drain to pending 0 and in `record_checkpoint_publish/discard`, `mark_published`, `mark_discarded`, `mark_publish_indeterminate` – verify: unit tests for (a) recorded in-block checkpoint + pre-send failure rollback restores it, (b) nested/concurrent A/B begins (success+presend, presend+presend) keep the outer value and stay O(1), marked `@pytest.mark.spec("SCN-SESS-028-4")`.
- [x] 2.3 Replace `suppress(asyncio.CancelledError)` in `_await_shielded_step()` drain windows with `pending_cancel` capture (pattern at L920-922) – verify: test injecting an outer `CancelledError` during the drain window sees it re-raised by `run_write_session_lifecycle`, marked `@pytest.mark.spec("SCN-SESS-028-3")`.
- [x] 2.4 Add exported `is_presend_failure(exc)` predicate (`isinstance(exc, TransportError) and not exc.request_sent`) in `core/context.py`; split the `adapters/checkpoint/client.py` combined `except (ServerIdentityError, RateLimitTimeoutError)` clause so `ServerIdentityError` keeps `presend_failed=False` while `RateLimitTimeoutError` uses the predicate (keeping re-raise + no-failover); route `client/lifecycle.py` through the same helper; delete dead `restore_clean_after_presend_failure()` – verify: unit tests for `RateLimitTimeoutError` → pre-send rollback (direct and nested `ArodonataClient`-over-`AMgmtClient` path), post-send `TransportError`/`ApiTimeoutError` → not pre-send, `ServerIdentityError` → confirmed-dirty, marked `@pytest.mark.spec("SCN-SESS-028-4")`; `uv run mypy src` clean.
- [x] 2.5 Add `session_uid: str | None = None` keyword to `open_api_write_session()`; when `None`, resolve via bare `show-session` **inside** the `run_write_session_lifecycle()` protected region (before yielding; `except ServerIdentityError: raise` before the broad `except Exception` fallback; fail-safe to `None` + warning log) and assign to the bound session – verify: `FileReplayApiMock`-based tests for self-discard checkpointing, resolution failure (stays `None`, no raise), and cancel-during-resolution asserting `logout_sid` was called, marked `@pytest.mark.spec("SCN-SESS-028-1")`; `scripts/service.py` caller keeps working (`uv run pytest tests/unit -k script`); EA-050 registered.

## 3. Session guard self-exclusion

- [x] 3.1 Resolve the guard session's own `uid` via `show-session` before `_discard_open_sessions()` and exclude by `uid` (fail-safe: warn + continue on resolution error) – verify: new unit test in `tests/unit/test_examples_and_guard.py` (importlib-loaded module) proves the guard session is never discarded and a foreign stale session still is, marked `@pytest.mark.spec("SCN-ITEST-027-1")`.

## 4. CPCRUD planner res_map guards

- [x] 4.1 Guard `res_map[req_name]` writes in `_planner_entity_steps.py` (both auto-name reuse branches) and `_planner_diff.py` (`_plan_value_conflict_action` reuse branch) with `if req_name:` – verify: regression test planning an unnamed conflicting spec shows no `""` key in `res_map`/`name_resolutions` and unaffected resolution for named specs, marked `@pytest.mark.spec("SCN-CPCRUD-022-4")`.

## 5. MCP live-quota effective-mode charging

- [x] 5.1 Restructure `_search_objects_impl` and `_query_objects_impl` scope handling into pass 1 (compute per-scope upgrades + final `eff_mode`, no side effects), pass 2a (charge `_enforce_live_quota_if_sync_required(..., eff_mode, ...)` for every scope with rollback of pre-charged slots on failure), and pass 2b (execute) – verify: regression tests for (a) stale scope under upgraded `eff_mode` charged, (b) uninitialized scope charged, (c) all-warm `"cache"` call charges nothing, (d) charge failure on scope N rolls back earlier charges before any execution, marked `@pytest.mark.spec("SCN-MCP-019-4")`.

## 6. Pager positional identity

- [x] 6.1 Thread `is_task_query` into item identity computation in `pager.py` and use positional identity (`__idx_{absolute_offset+idx}`, absolute server-side base offset at both the main pass and the boundary-window re-read) for task-query items lacking `uid`/`id` – verify: regression test with duplicate `(type, name)` uid-less task-query entries across pages completes without `paging_inconsistent`, a boundary-window overlap re-read does not double-count, and UID-based object-listing recovery test still passes, marked `@pytest.mark.spec("SCN-TRANS-006-5")`.

## 7. Reports cleanup & full quality rails

- [x] 7.1 Simplify the no-op ternary in `reports/models.py::RenderOptions._sanitize_options` to `str(v)` – verify: `uv run pytest tests/unit -k render` unchanged green.
- [x] 7.2 Run all quality rails in the worktree and fix any fallout – verify, zero failures: `uv run python docs/scripts/build_notebooklm_docs.py` (+ deterministic re-run + `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`), `uv run ruff check .`, `uv run ruff format --check .`, `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`, `uv run mypy src`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `uv run python scripts/check_external_assumptions.py`, `uv run python scripts/check_api_contract_doubles.py`, `uv run python scripts/check_contracts.py`, `uv run python scripts/check_outbound_boundary.py`, `./pytest.sh cov` (≥90% combined, ≥85% pure branch).

## Deferred verification

- [ ] EA-050: probe bare `show-session` (no `uid`) on the R82.x lab, pin the response fixture including the `uid` field, then flip the registry status to live-verified or schema-verified (config rule: every unverified EA listed in design.md needs a verification task naming its EA ID; deferred out of this change's live-lab scope).

## Workflow follow-up

- Run `/openspec-gate design` (or manual 5-axis adversarial audit if the gate is unavailable) after artifacts and remediate blockers.
- Run `/openspec-archive-change` for `audit-wave1-core-correctness` after all rails are green, then re-run OpenSpec validation + traceability + markdownlint + `build_notebooklm_docs.py`.
- Run `/openspec-gate pr` (or manual 5-axis PR audit) before reporting the Completion Receipt.
- Leave the worktree uncommitted (no commit, no push, no PR, no version bump, no CHANGELOG edit, no worktree deletion) per task instructions.
