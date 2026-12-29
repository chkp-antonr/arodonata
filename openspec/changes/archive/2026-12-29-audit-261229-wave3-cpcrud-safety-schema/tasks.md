# Tasks: Audit Remediation Wave 3 – CPCRUD Staged Safety, NAT Matching & Schema Guards

## 1. Cancel-Resilient Staged Cleanup (`DA-009`)

- [x] 1.1 Rewrite `_discard_and_logout_staged_info()` in `src/arodonata/cpcrud/_executor_helpers.py` to run the redacted-warning `discard` step and `logout_sid` via `run_cancel_resilient_cleanup()` with `info.clear_sid()` in a `finally` block.
- [x] 1.2 In `StagedRegistryGuard.register_and_evict()` (`src/arodonata/cpcrud/_executor_lifecycle.py`), set `cleaned_up_ref[0] = True` in a `finally` block on the `overflow_rejected` path, collect evicted entries and clean them up under cancel-resilient semantics, and on any escaping `BaseException` pop `st_key` from the registry and `staged_info` from `staged_sessions` under lock and call `staged_info.clear_sid()` before re-raising.
- [x] 1.3 In `cleanup_executor_write_session()` (`src/arodonata/cpcrud/_executor_lifecycle.py`), clear `ws.clear_sid()` (returning early) when `staged_cleanup_done=True` so a second `discard` can never be issued, and in `src/arodonata/cpcrud/_executor_staged.py` set `cleaned_up_ref[0] = True` in a `finally` block on the missing-`session_uid` path.
- [x] 1.4 Restructure the unguarded `_register_staged_session()` fallback in `src/arodonata/cpcrud/_executor_pass.py` to collect evicted entries, clean them up under cancel-resilient semantics with the same ghost-entry rollback, and mark the overflow path cleaned-up in a `finally` block.
- [x] 1.5 Add regression tests in `tests/unit/test_cpcrud_executor.py` under `@pytest.mark.spec("SCN-CPCRUD-015-3")` injecting `CancelledError` and `ServerIdentityError` during eviction, overflow, and missing-UID discard (logout + `clear_sid` always run, exactly one discard, zero ghost entries).

## 2. NAT Catch-All Hijacking Guard (`DA-004`)

- [x] 2.1 In `src/arodonata/cpcrud/rule_identity.py::match_rule()`, remove `"method"` from `has_nat_traffic_fields` and skip unnamed `NatRuleEntry` rules when `des_nat[:6] == ("Any", "Any", "Any", "Original", "Original", "Original")`.
- [x] 2.2 Add regression tests in `tests/unit/test_cpcrud_planner.py` under `@pytest.mark.spec("SCN-CPCRUD-031-1")` proving method-only and `Any/Any/Any` unnamed NAT specs do not match an unnamed default catch-all NAT rule while explicit non-`Original` tuple matching of unnamed hide-NAT rules remains intact.

## 3. Sibling `REQ-CPCRUD-034` Fail-Closed Guards (`DA-022`)

- [x] 3.1 In `src/arodonata/cpcrud/_differ_objects.py::_compute_url_list_diff()`, reject blank `url-list` entries (list, `add`, and `remove`) with `DiffSafetyError` and call `check_no_contradictory_delta("url-list", add_keys, rem_keys)` on `normalize_app_site_url_key()`-normalized keys.
- [x] 3.2 In `src/arodonata/cpcrud/validator.py`, extend `_validate_incremental_add_guards()` to reject `application-site` adds carrying `url-list.remove` and run it for `application-site` items in `_check_bucket()`.
- [x] 3.3 In `src/arodonata/cpcrud/_planner_helpers.py`, validate CREATE `groups` via `validate_member_items("groups", …)` in `_append_common_create_metadata()` and reject `isinstance(val, bool)` `port`/`protocol` in `_build_add_service_payload()`; reject bool `port`/`protocol`/`ip-protocol` in `compute_service_diff()` (`src/arodonata/cpcrud/differ.py`) and `plan_service_step()` (`src/arodonata/cpcrud/_planner_entity_steps.py`).
- [x] 3.4 In `src/arodonata/cpcrud/checkpoint_ops_schema.json`, enforce `minLength: 1` + `pattern: "\\S"` on `groups` and `IncrementalListDelta` items (via the shared `$defs` from task 4.2).
- [x] 3.5 Add regression tests in `tests/unit/test_cpcrud_differ.py` and `tests/unit/test_cpcrud_validator.py` under `@pytest.mark.spec("SCN-CPCRUD-034-4")` covering contradictory/blank `url-list` deltas (diff + validator + schema), whitespace-only CREATE `groups`, and bool `port=True`/`ip-protocol=True` via `compute_service_diff()`, `plan(..., validate_schema=False)`, and direct add-payload construction.

## 4. Shared Entity Skeleton & JSON Schema `$defs` (`DA-026`)

- [x] 4.1 Extract `_plan_non_group_entity_step()` in `src/arodonata/cpcrud/_planner_entity_steps.py` (lookup, existing-diff, delete, missing-set, value-conflict, auto-name collision, and create assembly skeleton) and delegate `plan_object_step()`/`plan_service_step()` to it via callbacks, keeping the module well below 700 LOC.
- [x] 4.2 Add `NonBlankString`, `MembersCell`, `UrlListCell`, and `GroupRefList` definitions to `src/arodonata/cpcrud/checkpoint_ops_schema.json` and reference them via `$ref` from `ObjectOperation`, `ServiceOperation`, `GroupOperation`, and `RuleOperation` (`members`, `url-list`, `groups`, `uid`, `RuleListCell`, `IncrementalListDelta`).
- [x] 4.3 Add a structural test in `tests/unit/test_wave5_domain_engines.py` under `@pytest.mark.spec("SCN-CPCRUD-037-3")` asserting both planners delegate to the shared coordinator, the LOC margin, and that the four `$defs` exist with no inline `members`/`url-list`/`groups` copies remaining.

## 5. Collision-Free Synthetic `planned:` UIDs (`DA-029`)

- [x] 5.1 Add `allocate_entity_uid()` / `allocate_rule_uid()` helpers to `HybridStateReader` (`src/arodonata/cpcrud/state_reader.py`) that keep non-colliding base UIDs and append deterministic `#N` suffixes on collision against recorded virtual/deleted UIDs.
- [x] 5.2 Use the allocators in `_plan_create_entity()` (`src/arodonata/cpcrud/_planner_diff.py`) and `_plan_rule_create()` (`src/arodonata/cpcrud/_planner_rule_steps.py`), carry the allocated UID in the `CREATE` action `target_uid`, and delete the `planned:{type}:{name}` reconstruction from `_record_action_outcome()` (`src/arodonata/cpcrud/_planner_entity_steps.py`).
- [x] 5.3 Add regression tests in `tests/unit/test_cpcrud_planner.py` under `@pytest.mark.spec("SCN-CPCRUD-003-7")` for the intra-plan rules chain `CREATE 'R1' → rename 'R1'→'R2' → CREATE 'R1' → set 'R2'` and the entities chain `CREATE 'H1' → rename 'H1'→'H2' → CREATE 'H1' → set 'H2'` (both rules survive overlays, dependency edges point at the owning CREATE).

## 6. Governance & Quality

- [x] 6.1 Sync `openspec/specs/cpcrud/spec.md` deltas, run all deterministic rails (ruff, mypy, markdownlint, openspec validate, traceability, contracts, EA, doubles, outbound boundary, NotebookLM determinism), and the pytest + branch-coverage gate.
