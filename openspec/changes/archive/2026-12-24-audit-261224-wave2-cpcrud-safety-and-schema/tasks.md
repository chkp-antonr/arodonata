# Tasks

## 1. Decompose `_planner_entity_steps.py` (`DA-030`)

- [x] 1.1 Extract `_find_active_where_used_refs()`, `_plan_delete_with_where_used()`, and rulebase-inference helpers from `src/arodonata/cpcrud/_planner_entity_steps.py` into `src/arodonata/cpcrud/_planner_where_used.py` (preserving re-exports in `_planner_entity_steps.py`), consolidate duplicated Global-prefix and auto-name resolution into shared helpers, and verify `uv run pytest tests/unit/test_wave5_domain_engines.py tests/unit/test_cpcrud_planner.py` passes with every `src/arodonata/cpcrud/*.py` `<= 700` LOC.

## 2. Harden Rule Matching Against Unnamed Cleanup Rules (`DA-004`)

- [x] 2.1 Fix `src/arodonata/cpcrud/rule_identity.py` `match_rule()` to compare `des_acc[:3]` against canonical `(("Any",), ("Any",), ("Any",))` and require at least one explicit traffic cell (`"source"`, `"destination"`, or `"service"`) before running access/HTTPS/threat traffic-tuple fallback.
- [x] 2.2 Add `@pytest.mark.spec("SCN-CPCRUD-031-1")` regression tests in `tests/unit/test_cpcrud_planner.py` covering `{"operation": "delete", "action": "Drop"}`, `{"operation": "set", "action": "Drop", "comments": "x"}`, and `{"operation": "present", "name": "NewRule", "action": "Drop"}` against an unnamed cleanup rule while preserving `SCN-CPCRUD-023-2` non-Any unnamed rule matching, and verify `uv run pytest tests/unit/test_cpcrud_planner.py`.

## 3. Close `CHAIN-02`: Auto-Name Conflict Guards (`DA-023`) & Schema Parity (`DA-009`)

- [x] 3.1 Update `src/arodonata/cpcrud/_planner_entity_steps.py` (`plan_object_step`, `plan_service_step`, `plan_group_step`) to fail closed with `Outcome.ERROR` when `target_create_name` is empty and to look up `get_object_by_name`/`get_service_by_name` by computed `auto_name` even without a value match, routing hits through `_plan_existing_object_diff()`/`_plan_existing_service_diff()` so `on_name_conflict` and `REQ-CPCRUD-025` inherited Global read-only protection apply consistently.
- [x] 3.2 Update `src/arodonata/cpcrud/checkpoint_ops_schema.json` to add `"pattern": "\\S"` to `name` on objects, services, and groups and relax `ObjectOperation`/`ServiceOperation` `anyOf` for auto-namable entity types with canonical value fields; add semantic verb and canonical value checks for unnamed operations in `src/arodonata/cpcrud/validator.py`.
- [x] 3.3 Remove `validate_schema=False` workarounds from `tests/unit/test_global_prefix_planner.py` and `tests/unit/test_global_prefix_env.py`, add `@pytest.mark.spec("SCN-CPCRUD-039-1")` and `@pytest.mark.spec("SCN-CPCRUD-039-2")` tests covering unnamed auto-named templates under default `validate_schema=True`, whitespace-only `"name": " "`, unnamed auto-name collisions (local & inherited Global), empty-name fail-closed errors, and rejected unnamed `delete`/`set`/non-auto-namable types, and verify `uv run pytest tests/unit/test_global_prefix_planner.py tests/unit/test_global_prefix_env.py tests/unit/test_cpcrud_validator.py tests/unit/test_cpcrud_planner.py`.

## 4. Staged Session Publish ADR-001 Indeterminate Classification (`DA-025`)

- [x] 4.1 Add `"publish_indeterminate"` to `_INDETERMINATE_PUBLISH_ERROR_CODES` in `src/arodonata/core/context.py`, update `run_on_adopted_staged_session()` in `src/arodonata/cpcrud/_executor_lifecycle.py` and `Executor._run_on_adopted_staged_session()` / `_stream_publish_staged_session_with_box()` in `src/arodonata/cpcrud/executor.py` to classify raw `BaseException`/`Exception` via `classify_publish_outcome()`, immediately invoke `invalidate_domain(mgmt_name, domain)` on `INDETERMINATE`/`PARTIAL_FAILURE` (guarding `CancelledError` so invalidation errors never mask cancellation), emit `error_code="publish_indeterminate"` on non-cancel indeterminate exceptions, and pop the `_staged_sessions` registry entry on indeterminate/cancelled publish to prevent ADR-001 discard/republish races.
- [x] 4.2 Add `@pytest.mark.spec("SCN-CPCRUD-035-2")` unit tests in `tests/unit/test_cpcrud_executor.py` covering `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, and `asyncio.CancelledError` during `publish_staged_session()` / `stream_publish_staged_session()`, and verify `uv run pytest tests/unit/test_cpcrud_executor.py`.

## 5. Fold Retry Warnings in `_fold_retry_report()` (`DA-019`)

- [x] 5.1 Update `_fold_retry_report()` in `src/arodonata/cpcrud/_executor_helpers.py` to extend `cumulative.warnings` with deduplicated, order-preserving warnings from `retry_rep.warnings`, and add a `@pytest.mark.spec("SCN-CPCRUD-039-3")` unit test in `tests/unit/test_cpcrud_executor.py` asserting that discard-failure warnings from a `retry_remaining` pass surface on top-level `ApplyReport.warnings`.

## 6. Deterministic Quality Rails Verification

- [x] 6.1 Run all 12 deterministic quality rails (`build_notebooklm_docs.py` + diff check, `ruff check`, `ruff format --check`, `markdownlint-cli`, `mypy src`, `pytest --cov`, `check_branch_coverage.py`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_api_contract_doubles.py`, `check_outbound_boundary.py`) and verify all `src/arodonata/cpcrud/*.py` modules remain `<= 700` LOC.

## Workflow follow-up

- Sync delta specs to `openspec/specs/cpcrud/spec.md` and archive `audit-261224-wave2-cpcrud-safety-and-schema` (preserving `.openspec.yaml`).
- Re-run `build_notebooklm_docs.py`, `markdownlint`, `openspec validate --all --strict`, and `check_spec_traceability.py`.
- Run `/openspec-gate pr` against `master_v2` and leave the verified worktree uncommitted for Tier 2 review.
