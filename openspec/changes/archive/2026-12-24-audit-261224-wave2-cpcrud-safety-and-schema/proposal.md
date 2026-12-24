# Proposal

## Why

Deep audit `2612241938` confirmed six CPCRUD safety, schema, and lifecycle defects (`DA-004`, `DA-009`, `DA-019`, `DA-023`, `DA-025`, `DA-030`, including compound chain `CHAIN-02`): a dead lowercase `'any'` guard in `match_rule()` allows action-only specs to delete or hijack unnamed `Any/Any/Any` cleanup rules; `checkpoint_ops_schema.json` rejects unnamed `REQ-CPCRUD-038` auto-naming templates while unnamed entity planning skips name-conflict/Global read-only checks and empty-name guards; staged session publishing erases ADR-001 indeterminate exceptions before classification and skips domain cache invalidation on `CancelledError` or non-default `ApiPort` adapters; `_fold_retry_report()` drops retry-pass warnings; and `_planner_entity_steps.py` sits at 689/700 LOC. Remediating these six findings closes `CHAIN-02`, restores fail-closed CPCRUD safety, and creates comfortable LOC headroom under `REQ-CPCRUD-037`.

## What Changes

- **Rule matching safety (`DA-004`)**: Fix the case-mismatched unnamed `Any/Any/Any` cleanup-rule guard in `match_rule()` to compare against canonical `"Any"` and require at least one explicit traffic cell (`source`, `destination`, or `service`) – not `action`/`rule_action` alone – before running access/HTTPS/threat traffic-tuple fallback.
- **Planner decomposition (`DA-030`)**: Extract `_find_active_where_used_refs()`, `_plan_delete_with_where_used()`, and rulebase-inference helpers from `_planner_entity_steps.py` into `_planner_where_used.py`, and consolidate duplicated Global-prefix, auto-name conflict lookup, and empty-name fail-closed logic across `plan_object_step()` and `plan_service_step()`.
- **Auto-name conflict & empty-name fail-closed guards (`DA-023`)**: Fail closed with `Outcome.ERROR` when `target_create_name` is empty across objects, services, and groups; look up existing objects/services by computed `auto_name` even when no IP/port value match exists and route hits through existing diff/conflict and `REQ-CPCRUD-025` inherited Global read-only checks; enforce `"pattern": "\\S"` on entity `name` fields in `checkpoint_ops_schema.json`.
- **Schema parity for auto-namable entities (`DA-009`)**: Relax `ObjectOperation` and `ServiceOperation` in `checkpoint_ops_schema.json` and add semantic validation in `validator.py` so unnamed `present`/`add` specs carrying canonical value fields (`host`, `network`, `address-range`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`) pass default `validate_schema=True`, while unnamed `delete`/`set`/`update` verbs and non-auto-namable types (`dns-domain`, `group`, `application-site`, `service-other`, `service-group`) remain rejected. Remove `validate_schema=False` workarounds from `test_global_prefix_planner.py` and `test_global_prefix_env.py`.
- **Staged publish ADR-001 indeterminate classification (`DA-025`)**: Add `"publish_indeterminate"` to `_INDETERMINATE_PUBLISH_ERROR_CODES` in `core/context.py`, classify raw `BaseException`/`Exception` via `classify_publish_outcome()` during staged session publish, immediately call `invalidate_domain()` on `INDETERMINATE`/`PARTIAL_FAILURE` (including `asyncio.CancelledError` before re-raising), and return `error_code="publish_indeterminate"` for non-cancel indeterminate exceptions.
- **Retry warning folding (`DA-019`)**: Merge deduplicated, order-preserving, SID-redacted `retry_rep.warnings` into `cumulative.warnings` in `_fold_retry_report()`.

## Capabilities

### New Capabilities

(None)

### Modified Capabilities

- `cpcrud`: Harden unnamed cleanup-rule matching (`REQ-CPCRUD-031`), enforce ADR-001 indeterminate classification on staged session publish (`REQ-CPCRUD-035`), and specify schema auto-naming parity, unnamed auto-name conflict/empty-name guards, and retry warning folding (`REQ-CPCRUD-039`).

## Impact

- **Affected modules**: `src/arodonata/cpcrud/rule_identity.py`, `src/arodonata/cpcrud/_planner_entity_steps.py`, `src/arodonata/cpcrud/_planner_where_used.py` (new), `src/arodonata/cpcrud/checkpoint_ops_schema.json`, `src/arodonata/cpcrud/validator.py`, `src/arodonata/cpcrud/_executor_lifecycle.py`, `src/arodonata/cpcrud/_executor_helpers.py`, `src/arodonata/cpcrud/executor.py`, `src/arodonata/core/context.py`.
- **Affected tests**: `tests/unit/test_cpcrud_planner.py`, `tests/unit/test_cpcrud_validator.py`, `tests/unit/test_cpcrud_executor.py`, `tests/unit/test_global_prefix_planner.py`, `tests/unit/test_global_prefix_env.py`, `tests/unit/test_wave5_domain_engines.py`.
- **External assumptions**: `EA-032` (indeterminate/partial `publish` task outcomes per `ADR-001`).
