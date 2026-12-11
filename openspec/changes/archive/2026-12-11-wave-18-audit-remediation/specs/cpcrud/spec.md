# Spec Delta

## ADDED Requirements

### Requirement: Strict Rule and Entity Identity, Accurate Where-Used Classification, Single-Discard Reporting, and Schema Consolidation

**ID**: REQ-CPCRUD-031\
**Intent**: Prevent named rule deletes and UID-addressed entity deletes/rollbacks from mutating unrelated rules/objects, classify HTTPS/Threat `where-used` references accurately, surface discard failures cleanly without double-discarding, and eliminate validator/schema bucket drift.\
**Non-goals**: Prohibiting intentional unnamed rule deletion when explicit traffic tuples are supplied (`REQ-CPCRUD-008`, `REQ-CPCRUD-023`).

CPCRUD SHALL enforce `strict_name` and explicit traffic fields on rule matching without deleting unnamed cleanup rules, enforce authoritative entity `uid` and `entity_type` checks, classify `https`/`threat` `where-used` accurately, emit single-discard failure warnings, and unify validator/schema bucket exclusivity.

#### Scenario: SCN-CPCRUD-031-1 — Named rule delete and action-only specs never delete unnamed cleanup or NAT rules

- **GIVEN** an access or NAT layer containing an unnamed `Any/Any/Any` cleanup rule alongside a named rule
- **WHEN** CPCRUD plans `delete` by `name` for a missing rule, or plans a verb-only `delete`/`set` without explicit `source`/`destination`/`service` or explicit rule `action`
- **THEN** `match_rule()` SHALL enforce `strict_name` on named `set`/`delete` operations and require explicit traffic fields before running traffic-tuple fallback
- **AND** unrelated unnamed cleanup or NAT rules SHALL NOT be matched or deleted

#### Scenario: SCN-CPCRUD-031-2 — Explicit entity UID lookups and virtual overlay reads enforce UID authority and entity_type parity

- **GIVEN** an object, service, or group step or inverse rollback specifying an explicit `uid`, or an active virtual overlay entry with `type="host"`
- **WHEN** `plan_object_step` / `plan_service_step` / `plan_group_step` or `_HybridStateReaderBase._get_entity_by_uid(entity_type="network", ...)` runs
- **THEN** entity planners SHALL NOT fall back to `get_*_by_name()` when the explicit `uid` is absent in state
- **AND** `_get_entity_by_uid()` SHALL return `None` when a local virtual overlay entry has a mismatched `entity_type`

#### Scenario: SCN-CPCRUD-031-3 — check_where_used classifies HTTPS/Threat references accurately and executor reports single discard failures

- **GIVEN** an object referenced in `https-rules` or `threat-prevention-rules` alongside a pending `WriteSession` virtual delete, or an executor session whose `discard` returns `success=False`
- **WHEN** `check_where_used` evaluates active references or `_execute_domain_batch()` cleans up
- **THEN** `_find_active_where_used_refs()` SHALL classify `https` and `threat` references under their real rulebase types rather than `"access"`
- **AND** `_execute_domain_batch()` SHALL attempt `discard` at most once per non-staged session, emit a SID-redacted warning `CPCRUDEvent` and `ApplyReport` warning on discard failure, and pass `known_sids` to `shielded_best_effort()`

#### Scenario: SCN-CPCRUD-031-4 — Validator, planner, and JSON schema share bucket exclusivity and GroupOperation parity

- **GIVEN** a template combining `targets`/`domains` with root buckets or `GroupOperation` using `ignore_warnings`/`set_if_exists`
- **WHEN** `TemplateValidator`, `compute_plan()`, or `checkpoint_ops_schema.json` validates the template
- **THEN** bucket exclusivity SHALL run uniformly before target expansion and `checkpoint_ops_schema.json` SHALL share `#/definitions/RuleListCell` and accept valid `GroupOperation` flags
