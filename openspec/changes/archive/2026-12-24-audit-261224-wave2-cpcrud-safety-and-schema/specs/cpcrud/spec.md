# Spec Delta

## MODIFIED Requirements

### Requirement: Strict Rule and Entity Identity, Accurate Where-Used Classification, Single-Discard Reporting, and Schema Consolidation

**ID**: REQ-CPCRUD-031\
**Intent**: Prevent named rule deletes and action-only or `Any/Any/Any` specs from mutating unrelated rules/objects, classify HTTPS/Threat `where-used` references accurately, surface discard failures cleanly without double-discarding, and eliminate validator/schema bucket drift.\
**Non-goals**: Prohibiting intentional unnamed rule deletion when explicit non-Any traffic tuples are supplied (`REQ-CPCRUD-008`, `REQ-CPCRUD-023`).

CPCRUD SHALL enforce `strict_name`, require at least one explicit traffic cell (`source`, `destination`, or `service`) before access/HTTPS/threat traffic-tuple fallback, and skip unnamed `Any/Any/Any` cleanup rules; enforce authoritative entity `uid` and `entity_type` checks; classify `https`/`threat` `where-used` accurately; emit single-discard failure warnings; and unify validator/schema bucket exclusivity.

#### Scenario: SCN-CPCRUD-031-1 — Named rule delete and action-only specs never delete unnamed cleanup or NAT rules

- **GIVEN** an access, HTTPS, threat, or NAT layer containing an unnamed `Any/Any/Any` cleanup rule alongside a named rule
- **WHEN** CPCRUD plans `delete` by `name` for a missing rule, or plans a verb-only or action-only `delete`/`set`/`present` spec (carrying `action`/`rule_action` without explicit `source`/`destination`/`service`), or plans an `Any/Any/Any` traffic tuple against an unnamed rule
- **THEN** `match_rule()` SHALL enforce `strict_name` on named `set`/`delete` operations, require at least one explicit traffic cell (`source`, `destination`, or `service`) before running access/HTTPS/threat traffic-tuple fallback, and skip unnamed `Any/Any/Any` cleanup rules using canonical `"Any"` comparison
- **AND** unrelated unnamed cleanup or NAT rules SHALL NOT be matched, hijacked, or deleted while non-Any unnamed rule matching (`SCN-CPCRUD-023-2`) remains intact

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

### Requirement: Executor Staged Concurrency, ADR-001 Indeterminate Publish Safety, and Close Lifecycle

**ID**: REQ-CPCRUD-035\
**Intent**: Prevent double discard/logout, concurrent staged races, dead-SID retention, `ADR-001` publish-indeterminacy bugs, and missing `close()` cleanup.\
**Non-goals**: Discarding remote `keep_session=True` staged sessions during local `CPCRUDService.close()`.

`Executor` SHALL clean up failed staged registrations once, serialize staged publish/discard/eviction, notify SID logout on adopted cleanup, obey `ADR-001` on indeterminate `publish` (including staged publish exceptions and `CancelledError`, no discard race, invalidate cache, exclude whole domain from `retry_remaining`), avoid `assert self._last_*`, log redacted errors without suppressing `ServerIdentityError`, and provide idempotent `CPCRUDService.close()`.

#### Scenario: SCN-CPCRUD-035-1 — Failed staged registration cleans up once and concurrent staged finalization serializes

- **GIVEN** staged registration failure (missing `session_uid` or full registry) or concurrent `publish_staged_session()` / `discard_staged_session()` calls targeting the same `(mgmt_name, domain_key, session_uid)`
- **WHEN** `apply(no_publish=True, keep_session=True)` or concurrent staged calls execute
- **THEN** failed registration SHALL perform at most one `discard` and one `logout_sid` call, and capacity eviction SHALL skip `in_flight` keys while discarding/logging out evicted entries
- **AND** concurrent finalization for the same staged key SHALL fail closed without double-publishing or corrupting `_staged_sessions`, while failed adopted calls SHALL clear dead SIDs via `notify_sid_logged_out()`

#### Scenario: SCN-CPCRUD-035-2 — Indeterminate publish obeys ADR-001 and invalidates domain cache

- **GIVEN** a `publish` call during batch `apply()` or `publish_staged_session()` / `stream_publish_staged_session()` failing with `CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, or HTTP `502`/`503`/`504`
- **WHEN** `Executor` finalizes the domain batch (with or without `retry_remaining > 0`) or adopted staged session publish via the shared `classify_publish_outcome()` helper
- **THEN** `Executor` SHALL NOT invoke `_shielded_discard`, SHALL immediately call `invalidate_domain()` for the affected domain (including before re-raising `CancelledError`), SHALL exclude the entire indeterminate `(mgmt_name, dom_key)` from subsequent `retry_remaining` passes, and SHALL emit `error_code="publish_indeterminate"` (classified as `INDETERMINATE` by `classify_publish_outcome()`) when converting non-cancel indeterminate staged publish exceptions into `ApiCallResult`
- **AND** `apply()` and `publish_staged_session()` SHALL return the per-call result without relying on `assert self._last_*`

#### Scenario: SCN-CPCRUD-035-3 — CPCRUDService.close() is idempotent and preserves remote staged sessions

- **GIVEN** an `ArodonataClient` or `CPCRUDService` holding local `_staged_sessions` entries created with `keep_session=True`
- **WHEN** `await client.close()` or `await client.cpcrud.close()` executes under the staged registry lock
- **THEN** `CPCRUDService.close()` SHALL set `_closed = True` under lock before `_api.close()`, clear local SID tracking without issuing `discard` against intentionally kept remote staged sessions, prevent in-flight re-insertion, and be idempotent
- **AND** subsequent `plan()`, `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, and `discard_staged_session()` calls on the closed service SHALL fail closed

## ADDED Requirements

### Requirement: Unnamed Auto-Namable Schema Parity, Auto-Name Conflict Guards, and Retry Warning Folding

**ID**: REQ-CPCRUD-039\
**Intent**: Align CPCRUD schema validation with auto-naming, enforce auto-name conflict guards, and preserve retry warnings.\
**Non-goals**: Unnamed creation for non-auto-namable types or changing `NamingPrefixes` defaults (`REQ-CPCRUD-038`).

Default schema validation SHALL accept unnamed `present`/`add` auto-namable specs with canonical values while rejecting blank names and invalid unnamed verbs/types; planning SHALL fail closed on empty names and enforce conflict/Global guards on auto-names; retries SHALL fold warnings.

#### Scenario: SCN-CPCRUD-039-1 — Default schema validation accepts unnamed auto-namable specs and rejects whitespace-only names or invalid unnamed verbs/types

- **GIVEN** CPCRUD templates validated under default `validate_schema=True` containing unnamed `present`/`add` specs for `host`, `network`, `address-range`, `service-tcp`, `service-udp`, `service-icmp`, and `service-icmp6` with canonical value fields, versus templates with whitespace-only `"name": " "`, unnamed `delete`/`set`/`update` operations, or unnamed `dns-domain`/`group`/`application-site`/`service-other`/`service-group` operations
- **WHEN** `validate_template()` or `CPCRUDService.plan()` executes with default `validate_schema=True`
- **THEN** valid unnamed auto-namable `present`/`add` specs SHALL pass schema and semantic validation without requiring `validate_schema=False`
- **AND** whitespace-only `name` values, unnamed `delete`/`set`/`update` operations, and unnamed non-auto-namable entity types SHALL fail validation

#### Scenario: SCN-CPCRUD-039-2 — Unnamed auto-named entities enforce name-conflict policy, inherited Global read-only protection, and empty-name fail-closed guards

- **GIVEN** an unnamed `host` or `service-tcp` spec whose computed auto-name (with or without `global_object_prefix`) collides with an existing local or inherited Global entity holding a different IP/port value, OR an unnamed non-auto-namable spec reaching entity planning with an empty target name
- **WHEN** `CPCRUDService.plan()` plans the operation
- **THEN** planning SHALL look up the existing entity by computed `auto_name` even when no value match exists and route the collision through `on_name_conflict` (`error`/`reuse`/`update`) and `REQ-CPCRUD-025` inherited Global read-only protection
- **AND** any object, service, or group step whose resolved `target_create_name` is empty SHALL fail closed with `Outcome.ERROR` rather than emitting `add-<type>` with `name=""`

#### Scenario: SCN-CPCRUD-039-3 — Retry pass discard-failure warnings fold into cumulative ApplyReport.warnings

- **GIVEN** a `CPCRUDService.apply(..., retry_remaining=1)` run whose retry pass encounters a failed session `discard` and records a SID-redacted warning on the retry pass report
- **WHEN** the executor folds the retry pass report into the cumulative `ApplyReport`
- **THEN** top-level `ApplyReport.warnings` SHALL include the deduplicated SID-redacted warnings from `retry_rep.warnings` in order
