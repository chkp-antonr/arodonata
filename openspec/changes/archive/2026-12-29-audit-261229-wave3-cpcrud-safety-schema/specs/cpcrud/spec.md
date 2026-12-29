# Spec Delta: cpcrud

## MODIFIED Requirements

### Requirement: Two-Axis Conflict Resolution and Idempotent Planning

**ID**: REQ-CPCRUD-003\
**Intent**: Produce deterministic, side-effect-free execution plans that resolve name and value conflicts safely and fail closed on state-read errors.\
**Non-goals**: Opening write sessions or mutating Check Point state (handled during plan execution).

`CPCRUDService.plan()` SHALL record a `sid`-redacted `DomainStamp` per domain before state lookups, inspect domain state via an isolated per-run cache-first view gated by domain head freshness while maintaining intra-plan virtual overlay coherency across creations, updates, renames, and deletions, enforce the CPCRUD `type` allowlist and unique operation `id`s, evaluate `NameConflictPolicy` and `IpConflictPolicy`, compute `FieldChange` diffs, and return a deterministic `Plan`.

#### Scenario: SCN-CPCRUD-003-1 — Re-planning an already-applied template yields UNCHANGED or REUSE

- **GIVEN** a target domain where all desired objects, services, and rules already exist with matching attributes
- **WHEN** `CPCRUDService.plan(template)` runs against that domain
- **THEN** every `PlannedAction` SHALL have `Outcome.UNCHANGED` or `Outcome.REUSE`
- **AND** executing the resulting `Plan` in `apply()` SHALL require zero API write operations

#### Scenario: SCN-CPCRUD-003-2 — Value conflict with create_new auto-names object using NamingPrefixes

- **GIVEN** `on_ip_conflict="create_new"` is active
- **WHEN** a host, network, address-range, or service operation encounters an IP, subnet, range, or port/protocol match under a different name
- **THEN** `CPCRUDService.plan()` SHALL generate a convention-compliant name using `NamingPrefixes` (`Host_`, `Net_`, `IPR_`, `TCP_`, `UDP_`, `ICMP_` by default)

#### Scenario: SCN-CPCRUD-003-3 — Failed state lookup produces ERROR action rather than false CREATE

- **GIVEN** a domain where `show-last-published-session` fails, or a cache or API lookup (`dns-domain` leading-dot retry, name/IP lookup, service listing, rulebase read, or `where-used`) fails or returns `paging_inconsistent`
- **WHEN** `CPCRUDService.plan(template)` evaluates operations in that domain
- **THEN** it SHALL NOT treat the failure as "not found"
- **AND** it SHALL plan an `Outcome.ERROR` action (`lookup failed, nothing planned (re-plan to retry): ...`) with `sid`-redacted details
- **AND** it SHALL execute zero writes for that action and mark dependent actions as `skipped_dependency`

#### Scenario: SCN-CPCRUD-003-4 — Cache-first object and service lookups gated by exact domain head stamp

- **GIVEN** a target domain whose head `DomainStamp` (`last_published_at` and `last_session_uid`) was read at the start of `CPCRUDService.plan()`
- **WHEN** `plan()` looks up a `host`, `network`, `address-range`, `dns-domain`, `group`, or service
- **THEN** it SHALL read from the cached object or service store ONLY while the domain's stored sync state for that specific `(scope, item_type)` matches `DomainStamp.last_published_at` and `DomainStamp.last_session_uid`
- **AND** it SHALL fall back to live API queries otherwise

#### Scenario: SCN-CPCRUD-003-5 — Duplicate template operation IDs or unknown object types rejected

- **GIVEN** a template containing two operations with the same `id` or an `object_type` outside the canonical CPCRUD allowlist
- **WHEN** `CPCRUDService.plan(template)` runs
- **THEN** it SHALL raise `ValidationError` (or record a validation failure) rather than silently overwriting action results or constructing arbitrary `show-<type>` / `add-<type>` commands

#### Scenario: SCN-CPCRUD-003-6 — Intra-plan virtual overlay coherency across same-template updates, renames, and deletions

- **GIVEN** a template containing multiple sequential operations targeting the same `group`, `service-group`, network object (`host`, `network`, `application-site`, `dns-domain`), or service (`service-tcp`, `service-icmp`)
- **WHEN** an earlier step updates attributes, members, or name (`new-name`) or deletes an entity, and a subsequent step in the same `plan()` run looks up, modifies, deletes, or checks value conflicts against that entity or its prior/new values
- **THEN** `Planner` and `HybridStateReader` SHALL reflect the post-update model (including `group` and `service-group` members/metadata, object/service values, and renamed names) or deletion tombstone in the virtual overlay
- **AND** same-template updates or deletions of an earlier `CREATE` SHALL emit valid wire `"name"` identifiers instead of synthetic `"planned:"` UIDs
- **AND** a `set` targeting a virtually deleted entity SHALL fail closed with `Outcome.ERROR`, while a repeat identical update SHALL yield `Outcome.UNCHANGED`

#### Scenario: SCN-CPCRUD-003-7 — Collision-Disambiguated Synthetic UIDs Keep Rename-Recreation Overlays Coherent

- **GIVEN** a template that creates a rule `R1` in a layer, renames it to `R2`, creates a second rule named `R1` in the same plan, and then updates `R2` (or the entity equivalent `add H1` -> `rename H1->H2` -> `add H1` -> `set H2`)
- **WHEN** `Planner.decide()` allocates synthetic `planned:` UIDs and merges the intra-plan virtual overlay
- **THEN** the second creation SHALL receive a deterministic `#N`-suffixed synthetic UID that collides with no recorded virtual or deleted overlay UID, and non-colliding synthetic UIDs SHALL remain byte-identical
- **AND** both the renamed `R2`/`H2` and the recreated `R1`/`H1` SHALL stay visible in overlays and `depends_on` SHALL reference the exact owning `CREATE` action registered from the actually created virtual UID instead of a reconstructed `planned:<type>:<name>` key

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
- **AND** the NAT traffic-tuple fallback SHALL treat `method` alone as no explicit traffic field and SHALL skip unnamed `NatRuleEntry` rules whose tuple equals the `Any/Any/Any` + `Original/Original/Original` default, while unnamed hide-NAT rules with an explicit non-`Original` translated target remain matchable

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

### Requirement: Hardened Staged Session Lifecycle, Provenance, and Placeholder-Free Rollback

**ID**: REQ-CPCRUD-015\
**Intent**: Prevent dedicated session leaks, stale staged publishes, synthetic UID leaks in rollback templates, and dead provenance checks in staged CPCRUD workflows.\
**Non-goals**: Base staged session registry persistence (`REQ-CPCRUD-011`) or compensating rollback ordering (`REQ-CPCRUD-012`).

`CPCRUDService` SHALL shield staged-session `logout_sid` cleanup under cancellation and `ServerIdentityError`, verify domain-head freshness before publishing staged sessions, align `arodonata*` session provenance checks with `REQ-CPCRUD-011`, strip synthetic `planned:` UIDs from rollback `UPDATE` operations, and restore parent-group memberships and `service-group` rollbacks accurately.

#### Scenario: SCN-CPCRUD-015-1 — Staged session cleanup shields cancellation and verifies head staleness before publish

- **GIVEN** an active or adopted staged `CPCRUDService` session (`publish_staged_session`, `discard_staged_session`, or `execute(..., keep_session=True)`)
- **WHEN** `asyncio.CancelledError` or `ServerIdentityError` interrupts registration, adoption, publish, or discard, OR the domain published head changed since staging
- **THEN** temporary/owned sessions SHALL be logged out via shielded `logout_sid` cleanup without leaking open Check Point sessions
- **AND** `publish_staged_session` SHALL reject stale domain heads when `allow_stale=False` and enforce consistent `arodonata*` provenance rules

#### Scenario: SCN-CPCRUD-015-2 — Rollback templates strip synthetic planned UIDs and invert group/service-group mutations

- **GIVEN** a CPCRUD plan that creates and subsequently updates an entity in the same run (`planned:<type>:<name>`), modifies group memberships, or modifies a `service-group`
- **WHEN** `CPCRUDService.inverse()` generates a compensating rollback template
- **THEN** rollback `UPDATE` operations SHALL omit synthetic `planned:` UIDs rather than emitting placeholder identifiers
- **AND** group and `service-group` rollbacks SHALL restore prior parent-group memberships and route `service-group` inversions to the group inverter

#### Scenario: SCN-CPCRUD-015-3 — Evicted staged cleanup is cancel-resilient, failed registrations discard once, and aborted registrations leave no ghost entries

- **GIVEN** capacity eviction, `overflow_rejected`, or missing-`session_uid` staged registration where `asyncio.CancelledError` or `ServerIdentityError` fires during the evicted-entry `discard`
- **WHEN** `StagedRegistryGuard.register_and_evict()` or the unguarded `_register_staged_session()` fallback finalizes the registration
- **THEN** `discard` (with SID-redacted failure warnings logged inside the step) and `logout_sid` SHALL run via `run_cancel_resilient_cleanup()` and `clear_sid()` SHALL always execute afterwards
- **AND** the overflow and missing-`session_uid` paths SHALL mark staged cleanup completed in a `finally` block and clear the write-session SID so `cleanup_executor_write_session()` never issues a second `discard`
- **AND** an aborted registration SHALL pop the fresh key from the registry and `staged_sessions` under the staged lock and clear the new entry's SID, leaving zero ghost entries holding dead SIDs

### Requirement: Strict Fail-Closed CPCRUD Input, Position, Schema, and Diff Validation

**ID**: REQ-CPCRUD-034\
**Intent**: Reject `bool`-as-`int`, non-`bool` flags, invalid rule positions, invalid `Executor` args, blank `members`, and `{add, remove}` conflicts.\
**Non-goals**: Altering valid schema-conforming CPCRUD templates or disjoint incremental deltas.

CPCRUD SHALL fail closed with `ValidationError` or `DiffSafetyError` before executing API mutations on invalid integers (`bool`, out-of-range `icmp-type`/`icmp-code`/`session-timeout`/`retry_remaining`), non-finite/non-positive `timeout`, blank/NUL `mgmt_name`/`session_uid`, non-`bool` flags, invalid `resolve_rule_position()` inputs, blank `members`/`groups` items, bool-as-`port`/`protocol` service fields, or `{add, remove}` intersections (including `application-site` `url-list`).

#### Scenario: SCN-CPCRUD-034-1 — Bool-as-int, numeric bounds, non-bool flags, and position validation fail closed

- **GIVEN** a CPCRUD spec, inverse template, or rule position supplying `True`/`False` for integer fields, out-of-range `icmp-type`/`icmp-code` (`0..255`) or `session-timeout` (`< 0`), non-`bool` values such as `"false"` for boolean flags (`enabled`, `*_negate`, `is-sub-domain`, `urls-defined-as-regular-expression`, `ignore-warnings`, `set-if-exists`, `match-for-any`), or invalid positions (`0`, `-1`, `"²"`, `"custom-anchor"`, `["unexpected"]`, unknown dict keys, empty anchors)
- **WHEN** `resolve_rule_position()`, `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `compute_rule_diff()`, `Planner.decide()`, or `build_inverse_template()` runs
- **THEN** the engine SHALL raise `ValidationError` before issuing any API mutation
- **AND** valid `"top"`, `"bottom"`, ASCII positive ints/strings (`>= 1`), and single-key `{top|bottom|above|below: non-blank str}` anchors SHALL succeed

#### Scenario: SCN-CPCRUD-034-2 — Executor rejects invalid retry_remaining, timeout, mgmt_name, and session_uid

- **GIVEN** calls to `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, or `discard_staged_session()` with `retry_remaining=True`/`-1`/`1.5`, `timeout=True`/`0`/`-5`/`nan`/`inf`, or blank/NUL `mgmt_name` or `session_uid`
- **WHEN** `CPCRUDService` or `Executor` validates arguments
- **THEN** it SHALL raise `ValidationError` immediately without opening a session or calling `ApiPort`

#### Scenario: SCN-CPCRUD-034-3 — Blank members and contradictory add/remove deltas fail closed

- **GIVEN** a template or diff containing `members` with empty/whitespace-only items (including `add`/`remove`) or an incremental `{add: [X], remove: [X]}` overlap on `members` or a rule list cell
- **WHEN** `validate_template()`, `compute_object_diff()`, or `compute_rule_diff()` evaluates the input
- **THEN** `checkpoint_ops_schema.json` (`minLength: 1`, `pattern: "\\S"`) and `validate_template()` SHALL reject blank/whitespace `members`
- **AND** diff computation SHALL raise `DiffSafetyError` when `{add, remove}` items overlap on the same normalized target

#### Scenario: SCN-CPCRUD-034-4 — Contradictory or blank url-list deltas, blank CREATE groups, and bool-as-port/protocol fail closed across validator, differ, planner, and schema

- **GIVEN** an `application-site` with `url-list={'add': [X], 'remove': [X]}` (case- or regex-equivalent) or a blank entry in a `url-list` list/`add`/`remove`, a host/service/group CREATE with whitespace-only `groups` items, or a service spec carrying `port=True` or `ip-protocol=True`
- **WHEN** `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `Planner.decide()`, or `CPCRUDService.plan(..., validate_schema=False)` processes the input
- **THEN** `DiffSafetyError` or `ValidationError` SHALL be raised before any API mutation, prohibiting silent add-over-remove `url-list` resolution and `'True'` port/protocol coercion
- **AND** `checkpoint_ops_schema.json` SHALL reject blank `groups`, `uid`, `IncrementalListDelta`, and `RuleListCell` items via shared non-blank `$defs`

### Requirement: CPCRUDService v2 Contract, Wave-5 Module Bounds, and Property Invariants

**ID**: REQ-CPCRUD-037\
**Intent**: Upgrade `CPCRUDService` to contract schema v2, keep every `cpcrud` module `<= 700` LOC under dynamic discovery, and enforce invariants via Hypothesis.\
**Non-goals**: Breaking any `MMP_v2`, `FPCR_v2`, or `MMP` public signature or legacy `CPCRUDService` constructor attribute.

`openspec/contracts/CPCRUDService.yaml` SHALL conform to schema v2 (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`). Every module discovered by `sorted((src/arodonata/cpcrud).glob("*.py"))` SHALL stay `<= 700` LOC with unchanged `@traced` identities and re-exports, backed by Hypothesis property suites; the LOC gate SHALL discover the cpcrud set dynamically (while continuing to check the `rulebase/` and `reports/` modules).

#### Scenario: SCN-CPCRUD-037-1 — Contract v2, Wave-5 LOC, @traced, and downstream seams pass

- **GIVEN** the updated `CPCRUDService.yaml` v2 contract and the decomposed `cpcrud` private helper
  modules (`_validation.py`, `_executor_lifecycle.py`, `_differ_*.py`, `_expressions_*.py`)
- **WHEN** `scripts/check_contracts.py`, `test_wave5_domain_engines.py`, and
  `test_architecture_boundaries.py` run
- **THEN** every module discovered under `src/arodonata/cpcrud/*.py` SHALL be `<= 700` LOC
  (including `differ.py` and `expressions.py` and all `_differ_*`/`_expressions_*` siblings), all
  `@traced` qualnames/modules and public re-exports of `arodonata.cpcrud.differ`,
  `arodonata.cpcrud.expressions`, and `arodonata.cpcrud` SHALL match identically, and all v2
  contract invariants SHALL be covered by matching tests

#### Scenario: SCN-CPCRUD-037-2 — Hypothesis suites verify CPCRUD state machine and fail-closed validation

- **GIVEN** randomized staged-session sequences, publish/discard races, indeterminate publish
  faults, and invalid validation inputs
- **WHEN** `tests/property/test_cpcrud_state_machine.py` and
  `tests/property/test_cpcrud_validation_invariants.py` execute
- **THEN** `INV-CPCRUD-001` through `INV-CPCRUD-004` SHALL hold across all generated sequences with
  zero leaked locks, zero `ADR-001` retries, and zero API mutations on invalid inputs

#### Scenario: SCN-CPCRUD-037-3 — Shared non-group entity planning skeleton and consolidated JSON schema `$defs`

- **GIVEN** the decomposed `_planner_entity_steps.py` and `checkpoint_ops_schema.json`
- **WHEN** `test_wave5_domain_engines.py` inspects module LOC, planner delegation, and schema definitions
- **THEN** `plan_object_step()` and `plan_service_step()` SHALL both delegate to one shared `_plan_non_group_entity_step()` coordinator and `_planner_entity_steps.py` SHALL stay below the 700-LOC cap
- **AND** the schema SHALL define `NonBlankString`, `MembersCell`, `UrlListCell`, and `GroupRefList` under `definitions` and reference them via `$ref` from every `ObjectOperation`, `ServiceOperation`, `GroupOperation`, and `RuleOperation` copy of `members`, `url-list`, `groups`, `uid`, and `RuleListCell`
