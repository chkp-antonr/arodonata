# Spec Delta

## ADDED Requirements

### Requirement: Layer-Isolated Where-Used Overlays, Exclusive Template Buckets, No-Publish Retry Safety, and Discard Visibility

**ID**: REQ-CPCRUD-030\
**Intent**: Prevent cross-layer rule-deletion overlay false positives, silent drops of mixed CPCRUD template buckets, fragmented `no_publish` retry sessions, reverse-rename oscillation, empty-section anchor drift, and silent discard failures.\
**Non-goals**: Changing single-bucket template semantics (`REQ-CPCRUD-006`) or publish-mode retry loops (`REQ-CPCRUD-010`).

CPCRUD `check_where_used` SHALL isolate rule-deletion overlays by UID and `(rulebase_type, layer)`, template validation/planning SHALL reject mixed buckets while `build_inverse_template()` emits only `operations`, `compute_rule_diff()` SHALL remain idempotent on applied renames, `retry_remaining > 0` with `no_publish=True` SHALL be rejected, and failed discards SHALL stay visible.

#### Scenario: SCN-CPCRUD-030-1 — check_where_used isolates deleted rule names by UID and layer while matching empty-section virtual anchors

- **GIVEN** a rule `"Allow-Web"` deleted or renamed in `LayerB` while an untouched rule `"Allow-Web"` (`uid="r-A"`) in `LayerA` references host `H`, OR a rule created with `{"bottom": "EmptySection"}`
- **WHEN** `plan()` checks `check_where_used: true` on `H` or resolves intra-plan virtual rule ordering
- **THEN** `check_where_used` SHALL NOT treat `r-A` (or a same-named typed object) as deleted and SHALL emit `ERROR`
- **AND** intra-plan virtual rule placement SHALL consult `sections` metadata so `{"bottom": "EmptySection"}` matches `resolve_rule_position()`

#### Scenario: SCN-CPCRUD-030-2 — Mixed CPCRUD template buckets are rejected, inverse emits operations only, and rule renames are idempotent

- **GIVEN** a template mixing `operations` with typed buckets, mixing root buckets with `targets`/`domains`, or specifying both `targets` and `domains`, OR an already-applied UID-keyed rule rename `{uid, name: "Old", new_name: "New"}`
- **WHEN** schema validation, `validate_template()`, `plan()`, `build_inverse_template()`, or `compute_rule_diff()` runs
- **THEN** mixed templates SHALL raise `ValidationError` rather than silently dropping buckets
- **AND** `build_inverse_template()` SHALL emit `operations` without duplicate typed buckets, and `compute_rule_diff()` SHALL NOT emit a reverse rename when `new_name == existing.name`

#### Scenario: SCN-CPCRUD-030-3 — retry_remaining with no_publish is rejected and failed session discards do not mark discarded=True

- **GIVEN** `Executor.stream_apply(..., no_publish=True, retry_remaining=1)` OR an unpublished session whose `discard` returns `ApiCallResult(success=False)` or fails
- **WHEN** execution validates inputs or runs shielded discard cleanup
- **THEN** `retry_remaining > 0` with `no_publish=True` SHALL fail fast with `ValidationError`
- **AND** failed `discard` calls SHALL NOT set `ws.discarded = True` and SHALL emit a SID-redacted warning in results/events before logout
