# Spec Delta

## ADDED Requirements

### Requirement: Placeholder Expansion Opt-Out Fidelity, Non-NAT Layer Validation, and NAT UID Reference Filtering

**ID**: REQ-RULE-017\
**Intent**: Ensure `expand_placeholders=False` is never bypassed by `inline_layer_uid`, fail closed instead of guessing `"Network"` for missing non-NAT layers, and support UID-based filtering across NAT `original-*`/`translated-*` references.\
**Non-goals**: Altering default `expand_placeholders=True` numbering behavior (`REQ-RULE-003`) or requiring an external object catalog for NAT UID matching (`REQ-RULE-014`).

`number_layer_rulebase()` SHALL preserve Global `place-holder` rules unexpanded whenever `expand_placeholders=False` regardless of `inline_layer_uid`; `rule_to_cpcrud_operation()` SHALL raise `ValidationError` when a non-NAT rule lacks non-empty layer metadata; and `_rule_ref_values()` SHALL inspect `original-*` and `translated-*` NAT raw keys for UID filtering.

#### Scenario: SCN-RULE-017-1 — number_layer_rulebase respects expand_placeholders=False even with inline_layer_uid

- **GIVEN** a domain rulebase with a Global `place-holder` rule carrying `inline_layer_uid`
- **WHEN** `number_layer_rulebase(..., expand_placeholders=False)` executes
- **THEN** the `place-holder` row SHALL remain unexpanded instead of recursively expanding domain inline-layer rules

#### Scenario: SCN-RULE-017-2 — rule_to_cpcrud_operation fails closed on blank non-NAT layer metadata

- **GIVEN** an access, HTTPS, or threat rule with blank or missing `layer` / `layer_name` / `layer_uid` metadata
- **WHEN** `rule_to_cpcrud_operation()` exports the rule
- **THEN** it SHALL raise `ValidationError` rather than defaulting to `"Network"`

#### Scenario: SCN-RULE-017-3 — _rule_ref_values extracts NAT original and translated UIDs without a catalog

- **GIVEN** a NAT rule whose `raw_data` stores object UIDs or `{uid, name}` dicts under `original-source`, `original-destination`, `original-service`, `translated-source`, `translated-destination`, or `translated-service`
- **WHEN** `filter_rulebase()` filters by object/service UID without an object catalog
- **THEN** `_rule_ref_values()` SHALL match the NAT rule against the target UID across both original and translated fields
