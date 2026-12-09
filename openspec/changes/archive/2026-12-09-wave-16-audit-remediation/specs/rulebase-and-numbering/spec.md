# Spec Delta

## ADDED Requirements

### Requirement: Same-Name Multi-Layer Indexing Parity and Pager SID Redaction

**ID**: REQ-RULE-015\
**Intent**: Prevent silent rule loss across same-named distinct-UID layers and eliminate bare-SID leaks from rulebase paging exceptions.\
**Non-goals**: Altering SmartConsole numbering rules or changing Check Point rulebase API payloads.

Rulebase snapshot indexing and pruning SHALL preserve every distinct-UID layer sharing a name across `layer_uids` lookups and synthetic layer registration, and rulebase paging helpers SHALL redact owned session SIDs from API error messages before raising `RuntimeError`.

#### Scenario: SCN-RULE-015-1 — Layer-name pruning and synthetic layer registration preserve all distinct-UID layers sharing a name

- **GIVEN** a rulebase snapshot with two distinct-UID layers sharing the same name (e.g., Global and Local `Network`, or two inline layers)
- **WHEN** `locate_rules_in_snapshot(layer_uids=["Network"])` or synthetic layer registration runs
- **THEN** every distinct-UID layer matching that name SHALL be indexed and retained in numbering and location outputs

#### Scenario: SCN-RULE-015-2 — Rulebase pager and collection fallback redact owned session SIDs before raising RuntimeError

- **GIVEN** a Check Point API error message echoing a bare session SID without a `sid=` prefix during `fetch_paged_rulebase()` or `list_collection_with_fallback()`
- **WHEN** the paging call raises `RuntimeError`
- **THEN** the error message SHALL have the owned session SID redacted prior to exception propagation and OpenTelemetry span recording
