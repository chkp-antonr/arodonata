# Spec Delta

## MODIFIED Requirements

### Requirement: Fail-Closed Rulebase Snapshot Collection, Bounded Drift-Safe Paging, and Empty Embedded Layer Prefix Continuity

**ID**: REQ-RULE-009\
**Intent**: Prevent rulebase collection from committing truncated 50-item fallbacks as `"ok"`, bound pagination against infinite loops and `total` drift, unify fallback UIDs, and preserve package prefixes for empty embedded layers.\
**Non-goals**: Hierarchical SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase snapshot collection SHALL fail closed on `paging_inconsistent` and non-RBAC errors without 50-item unpaginated fallbacks (recording RBAC-denied listing commands visibly while treating RBAC-denied listings as authoritative empty slices for the read identity), bound `fetch_paged_rulebase` against infinite loops and `total` drift, emit consistent synthetic fallback UIDs, and preserve package prefixes for empty embedded layers.

#### Scenario: SCN-RULE-009-1 — Fail-closed paging_inconsistent handling, bounded pagination, and total drift detection

- **GIVEN** a domain with >50 packages/layers encountering `paging_inconsistent` or API errors, or a layer page stream with omitted `total`, repeated UIDs, or mid-fetch `total` growth
- **WHEN** `collect_domain_rulebase_snapshot()` or `fetch_paged_rulebase()` executes
- **THEN** `collect_domain_rulebase_snapshot()` SHALL raise rather than committing truncated/empty 50-item fallback caches as `status="ok"`
- **AND** `fetch_paged_rulebase()` SHALL enforce `max_pages` and zero-new-rule bounds and fail or restart on mid-fetch `total` discontinuities

#### Scenario: SCN-RULE-009-2 — Unified synthetic fallback rule UIDs and empty Global-placeholder / inline layer prefixes

- **GIVEN** a section mixing real-UID and missing-UID rules or a package referencing an empty Global-placeholder domain layer or unnamed empty inline layer
- **WHEN** `fetch_paged_rulebase()` parses rules/sections or `locate_rules_in_snapshot()` indexes layer prefixes
- **THEN** `sec.rule_uids` SHALL match parsed rule UIDs identically across rulebase types, and `locate_rules_in_snapshot()` SHALL emit the package prefix (`"2."`) without duplicate standalone `prefix=""` entries

## ADDED Requirements

### Requirement: Strict Paginated Collection Without Unpaginated Fallback, Observable RBAC Denials, and Strict CPCRUD Rule Export

**ID**: REQ-RULE-016\
**Intent**: Eliminate the forbidden unpaginated `api_call` fallback in `list_collection_with_fallback()`, surface RBAC-denied rulebase listings in sync state, and prevent unsafe `"Standard"` or `access-rule` defaults during rule-to-CPCRUD export.\
**Non-goals**: Changing SmartConsole hierarchical numbering (`REQ-RULE-004`) or rulebase filter matching (`REQ-RULE-008`).

`list_collection_with_fallback()` SHALL NOT fall back to unpaginated total-unchecked `api_call` results, RBAC-denied package/layer listings SHALL record observable degraded metadata in rulebase sync state, `rule_to_cpcrud_operation()` SHALL reject/omit unknown NAT packages and `place-holder` rules, and numbering SHALL share placeholder/inline helpers.

#### Scenario: SCN-RULE-016-1 — Unpaginated api_call fallback removed and RBAC-denied listings surfaced in sync state

- **GIVEN** `api_query()` failing with `"not supported"` / `"unknown command"` during `list_collection_with_fallback()`, OR `show-https-layers` returning an RBAC permission denial during rulebase sync
- **WHEN** `list_collection_with_fallback()` or rulebase coordinator sync executes
- **THEN** `list_collection_with_fallback()` SHALL fail closed rather than returning an unpaginated first-page `api_call` slice without `total` verification
- **AND** RBAC-denied listings under `strict=False` SHALL treat the denied collection as an authoritative empty slice while recording the denied listing command in sync-state metadata

#### Scenario: SCN-RULE-016-2 — rule_to_cpcrud_operation avoids 'Standard' NAT fallback and placeholder collapse with shared numbering helpers

- **GIVEN** a NAT rule lacking package metadata or a `place-holder` access rule passed to `rule_to_cpcrud_operation()`, alongside package/layer placeholder numbering
- **WHEN** `rule_to_cpcrud_operation()` exports the rule or `numbering.py` resolves placeholder/inline layers
- **THEN** `rule_to_cpcrud_operation()` SHALL raise `ValidationError` (or omit `"package"` when absent rather than defaulting to `"Standard"`) and SHALL reject `place-holder` rules explicitly rather than emitting plain `"access-rule"`
- **AND** package and layer numbering SHALL share one placeholder domain-layer resolution helper and one inline-layer recursion helper with consistent results
