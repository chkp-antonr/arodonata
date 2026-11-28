# Spec Delta

## ADDED Requirements

### Requirement: UID-Guarded Layer/Package Matching, Paged Tracing, and Canonical IP Filtering

**ID**: REQ-RULE-011\
**Intent**: Prevent cross-layer contamination on empty/colliding names, restore top-level rulebase paging telemetry, and align IP/CIDR filtering.\
**Non-goals**: Changing SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase and section matching MUST fall back to name comparisons ONLY when the target name is non-empty and no conflicting UID exists (isolating Global vs. Local `'Network'` and unnamed layers). Top-level rulebase pagination MUST emit its own sanitized tracing span, and rulebase IP/CIDR filtering MUST honor `subnet_mask` and reversed range bounds identically to core IPv4 bounds.

#### Scenario: SCN-RULE-011-1 — Empty and colliding layer/package names do not contaminate numbered rulebases

- **GIVEN** two layers with colliding names (Global vs. Local `"Network"`) or empty names (`""`) and distinct UIDs
- **WHEN** `number_layer_rulebase()` or `number_package_rulebase()` numbers one layer or package
- **THEN** rules and sections from the sibling layer or package with a conflicting UID SHALL NOT be included
- **AND** package lookup resolution SHALL behave uniformly with exact-first then case-insensitive fallback across numbering, source loading, and refresh

#### Scenario: SCN-RULE-011-2 — Paged rulebase fetch emits sanitized span and filters subnet_mask/reversed ranges

- **GIVEN** a paged rulebase fetch or a rulebase IP filter query against cached network (`subnet_mask` with `mask_length4=None`) or reversed address-range objects
- **WHEN** `fetch_paged_rulebase()` or `RulebaseSource.filter_rulebase()` runs
- **THEN** `fetch_paged_rulebase()` SHALL create its own traced span with exception SID sanitization rather than mutating parent spans per page
- **AND** IP/CIDR filtering SHALL match objects using canonical `subnet_mask` and normalized range bounds
