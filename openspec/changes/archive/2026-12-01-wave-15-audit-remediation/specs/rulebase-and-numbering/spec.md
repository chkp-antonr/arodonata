# Spec Delta

## ADDED Requirements

### Requirement: Indexed Rulebase Location, Total-Less Advancing Paging, and Missing-Package Handling

**ID**: REQ-RULE-013\
**Intent**: Eliminate quadratic/cubic snapshot rescans during rulebase location, prevent silent truncation on total-less zero-rule advancing pages, and prevent nonexistent package refreshes from stamping `status="ok"` rows keyed by raw user input.\
**Non-goals**: Base SmartConsole hierarchical numbering rules (`REQ-RULE-004`) or rulebase filtering index (`REQ-RULE-008`).

`locate_rules_in_snapshot()` SHALL build a single-pass per-call snapshot index and number only relevant packages/layers while preserving SmartConsole numbering parity. Rulebase paging SHALL continue across zero-rule advancing pages (`to > offset`) even when `total` is omitted, bounded by empty-page and page caps. `refresh_package_rulebase()` SHALL NOT stamp `status="ok"` rows keyed by raw user strings when the target package does not exist.

#### Scenario: SCN-RULE-013-1 — Indexed rulebase location preserves SmartConsole numbering without nested full-snapshot rescans

- **GIVEN** a multi-package domain rulebase snapshot containing access, HTTPS, threat, NAT, inline, and placeholder-embedded layers
- **WHEN** `locate_rules_in_snapshot()` resolves target rule UIDs
- **THEN** it SHALL pre-index layers, placeholder references, and per-layer rule lists in a single pass and return identical hierarchical `RuleLocation` results as full package numbering

#### Scenario: SCN-RULE-013-2 — Total-less rulebase pagination continues across zero-rule advancing pages within bounds

- **GIVEN** a Check Point rulebase API response sequence that omits `"total"` and returns a zero-rule page with integer `"to" > offset` followed by populated rules
- **WHEN** `fetch_paged_rulebase()` collects the layer
- **THEN** it SHALL advance to `next_offset = to` and collect subsequent rules instead of stopping early on `rules_seen_in_page < page_limit`
- **AND** consecutive empty advancing pages SHALL still terminate cleanly at `MAX_CONSECUTIVE_EMPTY_RULE_PAGES`

#### Scenario: SCN-RULE-013-3 — Nonexistent package refresh does not stamp status=ok raw-input sync state

- **GIVEN** a caller requesting `refresh_package_rulebase()` for a package name or UID absent from the domain's policy packages
- **WHEN** package resolution yields no matching `PolicyPackageInfo`
- **THEN** refresh SHALL NOT upsert a `status="ok"` row keyed by the raw user string into `arodonata_domain_sync_state`
- **AND** it SHALL report the missing package outcome clearly without masking typos as a fresh empty slice
