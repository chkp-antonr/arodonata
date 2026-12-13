# Spec Delta

## ADDED Requirements

### Requirement: Algebraic Rulebase Enums, IP Filter Query Union, and Clean Context Typing

**ID**: REQ-RULE-018\
**Intent**: Eliminate unconstrained rulebase string literals, `# type: ignore` context overrides, and tuple-based IP filter dispatch while keeping full `str` / `Literal` compatibility.\
**Non-goals**: Changing Check Point API wire payloads or SmartConsole hierarchical numbering syntax (`REQ-RULE-004`).

Rulebase kinds (`RulebaseKind`), output formats (`RuleFormatKind`), location contexts (`LocationContext`), and IP filter queries (`IpFilterQuery`) SHALL be modeled as closed `StrEnum`s or algebraic unions dispatched via exhaustive `match` + `assert_never`, preserving 100% `str` / `Literal` backward compatibility and eliminating `type: ignore` context overrides.

#### Scenario: SCN-RULE-018-1 — RulebaseKind, RuleFormatKind, and LocationContext preserve str/Literal compatibility without type-ignore overrides

- **GIVEN** `RulebaseKind`, `RuleFormatKind`, and `LocationContext` exported alongside `RulebaseType` and `RuleFormat`
- **WHEN** SDK callers or Pydantic models accept either enum members or legacy string literals (`"access"`, `"model_friendly"`, `"package"`, `"layer"`)
- **THEN** enum members SHALL compare equal to their string values, serialize identically to JSON, and type-check cleanly in `locate_rules_in_snapshot()` without `# type: ignore[arg-type]` overrides
- **AND** invalid format or kind strings SHALL fail Pydantic / enum validation rather than silently passing through

#### Scenario: SCN-RULE-018-2 — Closed IpFilterQuery union parses IPv4/IPv6 addresses, bracketed IPv6 CIDRs, and ranges with strict AF isolation

- **GIVEN** IP filter query terms including IPv4/IPv6 addresses, unbracketed or bracketed IPv6 CIDRs (`[2001:db8::]/32`, `[2001:db8::/32]`), and `first-last` IPv4/IPv6 ranges (including reversed bounds or mixed-AF inputs)
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` parses and evaluates IP queries via `IpFilterQuery` (`IpAddressQuery | IpCidrQuery | IpRangeQuery`)
- **THEN** single addresses, CIDRs (including bracketed IPv6 forms), and same-family ranges (normalizing reversed bounds) SHALL match overlapping `CPObject` intervals via exhaustive `match` + `assert_never`
- **AND** mixed-family ranges (`10.0.0.1-2001:db8::1`) SHALL fail to parse as `IpFilterQuery`, and IPv4 queries SHALL never cross-match IPv6 objects or vice versa

### Requirement: Fail-Closed Rulebase Paging, Strict Metadata Normalization, and Precise Local Filter Semantics

**ID**: REQ-RULE-019\
**Intent**: Close confirmed bug classes across pagination, collector metadata parsing, synthetic Global-layer attribution, and local rulebase filtering.\
**Non-goals**: Changing `RulebaseRefreshService` dirty-session abort semantics (`REQ-RULE-001`) or `rule_to_cpcrud_operation()` validation rules (`REQ-RULE-016`, `REQ-RULE-017`).

`fetch_paged_rulebase()`, rulebase metadata parsers, and local rulebase filtering SHALL fail closed on boolean pagination limits, non-`dict` HTTP `2xx` responses, and cross-section `rule_uid` drift, merge split sections (by `uid` or positive contiguous split signals) and `objects-dictionary` non-destructively, normalize `nat-policy` / `position` / `is-global`, and eliminate IP substring false positives while normalizing `Any` and rendering negated model-friendly fields.

#### Scenario: SCN-RULE-019-1 — Pager rejects bool limits, non-dict 2xx payloads, and cross-section rule drift while preserving trailing empty sections, split sections, and richer dictionary entries

- **GIVEN** `fetch_paged_rulebase()` invoked with `limit=True`/`False`, a `2xx` response whose `res.data` is not a `dict`, a trailing-probe page (`offset >= total`) returning empty sections with `total: 0`, a duplicate `rule_uid` appearing under a second distinct section, split sections (including unnamed sections carrying `uid` or positive contiguous `from`/`to` split spans) crossing page boundaries, or sparse `objects-dictionary` stubs arriving after richer entries
- **WHEN** `fetch_paged_rulebase()` accumulates and materializes pages
- **THEN** `bool` `limit` values SHALL raise `ValidationError`, non-`dict` `2xx` `res.data` and cross-section `rule_uid` drift SHALL raise a SID-redacted `RuntimeError`, and `bool` `from` / `to` / `to_index` values SHALL be ignored
- **AND** trailing-probe pages at `offset >= total` with empty section nodes and `total: 0` SHALL preserve those trailing section headers without false `total` drift, split sections matching by `uid` or positive split signals SHALL merge into one section without merging distinct adjacent unnamed sections, and sparse `objects-dictionary` stubs SHALL NOT erase richer cached attributes

#### Scenario: SCN-RULE-019-2 — Collector and numbering normalize nat-policy, layer positions, and global-layer metadata consistently across package and synthetic layers

- **GIVEN** raw `show-packages` entries with `nat-policy` set to `"false"` or `{"enabled": false}`, non-numeric or `bool` `position` fields, or `RulebasePackageLayerEntry` rows carrying `is-global` / `domain` metadata inside `raw_data` (or `"Global*"` names)
- **WHEN** collector helpers extract package/layer entries or `_SnapshotNumberingIndex` / `number_package_rulebase()` indexes synthetic package layers
- **THEN** `_has_nat_policy()` SHALL return `False` for `"false"` and `{"enabled": false}`, and layer `position` parsing SHALL ignore `bool` / non-numeric strings without raising `ValueError`
- **AND** `_is_global_layer()` SHALL classify explicit `is-global` / `domain` metadata consistently across collector extraction, synthetic snapshot layers, and package numbering while preserving `"global*"` name-prefix fallback when metadata is absent

#### Scenario: SCN-RULE-019-3 — Local rulebase filtering eliminates IP substring false positives, normalizes explicit Any queries, preserves SmartConsole reference semantics, and renders negated model-friendly output

- **GIVEN** cached rules referencing `Host_10.0.0.10`, `10.0.0.10`, rules with `name="Allow 10.0.0.10"`, rules with empty `source=[]` or `ANY_UID`, and rules with `source_negate`/`destination_negate`/`service_negate=True`
- **WHEN** `filter_numbered_rulebase()`, `rule_matches_filter()`, or `format_rules_model_friendly()` runs for `10.0.0.1`, `src:10.0.0.1`, `src:Any`, or negated rules
- **THEN** IP queries (`10.0.0.1`, `src:10.0.0.1`, `dst:10.0.0.1`) SHALL NOT false-match `Host_10.0.0.10`, `10.0.0.10`, or rule name/comment substrings
- **AND** explicit `Any` / `ANY_UID` queries SHALL match empty `[]` / `ANY_UID` traffic cells without matching `Any` rules on arbitrary IP queries or inverting `*_negate` reference matches, and `format_rules_model_friendly()` SHALL render `NOT (...)` for negated fields

### Requirement: Fail-Closed CachedRulebaseSource Error Policy, Class Contracts, and Property Oracles

**ID**: REQ-RULE-020\
**Intent**: Prevent silent empty/stale rulebases when refresh fails under `force` or cold-cache `smart` modes, and lock down `rulebase` module boundaries and correctness with class contracts and Hypothesis oracles.\
**Non-goals**: Changing `ObjectService` / `ServiceCacheService` refresh error handling (`REQ-CACHE-005`, `REQ-CACHE-007`).

`CachedRulebaseSource` SHALL fail closed with a SID-redacted `RuntimeError` when `cache_mode="force"` or a cold cache receives `RefreshOutcome.failed_domains` and mark warm-cache fallbacks with `sync_status="failed"`, while `CachedRulebaseSource` and `RulebaseRefreshService` SHALL enforce hexagonal class contracts (`INV-RULE-001..003`, `INV-RREF-001..003`), Wave-5 LOC bounds (`<= 700 LOC`), and Hypothesis oracle suites.

#### Scenario: SCN-RULE-020-1 — CachedRulebaseSource fails closed on force and cold-cache smart refresh errors while marking warm-cache fallback as failed

- **GIVEN** `CachedRulebaseSource` invoking `RulebaseRefreshService` where `RefreshOutcome.failed_domains` is non-empty (e.g., dirty session, missing package, HTTP 500, or incomplete pagination) across `cache_mode="force"` or `cache_mode="smart"` / `"smart-fast"` on cold vs. warm caches
- **WHEN** `get_policy_packages()`, `get_package_rulebase()`, `get_layer_rulebase()`, `locate_rules()`, `filter_rulebase()`, or `ensure_and_load_snapshot()` completes
- **THEN** `cache_mode="force"` and cold-cache `"smart"` / `"smart-fast"` calls SHALL raise a SID-redacted `RuntimeError` rather than returning an empty or stale rulebase
- **AND** warm-cache `"smart"` / `"smart-fast"` calls SHALL fall back to the previously synced local cache while surfacing `sync_status="failed"`

#### Scenario: SCN-RULE-020-2 — CachedRulebaseSource and RulebaseRefreshService satisfy hexagonal class contracts, Wave-5 LOC limits, and Hypothesis oracle suites

- **GIVEN** `openspec/contracts/CachedRulebaseSource.yaml`, `openspec/contracts/RulebaseRefreshService.yaml`, `src/arodonata/rulebase/collector.py`, `src/arodonata/rulebase/refresh.py`, and Hypothesis property oracle suites for `pager`, `numbering`, and `filter`
- **WHEN** `scripts/check_contracts.py`, Wave-5 LOC assertions, and the Hypothesis oracle suites execute
- **THEN** `CachedRulebaseSource` (`INV-RULE-001..003`) and `RulebaseRefreshService` (`INV-RREF-001..003`) SHALL satisfy all forbidden-import boundaries and invariant tests, and `collector.py` / `refresh.py` SHALL remain `<= 700 LOC`
- **AND** randomized `page_size` pagination, hierarchical numbering / `locate_rules_in_snapshot` parity, and `filter_numbered_rulebase` / `rule_matches_filter` / IPv4-vs-IPv6 isolation properties SHALL hold across generated snapshots and object graphs
