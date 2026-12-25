# Spec Delta: change-reports

## MODIFIED Requirements

### Requirement: Change Report Rulebase Refresh Failure Live Fallback and Warning Visibility

**ID**: REQ-REPORT-012\
**Intent**: Ensure failed or skipped coordinator rulebase warming on a cold cache during change-report placement still attempts read-only live published-rulebase fallback and records SID-redacted warnings on failure.\
**Non-goals**: Changing placement numbering rules (`REQ-REPORT-003`) or HTML/Markdown escaping (`REQ-REPORT-002`).

When coordinator rulebase warming raises an exception, returns a `RefreshOutcome` with non-empty `failed_domains`, leaves `sync_state.status == "failed"` with an empty snapshot, or skips a cold cache via `skipped_domains` (`sync_state is None`, no cached rules), placement SHALL keep `warmed_via_coordinator` `False`, run read-only live published-rulebase fallback, and append SID-redacted `ReportWarning` entries for failures.

#### Scenario: SCN-REPORT-012-1 — Failed coordinator rulebase warming falls through to live published-rulebase fallback with ReportWarning

- **GIVEN** `get_change_report()` running against a cold cache where `refresh_rulebase_fn()` raises a non-identity error, returns `RefreshOutcome(failed_domains=...)`, leaves `sync_state.status == "failed"` with an empty snapshot, or returns `RefreshOutcome(skipped_domains=...)` on a cold unwarmed cache
- **WHEN** placement resolves rulebase numbering
- **THEN** `warmed_via_coordinator` SHALL remain `False` so `collect_domain_rulebase_snapshot()` still executes as a read-only live fallback
- **AND** SID-redacted `ReportWarning` entries (`rulebase_refresh_failed` / `rulebase_fallback_failed`) SHALL be recorded in `report.warnings` for refresh and fallback failures (with `known_sids` scrubbed)

### Requirement: PDF/Markdown Hardening, Accurate Collector/Placement Logic, and End-to-End known_sids Hygiene

**ID**: REQ-REPORT-016\
**Intent**: Eliminate ReportLab XML corruption, PDF layout crashes, Markdown inline-code/table escapes, false NAT classifications, premature range early-stops, silent inverted range bounds, unsafe bool/int coercions, ambiguous rule/prefix placement, and incomplete SID redaction.\
**Non-goals**: Splitting the PDF renderer module or changing Check Point `show-changes` polling intervals (`REQ-REPORT-013`, `REQ-REPORT-014`).

PDF rendering SHALL transliterate symbols before XML escaping, avoid overflowing `KeepTogether`, and strip footer newlines; Markdown SHALL split inline tokens before flattening and escape pipes/brackets; collectors and placement SHALL use exact rulebase tokens, monotone early-stop, `range_bounds_inverted` warnings, safe bool/int parsing, package/layer-filtered rule and prefix placement, and `known_sids` redaction across mapping keys and values.

#### Scenario: SCN-REPORT-016-1 — PDF renderer preserves valid XML markup, avoids KeepTogether LayoutError, and strips footer newlines

- **GIVEN** a `ChangeReport` with safe inline links (`[link](https://example.test)`), `▾`/`→` symbols, multi-line titles/headers, and a `FieldDiff` containing 120+ items or many rows rendered with `force_builtin_fonts=True` or Unicode fonts
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` generates Landscape A4 PDF bytes
- **THEN** ASCII symbol transliteration SHALL run strictly before XML escaping so `<a href="...">` and ReportLab tags never fail parsing
- **AND** oversized `FieldDiff` blocks SHALL NOT trigger `KeepTogether` `LayoutError`, and PDF footer text SHALL strip `\r`/`\n` characters

#### Scenario: SCN-REPORT-016-2 — Markdown inline code and object-summary cells escape pipes and brackets safely without entity mangling

- **GIVEN** `RenderOptions.title` / `header_fields` containing single-line code spans with pipes and ampersands (`` `a | b & c` ``) or multiline backticks, plus `ObjectChangeEntry` summaries with `members` or `url-list`
- **WHEN** `render_safe_inline_markdown_md()` or Markdown report rendering formats the document
- **THEN** inline tokens SHALL be split before newline flattening so multiline backticks are escaped as plain text while single-line code spans use `escape_markdown_code` (`\|` escaped, no `&amp;`/`&lt;` mangling)
- **AND** Markdown object-summary lists (`members=\[...\]`, `url-list=\[...\]`, and extra list diffs) SHALL escape `[` and `]` delimiters

#### Scenario: SCN-REPORT-016-3 — Collector, plan_report, and placement fix NAT misclassification, non-monotone early-stop, inverted bounds, bool/int parsing, and location filtering

- **GIVEN** objects/rules named `"destination"`, non-monotone `show-sessions` pages (`[T10, T12, T8]`), inverted `RangeScope` bounds (`from_session` newer than `to_session`), string `"false"` or `bool` `locks`, uppercase `"Rule-Number"` diffs, or multi-package shared-layer `locate_rules_in_snapshot` matches and `layer_prefixes`
- **WHEN** `collect_change_report()`, `build_change_report_from_plan()`, or `apply_session_rule_placement()` executes
- **THEN** exact/token rulebase matching SHALL classify `"destination"` as `"access"` (never `"nat"`), `_build_range_stop_predicate()` SHALL require non-increasing timestamps across the whole page before stopping early, and inverted `RangeScope` bounds SHALL emit a `range_bounds_inverted` warning on all internal collection paths
- **AND** string booleans (`"false"`) SHALL parse to `False`, non-numeric/`bool` `locks` SHALL default safely without crashing, move detection SHALL match `rule-number`/`position` case-insensitively, and placement SHALL filter both `matched_locs` and `layer_prefixes` by `package_uid`/`package_name`/`layer_uid` (preferring `LocationContext.PACKAGE`) so deleted and modified top-level/inline shared-layer rules receive accurate prefixes, package attribution, and `moved` flags

#### Scenario: SCN-REPORT-016-4 — End-to-end known_sids redaction covers warnings, raw responses, placement, and all 4 output formats

- **GIVEN** caller-supplied `known_sids` (via `SessionScope.owned_sessions` or explicit `known_sids=...`) or pattern-matched `sid=...` tokens embedded inside dictionary keys or values of session errors, `RawResponse` payloads, placement errors, `RenderOptions`, or `ChangeReport` fields
- **WHEN** `collect_change_report()`, `apply_session_rule_placement()`, `render_change_report()`, or `build_change_report()` runs across `"html"`, `"markdown"`, `"json"`, and `"pdf"`
- **THEN** none of the `known_sids` or pattern-matched SID tokens SHALL appear in `ChangeReport` model keys or values, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF bytes/text, or logs
