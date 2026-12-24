# Delta Specification: change-reports

## MODIFIED Requirements

### Requirement: PDF/Markdown Hardening, Accurate Collector/Placement Logic, and End-to-End known_sids Hygiene

**ID**: REQ-REPORT-016\
**Intent**: Eliminate ReportLab XML corruption, PDF layout crashes, Markdown inline-code/table escapes, false NAT classifications, premature range early-stops, silent inverted range bounds, unsafe bool/int coercions, ambiguous rule placement, and incomplete SID redaction (including mapping keys).\
**Non-goals**: Splitting the PDF renderer module or changing Check Point `show-changes` polling intervals (`REQ-REPORT-013`, `REQ-REPORT-014`).

PDF rendering SHALL transliterate symbols before XML escaping, avoid overflowing `KeepTogether`, and strip footer newlines; Markdown SHALL split inline tokens before flattening and escape pipes/brackets; collectors and placement SHALL use exact rulebase tokens, monotone early-stop, `range_bounds_inverted` warnings, safe bool/int parsing, package/layer-filtered placement, and `known_sids` redaction across mapping keys and values.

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

- **GIVEN** objects/rules named `"destination"`, non-monotone `show-sessions` pages (`[T10, T12, T8]`), inverted `RangeScope` bounds (`from_session` newer than `to_session`), string `"false"` or `bool` `locks`, uppercase `"Rule-Number"` diffs, or multi-package `locate_rules_in_snapshot` matches
- **WHEN** `collect_change_report()`, `build_change_report_from_plan()`, or `apply_session_rule_placement()` executes
- **THEN** exact/token rulebase matching SHALL classify `"destination"` as `"access"` (never `"nat"`), `_build_range_stop_predicate()` SHALL require non-increasing timestamps across the whole page before stopping early, and inverted `RangeScope` bounds SHALL emit a `range_bounds_inverted` warning on all internal collection paths
- **AND** string booleans (`"false"`) SHALL parse to `False`, non-numeric/`bool` `locks` SHALL default safely without crashing, move detection SHALL match `rule-number`/`position` case-insensitively, and placement SHALL filter `matched_locs` using truthiness checks on `package_uid`/`package_name`/`layer_uid` (treating `""` as absent) when present

#### Scenario: SCN-REPORT-016-4 — End-to-end known_sids redaction covers warnings, raw responses, placement, and all 4 output formats

- **GIVEN** caller-supplied `known_sids` (via `SessionScope.owned_sessions` or explicit `known_sids=...`) or pattern-matched `sid=...` tokens embedded inside dictionary keys or values of session errors, `RawResponse` payloads, placement errors, `RenderOptions`, or `ChangeReport` fields
- **WHEN** `collect_change_report()`, `apply_session_rule_placement()`, `render_change_report()`, or `build_change_report()` runs across `"html"`, `"markdown"`, `"json"`, and `"pdf"`
- **THEN** none of the `known_sids` or pattern-matched SID tokens SHALL appear in `ChangeReport` model keys or values, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF bytes/text, or logs
