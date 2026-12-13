# Spec Delta

## ADDED Requirements

### Requirement: Closed Report Algebraic Types, Decision Unions, and ChangeReportService Facade

**ID**: REQ-REPORT-015\
**Intent**: Replace unconstrained report string literals and implicit placement/range states with closed algebraic types and a contract-checked `ChangeReportService` facade while preserving 100% downstream compatibility.\
**Non-goals**: Changing `OwnedSession.sid` `str` compatibility or removing existing module-level report functions (`REQ-REPORT-001`, `REQ-REPORT-003`).

Report operations (`ChangeOp`), output formats (`ReportFormatKind`), numbering sources (`NumberingSource`), and warning codes (`ReportWarningCode`, including `range_bounds_inverted`) SHALL be modeled as closed `StrEnum`s alongside flat `Literal` aliases, `PlacementDecision` and `RangeBounds` unions SHALL dispatch via exhaustive `match` + `assert_never`, and `ChangeReportService` SHALL expose the same report API with full backward compatibility.

#### Scenario: SCN-REPORT-015-1 — Closed report StrEnums preserve str/Literal compatibility and flat get_args(WarningCode)

- **GIVEN** `ChangeOp`, `ReportFormatKind`, `NumberingSource`, and `ReportWarningCode` exported from `arodonata.reports` alongside `ChangeOperation`, `ReportFormat`, and `WarningCode`
- **WHEN** callers construct `ChangeReport`, `RuleChangeEntry`, `ObjectChangeEntry`, `SessionChangeReport`, or `ReportWarning` using either enum members or legacy string literals, or inspect `typing.get_args(WarningCode)`
- **THEN** enum members SHALL compare equal to their string values, `get_args(WarningCode)` SHALL retain all 13 flat warning code literals including `"range_bounds_inverted"`, and `OwnedSession.sid` SHALL remain compatible with `str` subclasses used by downstream patches

#### Scenario: SCN-REPORT-015-2 — PlacementDecision, RangeBounds, and ChangeReportService dispatch cleanly with module-level parity

- **GIVEN** `PlacementDecision` (`OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered`), `RangeBounds` (`DateRange | SessionRange | HybridRange`), and `ChangeReportService`
- **WHEN** callers invoke `ChangeReportService` methods (`collect`, `render`, `build`, `from_plan`, `apply_placement`) or existing module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`)
- **THEN** `PlacementDecision` and `RangeBounds` SHALL resolve every case via exhaustive `match` + `assert_never`
- **AND** `ChangeReportService` SHALL produce identical outputs and preserve existing `@traced` span names and function signatures on module-level entry points

### Requirement: PDF/Markdown Hardening, Accurate Collector/Placement Logic, and End-to-End known_sids Hygiene

**ID**: REQ-REPORT-016\
**Intent**: Eliminate ReportLab XML corruption, PDF layout crashes, Markdown inline-code/table escapes, false NAT classifications, premature range early-stops, silent inverted range bounds, unsafe bool/int coercions, ambiguous rule placement, and incomplete SID redaction.\
**Non-goals**: Splitting the PDF renderer module or changing Check Point `show-changes` polling intervals (`REQ-REPORT-013`, `REQ-REPORT-014`).

PDF rendering SHALL transliterate symbols strictly before XML escaping, omit unsafe `KeepTogether` on overflowing diff blocks, and strip footer newlines; Markdown rendering SHALL split inline tokens before flattening newlines and escape pipe/bracket delimiters; collectors and placement SHALL use exact rulebase tokens, monotone full-page early-stop, explicit `range_bounds_inverted` warnings, safe bool/int parsing, package/layer-filtered placement, and end-to-end `known_sids` redaction.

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

- **GIVEN** caller-supplied `known_sids` (via `SessionScope.owned_sessions` or explicit `known_sids=...`) embedded inside session errors, `RawResponse` payloads, placement errors, `RenderOptions`, or `ChangeReport` fields
- **WHEN** `collect_change_report()`, `apply_session_rule_placement()`, `render_change_report()`, or `build_change_report()` runs across `"html"`, `"markdown"`, `"json"`, and `"pdf"`
- **THEN** none of the `known_sids` values SHALL appear in `ChangeReport` models, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF bytes/text, or logs

### Requirement: ChangeReportService Class Contract and Hypothesis Renderer/Range Oracles

**ID**: REQ-REPORT-017\
**Intent**: Lock down `ChangeReportService` boundaries and safety/correctness invariants with a machine-checked class contract and Hypothesis property/oracle suites.\
**Non-goals**: Modifying `ApiTransport` runtime semantics outside stabilizing the transport property test (`REQ-TRANS-019`).

`ChangeReportService` SHALL declare `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`) checked by `scripts/check_contracts.py`, `collector.py` SHALL remain `<= 700 LOC`, and Hypothesis property/oracle suites SHALL verify all 4 renderers under adversarial inputs, `RangeScope` early-stop equivalence against a full-scan oracle, and deterministic pooled-socket expiry in transport property tests.

#### Scenario: SCN-REPORT-017-1 — ChangeReportService contract and Wave-5 LOC bounds pass gate checks

- **GIVEN** `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004` with `enforces` and `guarantees`) and `src/arodonata/reports/`
- **WHEN** `scripts/check_contracts.py` and Wave-5 LOC assertions run
- **THEN** `ChangeReportService` SHALL satisfy all forbidden-import boundaries and invariant marker checks (`INV-REP-001..004`)
- **AND** `src/arodonata/reports/collector.py` and all Wave-5 report modules SHALL remain `<= 700 LOC`

#### Scenario: SCN-REPORT-017-2 — Hypothesis renderer, range early-stop oracle, and transport property suites pass deterministically

- **GIVEN** adversarial `ChangeReport` / `RenderOptions` inputs (`<script>`, `|`, `\r\n`, `\`, `[x](javascript:...)`, `▾`, `→`, Cyrillic, 120+ diffs, `CANARY_SID`) and `show-sessions` page sequences (cross-page descending per `EA-025` with equal/missing/single-item pages, plus single-page non-monotone jitter and `from_session`/`to_session` bounds)
- **WHEN** Hypothesis property suites execute across HTML/Markdown/JSON/PDF renderers, `RangeScope` early-stop vs. full-scan oracle, and `test_transport_invariants.py` (with deterministic pool expiry before `connect_refused`)
- **THEN** renderers SHALL emit 0 unescaped HTML/JS outside inline code, exact Markdown table column counts, valid `%PDF-` bytes without `LayoutError`/`ParseError`, idempotent JSON round-trips without mutating caller models, and 0 `CANARY_SID` leaks
- **AND** under `EA-025` cross-page descending order, early-stop range collection SHALL never drop any valid session relative to the full-scan oracle while non-monotone/equal/missing pages continue full pagination, and `test_transport_invariants.py` SHALL run 100% deterministically
