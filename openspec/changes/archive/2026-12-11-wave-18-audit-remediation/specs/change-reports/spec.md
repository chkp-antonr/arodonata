# Spec Delta

## ADDED Requirements

### Requirement: PDF Large-Rule/Multi-Warning Resilience, Strictly-Descending Early-Stop Pagination, and WarningCode Parity

**ID**: REQ-REPORT-014\
**Intent**: Prevent ReportLab PDF rendering hangs/crashes on large section-first rules or warning bursts, prevent premature `RangeScope` early-stop truncation on equal-timestamp or single-item pages, ensure `WarningCode` typing parity, and unify duplicated renderer cell/header logic.\
**Non-goals**: Changing default non-PDF `formats=("html", "markdown", "json")` behavior (`REQ-REPORT-005`).

PDF change report rendering SHALL avoid `NOSPLIT` + `splitInRow=1` layout deadlocks on oversized section-first rules and render warnings as individually splittable table rows (`splitByRow=1, splitInRow=1`); `RangeScope` early-stop pagination SHALL require `len(dts) >= 2 and dts[0] > dts[-1]`; `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`; and HTML/Markdown/PDF renderers SHALL share header and row-cell preparation helpers.

#### Scenario: SCN-REPORT-014-1 — PDF renderer handles 120-object section-first rule and 80+ warnings without loop or LayoutError

- **GIVEN** a `ChangeReport` containing a section whose first rule references 120 host objects (exceeding one Landscape A4 page) and 80+ `ReportWarning` entries
- **WHEN** `render_change_report(..., formats=("pdf",))` generates the PDF
- **THEN** ReportLab SHALL complete cleanly in bounded pages without entering an infinite page-split loop or raising `LayoutError`
- **AND** ASCII transliteration fallback SHALL emit `"-"` for bullet characters (`\u2022`) cleanly

#### Scenario: SCN-REPORT-014-2 — RangeScope early-stop ignores single-item and equal-timestamp pages

- **GIVEN** a multi-page `show-sessions` stream whose page 1 contains a single item or equal publish timestamps older than `from_date` followed by newer sessions on page 2
- **WHEN** `RangeScope(from_date=...)` evaluates the early-stop predicate
- **THEN** pagination SHALL continue until a page has at least two parseable timestamps in strictly descending order (`dts[0] > dts[-1]`) before stopping early

#### Scenario: SCN-REPORT-014-3 — WarningCode includes rulebase refresh/fallback warnings and shared renderer avoids UID highlight collisions

- **GIVEN** rulebase refresh or fallback errors emitted by `placement.py`, or multiple rules sharing a UID across different `(rulebase_type, layer)` contexts
- **WHEN** `ReportWarning(code=...)` is type-checked or HTML/Markdown/PDF renderers highlight `field_diffs`
- **THEN** `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`
- **AND** shared formatting helpers SHALL compute `changed_f` per rule change without cross-rule UID dict collisions
