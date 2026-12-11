# Spec Delta

## MODIFIED Requirements

### Requirement: Multi-Format Evidence Rendering and Safe Markup Escaping

**ID**: REQ-REPORT-005\
**Intent**: Render portable, XSS-safe HTML, JSON, Markdown, and PDF change reports offline with complete SmartConsole visual fidelity.\
**Non-goals**: Querying live Check Point APIs during rendering (`REQ-REPORT-001`) or PDF pagination and font-fallback layout rules (`REQ-REPORT-013`).

`render_change_report(report, formats, options)` SHALL render a `ChangeReport` offline (without Check Point access) into any requested subset of `"html"`, `"json"`, `"markdown"`, and `"pdf"` (raising `UnsupportedFormat` for unrecognized formats), escaping all Check Point strings in every format while allowing safe inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[text](http/https/mailto)`) in `RenderOptions.title` and `header_fields`.

#### Scenario: SCN-REPORT-005-1 — Self-contained HTML evidence output

- **GIVEN** a `ChangeReport` with rule changes, section context, object changes, and field diffs
- **WHEN** `render_change_report(report, formats=["html"], options=...)` (or `formats=["md"]`) runs
- **THEN** it SHALL return a `RenderedReportBundle` (normalizing `"md"` to `"markdown"`) whose `.html` attribute contains a self-contained UTF-8 HTML document (`bytes`) with inline CSS, zero `<script>` tags, and zero external network assets
- **AND** the HTML SHALL render SmartConsole-styled dark-blue headers (`#253245`), yellow section banner rows (`<tr class="section-row">` on `#eee8aa` with `▾ <section_name> (<section_range>)`), and shaded `.col-num` rule cells
- **AND** it SHALL display change badges (`NEW`, `DELETED`, `MODIFIED`, `MOVED`), disabled `✗` markers, and `Accept`/`Drop` action indicators
- **AND** it SHALL show inline `- <name>` / `+ <name>` / `before → after` cell diffs, plus `Field Diffs` tables when `RenderOptions.include_field_diffs=True`
- **AND** all Check Point object/rule strings SHALL be HTML-escaped while safe inline markdown in `title` and `header_fields` is rendered

#### Scenario: SCN-REPORT-005-2 — Inline diff markers in Markdown rule and object tables

- **GIVEN** a `ChangeReport` containing modified rules or objects with `field_diffs`
- **WHEN** `render_change_report(report, formats=["markdown"], ...)` runs
- **THEN** it SHALL render removed items (`[-<name>]`), added/replacement items (`[+<name>]`), and scalar `before -> after` transitions inline in `Rule Changes` (including `Track`) and `Object Changes` cells
- **AND** when `RenderOptions.include_field_diffs=True`, it SHALL emit detailed Markdown `Field Diffs` tables for both rule changes and object changes symmetrically to HTML
- **AND** it SHALL escape pipe characters, newlines, and raw HTML tags in Check Point strings

#### Scenario: SCN-REPORT-005-3 — Round-trip JSON serialization with format_version check

- **GIVEN** a `ChangeReport` serialized to `"json"`
- **WHEN** it is reloaded via `ChangeReport.model_validate_json(...)`
- **THEN** it SHALL re-render into identical HTML or Markdown without network access
- **AND** it SHALL reject JSON payloads whose `format_version` is newer than supported by the installed library

## ADDED Requirements

### Requirement: Offline Landscape A4 PDF Evidence Rendering

**ID**: REQ-REPORT-013\
**Intent**: Produce single-file, ticket-ready Landscape A4 PDF evidence offline with deterministic multi-session pagination, repeated table headers, and SID/markup safety.\
**Non-goals**: PNG image rasterization, headless-browser HTML-to-PDF conversion, or returning binary PDF blobs from the MCP `change_report` tool.

`render_change_report()` and `build_change_report()` SHALL accept `"pdf"` (case-insensitive) and populate `RenderedReportBundle.pdf` (`bytes`, accessible via `bundle["pdf"]` and `"pdf" in bundle`) with a valid Landscape A4 PDF rendered offline, starting each subsequent session on a new page, repeating rule and object table headers across page breaks, escaping markup safely, and redacting all SIDs while leaving default `formats` unchanged.

#### Scenario: SCN-REPORT-013-1 — Valid Landscape A4 PDF bundle with multi-session pagination and SmartConsole tables

- **GIVEN** a multi-session `ChangeReport` spanning multiple domains with added, modified, deleted, and moved rules, section headers, object changes, field diffs, warnings, and safe inline markdown in `title` and `header_fields`
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the report offline
- **THEN** `RenderedReportBundle.pdf` SHALL contain valid PDF bytes (`%PDF-` header, `bundle["pdf"] == bundle.pdf`, `"pdf" in bundle`) with Landscape A4 page dimensions (`841.89 x 595.28 pt` within 1 pt tolerance) and at least one page per session
- **AND** extracted PDF text SHALL contain the report title, header fields, session metadata, rule numbers and status badges, inline diffs, object details, and warnings without failing on large multi-item rules

#### Scenario: SCN-REPORT-013-2 — Markup escaping, SID redaction, and Unicode/fallback PDF rendering

- **GIVEN** a `ChangeReport` and `RenderOptions` containing XML/HTML metacharacters (`<script>`, `&`, `<font>`), unsafe `javascript:` links, SID-like strings, and non-ASCII Unicode text (such as Cyrillic comments and `→`/`✗`/`✓` markers)
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the PDF both with a Unicode TrueType font and under the built-in Helvetica fallback path
- **THEN** rendering SHALL succeed without XML parser errors or active markup injection
- **AND** raw SID values SHALL NOT appear anywhere in the generated PDF bytes or extracted text

#### Scenario: SCN-REPORT-013-3 — Dry-run plans, JSON round-trip, default formats compatibility, and unknown format errors

- **GIVEN** a `ChangeReport` synthesized via `build_change_report_from_plan(plan)` or reloaded via `ChangeReport.model_validate_json(...)`
- **WHEN** rendered with default `formats`, explicit `formats=("pdf",)`, or an unrecognized format (such as `"docx"`)
- **THEN** default `formats` SHALL keep `RenderedReportBundle.pdf` as `None` (`"pdf" not in bundle`)
- **AND** explicit `"pdf"` SHALL produce valid Landscape A4 PDF bytes offline while unrecognized formats SHALL raise `UnsupportedFormat`
