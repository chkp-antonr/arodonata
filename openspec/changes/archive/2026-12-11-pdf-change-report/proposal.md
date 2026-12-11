# Proposal

## Why

Operators attaching Check Point policy change evidence to ITSM tickets (Jira, ServiceNow) and compliance audits need a single-file, tamper-resistant, searchable artifact that does not require browser rendering or suffer from PNG height and readability limits across multiple domains. Adding offline Landscape A4 PDF output via pure-wheel `reportlab` (BSD license, zero native system dependencies) delivers ticket-ready evidence out of the box across macOS, Linux, Windows, and containers.

## What Changes

- Add `reportlab>=4.0.0` (BSD license; transitive `Pillow` MIT-CMU and `charset-normalizer` MIT) as a core dependency in `pyproject.toml` so `"pdf"` rendering works out of the box on all platforms without system C libraries (`pango`/`cairo`) or headless browsers.
- Extend `SUPPORTED_REPORT_FORMATS`, `ReportFormat`, `RenderedReportBundle` (`pdf: bytes | None = None`, `bundle["pdf"]`, `"pdf" in bundle`), `render_change_report`, and `build_change_report` to support `"pdf"` offline while keeping the default `formats=("html", "markdown", "json")` unchanged so existing callers incur zero extra overhead.
- Implement a dedicated ReportLab Platypus Landscape A4 PDF renderer (`src/arodonata/reports/_renderer_pdf.py`) reusing the existing `_CellFormatter` / `_renderer_formatting.py` diff and object-summary pipeline, with per-session page breaks, repeating table headers, non-splitting rule rows, SmartConsole color palette (`#253245` headers, `#eee8aa` section banners, `NEW`/`DELETED`/`MODIFIED`/`MOVED` badges, inline diffs), `Page X of Y` footers, and automatic Unicode TrueType font discovery with safe Type1 Helvetica fallback.
- Keep `UnsupportedFormat` raised for truly unrecognized formats (e.g., `"docx"`, `"xml"`), and update existing unit test assertions that previously treated `"pdf"` as unsupported.
- Keep the MCP `change_report` tool text-only (`markdown`, `json`, `html`) so LLMs do not receive large binary PDF payloads.
- Update the user guide (`docs/user-guide/change-report.md`), Example 10 (`examples/10_change_report_evidence.py`, `docs/examples/10-change-report-evidence.md`), `docs/CAPABILITIES.md`, and rebuild `docs-notebooklm/` plus plugin references.

## Capabilities

### New Capabilities

None – extends the existing `change-reports` capability.

### Modified Capabilities

- `change-reports`: Extend `REQ-REPORT-005` to include `"pdf"` in the supported offline rendering formats and add `REQ-REPORT-013` defining Landscape A4 PDF evidence layout, multi-session pagination, markup/SID safety, and Unicode/fallback rendering.

## Impact

- `pyproject.toml` (`dependencies`: `reportlab>=4.0.0` with license review comment; `dev` group: `pypdf` for PDF verification in tests, plus `types-reportlab` or `mypy` override for `reportlab.*`).
- `src/arodonata/reports/models.py`, `src/arodonata/reports/_renderer_formatting.py`, `src/arodonata/reports/_renderer_pdf.py` (new), `src/arodonata/reports/renderer.py`, `src/arodonata/core/errors.py`, `src/arodonata/client/rulebase_reports.py`.
- `tests/unit/test_change_reports.py` (update legacy `"pdf"` `UnsupportedFormat` check) and new PDF unit tests (`tests/unit/test_change_report_pdf.py`).
- `docs/user-guide/change-report.md`, `examples/10_change_report_evidence.py`, `docs/examples/10-change-report-evidence.md`, `docs/CAPABILITIES.md`, `docs-notebooklm/*`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
