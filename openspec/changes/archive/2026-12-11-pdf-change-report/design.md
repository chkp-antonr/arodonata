# Design

## Context

See `proposal.md` (Why) for motivation and `specs/change-reports/spec.md` (`REQ-REPORT-005`, `REQ-REPORT-013`) for the behavioral contract.

Currently `src/arodonata/reports/` collects a `ChangeReport` Pydantic model (`models.py`) and renders it synchronously offline in `renderer.py` via `_renderer_html.py` and `_renderer_markdown.py`, sharing diff and cell-formatting logic through `_CellFormatter` in `_renderer_formatting.py` and canonical object summaries in `_object_summary.py`. `render_change_report()` is synchronous (`def`), while `build_change_report()` is `async def` and delegates final formatting to `render_change_report()`.

## Goals / Non-Goals

**Goals:**

- Produce single-file Landscape A4 PDF evidence strictly offline from any `ChangeReport` (live, cached, dry-run CPCRUD plan, or JSON-reloaded).
- Depend only on pure-wheel, permissive-licensed packages (`reportlab`, BSD license) with zero native OS library installations across Linux, macOS, Windows, and minimal containers.
- Guarantee deterministic multi-session pagination: start each subsequent session on a new page, repeat table headers across page breaks, keep rule/object rows intact when possible, and avoid `LayoutError` on extreme multi-item rule cells.
- Reuse `_CellFormatter` and canonical object-summary formatting so PDF diffs stay semantically identical to HTML and Markdown.
- Enforce strict XML escaping and full SID redaction across all PDF text and metadata, and meet repository coverage floors (`>= 90%` combined, `>= 85%` pure branch).

**Non-Goals:**

- Rasterizing PNG images or embedding Chromium/Playwright or WeasyPrint (can be introduced later as a separate optional package if requested).
- Changing default `formats=("html", "markdown", "json")`.
- Returning binary PDF payloads from the MCP `change_report` tool.
- Heuristic "smart fit" packing of partial second-domain tables onto the bottom of a preceding domain's page.

## Decisions

### 1. ReportLab (`Platypus`) as core dependency over WeasyPrint, Playwright, and `xhtml2pdf`

- **Choice**: Add `reportlab>=4.0.0` (BSD license; transitive `Pillow` MIT-CMU and `charset-normalizer` MIT) to `[project].dependencies` and implement a dedicated Platypus renderer (`src/arodonata/reports/_renderer_pdf.py`).
- **Rationale**: Zero LGPL/GPL/MPL dependencies, pure prebuilt wheels (~5–6 MB total) across macOS/Linux/Windows with no OS C libraries (`pango`/`cairo`/`glib`), synchronous execution matching `render_change_report()`, and explicit layout primitives (`PageBreak`, `repeatRows=1`, `KeepTogether`, `splitInRow=1`).
- **Alternatives considered**:
  - *WeasyPrint*: Reuses HTML directly, but requires native `pango`/`glib` system libraries (poor Windows support) and pulls `Pyphen` (`MPL-1.1 / LGPL-2.1+ / GPL-2.0+`).
  - *Playwright / Chromium*: ~150–300 MB browser binary download and async-only inside active event loops (`asyncio`).
  - *xhtml2pdf*: Weak CSS support (no Grid/chips), raises `LayoutError` on tall cells, and pulls LGPL-3.0 dependencies (`svglib`, `python-bidi`).

### 2. Preserve default `formats=("html", "markdown", "json")`

- **Choice**: Add `"pdf"` to `SUPPORTED_REPORT_FORMATS`, `ReportFormat`, and `RenderedReportBundle.pdf: bytes | None = None` (`bundle["pdf"]`, `"pdf" in bundle`), while keeping default `formats=("html", "markdown", "json")` unchanged in `render_change_report()` and `build_change_report()`.
- **Rationale**: Callers who only consume HTML/Markdown/JSON incur zero PDF rendering overhead, and existing callers checking `bundle.pdf is None` remain 100% backward-compatible.

### 3. Reuse `_CellFormatter` via `_PDF_FMT` and ReportLab `Paragraph` XML markup

- **Choice**: Add ReportLab XML escaping (`xml.sax.saxutils.escape` with `"` -> `&quot;`), `render_safe_inline_markdown_pdf`, and `_PDF_FMT` in `src/arodonata/reports/_renderer_formatting.py` so `_render_list_cell`, `_render_scalar_cell`, `_render_nat_rule_cells`, `_render_enabled_cell`, and `_render_object_details` work identically for PDF.
- **Rationale**: Eliminates duplicated diff/NAT/object-summary logic across renderers. Because ReportLab `Paragraph` uses a strict XML parser rather than HTML5, escaping avoids HTML-only entities and emits only ReportLab-supported inline tags (`<b>`, `<i>`, `<strike>`, `<font name=... color=... backColor=...>`, `<a href=... color="#1d4ed8">`, `<br/>`). `RenderOptions.title` and `header_fields` are re-sanitized via `redact_sid` and `sanitize_mapping` identically to `_renderer_html.py`.

### 4. Landscape A4 Layout, Pagination, and Table Resilience

- **Choice**:
  - **Page geometry**: `landscape(A4)` (`841.89 x 595.28 pt`) with `10 mm` left/right/top margins and `12 mm` bottom margin (~`785 pt` usable content width).
  - **Session boundaries**: Session 0 follows the report title, header metadata grid, and warnings block on Page 1; every subsequent `SessionChangeReport` (`idx > 0`) starts with `PageBreak()` so a second domain/session never appears as a trailing fragment.
  - **Tables**:
    - `Rule Changes` (10 columns: `No.`, `Status`, `Enabled`, `Name`, `Source`, `Destination`, `Services & Applications`, `Action`, `Track`, `Comments`) and `Object Changes` (5 columns: `Status`, `Type`, `Name`, `UID`, `Details`) use fixed proportional column widths summing to usable width, `repeatRows=1` (dark-blue `#253245` header repeats on overflow pages), `splitByRow=1`, and `splitInRow=1` (prevents `LayoutError` when a single rule cell contains 50+ objects taller than one page).
    - Yellow section banner rows (`#eee8aa`) span all 10 columns (`SPAN`) and pair with their first rule row via `NOSPLIT` so section banners never orphan at the bottom of a page.
    - `Field Diffs` tables wrap compact tables (`<= 12` rows) with their `<h4>` heading in `KeepTogether(...)`, and use `keepWithNext=True` + `repeatRows=1` for larger diff tables.
  - **Page footer**: Two-pass `_NumberedCanvas` draws a muted footer rule with truncated sanitized report title and UTC timestamp on the left, and `Page X of Y` on the right.

### 5. Unicode TrueType Font Discovery with Safe Type1 Fallback

- **Choice**: Probe standard system TrueType font candidates (`DejaVuSans`, `LiberationSans`, `NotoSans`, macOS `Arial Unicode`/`Arial`, Windows `arial.ttf`, plus Bold/Italic and Monospace counterparts) and register them once for ReportLab. When no Unicode TTF family exists (e.g., minimal container), fall back deterministically to built-in Type1 `Helvetica` / `Courier` and transliterate non-Latin-1 glyphs (`→` -> `->`, `✓` -> `YES`, `✗` -> `NO`, `▾` -> `>`, `●` -> `*`, ` – ` -> `-`, replacing any remaining non-Latin-1 codepoints safely). Expose an internal font-resolution hook for deterministic unit testing of both paths.
- **Rationale**: Standard desktops and Linux servers render full Cyrillic and SmartConsole Unicode glyphs cleanly without bundling large TTF files in the wheel, while minimal containers never fail or emit missing-glyph boxes.

### 6. Test Verification and Strict Typing

- **Choice**: Add `pypdf>=5.0.0` (BSD-3-Clause, pure Python) to `[dependency-groups].dev` for automated PDF structure, page-dimension, and text assertions in unit tests, and configure `types-reportlab` (or `[[tool.mypy.overrides]]` if needed) so `uv run mypy src` stays strict and clean.

## Risks / Trade-offs

- `[Core dependency footprint (+5-6 MB for reportlab + Pillow)]` → Pure wheels with zero OS C libraries and clean BSD/MIT licenses keep installation frictionless on all platforms; default `formats` stays unchanged so runtime overhead is zero unless `"pdf"` is requested.
- `[Minimal container lacking system TrueType fonts]` → Deterministic fallback to built-in Type1 Helvetica with ASCII symbol mapping ensures rendering never fails, trading Unicode glyphs for legible ASCII only on fontless hosts.
- `[Single rule with 50+ objects exceeding one Landscape A4 page height]` → Enabling `splitInRow=1` on Platypus tables prevents `LayoutError` while `splitByRow=1` preserves whole-row boundaries for normal rules.
- `[Maintaining a third renderer alongside HTML and Markdown]` → Minimized by sharing `_CellFormatter` (`_PDF_FMT`), NAT cell formatters, and canonical object details in `_renderer_formatting.py`.

## Migration Plan

- Purely additive for callers using default `formats` or explicit `html`/`markdown`/`json`.
- Existing code or tests asserting `render_change_report(..., formats=("pdf",))` raises `UnsupportedFormat` must update that negative check to a genuinely unrecognized format (such as `"docx"`).
