# Tasks

## 1. Dependencies and Data Models

- [x] 1.1 Add `reportlab>=4.0.0` (with BSD license review comment) to `[project].dependencies` and add `pypdf>=5.0.0` (plus `types-reportlab` or `[[tool.mypy.overrides]]` for `reportlab.*`) to `[dependency-groups].dev` in `pyproject.toml`, run `uv sync`, and verify `uv run python -c "import reportlab, pypdf"` succeeds.
- [x] 1.2 Extend `ReportFormat`, `SUPPORTED_REPORT_FORMATS`, `RenderedReportBundle` (`pdf: bytes | None = None`, `__getitem__`, `__contains__`), and `UnsupportedFormat` messages/docstrings in `src/arodonata/reports/models.py`, `src/arodonata/reports/_renderer_formatting.py`, `src/arodonata/reports/renderer.py`, `src/arodonata/core/errors.py`, and `src/arodonata/client/rulebase_reports.py`; verify with `uv run mypy src` and unit tests covering `bundle["pdf"]`, `"pdf" in bundle`, default `formats`, and `UnsupportedFormat` on `"docx"`.

## 2. PDF Cell Formatting and ReportLab Renderer

- [x] 2.1 Add ReportLab XML escaping, `render_safe_inline_markdown_pdf`, and `_PDF_FMT` (`_CellFormatter`) in `src/arodonata/reports/_renderer_formatting.py` reusing existing diff, NAT, and object-detail formatters; verify with unit tests covering XML metacharacters (`<script>`, `&`, `<font>`), `javascript:` links, and SID redaction (`@pytest.mark.spec("SCN-REPORT-013-2")`).
- [x] 2.2 Implement `src/arodonata/reports/_renderer_pdf.py` (`_render_pdf_document`, Landscape A4 `SimpleDocTemplate`, `_NumberedCanvas` with `Page X of Y` footers, per-session `PageBreak`, SmartConsole-styled `Rule Changes`, `Object Changes`, and `Field Diffs` tables with `repeatRows=1`/`splitByRow=1`/`splitInRow=1`/section `NOSPLIT`, and Unicode TrueType font discovery with deterministic Helvetica ASCII fallback) and wire it into `render_change_report` in `src/arodonata/reports/renderer.py`.
- [x] 2.3 Add comprehensive PDF unit tests in `tests/unit/test_change_report_pdf.py` (tagged with `@pytest.mark.spec("SCN-REPORT-013-1")`, `@pytest.mark.spec("SCN-REPORT-013-2")`, `@pytest.mark.spec("SCN-REPORT-013-3")`) and update the legacy `"pdf"` `UnsupportedFormat` assertion in `tests/unit/test_change_reports.py` (`SCN-REPORT-005-1..3`) to test an unrecognized format (`"docx"`); verify with `uv run pytest tests/unit/test_change_reports.py tests/unit/test_change_report_pdf.py` checking `%PDF-` header, Landscape A4 dimensions, multi-session page count, extracted text, large-rule overflow, dry-run plan rendering, JSON round-trip, SID redaction, and both Unicode TTF and Helvetica fallback paths.

## 3. Documentation, Example, and Knowledge Bundles

- [x] 3.1 Update `docs/user-guide/change-report.md`, `docs/CAPABILITIES.md`, `examples/10_change_report_evidence.py`, and `docs/examples/10-change-report-evidence.md` to document `"pdf"` format support, `bundle.pdf`, and Landscape A4 output; verify with `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.
- [x] 3.2 Rebuild NotebookLM bundles and synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py` and verify cleanliness with `git diff --stat docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`.

## 4. Full Verification & Quality Gates

- [x] 4.1 Run full repository quality gates (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest --cov --cov-report=json`, `uv run python scripts/check_branch_coverage.py --json coverage.json`, `openspec validate --all --strict --no-interactive`, and `uv run python scripts/check_spec_traceability.py`) and verify all pass with zero warnings or errors.

## Workflow follow-up

- Create or switch to a dedicated feature branch (e.g., `feat/pdf-change-report`) before applying implementation tasks if the active branch holds unrelated work.
- Archive the change with `/openspec-archive-change` after implementation and review are complete, and verify the archived main specification.
