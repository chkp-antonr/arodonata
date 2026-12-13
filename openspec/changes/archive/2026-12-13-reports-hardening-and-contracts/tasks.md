# Tasks

## 1. Closed Algebraic Types, Unions, and `ChangeReportService` Facade

- [x] 1.1 Define `ChangeOp(StrEnum)`, `ReportFormatKind(StrEnum)`, `NumberingSource(StrEnum)`, and `ReportWarningCode(StrEnum)` (with all 13 codes including `range_bounds_inverted`) in `src/arodonata/reports/models.py`, keeping `WarningCode` flat for `get_args(WarningCode)` and `OwnedSession.sid` `str`-compatible while emitting `ReportWarningCode` members internally; verify `SCN-REPORT-015-1` unit tests pass and `ReportWarningCode` values match `get_args(WarningCode)`.
- [x] 1.2 Define closed `PlacementDecision` union in `src/arodonata/reports/placement.py` and `RangeBounds` union in `src/arodonata/reports/_collector_range.py` with exhaustive `match` + `assert_never`, plus `ChangeReportService` in `src/arodonata/reports/service.py` re-exported from `arodonata.reports` and `arodonata` (preserving module-level `@traced` signatures and `ArodonataClient` delegation); verify `SCN-REPORT-015-2` unit tests and `tests/unit/test_wave5_domain_engines.py` pass (`<= 700 LOC`).

## 2. PDF & Markdown Renderer Hardening and `known_sids` Hygiene

- [x] 2.1 Fix `_renderer_pdf.py` and `_renderer_formatting.py` so `_prepare_pdf_text` runs strictly before XML escaping, `KeepTogether` is omitted when `FieldDiff` size can overflow Landscape A4, and `footer_left` strips `\r`/`\n`; verify `SCN-REPORT-016-1` unit tests in `tests/unit/test_change_report_pdf.py` pass with both Unicode and `force_builtin_fonts=True`.
- [x] 2.2 Fix `render_safe_inline_markdown_md` in `_renderer_formatting.py` (split inline tokens before collapsing `\r`/`\n`, use `escape_markdown_code` inside single-line backticks) and escape `[`/`]` in Markdown object-summary lists via `list_brackets` in `_object_summary.py`; verify `SCN-REPORT-016-2` unit tests in `tests/unit/test_change_reports.py` pass.
- [x] 2.3 Propagate normalized optional keyword-only `known_sids: Sequence[str] | None = None` across `collect_change_report`, `_discover_target_sessions`, `_OwnedSessionContext`, `_parse_rule_and_object_changes`, `apply_session_rule_placement`, `render_change_report`, `build_change_report`, `ChangeReportService`, and all 4 renderers (`html`, `markdown`, `json` via `sanitize_mapping(report.model_dump(mode="json"))`, `pdf`); verify `SCN-REPORT-016-4` unit and canary tests pass with zero SID leaks and without mutating caller `ChangeReport` objects.

## 3. Collector, Diffs, `plan_report`, and Placement Bug Closures

- [x] 3.1 Replace `"nat" in low` substring matching with exact/token matching in `_collector_diffs.py` and reuse it in `plan_report.py`; use safe `_parse_bool_flag` (`"false"` -> `False`) and case-insensitive `field_name.lower() in ("rule-number", "position")` in `_collector_changes.py`, `_collector_diffs.py`, and `plan_report.py`; verify `SCN-REPORT-016-3` unit tests pass.
- [x] 3.2 Extract `_collector_range.py` helpers from `collector.py` (keeping `collector.py <= 700 LOC`), enforce full-page monotone non-increasing timestamps in `_build_range_stop_predicate`, wire `warnings=warnings` on all internal `_filter_range_sessions` calls to emit `range_bounds_inverted` for inverted bounds, guard `locks`/`changes` int parsing against `bool`/non-numeric values in `collector.py` and `placement.py`, and filter `matched_locs` in `placement.py` via truthiness on `package_uid`/`package_name`/`layer_uid` (including `layer_uid=""` unit case); verify `SCN-REPORT-016-3` and `tests/unit/test_wave5_domain_engines.py` pass and offline `EA-010` / `EA-S5` parsing behavior remains intact.

## 4. Contract Schema v2 (`scripts/check_contracts.py`), `ChangeReportService.yaml`, and `ADR-008`

- [x] 4.1 Extend `scripts/check_contracts.py` backward-compatibly for optional `public_contracts[].guarantees`, `public_contracts[].enforces`, optional `concurrency`, and `check_kind` test-directory checks (`property` in `tests/property/`, `canary` strictly in `tests/property/test_secret_canary.py`), and add `SCN-ITEST-049-1..2` tests in `tests/unit/test_check_contracts.py`; verify `uv run pytest tests/unit/test_check_contracts.py` passes.
- [x] 4.2 Add compact `enforces` / `guarantees` / `concurrency` blocks to `openspec/contracts/LoginCoordinator.yaml` and `openspec/contracts/ApiTransport.yaml`, create `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`), promote `docs/adr/ADR-008-reports-hardening-and-contract-schema-v2.md` from `Proposed` to `Accepted` (alongside `ADR-005`) in `docs/adr/README.md`; verify `uv run python scripts/check_contracts.py` passes with 0 findings.

## 5. Hypothesis Property / Oracle Suites and Transport Determinism

- [x] 5.1 Create `tests/property/test_reports_renderer_invariants.py` (`@pytest.mark.spec("SCN-REPORT-017-2")`, `@pytest.mark.invariant("INV-REP-001", "INV-REP-004")`) fuzzing all 4 formats (`html`, `markdown`, `json`, `pdf` Unicode + `force_builtin_fonts=True`) with hostile markup, 120+ diffs, and `CANARY_SID`; verify `uv run pytest tests/property/test_reports_renderer_invariants.py` passes.
- [x] 5.2 Create `tests/property/test_reports_range_oracle.py` (`@pytest.mark.spec("SCN-REPORT-017-2")`, `@pytest.mark.invariant("INV-REP-002", "INV-REP-003")`) comparing early-stop pagination against a full-scan oracle under `EA-025` cross-page descending order (plus negative checks that non-monotone `[T10, T12, T8]` / equal / missing pages never stop prematurely, offline `EA-010` / `EA-S5` `show-changes` structures, `range_bounds_inverted`, rulebase type tokens, and safe bool/int parsing) and fix `tests/property/test_transport_invariants.py` (`now_box[0] += 11.0` before `connect_refused`); verify `uv run pytest tests/property/test_reports_range_oracle.py tests/property/test_transport_invariants.py` passes deterministically.

## 6. Final Integration Verification & Documentation Sync

- [x] 6.1 Run full Python quality gates (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh cov` >= 85% pure branch / >= 90% combined) and verify zero failures.
- [x] 6.2 Rebuild NotebookLM/plugin bundles (`uv run python docs/scripts/build_notebooklm_docs.py` and `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`) and run Markdown + OpenSpec + contract + assumption gates (`npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`, `openspec validate --all --strict --no-interactive`, `openspec validate --specs --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `uv run python scripts/check_external_assumptions.py`, `uv run python scripts/check_contracts.py`).

## Workflow follow-up

- Run `/openspec-gate design` before starting `/opsx:apply`.
- Archive the change (`openspec archive`) after implementation and verification pass, then run `/openspec-gate pr` once before opening the PR.
