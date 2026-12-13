# Proposal

## Why

As Wave 2B of the four-layer hardening initiative on `arodonata_v2` (following `rulebase-hardening-and-contracts`), auditing `src/arodonata/reports/` and `scripts/check_contracts.py` uncovered concrete bug classes and verification gaps: unconstrained literal strings and implicit placement/range state unions, ReportLab XML markup corruption during post-escape ASCII transliteration, unbounded `KeepTogether` wrapping (`LayoutError` on large single diffs), unstripped footer newlines, Markdown inline-code escaping mismatches (`|` and HTML entities inside backticks) and unescaped `[`/`]` in object-summary cells, `"nat" in low` substring misclassification (e.g. `"destination"`) in both `_collector_diffs.py` and `plan_report.py`, non-monotone `RangeScope` early-stop pagination checks, silent empty results on inverted session/date range bounds, unsafe `bool("false")` coercion and unguarded `int(locks)` parsing, uncontextualized `placement.py` rule location selection, incomplete `known_sids` propagation across scope sessions and renderers, tight Wave-5 `<= 700 LOC` headroom in `collector.py` (678 LOC), a stochastic Hypothesis failure in `tests/property/test_transport_invariants.py`, and missing v2 contract-gate checks (`guarantees`, `enforces`, `concurrency`, `check_kind` test-directory enforcement).

## What Changes

- **Closed algebraic types and `ChangeReportService` facade (`src/arodonata/reports/`):**
  - Introduce `ChangeOp(StrEnum)`, `ReportFormatKind(StrEnum)`, `NumberingSource(StrEnum)`, and `ReportWarningCode(StrEnum)` (13 codes including `range_bounds_inverted`), keeping `WarningCode = Literal[...]` flat for `get_args(WarningCode)` compatibility and `OwnedSession.sid` as a `str`-compatible field for `MMP`/`MMP_v2`/`FPCR_v2` compatibility.
  - Define closed dataclass unions `PlacementDecision` (`OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered`) in `placement.py` and `RangeBounds` (`DateRange | SessionRange | HybridRange`) for range collection, dispatched via exhaustive `match` + `typing.assert_never`.
  - Introduce a thin `ChangeReportService` facade in `src/arodonata/reports/service.py` (re-exported from `arodonata.reports` and `arodonata`) while preserving 100% compatibility of existing module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`) and `@traced` span identities.
- **Confirmed bug-class closures & end-to-end `known_sids` hygiene (`src/arodonata/reports/`):**
  - PDF rendering (`_renderer_pdf.py`, `_renderer_formatting.py`): transliterate Unicode symbols strictly before XML escaping (never after `_esc_pdf` / `render_safe_inline_markdown_pdf`), avoid `KeepTogether` when diff row/item volume can overflow a single Landscape A4 page, and strip `\r`/`\n` from `footer_left` before `canvas.drawString(...)`.
  - Markdown rendering (`_renderer_formatting.py`, `_object_summary.py`): split inline tokens before collapsing `\r`/`\n` so multiline backticks stay neutralized, format single-line inline code spans with `escape_markdown_code` (escaping `|` without `&amp;`/`&lt;` mangling), and escape `[`/`]` around Markdown object-summary lists.
  - Collector, diffs, `plan_report`, and `placement`: replace `"nat" in low` substring matching with exact/token matching via a shared helper in both `_collector_diffs.py` and `plan_report.py`; enforce full-page monotone non-increasing timestamps in `_build_range_stop_predicate`; emit an explicit `range_bounds_inverted` `ReportWarning` when `from_session > to_session` or hybrid date/session bounds invert; safely parse string booleans (`"false"` -> `False`) and non-bool integer `locks`/`changes`; check `field_name.lower() in ("rule-number", "position")` case-insensitively; filter `matched_locs` in `placement.py` by `package_uid`/`package_name`/`layer_uid` before choosing `pkg_locs[0]`; extract range/parsing helpers into `reports/_collector_range.py` so `collector.py` stays well below `<= 700 LOC`.
  - Propagate `known_sids` across all scope sessions, `ReportWarning`, `RawResponse`, `placement.py`, and all 4 renderers (`html`, `markdown`, `json`, `pdf`), accepting an optional keyword-only `known_sids` parameter across collection, placement, rendering, and `ChangeReportService`.
- **Contract schema v2 (`scripts/check_contracts.py`) & `ChangeReportService.yaml`:**
  - Extend `scripts/check_contracts.py` backward-compatibly with optional `public_contracts[].guarantees`, `public_contracts[].enforces` (checked against the contract's `invariants`), optional `concurrency` (`model`, `cancel_cleanup`), and `check_kind` test-location validation (`property` -> `tests/property/`, `canary` -> `tests/property/test_secret_canary.py`), plus unit tests in `tests/unit/test_check_contracts.py` and compact exemplar updates in `LoginCoordinator.yaml` and `ApiTransport.yaml`.
  - Add `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`) with `enforces` and `guarantees`, alongside `docs/adr/ADR-008-reports-hardening-and-contract-schema-v2.md`.
- **Hypothesis property/oracle suites & transport determinism (`tests/property/`):**
  - Add `tests/property/test_reports_renderer_invariants.py` (`INV-REP-001`, `INV-REP-004`) and `tests/property/test_reports_range_oracle.py` (`INV-REP-002`, `INV-REP-003`).
  - Fix the stochastic pooled-socket reuse race on `connect_refused` in `tests/property/test_transport_invariants.py` by advancing `now_box[0] += 11.0` so idle pooled sockets expire deterministically before `connect_refused`.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `change-reports`: Add closed report enums, `PlacementDecision` / `RangeBounds` unions, `ChangeReportService` facade, PDF/Markdown/collector/placement bug closures, end-to-end `known_sids` redaction, `ChangeReportService.yaml` contract, and Hypothesis renderer/range oracle suites (`REQ-REPORT-015`, `REQ-REPORT-016`, `REQ-REPORT-017`).
- `integration-testing-and-examples`: Extend `scripts/check_contracts.py` with backward-compatible v2 contract schema fields (`guarantees`, `enforces`, `concurrency`) and `check_kind` test-directory enforcement (`REQ-ITEST-049`).

## Impact

- **Affected modules:** `src/arodonata/reports/{__init__,models,collector,_collector_changes,_collector_diffs,_collector_range,_object_summary,_renderer_formatting,_renderer_html,_renderer_markdown,_renderer_pdf,placement,plan_report,renderer,service}.py`, `src/arodonata/__init__.py`, `scripts/check_contracts.py`.
- **Contracts, ADR, & tests:** `docs/adr/ADR-008-reports-hardening-and-contract-schema-v2.md`, `docs/adr/README.md`, `openspec/contracts/{ChangeReportService,LoginCoordinator,ApiTransport}.yaml`, `tests/unit/test_check_contracts.py`, `tests/unit/test_change_report*.py`, `tests/property/test_reports_renderer_invariants.py`, `tests/property/test_reports_range_oracle.py`, `tests/property/test_transport_invariants.py`.
- **External assumptions:** `EA-009`, `EA-010`, `EA-025`, `EA-S5`.
