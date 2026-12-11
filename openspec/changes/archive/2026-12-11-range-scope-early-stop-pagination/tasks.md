# Tasks

## 1. Pager & Port Early-Stop Support

- [x] 1.1 Add `PageStopPredicate` and `stop_when` to `paginate_objects()` and `_run_single_pagination_pass()` in `src/arodonata/adapters/checkpoint/pager.py`, and wire it through `ApiPort.api_query()`, `AMgmtClient.api_query()`, `FileReplayApiMock.api_query()`, and `ArodonataClient.api_query()`.
- [x] 1.2 Add `@pytest.mark.spec("SCN-TRANS-006-4")` unit tests in `tests/unit/test_pager.py` verifying early stop on multi-page datasets and preserved `total` continuity checks.

## 2. RangeScope Collector & Replay Mock Hardening

- [x] 2.1 Remove unsupported `from`/`to` date keys from `show-sessions` in `src/arodonata/reports/collector.py` and attach `_build_range_stop_predicate()` with `limit=100` and `_supports_stop_when()` guard.
- [x] 2.2 Enforce `_SHOW_SESSIONS_ALLOWED_PARAMS` in `src/arodonata/testing/_replay_dispatch.py` and reuse it in `tests/unit/test_change_reports.py`.
- [x] 2.3 Update `SCN-REPORT-001-2` test in `tests/spec/test_spec_cpcrud_reports_rulebase.py`, add multi-page descending/ascending/missing-UID early-stop tests in `tests/unit/test_change_reports.py`, and add `assert not report.warnings` in `tests/integration/b1/test_change_report_reads.py`.

## 3. Documentation, Specs & Verification

- [x] 3.1 Update `openspec/specs/change-reports/spec.md`, `openspec/specs/transport-and-tls/spec.md`, `docs/troubleshooting/checkpoint-api-quirks.md`, `CHANGELOG.md`, and rebuild `docs-notebooklm/` + plugin references.
- [x] 3.2 Run `ruff`, `mypy`, `openspec validate --all --strict`, `check_spec_traceability.py`, and `pytest`.
