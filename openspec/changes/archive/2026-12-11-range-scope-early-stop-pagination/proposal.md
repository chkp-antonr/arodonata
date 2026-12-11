# Proposal

## Why

Check Point Management API `show-sessions` (`v1.9`–`v2.2`) does not accept `from` or `to` date parameters—passing them fails on live Management Servers with `Unrecognized parameter [from]`. Removing those unsupported parameters resolves the failure, but scanning every published session across large MDS domains (thousands of historical sessions) on every `RangeScope` call creates unnecessary API traffic and rate-limit pressure. Because `show-sessions` returns published sessions sorted descending by publish time by default, `paginate_objects` and `RangeScope` can safely stop pagination once a descending page drops older than `from_date` minus a 5-minute safety margin.

## What Changes

- Add optional `stop_when: PageStopPredicate | None = None` support to `paginate_objects()`, `ApiPort.api_query()`, `AMgmtClient.api_query()`, `FileReplayApiMock.api_query()`, and `ArodonataClient.api_query()` so descending queries can halt early after boundary-swap recovery without raising a final-count `paging_inconsistent` error.
- Remove unsupported `from`/`to` parameters from `RangeScope` `show-sessions` payloads in `src/arodonata/reports/collector.py`, filter returned sessions client-side by exact UTC publish timestamp, and wire descending early-stop pagination (`limit=100`, 5-minute safety margin) when `from_date` is set without `from_session`/`to_session` (while falling back cleanly when injected test doubles do not accept `stop_when`).
- Enforce the Check Point `show-sessions` parameter allowlist in `FileReplayApiMock` (`_replay_dispatch.py`) and assert zero warnings in `test_change_report_range_scope`.
- Document the `show-sessions` schema and descending early-stop behavior in `docs/troubleshooting/checkpoint-api-quirks.md`.

## Capabilities

### New Capabilities

None – extends existing `change-reports` and `transport-and-tls` capabilities.

### Modified Capabilities

- `change-reports`: Update `REQ-REPORT-001` (`SCN-REPORT-001-2`) and `REQ-REPORT-009` (`SCN-REPORT-009-1`) to omit unsupported `from`/`to` parameters on `show-sessions` and stop descending pagination early when `from_date` is bounded without session UIDs.
- `transport-and-tls`: Extend `REQ-TRANS-006` (`SCN-TRANS-006-4`) to specify optional `stop_when` early-stop pagination.

## Impact

- `src/arodonata/adapters/checkpoint/pager.py`, `src/arodonata/core/ports/__init__.py`, `src/arodonata/adapters/checkpoint/client.py`, `src/arodonata/client/lifecycle.py`, `src/arodonata/testing/replay_mock.py`, `src/arodonata/testing/_replay_dispatch.py`, `src/arodonata/reports/collector.py`.
- `tests/unit/test_pager.py`, `tests/unit/test_change_reports.py`, `tests/spec/test_spec_cpcrud_reports_rulebase.py`, `tests/integration/b1/test_change_report_reads.py`.
- `docs/troubleshooting/checkpoint-api-quirks.md`, `CHANGELOG.md`, `docs-notebooklm/*`.
