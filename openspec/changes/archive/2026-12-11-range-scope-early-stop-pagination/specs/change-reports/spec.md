# Spec Delta

## MODIFIED Requirements

### Requirement: Scope Validation and Read-Only Change Collection

**ID**: REQ-REPORT-001\
**Intent**: Collect auditable Check Point session change evidence safely in read-only mode while bounding UID resolution calls and validating scopes.\
**Non-goals**: Synthesizing field diffs or filtering background `"System"` maintenance noise (`REQ-REPORT-002`).

`collect_change_report(api, cache, scopes, ...)` SHALL validate `SessionScope` and `RangeScope` inputs strictly (raising `pydantic.ValidationError` or `ChangeReportInputError` on invalid bounds or naive datetimes), bind unkeyed `OwnedSession` only to single-session scopes, query `show-changes` strictly read-only without mutating `CachePort` tables, deduplicate sessions, and record partial failures as `ReportWarning` entries.

#### Scenario: SCN-REPORT-001-2 — Timezone-aware date range conversion, early-stop descending pagination, and exact publish-time filtering

- **GIVEN** a `RangeScope` with timezone-aware `from_date` and/or `to_date`
- **WHEN** `collect_change_report` queries published sessions in the range
- **THEN** it SHALL omit unsupported `from` and `to` server date parameters from `show-sessions`
- **AND** it SHALL convert bounds to UTC and filter returned sessions client-side by exact UTC publish timestamp
- **AND** when `from_date` is set without `from_session` or `to_session`, it SHALL stop descending `show-sessions` pagination early once a confirmed descending page drops older than `from_date` minus a 5-minute safety margin, while continuing full pagination on ascending/unparsed pages or session-bounded ranges

### Requirement: RangeScope Target Session Date Omission, Warning Schema Parity, and Single-Warning OwnedSession Context

**ID**: REQ-REPORT-009\
**Intent**: Ensure `to_session`-bounded ranges omit server-side date filters symmetrically with `from_session`, keep `WarningCode` aligned with emitted codes, and centralize `OwnedSession` invalidation cleanly.\
**Non-goals**: Unparsed timestamp fail-closed behavior (`REQ-REPORT-008`) or inline Markdown escaping (`REQ-REPORT-008`).

`RangeScope` SHALL always omit unsupported `from` and `to` server date parameters on `show-sessions` (including when `to_session` is paired with `from_date`/`to_date`), `WarningCode` SHALL include `"range_session_not_found"`, and `_OwnedSessionContext` SHALL track and disable failing `OwnedSession` credentials cleanly with a single warning.

#### Scenario: SCN-REPORT-009-1 — RangeScope to_session server-date omission, range_session_not_found schema parity, and single-disable OwnedSession context

- **GIVEN** a `RangeScope(to_session=..., from_date=..., to_date=...)` alongside a `SessionScope` whose `OwnedSession` fails on initial `show-session`
- **WHEN** `collect_change_report()` discovers target sessions and collects metadata/changes/UIDs
- **THEN** `show-sessions` SHALL omit `from` and `to` parameters when `to_session` is set, `WarningCode` SHALL validate `"range_session_not_found"`, and `_OwnedSessionContext` SHALL disable the failing `OwnedSession` once with a single warning so subsequent calls never reuse it
