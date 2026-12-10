# Spec Delta

## ADDED Requirements

### Requirement: Change Report Rulebase Refresh Failure Live Fallback and Warning Visibility

**ID**: REQ-REPORT-012\
**Intent**: Ensure failed coordinator rulebase warming during change-report placement still attempts read-only live published-rulebase fallback and records SID-redacted warnings.\
**Non-goals**: Changing placement numbering rules (`REQ-REPORT-003`) or HTML/Markdown escaping (`REQ-REPORT-002`).

When coordinator rulebase warming fails during change-report placement, the placement resolver SHALL leave `warmed_via_coordinator` unset, fall back to read-only live published-rulebase collection, and append SID-redacted `ReportWarning` entries for refresh and fallback failures.

#### Scenario: SCN-REPORT-012-1 — Failed coordinator rulebase warming falls through to live published-rulebase fallback with ReportWarning

- **GIVEN** `get_change_report()` running against a cold cache where `refresh_rulebase_fn()` raises an error (other than `ServerIdentityError`)
- **WHEN** placement resolves rulebase numbering
- **THEN** `warmed_via_coordinator` SHALL remain `False` so `collect_domain_rulebase_snapshot()` still executes as a read-only live fallback
- **AND** SID-redacted `ReportWarning` entries SHALL be recorded in `report.warnings` for refresh failure (and any live-fallback failure)
