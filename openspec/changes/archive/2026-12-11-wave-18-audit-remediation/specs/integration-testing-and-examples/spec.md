# Spec Delta

## ADDED Requirements

### Requirement: Replay Inline Bundle Run-Script Parity, Override State Isolation, Show-Changes Range Domain Binding, and Bucket 8 Doc Parity

**ID**: REQ-ITEST-035\
**Intent**: Fix `FileReplayApiMock` failures and state leaks on inline `GatewayCommandBundle` `run-script` and `show-changes` range queries, and align integration testing documentation with Bucket 8 and runner targets.\
**Non-goals**: Adding new integration buckets beyond `b1..b8` (`REQ-ITEST-001`, `REQ-ITEST-029`).

`FileReplayApiMock` SHALL execute inline `===ARODONATA_EXEC_BUNDLE_START===` `run-script` payloads without `UnboundLocalError`, include `_bundle_overrides` and `_sgm_command_overrides` in `snapshot_state()` / `restore_state()` / `reset()`, enforce domain binding on `handle_show_changes()` range queries, and align specification/README/testing documentation with `tests/integration/b1..b8` and `int-8` / `int-inventory` / `int-ro` / `int-smoke-rw`.

#### Scenario: SCN-ITEST-035-1 — FileReplayApiMock handles inline bundle run-script and snapshots/resets CLI overrides cleanly

- **GIVEN** a replay harness exercising `collect_gateway_commands(..., transports=["cprid"], cprid_script_mode="inline")` and mutating `_bundle_overrides` / `_sgm_command_overrides` between `snapshot_state()` and `restore_state()` or `reset()`
- **WHEN** `handle_run_script()` executes and `FileReplayApiMock` restores or resets state
- **THEN** `handle_run_script()` SHALL resolve inline bundle output cleanly without raising `UnboundLocalError` for `m_vsid`
- **AND** `snapshot_state()`, `restore_state()`, and `reset()` SHALL restore/clear `_bundle_overrides` and `_sgm_command_overrides` without cross-test leaks

#### Scenario: SCN-ITEST-035-2 — handle_show_changes enforces domain binding on range queries and docs reflect Bucket 8

- **GIVEN** a `FileReplayApiMock` session bound to Domain A calling `show-changes` with a range (`from-date`/`from-session`, without `to-session`) on Domain B
- **WHEN** `handle_show_changes()` processes the request
- **THEN** it SHALL return `generic_err_object_not_found` (HTTP `404`), matching `to-session` domain-binding guards
- **AND** `openspec/specs/integration-testing-and-examples/spec.md`, `README.md`, and `docs/development/testing.md` SHALL reflect `b1..b8`, `int-8`, `int-inventory`, `int-ro`, and `int-smoke-rw`
