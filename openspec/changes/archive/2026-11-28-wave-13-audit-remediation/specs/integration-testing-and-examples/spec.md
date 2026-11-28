# Spec Delta

## ADDED Requirements

### Requirement: Clean-Install Testing Imports, Change-Delta Inline-Layer Parity, and Example Guard Fix

**ID**: REQ-ITEST-023\
**Intent**: Keep arodonata.testing usable without undeclared platformdirs, align emulator show-changes inline-layer resolution, and fix example teardown error handling.\
**Non-goals**: Adding platformdirs as a mandatory runtime dependency unless fallback is insufficient (`REQ-ITEST-006`).

Importing `arodonata.testing` and running `mock_server` MUST succeed in clean wheel installs without `platformdirs` installed by falling back to standard library XDG/home cache paths. Emulator `show-changes` delta computation MUST share `_emulator_projection` constants and resolve `inline-layer` references cleanly, and `examples/_session_guard.py` MUST read `ApiCallResult.error_code` on revert failures.

#### Scenario: SCN-ITEST-023-1 — arodonata.testing imports cleanly without platformdirs installed

- **GIVEN** a non-editable environment where `platformdirs` is unavailable
- **WHEN** a test imports `arodonata.testing` (`FileReplayApiMock`) or resolves the dataset cache directory
- **THEN** import and default cache directory resolution SHALL succeed using standard-library cache paths without `ModuleNotFoundError`

#### Scenario: SCN-ITEST-023-2 — Emulator show-changes resolves inline-layer and session guard handles revert failure

- **GIVEN** an access or HTTPS rule `inline-layer` update queried via `show-changes` in `FileReplayApiMock`, or a failed `revert-to-revision` `ApiCallResult` in `examples/_session_guard.py`
- **WHEN** `compute_session_delta()` or `_restore_to_baseline()` executes
- **THEN** `show-changes` deltas SHALL emit resolved `{uid, name, type}` summaries for `inline-layer`
- **AND** `_restore_to_baseline()` SHALL inspect `result.error_code` without raising `AttributeError`
