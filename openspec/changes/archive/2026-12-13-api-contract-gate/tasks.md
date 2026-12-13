# Tasks

## 1. Contract module and wrapper

- [x] 1.1 Add `src/arodonata/testing/contract.py` with `ApiContractChecker` (memoized `validate_payload` per `(command, version, canonical payload)`, bounded LRU), `ApiContractViolation`, `ApiContractViolationError`, `MOCK_EXTENSION_COMMANDS`, and `CONTRACT_WAIVERS`; verify with new `tests/unit/test_api_contract_gate.py` covering each issue code, waiver lookup, and the rule that every registry entry has non-empty justification text.
- [x] 1.2 Add `ContractCheckingApiPort` wrapping any `ApiPort` (`api_call`, `api_query`, pass-through of all other attributes), recording violations and raising `ApiContractViolationError`; verify `@pytest.mark.spec("SCN-ITEST-037-2")` pass-through and violation recording tests pass and `uv run mypy src` is clean.
- [x] 1.3 Create `tests/conftest.py` with a `contract_checked` fixture that wraps a double and fails the test at teardown when violations were recorded; verify `@pytest.mark.spec("SCN-ITEST-037-1")` using a double whose caller swallows the error.
- [x] 1.4 Export the wrapper, checker, and registries from `arodonata.testing.__init__` and document them in `docs/development/testing.md`; verify the documented snippet runs as written.

## 2. Gate in `FileReplayApiMock`

- [x] 2.1 Add `api_version` and `enforce_api_contract` constructor parameters to `FileReplayApiMock`, include them in snapshot/restore/reset initial-state handling, and run the checker in `api_call()` after `validate_command_name()` with the D2 error mapping; verify `@pytest.mark.spec("SCN-ITEST-036-1")` and `@pytest.mark.spec("SCN-ITEST-036-2")`.
- [x] 2.2 Derive the `show-api-versions` response from `api_version`; verify `@pytest.mark.spec("SCN-ITEST-036-4")` for `v1.9` and `v2.2`.
- [x] 2.3 Decide per command whether `assign-global-policy` and `delete-unused-objects` stay as justified `MOCK_EXTENSION_COMMANDS` entries or are removed with their tests (check `src/`, `examples/`, and `docs/` for any consumer first); verify `@pytest.mark.spec("SCN-ITEST-036-3")`.
- [x] 2.4 Emit `DeprecationWarning` when `enforce_api_contract=False` and keep legacy dispatch on that path; verify `@pytest.mark.spec("SCN-ITEST-036-5")`.

## 3. Bring the existing suite under the gate

- [x] 3.1 Add a shared helper for direct mock logins with valid credentials and switch the 44 tests that call `login` without `password`/`api-key`; verify `./pytest.sh` reports no `login` contract violations.
- [x] 3.2 Rename mock-only request fields in the replay handlers to the schema's names (`dependent-domain`, `global-domain`, `new-position`, `type` on `show-unused-objects`) and update the affected tests; verify those tests pass with the gate on.
- [x] 3.3 Re-point the deliberate negative tests (non-integer `rule-number`, missing `layer`/`package`, missing `show-global-domain` selector, `logout` with `continue-session-in-smartconsole`, `login` with `application`, `disconnect` without `uid`) to assert the gate's answer or to send valid payloads; verify each test passes.
- [x] 3.4 Delete `_SHOW_SESSIONS_ALLOWED_PARAMS` and the hand-coded `show-global-domain` selector branch from `_replay_dispatch.py`; verify `tests/unit/test_change_reports.py::test_range_scope_replay_mock_rejects_from_and_collects_cleanly` and the `show-global-domain` selector test still pass through the gate alone.
- [x] 3.5 Run `./pytest.sh` and `./pytest.sh cov`; verify all tests pass and branch coverage stays at or above `85.00%`.

## 4. Ratchet for hand-written doubles

- [x] 4.1 Add `scripts/check_api_contract_doubles.py` (AST scan of `tests/**/*.py` for classes defining `api_call`, baseline comparison, stale-entry detection) with unit tests under `tests/unit/`; verify `@pytest.mark.spec("SCN-ITEST-037-3")` and `@pytest.mark.spec("SCN-ITEST-037-4")`.
- [x] 4.2 Wrap the doubles in `tests/unit/test_sessions.py`, `test_domain_service.py`, `test_pager.py`, and `test_change_reports.py` with `contract_checked`, fixing any violation it reveals in the doubles or reporting it as an SDK finding; verify those four modules pass and are absent from the baseline.
- [x] 4.3 Generate `scripts/api_contract_baseline.json` for the remaining modules and add the script as a step in `.github/workflows/specs.yml`; verify `uv run python scripts/check_api_contract_doubles.py` exits `0` locally.

## 5. Documentation and final verification

- [x] 5.1 Update `docs/troubleshooting/checkpoint-api-quirks.md` (the `show-sessions` bullet now points at the gate) and add a harness-breaking entry to `CHANGELOG.md`; verify `markdownlint` passes on both files.
- [x] 5.2 Capture the real server error codes for an unknown parameter (`EA-A1`), a missing required field, a type error, and an enum error (`EA-A2`) on a lab (read-only bucket) and either align D2 or record the difference in `checkpoint-api-quirks.md`; verify `EA-A1` and `EA-A2` in `design.md` are updated to `live-verified` with the test node id, or left `unverified` with the reason.
- [x] 5.3 Run `uv run ruff check`, `uv run mypy src`, `openspec validate --specs --strict --no-interactive`, and `uv run python scripts/check_spec_traceability.py`; verify all exit `0`.

## Workflow follow-up

- Archive the change after review.
- Shrink `scripts/api_contract_baseline.json` in later changes; remove `enforce_api_contract=False` in the release named in the deprecation warning.
