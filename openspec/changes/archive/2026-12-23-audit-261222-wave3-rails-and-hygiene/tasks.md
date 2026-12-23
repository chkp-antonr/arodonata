# Tasks: Audit 261222 Wave 3 – P2 Verification Rails, Mock Server, Session Guard & Governance Hygiene

## 1. DA-001 – Fail closed on unusable baseline snapshots (`examples/_session_guard.py`)

- [x] 1.1 Make `_last_published_session()` raise `RuntimeError` on an unsuccessful
      `show-last-published-session` call, a non-dict payload, or a missing/empty `uid` (error text names
      domain and Check Point error code only; no SID/secret content).
- [x] 1.2 Make `_restore_to_baseline()` raise a dedicated `BaselineRestoreRefused(RuntimeError)` on an
      empty `target_uid` instead of silently skipping, so the `finally`-block raise skips
      `STATE_FILE.unlink()` and preserves crash-recovery state.
- [x] 1.2b In both recovery call sites (`guarded_session()` recovery branch and `_main()`), catch
      `BaselineRestoreRefused`, quarantine `STATE_FILE` by renaming it to
      `session_guard_state.failed-<UTCstamp>-<pid>.json` (never unlink), and re-raise naming the
      quarantined path; let transient capture failures propagate without quarantine (retry next run).
- [x] 1.3 Verify both `guarded_session()` branches and the `_main()` CLI abort before `_write_state_file()`
      and `yield` when capture fails (no state persisted, no example code run).
- [x] 1.4 Add unit regressions in `tests/unit/test_examples_and_guard.py` tagged
      `@pytest.mark.spec("SCN-ITEST-025-3")`: failed call, non-dict payload, missing/empty `uid`, abort
      before yield with no `STATE_FILE`, restore refusal quarantining `STATE_FILE` content before
      re-raising, and a partial-restore abort (one domain reverted, next domain's drift-check capture
      fails) preserving `STATE_FILE` without quarantine.

## 2. DA-014 – Reject malformed / non-object JSON bodies (`mock_server.py`)

- [x] 2.1 Add `_InvalidJsonBodyError` and an app-level `@web.middleware` that converts it into
      `400 {"code": "generic_err_invalid_parameter", ...}` for every route; keep in-handler authorization
      ordering (401 before 400) and rejection before any `_api_mock` dispatch.
- [x] 2.2 Rewrite `_read_json_dict()`: undecodable text, malformed JSON, or non-object JSON raises
      `_InvalidJsonBodyError` (message carries parser text/type name only – never body content);
      genuinely empty bodies (`""`/whitespace) still normalize to `{}`.
- [x] 2.3 Confirm `mock_server.py` stays `<= 650` LOC (`MAX_MODULE_LOC`) and imports stay within the
      ADR-017 AST boundary (no new cross-boundary imports).
- [x] 2.4 Add HTTP regressions in `tests/unit/test_replay_mock_server_and_hygiene.py` tagged
      `@pytest.mark.spec("SCN-ITEST-008-3")`: malformed JSON, JSON array, and JSON scalar to `publish`
      (authenticated, valid SID) return `400` with `snapshot_state()` unchanged; `{}` and empty-body
      `publish` still commit; one `/__testing__/*` malformed-body drill.

## 3. DA-019 – Per-class API-contract double detection (`scripts/check_api_contract_doubles.py`)

- [x] 3.1 Upgrade the AST scanner to per-class findings `tests/<path>::<ClassName>`: wrapper evidence via
      `contract_checked(...)`, `ContractCheckingApiPort(...)`, or `wrap_api_double(...)` call arguments,
      including same-function local-variable indirection (`x = Double(); contract_checked(x)`);
      module-wide import/fixture presence no longer exempts anything.
- [x] 3.2 Migrate the baseline to schema v2 (`entries: [{module, double, justification}]`) with
      fail-closed loading (unknown `schema_version` or malformed entries raise) and per-class staleness
      (entry stale when the class is removed or now wrapped); keep shrink-only semantics.
- [x] 3.3 Regenerate `scripts/api_contract_baseline.json` via `--write-baseline`, then write individual
      justifications for every newly surfaced legacy double (fault-injection fakes receiving intentionally
      schema-invalid traffic, `FileReplayApiMock` subclasses with built-in enforcement,
      `FailureInjectingApiPort`); verify no grandfathered module silently gains an exemption and the
      already-wrapped classes in the nine surfaced modules are covered, not waived.
- [x] 3.4 Add a unit regression in `tests/unit/test_api_contract_gate.py` tagged
      `@pytest.mark.spec("SCN-ITEST-037-3")`: a mixed module with one wrapped and one unwrapped double
      class (not baselined) is rejected, naming the unwrapped class.

## 4. DA-020 – Global teardown enforcement for direct `ContractCheckingApiPort` instances

- [x] 4.1 Add a thread-safe strong-ref registry (pruned per test by the teardown guard) to `src/arodonata/testing/contract.py`
      (`register_active_contract_port()` called from `__init__`, `active_contract_ports()` snapshot with
      dead-ref pruning) keeping the module within `MAX_MODULE_LOC` and the ADR-017 boundary.
- [x] 4.2 Add `ContractCheckingApiPort.acknowledge_violations()` draining and returning recorded
      violations as the explicit escape hatch for intentional-violation self-tests.
- [x] 4.3 Add the autouse `contract_violation_teardown_guard` fixture in `tests/conftest.py` (snapshot
      `{port: violation_count}` at setup; fail on new ports with violations or pre-existing ports whose
      count grew) and reduce `contract_checked` to a pure constructor wrapper with no teardown assertion
      so the guard is the single reporter (no double teardown failures, no silent drop path).
- [x] 4.4 Audit existing direct-construction self-tests (`tests/unit/test_api_contract_gate.py`,
      `tests/unit/test_cpcrud_hardening.py`, `tests/property/*`, `tests/unit/test_server_profile_matrix.py`,
      `tests/unit/_mock_helpers.py`): drain intentional violations via `acknowledge_violations()` or
      `violations.clear()` so they stay clean without weakening enforcement for SDK tests.
- [x] 4.5 Add regressions tagged `@pytest.mark.spec("SCN-ITEST-037-1")`: a subprocess pytest run with a
      directly constructed `ContractCheckingApiPort` whose `ApiContractViolationError` is swallowed exits
      non-zero listing the violation; an in-process acknowledged-violation test passes its teardown.

## 5. DA-021 – Block star imports in the outbound-boundary gate

- [x] 5.1 Reject every `from <mod> import *` alias in non-allowlisted `src/arodonata/` files in
      `scripts/check_outbound_boundary.py` (fail closed regardless of source module; allowlisted files and
      `tests/` unchanged; verified zero legitimate star imports in the tree).
- [x] 5.2 Add smoke drills to `tests/unit/test_check_outbound_boundary.py` tagged
      `@pytest.mark.spec("SCN-ITEST-050-2")`: `from os import *\nsystem("id")` and
      `from subprocess import *\nrun(["id"])` inside synthetic `src/arodonata/core/` trees.

## 6. DA-022 – Collision-free named-profile lock files (`tests/integration/lab_env.py`)

- [x] 6.1 Append `.{sha256(raw_normalized_lab)[:8]}` to named-profile lock paths
      (`integration.<sanitized>.<digest8>.lock`); keep `integration.lock` for empty/None profiles.
- [x] 6.2 Update the existing `SCN-ITEST-004-3` unit test expectations and add a regression:
      `"lab with spaces"` and `"lab_with_spaces"` resolve to distinct, deterministic lock paths.

## 7. DA-023 – `EA-051` stale task path (`openspec/external-assumptions.yaml`)

- [x] 7.1 Update the `EA-051` evidence note to reference the archived path
      `openspec/changes/archive/2026-12-20-audit-wave2-testing-and-quirks/tasks.md` (task 6.1); keep
      `status: unverified` and `evidence.none: true` (no live evidence). `EA-051` verification remains the
      deferred live-lab `mds6` pass (archived task 6.1) – no active verification is claimed by this change.

## 8. Deterministic quality rails and archive

- [x] 8.1 Run the full rail sequence with `UV_CACHE_DIR=/tmp/uv-cache-wave3`:
      `build_notebooklm_docs.py` + determinism diff, `ruff check`, `ruff format --check`, `mypy src`,
      `markdownlint-cli --fix`, `openspec schema validate arodonata`, `openspec validate --all --strict`,
      `check_spec_traceability.py`, `check_external_assumptions.py` (EA-051), `check_contracts.py`,
      `check_api_contract_doubles.py`, `check_outbound_boundary.py`, `./pytest.sh cov` – all with 0 errors,
      combined coverage `>= 90%` and pure-branch coverage `>= 85%`.
- [x] 8.2 Archive the change (sync delta specs to `openspec/specs/`, preserve `.openspec.yaml`), then
      re-run `build_notebooklm_docs.py`, `markdownlint-cli`, `openspec validate --all --strict`, and
      `check_spec_traceability.py`.
- [x] 8.3 Run the PR gate against `master_v2` (Gate B) and leave the verified worktree uncommitted for
      Tier 2 Tech Lead review (no commit/push/PR/worktree-removal in this wave).
