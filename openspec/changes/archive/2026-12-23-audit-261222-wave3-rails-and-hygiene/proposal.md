# Proposal: Audit 261222 Wave 3 – P2 Verification Rails, Mock Server, Session Guard & Governance Hygiene

## Why

The deep audit `docs/_audit_/2612221203-deep-audit.md` confirmed seven P2 findings where verification
rails, the replay mock server, the example session guard, and governance hygiene diverge from the
deployed `integration-testing-and-examples` spec: a failed baseline snapshot silently degrades to an
empty-UID baseline that lets `examples/_session_guard.py` delete recovery state without ever restoring
mutations (`DA-001`); the HTTPS mock server normalizes malformed or non-object JSON bodies to `{}` so
authenticated `publish` calls can commit instead of failing (`DA-014`); the API-contract double gate
exempts every `api_call` double class in a module when the wrapper appears anywhere in it (`DA-019`);
directly constructed `ContractCheckingApiPort` instances escape fixture teardown enforcement when the
SDK swallows `ApiContractViolationError` (`DA-020`); star imports bypass the outbound-boundary AST gate
so `from os import *` smuggles `system()` past the scan (`DA-021`); lossy lab-profile sanitization can
alias distinct lock files (`DA-022`); and `EA-051` cites a stale active-change task path (`DA-023`).

## What Changes

- `examples/_session_guard.py`: make `_last_published_session()` fail closed (raise `RuntimeError` on
  unsuccessful `show-last-published-session`, non-dict payload, or missing/empty `uid`) so `guarded_session()`
  aborts before yielding or persisting `STATE_FILE`, and make `_restore_to_baseline()` refuse to silently
  skip an empty `target_uid` (recovery state is never unlinked without a valid baseline).
- `src/arodonata/testing/mock_server.py`: reject malformed JSON and non-object JSON bodies with HTTP `400`
  (`generic_err_invalid_parameter`) before dispatch in `/web_api/{command}` and `/__testing__/*` handlers,
  while preserving genuinely empty bodies (`""`/whitespace → `{}`) and valid `{}` payloads (e.g. `publish={}`);
  keep the module within the `MAX_MODULE_LOC = 650` budget and the ADR-017 AST boundary.
- `scripts/check_api_contract_doubles.py`: track each `api_call`-defining double class individually
  (wrapper evidence via `contract_checked(...)`, `ContractCheckingApiPort(...)`, or `wrap_api_double(...)`
  including local-variable indirection) instead of module-wide import presence; migrate
  `scripts/api_contract_baseline.json` to a class-granular shrink-only baseline with per-entry justifications
  for grandfathered and newly surfaced legacy doubles.
- `src/arodonata/testing/contract.py` + `tests/conftest.py`: register every `ContractCheckingApiPort`
  instance in a thread-safe registry at construction and add an autouse pytest teardown guard that
  fails the owning test on unacknowledged violations (including directly constructed instances); add
  `acknowledge_violations()` as the explicit escape hatch for the wrapper's own intentional-violation
  self-tests so enforcement is not weakened for SDK tests.
- `scripts/check_outbound_boundary.py`: reject `from <mod> import *` in every non-allowlisted
  `src/arodonata/` file (zero legitimate star imports exist in the tree; fail closed) and add
  `from os import *` / `from subprocess import *` smoke drills.
- `tests/integration/lab_env.py`: append a deterministic SHA-256 digest suffix of the raw normalized
  profile name to named-profile lock files (`integration.<sanitized>.<digest8>.lock`) so
  `"lab with spaces"` and `"lab_with_spaces"` no longer collide; keep `integration.lock` unchanged when
  no profile is active.
- `openspec/external-assumptions.yaml`: update the `EA-051` evidence note to the archived path
  `openspec/changes/archive/2026-12-20-audit-wave2-testing-and-quirks/tasks.md` (task 6.1); status remains
  `unverified` pending live-lab evidence.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `integration-testing-and-examples`:
  - `REQ-ITEST-025` (`DA-001`): `guarded_session()` baseline capture fails closed; recovery state is never
    deleted without a valid baseline (new `SCN-ITEST-025-3`).
  - `REQ-ITEST-008` (`DA-014`): HTTPS mock server rejects malformed/non-object JSON bodies with HTTP `400`
    before dispatch while preserving empty-body and `{}` semantics (new `SCN-ITEST-008-3`).
  - `REQ-ITEST-037` (`DA-019`, `DA-020`): the contract-double gate analyzes wrapping per double class, and
    every `ContractCheckingApiPort` instance (fixture-wrapped or directly constructed) fails the owning test
    at teardown on unacknowledged violations (modified `SCN-ITEST-037-1`, `SCN-ITEST-037-3`).
  - `REQ-ITEST-050` (`DA-021`): the outbound-boundary gate rejects star imports outside allowlisted files
    (modified `SCN-ITEST-050-2` smoke drills).
  - `REQ-ITEST-004` (`DA-022`): named-profile integration lock files are collision-free via a deterministic
    digest suffix (modified `SCN-ITEST-004-3`).

## Impact

- **Code**: `examples/_session_guard.py`, `src/arodonata/testing/mock_server.py`,
  `src/arodonata/testing/contract.py`, `scripts/check_api_contract_doubles.py`,
  `scripts/api_contract_baseline.json`, `scripts/check_outbound_boundary.py`,
  `tests/integration/lab_env.py`, `tests/conftest.py`, plus regression tests in `tests/unit/` and
  `tests/property/` consumers of the changed rails.
- **Behavior**: mock-server HTTP `400` on malformed/non-object bodies (previously silently dispatched as
  `{}`); contract-double gate and outbound-boundary gate now fail closed on previously masked patterns;
  named-profile lock file names gain a digest suffix (old lock files are simply unused; `integration.lock`
  unchanged).
- **External assumptions**: `EA-051` (evidence-note path fix only; status stays `unverified` – live-lab
  verification remains deferred as task 6.1 in the archived wave-2 change). No new external assumptions.
- **Non-goals**: `DA-017` (search/query.py SQL pushdown) and `DA-018` (cpcrud 700-LOC decomposition) are
  explicitly out of scope for this wave; no version bump, no `CHANGELOG.md` edit.
