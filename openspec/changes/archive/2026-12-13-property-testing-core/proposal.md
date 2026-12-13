# Proposal

## Why

Deep-audit waves keep finding 40–50 defects each in code that already passes `mypy --strict` and the `85%` branch-coverage gate (currently `85.21%`, with ten `test_branch_cov_*.py` modules written to reach it). The recurring classes — lossy mappers (`DA-037`), shell-unsafe tokens (`DA-001`), result truncation before overlay merge (`DA-021`), behavior that differs between configuration modes (`DA-019`), dishonest cleanup state (`DA-025`, `DA-027`, `DA-032`), and leaked session identifiers (`DA-030`, `DA-040`) — are combinatorial. Example-based tests exercise the branch but assert one hand-picked input. The suite has no property-based, differential, or stateful tests.

## What Changes

- Add property-based testing to the unit gate with deterministic CI behavior and reproducible failures.
- Add a lossless, idempotent store/load property across every cached model type, and fix any field loss it reveals.
- Replace the Virtual System name deny-list with an allow-list and add a property test that no accepted name can alter the generated gateway script. **BREAKING** for VS names containing characters outside ASCII letters, digits, `_`, `.`, `-`, or starting with `-`: they are now rejected with `ValidationError`.
- Add a metamorphic test that `limit` on object, service, and asset queries equals truncating the unlimited result, with an active `WriteSession` overlay.
- Add a differential test that the same operation sequence produces the same observable results with `persist_sid_cache=True` and `False`.
- Add a suite-wide guard that fails any test whose captured logs contain a mock session identifier, plus a property test for `redact_sid`.
- Add a stateful test that drives `CPCRUDService` through arbitrary add/set/delete/publish/discard sequences with injected API failures against `FileReplayApiMock` and checks lock and `discarded` invariants after every step. A short spike precedes it to settle how async SDK calls run inside the state machine.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cache-and-sync`: Add `REQ-CACHE-031` (lossless and idempotent store/load for all cached model types).
- `gateway-execution`: Add `REQ-GWEXEC-009` (allow-list validation of Virtual System names and scope tokens).
- `cpcrud`: Add `REQ-CPCRUD-032` (write-session lifecycle invariants under arbitrary operation sequences).
- `integration-testing-and-examples`: Add `REQ-ITEST-038` (session-identifier leak guard for the unit suite) and `REQ-ITEST-039` (deterministic, reproducible property-based tests).

## Impact

- **Dependencies**: adds `hypothesis` to the `dev` dependency group only. License compatibility must be confirmed before installation (expected MPL-2.0, file-level copyleft, not shipped in the wheel).
- **Code**: `src/arodonata/core/models/gateway_exec.py` and `core/services/gateway_exec/_gaia_snippets.py` (allow-list); `src/arodonata/adapters/storage/cache/mappers.py` / `rulebase_mappers.py` only where a property reveals loss.
- **Tests**: new `tests/property/` package, `tests/conftest.py` additions, `.gitignore` entry for `.hypothesis/`.
- **CI/Docs**: `pyproject.toml` marker, `docs/development/testing.md`, `CHANGELOG.md`.
- **Out of scope**: mutation testing and formal model checking (follow-ups, see `design.md`).
