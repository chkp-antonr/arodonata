# Design

## Context

See `proposal.md` for motivation. Facts that shape the approach, measured on `master_v2 @ 7a2d1ea`:

- `ApiReferenceEngine.validate_payload(command, payload, version=...)` returns a `dict` with `valid` and `errors[]` (`code`, `field`, `message`). It validates requests only.
- `FileReplayApiMock.api_call()` normalizes the command with `validate_command_name()` and then calls `_dispatch_api_call()`; `api_query()` pages through `api_call()`. One insertion point covers both.
- `tests/unit` + `tests/spec` contain 116 hand-written `async def api_call` doubles; `FileReplayApiMock` is used in 21 test files. A mock-only gate would miss most SDK traffic.
- Probe results over 959 tests: 1756 mock calls, 121 commands, 1564 distinct `(command, version, payload)` keys, `0.1s` total validation time with memoization, 50 tests with violations, one `v1.9`-only difference (`show-https-rule` with `name`).
- All 50 violations originate from tests calling the mock directly. No violation originates from SDK code in `src/`.
- `show-api-versions` in the mock returns `1.9.1`; `DEFAULT_API_VERSION` is `v2.2`. No code in `src/` outside `testing/` consumes `show-api-versions`.

## Goals / Non-Goals

**Goals:**

- One validation component shared by the replay mock and by arbitrary `ApiPort` doubles.
- Violations cannot be hidden by SDK error handling.
- Every tolerated deviation from the schema is named and justified in one place.
- No measurable slowdown of the unit gate.

**Non-Goals:**

- Response-shape validation and server-mode behavior (owned by `external-assumptions-and-server-profiles`).
- Changing `ApiReferenceEngine` validation rules or the schema index.
- Wrapping all 116 doubles in this change.

## Decisions

### D1. One validator, two enforcement styles

A new `arodonata.testing.contract` module holds `ApiContractChecker` (engine + version + memo cache keyed on `(command, version, canonical JSON payload)`), the `ApiContractViolation` record, and the registries from D3.

- **Replay mock** enforces *like a server*: a violation becomes a failed `ApiCallResult` (HTTP `400`) returned before dispatch. This keeps the mock honest for negative-path tests and for downstream users.
- **Wrapper** (`ContractCheckingApiPort`) enforces *like an assertion*: it records the violation, raises `ApiContractViolationError`, and a `tests/conftest.py` fixture fails the test at teardown if any violation was recorded.

Alternative considered: raise inside the mock too. Rejected because the SDK is expected to handle server errors, and several SDK paths catch broad exceptions; an exception would either be swallowed or change control flow that a real server never causes.

Alternative considered: gate at the SDK's outbound boundary (`AMgmtClient`). Rejected because doubles replace that boundary entirely; it would also put test-only validation on the production hot path.

### D2. Error mapping in the mock

| Issue code | Mock answer |
|---|---|
| `unknown_field`, `unsupported_field_version` | `generic_err_invalid_parameter`, message `Unrecognized parameter [<field>]` (first offending field, sorted) |
| `unknown_command`, `unsupported_command_version` | `generic_err_command_not_recognized` |
| `missing_required_field`, `missing_alternative_group` | `generic_err_missing_required_parameters`, message naming the field or group |
| `conflicting_alternatives`, `invalid_type`, `invalid_enum_value` | `generic_err_invalid_parameter`, message naming the field |

The first row reproduces the message the existing `show-sessions` test already asserts, which matches the live server (`EA-A1`). The other codes are best-effort (`EA-A2`); tests in this change assert `success=False` and status `400` for those rows, not the exact code.

### D3. Explicit registries instead of implicit leniency

- `MOCK_EXTENSION_COMMANDS: Mapping[str, str]` — command name to justification. Initial candidates are `assign-global-policy` and `delete-unused-objects`; each is either justified here or removed together with the tests that use it (task 2.3 decides per command by checking whether any SDK path or downstream example needs it).
- `CONTRACT_WAIVERS: Mapping[tuple[str, str], str]` — `(command, field)` to justification, for cases where the schema index is believed wrong. Starts empty. A waiver without justification text fails the module's own unit test.

Mock-only request fields (`dependent-domain`, `global-domain`, `new-position`, `type` on `show-unused-objects`) get no waiver: the mock handlers are changed to the schema's field names and tests updated.

### D4. API version on the mock

`FileReplayApiMock(..., api_version: str = DEFAULT_API_VERSION, enforce_api_contract: bool = True)`. `show-api-versions` derives `current-version` and `supported-versions` from `api_version`. The server-profile change later replaces these two parameters with a profile object; this change keeps them as plain parameters so it can land independently.

Alternative considered: default `v1.9` to match today's `show-api-versions`. Rejected: the SDK's own default is `v2.2`, and the probe shows a single `v1.9`-only difference, so `v2.2` minimizes churn.

### D5. Ratchet for hand-written doubles

`scripts/check_api_contract_doubles.py` parses `tests/**/*.py` with `ast`, finds classes defining `api_call`, and reports modules that neither import the wrapper nor appear in `scripts/api_contract_baseline.json`. It also reports baseline entries that no longer need to be there. Same shape as `scripts/check_spec_traceability.py` + `spec_traceability_baseline.json`, so the workflow is familiar.

Module-level granularity (not class-level) keeps the script simple; a module that imports the wrapper but leaves one double unwrapped is caught in review, and the wrapper fixture makes wrapping a one-line change.

This change wraps the doubles in `tests/unit/test_sessions.py`, `test_domain_service.py`, `test_pager.py`, and `test_change_reports.py` — the modules where `b1e2819`, `d0c7d18`, and `3154db2` were fixed. The rest enter the baseline.

### D6. Test migration order

1. Shared login helper for direct mock use (covers 44 tests).
2. Deliberate negative tests (`rule-number` type, missing `layer`/`package`, `show-global-domain` selector) re-pointed to assert the gate's answer.
3. Mock handler field renames from D3.
4. Remove `_SHOW_SESSIONS_ALLOWED_PARAMS` and the `show-global-domain` selector branch once the gate covers them.

## External Assumptions

| ID | Statement | Status | Evidence |
|---|---|---|---|
| EA-A1 | The server answers an unknown request field with `generic_err_invalid_parameter` / `Unrecognized parameter [<field>]`. | unverified | `docs/troubleshooting/checkpoint-api-quirks.md` section 2; fix `d0c7d18` (no negative live integration test yet) |
| EA-A2 | Error codes for missing required fields, type errors, and enum errors match D2. | unverified | Offline apply pass without live lab access; non-`unknown_field` tests assert only `success=False` and status `400` |
| EA-A3 | The bundled schema index is correct for every `(command, field)` the SDK sends on `v1.9`–`v2.2`. | schema-verified | Probe result over `v1.9`–`v2.2` (`CONTRACT_WAIVERS` handles exceptions); runtime parity beyond 121 suite commands unverified |

## Risks / Trade-offs

- [Schema index has an error and blocks a valid request] → `CONTRACT_WAIVERS` entry with justification; the waiver is visible in review.
- [Downstream consumers' tests break on upgrade] → `enforce_api_contract=False` with `DeprecationWarning` for one minor release; CHANGELOG entry marked as harness-breaking.
- [Wrapper adoption stalls and the baseline never shrinks] → the gate forbids growth; shrinking is tracked as a follow-up, not as a blocker for this change.
- [Mock error codes diverge from the real server for non-`unknown_field` cases] → tracked as `EA-A2`; tests avoid asserting unverified codes.
- [Memo cache grows unbounded in long sessions] → cache is per-checker instance and bounded with an LRU limit.

## Migration Plan

1. Land the contract module, wrapper, and fixture with the mock gate behind `enforce_api_contract=True`.
2. Fix the 50 tests in the D6 order; the suite must be green after each step.
3. Enable the ratchet script in CI with the generated baseline.
4. Rollback: set the constructor default to `False`; no data or public SDK surface is affected.

## Open Questions

- Removal release for `enforce_api_contract=False` (proposed: next minor after the release that ships this change).
