# Spec Delta: Audit 261222 Wave 3 – P2 Verification Rails, Mock Server, Session Guard & Governance Hygiene

## MODIFIED Requirements

### Requirement: Exclusive Integration Run Lock and Lab Readiness Gate

**ID**: REQ-ITEST-004\
**Intent**: Prevent parallel integration runs from colliding on a live lab and verify API readiness without wasting login rate-limit slots.\
**Non-goals**: Domain revision baseline capture and restore (`REQ-ITEST-005`).

Each integration session SHALL acquire a non-blocking exclusive OS file lock (for named `ARODONATA_LAB` profiles `_tmp/integration.<sanitized_lab>.<digest>.lock`, where `<digest>` is the first 8 hex characters of the SHA-256 digest of the raw normalized profile name so distinct profiles that sanitize identically never collide, or `_tmp/integration.lock` when unset) and verify that the target Check Point API server is responsive before touching the SQLite cache database or logging in.

#### Scenario: SCN-ITEST-004-1 — Concurrent integration run fails fast on lock contention

- **GIVEN** another process holding `_tmp/integration.lock`
- **WHEN** a new integration session starts
- **THEN** `IntegrationRunLock.acquire()` SHALL raise `IntegrationRunLocked` naming the holding PID and start timestamp, exiting with return code `3`

#### Scenario: SCN-ITEST-004-2 — Readiness gate probes API server without spending login allowance

- **WHEN** the `lab_ready` fixture probes `API_MGMT` via `show-api-versions` (`sid=None`) up to `ARODONATA_TEST_READY_WAIT` seconds
- **THEN** `generic_err_missing_required_header` or `success=True` SHALL count as ready without consuming a login rate-limit slot
- **AND** expiring the readiness budget SHALL abort with return code `4`

#### Scenario: SCN-ITEST-004-3 — Named lab profiles isolate lock files per lab

- **GIVEN** two integration sessions targeting distinct `ARODONATA_LAB` profiles (e.g., `home` and `ipv6`), and separately two profiles whose names sanitize identically (e.g., `lab with spaces` and `lab_with_spaces`)
- **WHEN** lock paths are resolved for each session
- **THEN** each session SHALL acquire `_tmp/integration.<sanitized_lab>.<digest>.lock` independently without blocking runs against a different lab
- **AND** profiles that sanitize identically SHALL resolve to distinct lock paths via the deterministic SHA-256 digest suffix of the raw normalized profile name, and resolution SHALL remain deterministic across runs

### Requirement: Standalone Check Point Web API HTTPS Mock Server for Downstream Applications

**ID**: REQ-ITEST-008\
**Intent**: Allow downstream services and tests to run full real-HTTPS Check Point read/write workflows locally without a live lab.\
**Non-goals**: In-memory replay state isolation semantics (`REQ-ITEST-009`..`REQ-ITEST-014`).

The testing package SHALL provide an embeddable, CLI-runnable HTTPS mock server (`python -m arodonata.testing.mock_server`) sharing unified state with `FileReplayApiMock`, serving `/web_api/{cmd}` and `/__testing__/*` with `X-chkp-sid` enforcement and reset controls. It SHALL reject malformed or non-object JSON bodies with HTTP `400` (`generic_err_invalid_parameter`) before dispatch; empty bodies and valid JSON objects (including `publish` `{}`) keep existing semantics.

#### Scenario: SCN-ITEST-008-1 — Downstream application connects over HTTPS to localhost and syncs multi-domain dataset

- **GIVEN** `CheckPointReplayHttpServer` listening on `localhost:<port>`
- **WHEN** a client connects via real `AMgmtClient` TLS transport and logs in via `/web_api/login`
- **THEN** `/web_api/login` SHALL issue domain-bound `X-chkp-sid` tokens and `/web_api/show-domains` SHALL rewrite server `ipv4-address` fields to the bound host
- **AND** `/web_api/{cmd}` endpoints (`show-gateways-and-servers`, `show-hosts`, `show-groups`, `show-packages`, `show-access-rulebase`, `run-script`, `show-task`) SHALL return paginated raw domain datasets without rate-limit delays

#### Scenario: SCN-ITEST-008-2 — Downstream application executes stateful write workflows and resets state via CheckPointReplayHttpServer

- **WHEN** an HTTPS client logs in, runs mutating `/web_api/{cmd}` calls, and polls `/web_api/show-task` for async tasks (`publish`, `show-changes`, `verify-policy`, `install-policy`, `assign-global-assignment`, `assign-global-policy`, `run-script`)
- **AND** the client subsequently resets server state between test scenarios
- **THEN** `/web_api/{cmd}` SHALL enforce HTTP `401` (`generic_err_missing_required_header` or `generic_err_invalid_session_id`) on missing or invalid `X-chkp-sid`
- **AND** committed writes SHALL appear immediately across subsequent requests, and `snapshot_state()`, `restore_state()`, `reset()`, or opt-in `/__testing__/*` endpoints SHALL restore clean state

#### Scenario: SCN-ITEST-008-3 — Malformed and non-object JSON bodies are rejected with HTTP 400 without state mutation

- **GIVEN** an authenticated write session (valid `X-chkp-sid` binding) on `CheckPointReplayHttpServer`
- **WHEN** the client posts malformed JSON (e.g. `"{bad"`), a JSON array, or a JSON scalar (e.g. `[]`, `"str"`, `123`, `true`) to any `/web_api/{cmd}` (including `publish`) or `/__testing__/*` endpoint
- **THEN** the server SHALL respond with HTTP `400` (`generic_err_invalid_parameter`) without dispatching the command and without mutating replay state
- **AND** genuinely empty bodies (`""` or whitespace-only) and valid JSON object bodies (including `publish` with `{}`) SHALL continue to work exactly as before

### Requirement: Mandatory CI Quality Gates and Scope-Checked Lab Guard Recovery

**ID**: REQ-ITEST-025\
**Intent**: Ensure pull requests and pushes to `master_v2` execute all mandatory code, coverage, and doc-sync quality gates and that crash-recovery lab guards never revert an unintended management server or domain scope.\
**Non-goals**: Local integration lock serialization (`REQ-ITEST-004`) or baseline revision error-code parsing (`REQ-ITEST-023`).

CI SHALL run ruff, strict mypy, unit tests, coverage floors (90%/85%), NotebookLM/plugin determinism, and OpenSpec validation. `guarded_session()` SHALL persist its `(mgmt_name, domains)` scope in recovery state, reject mismatched or untagged records, and fail closed on baseline-capture failure: a failed `show-last-published-session`, non-object payload, or missing/empty `uid` SHALL abort before yield or state persistence; teardown never deletes recovery state without a valid baseline.

#### Scenario: SCN-ITEST-025-1 — CI workflow executes lint, typecheck, unit, coverage, and doc-sync determinism gates

- **GIVEN** the repository GitHub Actions workflow targeting `master_v2` pushes and pull requests
- **WHEN** the workflow definition is validated
- **THEN** it SHALL run `ruff check`, `ruff format --check`, `mypy src`, `./pytest.sh`, `./pytest.sh cov`, and a `build_notebooklm_docs.py` determinism diff check in addition to markdownlint and OpenSpec validation
- **AND** `pytest.sh` bucket dispatch SHALL delegate `int-1..int-7` through a single `run_bucket()` helper with local variable scoping

#### Scenario: SCN-ITEST-025-2 — Lab guard recovery fails closed on mismatched management server or domain scope

- **GIVEN** an existing `guarded_session()` baseline recovery file recorded for `(mgmt_a, ["DomainA"])` or missing scope metadata
- **WHEN** `guarded_session()` or its CLI entry point starts for `(mgmt_b, ["DomainB"])` or `(mgmt_a, ["DomainC"])`
- **THEN** recovery SHALL refuse with an error naming the recorded scope instead of reverting foreign domains against the wrong management server
- **AND** when the recorded scope matches the requested `(mgmt_name, domains)`, recovery SHALL restore the baseline and keep protecting the requested domains through exit

#### Scenario: SCN-ITEST-025-3 — Guarded-session baseline capture fails closed before yield and state removal

- **GIVEN** `examples/_session_guard.py` running for `(mgmt_name, domains)` where `show-last-published-session` fails, returns a non-object payload, or omits a non-empty `uid`
- **WHEN** `guarded_session()` or the CLI entry point captures the baseline
- **THEN** it SHALL raise `RuntimeError` aborting before yielding control to example code and before persisting `STATE_FILE`
- **AND** `_restore_to_baseline()` SHALL refuse to silently skip a baseline entry with an empty `uid`, and the recovery state file SHALL never be unlinked unless every baseline `uid` is valid and restoration completed
- **AND** a deterministically refused legacy baseline (empty `uid` entry) SHALL be quarantined by renaming `STATE_FILE` aside – never deleted – before re-raising, so the next run captures a fresh baseline instead of deadlocking, while transient capture failures during restore preserve `STATE_FILE` for retry

### Requirement: Contract-Checking Wrapper for Custom ApiPort Test Doubles

**ID**: REQ-ITEST-037\
**Intent**: Extend request-contract validation to hand-written `ApiPort` doubles, which carry most SDK-to-API traffic in the unit suite, and stop new unchecked doubles from appearing.\
**Non-goals**: Rewriting every existing double in one change; grandfathered doubles are tracked by the baseline.

`arodonata.testing` SHALL validate every wrapped `api_call`/`api_query` against the versioned schema, record violations and fail the owning test at teardown; direct `ContractCheckingApiPort` instances self-register process-wide (self-tests drain via `acknowledge_violations()`). The gate SHALL fail any `api_call` double class not verifiably wrapped via `contract_checked(...)`/`ContractCheckingApiPort(...)`/an approved helper and not per-class baselined with justification, or on stale entries.

#### Scenario: SCN-ITEST-037-1 — Violation fails the test even when the SDK swallows the error

- **GIVEN** a hand-written `ApiPort` double wrapped by the contract-checking wrapper, whether via the `contract_checked` fixture or by directly constructing `ContractCheckingApiPort(...)`
- **WHEN** SDK code under test sends a schema-invalid request and catches the resulting error
- **THEN** the violation SHALL be recorded with command, field, issue code, and API version
- **AND** the test SHALL fail at teardown listing every recorded violation, including violations on directly constructed instances that the SDK swallowed

#### Scenario: SCN-ITEST-037-2 — Valid traffic passes through unchanged

- **GIVEN** a wrapped `ApiPort` double returning canned results
- **WHEN** the SDK sends only schema-valid requests
- **THEN** each call SHALL reach the double with identical arguments and return its result unchanged
- **AND** no violation SHALL be recorded

#### Scenario: SCN-ITEST-037-3 — New unwrapped double fails the repository gate

- **GIVEN** a new test module defining one or more classes with an `api_call` coroutine that are not verifiably wrapped (even when other doubles in the same module are wrapped or the module imports the wrapper anywhere) and are not listed per-class in the baseline
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero naming each unwrapped module and double class

#### Scenario: SCN-ITEST-037-4 — Baseline can only shrink

- **GIVEN** a baseline entry for a module whose doubles are now wrapped or removed
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero until the stale entry is deleted from the baseline

### Requirement: Zero-Baseline Outbound-Network and Subprocess AST Boundary Gate

**ID**: REQ-ITEST-050\
**Intent**: Enforce the hexagonal outbound-network and subprocess boundary across `src/arodonata/` in CI.\
**Non-goals**: Scanning `tests/` or ASGI servers (`starlette`/`uvicorn`).

`scripts/check_outbound_boundary.py` SHALL AST-scan `src/arodonata/` (resolving aliases, dotted chains, `TYPE_CHECKING`) and fail closed on outbound-network, SSH, RPC, subprocess, dynamic-import, or star-import primitives (allowing `urllib.parse`/`importlib.resources`) outside `adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`. Star imports SHALL be rejected in every non-allowlisted file regardless of source module, as they can smuggle forbidden symbols past alias resolution.

#### Scenario: SCN-ITEST-050-1 — Outbound boundary gate passes on clean repository with zero baseline violations

- **GIVEN** the repository `src/arodonata/` source tree with allowlisted adapters (`adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`)
- **WHEN** `scripts/check_outbound_boundary.py` runs
- **THEN** it SHALL exit `0` with zero forbidden outbound-network or subprocess findings

#### Scenario: SCN-ITEST-050-2 — Smoke-drill self-test proves gate rejects injected outbound primitives and aliases in core

- **GIVEN** synthetic source trees injecting `import socket`, aliased `asyncio` calls, `from http import client`, `import urllib; urllib.request.urlopen(...)`, `loop.create_connection(...)`, `importlib.import_module("socket")`, `TYPE_CHECKING` outbound imports, `from os import *` followed by `system("id")`, or `from subprocess import *` followed by `run(["id"])` inside `src/arodonata/core/`
- **WHEN** `scripts/check_outbound_boundary.py` scans those synthetic trees
- **THEN** the gate SHALL exit non-zero with exact file, line, and primitive diagnostics while allowing `urllib.parse` and `importlib.resources`
