# Tasks: Audit Wave 2 – Replay Mock Hardening, Live-Verified Quirks & Spec Hygiene

## 1. Replay Mock Hardening (DA-004, DA-006, DA-008, DA-016)

- [x] 1.1 `DA-004`: encode both `hmac.compare_digest` operands with `.encode("utf-8", "surrogateescape")` in `src/arodonata/testing/mock_server.py::_authorize_testing_request()` so a non-ASCII `X-Arodonata-Test-Token` (which aiohttp delivers as a surrogate-escaped `str`) returns HTTP `401` `generic_err_invalid_credentials` instead of `TypeError`/`UnicodeEncodeError`/HTTP `500`.
- [x] 1.2 `DA-004`: add regression tests in `tests/unit/test_replay_mock_server_and_hygiene.py` – (a) a raw TLS socket sending a latin-1 token byte (`X-Arodonata-Test-Token: t\xf6k`) to `CheckPointReplayHttpServer(enable_test_control=True)` asserting `401`, (b) an HTTPS aiohttp-client (`TCPConnector(ssl=False)`) non-ASCII token case, (c) a direct unit case with a lone-surrogate `str` header value – all marked `@pytest.mark.spec("SCN-ITEST-027-2")`.
- [x] 1.3 `DA-006`: add a `_task_fixture_path(tasks_dir, node_name, suffix)` helper in `src/arodonata/testing/_replay_run_script.py` enforcing `_overlays._is_safe_token(node_name)`, rejecting suffixes containing `/`, `\`, or `..`, plus `resolve().is_relative_to(tasks_dir.resolve())` containment; route both the `__vs_{vsid}` and `__vs_none` lookups through it (fail closed: `None` for unsafe/escaping names).
- [x] 1.4 `DA-006`: add regression tests – unit assertions on the helper (traversal tokens, absolute paths, safe tokens, unsafe suffixes) plus an assertion that every existing `tests/fixtures/enterprise_raw_dataset/tasks/*.json` stem still resolves through the helper, and an integration test through `FileReplayApiMock` with a tmp `dataset_dir` planting a fixture outside `tasks/`, proving the planted fixture never appears in the `run-script` response – marked `@pytest.mark.spec("SCN-ITEST-051-3")`.
- [x] 1.5 `DA-008`: in `src/arodonata/testing/_emulator_entity_crud.py::handle_entity_crud()`, reject an explicit caller-supplied `uid` on `add` that already exists in any `ENTITY_SPECS` bucket of the request-domain files or `Global` files with `err_validation_failed` (HTTP `400`, message `More than one object with uid [<uid>] exists`), mirroring the name-collision check.
- [x] 1.6 `DA-008`: add a regression test in `tests/unit/test_replay_mock_crud_and_global.py` – `handle_entity_crud("add-host", ...)` with an explicit UID colliding with a staged or published dataset object fails with `err_validation_failed` (HTTP `400`), while allocator-issued UIDs and non-colliding explicit UIDs still succeed – marked `@pytest.mark.spec("SCN-ITEST-011-1")`. (The HTTP contract layer already rejects unknown `uid` parameters on `add-*` before the handler, so the handler seam is the reachable surface for this check.)
- [x] 1.7 `DA-016`: add pure helper `show_changes_unsupported_combo(req, *, to_uid, staged)` in `src/arodonata/testing/_emulator_changes.py` returning `(error_code, message, status_code)` for: `limit`/`offset` in any mode; `from-date`/`to-date` with `to-session`; `from-session` with a staged `to-session` – each `err_validation_failed`/`400`.
- [x] 1.8 `DA-016`: wire the helper into `src/arodonata/testing/_replay_sessions.py::handle_show_changes()` (top-of-handler `staged_ws`/`staged_to`/`binding_ok` probe over `mock._work_sessions`; the staged `from-session` rejection fires only when the binding can see the staged session, preserving the SCN-ITEST-027-2 domain-binding 404) keeping the module ≤ 650 lines; keep `from-session`+`to-session` published-pair and no-`to-session` filtering behavior unchanged.
- [x] 1.9 `DA-016`: add unit tests covering the full matrix (each rejected combination → `400 err_validation_failed`; retained combinations still return deltas; a cross-domain probe of a staged session UID still gets `404 generic_err_object_not_found`) marked `@pytest.mark.spec("SCN-ITEST-010-3")`; keep the existing `tests/spec/test_spec_integration_harness_and_emulator.py` SCN-ITEST-010-3 test green.
- [x] 1.10 Verify the LOC gate: `uv run pytest tests/unit/test_wave6_testing_decomposition.py -q` passes for all touched `src/arodonata/testing/*.py` modules.

## 2. Spec Deltas and Traceability

- [x] 2.1 Author delta specs `openspec/changes/audit-wave2-testing-and-quirks/specs/integration-testing-and-examples/spec.md` (MODIFIED REQ-ITEST-010, REQ-ITEST-011, REQ-ITEST-027, REQ-ITEST-051) and `specs/transport-and-tls/spec.md` (MODIFIED REQ-TRANS-019).
- [x] 2.2 Ensure every new/changed scenario carries a `@pytest.mark.spec("SCN-...")` marker and `uv run python scripts/check_spec_traceability.py` passes.

## 3. Live-Verified R82.10/R82.20 Quirks and External Assumptions

- [x] 3.1 `docs/troubleshooting/checkpoint-ops-quirks.md` §5: document the `vpn tu tlist` `|`-prefixed ASCII-bordered table format (`| Peer: 10.192.13.64 - cnbei-cl1-8210-64 | MSA: ... | i: 2 ref: 3 |`, not bare `Peer:` lines).
- [x] 3.2 `docs/troubleshooting/checkpoint-ops-quirks.md` §5: document the `fw tab -t <tbl> -s` whitespace-delimited tabular output (`localhost ikev2_sas 461 1 1 0`, no `#VALS =`).
- [x] 3.3 `docs/troubleshooting/checkpoint-ops-quirks.md` §5: document ClusterXL Active-Up SmartLog `blade:"VPN"` `orig` attribution (active member hostname carries the IKE records, zero entries under the parent cluster object name, standby holds the state-synced SA with identical `Out SPI` and omitted `In Stat`/`Out Stat`).
- [x] 3.4 `docs/troubleshooting/checkpoint-api-quirks.md` §4: document multi-target `run-script` all-or-nothing HTTP `404` `Requested object [<name>] not found` when any target is a `*_dls` Domain Log Server (e.g. `General_dls`), stale/unresolvable, or foreign-domain, with the `GatewayExecutionService` `is_sic_managed=False` single-target dispatch note and the direct-caller filtering obligation.
- [x] 3.5 `docs/troubleshooting/checkpoint-api-quirks.md` §5: align the SmartLog `blade:"VPN"` IKE correlation bullet with the ClusterXL Active-Up active-member `orig` attribution.
- [x] 3.6 `openspec/external-assumptions.yaml`: tighten `EA-049` with the ClusterXL Active-Up `orig` attribution sentence (stays `status: unverified`, observed on `mds6`); register `EA-051` (MDSM multi-target `run-script` all-or-nothing HTTP `404` on `*_dls`/unresolvable/foreign-domain targets; `status: unverified`, `evidence.none: true` + observation note, `quirks_doc: "4. MDSM Global Domain & Failover Semantics"`, refs `REQ-GWEXEC-004`, `REQ-GWEXEC-015`, `REQ-ITEST-051`).
- [x] 3.7 `uv run python scripts/check_external_assumptions.py` passes (EA-049 and EA-051 both remain `unverified` with notes; every `EA-*` token referenced in the quirks docs exists in the registry).

## 4. Doc-Drift Hygiene (DA-013, DA-015)

- [x] 4.1 `DA-013`: add `openspec/contracts/`, `openspec/external-assumptions.yaml`, and `docs/adr/` entries to the `AGENTS.md` §2 repository layout tree.
- [x] 4.2 `DA-015`: reword `SCN-TRANS-019-1` (delta above) and `openspec/contracts/TaskWaiter.yaml` `INV-TASK-001` statement to the exact matched conditions (HTTP `404`, or `4xx` with error code `generic_err_object_not_found`); do NOT touch `src/arodonata/adapters/checkpoint/task_waiter.py` or its pinned anti-widening test; `uv run python scripts/check_contracts.py` passes.

## 5. Quality Rails (all must pass, zero failures)

- [x] 5.1 `uv run python docs/scripts/build_notebooklm_docs.py` then `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references` (docs/troubleshooting + openspec/specs changed – rebuild REQUIRED; re-run must be deterministic).
- [x] 5.2 `uv run ruff check .`
- [x] 5.3 `uv run ruff format --check .`
- [x] 5.4 `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix` (no remaining violations).
- [x] 5.5 `uv run mypy src`
- [x] 5.6 `openspec schema validate arodonata`
- [x] 5.7 `openspec validate --all --strict --no-interactive`
- [x] 5.8 `uv run python scripts/check_spec_traceability.py`
- [x] 5.9 `uv run python scripts/check_external_assumptions.py`
- [x] 5.10 `uv run python scripts/check_contracts.py`
- [x] 5.11 `uv run pytest`
- [x] 5.12 `uv run pytest --cov --cov-report=json` + `uv run python scripts/check_branch_coverage.py --json coverage.json` (plus `check_api_contract_doubles.py` / `check_outbound_boundary.py` if present in `scripts/`).

## 6. Workflow Follow-Up

- [ ] 6.1 `EA-051` (deferred): run a live-lab verification pass on `mds6` (R82.10/R82.20) exercising multi-target `run-script` with a `*_dls` Domain Log Server target (e.g. `General_dls`) alongside valid gateways, confirming the all-or-nothing HTTP `404` `Requested object [<name>] not found` behavior and its exact error code, then flip `EA-051` to `verified` with evidence or correct the statement.
- [ ] 6.2 `EA-049` (deferred): confirm the ClusterXL Active-Up SmartLog `orig` attribution (active member hostname vs zero cluster-object entries) against a live SmartLog index in a future lab session; keep `status: unverified` until then.
- [x] 6.3 Archive this change via `/openspec-archive-change` only after an explicit user go-ahead (this wave performs no commits, pushes, or PRs).
