# Tasks

## 1. Adversarial checklist and ADR trigger

- [x] 1.1 Add the `## Adversarial Checklist` table (five axes, D1) after `## External Assumptions` in `openspec/schemas/arodonata/templates/design.md`; verify `openspec instructions design --change verification-rails-v2 --json` returns the new template text and `openspec schema validate arodonata` exits `0`.
- [x] 1.2 Add the checklist requirement and the four-question ADR trigger (including `Superseded by ADR-NNN` marking and a task creating or updating the cited ADR) to the `design` and `tasks` instructions in `openspec/schemas/arodonata/schema.yaml` and to `rules.design` / `rules.tasks` in `openspec/config.yaml`; verify `openspec instructions tasks --change verification-rails-v2 --json` shows the new rules.
- [x] 1.3 Implement `_extract_adversarial_checklist` and its call in `_check_active_changes` of `scripts/check_external_assumptions.py` (section present, all five axes, ADR Trigger is `Not required` or contains one or more `ADR-NNN` tokens, each resolving to an existing `docs/adr/ADR-NNN-*.md`); extend `tests/unit/test_check_external_assumptions.py` with fixture changes; verify `@pytest.mark.spec("SCN-ITEST-043-1")`, `("SCN-ITEST-043-2")`, `("SCN-ITEST-043-3")`, and `("SCN-ITEST-043-4")` pass and `uv run python scripts/check_external_assumptions.py` exits `0` against this change's own design.

## 2. ADR registry and knowledge bundle

- [x] 2.1 Create `docs/adr/README.md` (purpose, status grammar, four-question trigger, index, and the 35–50 line template with one-line `Status · Date · Related` metadata and mandatory `Rejected Alternatives`); verify `markdownlint` passes.
- [x] 2.2 Write `ADR-001-no-resend-after-request-sent.md`, `ADR-002-replay-schema-contract-gate.md`, `ADR-003-server-kind-separate-from-domain-target.md` (`Accepted`) and `ADR-004-cache-query-isolation.md` (`Proposed`), grounding each in the archived Wave A designs, `EA-002`, and current code; verify each file is 35–50 lines, uses en-dashes only, and passes `markdownlint`.
- [x] 2.3 Extend `build_capabilities_and_specs()` in `docs/scripts/build_notebooklm_docs.py` with Parts 5–7 (Accepted ADRs, `openspec/contracts/*.yaml`, `openspec/external-assumptions.yaml`, sorted and timestamp-free per D3), leaving `sync_plugin_references` unchanged; add a test in `tests/unit/test_aibuilder_docs_and_packaging.py` using a temp ADR set with all three statuses; verify `@pytest.mark.spec("SCN-ITEST-044-3")` passes and two consecutive builds produce identical output.
- [x] 2.4 Add `Architecture Decisions` (README + ADR-001..004) and `PR Validator Checklist` to `mkdocs.yml` nav; verify `uv run mkdocs build` completes without new warnings for these pages.

## 3. Class contracts and gate

- [x] 3.1 Register the `invariant` marker in `pyproject.toml`; verify `uv run pytest --markers` lists it and `--strict-markers` accepts `@pytest.mark.invariant("INV-X-001")`.
- [x] 3.2 Implement `scripts/check_contracts.py` per D4 (contract schema and enums, symbol/method AST resolution, forbidden imports at any scope, `INV-*` marker tracing both directions, `EA-*` and `ADR-*` resolution, ADR registry validation per D2) with `tests/unit/test_check_contracts.py` using fixture trees; verify `@pytest.mark.spec("SCN-ITEST-045-1")`, `("SCN-ITEST-045-2")`, `("SCN-ITEST-045-3")`, `("SCN-ITEST-045-4")`, `("SCN-ITEST-044-1")`, and `("SCN-ITEST-044-2")` pass.
- [x] 3.3 Write `openspec/contracts/LoginCoordinator.yaml` (D4 reference shape), verifying each invariant statement against `src/arodonata/adapters/checkpoint/sessions.py` and tagging existing tests with `@pytest.mark.invariant("INV-LOGIN-*")`, adding a focused test only where none proves the invariant; verify the file is ≤60 lines and the LoginCoordinator section of `check_contracts.py` passes.
- [x] 3.4 Write `openspec/contracts/GatewayExecutionService.yaml` (methods, forbidden imports, invariants per D4) and tag or add `INV-GWEXEC-*` tests; verify the file is ≤60 lines and its contract checks pass.
- [x] 3.5 Write `openspec/contracts/CPCRUDService.yaml` (methods, forbidden imports, invariants per D4) and tag or add `INV-CPCRUD-*` tests; verify the file is ≤60 lines and `uv run python scripts/check_contracts.py` exits `0` for all three contracts.
- [x] 3.6 Add a `Check class contracts and ADR registry` step running `uv run python scripts/check_contracts.py` to the `quality` job in `.github/workflows/specs.yml`, and add the command to the quality-gate list in `AGENTS.md` and `docs/development/testing.md` (contracts, invariant marker, ADR workflow); verify `markdownlint` passes.

## 4. Secret Canary

- [x] 4.1 Implement discovery in `tests/property/test_secret_canary.py` (module walk, marker- and name-based flagging with whole-segment `SECRET_NAME_RE`, explicit import-skip list, `SECRET_EXEMPTIONS` with reasons); verify `@pytest.mark.spec("SCN-ITEST-046-3")` passes and fails when a dummy model with an unmarked `password` field is injected.
- [x] 4.2 Register factories in `SECRET_CARRIERS` for every flagged model plus `WriteSession`, and implement `repr()`/`str()` and `caplog` (`%s` and `exc_info=True`) leak checks with a `canary-secret-<hex>` value; verify `@pytest.mark.spec("SCN-ITEST-046-1")` and `("SCN-ITEST-046-2")` are collected for every carrier.
- [x] 4.3 Fix each local leak the canary reports (`repr=False`, `SecretStr`, or masking `__str__`/`__repr__`, for example in `src/arodonata/mcp/config.py`) without changing public API behavior; record any leak requiring an API change as a separate fix change in `BACKLOG.md` instead of exempting it; verify the canary suite is green with no `xfail` and existing unit tests still pass.

## 5. PR validator checklist and docs

- [x] 5.1 Write `docs/development/pr-validator-checklist.md` (~40 lines, five axes with concrete probes and links to `check_contracts.py`, the Secret Canary, and `check_external_assumptions.py`, per D6); verify `markdownlint` passes and the page renders in `mkdocs build`.
- [x] 5.2 Add a `CHANGELOG.md` entry and regenerate bundles with `uv run python docs/scripts/build_notebooklm_docs.py`; verify bundle 04 contains ADR-001..003 but not ADR-004, and `git diff --exit-code plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references` shows no change.

## 6. Final verification

- [x] 6.1 Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh`, and `./pytest.sh cov`; verify all pass and branch coverage stays at or above the configured floors.
- [x] 6.2 Run `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `openspec validate --specs --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `uv run python scripts/check_external_assumptions.py`, `uv run python scripts/check_contracts.py`, and `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv`; verify all exit `0`.

## Workflow follow-up

- Run the PR validator checklist in a clean context before merge.
- Archive the change after review; ADR-004 is promoted to `Accepted` by the follow-up cache-query-isolation change.
