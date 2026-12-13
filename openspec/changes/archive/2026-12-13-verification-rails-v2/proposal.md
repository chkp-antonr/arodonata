# Proposal

## Why

Wave A (`api-contract-gate`, `property-testing-core`, `external-assumptions-and-server-profiles`, `domain-target-typing`) made API doubles, server assumptions, and domain targeting checkable, but four gaps remain. Designs record which external facts they rely on, yet nothing prompts the author to attack their own design (fail-open paths, secret leaks, races, unratified fakes). Architecture decisions that reject the "obvious simple solution" live only in archived change folders and get re-litigated. Class-level invariants of the core services (`LoginCoordinator`, `GatewayExecutionService`, `CPCRUDService`) exist only as prose and scattered tests. Secret hygiene is guarded per model, so a new model whose author forgets `repr=False` or `SecretStr` passes CI unnoticed.

## What Changes

- Add a five-row `## Adversarial Checklist` section (Fail-Closed, Trust / Secret / Auth Boundary, Concurrency / Cleanup / Idempotency, Real Seam Verification, ADR Trigger) to the design template, schema instructions, and `openspec/config.yaml` rules, plus a four-question ADR trigger. `scripts/check_external_assumptions.py` fails an active change whose design lacks the section, misses an axis, or cites an ADR that does not exist.
- Introduce a lightweight ADR registry in `docs/adr/` with a compact template (one-line `Status · Date · Related` metadata and a mandatory `Rejected Alternatives` section) and seed four records: ADR-001 (no resend after `request_sent=True` and the login exception), ADR-002 (replay-mock schema contract gate and `ApiPort` double ratchet), ADR-003 (`ServerKind` separated from the `DomainTarget` ADT), all `Accepted`, and ADR-004 (cache query isolation via `ObjectQuery` + `RawFilter`), `Proposed`.
- Extend the NotebookLM bundle `04-capabilities-db-mcp-and-openspec.md` with only `Accepted` ADRs, the class contracts, and the external-assumption registry; never `Proposed`/`Superseded` ADRs or archived changes. Plugin references are unchanged.
- Pilot class contracts in `openspec/contracts/` for `LoginCoordinator`, `GatewayExecutionService`, and `CPCRUDService`, enforced by a new `scripts/check_contracts.py`: symbol and public-method existence, forbidden imports, every `INV-*` traced to a `@pytest.mark.invariant` test (no baseline), every `EA-*` resolved in the registry, every `ADR-*` resolved in `docs/adr/`, and ADR metadata validity.
- Add a registry-driven Secret Canary property test: a discovery walk over all `arodonata` models flags secret-bearing fields by marker (`repr=False`, `exclude=True`, `SecretStr`) and by field name (`password`, `token`, `sid`, `api_key`, …); every flagged model must be registered with a factory or explicitly exempted, and registered carriers must not leak a canary through `repr()`, `str()`, or captured logs. Local leaks the canary finds are fixed in this change.
- Add `docs/development/pr-validator-checklist.md`: a five-axis checklist for an independent clean-context review before each merge.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-043` (adversarial design checklist and ADR trigger gate), `REQ-ITEST-044` (ADR registry and accepted-only knowledge bundles), `REQ-ITEST-045` (class contracts and their repository gate), and `REQ-ITEST-046` (secret canary registry).

## Impact

- **Process**: `openspec/schemas/arodonata/templates/design.md`, `openspec/schemas/arodonata/schema.yaml` (design and tasks instructions), `openspec/config.yaml` (`rules.design`, `rules.tasks`).
- **Tooling/CI**: `scripts/check_external_assumptions.py` (checklist gate), new `scripts/check_contracts.py`, new step in the `quality` job of `.github/workflows/specs.yml`, `invariant` marker in `pyproject.toml`, `docs/scripts/build_notebooklm_docs.py` (bundle 04 only).
- **New artifacts**: `docs/adr/` (template + ADR-001..004), `openspec/contracts/*.yaml` (3 files), `docs/development/pr-validator-checklist.md`.
- **Code**: secret-hygiene fixes only where the canary finds a local leak (for example masking in `src/arodonata/mcp/config.py`); no public API behavior change.
- **Tests**: new `tests/unit/test_check_contracts.py`, `tests/property/test_secret_canary.py`; extended `tests/unit/test_check_external_assumptions.py` and `tests/unit/test_aibuilder_docs_and_packaging.py`; `@pytest.mark.invariant` tags on existing core-service tests (new tests only where an invariant has none).
- **Docs**: `mkdocs.yml` nav, `docs/development/testing.md`, `AGENTS.md` quality-gate list, `CHANGELOG.md`, regenerated `docs-notebooklm/`.
- **Dependencies**: none added.
- **External assumptions**: none.
- **Relationship to other changes**: builds on all four Wave A changes; ADR-004 is promoted to `Accepted` by the follow-up cache-query-isolation change.
