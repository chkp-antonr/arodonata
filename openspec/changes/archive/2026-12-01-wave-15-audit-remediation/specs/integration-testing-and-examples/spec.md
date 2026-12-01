# Spec Delta

## ADDED Requirements

### Requirement: Mandatory CI Quality Gates and Scope-Checked Lab Guard Recovery

**ID**: REQ-ITEST-025\
**Intent**: Ensure pull requests and pushes to `master_v2` execute all mandatory code, coverage, and doc-sync quality gates and that crash-recovery lab guards never revert an unintended management server or domain scope.\
**Non-goals**: Local integration lock serialization (`REQ-ITEST-004`) or baseline revision error-code parsing (`REQ-ITEST-023`).

Continuous integration on `master_v2` pushes and pull requests SHALL run ruff lint/format checks, strict mypy, unit tests, coverage gates (90% combined and 85% pure-branch floors), and NotebookLM/plugin reference determinism checks alongside OpenSpec validation. `guarded_session()` SHALL persist its `(mgmt_name, domains)` scope inside the crash-recovery state file and reject mismatched or untagged recovery records rather than reverting a foreign scope.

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
