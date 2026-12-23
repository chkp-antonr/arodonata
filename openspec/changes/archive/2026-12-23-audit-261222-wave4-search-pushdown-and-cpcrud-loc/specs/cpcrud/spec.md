# Spec Delta: Audit 261222 Wave 4 – Search SQL Pushdown & CPCRUD Module LOC Compliance

## MODIFIED Requirements

### Requirement: CPCRUDService v2 Contract, Wave-5 Module Bounds, and Property Invariants

**ID**: REQ-CPCRUD-037\
**Intent**: Upgrade `CPCRUDService` to contract schema v2, keep every `cpcrud` module `<= 700` LOC under dynamic discovery, and enforce invariants via Hypothesis.\
**Non-goals**: Breaking any `MMP_v2`, `FPCR_v2`, or `MMP` public signature or legacy `CPCRUDService` constructor attribute.

`openspec/contracts/CPCRUDService.yaml` SHALL conform to schema v2 (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`). Every module discovered by `sorted((src/arodonata/cpcrud).glob("*.py"))` SHALL stay `<= 700` LOC with unchanged `@traced` identities and re-exports, backed by Hypothesis property suites; the LOC gate SHALL discover the cpcrud set dynamically (while continuing to check the `rulebase/` and `reports/` modules).

#### Scenario: SCN-CPCRUD-037-1 — Contract v2, Wave-5 LOC, @traced, and downstream seams pass

- **GIVEN** the updated `CPCRUDService.yaml` v2 contract and the decomposed `cpcrud` private helper
  modules (`_validation.py`, `_executor_lifecycle.py`, `_differ_*.py`, `_expressions_*.py`)
- **WHEN** `scripts/check_contracts.py`, `test_wave5_domain_engines.py`, and
  `test_architecture_boundaries.py` run
- **THEN** every module discovered under `src/arodonata/cpcrud/*.py` SHALL be `<= 700` LOC
  (including `differ.py` and `expressions.py` and all `_differ_*`/`_expressions_*` siblings), all
  `@traced` qualnames/modules and public re-exports of `arodonata.cpcrud.differ`,
  `arodonata.cpcrud.expressions`, and `arodonata.cpcrud` SHALL match identically, and all v2
  contract invariants SHALL be covered by matching tests

#### Scenario: SCN-CPCRUD-037-2 — Hypothesis suites verify CPCRUD state machine and fail-closed validation

- **GIVEN** randomized staged-session sequences, publish/discard races, indeterminate publish
  faults, and invalid validation inputs
- **WHEN** `tests/property/test_cpcrud_state_machine.py` and
  `tests/property/test_cpcrud_validation_invariants.py` execute
- **THEN** `INV-CPCRUD-001` through `INV-CPCRUD-004` SHALL hold across all generated sequences with
  zero leaked locks, zero `ADR-001` retries, and zero API mutations on invalid inputs
