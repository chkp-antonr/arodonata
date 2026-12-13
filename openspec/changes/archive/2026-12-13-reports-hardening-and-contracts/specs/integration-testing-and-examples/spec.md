# Spec Delta

## ADDED Requirements

### Requirement: Contract Schema v2 Guarantees, Enforces, Concurrency, and Check-Kind Placement Gate

**ID**: REQ-ITEST-049\
**Intent**: Ensure class contracts can bind public methods to specific invariants (`enforces`/`guarantees`), document async concurrency cleanup models, and enforce that `property` and `canary` invariants live in property/canary test suites.\
**Non-goals**: Breaking backward compatibility with existing Wave 1/2A contract YAMLs that omit optional v2 fields (`REQ-ITEST-045`).

`scripts/check_contracts.py` SHALL support optional `public_contracts[].guarantees`, `public_contracts[].enforces` (verifying every referenced `INV-*` ID is declared in that contract's `invariants`), and optional `concurrency` metadata (`model`, `cancel_cleanup`), and SHALL enforce `check_kind: property` markers in `tests/property/` and `check_kind: canary` markers in `tests/property/test_secret_canary.py`, with 100% backward compatibility.

#### Scenario: SCN-ITEST-049-1 — Contract validator checks optional guarantees, enforces, and concurrency while keeping legacy contracts valid

- **GIVEN** class contracts omitting v2 fields alongside contracts declaring `public_contracts[].guarantees`, `public_contracts[].enforces`, and `concurrency: {model: ..., cancel_cleanup: ...}` (such as `ChangeReportService.yaml`, `LoginCoordinator.yaml`, and `ApiTransport.yaml`)
- **WHEN** `scripts/check_contracts.py` validates `openspec/contracts/*.yaml`
- **THEN** legacy contracts omitting optional v2 keys SHALL pass unchanged
- **AND** contracts referencing an undeclared `INV-*` ID inside `enforces` or specifying malformed `guarantees`/`concurrency` schemas SHALL fail the gate naming the contract and offending key

#### Scenario: SCN-ITEST-049-2 — Contract validator enforces property and canary invariant marker placement

- **GIVEN** a contract invariant declaring `check_kind: property` or `check_kind: canary`
- **WHEN** `scripts/check_contracts.py` scans `@pytest.mark.invariant(...)` markers across `tests/`
- **THEN** `check_kind: property` invariants SHALL have at least one marker inside `tests/property/`, and `check_kind: canary` invariants SHALL have at least one marker inside `tests/property/test_secret_canary.py`
- **AND** invariants whose `check_kind` only appears under `tests/unit/` SHALL fail the gate naming the invariant and required test location
