# Spec Delta

## ADDED Requirements

### Requirement: Adversarial Design Checklist and ADR Trigger Gate

**ID**: REQ-ITEST-043\
**Intent**: Force every change design to state how it fails closed, guards secrets and trust boundaries, stays safe under concurrency, proves its seams against real contracts, and whether it needs an architecture decision record.\
**Non-goals**: Judging the quality of checklist answers; the gate checks presence and resolvable references only (see REQ-ITEST-042 for external assumptions).

The repository gate SHALL fail when an active change design lacks an `Adversarial Checklist` section, when the section omits any of the five axes (Fail-Closed, Trust / Secret / Auth Boundary, Concurrency / Cleanup / Idempotency, Real Seam Verification, ADR Trigger), or when the ADR Trigger answer is neither `Not required` nor a list of existing ADR identifiers. Archived changes SHALL NOT be checked.

#### Scenario: SCN-ITEST-043-1 — Design without the checklist section is rejected

- **GIVEN** an active change whose design has no `Adversarial Checklist` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change

#### Scenario: SCN-ITEST-043-2 — Missing checklist axis is rejected

- **GIVEN** an active change whose checklist omits one of the five axes
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change and the missing axis

#### Scenario: SCN-ITEST-043-3 — ADR trigger must resolve to an existing record

- **GIVEN** an active change whose ADR Trigger row cites one or more ADR identifiers
- **WHEN** any cited identifier has no matching record in the ADR registry
- **THEN** the gate SHALL exit non-zero naming the change and the identifier
- **AND** an answer of `Not required`, or one listing only existing identifiers with free-text notes, SHALL be accepted

#### Scenario: SCN-ITEST-043-4 — Archived changes are not checked

- **GIVEN** an archived change whose design predates the checklist
- **WHEN** the gate runs
- **THEN** the gate SHALL NOT report the archived change

### Requirement: Architecture Decision Registry and Accepted-Only Knowledge Bundles

**ID**: REQ-ITEST-044\
**Intent**: Keep durable architecture decisions, including the simpler alternatives that were rejected, in one validated registry and expose only ratified decisions to downstream knowledge tools.\
**Non-goals**: Recording routine implementation choices or replacing OpenSpec requirements as the source of truth for behavior.

The repository SHALL keep architecture decision records with a unique number, a status of `Proposed`, `Accepted`, or `Superseded by ADR-NNN`, a date, related references, and a `Rejected Alternatives` section; a repository gate SHALL reject records violating this. Generated knowledge bundles SHALL include only `Accepted` records plus the class contracts and external-assumption registry, and SHALL exclude other records and archived changes.

#### Scenario: SCN-ITEST-044-1 — Malformed decision record is rejected

- **GIVEN** a decision record with an unknown status, a duplicate number, or no `Rejected Alternatives` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the record

#### Scenario: SCN-ITEST-044-2 — Superseded record must name an existing successor

- **GIVEN** a decision record with status `Superseded by ADR-NNN`
- **WHEN** no record numbered `ADR-NNN` exists
- **THEN** the gate SHALL exit non-zero naming both identifiers

#### Scenario: SCN-ITEST-044-3 — Knowledge bundle contains only ratified decisions

- **GIVEN** the registry holds `Accepted`, `Proposed`, and `Superseded` records
- **WHEN** the knowledge bundles are regenerated
- **THEN** the OpenSpec bundle SHALL contain every `Accepted` record, every class contract, and the external-assumption registry
- **AND** it SHALL contain no `Proposed` or `Superseded` record and no archived change content

### Requirement: Class Contracts and Repository Gate

**ID**: REQ-ITEST-045\
**Intent**: Turn the boundaries, lifecycle, and invariants of core services into machine-checked contracts so that drift between documentation, code, and tests fails CI.\
**Non-goals**: Proving invariants hold at runtime; the gate checks that each invariant has a dedicated test, not that the test is sufficient.

The repository SHALL keep class contracts naming a component symbol, its public methods, forbidden imports, invariants, external assumptions, and decision records. A repository gate SHALL fail when a symbol or listed method is missing, when the component module imports a forbidden module, when an invariant has no test marked with its ID or a marker cites an unknown invariant, or when a cited assumption or decision record does not exist.

#### Scenario: SCN-ITEST-045-1 — Missing symbol or public method is rejected

- **GIVEN** a contract whose symbol or one of whose listed public methods does not exist in the library source
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the contract and the missing name

#### Scenario: SCN-ITEST-045-2 — Forbidden import is rejected

- **GIVEN** a contract forbidding a module prefix
- **WHEN** the component module imports that module at any scope
- **THEN** the gate SHALL exit non-zero naming the contract and the import

#### Scenario: SCN-ITEST-045-3 — Every invariant is traced to a marked test

- **GIVEN** a contract invariant with no test carrying an invariant marker for its ID
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the invariant
- **AND** an invariant marker citing an ID that no contract declares SHALL also fail the gate

#### Scenario: SCN-ITEST-045-4 — Assumption and decision references must resolve

- **GIVEN** a contract citing an external-assumption ID or decision-record ID
- **WHEN** the ID is absent from the assumption registry or the decision registry
- **THEN** the gate SHALL exit non-zero naming the contract and the ID

### Requirement: Secret Canary Registry

**ID**: REQ-ITEST-046\
**Intent**: Detect secret leakage through string rendering and logging for every library model that carries credentials or session identifiers, including models whose authors forgot to mark the field as secret.\
**Non-goals**: Detecting leaks through serialization to external storage, telemetry exporters, or network payloads.

Every library model that carries a secret, identified by secret field markers or by secret-like field names, SHALL be either registered as a secret carrier or exempted with a written reason. A registered carrier holding a canary secret SHALL NOT reveal it through `repr()`, `str()`, or captured log output, including exception tracebacks.

#### Scenario: SCN-ITEST-046-1 — Registered carriers do not render the canary

- **GIVEN** each registered secret carrier built with a canary value in every secret field
- **WHEN** the carrier is rendered with `repr()` and `str()`
- **THEN** neither rendering SHALL contain the canary value

#### Scenario: SCN-ITEST-046-2 — Logging a carrier does not leak the canary

- **GIVEN** each registered secret carrier built with a canary value
- **WHEN** the carrier is logged through `%s` formatting and inside an exception logged with traceback
- **THEN** no captured log output SHALL contain the canary value

#### Scenario: SCN-ITEST-046-3 — Unregistered secret-bearing model fails discovery

- **GIVEN** a library model with a field flagged by a secret marker or a secret-like field name such as `password`, `token`, or `sid`
- **WHEN** the model is neither registered as a carrier nor exempted with a reason
- **THEN** the discovery check SHALL fail naming the model and the field
