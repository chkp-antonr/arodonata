# Spec Delta

## ADDED Requirements

### Requirement: Write-Session Lifecycle Invariants Under Arbitrary Operation Sequences

**ID**: REQ-CPCRUD-032\
**Intent**: Guarantee that lock release and discard reporting hold for every interleaving of mutations, publishes, discards, and API failures, not only for the sequences covered by example tests.\
**Non-goals**: Changing publish/discard semantics (`REQ-CPCRUD-031`) or concurrent multi-session behavior.

For any sequence of CPCRUD add, set, delete, publish, and discard steps with API failures injected at any step, a finished `CPCRUDService` run SHALL leave no object lock held by its session, SHALL report `discarded=True` only when the server session was discarded, and SHALL report `published=True` only when the server session was published.

#### Scenario: SCN-CPCRUD-032-1 — No lock outlives a finished run

- **GIVEN** an arbitrary sequence of CPCRUD steps executed against a stateful Check Point test double
- **WHEN** each run finishes by publish, discard, or failure
- **THEN** the server SHALL hold no object lock owned by that run's session

#### Scenario: SCN-CPCRUD-032-2 — Reported discard and publish flags match server state

- **GIVEN** an arbitrary sequence of CPCRUD steps with a `discard` or `publish` call made to fail at an arbitrary point
- **WHEN** the run finishes
- **THEN** `discarded` SHALL be `True` only if the server session state is discarded
- **AND** `published` SHALL be `True` only if the server session state is published

#### Scenario: SCN-CPCRUD-032-3 — Failed discard is reported once and visibly

- **GIVEN** a run whose only `discard` attempt fails
- **WHEN** the run finishes
- **THEN** exactly one `discard` call SHALL have been sent for that session
- **AND** the run result SHALL contain a discard-failure warning free of session identifiers
