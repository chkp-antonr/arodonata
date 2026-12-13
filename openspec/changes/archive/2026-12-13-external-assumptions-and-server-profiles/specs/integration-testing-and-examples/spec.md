# Spec Delta

## ADDED Requirements

### Requirement: Replay Mock Server-Kind Profiles Including Standalone SMS

**ID**: REQ-ITEST-040\
**Intent**: Let the zero-network gate exercise the SDK against a standalone Security Management Server, whose behavior differs from an MDSM in ways that have caused live-only defects.\
**Non-goals**: Emulating SmartCenter high availability or Smart-1 Cloud.

`FileReplayApiMock` SHALL accept a server profile selecting a multi-domain or standalone server kind, with the multi-domain kind as default and unchanged in behavior. Under the standalone kind the mock SHALL expose one local policy database, SHALL reject `login` carrying `domain`, SHALL answer `show-domains` as configured (empty list or command-not-found), and SHALL NOT recognize `show-global-domain` or `show-mdss`.

#### Scenario: SCN-ITEST-040-1 — Standalone profile rejects domain on login

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `login` is sent with a `domain` field and again without one
- **THEN** the first call SHALL fail without issuing a session identifier
- **AND** the second call SHALL succeed

#### Scenario: SCN-ITEST-040-2 — Standalone profile has no multi-domain commands

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `show-global-domain` or `show-mdss` is sent
- **THEN** each SHALL return a command-not-recognized error

#### Scenario: SCN-ITEST-040-3 — SDK cold start succeeds against a standalone server

- **GIVEN** an `ArodonataClient` with an empty cache connected to the standalone SMS profile, for both configured `show-domains` behaviors
- **WHEN** domains are discovered and an object is read
- **THEN** discovery SHALL return the single synthesized `SMC User` domain
- **AND** the mock's call log SHALL contain no `show-global-domain` call and no `login` carrying `domain`

#### Scenario: SCN-ITEST-040-4 — Default profile preserves existing behavior

- **GIVEN** a `FileReplayApiMock` constructed without a profile
- **WHEN** the existing replay test suite runs
- **THEN** every test SHALL pass without modification

### Requirement: Replay Mock API-Version and Quirk Profiles with a Journey Matrix

**ID**: REQ-ITEST-041\
**Intent**: Turn documented version-specific and release-specific server behaviors into selectable mock behavior so each is exercised by tests rather than described in prose.\
**Non-goals**: Emulating every Check Point release; only quirks recorded in the external-assumption registry are modeled.

A server profile SHALL carry the Management API version and a set of named quirks, each changing one documented server behavior. `arodonata.testing` SHALL ship named profiles for a server without universal `show-objects` and for R82-style `show-changes` payloads. The core SDK journeys SHALL pass against every shipped profile.

#### Scenario: SCN-ITEST-041-1 — Server without universal show-objects triggers type-scoped fallback

- **GIVEN** a profile whose quirks disable universal `show-objects`
- **WHEN** a CPCRUD cold-cache lookup resolves a host and a service
- **THEN** `show-objects` SHALL return a command-not-recognized error
- **AND** the lookup SHALL succeed through type-scoped commands

#### Scenario: SCN-ITEST-041-2 — R82-style wrapped show-changes is parsed

- **GIVEN** a profile whose quirks wrap changed objects in `new-object` / `old-object` without an `operations` level
- **WHEN** a change report is collected over a published session
- **THEN** the report SHALL list the same added, modified, and deleted objects as under the default profile

#### Scenario: SCN-ITEST-041-3 — Journey matrix covers every shipped profile

- **GIVEN** the set of named profiles shipped by `arodonata.testing`
- **WHEN** the profile-matrix suite runs
- **THEN** cold start, object read, CPCRUD write with publish, and change-report journeys SHALL each run once per profile
- **AND** a profile added without matrix coverage SHALL fail the suite

### Requirement: External-Assumption Registry and Repository Gate

**ID**: REQ-ITEST-042\
**Intent**: Make every belief about live Check Point behavior that a change relies on explicit, classified by how it was verified, and checkable by tooling.\
**Non-goals**: Proving assumptions automatically; the gate checks that evidence exists and resolves, not that the server behaves as stated.

The repository SHALL keep a registry of external assumptions, each with a unique ID, a statement, a status of `schema-verified`, `live-verified`, or `unverified`, and evidence. A repository gate SHALL fail when evidence does not resolve, when an active change relies on an `unverified` assumption without a task naming it, when a change design lacks the assumptions section, or when a mock profile quirk cites no registry entry.

#### Scenario: SCN-ITEST-042-1 — Schema evidence must resolve against the bundled API schema

- **GIVEN** a registry entry with status `schema-verified` citing a command and field
- **WHEN** the gate runs and the bundled schema does not support the cited claim for the cited versions
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-2 — Live evidence must name an existing integration test

- **GIVEN** a registry entry with status `live-verified`
- **WHEN** its evidence names a test that does not exist under `tests/integration/`
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-3 — Unverified assumption in an active change needs a verifying task

- **GIVEN** an active change whose design lists an assumption with status `unverified`
- **WHEN** no task in that change names the assumption ID
- **THEN** the gate SHALL exit non-zero naming the change and the assumption

#### Scenario: SCN-ITEST-042-4 — Design without the assumptions section is rejected

- **GIVEN** an active change containing a design document without an `External Assumptions` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero
- **AND** a section stating that the change relies on no external behavior SHALL be accepted

#### Scenario: SCN-ITEST-042-5 — Every mock quirk cites a registry entry

- **GIVEN** the named quirks available to server profiles
- **WHEN** a quirk exists that no registry entry references
- **THEN** the gate SHALL exit non-zero naming the quirk
