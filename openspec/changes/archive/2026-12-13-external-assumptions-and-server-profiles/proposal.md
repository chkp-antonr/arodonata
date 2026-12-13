# Proposal

## Why

Several escaped defects were not coding errors but wrong beliefs about the live Check Point server: `b1e2819` (a standalone SMS rejects `domain` on `login` and has no `show-global-domain`), `d0c7d18` (`show-sessions` has no `from`/`to`), `3154db2` (which IP an MDS reports as active). Such beliefs enter through proposals and designs with no marker separating what was checked from what was guessed, and reviewers cannot tell the difference. In parallel, `FileReplayApiMock` models one server shape (an MDSM answering `show-api-versions` with `1.9.1`), so behavior documented in `docs/troubleshooting/checkpoint-api-quirks.md` is prose, not something a test can run against.

## What Changes

- Introduce a registry of external assumptions about Check Point behavior. Each entry has an ID, a statement, a status (`schema-verified`, `live-verified`, `unverified`), and evidence that a tool can resolve.
- Require an `External Assumptions` section in every change design, enforced by the OpenSpec schema instructions, `openspec/config.yaml` rules, and a repository gate. An `unverified` assumption must be tied to a task that verifies it.
- Seed the registry from the existing quirks document and link each quirk to its entry.
- Add server profiles to `FileReplayApiMock`: server kind (multi-domain or standalone), API version, and named quirks. Ship profiles for the current MDSM default, a standalone SMS, a server without universal `show-objects`, and an R82-style `show-changes` payload.
- Add a profile-matrix test suite that runs the core SDK journeys (cold start and domain discovery, object read, CPCRUD write and publish, change report) against every shipped profile.
- Require every profile quirk to cite a registry entry, so mock behavior cannot be invented without recording what it is based on.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-040` (server-kind profiles including standalone SMS), `REQ-ITEST-041` (API-version and quirk profiles with a journey matrix), and `REQ-ITEST-042` (external-assumption registry and its repository gate).

## Impact

- **Process**: `openspec/schemas/arodonata/templates/design.md` and `proposal.md`, `openspec/schemas/arodonata/schema.yaml` instructions, `openspec/config.yaml` (`rules`), new `openspec/external-assumptions.yaml`.
- **Tooling/CI**: new `scripts/check_external_assumptions.py`, step in `.github/workflows/specs.yml`.
- **Code**: `src/arodonata/testing/` (new profiles module; `replay_mock.py`, `_replay_dispatch.py`, `_replay_sessions.py`, `_replay_reads.py`, `_emulator_changes.py`).
- **Tests**: new profile-matrix module; unit tests for the gate script.
- **Docs**: `docs/troubleshooting/checkpoint-api-quirks.md` (entry IDs), `docs/development/testing.md`, `AGENTS.md`, `CHANGELOG.md`.
- **Dependencies**: none added.
- **Relationship to other changes**: builds on `api-contract-gate` (the profile supersedes that change's `api_version` constructor parameter). Independent of `property-testing-core`. `domain-target-typing` uses the standalone profile as its regression net.
