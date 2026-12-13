# Tasks

## 1. Registry and gate

- [x] 1.1 Create `openspec/external-assumptions.yaml` with the D1 format and two example entries, and confirm `openspec validate --specs --strict --no-interactive` and `openspec list --specs` are unaffected by the extra file (fall back to `docs/troubleshooting/` if not); verify both commands exit `0`.
- [x] 1.2 Implement `scripts/check_external_assumptions.py` (registry shape, unique IDs, evidence resolution for `schema`, `live`, and `none`, a `--report-only` flag) with unit tests under `tests/unit/`; verify `@pytest.mark.spec("SCN-ITEST-042-1")` and `("SCN-ITEST-042-2")` pass.
- [x] 1.3 Add active-change scanning to the gate (assumptions section present, explicit "None" form accepted, every `unverified` ID named in that change's `tasks.md`); verify `@pytest.mark.spec("SCN-ITEST-042-3")` and `("SCN-ITEST-042-4")` pass against fixture change directories.
- [x] 1.4 Seed the registry from every bullet of `docs/troubleshooting/checkpoint-api-quirks.md`, assigning status per D4, and add the entry ID to each bullet; verify the gate resolves all seeded evidence and `markdownlint` passes on the document.

## 2. OpenSpec workflow integration

- [x] 2.1 Add the `## External Assumptions` section to `openspec/schemas/arodonata/templates/design.md` and the `External assumptions:` bullet to `templates/proposal.md`; verify `openspec instructions design --change <any> --json` returns the new template text.
- [x] 2.2 Update the `design` and `tasks` instructions in `openspec/schemas/arodonata/schema.yaml` and add `rules.design` / `rules.tasks` to `openspec/config.yaml` per D2; verify `openspec instructions tasks --change <any> --json` shows a non-null `rules` value and `openspec validate --specs --strict --no-interactive` exits `0`.
- [x] 2.3 Resolve `EA-S4` through `ApiReferenceEngine` (is `show-objects` absent in any bundled version?) and set its status accordingly in the registry and in `design.md`; verify the gate passes with the chosen status.
- [x] 2.4 Document the registry, statuses, evidence kinds, and the author workflow in `docs/development/testing.md` and `AGENTS.md`; verify `markdownlint` passes.
- [x] 2.5 Add the gate to `.github/workflows/specs.yml` in report-only mode, fix what it reports for changes active at that time, then switch it to enforcing; verify `uv run python scripts/check_external_assumptions.py` exits `0` locally.

## 3. Server profiles

- [x] 3.1 Add `src/arodonata/testing/profiles.py` (`ServerKind`, `ServerQuirk`, `ServerProfile`, named profiles, `ALL_PROFILES`), accept `profile=` on `FileReplayApiMock` with the `api_version` shorthand rules from D5, and export from `arodonata.testing`; verify `@pytest.mark.spec("SCN-ITEST-040-4")` (full existing replay suite green with no profile passed) and `uv run mypy src`.
- [x] 3.2 Verify `EA-S1`, `EA-S2`, `EA-S3`, and `EA-S5` against a lab where one is available (read-only bucket; capture exact error codes and payload shape) and update each registry entry to `live-verified` with the test node id, or keep `unverified` with the recorded reason; verify the gate passes and `design.md` reflects the final statuses.
- [x] 3.3 Implement the standalone kind: `apply_profile_gate()` in `dispatch_api_call()`, `handle_login()` rejection of `domain`, `_normalize_domain()` mapping to the backing dataset domain, and both `show-domains` behaviors; verify `@pytest.mark.spec("SCN-ITEST-040-1")` and `("SCN-ITEST-040-2")` pass.
- [x] 3.4 Implement `NO_UNIVERSAL_SHOW_OBJECTS` and `WRAPPED_SHOW_CHANGES` (profile gate and `show-changes` projection); verify `@pytest.mark.spec("SCN-ITEST-041-1")` and `("SCN-ITEST-041-2")` pass.
- [x] 3.5 Add the quirk-to-registry check to the gate script; verify `@pytest.mark.spec("SCN-ITEST-042-5")` passes and the real `ServerQuirk` members all resolve.

## 4. Journey matrix

- [x] 4.1 Add `tests/unit/test_server_profile_matrix.py` with cold-start, object-read, CPCRUD write-and-publish, and change-report journeys parametrized over `ALL_PROFILES`, with explicit skip reasons where a journey does not apply; verify `@pytest.mark.spec("SCN-ITEST-040-3")` passes for both standalone profiles.
- [x] 4.2 Add the meta-test asserting exact `ALL_PROFILES` coverage and that no journey is skipped for every profile; verify `@pytest.mark.spec("SCN-ITEST-041-3")` passes and fails when a dummy profile is appended.
- [x] 4.3 Triage every SDK failure the matrix reveals: fix defects confined to one module here, record wider ones in `BACKLOG.md` with the profile and journey; verify the matrix is green or each remaining failure is `xfail(strict=True)` with a backlog reference.
- [x] 4.4 Document profiles and how to add a quirk (registry entry first, then enum member, then matrix) in `docs/development/testing.md`, and add a `CHANGELOG.md` entry; verify `markdownlint` passes.

## 5. Final verification

- [x] 5.1 Run `uv run ruff check`, `uv run mypy src`, `./pytest.sh`, and `./pytest.sh cov`; verify all pass and branch coverage is at or above `85.00%`.
- [x] 5.2 Run `openspec validate --specs --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, and `uv run python scripts/check_external_assumptions.py`; verify all exit `0`.

## Workflow follow-up

- Archive the change after review.
- Promote remaining `unverified` seeded entries as lab time allows; each promotion is a registry edit plus a test node id.
