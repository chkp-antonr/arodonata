# Tasks: Canonical Replay Collection-Key Resolution (Dataset v1.5.4)

## 1. Core Implementation

- [x] 1.1 Reorder `candidate_key` tuple in `src/arodonata/testing/_replay_reads.py` (lines 341–349) so domain-specific keys precede `"objects"`: `("packages", "access-layers", "https-layers", "threat-layers", "nat-rules", "sessions", "objects")`. Verify: `show-packages` returns `"packages"` key, not `"objects"`.
- [x] 1.2 Add empty-domain fallbacks for `show-packages` (`{"packages": [], "from": 0, "to": 0, "total": 0}`) and `show-access-layers` (`{"access-layers": [], "from": 0, "to": 0, "total": 0}`) in `_replay_reads.py` (around lines 368–371) alongside existing `show-https-layers` / `show-threat-layers` fallbacks. Verify: overlay domain without those files returns empty collections, not HTTP 400.
- [x] 1.3 Reorder `COLLECTION_KEYS` in `src/arodonata/testing/_overlays.py` (lines 14–22) identically to 1.1. Verify: `_detect_collection_key()` resolves canonical keys first.
- [x] 1.4 In `merge_collection_payload()` (`_overlays.py`, lines 174–194): when `collection_key != "objects"`, pop stale `"objects"` from `out`, fall back to `base.get("objects")` / `overlay.get("objects")` when canonical key is not a list. Verify: cross-merge canonical/legacy datasets without split-brain.
- [x] 1.5 In `seed_domain_object()` (`_replay_state.py`, lines 602–634): when `col_key != "objects"`, pop legacy `"objects"` from bucket and initialize `bucket[col_key]` from `legacy_objs` when canonical key is not a list. Net delta `<= +4` lines (keep `_replay_state.py` `<= 650` LOC). Verify: seeding on legacy bucket preserves items and eliminates split-brain.

## 2. Dataset Cleanup and Version Bump

- [x] 2.1 Remove `"objects": pkgs` from `show-packages.json` and `"objects": layers` from `show-access-layers.json` in `src/arodonata/testing/_dataset_writer.py` (lines 194–215). Verify: generated fixtures contain only canonical keys.
- [x] 2.2 Bump `DATASET_VERSION` from `"1.5.3"` to `"1.5.4"` in `src/arodonata/testing/_dataset_common.py` (line 13). Verify: constant updated.
- [x] 2.3 Regenerate `tests/fixtures/enterprise_raw_dataset/` via `generate_enterprise_raw_dataset(..., force=True)`. Verify: all 9 legacy counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`), all 10 Wave M2 PQC/HTTPS/VPN/CA counts, and all 4 Wave M3 log counts (`176`, `48`, `18`, `20`) remain 100% unchanged and byte-for-byte deterministic.

## 3. OpenSpec and Documentation Sync

- [x] 3.1 Add `REQ-ITEST-064` (`SCN-ITEST-064-1..4`) in `openspec/specs/integration-testing-and-examples/spec.md` and update `DATASET_VERSION` references in `REQ-ITEST-059` / `REQ-ITEST-061` from `"1.5.3"` to `"1.5.4"`. Verify: `openspec validate --all --strict --no-interactive` passes.
- [x] 3.2 Update `docs/guides/enterprise-replay-mock-server.md` (`DATASET_VERSION = "1.5.4"`). Verify: documentation reflects new version.
- [x] 3.3 Rebuild `docs-notebooklm/*` and sync `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/` via `uv run python docs/scripts/build_notebooklm_docs.py`. Verify: `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references` is clean after re-run.

## 4. Unit Test Updates

- [x] 4.1 Update `tests/unit/test_replay_mock_sessions_and_changes.py:1020` to assert `pkg_res.data["packages"][0]["name"]` (not `"objects"`). Verify: test passes.
- [x] 4.2 Update `tests/unit/test_replay_mock_crud_and_global.py:1040` to assert `lyr_res.data["access-layers"][0]["name"]` (not `"objects"`). Verify: test passes.
- [x] 4.3 Update `DATASET_VERSION` assertions in `tests/unit/test_wave6_testing_decomposition.py:213`, `tests/unit/test_dataset_global_refs.py:27`, `tests/unit/test_wave_m2_pqc_policy_mock.py:21`, `tests/unit/test_wave_m3_show_logs.py:326-329` from `"1.5.3"` to `"1.5.4"`. Verify: all version assertions pass.

## 5. Targeted Spec Tests

- [x] 5.1 Add `@pytest.mark.spec("SCN-ITEST-064-1")` test: `show-packages` returns `"packages"` (and no `"objects"`) and `show-access-layers` returns `"access-layers"` (and no `"objects"`), matching generated `v1.5.4` fixtures, including empty-domain fallbacks on a new overlay domain without those JSON files. Verify: test passes.
- [x] 5.2 Add `@pytest.mark.spec("SCN-ITEST-064-2")` test: `mock.seed_domain_object("Branch", "show-packages", ...)` and `mock.seed_domain_object("Branch", "show-access-layers", ...)` are immediately visible to `api_call("show-packages")` / `api_call("show-access-layers")`, and seeding on a legacy dual-key or `"objects"`-only bucket preserves existing items and eliminates split-brain `"objects"`. Verify: test passes.
- [x] 5.3 Add `@pytest.mark.spec("SCN-ITEST-064-3")` test: Declarative `overlay_dirs` with `domains/Branch/show-packages.json` (`{"packages": [...]}`) and `show-access-layers.json` (`{"access-layers": [...]}`) cleanly upsert/delete items without mutating base fixtures, including cross-merging canonical overlays onto legacy dual-key or `"objects"`-only base datasets (and vice versa) with zero leftover `"objects"` key. Verify: test passes.
- [x] 5.4 Add `@pytest.mark.spec("SCN-ITEST-064-4")` test: Backward-compatibility regression – loading a legacy third-party dual-key dataset containing BOTH `"packages"` and a stale/divergent `"objects"` (and same for `"access-layers"`) always serves the canonical key (`"packages"` / `"access-layers"`) over `"objects"`, while legacy `"objects"`-only datasets still serve cleanly. Verify: test passes.

## 6. Quality Rails and Validation

- [x] 6.1 Run `uv run ruff check .` and `uv run ruff format --check .`. Verify: zero lint/format errors.
- [x] 6.2 Run `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`. Verify: zero markdown errors.
- [x] 6.3 Run `uv run mypy src`. Verify: zero type errors.
- [x] 6.4 Run `openspec schema validate arodonata` and `openspec validate --all --strict --no-interactive`. Verify: zero validation errors.
- [x] 6.5 Run `uv run python scripts/check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py`. Verify: all pass.
- [x] 6.6 Run `./pytest.sh cov`. Verify: `>= 90%` combined and `>= 85%` pure branch coverage; zero skipped/failed tests in affected suites.

## Workflow follow-up

- Archive the change via `/openspec-archive-change` after all tasks complete.
- Run `/openspec-gate pr` against `master_v2` (with Anthropic spend-limit fallback: manual 5-axis diff audit if spend-limited).
- Leave changes cleanly staged/uncommitted for user review; do NOT commit, push, or create PR.
