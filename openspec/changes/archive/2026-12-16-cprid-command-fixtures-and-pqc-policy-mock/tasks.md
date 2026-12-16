# Tasks

## 1. Single-Source CLI and CPRID Command Resolution

- [x] 1.1 Update `resolve_cli_command_output(...)` in `src/arodonata/testing/_cli_hooks.py` to implement the exact 6-tier precedence (runtime `cli-override` > LIFO CLI command hooks > legacy memory overrides > M2 command-keyed disk fixtures > built-in Check Point CLI responder > legacy disk/`tasks/` fixtures or fallback) with canonical command-key inference for standalone scripts and multi-marker route script exclusion.
- [x] 1.2 Refactor `src/arodonata/testing/_replay_cli.py` and `src/arodonata/testing/_replay_run_script.py` to remove duplicated direct `match_runtime_cli_override(...)` and `invoke_cli_hooks(...)` precedence branches and route all SSH and CPRID (`one time` and `repository`, `GatewayCommandBundle` and standalone scripts) through `resolve_cli_command_output(...)`.

## 2. Built-In Standard Check Point CLI and CPRID Command Fixtures

- [x] 2.1 Create pure-leaf `src/arodonata/testing/_cli_builtin_fixtures.py` (importing ONLY stdlib and `_overlays`) with lazy gateway metadata indexing from `dataset_dir` + `overlay_dirs`, authoritative live in-memory metadata callback from `FileReplayApiMock`, disk-index invalidation on `reset()`/`restore_state()`, and deterministic SHA-256 hardware identity (`Serial Number`, `Model`, `Mgmt MAC`, `LOM`).
- [x] 2.2 Implement compiled `GatewayCommandBundle` (including base64-decoded `gexec -a` inner blocks with fail-closed `===ARODONATA_GEXEC_ERROR rc=1===` on malformed base64) and standalone command parsing plus deterministic responders for `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, and `clish -c "show configuration"` (`R81.20` vs `R82`/`R82.20` syntax differences).
- [x] 2.3 Wire single-pass mixed-tier leaf resolution (firing CLI hooks strictly once per `(sgm_id, vsid, command_key)` leaf), metadata-first Scalable Platform per-SGM `[1_01]`/`[1_02]` output rendering, and metadata-driven VSX `vsenv` block rendering (using `list_virtual_systems(node_name)` and excluding L2 Virtual Switches) in `_replay_cli.py`.

## 3. Enterprise Dataset v1.4.0 PQC, HTTPS, VPN, and PKI Stage

- [x] 3.1 Create `src/arodonata/testing/_dataset_pqc_policy.py` populating HTTPS Inspection layers/rulebases (`<PackageName> HTTPS`, avoiding `"Branch_HTTPS"` and `uid-perimeter-bulk-host-001`), Multiple Key Exchanges (`group-14`/`group-19` + `kyber-768`/`kyber-1024`), Meshed/Star/Remote-Access VPN communities, Trusted/External/OPSEC CAs, and Interoperable Devices across key enterprise domains.
- [x] 3.2 Bump `DATASET_VERSION` from `"1.3.1"` to `"1.4.0"` in `_dataset_common.py`, add accumulators to `DatasetBuildContext`, wire `populate_pqc_and_https_policy(ctx)` into `dataset_generator.py`, and write the new JSON files plus additive `manifest["counts"]` in `_dataset_writer.py` without changing any of the 9 legacy manifest counts.
- [x] 3.3 Regenerate `tests/fixtures/enterprise_raw_dataset/` via `generate_enterprise_raw_dataset()` and update `DATASET_VERSION` assertions (`"1.4.0"`) in `tests/unit/test_wave6_testing_decomposition.py` and `tests/unit/test_dataset_global_refs.py`.

## 4. PQC, HTTPS, VPN, and PKI Read Emulation, where-used, and Referential Integrity

- [x] 4.1 Create `src/arodonata/testing/_replay_pqc_reads.py` and wire it into `src/arodonata/testing/_replay_reads.py` to serve all 11 plural/rulebase commands (`limit`, `offset`, `details-level`, `filter`) and 7 schema-defined singular commands (`details-level` + HTTP `404` `generic_err_object_not_found` on miss) under `enforce_api_contract=True`.
- [x] 4.2 Extend `_emulator_projection.py` (`EXTRA_OBJECT_BUCKETS`, `RULE_DICT_SCALAR_FIELDS` with `certificate`, `HTTPS_REF_FIELDS`), `_replay_queries.py` (`where-used` + `find_domain_object_by_ref`), `_emulator_lookup.py` (`collect_referenced_uids()` and `collect_blocking_references()`), and `_replay_state.py` (`seed_domain_object()` collection-key detection) while keeping every module `<= 650 LOC` and acyclic.

## 5. Tests, Documentation, and Knowledge Bundles

- [x] 5.1 Add comprehensive unit and HTTPS seam tests tagged with `@pytest.mark.spec("SCN-ITEST-057-*")`, `@pytest.mark.spec("SCN-ITEST-058-*")`, and `@pytest.mark.spec("SCN-ITEST-059-*")` covering single-source SSH/CPRID precedence, mixed-tier bundle resolution, single-firing CLI hook count, malformed base64 `gexec` fail-closed error, all built-in CLI commands, multi-SGM/VSX bundles, RMA `/__testing__/cli-override` mutation + `patch_gateway_attributes` -> `restore_state()` -> built-in reversion, all 11+7 PQC/HTTPS/VPN/CA/Interoperable commands, `v1.9` vs `v2.2` gating, `where-used`, delete blocking, overlays, seeding, and bidirectional cold-import of all new modules.
- [x] 5.2 Update `docs/guides/enterprise-replay-mock-server.md` for Wave M2 CLI fixtures and dataset v1.4.0 PQC/HTTPS/VPN/CA emulation, and rebuild `docs-notebooklm/*` and synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`.

## 6. Local Quality Gates and Verification Rails

- [x] 6.1 Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, and `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.
- [x] 6.2 Run `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `scripts/check_spec_traceability.py`, `scripts/check_api_contract_doubles.py`, `scripts/check_external_assumptions.py`, `scripts/check_contracts.py`, and `scripts/check_outbound_boundary.py`.
- [x] 6.3 Run `./pytest.sh`, `./pytest.sh cov` (`>= 90%` combined and `>= 85%` pure branch floors), and verify `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`.

## 7. External Assumption Live-Lab Verification Backlog

- [ ] 7.1 Verify `EA-038` against live R81.20 and R82/R82.20 Gaia, Maestro, and ElasticXL lab gateways (`clish -c "show configuration"`, `clish -c "show asset all"`, `clish -c "show version all"`, `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`) and promote `EA-038` from `unverified` to `live-verified` in `openspec/external-assumptions.yaml`.
