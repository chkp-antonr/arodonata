# Tasks: Mock Wave B – Built-In R82.10/R82.20 VPN CLI Responders & ClusterXL Active-Member SmartLog `orig`

## 1. Pillar 2 – Built-In VPN CLI Responders (pure-leaf module first)

- [x] 1.1 Create `src/arodonata/testing/_cli_vpn_fixtures.py` (pure leaf: stdlib + `._dataset_logs.PQC_ACTIVE_DOMAINS` only) exposing `VPN_BUILTIN_COMMAND_KEYS`, `infer_vpn_command_key(norm)`, and `render_vpn_cli_command(node_name, *, command, command_key, metadata)` implementing D2–D4: `vpn_tu_tlist` `|`-bordered R82.10/R82.20 tunnel tables with deterministic Peer/SPI alignment and ClusterXL Active (`In Stat:`/`Out Stat:`) vs Standby (stat lines omitted, same `Out SPI`) fidelity; `fw_tab_summary` whitespace-delimited `localhost <table> <id> <vals> <peak> <slinks>` rows (no `#VALS =`) for real tables, silent empty `RC=0` for `ike2sas`, `RC=1` for unknown tables; `cpstat_vpn` strict case-sensitive `-f IKE`/`-f ipsec` (`RC=0`, `ipsec` exposes `IPsec Remote Access Licenses:`) vs fail-closed `RC=1` for wrong-case/`remote_access`/missing flavor.
- [x] 1.2 Add the <= 6-line delegation hook to `_cli_builtin_fixtures.py` (import line + `BUILTIN_COMMAND_KEYS` union + `infer_command_key` tail delegation + 3-line `render_builtin_cli_command` hook), keeping the module <= 650 LOC and the ADR-017 Option 3 AST boundary intact.
- [x] 1.3 Verify `tests/unit/test_wave6_testing_decomposition.py` (LOC budget + AST boundary) and the existing `SCN-ITEST-057-*`/`SCN-ITEST-058-1..4` tests stay green with the new keys present.

## 2. Pillar 1 – ClusterXL Active-Member SmartLog `orig` (Dataset v1.5.6)

- [x] 2.1 Add the compact `_resolve_vpn_ike_orig_name(ctx, domain, gw_name)` helper to `_dataset_logs.py` (D1) and thread `ctx` through `_build_vpn_ike_logs()` so cluster policy gateways emit the first (active) member `name` as `orig`; keep the module <= 630 LOC and refresh the stale `v1.5.3` docstring header.
- [x] 2.2 Bump `DATASET_VERSION` `"1.5.5"` -> `"1.5.6"` in `_dataset_common.py` and regenerate `tests/fixtures/enterprise_raw_dataset/`; verify via `git status --porcelain` that ONLY `manifest.json` and `logs/Perimeter.json` change and that all 9 legacy + 10 Wave M2 + 4 Wave M3 counts and every VPN IKE field (`cookiei`, `cookier`, `srckeyid`, `dstkeyid`, `peer_gateway`, `peer_gateway_attr`, `community`, `methods`, `relative_age_seconds`) are preserved byte-for-byte (diff review of `Perimeter.json` shows exactly the three `orig` values).
- [x] 2.3 Realign `SCN-ITEST-061-1` (`test_dataset_v150_log_counts_and_gateway_rule_cross_references`) to accept active `cluster-member` hostnames of a policy cluster as `blade: "VPN"` `orig` (still forbidding `dc-pod-vsw207` and non-policy appliances) and extend `SCN-ITEST-061-4` (`test_builtin_vpn_ike_logs_pqc_and_classical_correlation_and_https_seam`) to assert `Perimeter` PQC VPN IKE logs carry `orig == "perim-edge-1a"` and never `"perim-edge-cluster"`, plus the `srckeyid`/`dstkeyid` <-> `vpn tu tlist` SPI correlation.
- [x] 2.4 Update version references `"1.5.5"` -> `"1.5.6"` in `tests/unit/test_wave_m2_pqc_policy_mock.py`, `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, and `tests/unit/test_wave_m3_show_logs.py`.

## 3. New SCN-ITEST-058-5 Tests (unit + real seams)

- [x] 3.1 Add unit tests for the three responders (direct `render_vpn_cli_command` / `resolve_cli_command_output`): bordered `vpn tu tlist` output + SPI alignment with the dataset VPN IKE fixtures, active vs standby `In Stat:`/`Out Stat:` omission, `fw tab -t ikev2_sas -s` row shape (no `#VALS =`), `fw tab -t ike2sas -s` silent `RC=0`, `cpstat vpn -f IKE`/`-f ipsec` `RC=0` vs `-f remote_access`/`-f ike`/missing flavor `RC=1`, and non-PQC-domain degradation message – all marked `@pytest.mark.spec("SCN-ITEST-058-5")`.
- [x] 3.2 Add real-seam tests: SSH (`execute_command`), CPRID one-time + repository (`run-script`), and compiled `GatewayCommandBundle` paths resolve the new built-ins identically; Tier 1 `cli-override` (`set_cli_override` / `/__testing__/cli-override`) wins and `reset()` restores; authenticated HTTPS seam (`CheckPointReplayHttpServer`) serves the VPN IKE logs with active-member `orig` and the VPN CLI outputs. CPRID targets are always valid SIC gateways (`EA-051` multi-target 404 hygiene – no `*_dls`/foreign-domain targets are used).

## 4. Specs & Docs Sync

- [x] 4.1 Sync the delta spec into `openspec/specs/integration-testing-and-examples/spec.md` at archive time (REQ-ITEST-058 + REQ-ITEST-061 updated) and run `openspec validate --all --strict --no-interactive` + `scripts/check_spec_traceability.py`.
- [x] 4.2 Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` for Dataset `v1.5.6`, ClusterXL active-member `orig`, and the new built-in VPN CLI commands; run `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.
- [x] 4.3 Rebuild `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/` via `uv run python docs/scripts/build_notebooklm_docs.py` and verify deterministic re-run (`git diff --exit-code`).

## 5. Quality Rails & Finalization

- [x] 5.1 Run all deterministic quality rails with zero failures: `build_notebooklm_docs.py`, `ruff check`, `ruff format --check`, `markdownlint-cli`, `mypy src`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `check_spec_traceability.py`, `check_external_assumptions.py`, `check_api_contract_doubles.py`, `check_contracts.py`, `check_outbound_boundary.py`, and `./pytest.sh cov` (>= 90% combined, >= 85% pure branch).
- [x] 5.2 Run `/openspec-gate design` before apply (manual 5-axis audit fallback if spend-limited) and remediate confirmed blockers/warnings.
- [x] 5.3 Verify `EA-049` coverage: confirm the offline guards added by this change (Dataset `v1.5.6` active-member `orig` fixtures + built-in VPN CLI responders + `SCN-ITEST-058-5`/`SCN-ITEST-061-4` tests) are recorded against `EA-049`, and run `scripts/check_external_assumptions.py` (EA-049 stays `unverified` – live-lab probe remains deferred per its evidence note).
- [x] 5.4 Run `/openspec-archive-change`, re-verify OpenSpec + traceability + markdownlint + `build_notebooklm_docs.py`, then run `/openspec-gate pr` (manual 5-axis PR audit fallback if spend-limited) and leave the working tree ready uncommitted.
