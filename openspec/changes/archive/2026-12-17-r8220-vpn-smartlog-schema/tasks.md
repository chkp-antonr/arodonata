# Tasks: R82.20 Canonical `blade: "VPN"` SmartLog Schema Alignment

## 1. Implementation

- [x] 1.1 Refactor `_build_vpn_ike_logs()` in `src/arodonata/testing/_dataset_logs.py` with a compact shared-base helper (keeping module `< 600` LOC) to emit canonical R82.20 `blade: "VPN"` SmartLog fields (`vpn_feature_name`, `scheme`, `description`, `methods: list[str]`, IP-literal `peer_gateway`, `peer_gateway_attr`, `cookier`, `ike_ids`) and remove synthetic flat fields (`ike_version`, `ike_phase`, `ike_methods`, `message`).
- [x] 1.2 Update `FREE_TEXT_FIELDS` and add `Mapping` recursion in `_match_value()` in `src/arodonata/testing/_replay_log_filter.py` without weakening exact scalar field matching.
- [x] 1.3 Bump `DATASET_VERSION = "1.5.3"` in `src/arodonata/testing/_dataset_common.py` and regenerate `tests/fixtures/enterprise_raw_dataset/` preserving all manifest counts (`total_logs=176`, `total_vpn_ike_logs=20`, `total_https_inspection_logs=48`, `total_audit_logs=18`, 9 legacy counts, 10 Wave M2 counts).

## 2. Tests, Governance & Documentation

- [x] 2.1 Update `DATASET_VERSION` assertions (`"1.5.2"` -> `"1.5.3"`) in `tests/unit/test_wave_m3_show_logs.py`, `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, and `tests/unit/test_wave_m2_pqc_policy_mock.py`, and expand `SCN-ITEST-061-4` assertions in `tests/unit/test_wave_m3_show_logs.py` to cover all canonical R82.20 fields, absence of legacy synthetic keys, and `methods`/`peer_gateway_attr`/`peer_gateway` filter queries.
- [x] 2.2 Tighten `EA-049` in `openspec/external-assumptions.yaml` (keeping `status: unverified`), update `docs/troubleshooting/checkpoint-api-quirks.md`, `docs/guides/enterprise-replay-mock-server.md`, and `docs/guides/mock-testing-scenarios.md`, and rebuild `docs-notebooklm/*` + synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`.

## 3. Verification

- [x] 3.1 Run all local quality rails (`ruff`, `markdownlint-cli`, `mypy`, `openspec validate --all --strict --no-interactive`, `check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py`, `./pytest.sh cov`) and confirm 100% pass.
- [ ] 3.2 Live-lab verification (`EA-049`): add an automated `tests/integration/b1/` live-lab probe against R82.20 `mds6` confirming `blade: "VPN"` canonical fields (`vpn_feature_name`, `scheme`, `description`, `methods`, `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier`, `srckeyid`/`dstkeyid`, `ike_ids`) and `vpn-community-star` stale `multiple-key-exchanges` behavior, then promote `EA-049` to `live-verified`.
