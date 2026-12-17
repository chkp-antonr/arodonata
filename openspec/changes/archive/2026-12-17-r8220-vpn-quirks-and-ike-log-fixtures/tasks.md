# Tasks: R82.10/R82.20 VPN Quirks, `blade: "VPN"` IKE Log Fixtures & VPN Community Alignment

## 1. Troubleshooting Documentation

- [x] 1.1 Add verified R82.10 / R82.20 VPN CLI, kernel-table, and SmartLog IKE quirks to `docs/troubleshooting/checkpoint-ops-quirks.md`.
- [x] 1.2 Add verified R82.20 VPN Community (`EA-048`, `EA-049`), IKE SmartLog (`EA-049`), and HTTPS Inspection `Session` summary (`EA-044`) quirks to `docs/troubleshooting/checkpoint-api-quirks.md`.

## 2. Dataset v1.5.2 & Replay Fixture Alignment

- [x] 2.1 Add `_build_vpn_ike_logs()` and additive `total_vpn_ike_logs` (`20`) to `src/arodonata/testing/_dataset_logs.py` (keeping module `<= 650` LOC and preserving `blade: "VPN-1 & FireWall-1"` records).
- [x] 2.2 Add VPN IKE SmartLog fields (`cookiei`, `srckeyid`, `dstkeyid`, `ike_version`, `ike_phase`, `ike_methods`, `community`, `peer_gateway`) to `FREE_TEXT_FIELDS` in `src/arodonata/testing/_replay_log_filter.py`.
- [x] 2.3 Align `ra_comm` (nested `"encryption"`) and `star_comm` (populated `multiple-key-exchanges` when `use-multiple-key-exchanges: false`) in `src/arodonata/testing/_dataset_pqc_policy.py` and update `matches_pqc_filter()` / `iter_vpn_community_refs()` in `src/arodonata/testing/_replay_pqc_reads.py`.
- [x] 2.4 Bump `DATASET_VERSION = "1.5.2"` in `src/arodonata/testing/_dataset_common.py` and regenerate `tests/fixtures/enterprise_raw_dataset/`.

## 3. Governance, Docs & Tests

- [x] 3.1 Update `openspec/external-assumptions.yaml` (`EA-044` note for metadata-empty HTTPS `Session` summary records; register `EA-048` as `schema-verified` and `EA-049` as `unverified`).
- [x] 3.2 Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` for Dataset `v1.5.2` and `blade:"VPN"` IKE fixtures, and rebuild `docs-notebooklm/*` + plugin references via `docs/scripts/build_notebooklm_docs.py`.
- [x] 3.3 Update version and log-count assertions in `tests/unit/test_wave_m3_show_logs.py`, `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, and `tests/unit/test_wave_m2_pqc_policy_mock.py`, and add `@pytest.mark.spec("SCN-ITEST-061-4")` and `@pytest.mark.spec("SCN-ITEST-059-5")` unit + HTTPS seam tests.
- [x] 3.4 Run all local quality rails (`build_notebooklm_docs.py`, `ruff`, `markdownlint-cli`, `mypy`, `openspec validate`, `check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py`, `./pytest.sh cov`).

## 4. Open Live-Lab Verification

- [ ] 4.1 Verify `EA-049` against a live R82.20+ Management API lab via an automated `tests/integration/b1/` probe (confirming `blade:"VPN"` IKE SmartLog correlation, `blade:"IPsec VPN"` returning `0`, and `vpn-community-star` populating `multiple-key-exchanges` when `use-multiple-key-exchanges: false`).
