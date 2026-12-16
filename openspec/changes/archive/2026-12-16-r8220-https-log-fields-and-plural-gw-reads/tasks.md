# Tasks: Align HTTPS Inspection Log Schema to R82.20 & Add Plural `show-simple-gateways` / `show-simple-clusters`

## 1. R82.20 HTTPS Inspection Log Fields & Dataset v1.5.1

- [x] 1.1 Update `src/arodonata/testing/_dataset_logs.py` with R82.20 field names (`client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`) and `type` values (`Connection` for `Inspect` and TLS-failure, `Session` for `Bypass`, `Control` for control).
- [x] 1.2 Update `FREE_TEXT_FIELDS` in `src/arodonata/testing/_replay_log_filter.py` to index the new R82.20 field names.
- [x] 1.3 Bump `DATASET_VERSION = "1.5.1"` in `src/arodonata/testing/_dataset_common.py` and regenerate `tests/fixtures/enterprise_raw_dataset/`.

## 2. Paginated Plural `show-simple-gateways` & `show-simple-clusters`

- [x] 2.1 Implement `show-simple-gateways` and `show-simple-clusters` in `handle_domain_read_command()` in `src/arodonata/testing/_replay_reads.py` with `uid` deduplication, `filter`, `order`, `details-level`, and `mock._paginate_list()`.

## 3. Governance, Docs & Tests

- [x] 3.1 Update `openspec/external-assumptions.yaml` (`EA-044` note/statement with R82.20 `mds6` observation; add `EA-046` and `EA-047` as `schema-verified` across `v1.9`..`v2.2`).
- [x] 3.2 Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` and rebuild `docs-notebooklm/*` + plugin references via `docs/scripts/build_notebooklm_docs.py`.
- [x] 3.3 Update version assertions in `tests/unit/test_wave_m3_show_logs.py`, `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, and `tests/unit/test_wave_m2_pqc_policy_mock.py`, and add `@pytest.mark.spec("SCN-ITEST-063-1")` / `@pytest.mark.spec("SCN-ITEST-063-2")` unit and HTTPS seam tests.
- [x] 3.4 Run all local quality gates (`ruff`, `mypy`, `markdownlint-cli`, `openspec`, `check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py`, `./pytest.sh cov`).

## 4. Open Live-Lab Verification

- [ ] 4.1 Verify `EA-044` against a live R82.20+ Management API `show-logs` lab via an automated `tests/integration/b1/` probe.
