# Tasks

## 1. Dataset Generator (additive only)

- [x] 1.1 Add `_find_domain_gateway(ctx, dom, uid)` and `_find_domain_mke(ctx, dom, uid)` fail-closed helpers (raise `KeyError` on missing UID) to `src/arodonata/testing/_dataset_pqc_policy.py`.
- [x] 1.2 Add the 7 additive VPN communities (4 `VPN_Meshed_<dom>_PQC_Ready`, `VPN_Star_Perimeter_QSKE_Off`, `VPN_Star_Branch_Kyber_Draft`, `VPN_Meshed_DC_Pod_Unused_Legacy`) with member/MKE refs via `_summary_ref(...)`, keeping the module <= 600 LOC, stdlib-only, and deterministic under `DEFAULT_SEED`.
- [x] 1.3 Bump `DATASET_VERSION` `"1.5.4"` -> `"1.5.5"` in `src/arodonata/testing/_dataset_common.py` and verify the new fixtures rely only on already-registered external assumptions `EA-041` (meshed community fields), `EA-042` (star community fields), `EA-048` (MKE object fields), and `EA-049` (stale `multiple-key-exchanges` gating) – no new `EA-*` entries are introduced.

## 2. Fixture Regeneration & Verification

- [x] 2.1 Regenerate `tests/fixtures/enterprise_raw_dataset/` and verify only `manifest.json` and `domains/{Branch,Perimeter,DC_Pod,Partner_DMZ}/show-vpn-communities-{meshed,star}.json` change.
- [x] 2.2 Verify manifest totals `total_vpn_communities_meshed=9`, `total_vpn_communities_star=6`, `total_vpn_communities_remote_access=4`; all 9 legacy counts (`10, 9, 346, 317, 2951, 210, 1050, 120, 327`), all other Wave M2 counts, and all 4 Wave M3 log counts (`176, 48, 18, 20`) unchanged; confirm 12 original communities byte-for-byte identical.

## 3. OpenSpec, Tests & Docs Sync

- [x] 3.1 Update `openspec/specs/integration-testing-and-examples/spec.md`: `REQ-ITEST-059` scenario `SCN-ITEST-059-6`, version refs `"1.5.4"` -> `"1.5.5"` in `REQ-ITEST-059/061/064`, `SCN-ITEST-059-5` where-used AND-clause.
- [x] 3.2 Update `tests/unit/test_wave_m2_pqc_policy_mock.py`: `SCN-ITEST-059-5` where-used assertion (`uid-vpn-star-<dom>-hub` not in used_uids AND `uid-vpn-meshed-<dom>-pqc-ready` in used_uids for `Perimeter`/`Partner_DMZ`) and new `@pytest.mark.spec("SCN-ITEST-059-6")` test (manifest totals, singular lookups x7, exact fixture shapes, 12 originals unmodified, where-used active vs stale MKE + empty-gateways safety).
- [x] 3.3 Update pinned `DATASET_VERSION` assertions (`"1.5.4"` -> `"1.5.5"`) in `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, `tests/unit/test_wave_m2_pqc_policy_mock.py`, `tests/unit/test_wave_m3_show_logs.py`.
- [x] 3.4 Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` (v1.5.5 + 19 VPN communities covering the PQC classification spectrum); rebuild `docs-notebooklm/*` and plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`.

## 4. Quality Rails & Archive

- [x] 4.1 Run `ruff check`, `ruff format --check`, `markdownlint-cli --fix`, `mypy src`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py` until green.
- [x] 4.2 Run `./pytest.sh cov` (>= 90% combined / >= 85% pure branch) and verify `build_notebooklm_docs.py` re-run produces zero diff.
- [x] 4.3 Archive the change via `/openspec-archive-change`, re-run post-archive validation rails, and run the PR gate audit (manual 5-axis diff audit fallback if `/openspec-gate` is unavailable).
