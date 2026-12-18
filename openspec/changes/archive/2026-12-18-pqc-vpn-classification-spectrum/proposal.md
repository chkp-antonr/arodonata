# Proposal

## Why

The built-in `enterprise_raw_dataset` (v1.5.4) exposes only 12 blocked VPN communities (4 meshed PQC, 4 star hub, 4 remote access), so downstream consumers cannot rehearse the full PQC VPN classification spectrum offline: quantum-safe ready meshed communities without external peers, QSKE explicitly disabled on PQC-ready members, R82 Kyber-draft members without any MKE, and unused-legacy communities that retain 3DES/SHA1/DH-group-2 plus IKEv1 hygiene blockers.

## What Changes

- Add exactly 7 deterministic, strictly additive VPN communities to `src/arodonata/testing/_dataset_pqc_policy.py` (`populate_pqc_and_https_policy()`): 4 `VPN_Meshed_<dom>_PQC_Ready` meshed communities (quantum-safe ready, active `uid-mke-<dom>-pqc1024` refs, zero interoperable peers), 1 `VPN_Star_Perimeter_QSKE_Off` (PQC-ready members, `use-multiple-key-exchanges: false`), 1 `VPN_Star_Branch_Kyber_Draft` (R82 Kyber-768 draft posture, no MKE keys), and 1 `VPN_Meshed_DC_Pod_Unused_Legacy` (explicit empty `gateways: []`, 3DES/SHA1/group-2, `"prefer ikev2 but support ikev1"`).
- Add clean fail-closed helpers `_find_domain_gateway(ctx, dom, uid)` and `_find_domain_mke(ctx, dom, uid)` (raise `KeyError` on missing UID) plus member and MKE summary refs built via the existing `_summary_ref(...)` shape.
- Update manifest totals: `total_vpn_communities_meshed` 4 -> 9, `total_vpn_communities_star` 4 -> 6, `total_vpn_communities_remote_access` unchanged at 4; bump `DATASET_VERSION` `"1.5.4"` -> `"1.5.5"` and regenerate `tests/fixtures/enterprise_raw_dataset/` (only `manifest.json` and the 4 PQC-active domains' `show-vpn-communities-{meshed,star}.json` change; all 9 legacy counts, all other Wave M2 counts, and all 4 Wave M3 log counts stay byte-for-byte identical).
- Extend `REQ-ITEST-059` with scenario `SCN-ITEST-059-6` (additive spectrum fixtures, singular lookups, empty-gateways unused-legacy hygiene case, where-used active vs stale MKE behavior, manifest totals) and refresh `v1.5.4` -> `v1.5.5` references in `REQ-ITEST-059`, `REQ-ITEST-061`, and `REQ-ITEST-064`; update the `SCN-ITEST-059-5` where-used assertion for `uid-mke-<dom>-pqc1024` on `Perimeter`/`Partner_DMZ` (now actively referenced by the new meshed PQC_Ready community while still unreferenced by `VPN_Star_<dom>_Hub`).
- Add a `@pytest.mark.spec("SCN-ITEST-059-6")` test verifying manifest totals, singular lookups for all 7 communities, exact fixture shapes, immutability of the 12 original communities, and where-used behavior; update pinned `DATASET_VERSION` assertions in 4 unit test modules; refresh `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` (v1.5.5 + 19 VPN communities covering the PQC classification spectrum), then rebuild `docs-notebooklm/*` and plugin references.
- The optional 8th dangling-reference community is intentionally skipped to keep base dataset referential integrity 100% clean.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `integration-testing-and-examples`: `REQ-ITEST-059` gains scenario `SCN-ITEST-059-6` covering the 7 additive VPN communities and dataset v1.5.5 totals; `REQ-ITEST-059`, `REQ-ITEST-061`, and `REQ-ITEST-064` dataset version references move from `"1.5.4"` to `"1.5.5"`.

## Impact

- **Code**: `src/arodonata/testing/_dataset_pqc_policy.py` (additive only, stays <= 600 LOC, stdlib-only, deterministic under `DEFAULT_SEED`), `src/arodonata/testing/_dataset_common.py` (single `DATASET_VERSION` constant bump).
- **Fixtures**: regenerated `tests/fixtures/enterprise_raw_dataset/` (manifest + 4 domains x meshed/star VPN fixtures); zero production SDK changes (`adapters/`, `core/`, `rulebase/`, `client/`, `mcp/`, `reports/`), no `_replay_pqc_reads.py` or `_dataset_logs.py` changes.
- **Tests**: `tests/unit/test_wave_m2_pqc_policy_mock.py` (new `SCN-ITEST-059-6` test + `SCN-ITEST-059-5` where-used update), `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, `tests/unit/test_wave_m3_show_logs.py` (version pins).
- **Docs**: `docs/guides/enterprise-replay-mock-server.md`, `docs/guides/mock-testing-scenarios.md`, rebuilt `docs-notebooklm/*`, synced `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **External assumptions**: `EA-041`, `EA-042`, `EA-048`, `EA-049` already cover the standard Check Point VPN community fields used here; no new `EA-*` entries and no ADR (see `design.md`).
- **Release hygiene**: no `pyproject.toml` version bump, no `CHANGELOG.md` edit, no tags, no PyPI publish (editable-first; release PR bundles v1.5.4 + v1.5.5).
