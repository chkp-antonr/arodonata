# Proposal: R82.20 Canonical `blade: "VPN"` SmartLog Schema Alignment (Dataset v1.5.3)

## Why

The built-in `blade: "VPN"` IKE negotiation log fixtures introduced in Dataset `v1.5.2` used synthetic flat fields (`ike_version`, `ike_phase`, `ike_methods`, `message`, and object-name `peer_gateway`) instead of the canonical Check Point R82.20 SmartLog JSON schema observed on live `mds6` (`vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` with `ENC:`/`INTEG:`/`KE:`/`AKE1:` entries, IP-literal `peer_gateway`, nested `peer_gateway_attr: [{"isCHKPObject": "true", "resolved": "<object>"}]`, `cookier`, and `ike_ids`). In addition, `_replay_log_filter.py` only recursed into `(list, tuple)` values and could not match nested `Mapping` structures such as `peer_gateway_attr`.

Aligning the offline fixtures and filter evaluator to the exact R82.20 SmartLog payload shape ensures downstream consumers and PQC VPN analyzers tested against `FileReplayApiMock` and `CheckPointReplayHttpServer` validate against real Check Point field names and structures.

## What Changes

- **Canonical R82.20 `blade: "VPN"` fixtures (`src/arodonata/testing/_dataset_logs.py`)**: Refactor `_build_vpn_ike_logs()` with a compact shared-base helper (keeping `_dataset_logs.py < 600` LOC) and replace synthetic flat fields (`ike_version`, `ike_phase`, `ike_methods`, `message`, object-name `peer_gateway`) with canonical R82.20 fields (`vpn_feature_name`, `scheme`, `description`, `methods: list[str]`, IP-literal `peer_gateway`, `peer_gateway_attr`, `cookier`, `ike_ids`) across all 20 built-in `blade: "VPN"` records (5 per PQC-active domain: `Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`).
- **Nested-`Mapping` filter recursion (`src/arodonata/testing/_replay_log_filter.py`)**: Update `FREE_TEXT_FIELDS` to index the canonical R82.20 fields (`vpn_feature_name`, `scheme`, `description`, `methods`, `cookier`, `ike_ids`, `peer_gateway_attr`) and add `Mapping` recursion in `_match_value()` so field queries and free-text queries match `list[str]` (`methods`) and `list[dict]` (`peer_gateway_attr`) without weakening exact scalar matching on `blade:"VPN"`.
- **Dataset `v1.5.3` regeneration & tests**: Bump `DATASET_VERSION` from `"1.5.2"` to `"1.5.3"` in `_dataset_common.py`, regenerate `tests/fixtures/enterprise_raw_dataset/` preserving all manifest counts (`total_logs=176`, `total_vpn_ike_logs=20`, `total_https_inspection_logs=48`, `total_audit_logs=18`, 9 legacy counts, 10 Wave M2 counts), and update `SCN-ITEST-061-4` and version assertions.
- **Governance & documentation**: Update `REQ-ITEST-059` / `REQ-ITEST-061`, tighten `EA-049` in `openspec/external-assumptions.yaml` (keeping `status: unverified` pending automated live-lab verification), update `docs/troubleshooting/checkpoint-api-quirks.md`, `docs/guides/enterprise-replay-mock-server.md`, and `docs/guides/mock-testing-scenarios.md`, and rebuild `docs-notebooklm/*` + synced plugin references.

## Capabilities

### Modified Capabilities

- `integration-testing-and-examples`: Update `REQ-ITEST-059` (dataset version `"1.5.3"`) and `REQ-ITEST-061` (`SCN-ITEST-061-1`, `SCN-ITEST-061-2`, `SCN-ITEST-061-4`) to specify Dataset `v1.5.3`, canonical R82.20 `blade: "VPN"` SmartLog fields, and `list[str]` / nested-`Mapping` filter matching.

## Impact

- **Touched modules**: `src/arodonata/testing/_dataset_logs.py`, `src/arodonata/testing/_replay_log_filter.py`, `src/arodonata/testing/_dataset_common.py`, `tests/fixtures/enterprise_raw_dataset/`, `tests/unit/test_wave_m3_show_logs.py`, `tests/unit/test_wave6_testing_decomposition.py`, `tests/unit/test_dataset_global_refs.py`, `tests/unit/test_wave_m2_pqc_policy_mock.py`, `openspec/`, `docs/`, `docs-notebooklm/`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **Non-goals**: Zero changes to `src/arodonata/testing/_replay_logs.py` (`641/650` LOC), zero changes to production SDK code (`core/`, `adapters/`, `client.py`), zero changes to manifest counts or existing SPIs/correlation keys, no package version bump (`2.10.1`), and no `CHANGELOG.md` edit.
