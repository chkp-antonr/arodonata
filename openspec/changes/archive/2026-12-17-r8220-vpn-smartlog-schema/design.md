# Design: R82.20 Canonical `blade: "VPN"` SmartLog Schema Alignment (Dataset v1.5.3)

## Context

Dataset `v1.5.2` added 20 `blade: "VPN"` IKE negotiation log fixtures (5 per PQC-active domain: `Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) using synthetic flat fields (`ike_version`, `ike_phase`, `ike_methods`, `message`, and object-name `peer_gateway`). Live R82.20 `mds6` SmartLog verification showed that Check Point emits `vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` (`ENC:`/`INTEG:`/`KE:`/`AKE1:`), IP-literal `peer_gateway`, `peer_gateway_attr: [{"isCHKPObject": "true", "resolved": "<object>"}]`, `cookier` (absent on Initial, present on Intermediate/Auth), and `ike_ids` (on Auth).

## Goals / Non-Goals

**Goals:**

- Replace synthetic flat fields on all 20 built-in `blade: "VPN"` records in `src/arodonata/testing/_dataset_logs.py` with the exact canonical R82.20 SmartLog JSON schema while factoring a compact inner helper so `_dataset_logs.py` stays comfortably below `600` LOC (`MAX_MODULE_LOC = 650`).
- Add `Mapping` recursion in `_match_value()` and update `FREE_TEXT_FIELDS` in `src/arodonata/testing/_replay_log_filter.py` so `methods` (`list[str]`) and `peer_gateway_attr` (`list[dict[str, str]]`) match both explicit field queries and free-text queries.
- Bump `DATASET_VERSION` to `"1.5.3"`, regenerate `tests/fixtures/enterprise_raw_dataset/` with identical manifest counts and correlation keys/SPIs, and update tests, `EA-049`, docs, and synced bundles.

**Non-Goals:**

- Modifying `src/arodonata/testing/_replay_logs.py` (`641/650` LOC) or any production SDK modules under `src/arodonata/core/`, `src/arodonata/adapters/`, or `src/arodonata/client.py`.
- Weakening exact case-insensitive scalar matching in `_replay_log_filter.py` (`blade:"VPN"` must never match `"VPN-1 & FireWall-1"`, and `blade:"IPsec VPN"` must return `0`).
- Changing any manifest counts, SPIs, correlation keys, package version (`2.10.1`), or `CHANGELOG.md`.

## Decisions

1. **Compact shared-base helper in `_build_vpn_ike_logs()`**: Define an inner `_entry(...)` closure inside `_build_vpn_ike_logs()` that populates the common R82.20 envelope (`blade: "VPN"`, `type: "Log"`, `action: "Key Install"`, `service: "500"`, `proto: "17"`, `rule_uid`, `rule_name`, `vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `dst: peer_ip`, `peer_gateway: peer_ip`, `peer_gateway_attr: [{"isCHKPObject": "true", "resolved": peer_gw}]`) and selectively attaches `cookier`, `srckeyid`, `dstkeyid`, and `ike_ids` only for the phases where R82.20 emits them. This eliminates repetition and reduces `_dataset_logs.py` from `617` LOC to `~560` LOC.
2. **Nested `Mapping` recursion in `_match_value()`**: Add `if isinstance(candidate, Mapping): return any(_match_value(pattern, val, free_text=free_text) for val in candidate.values())` immediately after the `(list, tuple)` branch in `_replay_log_filter.py`. Scalar exact-match and wildcard semantics remain untouched; `FREE_TEXT_FIELDS` replaces `ike_version`, `ike_phase`, `ike_methods` with `vpn_feature_name`, `scheme`, `description`, `methods`, `cookier`, `ike_ids`, `peer_gateway_attr`.

## External Assumptions

| ID | Status | Summary & Verification Plan |
| --- | --- | --- |
| `EA-049` | `unverified` | Live R82.20 `mds6` SmartLog `blade: "VPN"` IKE negotiation schema (`vpn_feature_name: "IKE"`, `action: "Key Install"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]`, IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier`, `srckeyid`/`dstkeyid`, `ike_ids`) and `blade:"IPsec VPN"` returning `0` records. Remains `unverified` pending automated `tests/integration/b1/` live-lab probe (Task 3.2). |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | `_replay_log_filter.py` preserves strict syntax bounds (`MAX_FILTER_LENGTH=4096`, `MAX_FILTER_TOKENS=256`, `MAX_FILTER_DEPTH=16`) and exact scalar matching (`free_text=False`); `Mapping` recursion only traverses bounded JSON dicts and returns `False` on empty/missing values. |
| Trust / Secret / Auth Boundary | Offline testing fixtures and pure stdlib filter evaluator only; zero credentials, SIDs, network calls, or production auth/transport changes. |
| Concurrency / Cleanup / Idempotency | Dataset generation is 100% deterministic from `DEFAULT_SEED` with zero wall-clock timestamps on disk; `snapshot_state()` / `restore_state()` / `reset()` isolation is unchanged. |
| Real Seam Verification | Verified end-to-end through `FileReplayApiMock(enforce_api_contract=True)` and `CheckPointReplayHttpServer` HTTPS `/web_api/show-logs` seam (`SCN-ITEST-061-4`). |
| ADR Trigger | `Not required` – governed by `ADR-017` (offline enterprise replay mock & dataset architecture). |
