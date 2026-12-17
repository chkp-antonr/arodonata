# Design: R82.10/R82.20 VPN Quirks, `blade: "VPN"` IKE Log Fixtures & VPN Community Alignment

## Architecture & Module Boundaries

All changes remain strictly inside `src/arodonata/testing/`, `docs/`, `openspec/`, `docs-notebooklm/`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`, and `tests/`. No production SDK code (`src/arodonata/core/`, `src/arodonata/adapters/`, `src/arodonata/client.py`) and no `_replay_logs.py` lines are modified. Every module in `src/arodonata/testing/` stays strictly within `MAX_MODULE_LOC = 650` and preserves the Option 3 AST extraction boundary (`check_outbound_boundary.py`) and forward/reverse cold-import cleanliness.

### 1. Troubleshooting Documentation (`checkpoint-ops-quirks.md`, `checkpoint-api-quirks.md`)

- **`docs/troubleshooting/checkpoint-ops-quirks.md`**: Add Section 5 (`VPN CLI, Kernel Tables & SmartLog IKE Quirks (R82.10 / R82.20)`) documenting:
  - `vpn tu tlist` / interactive `vpn tu` omit Phase 1 DH and ML-KEM/Kyber; SmartLog `show-logs` with `blade:"VPN"` (not `blade:"IPsec VPN"`, which returns `0`) is canonical (`AKE1: ML-KEM 1024.`, identical for `use_mlkem_over_kyber=0/1`; correlate `Initial`/`Intermediate`/`Auth` by `(orig, cookiei)` and SPIs via `srckeyid`/`dstkeyid`) (`EA-049`).
  - `vpn shell` is removed on R82+; interactive `vpn tu` loops forever on EOF unless terminated with a blank `<Enter>` line.
  - `vpn tu tlist` retains stale `Disconnected` / `No outbound SPI` boxes for `~60s` (mislabeled `IKEv1` on R82.20).
  - ClusterXL Standby omits `In Stat`/`Out Stat` lines on synced `Connected` boxes.
  - `cpstat vpn` flavors are case-sensitive (`-f IKE`; `-f ipsec` is the only flavor exposing `IPsec Remote Access Licenses:`; `-f remote_access` fails with `RC=1`).
  - `fw tab -t ike2sas` fails silently with `RC=0` (real tables: `ikev2_sas`, `IKE_SA_table`, `userc_users`); `fw ctl get int ike_support_ike_fragmentation` fails with `RC=137`.
- **`docs/troubleshooting/checkpoint-api-quirks.md`**: Add Section 5 (`VPN Communities, IKE SmartLog & HTTPS Inspection R82.20 Quirks`) citing `EA-048`, `EA-049`, and `EA-044`.

### 2. Additive `blade: "VPN"` IKE Log Fixtures & Filter Indexing (`_dataset_logs.py`, `_replay_log_filter.py`)

- In `src/arodonata/testing/_dataset_logs.py` (474 -> ~590 LOC, under 650):
  - Add `_build_vpn_ike_logs(domain, gws, octet, dom_idx)` emitting 5 deterministic `blade: "VPN"` records per PQC-active domain (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ` -> 20 total):
    - Hybrid PQC tunnel (3 records sharing `(orig=gws[0], cookiei)`): `Initial` (`relative_age_seconds: 120`), `Intermediate` (`115`, carrying `AKE1: ML-KEM 1024.` in both `ike_methods` and `message`), and `Auth` (`110`, carrying `srckeyid`, `dstkeyid`, `community: f"VPN_Meshed_{domain}_PQC"`, `peer_gateway: f"Peer_{domain}_External_GW_01"`).
    - Classical IKEv2 tunnel (2 records sharing `(orig=gws[1 % len(gws)], cookiei)`, no `Intermediate`): `Initial` (`240`, DH Group 19 / ECP) and `Auth` (`235`, carrying `srckeyid`, `dstkeyid`, `community: f"VPN_Star_{domain}_Hub"`, `peer_gateway: f"Peer_{domain}_External_GW_01"`).
  - Preserve `relative_age_seconds` (no wall-clock `time` on disk), policy-enforcing `orig` (never `dc-pod-vsw207`), `rule_uid: f"uid-arule-{slug}-0001"`, `rule_name: f"{domain}_Rule_001"`, and existing `blade: "VPN-1 & FireWall-1"` Encrypt/Decrypt records.
  - Return additive `"total_vpn_ike_logs": 20` alongside `"total_logs": 176`, `"total_https_inspection_logs": 48`, `"total_audit_logs": 18`.
- In `src/arodonata/testing/_replay_log_filter.py` (341 -> 349 LOC):
  - Add `cookiei`, `srckeyid`, `dstkeyid`, `ike_version`, `ike_phase`, `ike_methods`, `community`, `peer_gateway` to `FREE_TEXT_FIELDS`.

### 3. R82.20 VPN Community Fixture Alignment (`_dataset_pqc_policy.py`, `_replay_pqc_reads.py`, `_dataset_common.py`)

- In `src/arodonata/testing/_dataset_pqc_policy.py` (363 -> ~378 LOC):
  - Update `ra_comm` (`vpn-community-remote-access`) to replace flat top-level `"encryption-method"` and `"encryption-suite"` (dropped; absent from `VpnRAEncryptionRequestEdit`) with nested `"encryption"`: `{"encryption-method": "ikev2 only", "ike-phase-1": {"encryption-algorithm": "aes-256", "data-integrity": "sha256", "diffie-hellman-group": "group-14", "use-multiple-key-exchanges": False}, "ike-phase-2": {"encryption-algorithm": "aes-256", "data-integrity": "sha256", "ike-p2-use-pfs": True, "ike-p2-pfs-dh-grp": "group-14", "use-multiple-key-exchanges": False}}` (no `multiple-key-exchanges` ref).
  - Update `star_comm` (`vpn-community-star`) to always populate `"multiple-key-exchanges": mke_1024_ref` while keeping `"use-multiple-key-exchanges": (dom_idx % 2 == 1)` so even domains (`Perimeter`, `Partner_DMZ`) reproduce the live R82.20 stale-reference quirk.
- In `src/arodonata/testing/_replay_pqc_reads.py` (222 -> ~235 LOC):
  - Extend `matches_pqc_filter()` to also inspect `item["encryption"]["encryption-method"]` when `"encryption"` is a `Mapping`.
  - Extend `iter_vpn_community_refs()` to inspect `ike-phase-1`/`ike-phase-2` under both top-level `comm` and nested `comm["encryption"]`, gating `multiple-key-exchanges` reference extraction on `phase.get("use-multiple-key-exchanges") is True` so stale `multiple-key-exchanges` fields on `Perimeter`/`Partner_DMZ` do not alter `where-used`, `show-unused-objects`, or delete-blocking semantics.
- In `src/arodonata/testing/_dataset_common.py`: bump `DATASET_VERSION = "1.5.2"` and regenerate `tests/fixtures/enterprise_raw_dataset/`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-044 | `show-logs` synchronous `ShowLogsReply` pagination, R82.20 HTTPS Inspection dual-leg fields, and metadata-empty `type: "Session"` summary records alongside TLS-bearing `type: "Connection"` records for `Inspect` flows | unverified | Manual R82.20 `mds6` observation; updated in `openspec/external-assumptions.yaml` (task 3.1) |
| EA-048 | `set-vpn-community-remote-access` nests `encryption-method`, `ike-phase-1`, and `ike-phase-2` under `"encryption"` (`VpnRAEncryptionRequestEdit`) on API `v2.2` | schema-verified | `openspec/external-assumptions.yaml` (`ApiReferenceEngine` `v2.2`) |
| EA-049 | R82.10/R82.20 `blade:"VPN"` SmartLog IKE correlation (`AKE1: ML-KEM 1024.`, `cookiei`, `srckeyid`/`dstkeyid`, `blade:"IPsec VPN"` returning `0`) and `vpn-community-star` populating `multiple-key-exchanges` when `use-multiple-key-exchanges: false` | unverified | Manual R82.20 `mds6` `Lab_PQC_S2S` observation; open live-lab verification task 4.1 in `tasks.md` |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `blade:"IPsec VPN"` returns `0` records rather than silently aliasing `"VPN"`; `_replay_log_filter.py` stays pure stdlib with bounded token/depth limits; nested `"encryption"` extraction in `_replay_pqc_reads.py` validates `isinstance(..., Mapping)` safely. |
| Trust / Secret / Auth Boundary | Zero credentials, `sid`, or external network calls are introduced; all IKE `cookiei`, `srckeyid`, and `dstkeyid` values are synthetic deterministic hex strings in offline test fixtures. |
| Concurrency / Cleanup / Idempotency | `generate_enterprise_raw_dataset()` remains pure, deterministic, and byte-for-byte idempotent; `relative_age_seconds` preserves zero wall-clock timestamps on disk. |
| Real Seam Verification | Verified end-to-end through `CheckPointReplayHttpServer` HTTPS seam (`login` + `show-logs` for `blade:"VPN"`, `blade:"IPsec VPN"`, and `"ML-KEM 1024"`, plus `show-vpn-community-remote-access` and `show-vpn-community-star`) under `enforce_api_contract=True`. |
| ADR Trigger | Not required (covered by `ADR-017`). |
