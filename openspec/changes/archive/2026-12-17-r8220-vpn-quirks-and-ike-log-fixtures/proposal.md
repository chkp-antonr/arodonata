# Proposal: R82.10/R82.20 VPN Quirks, `blade: "VPN"` IKE Log Fixtures & VPN Community Alignment

## Why

Live Check Point R82.10 / R82.20 lab observations (`mds6` `Lab_PQC_S2S`) revealed critical operational, SmartLog, and Management API quirks that downstream PQC/VPN automation scripts and offline replay tests need to model accurately:

1. Neither `vpn tu tlist` nor interactive `vpn tu` prints Phase 1 DH or ML-KEM/Kyber parameters; SmartLog `show-logs` with `blade:"VPN"` (not `blade:"IPsec VPN"`, which returns `0` records) is the canonical source (`AKE1: ML-KEM 1024.`, correlated across `Initial`/`Intermediate`/`Auth` by `(orig, cookiei)` and SPIs via `srckeyid`/`dstkeyid`).
2. Gaia R82+ VPN CLI commands have non-obvious operational traps (`vpn shell` removed, interactive `vpn tu` EOF loop, stale `Disconnected` / `No outbound SPI` boxes for `~60s`, ClusterXL Standby omitting `In Stat`/`Out Stat`, case-sensitive `cpstat vpn` flavors, `fw tab -t ike2sas` silent `RC=0`, `fw ctl get int ike_support_ike_fragmentation` `RC=137`).
3. In Management API `v2.2` / R82.20, `vpn-community-remote-access` nests `encryption-method`, `ike-phase-1`, and `ike-phase-2` under `"encryption"` (`VpnRAEncryptionRequestEdit`) rather than flat top-level keys, `vpn-community-star` populates `multiple-key-exchanges` even when `use-multiple-key-exchanges: false`, and HTTPS Inspection emits metadata-empty `type: "Session"` summary records alongside TLS-bearing `type: "Connection"` records for `Inspect` flows.

## What Changes

- Document verified R82.10 / R82.20 VPN CLI, kernel-table, and SmartLog quirks in `docs/troubleshooting/checkpoint-ops-quirks.md`, and R82.20 VPN Community / IKE SmartLog / HTTPS Inspection API quirks in `docs/troubleshooting/checkpoint-api-quirks.md`.
- Add deterministic additive `blade: "VPN"` IKE negotiation SmartLog fixtures (5 records per PQC-active domain = 20 total; hybrid PQC 3-record `Initial`/`Intermediate`/`Auth` + classical IKEv2 2-record `Initial`/`Auth`) in `src/arodonata/testing/_dataset_logs.py` and index VPN IKE fields in `src/arodonata/testing/_replay_log_filter.py`.
- Align `vpn-community-remote-access` (nested `"encryption"`) and `vpn-community-star` (populated `multiple-key-exchanges` when `use-multiple-key-exchanges: false`) fixtures in `src/arodonata/testing/_dataset_pqc_policy.py` and update `_replay_pqc_reads.py` so `filter` and `where-used` resolve nested `"encryption"` cleanly.
- Bump `DATASET_VERSION` to `"1.5.2"` (`total_logs=176`, `total_vpn_ike_logs=20`, preserving all 9 legacy counts, 10 Wave M2 counts, `total_https_inspection_logs=48`, and `total_audit_logs=18`) and regenerate `tests/fixtures/enterprise_raw_dataset/`.
- Register `EA-048` (`schema-verified`), `EA-049` (`unverified`, with open live-lab verification task), and update `EA-044` in `openspec/external-assumptions.yaml`; update `REQ-ITEST-059` and `REQ-ITEST-061`, mock guides, NotebookLM/plugin reference bundles, and unit + HTTPS seam tests.

## Non-Goals

- Do NOT modify `src/arodonata/testing/_replay_logs.py`.
- Do NOT modify any production SDK code under `src/arodonata/core/`, `src/arodonata/adapters/`, or `src/arodonata/client.py`.
- Do NOT alter any of the 9 legacy dataset counts, 10 Wave M2 counts, `total_https_inspection_logs` (`48`), or `total_audit_logs` (`18`).
- Do NOT add metadata-empty `Session` summary rows to HTTPS Inspection fixtures (documented in `checkpoint-api-quirks.md` and `EA-044` only).
- Do NOT bump package version or modify `CHANGELOG.md`.
