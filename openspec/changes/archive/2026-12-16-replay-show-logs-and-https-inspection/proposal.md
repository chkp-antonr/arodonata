# Proposal

## Why

Wave M1 (`#170`) and Wave M2 (`#171`) delivered the standalone `arodonata-mock` CLI, `TransportProfile`, declarative dataset overlays (including the `logs/` seam), composable hooks, unified SSH/CPRID fixtures, and PQC/HTTPS/VPN/PKI policy APIs, but left the final wave of Advanced Mocks v2 – stateful `show-logs` emulation and realistic log fixtures – unimplemented. Downstream suites and operational inspection workflows cannot yet run offline `show-logs` cursor pagination, SmartConsole filter queries, `top` aggregations, or HTTPS Inspection PQC dual-leg posture audits against `FileReplayApiMock` or `CheckPointReplayHttpServer`.

## What Changes

- **Stateful `show-logs` emulator & safe filter parser (`_replay_log_filter.py`, `_replay_logs.py`):**
  - Add pure-Python leaf module `src/arodonata/testing/_replay_log_filter.py` implementing a fail-closed recursive-descent tokenizer, AST parser, and linear-time wildcard evaluator for SmartConsole filter expressions (`()`, `NOT`, explicit/implicit `AND`, `OR`, `field:value`, `field:"quoted value"`, `*` wildcards, and free-text terms) with strict token (`256`), nesting depth (`16`), and length (`4096`) bounds.
  - Add `src/arodonata/testing/_replay_logs.py` implementing synchronous Check Point Management API `show-logs` (`new-query` + `query-id` two-phase cursor pagination with LRU cap of `256` cursors, strict `NewQueryRequest` & `TopRequest` validation across `v1.9`..`v2.2`, `time-frame` rolling-window and `custom` ISO-8601 filtering, `type` version gating, `log-servers`, `top` aggregation, `returned-fields` projection, `sort`/`group` validation, domain/`System Data`/`standalone_sms` scoping, and reverse-chronological ordering).
- **Deterministic dataset `v1.5.0` built-in log fixtures (`_dataset_logs.py`):**
  - Bump `DATASET_VERSION` from `"1.4.0"` to `"1.5.0"` and add `src/arodonata/testing/_dataset_logs.py` generating ~156 deterministic log entries across all 9 user domains under `logs/<domain>.json` using `relative_age_seconds` offsets (zero wall-clock timestamps on disk).
  - Cover all 4 HTTPS Inspection PQC dual-leg postures (`both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, `both_legs_classical`), `Bypass`, TLS validation failures, and `type: "Control"` records in the 4 PQC-active domains (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`), plus Firewall, VPN, IPS, Application Control, and Audit logs across all 9 user domains cross-referenced to real policy-enforcing gateways and dataset rules.
  - Add additive `manifest["counts"]` (`total_logs`, `total_https_inspection_logs`, `total_audit_logs`) while preserving all 9 legacy counts and all 10 Wave M2 counts unchanged.
- **Layered `logs/` overlays, runtime seeding, and snapshot/reset isolation (`replay_mock.py`, `_replay_state.py`, `_replay_dispatch.py`, `_testing_control.py`, `_emulator_models.py`):**
  - Wire Wave M1's `mock.logs_dirs` seam to load base + overlay `logs/<domain>.json` and optional `logs/all.json` (append/upsert by `id` and `{"logs": [...], "__replace__": true}`, rejecting unsafe paths without mutating disk).
  - Expose `FileReplayApiMock.seed_logs(domain, entries, *, replace=False)` and `set_log_reference_time(reference_time)` with immutable class default `_log_state = None` for legacy subclass compatibility.
  - Extend authenticated `POST /__testing__/seed` (`enable_test_control=True` + `test_control_token`) to accept `logs` and `reference_time` payloads, and isolate all log state and active cursors across `snapshot_state()`, `restore_state()`, and `reset()` with zero disk I/O.
- **Documentation & knowledge bundles:** Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` and rebuild `docs-notebooklm/*` + synced plugin references.

## Capabilities

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-060` (stateful `show-logs` emulator with strict validation, safe filter parser, cursor pagination, and `top` aggregation), `REQ-ITEST-061` (deterministic dataset `v1.5.0` built-in log fixtures and rolling-window materialization), and `REQ-ITEST-062` (layered `logs/` overlays, runtime log seeding, and snapshot/reset isolation).

## Impact

- **Affected code:** Confined strictly to `src/arodonata/testing/`, `tests/`, `docs/`, `docs-notebooklm/`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **Explicit non-impacts:** Zero changes to `src/arodonata/adapters/checkpoint/pager.py`, `TASK_QUERY_COMMANDS`, `EA-011`, `SCN-TRANS-006-3`, `_emulator_projection.py`, `_replay_cli.py`, `_replay_sessions.py`, `scripts/check_outbound_boundary.py` allowlists, `replay_mock.__all__`, `dataset_generator.__all__`, or legacy/Wave M2 manifest counts.
- **External assumptions:** `EA-044`, `EA-045`.
