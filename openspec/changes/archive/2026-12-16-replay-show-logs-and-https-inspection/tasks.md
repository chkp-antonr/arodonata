# Tasks

## 1. Deterministic Dataset v1.5.0 Log Fixtures (`_dataset_logs.py`)

- [x] 1.1 Create `src/arodonata/testing/_dataset_logs.py` implementing `populate_logs_dataset(ctx)` generating ~156 deterministic log entries across all 9 user domains using `relative_age_seconds` offsets (covering all 4 HTTPS Inspection PQC dual-leg postures, `Bypass`, TLS failure, `Control`, Firewall, VPN, IPS, Application Control, and Audit logs cross-referenced to real policy-enforcing gateways and dataset rules), and verify deterministic output.
- [x] 1.2 Bump `DATASET_VERSION` from `"1.4.0"` to `"1.5.0"` in `src/arodonata/testing/_dataset_common.py`, add `logs_by_domain` accumulator to `DatasetBuildContext`, wire `populate_logs_dataset(ctx)` into `dataset_generator.py`, and update `_dataset_writer.py` to clean/write `logs/<domain>.json` and additive `manifest["counts"]` (`total_logs`, `total_https_inspection_logs`, `total_audit_logs`) without altering any legacy or Wave M2 counts.
- [x] 1.3 Regenerate `tests/fixtures/enterprise_raw_dataset/` via `generate_enterprise_raw_dataset()`, update the 3 `DATASET_VERSION` assertions (`"1.5.0"`) in `test_wave6_testing_decomposition.py`, `test_dataset_global_refs.py`, and `test_wave_m2_pqc_policy_mock.py`, and verify `test_dataset_generator_deterministic_parity` passes.

## 2. Safe Recursive-Descent Log Filter Parser (`_replay_log_filter.py`)

- [x] 2.1 Create pure-stdlib leaf module `src/arodonata/testing/_replay_log_filter.py` implementing the bounded tokenizer (max 256 tokens, max length 4096), recursive-descent AST parser (max depth 16, precedence `()` > `NOT` > explicit/implicit `AND` > `OR`), linear-time `*` wildcard matcher, `field:value` / `field:"quoted value"` / free-text evaluation, and fail-closed `LogFilterSyntaxError`, verified by unit tests tagged `@pytest.mark.spec("SCN-ITEST-060-2")`.

## 3. Stateful `show-logs` Emulator & Surgical Wiring (`_replay_logs.py`)

- [x] 3.1 Create `src/arodonata/testing/_replay_logs.py` implementing `LogEmulatorState`, `LogCursor` (bounded 256-entry LRU), strict `NewQueryRequest` / `TopRequest` validation across `v1.9`..`v2.2`, `relative_age_seconds` + explicit `"time"` materialization, `handle_show_logs()`, `logs/` overlay loader (`mock.logs_dirs`), `seed_logs()`, `set_log_reference_time()`, `handle_testing_seed_logs()`, and `init_log_state` / `snapshot_log_state` / `restore_log_state` / `reset_log_state`.
- [x] 3.2 Wire `_replay_logs` surgically into `replay_mock.py` (`_log_state: Any = None`, `seed_logs()`, `set_log_reference_time()`, keeping `<= 650 LOC` and exact 4-item `__all__`), `_emulator_models.py` (`ReplayStateSnapshot.log_state`), `_replay_state.py` (`init`/`snapshot`/`restore`/`reset` before `ext.apply(mock)`), `_replay_dispatch.py` (`show-logs` routing for CMA, `System Data`, and `standalone_sms`), and `_testing_control.py` (`handle_testing_seed` delegation for `logs`/`reference_time`).

## 4. Unit & Real HTTPS Seam Tests (`SCN-ITEST-060..062`)

- [x] 4.1 Add comprehensive unit and HTTPS seam tests (`tests/unit/test_wave_m3_show_logs.py`) tagged with `@pytest.mark.spec("SCN-ITEST-060-1..4")`, `@pytest.mark.spec("SCN-ITEST-061-1..3")`, and `@pytest.mark.spec("SCN-ITEST-062-1..3")` covering `NewQueryRequest` version gating, filter parser valid/invalid queries, cursor pagination/exhaustion/cross-domain 404/LRU eviction, `top`/`returned-fields`/`log-servers`/`type`, dataset v1.5.0 PQC postures & gateway/rule cross-references, rolling-window & custom time frames, `logs/` overlays (`__replace__`, `all.json`, path safety), `seed_logs()`, `set_log_reference_time()`, authenticated `POST /__testing__/seed`, `snapshot_state()`/`restore_state()`/`reset()` isolation, legacy subclass compatibility, and real HTTPS `CheckPointReplayHttpServer` seam.

## 5. Documentation & Knowledge Bundle Sync

- [x] 5.1 Update `docs/guides/enterprise-replay-mock-server.md` and `docs/guides/mock-testing-scenarios.md` with `show-logs` pagination, filter syntax, HTTPS Inspection PQC log fixtures, `logs/` overlay format, `seed_logs()`, `set_log_reference_time()`, and `POST /__testing__/seed` logs payload, then run `uv run python docs/scripts/build_notebooklm_docs.py` and verify idempotent `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`.

## 6. Local Quality Gates & Verification Rails

- [x] 6.1 Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, and `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`.
- [x] 6.2 Run `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `uv run python scripts/check_api_contract_doubles.py`, `uv run python scripts/check_external_assumptions.py`, `uv run python scripts/check_contracts.py`, and `uv run python scripts/check_outbound_boundary.py`.
- [x] 6.3 Run `./pytest.sh cov` and confirm 0 failures, `>= 90%` combined coverage, `>= 85%` pure branch coverage, all testing modules `<= 650 LOC`, and bidirectional cold-import pass.

## 7. External Assumption Live-Lab Verification Backlog

- [ ] 7.1 Verify `EA-044` against a live R82+ Check Point Management API server (`show-logs` synchronous `ShowLogsReply` cursor pagination and HTTPS Inspection dual-leg TLS/PQC log field names `client_to_gateway_*`, `gateway_to_server_*`, `https_inspection_action`, `HTTPS_inspection_rule_name`, `bypass_reason`, `failure_details`, `resource`, `proxied_server_ip`, `type="Control"`) and promote `EA-044` from `unverified` to `live-verified` in `openspec/external-assumptions.yaml`.

## Workflow follow-up

- Run `/openspec-archive-change` after implementation and all local quality gates pass, then re-run `docs/scripts/build_notebooklm_docs.py`, `markdownlint-cli`, `openspec validate --all --strict --no-interactive`, and `scripts/check_spec_traceability.py`.
- Run `/openspec-gate pr` once against `master_v2` and verify/fix any confirmed findings before returning the 5-line Completion Receipt.
