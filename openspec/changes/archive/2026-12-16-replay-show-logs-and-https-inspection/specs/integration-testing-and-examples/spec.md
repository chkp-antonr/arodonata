# Spec Delta

## ADDED Requirements

### Requirement: Stateful show-logs Emulator with Strict Validation, Safe Filter Parser, Cursor Pagination, and Top Aggregation

**ID**: REQ-ITEST-060\
**Intent**: Emulate Check Point Management API `show-logs` synchronously offline with strict `NewQueryRequest` contract enforcement, safe filter evaluation, cursor pagination, and `top` aggregation.\
**Non-goals**: Modifying production `pager.py` (`TASK_QUERY_COMMANDS`, `EA-011`) or emulating SmartEvent correlation dashboards.

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL implement synchronous `show-logs` across `v1.9`..`v2.2` with strict `new-query` validation (`time-frame`, `custom-start`/`custom-end`, `max-logs-per-request` in `1..100`, version-gated `type` and `v2.1+` fields, `log-servers`, `top`, `returned-fields`), a fail-closed recursive-descent filter parser, LRU-bounded `query-id` cursor pagination, domain/`System Data`/`standalone_sms` scoping, and reverse-chronological ordering.

#### Scenario: SCN-ITEST-060-1 — Strict NewQueryRequest validation and version gating across v1.9 through v2.2

- **GIVEN** a `FileReplayApiMock(enforce_api_contract=True)` configured on `v1.9`, `v2`, `v2.1`, or `v2.2`
- **WHEN** `show-logs` receives invalid `new-query` payloads (non-mapping `new-query`, unknown keys, `v2.1+`-only keys `returned-fields`/`show-total-record-count`/`group`/`sort` or `type="all"` on `v1.9`/`v2`, invalid `time-frame` such as `"all"`, missing/malformed/inverted `custom-start`/`custom-end`, `max-logs-per-request` outside `1..100` or boolean, or invalid `top` field/count)
- **THEN** each invalid request SHALL fail closed with HTTP `400` (`generic_err_invalid_parameter_name` or `generic_err_invalid_parameter`) without mutating state
- **AND** valid `v2.1+` fields (`returned-fields`, `show-total-record-count`, `type="all"`, `sort`, `group`) SHALL be accepted on `v2.1` and `v2.2`

#### Scenario: SCN-ITEST-060-2 — Safe recursive-descent filter parser evaluates SmartConsole queries and fails closed on malformed syntax

- **GIVEN** a `FileReplayApiMock` holding HTTPS Inspection (`Log` and `Control`), Firewall, VPN, IPS, Application Control, and Audit logs
- **WHEN** `show-logs` evaluates `blade:"HTTPS Inspection" AND NOT type:Control`, `orig:<gw>`, `action:Drop`, `blade:Firewall`, wildcard `*` patterns, free-text terms, and nested parenthesized boolean expressions (`()` > `NOT` > explicit/implicit `AND` > `OR`)
- **THEN** matching entries SHALL be returned deterministically without `eval` or catastrophic regex backtracking
- **AND** malformed filters (unbalanced parentheses, unterminated quotes, dangling `AND`/`OR`/`NOT`, empty `field:`, or queries exceeding 256 tokens or nesting depth 16) SHALL fail closed with HTTP `400` `generic_err_invalid_parameter`

#### Scenario: SCN-ITEST-060-3 — Two-phase new-query and query-id cursor pagination enforces domain isolation, exhaustion, and bounded LRU

- **GIVEN** a `FileReplayApiMock` with authenticated CMA domain sessions, a `System Data` session, and a `standalone_sms` profile
- **WHEN** a caller executes `new-query` with `max-logs-per-request` and paginates through subsequent `{"query-id": "<qid>"}` calls until exhaustion, or sends unknown, blank, evicted, or cross-domain `query-id` values
- **THEN** `new-query` and `query-id` SHALL return synchronous `ShowLogsReply` (`from`, `to`, `total`, `logs-count`, `query-id`, `logs`) ordered newest-first with deterministic `id` tie-breaking, returning `from=0, to=0, logs-count=0, logs=[]` when exhausted
- **AND** unknown, evicted (beyond LRU cap of 256), or cross-domain `query-id` requests SHALL fail closed with HTTP `404` `generic_err_object_not_found` (and blank `query-id` with HTTP `400`), while `System Data` aggregates all user domains and `standalone_sms` maps to its backing domain

#### Scenario: SCN-ITEST-060-4 — Top aggregation, returned-fields projection, log-servers, and type filtering return deterministic results

- **GIVEN** a `FileReplayApiMock` on `v2.2` with multi-domain logs covering `Log`, `Control`, and `Audit` records
- **WHEN** `show-logs` executes with `top` (`field` in schema `FieldEnum2`/`FieldEnum3`, `count` in `1..50`), `returned-fields`, `log-servers`, or `type` (`"logs"`, `"audit"`, `"all"`)
- **THEN** `top` queries SHALL return deterministic `{"top-results": [...], "total": ...}` counts sorted by descending count and value tie-breaker
- **AND** `returned-fields` SHALL project requested keys while preserving `id`, `log-servers` SHALL filter matching origins/domains (unless `["all"]`), and `type` SHALL partition `logs` (including `Control`), `audit`, and `all` accurately

### Requirement: Deterministic Dataset v1.5.0 Built-In Log Fixtures and Rolling-Window Materialization

**ID**: REQ-ITEST-061\
**Intent**: Provide deterministic, gateway- and rule-referenced HTTPS Inspection PQC dual-leg and Firewall/VPN/IPS/Application Control/Audit log fixtures whose rolling windows stay non-empty on any date.\
**Non-goals**: Altering any of the 9 legacy manifest counts or 10 Wave M2 PQC/HTTPS/VPN/CA counts.

Dataset `v1.5.0` SHALL generate deterministic per-domain log fixtures (`logs/<domain>.json`) storing `relative_age_seconds` offsets (zero wall-clock timestamps on disk) covering all 4 HTTPS Inspection PQC dual-leg postures, Bypass, TLS failure, `Control`, Firewall, VPN, IPS, Application Control, and Audit logs cross-referenced to real policy-enforcing gateways and rules, with additive log counts and query-time timestamp materialization.

#### Scenario: SCN-ITEST-061-1 — Dataset v1.5.0 preserves all 9 legacy and 10 Wave M2 counts while adding deterministic cross-referenced log fixtures

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `"1.5.0"`, all 9 legacy counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`) and all 10 Wave M2 PQC/HTTPS/VPN/CA counts SHALL remain unchanged, and additive `total_logs`, `total_https_inspection_logs`, and `total_audit_logs` counts SHALL be populated with byte-for-byte deterministic parity
- **AND** every generated log entry SHALL store `relative_age_seconds` (no wall-clock timestamps on disk) and reference only real policy-enforcing gateways (never L2 Virtual Switches such as `dc-pod-vsw207`) and exact dataset HTTPS/access rule UIDs and names

#### Scenario: SCN-ITEST-061-2 — Built-in HTTPS Inspection logs cover all four PQC dual-leg postures, Bypass, TLS failure, and Control filtering

- **GIVEN** the generated dataset `v1.5.0` loaded into `FileReplayApiMock`
- **WHEN** `show-logs` queries `Branch`, `Perimeter`, `DC_Pod`, and `Partner_DMZ` with `blade:"HTTPS Inspection"` and `blade:"HTTPS Inspection" AND NOT type:Control`
- **THEN** each PQC-active domain SHALL expose `Inspect` logs covering `both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, and `both_legs_classical` (TLSv1.3 and legacy TLSv1.2), plus `Bypass` logs (`HTTPS_inspection_rule_name`, `bypass_reason`, `resource`, `proxied_server_ip`) and TLS failure alerts (`failure_details`)
- **AND** `blade:"HTTPS Inspection" AND NOT type:Control` SHALL exclude the `type: "Control"` records while retaining all `Inspect`, `Bypass`, and TLS failure entries

#### Scenario: SCN-ITEST-061-3 — Relative-age timestamps materialize cleanly across all rolling-window and custom time frames with optional reference_time

- **GIVEN** a `FileReplayApiMock` with built-in relative-age logs and an optional pinned UTC `reference_time`
- **WHEN** `show-logs` queries every rolling-window `time-frame` (`last-hour`, `today`, `last-24-hours`, `yesterday`, `this-week`, `last-7-days`, `this-month`, `last-30-days`, `all-time`) and a multi-day `custom` range
- **THEN** every materialized log entry SHALL carry `"time": {"iso-8601": "<YYYY-MM-DDTHH:MM:SSZ>", "posix": <epoch_ms>}` with internal `relative_age_seconds` stripped
- **AND** each rolling-window and multi-day `custom` time frame SHALL return deterministic non-empty slices relative to `reference_time` (or current UTC when unpinned)

### Requirement: Layered logs/ Overlays, Runtime Log Seeding, and Snapshot/Reset Isolation

**ID**: REQ-ITEST-062\
**Intent**: Enable declarative `logs/` directory overlays, programmatic `seed_logs()` / `set_log_reference_time()`, authenticated `POST /__testing__/seed` log seeding, and zero-disk snapshot/restore/reset isolation.\
**Non-goals**: Mutating disk fixture files or exposing `/__testing__/seed` when `enable_test_control=False`.

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL load ordered `logs/` overlays (`<domain>.json` and `all.json`, supporting append/upsert by `id` and `{"logs": [...], "__replace__": true}` while rejecting unsafe paths), expose `seed_logs()` and `set_log_reference_time()`, extend authenticated `POST /__testing__/seed` for logs and `reference_time`, preserve legacy subclass defaults, and isolate all log state and cursors across `snapshot_state()`, `restore_state()`, and `reset()`.

#### Scenario: SCN-ITEST-062-1 — Layered logs/ overlays support append/upsert, **replace**, all.json routing, and explicit timestamp preservation

- **GIVEN** ordered `overlay_dirs` containing `logs/<domain>.json` (as a JSON list or `{"logs": [...], "__replace__": true}`) and `logs/all.json` (entries with and without `"domain"`), including entries carrying explicit `"time"` objects
- **WHEN** `FileReplayApiMock(overlay_dirs=...)` initializes and serves `show-logs`
- **THEN** list overlays SHALL append or upsert entries by `id`, `{"__replace__": true}` SHALL replace lower layers for that domain, `all.json` entries SHALL route by `"domain"` or apply across all user domains, and explicit `"time"` values SHALL be preserved verbatim while participating in time-window filtering
- **AND** unsafe path tokens SHALL fail closed and `dataset_dir` on disk SHALL remain completely unmodified

#### Scenario: SCN-ITEST-062-2 — seed_logs(), set_log_reference_time(), and authenticated POST /**testing**/seed mutate in-memory logs behind test-control auth

- **GIVEN** a `FileReplayApiMock` and `CheckPointReplayHttpServer(enable_test_control=True)` with `X-Arodonata-Test-Token`
- **WHEN** callers invoke `seed_logs(domain, entries, replace=...)`, `set_log_reference_time(...)`, or `POST /__testing__/seed` with `{"domain": ..., "logs": [...], "replace": ...}` and optional `"reference_time"`
- **THEN** unauthenticated `POST /__testing__/seed` requests SHALL fail closed with HTTP `401`, and `System Data` or unknown domains SHALL fail closed with HTTP `400` or `404`
- **AND** authenticated calls SHALL update in-memory logs and `reference_time` immediately without mutating disk fixtures

#### Scenario: SCN-ITEST-062-3 — snapshot_state(), restore_state(), reset(), and real HTTPS show-logs seam preserve full isolation and legacy subclass safety

- **GIVEN** a `FileReplayApiMock` mutated with `seed_logs()`, `set_log_reference_time()`, and active `query-id` cursors, a legacy `FileReplayApiMock` subclass skipping `super().__init__()`, and a running `CheckPointReplayHttpServer`
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, and `reset()` execute, and an HTTPS client runs `login` + `show-logs` (`new-query` -> `query-id`) against `CheckPointReplayHttpServer`
- **THEN** `snapshot_state()` and `restore_state()` SHALL preserve and restore seeded logs, replace flags, active cursors, cursor sequence, and `reference_time`, while `reset()` SHALL revert to the clean overlaid + extension baseline with zero disk I/O
- **AND** legacy subclasses skipping `super().__init__()` SHALL remain compatible via `_log_state = None`, and real HTTPS `show-logs` pagination SHALL succeed end-to-end
