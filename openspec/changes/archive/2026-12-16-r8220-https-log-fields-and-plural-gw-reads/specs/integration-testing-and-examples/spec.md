# Delta Specification: Integration Testing and Examples

## MODIFIED Requirements

### Requirement: Deterministic Dataset v1.5.0 Built-In Log Fixtures and Rolling-Window Materialization

**ID**: REQ-ITEST-061\
**Intent**: Provide deterministic, gateway- and rule-referenced HTTPS Inspection PQC dual-leg and Firewall/VPN/IPS/Application Control/Audit log fixtures whose rolling windows stay non-empty on any date, aligned to R82.20 SmartLog field names.\
**Non-goals**: Altering any of the 9 legacy manifest counts, 10 Wave M2 PQC/HTTPS/VPN/CA counts, or 3 Wave M3 log counts (`total_logs=156`, `total_https_inspection_logs=48`, `total_audit_logs=18`).

Dataset `v1.5.1` SHALL generate deterministic per-domain log fixtures (`logs/<domain>.json`) storing `relative_age_seconds` offsets (zero wall-clock timestamps on disk) covering all 4 HTTPS Inspection PQC dual-leg postures, Bypass, TLS failure, `Control`, Firewall, VPN, IPS, Application Control, and Audit logs cross-referenced to real policy-enforcing gateways and rules, with additive log counts and query-time timestamp materialization.

#### Scenario: SCN-ITEST-061-1 — Dataset v1.5.0 preserves all 9 legacy and 10 Wave M2 counts while adding deterministic cross-referenced log fixtures

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `"1.5.1"`, all 9 legacy counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`), all 10 Wave M2 PQC/HTTPS/VPN/CA counts, and all 3 Wave M3 log counts (`156`, `48`, `18`) SHALL remain unchanged with byte-for-byte deterministic parity
- **AND** every generated log entry SHALL store `relative_age_seconds` (no wall-clock timestamps on disk) and reference only real policy-enforcing gateways (never L2 Virtual Switches such as `dc-pod-vsw207`) and exact dataset HTTPS/access rule UIDs and names

#### Scenario: SCN-ITEST-061-2 — Built-in HTTPS Inspection logs cover all four PQC dual-leg postures, Bypass, TLS failure, and Control filtering

- **GIVEN** the generated dataset `v1.5.1` loaded into `FileReplayApiMock`
- **WHEN** `show-logs` queries `Branch`, `Perimeter`, `DC_Pod`, and `Partner_DMZ` with `blade:"HTTPS Inspection"` and `blade:"HTTPS Inspection" AND NOT type:Control`
- **THEN** each PQC-active domain SHALL expose `Inspect` logs (`type: "Connection"`) using `client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, and `gateway_to_server_group` covering `both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, and `both_legs_classical` (TLSv1.3 and legacy TLSv1.2), plus `Bypass` logs (`type: "Session"`, `HTTPS_inspection_rule_name`, `bypass_reason`, `resource`, `proxied_server_ip`) and TLS failure alerts (`type: "Connection"`, `failure_details`)
- **AND** `blade:"HTTPS Inspection" AND NOT type:Control` SHALL exclude the `type: "Control"` records while retaining all 11 `Inspect`, `Bypass`, and TLS failure entries per PQC-active domain

#### Scenario: SCN-ITEST-061-3 — Relative-age timestamps materialize cleanly across all rolling-window and custom time frames with optional reference_time

- **GIVEN** a `FileReplayApiMock` with built-in relative-age logs and an optional pinned UTC `reference_time`
- **WHEN** `show-logs` queries every rolling-window `time-frame` (`last-hour`, `today`, `last-24-hours`, `yesterday`, `this-week`, `last-7-days`, `this-month`, `last-30-days`, `all-time`) and a multi-day `custom` range
- **THEN** every materialized log entry SHALL carry `"time": {"iso-8601": "<YYYY-MM-DDTHH:MM:SSZ>", "posix": <epoch_ms>}` with internal `relative_age_seconds` stripped
- **AND** each rolling-window and multi-day `custom` time frame SHALL return deterministic non-empty slices relative to `reference_time` (or current UTC when unpinned)

## ADDED Requirements

### Requirement: Paginated Plural Gateway and Cluster Reads in FileReplayApiMock

**ID**: REQ-ITEST-063\
**Intent**: Support paginated `show-simple-gateways` and `show-simple-clusters` reads in `FileReplayApiMock` with deterministic domain scoping, filtering, ordering, `details-level` projection, overlays, runtime seeding, and attribute patching.\
**Non-goals**: Modifying `show-gateways-and-servers`, singular `show-simple-gateway` / `show-simple-cluster`, or `pager.py`.

`FileReplayApiMock` SHALL handle `show-simple-gateways` and `show-simple-clusters` in `handle_domain_read_command()` by returning paginated, `uid`-deduplicated objects per domain with `limit`, `offset`, `details-level`, `filter`, `order`, `overlay_dirs`, `seed_domain_object`, and `patch_gateway_attributes` support, passing `enforce_api_contract=True` across `v1.9`..`v2.2`.

#### Scenario: SCN-ITEST-063-1 — Paginated show-simple-gateways and show-simple-clusters honor filtering, ordering, details-level, and empty domains

- **GIVEN** `FileReplayApiMock` loaded with the `v1.5.1` dataset and `enforce_api_contract=True` across `v1.9` and `v2.2`
- **WHEN** `show-simple-gateways` and `show-simple-clusters` are queried with `limit`, `offset`, `details-level` (`uid`, `standard`, `full`), `filter`, `order`, and on an empty domain (`Global`)
- **THEN** each query SHALL return `{"objects": [...], "from": ..., "to": ..., "total": ...}` with deterministic pagination, substring filtering, `name` ordering, and `details-level` projection
- **AND** empty domains (`Global`) SHALL return `objects=[]`, `from=0`, `to=0`, `total=0`

#### Scenario: SCN-ITEST-063-2 — Plural gateway/cluster reads reflect overlay_dirs, seed_domain_object, and patch_gateway_attributes over HTTPS

- **GIVEN** a `CheckPointReplayHttpServer` backed by `FileReplayApiMock` with `overlay_dirs`, `seed_domain_object`, and `patch_gateway_attributes`
- **WHEN** `show-simple-gateways` and `show-simple-clusters` are invoked over the HTTPS transport seam
- **THEN** responses SHALL include seeded, overlaid, and patched objects deduplicated by `uid` with updated attributes reflected immediately
