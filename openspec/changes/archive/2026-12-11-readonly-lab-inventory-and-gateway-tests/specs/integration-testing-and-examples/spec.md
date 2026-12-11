# Spec Delta

## MODIFIED Requirements

### Requirement: Unit and Integration Test Separation and Runner

**ID**: REQ-ITEST-001\
**Intent**: Keep default unit testing fast and network-free while organizing live lab tests into rate-limit-safe buckets.\
**Non-goals**: Automatic pytest directory marker attachment (`REQ-ITEST-002`).

The repository SHALL separate fast, zero-network unit tests (`tests/unit/`) from live Check Point integration tests (`tests/integration/b1..b8`) and provide an executable `./pytest.sh` runner at the repository root supporting bucket targets (`int-1`..`int-8`, `int-full`) and read-only targets (`int-inventory`, `int-ro`).

#### Scenario: SCN-ITEST-001-1 — Default test invocation executes only fast unit tests

- **WHEN** `./pytest.sh`, `./pytest.sh unit`, or bare `uv run pytest` is executed
- **THEN** pytest SHALL run only unit tests (`-m "not integration"`) with verbose names (`-v`) and zero network access, excluding `tests/integration/`

#### Scenario: SCN-ITEST-001-2 — Single integration bucket runs in an isolated session with short tracebacks

- **WHEN** `./pytest.sh int-<N>` (`N` in `1..8`) is executed
- **THEN** it SHALL invoke `pytest` on `tests/integration/b<N>` with `-v`, live CLI info logging (`-o log_cli=true --log-cli-level=INFO`), `--durations=15`, and `--tb=short` so frame-local secrets never print on failure

#### Scenario: SCN-ITEST-001-3 — Full integration suite runs all buckets sequentially with throttle pauses

- **WHEN** `./pytest.sh int-full` is executed
- **THEN** it SHALL run buckets `b1` through `b7` sequentially in separate `pytest` sessions, pausing `BUCKET_PAUSE_SECONDS` (default `90s`) between buckets
- **AND** it SHALL continue past failed buckets and exit non-zero if any bucket failed

#### Scenario: SCN-ITEST-001-4 — Unknown integration target is rejected before pytest collection

- **WHEN** `./pytest.sh int-unknown` is executed with an invalid `int-*` target
- **THEN** `./pytest.sh` SHALL exit with code `2` and print valid bucket targets (`int-1`..`int-8`, `int-full`, `int-inventory`, `int-ro`) without invoking `pytest`

#### Scenario: SCN-ITEST-001-5 — Read-only runner targets execute bucket 8 inventory and read-only suites

- **WHEN** `./pytest.sh int-inventory` or `./pytest.sh int-ro` is executed
- **THEN** `int-inventory` SHALL run `pytest` on `tests/integration/b8` filtered to `-m "bucket_8 and inventory"`
- **AND** `int-ro` SHALL run `pytest` on `tests/integration/b8` filtered to `-m "bucket_8 and read_only"`

### Requirement: Exclusive Integration Run Lock and Lab Readiness Gate

**ID**: REQ-ITEST-004\
**Intent**: Prevent parallel integration runs from colliding on a live lab and verify API readiness without wasting login rate-limit slots.\
**Non-goals**: Domain revision baseline capture and restore (`REQ-ITEST-005`).

Each integration session SHALL acquire a non-blocking exclusive OS file lock (`_tmp/integration.<lab>.lock` for named `ARODONATA_LAB` profiles, or `_tmp/integration.lock` when unset) and verify that the target Check Point API server is responsive before touching the SQLite cache database or logging in.

#### Scenario: SCN-ITEST-004-1 — Concurrent integration run fails fast on lock contention

- **GIVEN** another process holding `_tmp/integration.lock`
- **WHEN** a new integration session starts
- **THEN** `IntegrationRunLock.acquire()` SHALL raise `IntegrationRunLocked` naming the holding PID and start timestamp, exiting with return code `3`

#### Scenario: SCN-ITEST-004-2 — Readiness gate probes API server without spending login allowance

- **WHEN** the `lab_ready` fixture probes `API_MGMT` via `show-api-versions` (`sid=None`) up to `ARODONATA_TEST_READY_WAIT` seconds
- **THEN** `generic_err_missing_required_header` or `success=True` SHALL count as ready without consuming a login rate-limit slot
- **AND** expiring the readiness budget SHALL abort with return code `4`

#### Scenario: SCN-ITEST-004-3 — Named lab profiles isolate lock files per lab

- **GIVEN** two integration sessions targeting distinct `ARODONATA_LAB` profiles (e.g., `home` and `ipv6`)
- **WHEN** lock paths are resolved for each session
- **THEN** each session SHALL acquire `_tmp/integration.<sanitized_lab>.lock` independently without blocking runs against a different lab

### Requirement: Automatic Revision Baseline Snapshot and Teardown Revert

**ID**: REQ-ITEST-005\
**Intent**: Protect live lab domains by reverting any published mutations automatically on test session teardown.\
**Non-goals**: In-memory replay mock state snapshots (`REQ-ITEST-015`).

Read-write integration sessions SHALL snapshot the last published revision via `show-sessions` (`view-published-sessions=True`) for configured sandbox domains (`TEST_DOMAIN_A`, optional `TEST_DOMAIN_B`) before running tests and revert drifted domains on teardown when `cp_mutates` tests ran, whereas `ARODONATA_LAB_READ_ONLY=true` SHALL bypass snapshot capture and revert.

#### Scenario: SCN-ITEST-005-1 — Baseline snapshot persisted before tests and restored after mutations

- **GIVEN** `TEST_DOMAIN_A` or `TEST_DOMAIN_B` configured and at least one `@pytest.mark.cp_mutates` test executed
- **WHEN** the integration session starts and tears down
- **THEN** it SHALL write `_tmp/cp_baseline/baseline-<UTC>.json` before the first test
- **AND** on teardown it SHALL discard open sessions holding locks/changes and run `revert-to-revision` (`timeout=900s`) for any domain whose head UID drifted from baseline

#### Scenario: SCN-ITEST-005-2 — Baseline snapshot failure aborts the session before running tests

- **WHEN** capturing the initial baseline snapshot of `TEST_DOMAIN_A` or `TEST_DOMAIN_B` fails
- **THEN** the session fixture SHALL abort immediately with return code `5` rather than executing mutating tests without recovery

#### Scenario: SCN-ITEST-005-3 — Read-only lab mode skips baseline snapshot and never reverts

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true` configured in the active lab environment
- **WHEN** an integration session starts and tears down
- **THEN** the session SHALL skip `cp_baseline_snapshot` capture, auto-recovery, and teardown `revert-to-revision` calls completely

## ADDED Requirements

### Requirement: Read-Only Lab Mode and Command Allowlist Guard

**ID**: REQ-ITEST-029\
**Intent**: Enforce zero-mutation safety on shared or evolving live Check Point labs while preserving read-only single-domain compatibility.\
**Non-goals**: Offline emulator read-only session checks (`REQ-ITEST-019`).

When `ARODONATA_LAB_READ_ONLY=true` is configured, the integration harness SHALL skip all `cp_mutates` tests, bypass baseline snapshots, wrap Check Point transport calls with an explicit command allowlist permitting only `show-*`, `login`, `logout`, `keepalive`, `where-used`, and gated `run-script`, and tolerate unset `TEST_DOMAIN_B`, unset `USER_*` credentials, and IPv6-only hosts.

#### Scenario: SCN-ITEST-029-1 — Read-only lab mode skips cp_mutates tests and blocks mutating API commands

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true`
- **WHEN** pytest collects integration tests or an integration fixture issues a Check Point API call
- **THEN** every test marked `cp_mutates` SHALL be skipped during collection or setup
- **AND** any transport call outside the read-only allowlist (including `add-*`, `set-*`, `delete-*`, `publish`, `discard`, `revert-to-revision`, `install-policy`, `verify-policy`, `assign-global-*`, `take-over-session`, and `switch-session`) SHALL fail immediately before network send

#### Scenario: SCN-ITEST-029-2 — Read-only transport guard gates run-script on ARODONATA_LAB_ALLOW_RO_CPRID while blocking repository-script writes

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true`
- **WHEN** `run-script` or repository-script CRUD commands (`add-repository-script`, `set-repository-script`, `delete-repository-script`) are invoked
- **THEN** repository-script write commands SHALL always be rejected before network send
- **AND** `run-script` SHALL be rejected unless `ARODONATA_LAB_ALLOW_RO_CPRID=true` is explicitly enabled

#### Scenario: SCN-ITEST-029-3 — Read-only fixtures tolerate unset TEST_DOMAIN_B, unset USER credentials, and IPv6-only hosts

- **GIVEN** a read-only lab profile with `TEST_DOMAIN_B=""`, no `USER_*` passwords, and domains containing IPv6-only hosts
- **WHEN** `sandbox_domains` and read-only bucket 1/bucket 8 fixtures run
- **THEN** `sandbox_domains` SHALL contain only non-empty configured domains and read-only host lookups SHALL accept `ipv4_address` or `ipv6_address` without failing

### Requirement: Read-Only Live Gateway Inventory and Policy-Tolerant Smoke Verification

**ID**: REQ-ITEST-030\
**Intent**: Verify asset classification, ClusterXL/VSX/VSNext relationships, and cache refreshes on a live lab without relying on fixed policy rule counts.\
**Non-goals**: Live gateway CLI route collection or SSH/CPRID command execution (`REQ-ITEST-031`).

Bucket 8 (`tests/integration/b8/`) SHALL provide read-only live integration tests verifying gateway asset inventory classification, ClusterXL/VSX/VSNext parent-child linking, optional per-lab gateway expectations without policy-count assumptions, and policy-tolerant object, service, and rulebase cache refreshes across configured lab domains.

#### Scenario: SCN-ITEST-030-1 — Live asset inventory validates roles, platforms, target flags, and ClusterXL/VSX relationships

- **GIVEN** a live lab queried with `refresh_assets(mode="force")`
- **WHEN** cached gateway assets are inspected via `get_gateways()` and `query_objects(group_by=["role", "platform"])`
- **THEN** `RefreshOutcome.failed_domains` SHALL be empty and every asset SHALL expose valid `asset_role`, `platform_family`, `is_policy_target`, and `is_execution_target` flags
- **AND** `virtual_switch` and `log_server` (`*_dls`) assets SHALL have `is_policy_target=False`, cluster members SHALL resolve `parent_uid` with inherited hardware/OS metadata, and Virtual Systems SHALL resolve `parent_uid` and parent `virtual_system_uids`

#### Scenario: SCN-ITEST-030-2 — Optional per-lab gateway manifest validates stable gateway expectations without policy rule assertions

- **GIVEN** an optional `ARODONATA_LAB_INVENTORY_EXPECTATIONS` JSON file listing expected stable gateways (`name`, `asset_role`, `platform_family`, `is_policy_target`, `is_execution_target`)
- **WHEN** the inventory expectation test executes (or skips when no manifest is configured)
- **THEN** every declared gateway SHALL exist in cached assets with matching classification attributes without asserting policy rule counts or mutable policy objects

#### Scenario: SCN-ITEST-030-3 — Policy-tolerant cache smoke verifies object, service, and rulebase refresh without brittle count assumptions

- **GIVEN** a live lab whose policies and objects may change between runs
- **WHEN** `refresh_objects(mode="force")`, `refresh_services(mode="force")`, and `refresh_rulebases(mode="force")` execute
- **THEN** all three refreshes SHALL complete with empty `failed_domains` and support IPv6/ICMPv6 cache queries without requiring fixed object or rule counts

### Requirement: Read-Only Live Dual-Stack Topology and Dual-Transport Gateway Execution Verification

**ID**: REQ-ITEST-031\
**Intent**: Verify live dual-stack IPv4/IPv6 topology discovery and read-only gateway execution across both pooled SSH and Check Point CPRID transports.\
**Non-goals**: Writing or deleting repository scripts on a read-only management server (`REQ-ITEST-029`).

Bucket 8 (`tests/integration/b8/`) SHALL provide read-only live integration tests verifying dual-stack IPv4/IPv6 topology interface extraction, dynamic `find_affected_gateways()` matching, and non-mutating route collection and gateway command bundle execution across both pooled SSH (`arodonata[ssh]`) and CPRID (`run-script`) transports.

#### Scenario: SCN-ITEST-031-1 — Dual-stack topology extraction and dynamic find_affected_gateways match live IPv4 and IPv6 interfaces

- **GIVEN** live gateway assets refreshed in the local cache
- **WHEN** `refresh_topology(collect_routes=False, mode="force")` executes and live interface IPs are sampled from cached topology entries
- **THEN** extracted entries SHALL exclude `fe80::/64`, loopback, `Sync`, `cpfifo_*`, `br500`, `wrpj*`, and `virtual_switch` targets while populating `ip_version` and sortable hex bounds
- **AND** `find_affected_gateways()` queried with sampled IPv4 and IPv6 addresses SHALL match their owning gateway assets without hardcoding lab policy objects

#### Scenario: SCN-ITEST-031-2 — Read-only route collection and gateway command bundles succeed over pooled SSH and CPRID one-time run-script

- **GIVEN** SSH credentials configured via `ARODONATA_GATEWAY_SSH_*` and/or `ARODONATA_LAB_ALLOW_RO_CPRID=true` over optional `ARODONATA_TEST_GATEWAYS` targets
- **WHEN** `collect_gateway_routes()` and `collect_gateway_commands()` run a non-mutating `GatewayCommandBundle` over `transports=["ssh"]` and `transports=["cprid"]` (`cprid_script_mode="one_time"`, `fallback=False`)
- **THEN** each enabled transport SHALL succeed against reachable execution targets and demultiplex multi-SGM/VSX outputs cleanly without executing mutating shell or `clish` configuration commands

#### Scenario: SCN-ITEST-031-3 — Pre-provisioned repository script execution runs read-only when present and skips cleanly when absent

- **GIVEN** `ARODONATA_LAB_RO_REPO_SCRIPT` naming an already-provisioned repository script (or unset / absent on the read-only MDS)
- **WHEN** the test probes existence via `check_repository_script()` and runs `run_repository_script()` / `collect_gateway_commands(cprid_script_mode="repository")`
- **THEN** it SHALL execute cleanly using zero management DB writes when the script is present and matching, or skip with actionable bootstrap guidance when absent
