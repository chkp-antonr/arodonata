# Integration Testing and Examples Specification

## Purpose

Defines the live Check Point integration testing harness (`tests/integration/b1..b8`), the `./pytest.sh` runner separating the mandatory zero-network unit test gate (`tests/unit/`) from bucketed live-environment integration suites, the lab safety net (exclusive run lock, unauthenticated API readiness gate, and automatic revision baseline snapshot/restore), the deterministic enterprise raw dataset and stateful API/CLI replay emulator (`FileReplayApiMock`, `FileReplayCliMock`, `CheckPointReplayHttpServer`), and the runnable SDK usage examples (`examples/`).

## Requirements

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

### Requirement: Automatic Directory-Based Integration Markers

**ID**: REQ-ITEST-002\
**Intent**: Ensure every integration test receives its bucket and integration markers automatically based on file location.\
**Non-goals**: Test runner invocation options (`REQ-ITEST-001`).

Integration tests under `tests/integration/` SHALL automatically receive `integration` and `bucket_<N>` pytest markers from their directory path during collection without manual per-test marker declarations.

#### Scenario: SCN-ITEST-002-1 — Collection hook applies integration and bucket markers

- **WHEN** `pytest` collects test items located under `tests/integration/b<N>/`
- **THEN** the collection hook SHALL attach `pytest.mark.integration` and `pytest.mark.bucket_<N>` to each item and sort collected items by bucket number

### Requirement: Multi-Profile Lab Environment Loader

**ID**: REQ-ITEST-003\
**Intent**: Allow live integration suites and lab diagnostic scripts to switch target labs cleanly via env profiles.\
**Non-goals**: Library `ArodonataSettings` explicit env resolution (`REQ-CONFIG-001`).

The integration harness and diagnostic scripts SHALL load lab configuration deterministically from `.env.test`, `.env.secrets`, and an optional `.env.lab.<ARODONATA_LAB>` profile override.

#### Scenario: SCN-ITEST-003-1 — Default lab environment loads when ARODONATA_LAB is unset

- **WHEN** `load_lab_env()` is called without `ARODONATA_LAB` set
- **THEN** it SHALL load `.env.test` with `override=False` (preserving caller env vars), followed by `.env.secrets` with `override=True`, and return `None`

#### Scenario: SCN-ITEST-003-2 — Named lab profile layers overrides and expands secret references

- **GIVEN** `ARODONATA_LAB=<profile>` where `.env.lab.<profile>` exists
- **WHEN** `load_lab_env()` runs
- **THEN** it SHALL load `.env.lab.<profile>` after `.env.test` and `.env.secrets`, expanding `${VAR}` secret references and returning `<profile>`

#### Scenario: SCN-ITEST-003-3 — Missing selected lab profile fails fast

- **GIVEN** `ARODONATA_LAB=<profile>` where `.env.lab.<profile>` does not exist
- **WHEN** `load_lab_env()` runs
- **THEN** it SHALL raise `LabProfileMissing` rather than silently falling back to `.env.test`

### Requirement: Exclusive Integration Run Lock and Lab Readiness Gate

**ID**: REQ-ITEST-004\
**Intent**: Prevent parallel integration runs from colliding on a live lab and verify API readiness without wasting login rate-limit slots.\
**Non-goals**: Domain revision baseline capture and restore (`REQ-ITEST-005`).

Each integration session SHALL acquire a non-blocking exclusive OS file lock (for named `ARODONATA_LAB` profiles `_tmp/integration.<sanitized_lab>.<digest>.lock`, where `<digest>` is the first 8 hex characters of the SHA-256 digest of the raw normalized profile name so distinct profiles that sanitize identically never collide, or `_tmp/integration.lock` when unset) and verify that the target Check Point API server is responsive before touching the SQLite cache database or logging in.

#### Scenario: SCN-ITEST-004-1 — Concurrent integration run fails fast on lock contention

- **GIVEN** another process holding `_tmp/integration.lock`
- **WHEN** a new integration session starts
- **THEN** `IntegrationRunLock.acquire()` SHALL raise `IntegrationRunLocked` naming the holding PID and start timestamp, exiting with return code `3`

#### Scenario: SCN-ITEST-004-2 — Readiness gate probes API server without spending login allowance

- **WHEN** the `lab_ready` fixture probes `API_MGMT` via `show-api-versions` (`sid=None`) up to `ARODONATA_TEST_READY_WAIT` seconds
- **THEN** `generic_err_missing_required_header` or `success=True` SHALL count as ready without consuming a login rate-limit slot
- **AND** expiring the readiness budget SHALL abort with return code `4`

#### Scenario: SCN-ITEST-004-3 — Named lab profiles isolate lock files per lab

- **GIVEN** two integration sessions targeting distinct `ARODONATA_LAB` profiles (e.g., `home` and `ipv6`), and separately two profiles whose names sanitize identically (e.g., `lab with spaces` and `lab_with_spaces`)
- **WHEN** lock paths are resolved for each session
- **THEN** each session SHALL acquire `_tmp/integration.<sanitized_lab>.<digest>.lock` independently without blocking runs against a different lab
- **AND** profiles that sanitize identically SHALL resolve to distinct lock paths via the deterministic SHA-256 digest suffix of the raw normalized profile name, and resolution SHALL remain deterministic across runs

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

### Requirement: Deterministic Enterprise Raw Dataset and Generator

**ID**: REQ-ITEST-006\
**Intent**: Supply a reproducible, multi-domain Check Point enterprise dataset for offline scale, topology, and replay verification.\
**Non-goals**: Replay mock runtime query execution (`REQ-ITEST-007`).

The testing harness SHALL provide a deterministic (fixed-seed) generator (`ensure_enterprise_raw_dataset()`) and raw fixture dataset (`tests/fixtures/enterprise_raw_dataset/`) containing Check Point Management API JSON payloads and gateway CLI routing outputs for an enterprise MDSM topology.

#### Scenario: SCN-ITEST-006-1 — Raw dataset covers multi-domain API payloads and gateway CLI outputs

- **WHEN** the enterprise raw dataset is generated or loaded from `tests/fixtures/enterprise_raw_dataset/`
- **THEN** it SHALL provide domain/session JSON fixtures (`show-domains`, `show-global-assignments`, `show-sessions`, `show-last-published-session`, `show-session`)
- **AND** it SHALL provide gateway JSON fixtures (`show-gateways-and-servers`, `show-simple-gateway`, `show-simple-cluster`, `show-generic-object`, `show-generic-objects`)
- **AND** it SHALL provide object/service JSON fixtures (`show-hosts`, `show-networks`, `show-address-ranges`, `show-groups` nested 6–7 levels deep, `show-services-*`)
- **AND** it SHALL provide rulebase JSON fixtures (`show-packages`, `show-access-layers`, `show-access-rulebase`, `show-nat-rulebase`)
- **AND** it SHALL provide raw CLI stdout fixtures (`vsx stat -l`, `ip -4 route show`, `clish -c "show route"`, Base64 `run-script`/`show-task`) across `9` user MDSM domains plus `Global`

#### Scenario: SCN-ITEST-006-2 — Raw dataset includes deterministic Global object and group usage in local domain rules without breaking scale invariants

- **WHEN** `ensure_enterprise_raw_dataset()` materializes `tests/fixtures/enterprise_raw_dataset/`
- **THEN** local domains SHALL reference `Global` entities (`H_Global_DNS_001`, `G_Global_Branch_Supernet`, `G_Global_DC_Supernet`, `TCP_53`, `UDP_53`) in rule #104 (`uid-arule-<domain>-0104`) and provide `mds/show-global-assignments.json`
- **AND** the dataset SHALL preserve `10` domains, `341` cached assets, `315` gateways (with `simple-gateway`, HA cluster, and `CpmiVsNetobj` Virtual Systems per user domain plus `>= 15` cross-domain Virtual Systems), and `325` CLI routing targets
- **AND** it SHALL preserve unique per-domain gateway/interface IPs and Virtual System internal `/24` subnets plus complete `CpmiVsxSlotObj` / `CpmiVsSlotObj` entries
- **AND** it SHALL preserve `105` access rules in `3` sections per domain, `12` NAT rules per domain, `< 250` topology-cached objects, and unmodified rule #1 fixtures

### Requirement: File-Backed Check Point API and Gateway CLI Replay Doubles

**ID**: REQ-ITEST-007\
**Intent**: Emulate Check Point `ApiPort` pagination/queries and `GatewayCliPort` VSX context checks deterministically offline.\
**Non-goals**: Standalone HTTPS HTTP server wrapper (`REQ-ITEST-008`) or write overlays (`REQ-ITEST-009`).

The testing package SHALL provide `FileReplayApiMock` (`ApiPort`) and `FileReplayCliMock` (`GatewayCliPort`) backed by the disk raw dataset, validating commands against `^[a-z0-9]+(-[a-z0-9]+)*$` (optional `/web_api/` or `web_api/` prefix) and emulating pagination, `details-level`, filters, `use-object-dictionary=False` inlining, `where-used`, `run-script` + `show-task`, VSX CLI checks, per-`sid` writes, and redacted call logs.

#### Scenario: SCN-ITEST-007-1 — Paginated API queries and VSX CLI context validation execute against raw fixture files

- **WHEN** `ArodonataClient` queries `FileReplayApiMock` (`limit`/`offset`, `uid`/`name`/`class-name`, `where-used`, `show-*-rulebase` with `use-object-dictionary=True | False`) and invokes `FileReplayCliMock` (or `run-script` + `show-task`)
- **THEN** `FileReplayApiMock` SHALL return continuity-valid slices (`from`, `to`, `total`), resolve direct/indirect `where-used`, and inline `objects-dictionary` when `use-object-dictionary=False`
- **AND** `FileReplayApiMock` SHALL return Base64 `show-task` payloads and record per-command call counters
- **AND** `FileReplayCliMock` SHALL verify `vsenv` / `vsx stat -l` and `CTX%05d` `$FWDIR` guards before returning the raw CLI stdout for the target node and VSID

#### Scenario: SCN-ITEST-007-2 — Stateless read calls without SID continue reading published domain state

- **WHEN** read-only `FileReplayApiMock.api_call(...)` or `api_query(...)` is called with `sid=None`
- **THEN** `FileReplayApiMock` SHALL serve responses from the domain's published snapshot without failing authentication

#### Scenario: SCN-ITEST-007-3 — Replay mock enforces strict command-name validation parity with AMgmtClient

- **WHEN** `FileReplayApiMock.api_call(...)` or `api_query(...)` receives a malformed command (e.g., `"/show-hosts"`, `" show-hosts "`, `"SHOW-HOSTS"`, `"show-hosts/../publish"`, `"show-hosts?x=1"`) vs valid `"web_api/show-access-rulebase"` or `"/web_api/login"`
- **THEN** malformed commands SHALL raise `ValidationError` before mutating state or recording a valid command call, matching `AMgmtClient` validation
- **AND** valid `"web_api/"` / `"/web_api/"` prefixed commands SHALL normalize cleanly to the canonical lowercase hyphenated command name

### Requirement: Standalone Check Point Web API HTTPS Mock Server for Downstream Applications

**ID**: REQ-ITEST-008\
**Intent**: Allow downstream services and tests to run full real-HTTPS Check Point read/write workflows locally without a live lab.\
**Non-goals**: In-memory replay state isolation semantics (`REQ-ITEST-009`..`REQ-ITEST-014`).

The testing package SHALL provide an embeddable, CLI-runnable HTTPS mock server (`python -m arodonata.testing.mock_server`) sharing unified state with `FileReplayApiMock`, serving `/web_api/{cmd}` and `/__testing__/*` with `X-chkp-sid` enforcement and reset controls. It SHALL reject malformed or non-object JSON bodies with HTTP `400` (`generic_err_invalid_parameter`) before dispatch; empty bodies and valid JSON objects (including `publish` `{}`) keep existing semantics.

#### Scenario: SCN-ITEST-008-1 — Downstream application connects over HTTPS to localhost and syncs multi-domain dataset

- **GIVEN** `CheckPointReplayHttpServer` listening on `localhost:<port>`
- **WHEN** a client connects via real `AMgmtClient` TLS transport and logs in via `/web_api/login`
- **THEN** `/web_api/login` SHALL issue domain-bound `X-chkp-sid` tokens and `/web_api/show-domains` SHALL rewrite server `ipv4-address` fields to the bound host
- **AND** `/web_api/{cmd}` endpoints (`show-gateways-and-servers`, `show-hosts`, `show-groups`, `show-packages`, `show-access-rulebase`, `run-script`, `show-task`) SHALL return paginated raw domain datasets without rate-limit delays

#### Scenario: SCN-ITEST-008-2 — Downstream application executes stateful write workflows and resets state via CheckPointReplayHttpServer

- **WHEN** an HTTPS client logs in, runs mutating `/web_api/{cmd}` calls, and polls `/web_api/show-task` for async tasks (`publish`, `show-changes`, `verify-policy`, `install-policy`, `assign-global-assignment`, `assign-global-policy`, `run-script`)
- **AND** the client subsequently resets server state between test scenarios
- **THEN** `/web_api/{cmd}` SHALL enforce HTTP `401` (`generic_err_missing_required_header` or `generic_err_invalid_session_id`) on missing or invalid `X-chkp-sid`
- **AND** committed writes SHALL appear immediately across subsequent requests, and `snapshot_state()`, `restore_state()`, `reset()`, or opt-in `/__testing__/*` endpoints SHALL restore clean state

#### Scenario: SCN-ITEST-008-3 — Malformed and non-object JSON bodies are rejected with HTTP 400 without state mutation

- **GIVEN** an authenticated write session (valid `X-chkp-sid` binding) on `CheckPointReplayHttpServer`
- **WHEN** the client posts malformed JSON (e.g. `"{bad"`), a JSON array, or a JSON scalar (e.g. `[]`, `"str"`, `123`, `true`) to any `/web_api/{cmd}` (including `publish`) or `/__testing__/*` endpoint
- **THEN** the server SHALL respond with HTTP `400` (`generic_err_invalid_parameter`) without dispatching the command and without mutating replay state
- **AND** genuinely empty bodies (`""` or whitespace-only) and valid JSON object bodies (including `publish` with `{}`) SHALL continue to work exactly as before

### Requirement: Per-Session Staging Overlay and Read-Your-Own-Writes Isolation

**ID**: REQ-ITEST-009\
**Intent**: Emulate Check Point's copy-on-write work-session isolation, read-only guards, and cross-session object locks faithfully.\
**Non-goals**: Publish, discard, and adoption lifecycle transitions (`REQ-ITEST-010`).

`FileReplayApiMock` and `CheckPointReplayHttpServer` MUST isolate uncommitted write operations inside a copy-on-write per-`sid` staging overlay (`login`, `create_dedicated_session`, `/web_api/login`) until `publish`, while enforcing Check Point `"read-only": true` restrictions and cross-session object locks.

#### Scenario: SCN-ITEST-009-1 — Uncommitted mutations are visible to the mutating SID and isolated from other sessions

- **GIVEN** Session A (`sid_a`) mutating objects, groups, or rules without calling `publish`
- **WHEN** Session A (`sid_a`) and Session B (`sid_b`, a read-only session, or `sid=None`) read from that domain
- **THEN** reads with `sid_a` SHALL reflect all uncommitted mutations, while reads with `sid_b`, `"read-only": true`, or `sid=None` SHALL see only the last published domain state

#### Scenario: SCN-ITEST-009-2 — Read-only sessions and object locks reject conflicting write commands

- **WHEN** a `"read-only": true` session sends a write command, OR Session B edits or deletes a UID currently modified or deleted in uncommitted Session A
- **THEN** the emulator SHALL reject the read-only write with HTTP `400` (`err_validation_failed`)
- **AND** it SHALL reject Session B's conflicting edit with HTTP `400` (`generic_err_object_locked`)

### Requirement: Session Lifecycle, Adoption, Discard, and Change History Emulation

**ID**: REQ-ITEST-010\
**Intent**: Emulate Check Point session commit, discard, takeover, rotation, and `show-changes` history for end-to-end testing.\
**Non-goals**: Per-session staging overlay isolation (`REQ-ITEST-009`).

The emulator SHALL support `login`, `logout` / `logout_sid`, `set-session`, `take-over-session`, `switch-session`, `publish`, `discard`, `show-session`, `show-sessions`, `show-last-published-session`, and `show-changes` with atomic publish commits, rotation, rollback, and structured change deltas. Unsupported `show-changes` combinations (`limit`/`offset` in any mode; date ranges or staged `from-session` with `to-session`) SHALL be rejected fail closed with HTTP `400` `err_validation_failed`.

#### Scenario: SCN-ITEST-010-1 — Publish commits overlay atomically, rotates active work session, and records change history

- **WHEN** a write session calls `publish` (`{}` or `{"uid": <session_uid>}`)
- **THEN** the emulator SHALL apply the overlay atomically, update `show-last-published-session`, prepend the revision (`published-changes`, `number-of-published-changes`) to `show-sessions`, and record `show-changes` deltas
- **AND** it SHALL return a completed `tasks` response (`wait_for_task=True`) or pollable `task-id` (`wait_for_task=False`) and rotate `sid` to a fresh `"open"` session (`changes=0`, `locks=0`, `number-of-published-changes=0`, no `publish-time`)

#### Scenario: SCN-ITEST-010-2 — Discard, logout without publish, set-session, take-over-session, and switch-session manage uncommitted state

- **WHEN** a client executes `set-session`, `take-over-session` (`uid`, optional `disconnect-active-session`), `switch-session` (`uid`), `discard` (`{}` or `{"uid": <target_session_uid>}`), or `logout`/`logout_sid` before `publish`
- **THEN** `set-session` SHALL persist `name` and `description` in `show-session`, and session adoption SHALL transfer the overlay (invalidating disconnected active SIDs with HTTP `401` `generic_err_invalid_session_id`)
- **AND** `discard` (or clean `logout`) SHALL roll back uncommitted changes and release locks immediately, whereas `logout` on a dirty uncommitted session SHALL transition the session to `"disconnected"` while preserving object locks for Check Point parity

#### Scenario: SCN-ITEST-010-3 — Querying show-changes returns structured deltas for staged and published sessions

- **WHEN** `show-changes` queries a published session (`to-session`, optionally `from-session` for a published pair) or an uncommitted staged session (`to-session` only)
- **THEN** the emulator SHALL return `changes[]` items carrying `added-objects`, `modified-objects`, `deleted-objects`, `added-rules`, `modified-rules`, and `deleted-rules` directly (without an `.operations` wrapper)
- **AND** each bucket entry SHALL carry `old-object`, `new-object`, `field-changes`, `layer`, `package`, `rule-number`, and `old-rule-number` metadata
- **AND** it SHALL return a completed task (`wait_for_task=True`) or pollable `task-id` (`wait_for_task=False`)
- **AND** `from-date`/`to-date` together with `to-session`, and `from-session` together with a staged `to-session`, SHALL be rejected with HTTP `400` `err_validation_failed`
- **AND** `limit`/`offset` SHALL be rejected with HTTP `400` `err_validation_failed` in every mode, because session pagination is not emulated (generic pager / `api_query` pagination over `show-changes` is unsupported against the emulator)
- **AND** without `to-session`, `from-session` (range start), `from-date`, and `to-date` SHALL keep filtering the published delta history as before

### Requirement: Stateful Object, Service, and Group CRUD Operations

**ID**: REQ-ITEST-011\
**Intent**: Emulate Check Point CRUD semantics, validation errors, and unused-object cleanup across objects, services, and groups.\
**Non-goals**: Deletion blocking when references remain (`REQ-ITEST-012`) or rulebase CRUD (`REQ-ITEST-013`).

The emulator SHALL support `add-*`, `set-*`, `delete-*`, and singular `show-*` commands for `host`, `network`, `address-range`, `dns-domain`, `application-site`, `group`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, `service-other`, and `service-group`, plus `show-unused-objects` and `delete-unused-objects`. An explicit-`uid` `add-*` colliding with an existing UID in the request domain or `Global` files SHALL be rejected with `err_validation_failed` (HTTP `400`).

#### Scenario: SCN-ITEST-011-1 — CRUD lifecycle for network objects, services, and groups

- **WHEN** a write session creates, renames (`new-name`), updates (`set-*`, `members` full or `add`/`remove`, `groups`, `set-if-exists`), and deletes supported objects, services, or groups
- **THEN** the emulator SHALL enforce name uniqueness (`ignore-warnings` for value warnings), reject an explicit-`uid` `add-*` whose UID already exists in the request domain or `Global` files with `err_validation_failed`, keep bidirectional group memberships consistent, and return `generic_err_object_not_found` for unknown UIDs or names

#### Scenario: SCN-ITEST-011-2 — Unused object discovery and cleanup via show-unused-objects and delete-unused-objects

- **WHEN** `show-unused-objects` or `delete-unused-objects` runs (with optional object or group filters)
- **THEN** `show-unused-objects` SHALL return domain objects with zero references in groups, Access/NAT rules, or gateway interfaces
- **AND** `delete-unused-objects` SHALL delete only unreferenced local objects into the active staging overlay while leaving referenced and `Global` objects intact

### Requirement: Referential Integrity Enforcement on Object and Service Deletion

**ID**: REQ-ITEST-012\
**Intent**: Reproduce Check Point server-side deletion rejections accurately for decommission and rollback testing.\
**Non-goals**: Non-referenced object CRUD (`REQ-ITEST-011`).

The emulator MUST reject `delete-*` on any object, service, or group that is still referenced within the effective domain by any group, Access rule (enabled or disabled), NAT rule, or gateway interface topology.

#### Scenario: SCN-ITEST-012-1 — Deleting a referenced object, service, or group fails with Check Point validation error

- **WHEN** a write session calls `delete-host`, `delete-network`, `delete-address-range`, `delete-dns-domain`, `delete-application-site`, `delete-group`, or `delete-service-*`
- **AND** the target entity is still referenced by a group, Access rule, NAT rule, or gateway topology
- **THEN** the emulator SHALL reject the deletion with HTTP `400` and `generic_err_object_cannot_be_deleted` (with `blocking-errors` identifying referencers, compatible with `err_validation_failed`)
- **AND** the target entity SHALL remain intact

#### Scenario: SCN-ITEST-012-2 — Deleting an object succeeds after removing all group and rule references

- **WHEN** a workflow removes the target object from referencing groups (`set-group` with `members.remove`), removes it from multi-member rule cells or disables/deletes sole-member rules, and then calls `delete-*`
- **THEN** `delete-*` SHALL succeed once zero staged references remain in the session overlay

### Requirement: Access, HTTPS, Threat, and NAT Rulebase CRUD and Consistency

**ID**: REQ-ITEST-013\
**Intent**: Keep rule numbers, section bounds, `objects-dictionary`, `where-used`, and `show-objects` consistent across staged rulebase edits.\
**Non-goals**: MDSM `Global` domain write protection (`REQ-ITEST-014`).

The emulator SHALL support Access, HTTPS, Threat-prevention, and NAT rulebase, rule, and section CRUD, read-only `show-{access,https,threat}-layer(s)` with `inline-layer` references, and `verify-policy`/`install-policy` task simulation, automatically recomputing sequential rule numbers, section ranges, live `objects-dictionary`, `show-objects`, `show-object`, and `where-used`.

#### Scenario: SCN-ITEST-013-1 — Access rule, section, and read-only inline-layer reads maintain rule-numbers, section bounds, and objects-dictionary

- **WHEN** a write session executes Access rule/section CRUD or `show-{access,https,threat}-layer(s)` (including `inline-layer` references), toggles `enabled`, or patches rule cells via list replacement or `{"add": ..., "remove": ...}`
- **AND** rules are positioned via `position` / `new-position` (`"top"`, `"bottom"`, 1-based `rule-number`, `{"top": section}`, `{"bottom": section}`, `{"above": ref}`, `{"below": ref}`)
- **THEN** the emulator SHALL strip `"Any"` (`97aeb369-9aea-11d5-bd16-0090272ccb30`) on member addition, revert emptied cells to `"Any"`, and recompute sequential 1-based `rule-number`, section `from`/`to`, and layer `total`
- **AND** `show-access-rule`, `show-access-rulebase`, and `show-{access,https,threat}-layer(s)` SHALL reflect live `objects-dictionary` entries (or inline dicts for `use-object-dictionary=False`) and layer metadata, resolving built-in sentinels consistently with `arodonata.core.models.sentinels` (`6c488338-8eec-4103-ad21-cd461ac2c476` as `Policy Targets` / `Global` and `6c488338-8eec-4103-ad21-cd461ac2c473` as `Drop`)

#### Scenario: SCN-ITEST-013-2 — HTTPS, Threat-prevention, and NAT rulebase CRUD and policy verification/install tasks

- **WHEN** a write session runs `show-https-rulebase`, `show-threat-rulebase`, `https-rule`/`threat-rule` CRUD, or `verify-policy`/`install-policy`
- **AND** NAT rules/sections run with `"Original"`, `"Any"`, sentinel UIDs (`85c0f50f-6d8a-4528-88ab-5fb11d8fe16c` / `97aeb369-9aea-11d5-bd16-0090272ccb30`), names, or UIDs
- **THEN** the emulator SHALL store normalized sentinel/object UIDs, recompute rule numbers, section `from`/`to` bounds, and `objects-dictionary`
- **AND** it SHALL return updated `show-nat-rule` / `show-*-rulebase` data and Check Point task responses for `verify-policy` and `install-policy`

#### Scenario: SCN-ITEST-013-3 — Post-mutation reads stay consistent across where-used, show-objects, show-object, and inline rulebases

- **WHEN** any group membership or Access/NAT rule cell is mutated in a session overlay or published into domain state
- **THEN** subsequent `where-used` (direct and indirect), `show-objects`, `show-object`, singular `show-*`, and `show-*-rulebase` (`use-object-dictionary=True | False`) calls SHALL immediately reflect the updated references

### Requirement: MDSM Global Domain Visibility, Write Protection, and Policy Assignment

**ID**: REQ-ITEST-014\
**Intent**: Emulate MDSM `Global` object read visibility from local domains, local write refusal, and global policy assignments.\
**Non-goals**: Standalone single-domain object CRUD (`REQ-ITEST-011`).

In MDSM mode, `Global` domain entities SHALL be readable from local domain sessions and visible in rule references, whereas attempts to modify or delete `Global` objects or rules from a local domain session MUST fail with a realistic Check Point read-only / domain-ownership error, and `assign-global-assignment` / `assign-global-policy` SHALL be supported.

#### Scenario: SCN-ITEST-014-1 — Local domain queries resolve Global objects while bulk domain syncs remain domain-scoped

- **WHEN** a local domain (`Branch`, `Perimeter`) queries `show-object`, `show-objects`, singular `show-*`, `where-used`, or `show-*-rulebase` referencing `Global` entities
- **THEN** lookups and `objects-dictionary` SHALL resolve `Global` entities tagged with `"domain": {"uid": "uid-dom-global", "name": "Global", "domain-type": "global domain"}`
- **AND** bulk sync endpoints (`show-hosts`, `show-networks`, `show-groups`, `show-services-*`) SHALL remain scoped strictly to the queried local domain

#### Scenario: SCN-ITEST-014-2 — Local domain sessions cannot modify or delete Global objects or Global rules

- **WHEN** a write session opened on a local domain invokes `set-*` or `delete-*` on a `Global` object, service, group, or Global rule/layer
- **THEN** the emulator SHALL reject the mutation with HTTP `400` (`generic_err_object_read_only` / `err_validation_failed`) without modifying `Global` state
- **AND** a write session opened directly on `"Global"` MAY mutate unreferenced `Global` objects while still enforcing cross-domain referential integrity on deletion

#### Scenario: SCN-ITEST-014-3 — Global policy assignment emulates Check Point task execution and assignment metadata

- **WHEN** a client executes `assign-global-assignment` (or `assign-global-policy`) and `show-global-assignment` / `show-global-assignments`
- **THEN** the emulator SHALL update global assignment metadata for the specified `global-domains` and `dependent-domains`
- **AND** it SHALL return `{"tasks": [...]}` (`wait_for_task=True`) or pollable `task-id` metadata (`wait_for_task=False`)

### Requirement: Fast In-Memory State Snapshot, Restore, and Reset

**ID**: REQ-ITEST-015\
**Intent**: Reset emulator state between test cases in milliseconds without touching disk fixtures.\
**Non-goals**: Live lab revision revert (`REQ-ITEST-005`).

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL provide fast in-memory state snapshot, restore, and reset primitives so test suites roll back all domain mutations, active sessions, tasks, and attached CLI overrides between scenarios without re-reading or regenerating disk fixtures.

#### Scenario: SCN-ITEST-015-1 — Snapshot, restore, and reset roll back emulator and CLI state in milliseconds

- **WHEN** a test captures `snap = api_mock.snapshot_state()` (or `/__testing__/snapshot`), mutates domain state or `FileReplayCliMock` overrides, and calls `restore_state(snap)` or `reset()` (or `/__testing__/restore` / `/__testing__/reset`)
- **THEN** all published domain data, MDSM assignments, session bindings, work sessions, `show-changes` history, dynamic tasks, and CLI overrides SHALL revert cleanly in memory with zero disk I/O

### Requirement: SID-Redacted Call Auditing and OpenTelemetry Span Hygiene

**ID**: REQ-ITEST-016\
**Intent**: Give tests structured SID-redacted call logs, scan/global-safety assertions, and end-to-end OTel hygiene verification.\
**Non-goals**: Core telemetry attribute decorator implementation (`REQ-CLIENT-015`).

The emulator SHALL record `sid`-redacted call audit entries (`call_log`), expose test assertion helpers, and propagate provider-agnostic OpenTelemetry spans (`@traced`) without owning a global `TracerProvider` or leaking credentials or raw session IDs.

#### Scenario: SCN-ITEST-016-1 — Enriched call_log and assertion helpers verify domain safety and query efficiency

- **WHEN** tests run workflows against `FileReplayApiMock` or `CheckPointReplayHttpServer` and inspect `call_log` or `get_calls(...)`
- **AND** tests invoke `assert_no_global_mutations()`, `assert_no_full_object_scans()`, `assert_command_called(...)`, or `assert_command_not_called(...)`
- **THEN** every `call_log` entry SHALL record `mgmt_name`, `domain`, `command`, `is_mutating`, `sid_ref` (`"sid#..."`), `session_uid`, `read_only_session`, sanitized `payload`, `payload_summary`, `status_code`, `success`, and `error_code`
- **AND** `call_log` entries SHALL contain zero raw `sid`, `api-key`, or `password` values
- **AND** assertion helpers SHALL raise descriptive failures on any unexpected `Global` mutation or any full-table `show-hosts`, `show-networks`, `show-address-ranges`, or `show-groups` call regardless of pagination flags

#### Scenario: SCN-ITEST-016-2 — OpenTelemetry spans propagate over FileReplayApiMock and CheckPointReplayHttpServer without SID leakage

- **GIVEN** an external host test attaching `InMemorySpanExporter` to its own `TracerProvider`
- **WHEN** `ArodonataClient` runs E2E write, publish, and diff workflows over both `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **THEN** `@traced` spans SHALL record expected span names, `arodonata.*` attributes, and statuses without configuring any global `TracerProvider`
- **AND** zero occurrences of raw `sid`, `X-chkp-sid`, `api-key`, or `password` strings SHALL appear across all span names, attributes, events, and status descriptions

### Requirement: Progressive Runnable SDK Examples Catalog

**ID**: REQ-ITEST-017\
**Intent**: Document every major SDK capability with executable, lab-safe examples including authenticated ASGI MCP embedding.\
**Non-goals**: Core library runtime features covered in feature specs.

The repository SHALL provide a runnable `examples/` catalog demonstrating Arodonata v2 capabilities from basic cached queries to advanced multi-tenant contexts, CPCRUD, change reports, OpenTelemetry tracing, and ASGI MCP embedding, ensuring that embedded MCP examples enforce host or bearer authentication when write tools (`cpcrud=True` or `allow_write_api=True`) are enabled.

#### Scenario: SCN-ITEST-017-1 — Examples cover core and advanced v2 workflows with crash-safe lab guard

- **WHEN** a developer inspects or executes scripts in `examples/`
- **THEN** scripts `01`–`07` SHALL cover basic queries (`01`), search/query (`02`), gateway/VSX relationships (`03`), streaming sync (`04`), rulebases/numbering (`05`), session lifecycle (`06`), and contexts/`SessionOverlay` (`07`)
- **AND** scripts `08`–`14` SHALL cover CPCRUD apply (`08`) and inverse (`09`), change reports (`10`), OTel tracing (`11`), authenticated FastAPI MCP embedding (`12`), gateway topology/candidate matching (`13`), and IPv6 and dual-stack automation (`14`)
- **AND** all mutating examples SHALL wrap execution in `guarded_session` so target lab domains restore automatically on exit

### Requirement: Emulator Repository-Script CRUD and Permission Toggles

**ID**: REQ-ITEST-018\
**Intent**: Emulate Check Point repository-script lifecycle CRUD and session/permission enforcement offline cleanly alongside gateway route-collection scenarios.\
**Non-goals**: Gateway CPRID route-collection execution covered in `REQ-TOPO-018`.

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL implement per-domain `add-repository-script`, `show-repository-script`, `show-repository-scripts`, `set-repository-script`, and `delete-repository-script` inside uncommitted staging overlays until `publish`, honoring `allow_one_time_script`, `allow_repository_script`, and `manage_repository_scripts` permission flags.

#### Scenario: SCN-ITEST-018-1 — Emulator enforces repository-script CRUD isolation and permission toggles

- **WHEN** callers run `add/set/delete/show-repository-script(s)` or configure `allow_one_time_script`, `allow_repository_script`, or `manage_repository_scripts` on `FileReplayApiMock`
- **THEN** uncommitted script edits SHALL remain isolated to the writing session until `publish`
- **AND** disabling `manage_repository_scripts` or `allow_repository_script` SHALL reject restricted operations with Check Point permission errors

### Requirement: Replay Emulator Mutation Atomicity, Read-Only Session Guards, and Zero-Disk Reset

**ID**: REQ-ITEST-019\
**Intent**: Ensure the replay mock enforces Check Point `track` wire formats, rolls back failed entity/section mutations, blocks read-only `switch-session` aliasing, and resets strictly in memory.\
**Non-goals**: Base replay CRUD (`REQ-ITEST-011`, `REQ-ITEST-013`) or initial dataset generation (`REQ-ITEST-006`).

`FileReplayApiMock` SHALL enforce per-rulebase `track` wire types (`access` object vs `https`/`threat` string), roll back in-memory overlay mutations on failed entity/section `add`/`set` calls, reject `switch-session`/`set-session`/`discard`/writes on `read_only` bindings while rotating aliased SIDs, and capture clean domain baselines in memory before first mutation so `restore_state()` and `reset()` perform zero disk I/O.

#### Scenario: SCN-ITEST-019-1 — Replay emulator validates track wire types, rolls back failed mutations, and blocks read-only switch-session

- **GIVEN** a `FileReplayApiMock` instance with clean disk fixtures and active read-only and read-write sessions
- **WHEN** a caller sends invalid `track` wire types, triggers a validation error in entity/section `add`/`set`, invokes `switch-session` on a read-only session, or calls `restore_state()`/`reset()` after domain mutations
- **THEN** invalid `track` wire types and read-only `switch-session` calls SHALL be rejected with `err_validation_failed` (rotating any aliased SIDs on valid switches)
- **AND** failed entity/section mutations SHALL leave overlay state unchanged, and `restore_state()`/`reset()` SHALL execute zero disk fixture reads

### Requirement: Single-Pass Reference Collection for Unused Emulator Objects

**ID**: REQ-ITEST-020\
**Intent**: Eliminate quadratic per-object full rulebase and gateway scans in `find_unused_objects` and `delete_unused_objects` while preserving exact cascading fixed-point deletion semantics.\
**Non-goals**: Single-entity `collect_blocking_references` error detail formatting for direct `delete-*` calls (`REQ-ITEST-011`).

`FileReplayApiMock` unused-object inspection and cleanup (`find_unused_objects` and `delete_unused_objects`) SHALL compute referenced UIDs in a single pass per iteration via `collect_referenced_uids()` using O(1) membership lookups instead of scanning all rulebases and gateways for each candidate object.

#### Scenario: SCN-ITEST-020-1 — Unused object lookup and cascading deletion use single-pass reference sets cleanly

- **GIVEN** a mock domain containing referenced objects, nested group chains (`GroupA -> GroupB -> HostX`), rule/gateway references, and unreferenced objects
- **WHEN** `show-unused-objects` (`find_unused_objects`) and `delete-unused-objects` (`delete_unused_objects`) execute
- **THEN** `find_unused_objects()` SHALL scan rulebases and groups once via `collect_referenced_uids()` and return every truly unreferenced local object
- **AND** `delete_unused_objects()` SHALL preserve multi-pass cascading cleanup (removing parent groups first, then newly unreferenced child objects) using one single-pass reference scan per fixed-point iteration

### Requirement: Atomic Emulator Rollback, Aliased SID Rotation, Read-Only Disconnect Guard, and Zero-Disk Mutation Baselines

**ID**: REQ-ITEST-021\
**Intent**: Ensure failed section/group CRUD calls leave overlays clean, `switch-session` isolates aliased SIDs and read-only sessions cannot disconnect peers, and direct-mutation helpers keep `reset()`/`restore_state()` free of disk reads.\
**Non-goals**: Base replay fixture loading (`REQ-ITEST-008`) or rule CRUD semantics (`REQ-ITEST-012`).

`FileReplayApiMock` SHALL roll back failed section `set` and group `add`/`set` mutations atomically (including sibling reverse `groups` links), rotate aliased SIDs on valid `switch-session`, reject read-only `disconnect` calls targeting other sessions, and capture clean baselines before direct domain mutations.

#### Scenario: SCN-ITEST-021-1 — Atomic rollback on failed section set and cross-field group add/set mutations

- **GIVEN** a `FileReplayApiMock` write session executing `set-*-section` with an invalid `new-position` or `add-group`/`set-group` with valid `members` and invalid `groups`
- **WHEN** the command fails validation
- **THEN** original section order/name and all sibling entity `groups` lists in the overlay SHALL remain completely unchanged

#### Scenario: SCN-ITEST-021-2 — Switch-session SID rotation, read-only disconnect rejection, and zero-disk direct-mutation baseline capture

- **GIVEN** two active SIDs aliased onto the same work session, a read-only session invoking `disconnect` on another session UID, or direct `assign-global-assignment` / `update_gateway_interfaces` / `bump_published_session` mutations
- **WHEN** `switch-session`, read-only `disconnect`, or `reset()` / `restore_state()` runs
- **THEN** `switch-session` SHALL rotate other active SIDs onto fresh work sessions, read-only `disconnect` on foreign sessions SHALL fail with HTTP 400, and `reset()` / `restore_state()` SHALL perform zero disk fixture reads

### Requirement: Replay Emulator RBAC Parity, Group Locks, Protocol Guards, and Reference Consistency

**ID**: REQ-ITEST-022\
**Intent**: Align `FileReplayApiMock` and `CheckPointReplayHttpServer` strictly with Check Point session, RBAC, group, and command-validation semantics.\
**Non-goals**: Simulating Check Point SmartConsole GUI interactions or hardware blade licensing.

`FileReplayApiMock` MUST validate `manage_repository_scripts` (`"write"`, `"read"`, `"none"`), restore constructor RBAC flags on `reset()`, enforce group non-self-containment and cross-session parent locks, use `DROP_UID` for default access-rule tracking, and share rulebase reference-column constants. `CheckPointReplayHttpServer` MUST return JSON HTTP 400 on malformed command names, and policy verification/installation MUST enforce session and domain guards.

#### Scenario: SCN-ITEST-022-1 — Constructor RBAC preservation, group lock/cycle checks, DROP_UID track, and shared ref columns

- **GIVEN** `FileReplayApiMock` configured with custom RBAC flags or `reset()`, group `add`/`set` self-containment or cross-session parent edits, a Drop access rule, or `where-used` on an Access `content` column
- **WHEN** `reset()`, group CRUD, access-rule creation, or `where-used` runs
- **THEN** `manage_repository_scripts` SHALL validate `"write"`/`"read"`/`"none"` and `reset()` SHALL restore constructor flags
- **AND** self-referential groups SHALL fail, cross-session parent locks SHALL block concurrent updates, Drop rules SHALL default to `None` track via `DROP_UID`, and `where-used` SHALL use shared projection reference columns

#### Scenario: SCN-ITEST-022-2 — JSON 400 on malformed commands and session/domain guards on verify/install-policy

- **GIVEN** a malformed command sent to `CheckPointReplayHttpServer` or a `verify-policy`/`install-policy` call on a locked, dirty, cross-domain, or read-only `FileReplayApiMock` session
- **WHEN** the HTTP server dispatches the command or `handle_verify_or_install_policy()` evaluates the session
- **THEN** malformed command names SHALL return Check Point JSON HTTP 400 instead of unhandled HTTP 500
- **AND** `verify-policy` and `install-policy` SHALL enforce open-session, same-domain, zero-uncommitted-changes, and write-session guards consistently

### Requirement: Clean-Install Testing Imports, Change-Delta Inline-Layer Parity, and Example Guard Fix

**ID**: REQ-ITEST-023\
**Intent**: Keep arodonata.testing usable without undeclared platformdirs, align emulator show-changes inline-layer resolution, and fix example teardown error handling.\
**Non-goals**: Adding platformdirs as a mandatory runtime dependency unless fallback is insufficient (`REQ-ITEST-006`).

Importing `arodonata.testing` and running `mock_server` MUST succeed in clean wheel installs without `platformdirs` installed by falling back to standard library XDG/home cache paths. Emulator `show-changes` delta computation MUST share `_emulator_projection` constants and resolve `inline-layer` references cleanly, and `examples/_session_guard.py` MUST read `ApiCallResult.error_code` on revert failures.

#### Scenario: SCN-ITEST-023-1 — arodonata.testing imports cleanly without platformdirs installed

- **GIVEN** a non-editable environment where `platformdirs` is unavailable
- **WHEN** a test imports `arodonata.testing` (`FileReplayApiMock`) or resolves the dataset cache directory
- **THEN** import and default cache directory resolution SHALL succeed using standard-library cache paths without `ModuleNotFoundError`

#### Scenario: SCN-ITEST-023-2 — Emulator show-changes resolves inline-layer and session guard handles revert failure

- **GIVEN** an access or HTTPS rule `inline-layer` update queried via `show-changes` in `FileReplayApiMock`, or a failed `revert-to-revision` `ApiCallResult` in `examples/_session_guard.py`
- **WHEN** `compute_session_delta()` or `_restore_to_baseline()` executes
- **THEN** `show-changes` deltas SHALL emit resolved `{uid, name, type}` summaries for `inline-layer`
- **AND** `_restore_to_baseline()` SHALL inspect `result.error_code` without raising `AttributeError`

### Requirement: Fork-Baseline Staged Change Diffing Under Concurrent Publishes

**ID**: REQ-ITEST-024\
**Intent**: Ensure the stateful replay emulator's `show-changes` delta for uncommitted staged sessions reflects only that session's own mutations relative to its fork baseline rather than concurrent published changes.\
**Non-goals**: Altering `handle_publish` rebase semantics (`REQ-ITEST-010`).

When computing `show-changes(to-session=<uid>)` for an uncommitted staged write session in `FileReplayApiMock`, the emulator MUST diff the session's overlay against its captured fork `base_snapshot` (when present) rather than live published `_domain_data`.

#### Scenario: SCN-ITEST-024-1 — Concurrent publish does not fabricate bogus deletions in another staged session's show-changes

- **GIVEN** Session A stages a new host in domain `"Branch"` (capturing `base_snapshot`) and Session B concurrently adds and publishes a different host in `"Branch"`
- **WHEN** `show-changes(to-session=<session_a_uid>)` is invoked against `FileReplayApiMock`
- **THEN** the returned delta SHALL report only Session A's added host and SHALL NOT report Session B's concurrently published host as deleted

### Requirement: Mandatory CI Quality Gates and Scope-Checked Lab Guard Recovery

**ID**: REQ-ITEST-025\
**Intent**: Ensure pull requests and pushes to `master_v2` execute all mandatory code, coverage, and doc-sync quality gates and that crash-recovery lab guards never revert an unintended management server or domain scope.\
**Non-goals**: Local integration lock serialization (`REQ-ITEST-004`) or baseline revision error-code parsing (`REQ-ITEST-023`).

CI SHALL run ruff, strict mypy, unit tests, coverage floors (90%/85%), NotebookLM/plugin determinism, and OpenSpec validation. `guarded_session()` SHALL persist its `(mgmt_name, domains)` scope in recovery state, reject mismatched or untagged records, and fail closed on baseline-capture failure: a failed `show-last-published-session`, non-object payload, or missing/empty `uid` SHALL abort before yield or state persistence; teardown never deletes recovery state without a valid baseline.

#### Scenario: SCN-ITEST-025-1 — CI workflow executes lint, typecheck, unit, coverage, and doc-sync determinism gates

- **GIVEN** the repository GitHub Actions workflow targeting `master_v2` pushes and pull requests
- **WHEN** the workflow definition is validated
- **THEN** it SHALL run `ruff check`, `ruff format --check`, `mypy src`, `./pytest.sh`, `./pytest.sh cov`, and a `build_notebooklm_docs.py` determinism diff check in addition to markdownlint and OpenSpec validation
- **AND** `pytest.sh` bucket dispatch SHALL delegate `int-1..int-7` through a single `run_bucket()` helper with local variable scoping

#### Scenario: SCN-ITEST-025-2 — Lab guard recovery fails closed on mismatched management server or domain scope

- **GIVEN** an existing `guarded_session()` baseline recovery file recorded for `(mgmt_a, ["DomainA"])` or missing scope metadata
- **WHEN** `guarded_session()` or its CLI entry point starts for `(mgmt_b, ["DomainB"])` or `(mgmt_a, ["DomainC"])`
- **THEN** recovery SHALL refuse with an error naming the recorded scope instead of reverting foreign domains against the wrong management server
- **AND** when the recorded scope matches the requested `(mgmt_name, domains)`, recovery SHALL restore the baseline and keep protecting the requested domains through exit

#### Scenario: SCN-ITEST-025-3 — Guarded-session baseline capture fails closed before yield and state removal

- **GIVEN** `examples/_session_guard.py` running for `(mgmt_name, domains)` where `show-last-published-session` fails, returns a non-object payload, or omits a non-empty `uid`
- **WHEN** `guarded_session()` or the CLI entry point captures the baseline
- **THEN** it SHALL raise `RuntimeError` aborting before yielding control to example code and before persisting `STATE_FILE`
- **AND** `_restore_to_baseline()` SHALL refuse to silently skip a baseline entry with an empty `uid`, and the recovery state file SHALL never be unlinked unless every baseline `uid` is valid and restoration completed
- **AND** a deterministically refused legacy baseline (empty `uid` entry) SHALL be quarantined by renaming `STATE_FILE` aside – never deleted – before re-raising, so the next run captures a fresh baseline instead of deadlocking, while transient capture failures during restore preserve `STATE_FILE` for retry

### Requirement: Replay Application-Site Group Parity and Documentation-to-Code Synchronization

**ID**: REQ-ITEST-026\
**Intent**: Ensure the replay emulator mirrors Check Point application-site group/category semantics and prevent governance/capability doc drift.\
**Non-goals**: Rewriting historical archived proposals or introducing new MkDocs theme plugins.

`FileReplayApiMock` SHALL enforce name conflicts, `where-used`, deletion referential integrity, unused-object detection, and parent `groups` membership for `application-site-group` and `application-site-category`, and repository documentation SHALL remain synchronized with the shipped database table count, MCP tool count, and security middleware names.

#### Scenario: SCN-ITEST-026-1 — Replay emulator enforces name conflicts, where-used, deletion references, unused cleanup, and parent group membership for application-site groups and categories

- **GIVEN** a `FileReplayApiMock` containing an `application-site`, `application-site-category`, and `application-site-group`
- **WHEN** `add-application-site-group(set-if-exists=True)`, `add-application-site(groups=[...])`, `where-used`, `delete-application-site`, or `delete-unused-objects` is invoked
- **THEN** duplicate names and `set-if-exists` conflicts SHALL be detected across `application-site-group` and `application-site-category`
- **AND** `where-used`, deletion blocking, unused filtering, and parent `groups` resolution SHALL recognize `application-site-group` memberships

#### Scenario: SCN-ITEST-026-2 — Documentation table counts, MCP tool counts, and security docstrings stay synchronized with shipped code

- **GIVEN** the repository's 18 `arodonata_*` tables, 20 MCP tools (`15` core + `5` CPCRUD), and `MCPBearerAuthMiddleware` implementation
- **WHEN** documentation, governance files, and doc-parity tests are evaluated
- **THEN** `docs/CAPABILITIES.md`, `docs/architecture/database-schema.md`, `README.md`, `AGENTS.md`, and generated `docs-notebooklm/*` bundles SHALL match the shipped table count, tool count, CI gates, and middleware symbols with zero drift

### Requirement: Hardened Embedded MCP Example, Atomic Lab Guard Locking, Replay Parity, and CI Supply-Chain Controls

**ID**: REQ-ITEST-027\
**Intent**: Eliminate hardcoded credentials and header-spoofed principals in `examples/12_mcp_embedded.py`, prevent concurrent clobbering of `examples/_session_guard.py`, enforce domain isolation and test-control token strictness in testing doubles, and harden CI workflows.\
**Non-goals**: Changing live lab integration test topology (`REQ-ITEST-011`..`REQ-ITEST-016`).

`examples/12_mcp_embedded.py` SHALL require `ACME_HOST_API_KEY`, verify it in constant time, binding principals to the credential; `examples/_session_guard.py` SHALL write state atomically (`0600`/`0700`, symlink-safe) under locking; replay `show-session`/`show-changes` SHALL enforce domain binding; workflows SHALL use least-privilege permissions, SHA-pinned actions. The guard's discard sweep SHALL exclude its own session by the `show-session`-resolved `uid` on the guard SID, never the raw SID.

#### Scenario: SCN-ITEST-027-1 — Embedded MCP example fails fast without ACME_HOST_API_KEY and lab guard writes atomically under lock

- **GIVEN** `examples/12_mcp_embedded.py` invoked without `ACME_HOST_API_KEY` (or with valid credential mapping) and `examples/_session_guard.py` writing state under concurrent runs
- **WHEN** the example authenticates or `_write_state_file()` / `guarded_session()` executes
- **THEN** `examples/12_mcp_embedded.py` SHALL fail fast without a hardcoded default token, compare bearer tokens with `hmac.compare_digest`, derive principal from the credential rather than `X-Client-ID`, and default `cpcrud=False`
- **AND** `examples/_session_guard.py` SHALL write state atomically (`0700` dir, `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` temp file + `os.replace`), guard concurrent runs with an advisory lock/PID check, and handle `JSONDecodeError` fail-closed
- **AND** `_discard_open_sessions()` SHALL resolve the guard session's own `uid` via `show-session` on the guard SID and exclude that `uid` from discard (fail-safe: when `show-session` cannot resolve the `uid`, it SHALL log a warning and rely on the zero-changes/zero-locks filter rather than comparing `uid` to the raw SID)

#### Scenario: SCN-ITEST-027-2 — Replay emulator show-session/show-changes enforce domain binding and mock_server honors --test-control-token

- **GIVEN** a SID bound to domain `"Branch"` calling `show-session` or `show-changes` for a staged session in `"Corp"`, OR `mock_server` started with `--enable-test-control --test-control-token <tok>`
- **WHEN** the replay endpoint or `/__testing__/*` authorization executes
- **THEN** `resolve_session_by_uid()` and `handle_show_changes()` SHALL reject cross-domain bindings with `generic_err_object_not_found`
- **AND** `_authorize_testing_request()` SHALL require `X-Arodonata-Test-Token` without falling back to `X-chkp-sid` whenever `--test-control-token` is configured (and warn on non-loopback `--enable-test-control` binds)
- **AND** the test-control token comparison SHALL be byte-safe: a non-ASCII `X-Arodonata-Test-Token` SHALL be rejected with HTTP `401` `generic_err_invalid_credentials` (UTF-8-encoded operands to `hmac.compare_digest`) instead of raising `TypeError` (HTTP `500`)

#### Scenario: SCN-ITEST-027-3 — GitHub Actions workflows enforce least-privilege job permissions, SHA pinning, and locked uv sync

- **GIVEN** `.github/workflows/docs.yml` and `.github/workflows/specs.yml`
- **WHEN** CI workflow permissions, action references, and dependency installation commands are inspected
- **THEN** `docs.yml` SHALL restrict workflow-level permissions to `contents: read` and grant `pages: write` / `id-token: write` only on `deploy`
- **AND** both workflows SHALL pin `uses:` references to full 40-char commit SHAs and pass `--locked` to `uv sync`

### Requirement: Live-Lab API and CLI Replay Fidelity and Example Domain Normalization

**ID**: REQ-ITEST-028\
**Intent**: Keep offline replay fixtures and SDK examples faithful to real R81.20–R82.20 Check Point platforms and environment variable conventions.\
**Non-goals**: Requiring live Check Point lab connectivity for unit test suites (`REQ-ITEST-006`).

The `arodonata.testing` dataset and `FileReplayApiMock` SHALL emulate live R81.20–R82.20 shapes (ElasticXL `simple-gateway`, unlinked VSNext VGWs, `vs_slot_obj`, Virtual Switch, `*_dls`, `CPVersion` dicts, member-only Sync, `show-global-domain` selector validation, and `proto 7`/R81.20/R82+/IPv6/`VSID 500`/kernel-noise CLI fixtures), and `examples/03_gateway_relationships.py` SHALL normalize `EXAMPLE_DOMAIN=""` to `None`.

#### Scenario: SCN-ITEST-028-1 — Live-Lab Platform API Shapes in Replay Dataset

- **GIVEN** the deterministic dataset generated by `arodonata.testing`
- **WHEN** dataset fixtures are loaded or served via `FileReplayApiMock`
- **THEN** the dataset SHALL include ElasticXL (`hardware="ElasticXL"`), unlinked VSNext VGWs, cross-domain `vs_slot_obj` records, a `Virtual Switch`, Domain Log Server (`*_dls`), `show-mdss` `CPVersion` dicts, and ClusterXL member-only Sync interfaces

#### Scenario: SCN-ITEST-028-2 — Realistic CLI Outputs and `show-global-domain` Selector Validation

- **GIVEN** `FileReplayApiMock` handling Management API and gateway CLI replay requests
- **WHEN** `show-global-domain` is invoked with `{}` OR CLI route collection queries R81.20, R82+, VSX, ElasticXL, and VSNext targets
- **THEN** `FileReplayApiMock` SHALL reject empty `show-global-domain` payloads matching Check Point MDS behavior
- **AND** CLI fixtures SHALL emit realistic `proto 7`, R81.20 `via 0.0.0.0`, R82+ `cost None`, IPv6 routes, wrapped IPv6 BGP peers, `VSID 500`, and VSX kernel-only internal subnet lines

#### Scenario: SCN-ITEST-028-3 — Empty `EXAMPLE_DOMAIN` Normalization in Example 03

- **GIVEN** `EXAMPLE_DOMAIN=""` set in the environment or `.env.lib`
- **WHEN** `examples/03_gateway_relationships.py` resolves `target_domain`
- **THEN** an empty string SHALL normalize to `None` so `get_gateways(domain=None)` queries all cached domains instead of filtering by `domain=""`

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

### Requirement: Manual Lab Selection, Help Output, and Fast Read-Write Smoke Runner

**ID**: REQ-ITEST-032\
**Intent**: Give operators self-documenting CLI lab selection, rich help on invalid inputs, and a fast read-write smoke regression target.\
**Non-goals**: Read-only bucket 8 runner targets (`REQ-ITEST-001`) or profile precedence internals (`REQ-ITEST-003`).

The `./pytest.sh` runner SHALL accept `--lab <profile>` (or `--lab=<profile>`) to set `ARODONATA_LAB`, print complete usage including valid targets and available `.env.lab.*` profiles on `--help`/`-h`/`help` or invalid arguments, and provide `./pytest.sh int-smoke-rw` for fast read-write core regression checks.

#### Scenario: SCN-ITEST-032-1 — Manual --lab option selects target lab profile for integration runs

- **WHEN** `./pytest.sh --lab <profile> <mode>` (or `./pytest.sh <mode> --lab=<profile>`) is invoked
- **THEN** the runner SHALL export `ARODONATA_LAB=<profile>` before launching pytest
- **AND** invoking `--lab` without a profile value SHALL print usage help to `stderr` and exit with code `2`

#### Scenario: SCN-ITEST-032-2 — Help flag and invalid parameters print full usage with valid modes and available lab profiles

- **WHEN** `./pytest.sh --help`, `./pytest.sh -h`, `./pytest.sh help`, or `./pytest.sh <invalid-arg>` is executed
- **THEN** `--help`/`-h`/`help` SHALL exit with code `0` and print all valid modes (`unit`, `cov`, `int-1`..`int-8`, `int-full`, `int-inventory`, `int-ro`, `int-smoke-rw`) and discovered `.env.lab.*` profiles
- **AND** any invalid mode or flag SHALL exit with code `2` and print both the `Valid:` summary and full usage help to `stderr`

#### Scenario: SCN-ITEST-032-3 — Fast int-smoke-rw target runs core auth, session, CPCRUD, publish/revert, and throttle-retry tests

- **WHEN** `./pytest.sh int-smoke-rw` is executed against a read-write lab profile
- **THEN** it SHALL run `b1/test_auth.py`, `b1/test_session_lifecycle.py`, `b2/test_cpcrud_live.py`, `b3/test_publish_revert.py`, and `b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal` in one session

### Requirement: Live Negative Auth, TLS Pinning, and Invalid-Domain Login Regression Tests

**ID**: REQ-ITEST-033\
**Intent**: Verify live authentication, TLS trust pinning, and domain-login error handling fail fast without poisoning cached sessions.\
**Non-goals**: Read-only API-key-only lab profiles lacking user credentials (`REQ-ITEST-029`).

Bucket 1 (`tests/integration/b1/test_auth.py`) SHALL verify against a live Check Point MDSM that invalid API keys raise `InvalidCredentialsError` without throttle backoff, mismatched pinned TLS fingerprints raise `ServerIdentityError`, and logins targeting a non-existent domain fail cleanly without corrupting `sid_cache`.

#### Scenario: SCN-ITEST-033-1 — Invalid API key fails fast with InvalidCredentialsError without login-throttle backoff

- **GIVEN** an `ArodonataClient` configured with a malformed or revoked `api_key`
- **WHEN** `create_dedicated_session()` or `api_call()` executes against the live MDSM
- **THEN** it SHALL raise `InvalidCredentialsError` in under `30s` without sleeping for the login throttle window

#### Scenario: SCN-ITEST-033-2 — Mismatched pinned TLS fingerprint fails fast with ServerIdentityError

- **GIVEN** an `ArodonataClient` configured with `tls_trust="pinned"` and a non-matching SHA-256 certificate fingerprint
- **WHEN** a live API call executes
- **THEN** it SHALL fail immediately with `ServerIdentityError`

#### Scenario: SCN-ITEST-033-3 — Login targeting a non-existent domain fails cleanly without poisoning sid_cache

- **GIVEN** a valid `api_key` and a non-existent domain name
- **WHEN** `create_dedicated_session()` or `api_call()` targets that domain
- **THEN** the call SHALL fail cleanly without persisting an invalid entry in `sid_cache` for valid domains

### Requirement: Live IPv6/Dual-Stack CPCRUD, DNS-Domain Reuse, and HA Multi-MDS Deduplication Tests

**ID**: REQ-ITEST-034\
**Intent**: Cover live read-write IPv6/dual-stack CPCRUD, dns-domain shorthand reuse, application-site opt-in, and HA Multi-MDS deduplication.\
**Non-goals**: Read-only inventory and topology checks (`REQ-ITEST-030`, `REQ-ITEST-031`).

Live read-write suites (`b2` and `b4`) SHALL verify IPv6 and dual-stack CPCRUD (`service-icmp6`, RFC-5952 reuse, dual-stack upgrade, `inverse()` rollback), `dns-domain` reuse with `CustomName:Value` shorthand and `application-site` opt-in, and HA Multi-MDS peer domain deduplication across `API_MGMT` and `API_MGMT_STANDBY`.

#### Scenario: SCN-ITEST-034-1 — Live CPCRUD creates, reuses via RFC-5952, upgrades to dual-stack, and inversely rolls back IPv6 objects and service-icmp6

- **GIVEN** a read-write sandbox domain on the live MDSM
- **WHEN** `cpcrud.apply()` runs IPv6 `host`, `network`, `address-range`, `service-icmp6`, RFC-5952 alias reuse, IPv4-to-dual-stack host upgrade, and `cpcrud.inverse()` rollback
- **THEN** all operations SHALL succeed and leave the domain restored via inverse rollback and baseline revert

#### Scenario: SCN-ITEST-034-2 — Live CPCRUD verifies dns-domain reuse, CustomName:Value shorthand, and application-site opt-in object types

- **GIVEN** a read-write sandbox domain and `ARODONATA_DEFAULT_OBJECT_TYPES` configuration
- **WHEN** `cpcrud.plan()`/`apply()` creates and reuses `dns-domain` objects (including `CustomName:Value` shorthand) and refreshes `application-site` objects with opt-in defaults
- **THEN** `dns-domain` reuse and `CustomName:Value` resolution SHALL succeed and `application-site` refresh SHALL honor opt-in configuration

#### Scenario: SCN-ITEST-034-3 — Live HA Multi-MDS client deduplicates peer domains across primary and standby MDS servers

- **GIVEN** `.env.lab.home` configuring both `API_MGMT` and `API_MGMT_STANDBY`
- **WHEN** an `ArodonataClient` initialized with both servers calls `get_domains(include_global=True)` with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be returned once without peer duplicates and `show-global-domain` with `{"name": "Global"}` SHALL succeed

### Requirement: Replay Inline Bundle Run-Script Parity, Override State Isolation, Show-Changes Range Domain Binding, and Bucket 8 Doc Parity

**ID**: REQ-ITEST-035\
**Intent**: Fix `FileReplayApiMock` failures and state leaks on inline `GatewayCommandBundle` `run-script` and `show-changes` range queries, and align integration testing documentation with Bucket 8 and runner targets.\
**Non-goals**: Adding new integration buckets beyond `b1..b8` (`REQ-ITEST-001`, `REQ-ITEST-029`).

`FileReplayApiMock` SHALL execute inline `===ARODONATA_EXEC_BUNDLE_START===` `run-script` payloads without `UnboundLocalError`, include `_bundle_overrides` and `_sgm_command_overrides` in `snapshot_state()` / `restore_state()` / `reset()`, enforce domain binding on `handle_show_changes()` range queries, and align specification/README/testing documentation with `tests/integration/b1..b8` and `int-8` / `int-inventory` / `int-ro` / `int-smoke-rw`.

#### Scenario: SCN-ITEST-035-1 — FileReplayApiMock handles inline bundle run-script and snapshots/resets CLI overrides cleanly

- **GIVEN** a replay harness exercising `collect_gateway_commands(..., transports=["cprid"], cprid_script_mode="inline")` and mutating `_bundle_overrides` / `_sgm_command_overrides` between `snapshot_state()` and `restore_state()` or `reset()`
- **WHEN** `handle_run_script()` executes and `FileReplayApiMock` restores or resets state
- **THEN** `handle_run_script()` SHALL resolve inline bundle output cleanly without raising `UnboundLocalError` for `m_vsid`
- **AND** `snapshot_state()`, `restore_state()`, and `reset()` SHALL restore/clear `_bundle_overrides` and `_sgm_command_overrides` without cross-test leaks

#### Scenario: SCN-ITEST-035-2 — handle_show_changes enforces domain binding on range queries and docs reflect Bucket 8

- **GIVEN** a `FileReplayApiMock` session bound to Domain A calling `show-changes` with a range (`from-date`/`from-session`, without `to-session`) on Domain B
- **WHEN** `handle_show_changes()` processes the request
- **THEN** it SHALL return `generic_err_object_not_found` (HTTP `404`), matching `to-session` domain-binding guards
- **AND** `openspec/specs/integration-testing-and-examples/spec.md`, `README.md`, and `docs/development/testing.md` SHALL reflect `b1..b8`, `int-8`, `int-inventory`, `int-ro`, and `int-smoke-rw`

### Requirement: Schema-Gated Replay Mock Requests

**ID**: REQ-ITEST-036\
**Intent**: Make `FileReplayApiMock` reject the same malformed requests a real Check Point Management API server rejects, so request-contract drift fails in the zero-network unit gate.\
**Non-goals**: Validating response shapes or server-mode behavior such as standalone SMS (owned by the separate server-profiles change).

`FileReplayApiMock` SHALL validate every request against the bundled versioned Check Point API schema for its configured API version before dispatch and SHALL return a failed `ApiCallResult` without mutating state when the request is schema-invalid. Commands outside the schema SHALL be served only when listed in the published mock-extension registry. `show-api-versions` SHALL report the configured API version.

#### Scenario: SCN-ITEST-036-1 — Unknown request parameter is rejected like a live server

- **GIVEN** a `FileReplayApiMock` with default settings and an authenticated session
- **WHEN** `show-sessions` is called with a `from` parameter
- **THEN** the result SHALL have `success=False`, HTTP status `400`, and a message containing `Unrecognized parameter [from]`
- **AND** the mock's session and domain state SHALL be unchanged

#### Scenario: SCN-ITEST-036-2 — Missing required selector or credential is rejected

- **GIVEN** a `FileReplayApiMock` with default settings
- **WHEN** `login` is called without `password` or `api-key`, or `show-global-domain` is called without `uid` or `name`
- **THEN** each call SHALL return `success=False` with HTTP status `400`
- **AND** no session identifier SHALL be issued for the rejected `login`

#### Scenario: SCN-ITEST-036-3 — Commands outside the schema require a registry entry

- **GIVEN** a command name that is absent from the Check Point API schema
- **WHEN** it is sent to `FileReplayApiMock`
- **THEN** it SHALL be served only if the mock-extension registry lists it with a justification
- **AND** an unlisted command SHALL return `generic_err_command_not_recognized`

#### Scenario: SCN-ITEST-036-4 — Reported API version matches the validated version

- **GIVEN** a `FileReplayApiMock` constructed with `api_version="v1.9"`
- **WHEN** `show-api-versions` is called and a `v2.2`-only field is sent on a later request
- **THEN** `current-version` SHALL be `1.9`
- **AND** the later request SHALL be rejected as unsupported in that version

#### Scenario: SCN-ITEST-036-5 — Lenient mode preserves legacy behavior for one release

- **GIVEN** a `FileReplayApiMock` constructed with `enforce_api_contract=False`
- **WHEN** a schema-invalid request is sent
- **THEN** the mock SHALL dispatch it as before this change
- **AND** construction SHALL emit a `DeprecationWarning` naming the removal release

### Requirement: Contract-Checking Wrapper for Custom ApiPort Test Doubles

**ID**: REQ-ITEST-037\
**Intent**: Extend request-contract validation to hand-written `ApiPort` doubles, which carry most SDK-to-API traffic in the unit suite, and stop new unchecked doubles from appearing.\
**Non-goals**: Rewriting every existing double in one change; grandfathered doubles are tracked by the baseline.

`arodonata.testing` SHALL validate every wrapped `api_call`/`api_query` against the versioned schema, record violations and fail the owning test at teardown; direct `ContractCheckingApiPort` instances self-register process-wide (self-tests drain via `acknowledge_violations()`). The gate SHALL fail any `api_call` double class not verifiably wrapped via `contract_checked(...)`/`ContractCheckingApiPort(...)`/an approved helper and not per-class baselined with justification, or on stale entries.

#### Scenario: SCN-ITEST-037-1 — Violation fails the test even when the SDK swallows the error

- **GIVEN** a hand-written `ApiPort` double wrapped by the contract-checking wrapper, whether via the `contract_checked` fixture or by directly constructing `ContractCheckingApiPort(...)`
- **WHEN** SDK code under test sends a schema-invalid request and catches the resulting error
- **THEN** the violation SHALL be recorded with command, field, issue code, and API version
- **AND** the test SHALL fail at teardown listing every recorded violation, including violations on directly constructed instances that the SDK swallowed

#### Scenario: SCN-ITEST-037-2 — Valid traffic passes through unchanged

- **GIVEN** a wrapped `ApiPort` double returning canned results
- **WHEN** the SDK sends only schema-valid requests
- **THEN** each call SHALL reach the double with identical arguments and return its result unchanged
- **AND** no violation SHALL be recorded

#### Scenario: SCN-ITEST-037-3 — New unwrapped double fails the repository gate

- **GIVEN** a new test module defining one or more classes with an `api_call` coroutine that are not verifiably wrapped (even when other doubles in the same module are wrapped or the module imports the wrapper anywhere) and are not listed per-class in the baseline
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero naming each unwrapped module and double class

#### Scenario: SCN-ITEST-037-4 — Baseline can only shrink

- **GIVEN** a baseline entry for a module whose doubles are now wrapped or removed
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero until the stale entry is deleted from the baseline

### Requirement: Session-Identifier Leak Guard for the Unit Suite

**ID**: REQ-ITEST-038\
**Intent**: Turn the rule that session identifiers never appear in logs, errors, or reports into a check applied to every unit test instead of to selected call sites.\
**Non-goals**: Scanning live integration runs, whose identifiers are not known in advance.

The unit test gate SHALL fail any test during which a session identifier issued by `FileReplayApiMock` appears in captured log output. A test SHALL be exempt only through an explicit marker carrying a reason. `redact_sid()` SHALL remove every supplied known identifier from arbitrary text, and SDK results and errors produced under `persist_sid_cache=True` and `False` SHALL be equally free of identifiers.

#### Scenario: SCN-ITEST-038-1 — Logged mock session identifier fails the test

- **GIVEN** a unit test that causes SDK code to log a session identifier issued by `FileReplayApiMock`
- **WHEN** the test finishes
- **THEN** the test SHALL be reported as failed with the offending log record identified

#### Scenario: SCN-ITEST-038-2 — Exemption requires an explicit reason

- **GIVEN** a test that must handle raw identifiers and carries the exemption marker
- **WHEN** the marker has no reason text
- **THEN** test collection SHALL fail

#### Scenario: SCN-ITEST-038-3 — Redaction removes every known identifier from arbitrary text

- **GIVEN** arbitrary text with any number of known session identifiers embedded at arbitrary positions
- **WHEN** `redact_sid(text, known_sids)` is applied
- **THEN** no known identifier SHALL remain as a substring of the result

#### Scenario: SCN-ITEST-038-4 — Persisted and in-memory SID modes behave identically

- **GIVEN** the same sequence of read, failed-credential, and cleanup operations run with `persist_sid_cache=True` and with `persist_sid_cache=False`
- **WHEN** results, raised error types, and rendered error messages are compared
- **THEN** they SHALL be equal between the two modes
- **AND** neither mode SHALL expose a session identifier

### Requirement: Deterministic and Reproducible Property-Based Tests

**ID**: REQ-ITEST-039\
**Intent**: Keep generated-input tests compatible with a mandatory zero-network gate that must not flake.\
**Non-goals**: Long randomized soak runs, which stay opt-in.

Property-based tests SHALL run as part of the default unit gate with a fixed derivation of inputs in CI, SHALL require no network, and SHALL print on failure the minimal failing input together with a way to replay it. A separate opt-in profile SHALL run a larger number of randomized inputs.

#### Scenario: SCN-ITEST-039-1 — CI runs are deterministic

- **GIVEN** the unit gate running in CI on an unchanged commit
- **WHEN** it is executed twice
- **THEN** the property-based tests SHALL generate the same inputs and produce the same outcome

#### Scenario: SCN-ITEST-039-2 — Failure output is replayable

- **GIVEN** a property-based test that fails
- **WHEN** the failure is reported
- **THEN** the report SHALL contain the minimal failing input and a replay instruction

#### Scenario: SCN-ITEST-039-3 — Thorough profile is opt-in

- **GIVEN** the documented thorough profile selected through its environment variable
- **WHEN** the property-based tests run
- **THEN** they SHALL execute at least ten times the default number of inputs per property

### Requirement: Replay Mock Server-Kind Profiles Including Standalone SMS

**ID**: REQ-ITEST-040\
**Intent**: Let the zero-network gate exercise the SDK against a standalone Security Management Server, whose behavior differs from an MDSM in ways that have caused live-only defects.\
**Non-goals**: Emulating SmartCenter high availability or Smart-1 Cloud.

`FileReplayApiMock` SHALL accept a server profile selecting a multi-domain or standalone server kind, with the multi-domain kind as default and unchanged in behavior. Under the standalone kind the mock SHALL expose one local policy database, SHALL reject `login` carrying `domain`, SHALL answer `show-domains` as configured (empty list or command-not-found), and SHALL NOT recognize `show-global-domain` or `show-mdss`.

#### Scenario: SCN-ITEST-040-1 — Standalone profile rejects domain on login

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `login` is sent with a `domain` field and again without one
- **THEN** the first call SHALL fail without issuing a session identifier
- **AND** the second call SHALL succeed

#### Scenario: SCN-ITEST-040-2 — Standalone profile has no multi-domain commands

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `show-global-domain` or `show-mdss` is sent
- **THEN** `show-global-domain` SHALL return `generic_err_object_not_found` (HTTP `404`) and `show-mdss` SHALL return `generic_err_command_not_found` (HTTP `404`)

#### Scenario: SCN-ITEST-040-3 — SDK cold start succeeds against a standalone server

- **GIVEN** an `ArodonataClient` with an empty cache connected to the standalone SMS profile, for both configured `show-domains` behaviors
- **WHEN** domains are discovered and an object is read
- **THEN** discovery SHALL return the single synthesized `SMC User` domain
- **AND** the mock's call log SHALL contain no `show-global-domain` call and no `login` carrying `domain`

#### Scenario: SCN-ITEST-040-4 — Default profile preserves existing behavior

- **GIVEN** a `FileReplayApiMock` constructed without a profile
- **WHEN** the existing replay test suite runs
- **THEN** every test SHALL pass without modification

### Requirement: Replay Mock API-Version and Quirk Profiles with a Journey Matrix

**ID**: REQ-ITEST-041\
**Intent**: Turn documented version-specific and release-specific server behaviors into selectable mock behavior so each is exercised by tests rather than described in prose.\
**Non-goals**: Emulating every Check Point release; only quirks recorded in the external-assumption registry are modeled.

A server profile SHALL carry the Management API version and a set of named quirks, each changing one documented server behavior. `arodonata.testing` SHALL ship named profiles for a server without universal `show-objects` and for R82-style `show-changes` payloads. The core SDK journeys SHALL pass against every shipped profile.

#### Scenario: SCN-ITEST-041-1 — Server without universal show-objects triggers type-scoped fallback

- **GIVEN** a profile whose quirks disable universal `show-objects`
- **WHEN** a CPCRUD cold-cache lookup resolves a host and a service
- **THEN** `show-objects` SHALL return a command-not-recognized error
- **AND** the lookup SHALL succeed through type-scoped commands

#### Scenario: SCN-ITEST-041-2 — R82-style wrapped show-changes is parsed

- **GIVEN** a profile whose quirks wrap changed objects in `new-object` / `old-object` without an `operations` level
- **WHEN** a change report is collected over a published session
- **THEN** the report SHALL list the same added, modified, and deleted objects as under the default profile

#### Scenario: SCN-ITEST-041-3 — Journey matrix covers every shipped profile

- **GIVEN** the set of named profiles shipped by `arodonata.testing`
- **WHEN** the profile-matrix suite runs
- **THEN** cold start, object read, CPCRUD write with publish, and change-report journeys SHALL each run once per profile
- **AND** a profile added without matrix coverage SHALL fail the suite

### Requirement: External-Assumption Registry and Repository Gate

**ID**: REQ-ITEST-042\
**Intent**: Make every belief about live Check Point behavior that a change relies on explicit, classified by how it was verified, and checkable by tooling.\
**Non-goals**: Proving assumptions automatically; the gate checks that evidence exists and resolves, not that the server behaves as stated.

The repository SHALL keep a registry of external assumptions, each with a unique ID, a statement, a status of `schema-verified`, `live-verified`, `docs-verified`, `policy`, or `unverified`, and evidence. A repository gate SHALL fail when evidence does not resolve, when an active change relies on an `unverified` assumption without a task naming it, when a change design lacks the assumptions section, or when a mock profile quirk cites no registry entry.

#### Scenario: SCN-ITEST-042-1 — Schema evidence must resolve against the bundled API schema

- **GIVEN** a registry entry with status `schema-verified` citing a command and field
- **WHEN** the gate runs and the bundled schema does not support the cited claim for the cited versions
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-2 — Live evidence must name an existing integration test

- **GIVEN** a registry entry with status `live-verified`
- **WHEN** its evidence names a test that does not exist under `tests/integration/`
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-3 — Unverified assumption in an active change needs a verifying task

- **GIVEN** an active change whose design lists an assumption with status `unverified`
- **WHEN** no task in that change names the assumption ID
- **THEN** the gate SHALL exit non-zero naming the change and the assumption

#### Scenario: SCN-ITEST-042-4 — Design without the assumptions section is rejected

- **GIVEN** an active change containing a design document without an `External Assumptions` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero
- **AND** a section stating that the change relies on no external behavior SHALL be accepted

#### Scenario: SCN-ITEST-042-5 — Every mock quirk cites a registry entry

- **GIVEN** the named quirks available to server profiles
- **WHEN** a quirk exists that no registry entry references
- **THEN** the gate SHALL exit non-zero naming the quirk

#### Scenario: SCN-ITEST-042-6 — Docs evidence must cite official URLs

- **GIVEN** a registry entry with status `docs-verified`
- **WHEN** its `evidence.docs` is missing, empty, or contains a value that is not an `http(s)://` URL
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-7 — Policy evidence must resolve ADR or spec references

- **GIVEN** a registry entry with status `policy`
- **WHEN** it lacks a non-empty `evidence.note` or lacks resolvable `evidence.adr` / `evidence.spec` references
- **THEN** the gate SHALL exit non-zero naming the entry

### Requirement: Adversarial Design Checklist and ADR Trigger Gate

**ID**: REQ-ITEST-043\
**Intent**: Force every change design to state how it fails closed, guards secrets and trust boundaries, stays safe under concurrency, proves its seams against real contracts, and whether it needs an architecture decision record.\
**Non-goals**: Judging the quality of checklist answers; the gate checks presence and resolvable references only (see REQ-ITEST-042 for external assumptions).

The repository gate SHALL fail when an active change design lacks an `Adversarial Checklist` section, when the section omits any of the five axes (Fail-Closed, Trust / Secret / Auth Boundary, Concurrency / Cleanup / Idempotency, Real Seam Verification, ADR Trigger), or when the ADR Trigger answer is neither `Not required` nor a list of existing ADR identifiers. Archived changes SHALL NOT be checked.

#### Scenario: SCN-ITEST-043-1 — Design without the checklist section is rejected

- **GIVEN** an active change whose design has no `Adversarial Checklist` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change

#### Scenario: SCN-ITEST-043-2 — Missing checklist axis is rejected

- **GIVEN** an active change whose checklist omits one of the five axes
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change and the missing axis

#### Scenario: SCN-ITEST-043-3 — ADR trigger must resolve to an existing record

- **GIVEN** an active change whose ADR Trigger row cites one or more ADR identifiers
- **WHEN** any cited identifier has no matching record in the ADR registry
- **THEN** the gate SHALL exit non-zero naming the change and the identifier
- **AND** an answer of `Not required`, or one listing only existing identifiers with free-text notes, SHALL be accepted

#### Scenario: SCN-ITEST-043-4 — Archived changes are not checked

- **GIVEN** an archived change whose design predates the checklist
- **WHEN** the gate runs
- **THEN** the gate SHALL NOT report the archived change

### Requirement: Architecture Decision Registry and Accepted-Only Knowledge Bundles

**ID**: REQ-ITEST-044\
**Intent**: Keep durable architecture decisions, including the simpler alternatives that were rejected, in one validated registry and expose only ratified decisions to downstream knowledge tools.\
**Non-goals**: Recording routine implementation choices or replacing OpenSpec requirements as the source of truth for behavior.

The repository SHALL keep architecture decision records with a unique number, a status of `Proposed`, `Accepted`, or `Superseded by ADR-NNN`, a date, related references, and a `Rejected Alternatives` section; a repository gate SHALL reject records violating this. Generated knowledge bundles SHALL include only `Accepted` records plus the class contracts and external-assumption registry, and SHALL exclude other records and archived changes.

#### Scenario: SCN-ITEST-044-1 — Malformed decision record is rejected

- **GIVEN** a decision record with an unknown status, a duplicate number, or no `Rejected Alternatives` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the record

#### Scenario: SCN-ITEST-044-2 — Superseded record must name an existing successor

- **GIVEN** a decision record with status `Superseded by ADR-NNN`
- **WHEN** no record numbered `ADR-NNN` exists
- **THEN** the gate SHALL exit non-zero naming both identifiers

#### Scenario: SCN-ITEST-044-3 — Knowledge bundle contains only ratified decisions

- **GIVEN** the registry holds `Accepted`, `Proposed`, and `Superseded` records
- **WHEN** the knowledge bundles are regenerated
- **THEN** the OpenSpec bundle SHALL contain every `Accepted` record, every class contract, and the external-assumption registry
- **AND** it SHALL contain no `Proposed` or `Superseded` record and no archived change content

### Requirement: Class Contracts and Repository Gate

**ID**: REQ-ITEST-045\
**Intent**: Turn the boundaries, lifecycle, and invariants of core services into machine-checked contracts so that drift between documentation, code, and tests fails CI.\
**Non-goals**: Proving invariants hold at runtime; the gate checks that each invariant has a dedicated test, not that the test is sufficient.

The repository SHALL keep class contracts naming a component symbol, public methods, forbidden imports, invariants, external assumptions, and ADRs. A repository gate SHALL fail on missing symbols/methods, forbidden imports (including `from <pkg> import <submod>` and relative `from .. import <submod>` aliases), untraceable/unknown invariants, or unresolved EA/ADR references.

#### Scenario: SCN-ITEST-045-1 — Missing symbol or public method is rejected

- **GIVEN** a contract whose symbol or one of whose listed public methods does not exist in the library source
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the contract and the missing name

#### Scenario: SCN-ITEST-045-2 — Forbidden import is rejected

- **GIVEN** a contract forbidding a module prefix
- **WHEN** the component module imports that module at any scope via `import`, `from <forbidden> import ...`, `from <parent> import <forbidden_submod>` (with or without `as` alias), or relative `from .. import <forbidden_submod>`
- **THEN** the gate SHALL exit non-zero naming the contract and the import

#### Scenario: SCN-ITEST-045-3 — Every invariant is traced to a marked test

- **GIVEN** a contract invariant with no test carrying an invariant marker for its ID
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the invariant
- **AND** an invariant marker citing an ID that no contract declares SHALL also fail the gate

#### Scenario: SCN-ITEST-045-4 — Assumption and decision references must resolve

- **GIVEN** a contract citing an external-assumption ID or decision-record ID
- **WHEN** the ID is absent from the assumption registry or the decision registry
- **THEN** the gate SHALL exit non-zero naming the contract and the ID

### Requirement: Secret Canary Registry

**ID**: REQ-ITEST-046\
**Intent**: Detect secret leakage through string rendering and logging for every library model that carries credentials or session identifiers, including models whose authors forgot to mark the field as secret.\
**Non-goals**: Detecting leaks through serialization to external storage, telemetry exporters, or network payloads.

Every library model that carries a secret, identified by secret field markers or by secret-like field names, SHALL be either registered as a secret carrier or exempted with a written reason. A registered carrier holding a canary secret SHALL NOT reveal it through `repr()`, `str()`, or captured log output, including exception tracebacks.

#### Scenario: SCN-ITEST-046-1 — Registered carriers do not render the canary

- **GIVEN** each registered secret carrier built with a canary value in every secret field
- **WHEN** the carrier is rendered with `repr()` and `str()`
- **THEN** neither rendering SHALL contain the canary value

#### Scenario: SCN-ITEST-046-2 — Logging a carrier does not leak the canary

- **GIVEN** each registered secret carrier built with a canary value
- **WHEN** the carrier is logged through `%s` formatting and inside an exception logged with traceback
- **THEN** no captured log output SHALL contain the canary value

#### Scenario: SCN-ITEST-046-3 — Unregistered secret-bearing model fails discovery

- **GIVEN** a library model with a field flagged by a secret marker or a secret-like field name such as `password`, `token`, or `sid`
- **WHEN** the model is neither registered as a carrier nor exempted with a reason
- **THEN** the discovery check SHALL fail naming the model and the field

### Requirement: Consumer Testing Kit with Replay Client Factory and FileReplayApiMock Extension Hooks

**ID**: REQ-ITEST-047\
**Intent**: Give downstream consumers a three-line factory to instantiate a real `ArodonataClient` over `FileReplayApiMock` and in-memory SQLite with public command-override and object-seeding hooks, eliminating ad-hoc `ArodonataClientLike` fakes and private `_domain_data` mutation in mock subclasses.\
**Non-goals**: Removing or breaking legacy `FileReplayApiMock` subclasses (such as `CustomDatasetReplayApiMock` that skip `super().__init__()`) or replacing `CheckPointReplayHttpServer` for full HTTPS wire tests.

`arodonata.testing` SHALL export `make_replay_client`, async context manager `replay_client`, and `ReplayCallContext`. `FileReplayApiMock` SHALL provide `register_command_override`, `clear_command_overrides`, and `seed_domain_object` with an immutable `None` class-level default for override storage and clean isolation across `reset()`, `snapshot_state()`, and `restore_state()`.

#### Scenario: SCN-ITEST-047-1 — make_replay_client and replay_client wire a real ArodonataClient over FileReplayApiMock with contract enforcement

- **GIVEN** a selected `ServerProfile` (such as `MDSM_DEFAULT`, `STANDALONE_SMS`, or `MDSM_R82_CHANGES`) and optional `command_overrides`
- **WHEN** a downstream test opens `async with replay_client(profile=...) as client:` or constructs `make_replay_client(profile=...)`
- **THEN** the returned object SHALL be a real `ArodonataClient` backed by `FileReplayApiMock` (with `enforce_api_contract=True` by default) and in-memory SQLite
- **AND** exiting `replay_client(...)` SHALL cleanly close the client and dispose its owned SQLite engine even when an exception occurs inside the block
- **AND** passing both an explicit `mock` and conflicting `profile` or `enforce_api_contract` arguments SHALL raise `ValueError` fail-closed

#### Scenario: SCN-ITEST-047-2 — register_command_override intercepts dispatch after contract validation and supports fallthrough

- **GIVEN** a `FileReplayApiMock` with `enforce_api_contract=True` and a handler registered via `register_command_override(command, handler)`
- **WHEN** `api_call()` executes that command with a valid vs. contract-violating payload
- **THEN** contract-violating payloads SHALL still be rejected by `ApiContractChecker` before the override runs
- **AND** valid payloads SHALL invoke `handler(ReplayCallContext(...))`, returning `ApiCallResult` directly, wrapping `Mapping` return values in `cp_ok(...)`, or falling through to built-in emulator dispatch when the handler returns `None`

#### Scenario: SCN-ITEST-047-3 — command_overrides and seeded domain objects isolate cleanly across reset, snapshot_state, and restore_state

- **GIVEN** a `FileReplayApiMock` where tests register command overrides via `register_command_override()` and add objects via `seed_domain_object()`
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, `clear_command_overrides()`, or `reset()` is invoked
- **THEN** `snapshot_state()` and `restore_state()` SHALL capture and restore active command overrides and seeded domain objects accurately
- **AND** `reset()` SHALL clear runtime command overrides and revert seeded domain objects back to the clean dataset baseline so state never leaks across tests

#### Scenario: SCN-ITEST-047-4 — Legacy FileReplayApiMock subclasses skipping `super().__init__()` remain fully compatible

- **GIVEN** a subclass of `FileReplayApiMock` (like `FPCR_v2`'s `CustomDatasetReplayApiMock`) that skips `super().__init__()` and initializes legacy private attributes manually
- **WHEN** `api_call()` executes or `register_command_override()` is called on that subclass instance
- **THEN** class-level defaults (`_command_overrides = None`) SHALL prevent `AttributeError` and avoid sharing mutable override dictionaries across instances

### Requirement: Provider-Supplied Port Conformance Suite for GatewayTransportPort and SshHostKeyVerifier

**ID**: REQ-ITEST-048\
**Intent**: Provide reusable conformance assertion helpers in `arodonata.testing` so third-party implementations of `GatewayTransportPort` and `SshHostKeyVerifier` verify exact runtime compatibility with `GatewayExecutionService` and fail-closed security contracts.\
**Non-goals**: Testing proprietary downstream business logic outside the hexagonal port contracts.

`arodonata.testing.conformance` (re-exported from `arodonata.testing`) SHALL provide `assert_gateway_transport_port_conformance(...)`, `assert_ssh_host_key_verifier_conformance(...)`, and `SshHostKeyConformanceScenario` to validate third-party `GatewayTransportPort` and `SshHostKeyVerifier` implementations.

#### Scenario: SCN-ITEST-048-1 — assert_gateway_transport_port_conformance verifies protocol, fail-closed errors, cancellation, identity errors, and GatewayExecutionService integration

- **GIVEN** a `GatewayTransportPort` implementation (built-in `CliPortGatewayTransport`, `CpridGatewayTransport`, or a downstream consumer adapter)
- **WHEN** `await assert_gateway_transport_port_conformance(factory, ...)` runs
- **THEN** it SHALL verify `isinstance(..., GatewayTransportPort)`, non-empty `name`, `supports_target()`, valid `GatewayCliResult` fields, fail-closed error handling, unmodified propagation of `asyncio.CancelledError` and `ServerIdentityError`, idempotent `await close()`, and end-to-end execution through `GatewayExecutionService`
- **AND** defective implementations (such as one that swallows `CancelledError` or returns `success=True` on failure) SHALL fail the conformance check with `AssertionError`

#### Scenario: SCN-ITEST-048-2 — assert_ssh_host_key_verifier_conformance verifies strict and TOFU fail-closed host-key contracts

- **GIVEN** an `SshHostKeyVerifier` implementation (`StrictSshHostKeyVerifier`, `KnownHostsSshVerifier`, `TofuSshHostKeyVerifier`, or a downstream verifier)
- **WHEN** `assert_ssh_host_key_verifier_conformance(factory, mode="strict" | "tofu")` runs
- **THEN** it SHALL verify `isinstance(..., SshHostKeyVerifier)`, acceptance of trusted keys (`verify(...) is None`), and fail-closed `ServerIdentityError` rejection on mismatched keys, mismatched key types, and unknown hosts (in `strict` mode) or host-key drift after first contact (in `tofu` mode)
- **AND** permissive verifiers that silently accept unknown or mismatched keys SHALL fail the conformance check with `AssertionError`

### Requirement: Contract Schema v2 Guarantees, Enforces, Concurrency, and Check-Kind Placement Gate

**ID**: REQ-ITEST-049\
**Intent**: Ensure class contracts can bind public methods to specific invariants (`enforces`/`guarantees`), document async concurrency cleanup models, and enforce that `property` and `canary` invariants live in property/canary test suites.\
**Non-goals**: Breaking backward compatibility with existing Wave 1/2A contract YAMLs that omit optional v2 fields (`REQ-ITEST-045`).

`scripts/check_contracts.py` SHALL support optional `public_contracts[].guarantees`, `public_contracts[].enforces` (verifying every referenced `INV-*` ID is declared in that contract's `invariants`), and optional `concurrency` metadata (`model`, `cancel_cleanup`), and SHALL enforce `check_kind: property` markers in `tests/property/` and `check_kind: canary` markers in `tests/property/test_secret_canary.py`, with 100% backward compatibility.

#### Scenario: SCN-ITEST-049-1 — Contract validator checks optional guarantees, enforces, and concurrency while keeping legacy contracts valid

- **GIVEN** class contracts omitting v2 fields alongside contracts declaring `public_contracts[].guarantees`, `public_contracts[].enforces`, and `concurrency: {model: ..., cancel_cleanup: ...}` (such as `ChangeReportService.yaml`, `LoginCoordinator.yaml`, and `ApiTransport.yaml`)
- **WHEN** `scripts/check_contracts.py` validates `openspec/contracts/*.yaml`
- **THEN** legacy contracts omitting optional v2 keys SHALL pass unchanged
- **AND** contracts referencing an undeclared `INV-*` ID inside `enforces` or specifying malformed `guarantees`/`concurrency` schemas SHALL fail the gate naming the contract and offending key

#### Scenario: SCN-ITEST-049-2 — Contract validator enforces property and canary invariant marker placement

- **GIVEN** a contract invariant declaring `check_kind: property` or `check_kind: canary`
- **WHEN** `scripts/check_contracts.py` scans `@pytest.mark.invariant(...)` markers across `tests/`
- **THEN** `check_kind: property` invariants SHALL have at least one marker inside `tests/property/`, and `check_kind: canary` invariants SHALL have at least one marker inside `tests/property/test_secret_canary.py`
- **AND** invariants whose `check_kind` only appears under `tests/unit/` SHALL fail the gate naming the invariant and required test location

### Requirement: Zero-Baseline Outbound-Network and Subprocess AST Boundary Gate

**ID**: REQ-ITEST-050\
**Intent**: Enforce the hexagonal outbound-network and subprocess boundary across `src/arodonata/` in CI.\
**Non-goals**: Scanning `tests/` or ASGI servers (`starlette`/`uvicorn`).

`scripts/check_outbound_boundary.py` SHALL AST-scan `src/arodonata/` (resolving aliases, dotted chains, `TYPE_CHECKING`) and fail closed on outbound-network, SSH, RPC, subprocess, dynamic-import, or star-import primitives (allowing `urllib.parse`/`importlib.resources`) outside `adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`. Star imports SHALL be rejected in every non-allowlisted file regardless of source module, as they can smuggle forbidden symbols past alias resolution.

#### Scenario: SCN-ITEST-050-1 — Outbound boundary gate passes on clean repository with zero baseline violations

- **GIVEN** the repository `src/arodonata/` source tree with allowlisted adapters (`adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`)
- **WHEN** `scripts/check_outbound_boundary.py` runs
- **THEN** it SHALL exit `0` with zero forbidden outbound-network or subprocess findings

#### Scenario: SCN-ITEST-050-2 — Smoke-drill self-test proves gate rejects injected outbound primitives and aliases in core

- **GIVEN** synthetic source trees injecting `import socket`, aliased `asyncio` calls, `from http import client`, `import urllib; urllib.request.urlopen(...)`, `loop.create_connection(...)`, `importlib.import_module("socket")`, `TYPE_CHECKING` outbound imports, `from os import *` followed by `system("id")`, or `from subprocess import *` followed by `run(["id"])` inside `src/arodonata/core/`
- **WHEN** `scripts/check_outbound_boundary.py` scans those synthetic trees
- **THEN** the gate SHALL exit non-zero with exact file, line, and primitive diagnostics while allowing `urllib.parse` and `importlib.resources`

### Requirement: Replay Mock Cross-Domain run-script Ownership Enforcement and CPMI Virtual Switch Fixture

**ID**: REQ-ITEST-051\
**Intent**: Prevent offline replay tests from masking cross-domain `run-script` domain-ownership bugs or CPMI `show-generic-objects` Virtual Switch misclassifications.\
**Non-goals**: Rejecting synthetic unit-test target names that do not exist in any domain's gateway/server inventory.

`FileReplayApiMock` `run-script` SHALL reject targets owned by another domain and absent from the request domain with HTTP `404` `generic_err_object_not_found`, leaving synthetic targets unaffected, and SHALL load `tasks/` fixtures only for safe-token node names resolving inside `tasks/` (failing closed otherwise). The dataset SHALL include the CPMI `show-generic-objects` `vsw207` shape (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, absent `network-security-blades`).

#### Scenario: SCN-ITEST-051-1 — FileReplayApiMock rejects cross-domain run-script targets with HTTP 404 while allowing ad-hoc synthetic targets

- **GIVEN** a `FileReplayApiMock` holding a physical VSX chassis/member in `DC_Spine` and Virtual Systems in `DB_Seg` alongside an ad-hoc synthetic target name absent from all domains
- **WHEN** `run-script` executes against the `DC_Spine` physical target in `DB_Seg` vs `DC_Spine`, or against an unknown synthetic target name
- **THEN** targeting `DC_Spine`'s physical node from `DB_Seg` SHALL fail with HTTP `404` `generic_err_object_not_found` (`Requested object [<ref>] not found`), while targeting it from `DC_Spine` succeeds and unknown synthetic targets remain unaffected

#### Scenario: SCN-ITEST-051-2 — Enterprise raw dataset models CPMI L2 Virtual Switch shape and cross-domain VSX replay passes across repository, inline, and auto modes

- **GIVEN** the generated `tests/fixtures/enterprise_raw_dataset/` containing `dc-pod-vsw207` in CPMI `show-generic-objects` shape and cross-domain `DB_Seg` Virtual Systems hosted on `DC_Spine` `dc-vsx-chassis-01`
- **WHEN** `AssetRefreshService`, `TopologyService.collect_gateway_routes()`, and `GatewayExecutionService.collect_gateway_commands()` run across `repository`, `inline`, and `auto` CPRID modes
- **THEN** `dc-pod-vsw207` SHALL classify as `virtual_switch` (`is_policy_target=False`) and cross-domain `DB_Seg` VSs SHALL succeed over `DC_Spine` CPRID while persisting routes under `DB_Seg`

#### Scenario: SCN-ITEST-051-3 — Task-fixture resolution fails closed for traversal payloads in run-script targets

- **GIVEN** a `FileReplayApiMock` with a dataset whose `tasks/` directory holds task fixtures, and a caller-supplied `run-script` target containing path-traversal segments (for example `../../evil`)
- **WHEN** the run-script handler resolves the `{node_name}__vs_{vsid}.json` / `{node_name}__vs_none.json` task fixture for that target
- **THEN** the fixture lookup SHALL fail closed without reading outside `tasks/` (safe-token check plus `resolve().is_relative_to(tasks_dir)` containment)
- **AND** the run-script call SHALL proceed through the ordinary CLI-stdout task path and a fixture planted outside `tasks/` SHALL NOT appear in the response

### Requirement: Standalone arodonata-mock CLI, Mock Extra, Container Image, and Option 3 Extraction Boundary

**ID**: REQ-ITEST-052\
**Intent**: Provide zero-SDK standalone mock execution via CLI and container while locking in an extraction-ready internal import boundary.\
**Non-goals**: Splitting `arodonata.testing` into a separate repository or publishing a new PyPI release in Wave M1.

`pyproject.toml` SHALL define `arodonata-mock = "arodonata.testing.mock_server:main"`, optional extra `mock = ["cryptography>=44.0.0"]`, and exclude `/Dockerfile.mock` from sdist. Non-root multi-stage `Dockerfile.mock` SHALL pre-generate `enterprise_raw_dataset` and expose `8443`. An AST gate SHALL forbid protocol-pure `src/arodonata/testing/*.py` modules (all except `kit.py` and `conformance.py`) from importing `arodonata.client`, `core.config`, `core.services`, or `adapters.storage`.

#### Scenario: SCN-ITEST-052-1 — arodonata-mock CLI entrypoint and mock extra launch standalone server without user SDK code

- **GIVEN** `pyproject.toml` declares `arodonata-mock = "arodonata.testing.mock_server:main"` and optional extra `mock = ["cryptography>=44.0.0"]`
- **WHEN** `arodonata-mock` is invoked via CLI entrypoint or `mock_server.main(...)`
- **THEN** it SHALL parse standalone server flags cleanly and start `CheckPointReplayHttpServer` without requiring user SDK code

#### Scenario: SCN-ITEST-052-2 — Non-root multi-stage Dockerfile.mock pre-generates enterprise dataset and is excluded from sdist

- **GIVEN** `Dockerfile.mock` at repository root and `[tool.hatch.build.targets.sdist]` in `pyproject.toml`
- **WHEN** `Dockerfile.mock` and Hatchling sdist configuration are inspected
- **THEN** `Dockerfile.mock` SHALL use Python 3.13-slim multi-stage build, install `.[mock]`, pre-generate `enterprise_raw_dataset`, run as non-root, expose `8443`, and set `ENTRYPOINT ["arodonata-mock"]` with `CMD ["--host", "0.0.0.0", "--port", "8443"]`
- **AND** `/Dockerfile.mock` SHALL be excluded from sdist artifacts

#### Scenario: SCN-ITEST-052-3 — AST architecture boundary gate forbids SDK client, config, service, and storage imports in protocol-pure testing modules

- **GIVEN** all Python modules under `src/arodonata/testing/*.py`
- **WHEN** the Wave 6 decomposition AST boundary test runs
- **THEN** every module except `kit.py` and `conformance.py` SHALL have zero imports of `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`
- **AND** every module under `src/arodonata/testing/*.py` SHALL remain `<= 650 LOC` and cold-import cleanly in both forward and reverse order

### Requirement: Orthogonal TransportProfile, Named Profile Registry, and Runtime Profile Switching

**ID**: REQ-ITEST-053\
**Intent**: Decouple SSH/CPRID transport and script-RBAC presets from Check Point API release quirks and enable runtime profile switching.\
**Non-goals**: Modifying `ServerQuirk` enum members or expanding `ALL_PROFILES` beyond the 5 API-distinct profiles.

`arodonata.testing` SHALL export frozen `TransportProfile` (`TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, `TRANSPORT_SSH_ONLY`), optional `ServerProfile.transport`, composite presets (`mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`), and profile/transport registry helpers. Constructors, CLI flags (`--profile`, `--transport`, `--list-profiles`), `set_profile()`, and `POST /__testing__/profile` SHALL support runtime switching with explicit kwarg precedence.

#### Scenario: SCN-ITEST-053-1 — TransportProfile presets and composite named profiles resolve through registry while keeping ALL_PROFILES and ServerQuirk intact

- **GIVEN** the shipped `TransportProfile` constants and named profile registry in `arodonata.testing.profiles`
- **WHEN** callers query `list_profiles()`, `get_profile(name)`, `list_transport_profiles()`, and `get_transport_profile(name)`
- **THEN** all 5 base profiles plus `mdsm_hybrid`, `mdsm_cprid_only`, and `mdsm_cprid_repo_only` SHALL resolve deterministically, unknown names SHALL raise `ValueError`, and `ALL_PROFILES` and `ServerQuirk` SHALL remain unchanged

#### Scenario: SCN-ITEST-053-2 — FileReplayApiMock, kit factories, and CheckPointReplayHttpServer accept typed or string profiles with explicit kwarg precedence

- **GIVEN** `FileReplayApiMock`, `make_replay_client`, `replay_client`, and `CheckPointReplayHttpServer`
- **WHEN** constructed with `profile` and `transport_profile` (as names or dataclass instances) alongside optional explicit `allow_one_time_script`, `allow_repository_script`, `manage_repository_scripts`, or `cli_mock` kwargs
- **THEN** profile transport defaults SHALL configure SSH failure and script RBAC behavior while any explicit kwarg SHALL take precedence over profile transport defaults

#### Scenario: SCN-ITEST-053-3 — arodonata-mock CLI supports --list-profiles, --profile, and --transport flags

- **GIVEN** the `arodonata-mock` CLI argument parser and entrypoint
- **WHEN** invoked with `--list-profiles`, or with `--profile <name>` and `--transport <name>`
- **THEN** `--list-profiles` SHALL print available server and transport profiles and exit `0`, while `--profile` and `--transport` SHALL wire the resolved profiles into `CheckPointReplayHttpServer`

#### Scenario: SCN-ITEST-053-4 — Runtime set_profile and POST /**testing**/profile switch profile, schema version, and transport cleanly

- **GIVEN** a running `FileReplayApiMock` or `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `set_profile(profile, transport_profile=..., reset_sessions=...)` or authenticated `POST /__testing__/profile` is invoked
- **THEN** active `profile`, `transport_profile`, `api_version`, `ApiContractChecker`, and transport toggles SHALL update immediately, sessions SHALL clear when `reset_sessions=True` or persist when `reset_sessions=False`, and unknown profile names SHALL fail closed with HTTP `400`

### Requirement: Declarative Dataset Overlays with Layered JSON Merge, Tombstones, and M2/M3 Seams

**ID**: REQ-ITEST-054\
**Intent**: Allow tests and downstream consumers to layer custom domains, objects, rulebases, and CLI fixtures deterministically over the base enterprise dataset without mutating disk fixtures.\
**Non-goals**: Implementing Wave M2 PQC commands or Wave M3 `show-logs` query execution.

`FileReplayApiMock`, `FileReplayCliMock`, kit factories, `CheckPointReplayHttpServer`, and `--overlay-dir` SHALL accept ordered `overlay_dirs` layered in memory over immutable `dataset_dir`. Overlays SHALL support new domains/files, collection upsert + `__delete__` tombstones with recomputed `from`/`to`/`total`, detail/rulebase merge + `__replace__`, `show-generic-objects.json` upsert, singleton merge, last-overlay-wins `cli/` (legacy + M2), and optional `logs/` recording.

#### Scenario: SCN-ITEST-054-1 — Overlays merge collections, tombstones, detail maps, generic objects, and singletons without mutating dataset_dir

- **GIVEN** a base `dataset_dir` and one or more `overlay_dirs` containing collection upserts, `{"__delete__": true}` tombstones, detail/rulebase deep merges and `{"__replace__": true}` replacements, `show-generic-objects.json` updates, and singleton overrides
- **WHEN** `FileReplayApiMock(dataset_dir=..., overlay_dirs=...)` loads and serves API queries
- **THEN** merged responses SHALL reflect ordered overlay semantics with recomputed `from`/`to`/`total` and stripped control keys (`__delete__`, `__replace__`)
- **AND** `dataset_dir` on disk SHALL remain completely unmodified and `reset()` SHALL restore the overlaid baseline

#### Scenario: SCN-ITEST-054-2 — Overlays introduce new domains, new show-*.json files, and record optional logs/ paths

- **GIVEN** an overlay directory defining a brand-new domain under `domains/<new_domain>/`, a new schema-valid `show-*.json` file (such as `show-tags.json`), and an optional `logs/` subdirectory
- **WHEN** `FileReplayApiMock(overlay_dirs=...)` initializes
- **THEN** the new domain and new schema-valid `show-*.json` command SHALL be discoverable and queryable under `enforce_api_contract=True` (while non-schema custom commands still fail closed at `ApiContractChecker`), and existing `logs/` paths SHALL be recorded on the mock without requiring `logs/` to exist

#### Scenario: SCN-ITEST-054-3 — Layered CLI fixture resolution applies last-overlay-wins precedence across legacy and M2 command-keyed fixtures

- **GIVEN** multiple `overlay_dirs` and base `dataset_dir/cli/` containing legacy `<node>__vs_<vsid>.txt` / `<node>__vsx_stat_l.txt` files and M2 command-keyed fixtures (`<node>__sgm_<sgm>__vs_<vsid>__cmd_<key>.txt`, `<node>__sgm_<sgm>__cmd_<key>.txt`, `<node>__vs_<vsid>__cmd_<key>.txt`, `<node>__cmd_<key>.txt`)
- **WHEN** `FileReplayCliMock` or CPRID `run-script` resolves CLI output for a node, SGM, VSID, and command key
- **THEN** later overlays SHALL take precedence over earlier overlays and base `dataset_dir/cli/`, and more specific M2 command-keyed filenames SHALL win over less specific ones within each layer

#### Scenario: SCN-ITEST-054-4 — Missing or non-directory overlay paths fail closed and CLI accepts repeatable --overlay-dir flags

- **GIVEN** a nonexistent or non-directory path passed in `overlay_dirs` or repeatable `--overlay-dir` CLI arguments
- **WHEN** `FileReplayApiMock` or `arodonata-mock` initializes
- **THEN** invalid overlay paths SHALL fail closed with `FileNotFoundError` or `NotADirectoryError`, and valid repeatable `--overlay-dir` flags SHALL be applied in CLI order

### Requirement: Composable API Middleware Hooks, Unified SSH/CPRID CLI Hooks, and MockExtension Protocol

**ID**: REQ-ITEST-055\
**Intent**: Enable reusable middleware wrapping for API calls, unified CLI/CPRID command handlers, and packaged `MockExtension` plugins while keeping contract validation first and preserving legacy subclass compatibility.\
**Non-goals**: Allowing dynamic Python module loading over HTTP `/__testing__/*` or environment variables.

`ReplayCallContext` SHALL provide `call_default()` and `FileReplayApiMock` SHALL provide `register_api_hook` / `clear_api_hooks` with `ApiContractChecker` always first when `enforce_api_contract=True`. `FileReplayCliMock` SHALL provide `CliCallContext`, `CliHookResult`, and `register_cli_command_handler` shared across SSH and CPRID with deterministic precedence. `arodonata.testing` SHALL export `MockExtension(Protocol)` supported via `extensions` and CLI-only `--extension` in `mock_server.py`.

#### Scenario: SCN-ITEST-055-1 — ReplayCallContext.call_default() and register_api_hook compose middleware with contract-first enforcement

- **GIVEN** a `FileReplayApiMock(enforce_api_contract=True)` with chained `register_api_hook` middleware and a legacy `register_command_override` handler
- **WHEN** `api_call()` executes valid and contract-violating requests
- **THEN** contract-violating payloads SHALL be rejected by `ApiContractChecker` before any hook or override runs
- **AND** valid requests SHALL compose middleware via `ctx.call_default()` and preserve fallthrough semantics for handlers returning `None`

#### Scenario: SCN-ITEST-055-2 — Unified CLI command hooks and runtime overrides resolve identically across SSH and CPRID with deterministic precedence

- **GIVEN** a `FileReplayApiMock` and `FileReplayCliMock` with runtime `cli-override`, registered CLI command hooks, legacy `set_bundle_stdout`/`set_sgm_command_output`/`set_cli_stdout`, M2 command-keyed disk fixtures, and legacy disk fixtures
- **WHEN** commands (including `GatewayCommandBundle` keys and raw scripts) execute over SSH (`execute_command`) and over CPRID (`run-script` one-time and repository scripts)
- **THEN** both transports SHALL resolve outputs through the shared resolver honoring exact precedence: runtime `cli-override` > CLI command hooks > legacy overrides > M2 disk fixtures > legacy disk/`tasks/` fixtures

#### Scenario: SCN-ITEST-055-3 — MockExtension composes overlays and hooks across reset() and CLI --extension fails closed on invalid specs

- **GIVEN** a `MockExtension` supplying `overlay_dirs()` and `apply(mock)` passed via `extensions=[...]` or CLI `--extension module.path:factory`
- **WHEN** the mock initializes and later executes `reset()`, or when `--extension` receives a malformed spec or non-`MockExtension` factory result
- **THEN** extension overlays and hooks SHALL remain active cleanly across `reset()` without duplicate stacking
- **AND** malformed `--extension` specs (violating `^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$`) or non-`MockExtension` objects SHALL fail closed before server start

#### Scenario: SCN-ITEST-055-4 — Legacy FileReplayApiMock subclasses skipping super().**init**() remain compatible via immutable class defaults

- **GIVEN** a legacy subclass of `FileReplayApiMock` that skips `super().__init__()` and manually initializes legacy private attributes
- **WHEN** `api_call()`, `register_api_hook()`, or `configure_faults()` runs on that subclass instance
- **THEN** immutable class-level defaults (`None` or `()`) SHALL prevent `AttributeError` and prevent cross-instance mutable state sharing

### Requirement: Runtime Test-Control Mutations, Structured Fault Injection, and Snapshot/Reset Isolation

**ID**: REQ-ITEST-056\
**Intent**: Provide authenticated HTTP `/__testing__/*` and Python controls for mid-scenario CLI overrides, structured API/SSH/CPRID fault injection, and in-memory object/gateway seeding with deterministic snapshot and reset isolation.\
**Non-goals**: Exposing `/__testing__/*` by default when `enable_test_control=False` or persisting runtime mutations to disk.

`FileReplayApiMock`, `FileReplayCliMock`, and `CheckPointReplayHttpServer(enable_test_control=True)` SHALL expose authenticated `POST /__testing__/profile`, `cli-override`, `faults`, and `seed` (plus Python APIs). `snapshot_state()`, `restore_state()`, and `reset()` SHALL capture, restore, and revert profile, transport, faults (including one-shot counts), CLI overrides, hooks, and seeded objects deterministically in memory with zero disk I/O.

#### Scenario: SCN-ITEST-056-1 — POST /**testing**/cli-override and Python API manage per-node/vsid/sgm/command overrides behind test-control auth

- **GIVEN** a `CheckPointReplayHttpServer(enable_test_control=True)` with `X-Arodonata-Test-Token`
- **WHEN** unauthenticated and authenticated requests call `POST /__testing__/cli-override` to set, clear, or `clear_all` overrides
- **THEN** unauthenticated requests SHALL fail closed with HTTP `401`, and authenticated updates SHALL immediately control subsequent SSH and CPRID command outputs (stdout, stderr, exit_code)

#### Scenario: SCN-ITEST-056-2 — POST /**testing**/faults and Python API inject persistent and one-shot API, SSH, CPRID, and RBAC faults

- **GIVEN** a `FileReplayApiMock` or authenticated `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `POST /__testing__/faults` configures `fail_all_ssh`, `fail_ssh_nodes`, `fail_cprid_nodes` (with optional one-shot `count`), script RBAC toggles, and `api_faults` (matching `command`/`domain`/`node` with `status_code`, `error_code`, `message`, optional `times`)
- **THEN** matching API calls SHALL return configured errors (respecting `times` countdowns and running after `ApiContractChecker`), `fail_cprid_nodes` SHALL return realistic failed Check Point SIC/CPRID tasks, and `clear` SHALL remove active faults

#### Scenario: SCN-ITEST-056-3 — POST /**testing**/seed upserts domain objects and patches gateway attributes while rejecting System Data and unknown domains

- **GIVEN** an authenticated `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `POST /__testing__/seed` upserts a domain object or patches gateway attributes (such as `interfaces`, `hardware`, `version`), or targets `System Data` / an unknown domain
- **THEN** valid upserts and gateway patches SHALL immediately appear in subsequent API queries without touching disk
- **AND** requests targeting `System Data` or an unknown domain SHALL fail closed with HTTP `400` or `404`

#### Scenario: SCN-ITEST-056-4 — snapshot_state(), restore_state(), and reset() isolate all Wave M1 runtime state deterministically in memory

- **GIVEN** a `FileReplayApiMock` mutated mid-scenario with profile/transport switches, one-shot and persistent faults, runtime CLI overrides, API/CLI hooks, and seeded/patched objects
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, and `reset()` are invoked
- **THEN** `restore_state()` SHALL restore exact active profile, transport, remaining one-shot fault counts, CLI overrides, hooks, and seeded objects
- **AND** `reset()` SHALL revert all runtime mutations back to the clean overlaid + extension baseline with zero disk I/O

### Requirement: Unified Single-Source CLI and CPRID Command Resolution

**ID**: REQ-ITEST-057\
**Intent**: Unify SSH and CPRID command resolution behind one deterministic path.\
**Non-goals**: Changing production `GatewayExecutionService` wire protocols.

`FileReplayCliMock` and `run-script` (one-time and repository, bundle and standalone) SHALL resolve outputs through `resolve_cli_command_output(...)` in `_cli_hooks.py` in exact 6-tier precedence: runtime `cli-override` > LIFO hooks > legacy overrides > M2 disk fixtures > built-in fixtures > legacy/`tasks/` fallback.

#### Scenario: SCN-ITEST-057-1 — SSH and CPRID one-time and repository paths share identical 6-tier resolution precedence

- **GIVEN** a `FileReplayApiMock` and `FileReplayCliMock` configured with overlapping runtime `cli-override`, CLI command hooks, legacy memory overrides, command-keyed disk fixtures, built-in Check Point CLI fixtures, and legacy disk/`tasks/` fixtures
- **WHEN** the same compiled `GatewayCommandBundle` or standalone command executes over SSH (`execute_command`) and over CPRID (`run-script` both `one time` and `repository`)
- **THEN** all three execution paths SHALL delegate through `resolve_cli_command_output(...)` and return identical winning outputs at every tier from Tier 1 down to Tier 6

#### Scenario: SCN-ITEST-057-2 — Standalone raw scripts infer canonical command keys while multi-marker route scripts preserve legacy route fixtures

- **GIVEN** a standalone raw command (`clish -c "show asset all"` or `fw ver`) and a multi-marker route-collection script (`===ARODONATA_IP_ROUTE_START===`)
- **WHEN** `resolve_cli_command_output(...)` evaluates both over SSH and CPRID
- **THEN** the standalone command SHALL infer its canonical `command_key` (`show_asset_all` / `fw_ver`) so Tier 1 overrides, Tier 2 hooks, Tier 4 disk fixtures, and Tier 5 built-in responders match uniformly
- **AND** multi-marker route-collection scripts SHALL bypass single-command built-in matching and resolve Tier 6 legacy route fixtures without interference

### Requirement: Built-In Standard Check Point CLI and CPRID Command Fixtures

**ID**: REQ-ITEST-058\
**Intent**: Provide deterministic built-in CLI outputs for standard Check Point commands (including hotfix, HA, and platform-specific variations) so that mock testing does not depend on disk fixtures for common operational queries, extended with the live-verified R82.10/R82.20 VPN operational commands (`vpn tu tlist`, `fw tab`, case-sensitive `cpstat vpn` flavors).\
**Non-goals**: Emulating live hardware serial collection or adding new CPRID-specific command-key semantics.

`_cli_builtin_fixtures.py` SHALL parse compiled `GatewayCommandBundle` (including base64 `gexec -a`) and standalone standard Check Point commands (`fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `show asset/version/configuration`, `vpn tu tlist`, `fw tab -t <table> -s`, `cpstat vpn -f <flavor>`), emitting deterministic R81.20/R82, SHA-256 hardware, multi-SGM, VSX, and R82.10/R82.20 VPN CLI outputs overridable per target tuple.

#### Scenario: SCN-ITEST-058-1 — Built-in CLI responder emits deterministic OS, hotfix, status, asset, and R81.20 vs R82 CLISH configuration outputs

- **GIVEN** a `FileReplayCliMock` with `R81.20` and `R82.10` gateway metadata overrides
- **WHEN** built-in standard commands execute
- **THEN** the responder SHALL return deterministic, hardware-identity-aware outputs without disk access

#### Scenario: SCN-ITEST-058-2 — Compiled GatewayCommandBundle and gexec scripts emit per-SGM blocks on Scalable Platforms and per-VS blocks on VSX chassis

- **GIVEN** a compiled bundle with global/local/all-SGM sections, VSX targets, and base64 `gexec` scripts
- **WHEN** the replay CLI mock renders the bundle output
- **THEN** it SHALL emit deterministic `===ARODONATA_SGM_*===` / `===ARODONATA_EXEC_BUNDLE_*===` blocks with per-SGM and per-VS command entries

#### Scenario: SCN-ITEST-058-3 — Runtime cli-override mutates built-in hardware asset output per node, VSID, SGM, and command key with snapshot and reset isolation

- **GIVEN** a `FileReplayCliMock` with runtime CLI overrides registered via `set_cli_override`
- **WHEN** built-in commands execute for the overridden `(node_name, vsid, sgm_id, command_key)` tuples
- **THEN** the override output SHALL win over the built-in fixture, other tuples SHALL keep built-in output, and `snapshot_state`/`restore_state`/`reset` SHALL isolate the overrides deterministically

#### Scenario: SCN-ITEST-058-4 — Gateway attribute patches and overlays reflect in built-in CLI outputs without mutating disk fixtures

- **GIVEN** a `FileReplayApiMock` with patched gateway attributes or overlay-provided gateway metadata
- **WHEN** built-in commands execute for the patched/overlaid gateway
- **THEN** the built-in responder SHALL reflect the patched/overlaid metadata (hardware, version, cluster membership) deterministically without writing to the base dataset directory

#### Scenario: SCN-ITEST-058-5 — Built-in R82.10/R82.20 VPN CLI responders emit bordered tunnel tables, kernel-table summaries, and case-sensitive cpstat vpn flavors with ClusterXL Active/Standby fidelity

- **GIVEN** a `FileReplayApiMock` and `FileReplayCliMock` backed by `enterprise_raw_dataset` (`v1.5.6`) with PQC-active-domain gateways (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) and the `Perimeter` ClusterXL pair (`perim-edge-1a` active, `perim-edge-1b` standby)
- **WHEN** `vpn tu tlist`, `fw tab -t ikev2_sas -s`, `fw tab -t ike2sas -s`, `cpstat vpn -f IKE`, `cpstat vpn -f ipsec`, `cpstat vpn -f remote_access`, and wrong-case flavors (`-f ike`, `-f IPSEC`) execute over SSH (`execute_command`), CPRID (`one time`, `repository`, and compiled `GatewayCommandBundle`), or a runtime `cli-override` (`/__testing__/cli-override` / `set_cli_override`) wins at Tier 1
- **THEN** `vpn tu tlist` SHALL emit `|`-prefixed ASCII-bordered `Connected` tunnel boxes carrying `| Peer: 198.51.101.{10+dom_idx} - Peer_<dom>_External_GW_01 | MSA: ... | i: ... ref: ... |`, `Out SPI`/`In SPI` aligned with the deterministic `blade: "VPN"` IKE fixture SPIs (`0x{dom_idx:02x}11aa01`/`0x{dom_idx:02x}22bb01` and the classical `0x{dom_idx:02x}33cc02`/`0x{dom_idx:02x}44dd02`), `State: Connected`, and `IKEv2`; the active ClusterXL member SHALL carry `In Stat:`/`Out Stat:` lines while a Standby member SHALL emit the state-synced `Connected` entry with the same `Out SPI` and SHALL omit both stat lines (`EA-049`)
- **AND** `fw tab -t <real kernel table> -s` SHALL emit a whitespace-delimited `localhost <table_name> <id> <vals> <peak> <slinks>` summary row without a `#VALS =` header, while `fw tab -t ike2sas` (with or without `-s`) SHALL return empty/no-table output with `RC=0`
- **AND** `cpstat vpn -f IKE` and `-f ipsec` (exact case) SHALL return realistic stats with `RC=0` (the `ipsec` flavor exposing `IPsec Remote Access Licenses:`), while `-f remote_access` or any wrong-case flavor SHALL fail closed with `RC=1` and realistic stderr
- **AND** a Tier 1 runtime `cli-override` SHALL replace the built-in VPN output for the matched target tuple across all three execution paths, and `reset()` SHALL restore the built-in baseline

### Requirement: PQC, HTTPS Inspection, VPN, and PKI Management API Emulation and Dataset v1.4.0

**ID**: REQ-ITEST-059\
**Intent**: Emulate PQC, HTTPS, VPN, CA, and interoperable Management APIs on the enterprise raw dataset with R82.20 payload fidelity.\
**Non-goals**: Altering the 9 legacy manifest counts or modifying production SDK transport/cache/adapter modules.

Dataset `v1.5.6` SHALL provide deterministic PQC, HTTPS, VPN, CA, and interoperable fixtures without changing the 9 legacy counts, including 19 VPN communities covering the full PQC classification spectrum. `FileReplayApiMock` SHALL serve all 11 plural/rulebase and 7 singular commands under `enforce_api_contract=True` with pagination, `details-level`, `filter`, HTTP 404 misses, version gating, `where-used`, delete blocking, overlays, reset isolation, and nested remote-access encryption.

#### Scenario: SCN-ITEST-059-1 — Dataset v1.4.0 generates deterministic PQC, HTTPS, VPN, CA, and interoperable fixtures while preserving all 9 legacy manifest counts

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `DATASET_VERSION` (`"1.5.6"), all 9 legacy manifest counts (`10`,`9`,`346`,`317`,`2951`,`210`,`1050`,`120`,`327`) SHALL remain unchanged, and additive PQC/HTTPS/VPN/CA counts SHALL be populated with byte-for-byte deterministic parity
- **AND** HTTPS layers SHALL avoid colliding with `"Branch_HTTPS"` and HTTPS rules SHALL not reference `uid-perimeter-bulk-host-001` or objects expected to remain unused

#### Scenario: SCN-ITEST-059-2 — Plural and singular PQC, HTTPS, VPN, CA, and interoperable commands support pagination, details-level, filter, and HTTP 404 on miss

- **GIVEN** a `FileReplayApiMock(enforce_api_contract=True)` on `v2.2`
- **WHEN** callers query all 11 plural/rulebase commands (`show-https-layers`, `show-https-layer`, `show-https-rulebase`, `show-multiple-key-exchanges-objects`, `show-vpn-communities-meshed`, `show-vpn-communities-star`, `show-vpn-communities-remote-access`, `show-trusted-cas`, `show-external-trusted-cas`, `show-opsec-trusted-cas`, `show-interoperable-devices`) and all 7 singular commands (`show-multiple-key-exchanges`, `show-vpn-community-meshed`, `show-vpn-community-star`, `show-vpn-community-remote-access`, `show-external-trusted-ca`, `show-opsec-trusted-ca`, `show-interoperable-device`)
- **THEN** plural commands SHALL support `limit`, `offset`, `details-level` (`uid`, `standard`, `full`), and `filter` substring matching
- **AND** singular lookups SHALL apply `details-level` projection and fail closed with HTTP `404` `generic_err_object_not_found` on missing objects

#### Scenario: SCN-ITEST-059-3 — ApiContractChecker enforces v1.9 vs v2.2 command availability across PQC and Trusted CA endpoints

- **GIVEN** a `FileReplayApiMock(enforce_api_contract=True)` configured on `v1.9` vs `v2.2`
- **WHEN** `show-multiple-key-exchanges-objects`, `show-multiple-key-exchanges`, `show-trusted-cas`, `show-external-trusted-cas`, and `show-opsec-trusted-cas` are invoked
- **THEN** `v1.9` SHALL reject those `v2+`-only commands at `ApiContractChecker`, whereas `v2.2` SHALL serve all of them cleanly

#### Scenario: SCN-ITEST-059-4 — HTTPS rulebases and VPN communities integrate with where-used, delete referential integrity, overlays, seeding, and snapshot/reset

- **GIVEN** objects, gateways, interoperable devices, CAs, and Multiple Key Exchange objects referenced in HTTPS rulebases (`certificate` and rule cells) and VPN communities (`gateways`, `center-gateways`, `satellite-gateways`, `user-groups`, `multiple-key-exchanges`)
- **WHEN** `where-used`, `show-unused-objects`, `delete-*`, `overlay_dirs`, `seed_domain_object`, `snapshot_state()`, `restore_state()`, and `reset()` execute
- **THEN** referenced entities SHALL appear in `where-used`, be excluded from `show-unused-objects`, and block deletion with `generic_err_object_cannot_be_deleted`
- **AND** `overlay_dirs`, `seed_domain_object` (including `show-https-layers`), `snapshot_state()`, `restore_state()`, and `reset()` SHALL work seamlessly across all new collections

#### Scenario: SCN-ITEST-059-5 — R82.20 vpn-community-remote-access nested encryption and vpn-community-star stale multiple-key-exchanges fixture fidelity

- **GIVEN** the generated `v1.5.6` dataset loaded into `FileReplayApiMock` and `CheckPointReplayHttpServer` with `enforce_api_contract=True` on `v2.2`
- **WHEN** callers query `show-vpn-community-remote-access` / `show-vpn-communities-remote-access` and `show-vpn-community-star` / `show-vpn-communities-star` across PQC-active domains
- **THEN** `vpn-community-remote-access` SHALL nest `encryption-method`, `ike-phase-1`, and `ike-phase-2` under `"encryption"` (without flat top-level `"encryption-method"` or `"encryption-suite"`), while substring `filter` and `where-used` continue to resolve nested `"encryption"` fields
- **AND** `vpn-community-star` on even PQC-active domains (`Perimeter`, `Partner_DMZ`) SHALL set `use-multiple-key-exchanges` to `false` while still populating `"multiple-key-exchanges"` (so callers must gate on `use-multiple-key-exchanges is True`), whereas odd PQC-active domains (`Branch`, `DC_Pod`) SHALL set `use-multiple-key-exchanges` to `true` with `"multiple-key-exchanges"` populated
- **AND** on `Perimeter` and `Partner_DMZ`, `where-used` for `uid-mke-<dom>-pqc1024` SHALL list the additive `uid-vpn-meshed-<dom>-pqc-ready` community (active `use-multiple-key-exchanges: true` reference) while `uid-vpn-star-<dom>-hub` SHALL NOT appear (stale `use-multiple-key-exchanges: false` reference)

#### Scenario: SCN-ITEST-059-6 — Dataset v1.5.5 adds 7 deterministic VPN communities covering the full PQC classification spectrum while preserving all original fixture shapes

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED` and the generated `v1.5.6` dataset loaded into `FileReplayApiMock(enforce_api_contract=True)` on `v2.2`
- **WHEN** callers inspect `manifest["counts"]`, query singular `show-vpn-community-meshed` / `show-vpn-community-star` for all 7 new communities, and run `where-used` on their member gateways and `uid-mke-<dom>-pqc1024` objects
- **THEN** manifest totals SHALL equal `total_vpn_communities_meshed=9`, `total_vpn_communities_star=6`, `total_vpn_communities_remote_access=4`, and all 12 original VPN communities SHALL remain byte-for-byte unmodified
- **AND** the 4 `VPN_Meshed_<dom>_PQC_Ready` communities (`Branch` gw-004/006, `Perimeter` dmz-02/04, `DC_Pod` vm-gw-03/maestro-sg-04, `Partner_DMZ` onearm-03/04) SHALL carry `aes-256`/`sha384`/`group-20` phase-1 with active `uid-mke-<dom>-pqc1024` refs in both phases and zero interoperable-device peers, each singular lookup SHALL resolve, and `where-used` SHALL list each community for its member gateways and MKE objects
- **AND** `VPN_Star_Perimeter_QSKE_Off` SHALL set `use-multiple-key-exchanges: false` with the `multiple-key-exchanges` key absent, `VPN_Star_Branch_Kyber_Draft` SHALL omit both MKE keys with `group-19`, and `VPN_Meshed_DC_Pod_Unused_Legacy` SHALL carry explicit `"gateways": []` with `3des`/`sha1`/`group-2` and `"prefer ikev2 but support ikev1"`, staying safe from gateway and MKE `where-used` results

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

### Requirement: Deterministic Dataset v1.5.4 Built-In Log Fixtures and Rolling-Window Materialization

**ID**: REQ-ITEST-061\
**Intent**: Provide realistic, deterministic HTTPS Inspection PQC, canonical R82.20 `blade: "VPN"` IKE negotiation (including ClusterXL active-member `orig` and SPI correlation), Firewall, IPS, App Control, and Audit log datasets with relative-age timestamps so replay tests never rot with wall-clock time.\
**Non-goals**: Recording or shipping real customer SmartLog dumps.

Dataset `v1.5.6` SHALL generate deterministic per-domain log fixtures (`logs/<domain>.json`, `total_logs=176`, `total_https_inspection_logs=48`, `total_audit_logs=18`, `total_vpn_ike_logs=20`) with `relative_age_seconds` covering HTTPS Inspection PQC, Bypass, TLS failure, `Control`, canonical `blade: "VPN"` IKE, Firewall, IPS, App Control, and Audit. `show-logs` filters SHALL allow optional horizontal whitespace after `:` while rejecting dangling `field:`.

#### Scenario: SCN-ITEST-061-1 — Dataset v1.5.2 preserves all 9 legacy, 10 Wave M2, HTTPS, and Audit counts while adding deterministic cross-referenced VPN IKE log fixtures

- **GIVEN** the generated `enterprise_raw_dataset` fixtures on disk
- **WHEN** manifest counts and per-domain `logs/<domain>.json` entries are inspected
- **THEN** `manifest["version"]` SHALL equal `DATASET_VERSION` (`"1.5.6"`), all 9 legacy manifest counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`), all 10 Wave M2 PQC/HTTPS/VPN/CA counts, `total_logs` (`176`), `total_https_inspection_logs` (`48`), `total_audit_logs` (`18`), and `total_vpn_ike_logs` (`20`) SHALL hold with byte-for-byte deterministic parity
- **AND** every log entry SHALL carry `relative_age_seconds` (no static `time`), a `rule_uid` referencing the corresponding domain rule, and an `orig` belonging to a policy-enforcing gateway of that domain – with the single ClusterXL Active-Up exception that canonical `blade: "VPN"` IKE records of a policy cluster (`CpmiGatewayCluster` / `simple-cluster`) carry the active `cluster-member` hostname (`perim-edge-1a`) rather than the parent cluster object name, while `dc-pod-vsw207` and non-policy appliances SHALL still never appear as `orig`

#### Scenario: SCN-ITEST-061-2 — Built-in HTTPS Inspection logs cover all four PQC dual-leg postures, Bypass, TLS failure, and Control filtering

- **GIVEN** the generated dataset loaded into `FileReplayApiMock` on `v2.2`
- **WHEN** `show-logs` is queried in each PQC-active domain (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) with `blade:"HTTPS Inspection"`
- **THEN** the emulator SHALL expose both-leg `both_legs_pqc` (client and gateway legs ML-KEM), `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, and `both_legs_classical` records with R82.20 SmartLog field names, plus Bypass (`type: "Session"`, `https_inspection_action: "Bypass"`, non-PQC destination), TLS-failure (`action: "Drop"`), and `type: "Control"` records (`EA-044`)
- **AND** spaced and unspaced filters `blade:"HTTPS Inspection" AND NOT type:Control`, `client_to_gateway_group: "X25519MLKEM768"`, `gateway_to_server_group: "X25519MLKEM768"`, `https_inspection_action: "Bypass"`, `action: "Drop" AND blade:"HTTPS Inspection"`, `action: "Reject"`, and `action: "Accept" AND blade:"HTTPS Inspection"` SHALL match the expected deterministic records while dangling `field:` before EOF, `)`, or boolean operators (`AND`/`OR`/`NOT`) SHALL fail closed with `LogFilterSyntaxError`

#### Scenario: SCN-ITEST-061-3 — Relative-age timestamps materialize cleanly across all rolling-window and custom time frames with optional reference_time

- **GIVEN** the dataset logs loaded into `FileReplayApiMock`
- **WHEN** `show-logs` materializes timestamps for each documented rolling window and custom frame
- **THEN** every record SHALL receive an `{"iso-8601": "...Z", "posix": <ms>}` `time` derived from `relative_age_seconds`, and an explicit `reference_time` SHALL shift the materialized window deterministically

#### Scenario: SCN-ITEST-061-4 — Built-in blade:"VPN" IKE negotiation logs model hybrid PQC and classical correlation while blade:"IPsec VPN" returns 0

- **GIVEN** the dataset `v1.5.6` loaded into `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **WHEN** `show-logs` is queried with `blade:"VPN"` (canonical R82.20 SmartLog blade) in each PQC-active domain
- **THEN** the emulator SHALL return 5 deterministic IKE records per domain (3 hybrid PQC Meshed + 2 classical Star) carrying `vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` (`AKE1: ML-KEM 1024.` on the hybrid Intermediate record, empty on the classical one), IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier` (`cookier` absent on the Initial record), and `srckeyid`/`dstkeyid`/`ike_ids` on the Auth records (`EA-049`), while `blade:"IPsec VPN"` SHALL return `0`
- **AND** the `Perimeter` ClusterXL hybrid PQC VPN IKE logs (`log-perimeter-vpn-ike-001..003`) SHALL carry `orig == "perim-edge-1a"` (the active cluster member) and SHALL never carry the parent cluster object name `"perim-edge-cluster"`, while standalone and Virtual System domains keep their unchanged `orig`
- **AND** the `srckeyid`/`dstkeyid` of the hybrid PQC Auth record SHALL equal the deterministic `Out SPI`/`In SPI` values emitted by the built-in `vpn tu tlist` responder for that domain (SPI correlation, `EA-049`)
- **AND** the same records SHALL be returned with identical counts and fields through the authenticated HTTPS seam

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

### Requirement: Canonical Collection-Key Resolution, Split-Brain Prevention, and Empty-Domain Fallbacks

**ID**: REQ-ITEST-064\
**Intent**: Align `FileReplayApiMock` collection-key resolution with real Check Point Management API semantics by prioritizing domain-specific keys over generic `"objects"`, preventing split-brain duplicate keys, and providing canonical empty-collection fallbacks for brand-new overlay domains.\
**Non-goals**: Modifying production SDK response models, `pager.py`, or `rulebase/collector.py` (canonical keys already consumed there).

`FileReplayApiMock` SHALL resolve collection keys with domain-specific keys (`"packages"`, `"access-layers"`, `"https-layers"`, `"threat-layers"`) preceding `"objects"`, provide empty-collection fallbacks for `show-packages` / `show-access-layers`, and eliminate redundant `"objects"` duplication from generated fixtures while remaining 100% backward-compatible with legacy dual-key or `"objects"`-only datasets.

#### Scenario: SCN-ITEST-064-1 — Canonical key priority serves "packages" and "access-layers" with empty-domain fallbacks

- **GIVEN** a `FileReplayApiMock` loaded with the `v1.5.6` dataset and an overlay domain lacking `show-packages.json` / `show-access-layers.json`
- **WHEN** `api_call("show-packages")` and `api_call("show-access-layers")` execute on both a normal domain and the overlay domain
- **THEN** responses SHALL use `"packages"` and `"access-layers"` as collection keys (never `"objects"`), matching the generated `v1.5.6` fixture shape
- **AND** the overlay domain SHALL return `{"packages": [], "from": 0, "to": 0, "total": 0}` and `{"access-layers": [], "from": 0, "to": 0, "total": 0}` respectively instead of HTTP 400

#### Scenario: SCN-ITEST-064-2 — seed_domain_object on canonical collections is immediately visible and eliminates split-brain

- **GIVEN** a `FileReplayApiMock` with a domain whose `show-packages.json` bucket contains legacy dual-key (`"packages"` + stale `"objects"`) or `"objects"`-only data
- **WHEN** `mock.seed_domain_object("Branch", "show-packages", {...})` or `mock.seed_domain_object("Branch", "show-access-layers", {...})` executes and `api_call("show-packages")` / `api_call("show-access-layers")` follows
- **THEN** the seeded object SHALL be immediately visible in the response under `"packages"` / `"access-layers"`
- **AND** the `"objects"` key SHALL be removed from the bucket and existing items preserved without loss

#### Scenario: SCN-ITEST-064-3 — Declarative overlays cross-merge canonical and legacy datasets without split-brain

- **GIVEN** an `overlay_dirs` entry containing `domains/Branch/show-packages.json` (`{"packages": [...]}`) or `show-access-layers.json` (`{"access-layers": [...]}`) and a base dataset with either canonical or legacy `"objects"`-only or dual-key shape for the same command
- **WHEN** `FileReplayApiMock(overlay_dirs=...)` initializes and serves `show-packages` / `show-access-layers`
- **THEN** overlay items SHALL upsert/delete cleanly against base items under the canonical key with recomputed `from`/`to`/`total`
- **AND** the merged result SHALL contain zero leftover `"objects"` key when the canonical key is active

#### Scenario: SCN-ITEST-064-4 — Legacy dual-key and "objects"-only datasets remain backward-compatible

- **GIVEN** a legacy third-party dataset where `show-packages.json` contains BOTH `"packages"` and a stale/divergent `"objects"` key (and similarly for `show-access-layers.json`), or contains only `"objects"`
- **WHEN** `FileReplayApiMock` loads and serves `show-packages` / `show-access-layers` from that dataset
- **THEN** the canonical key (`"packages"` / `"access-layers"`) SHALL always take priority over `"objects"` when both are present
- **AND** `"objects"`-only datasets SHALL still serve cleanly with `"objects"` as the collection key (no regression for `arodonata-pro` or `FPCR_v2`)
