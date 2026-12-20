# Spec Delta: Audit Wave 2 – Replay Mock Hardening (Test Token, Task Fixtures, UID Uniqueness, show-changes Matrix)

## MODIFIED Requirements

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
