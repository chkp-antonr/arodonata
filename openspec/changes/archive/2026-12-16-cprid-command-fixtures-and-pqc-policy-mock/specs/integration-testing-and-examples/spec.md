# Spec Delta

## ADDED Requirements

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
**Intent**: Provide deterministic gateway-aware Check Point CLI outputs offline.\
**Non-goals**: Hardcoding proprietary downstream (`MMP_v2`) scripts.

`_cli_builtin_fixtures.py` SHALL parse compiled `GatewayCommandBundle` (including base64 `gexec -a`) and standalone standard Check Point commands (`fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `show asset/version/configuration`), emitting deterministic R81.20/R82, SHA-256 hardware, multi-SGM, and VSX outputs overridable per target tuple.

#### Scenario: SCN-ITEST-058-1 — Built-in CLI responder emits deterministic OS, hotfix, status, asset, and R81.20 vs R82 CLISH configuration outputs

- **GIVEN** a `FileReplayApiMock` and `FileReplayCliMock` backed by `enterprise_raw_dataset` containing `R81.20` and `R82.20` gateways, clusters, and Scalable Platforms
- **WHEN** `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, and `clish -c "show configuration"` run via SSH or CPRID
- **THEN** each command SHALL emit deterministic output reflecting gateway version, hardware, management IP, interfaces, cluster role, and SHA-256-derived `Serial Number`, `Model`, `Mgmt MAC`, and `LOM`
- **AND** `clish -c "show configuration"` SHALL emit distinct `R81.20` vs `R82`/`R82.20` syntax differences

#### Scenario: SCN-ITEST-058-2 — Compiled GatewayCommandBundle and gexec scripts emit per-SGM blocks on Scalable Platforms and per-VS blocks on VSX chassis

- **GIVEN** compiled `GatewayCommandBundle` scripts targeting Scalable Platforms (`dc-pod-maestro-sg-04`, `dc-pod-exl-smo-01` with `sgm_scope="all_sgms"`) and VSX chassis (`dc-vsx-chassis-01`, `dc-pod-vsx-local-01` with `vs_scope="all"` or explicit VS lists)
- **WHEN** executed over SSH or CPRID
- **THEN** Scalable Platform `gexec` bundles SHALL emit `[1_01]` and `[1_02]` per-SGM blocks resolving each `(sgm_id, vsid, command_key)` independently through `resolve_cli_command_output(...)`
- **AND** VSX bundles SHALL emit per-VS blocks from `list_virtual_systems(node_name)` while excluding L2 Virtual Switch (`dc-pod-vsw207` / VSID 500)

#### Scenario: SCN-ITEST-058-3 — Runtime cli-override mutates built-in hardware asset output per node, VSID, SGM, and command key with snapshot and reset isolation

- **GIVEN** a running `FileReplayApiMock` or `CheckPointReplayHttpServer(enable_test_control=True)` serving built-in `show_asset_all` output
- **WHEN** `POST /__testing__/cli-override` (or `set_command_override`) overrides `(node_name, vsid, sgm_id, command_key="show_asset_all")` mid-scenario and later `restore_state()` or `reset()` runs
- **THEN** subsequent SSH and CPRID `show_asset_all` calls SHALL return the overridden RMA hardware output for that exact target tuple without affecting other SGMs or nodes
- **AND** `restore_state()` and `reset()` SHALL revert back to the deterministic built-in baseline

#### Scenario: SCN-ITEST-058-4 — Gateway attribute patches and overlays reflect in built-in CLI outputs without mutating disk fixtures

- **GIVEN** a `FileReplayApiMock` with an overlay directory or runtime `patch_gateway_attributes(...)` updating a gateway's `version`, `hardware`, or `interfaces`
- **WHEN** built-in CLI commands (`fw ver`, `clish -c "show asset all"`, `clish -c "show configuration"`) execute against that gateway
- **THEN** built-in outputs SHALL reflect the overlaid or patched gateway metadata without modifying `dataset_dir` on disk

### Requirement: PQC, HTTPS Inspection, VPN, and PKI Management API Emulation and Dataset v1.4.0

**ID**: REQ-ITEST-059\
**Intent**: Emulate PQC, HTTPS, VPN, CA, and interoperable Management APIs on dataset v1.4.0.\
**Non-goals**: Wave M3 `show-logs` or altering the 9 legacy manifest counts.

Dataset `v1.4.0` SHALL add deterministic HTTPS, Multiple Key Exchanges, VPN, CA, and interoperable fixtures without changing the 9 legacy counts. `FileReplayApiMock` SHALL serve all 11 plural/rulebase and 7 singular commands under `enforce_api_contract=True` with pagination, `details-level`, `filter`, HTTP 404 misses, version gating, `where-used`, delete blocking, overlays, and reset isolation.

#### Scenario: SCN-ITEST-059-1 — Dataset v1.4.0 generates deterministic PQC, HTTPS, VPN, CA, and interoperable fixtures while preserving all 9 legacy manifest counts

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `"1.4.0"`, all 9 legacy manifest counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`) SHALL remain unchanged, and additive PQC/HTTPS/VPN/CA counts SHALL be populated with byte-for-byte deterministic parity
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
