# integration-testing-and-examples – Delta Spec

## MODIFIED Requirements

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

### Requirement: Deterministic Dataset v1.5.4 Built-In Log Fixtures and Rolling-Window Materialization

**ID**: REQ-ITEST-061\
**Intent**: Provide deterministic, gateway- and rule-referenced HTTPS Inspection PQC dual-leg, canonical R82.20 `blade: "VPN"` IKE negotiation, and Firewall/VPN/IPS/Application Control/Audit log fixtures whose rolling windows stay non-empty on any date, aligned to R82.20 SmartLog field names and live ClusterXL Active-Up `orig` attribution.\
**Non-goals**: Altering any of the 9 legacy manifest counts, 10 Wave M2 PQC/HTTPS/VPN/CA counts, `total_https_inspection_logs` (`48`), `total_audit_logs` (`18`), `total_vpn_ike_logs` (`20`), or adding metadata-empty `Session` rows to HTTPS Inspection fixtures.

Dataset `v1.5.6` SHALL generate deterministic per-domain log fixtures (`logs/<domain>.json`) using `relative_age_seconds` offsets covering HTTPS Inspection PQC postures, Bypass, TLS failure, `Control`, canonical R82.20 `blade: "VPN"` IKE negotiation records (hybrid PQC and classical, ClusterXL orig = active member), Firewall, `VPN-1 & FireWall-1`, IPS, Application Control, and Audit logs (`total_logs=176`, `total_https_inspection_logs=48`, `total_audit_logs=18`, `total_vpn_ike_logs=20`).

#### Scenario: SCN-ITEST-061-1 — Dataset v1.5.2 preserves all 9 legacy, 10 Wave M2, HTTPS, and Audit counts while adding deterministic cross-referenced VPN IKE log fixtures

- **GIVEN** the generated `enterprise_raw_dataset` fixtures on disk
- **WHEN** manifest counts and per-domain `logs/<domain>.json` entries are inspected
- **THEN** `manifest["version"]` SHALL equal `DATASET_VERSION` (`"1.5.6"`), all 9 legacy manifest counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`), all 10 Wave M2 PQC/HTTPS/VPN/CA counts, `total_logs` (`176`), `total_https_inspection_logs` (`48`), `total_audit_logs` (`18`), and `total_vpn_ike_logs` (`20`) SHALL hold with byte-for-byte deterministic parity
- **AND** every log entry SHALL carry `relative_age_seconds` (no static `time`), a `rule_uid` referencing the corresponding domain rule, and an `orig` belonging to a policy-enforcing gateway of that domain – with the single ClusterXL Active-Up exception that canonical `blade: "VPN"` IKE records of a policy cluster (`CpmiGatewayCluster` / `simple-cluster`) carry the active `cluster-member` hostname (`perim-edge-1a`) rather than the parent cluster object name, while `dc-pod-vsw207` and non-policy appliances SHALL still never appear as `orig`

#### Scenario: SCN-ITEST-061-2 — Built-in HTTPS Inspection logs cover all four PQC dual-leg postures, Bypass, TLS failure, and Control filtering

- **GIVEN** the generated dataset loaded into `FileReplayApiMock` on `v2.2`
- **WHEN** `show-logs` is queried in each PQC-active domain (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) with `blade:"HTTPS Inspection"`
- **THEN** the emulator SHALL expose both-leg `both_legs_pqc` (client and gateway legs ML-KEM), `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, and `both_legs_classical` records with R82.20 SmartLog field names, plus Bypass (non-PQC destination, no `type`), TLS-failure, and `type: "Control"` records
- **AND** filters `blade:"HTTPS Inspection" AND NOT type:Control`, `client_to_gateway_group: "X25519MLKEM768"`, `gateway_to_server_group: "X25519MLKEM768"`, `type: "Bypass"`, `action: "Reject"`, and `action: "Accept" AND blade:"HTTPS Inspection"` SHALL match the expected deterministic records

#### Scenario: SCN-ITEST-061-3 — Relative-age timestamps materialize cleanly across all rolling-window and custom time frames with optional reference_time

- **GIVEN** the dataset logs loaded into `FileReplayApiMock`
- **WHEN** `show-logs` materializes timestamps for each documented rolling window and custom frame
- **THEN** every record SHALL receive an `{"iso-8601": "...Z", "posix": <ms>}` `time` derived from `relative_age_seconds`, and an explicit `reference_time` SHALL shift the materialized window deterministically

#### Scenario: SCN-ITEST-061-4 — Built-in blade:"VPN" IKE negotiation logs model hybrid PQC and classical correlation while blade:"IPsec VPN" returns 0

- **GIVEN** the dataset `v1.5.6` loaded into `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **WHEN** `show-logs` is queried with `blade:"VPN"` (canonical R82.20 SmartLog blade) in each PQC-active domain
- **THEN** the emulator SHALL return 5 deterministic IKE records per domain (3 hybrid PQC Meshed + 2 classical Star) carrying `vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` (`AKE1: ML-KEM 1024.` on the hybrid Intermediate record, empty on the classical one), IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier` (`cookier` absent on the Initial record), `srckeyid`/`dstkeyid` on the Auth record, and `ike_ids` on every record, while `blade:"IPsec VPN"` SHALL return `0`
- **AND** the `Perimeter` ClusterXL hybrid PQC VPN IKE logs (`log-perimeter-vpn-ike-001..003`) SHALL carry `orig == "perim-edge-1a"` (the active cluster member) and SHALL never carry the parent cluster object name `"perim-edge-cluster"`, while standalone and Virtual System domains keep their unchanged `orig`
- **AND** the `srckeyid`/`dstkeyid` of the hybrid PQC Auth record SHALL equal the deterministic `Out SPI`/`In SPI` values emitted by the built-in `vpn tu tlist` responder for that domain (SPI correlation, `EA-049`)
- **AND** the same records SHALL be returned with identical counts and fields through the authenticated HTTPS seam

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
