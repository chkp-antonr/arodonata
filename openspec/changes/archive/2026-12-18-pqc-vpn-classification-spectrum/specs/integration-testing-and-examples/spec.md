# Spec Delta: PQC VPN Classification Spectrum (Dataset v1.5.5)

## MODIFIED Requirements

### Requirement: PQC, HTTPS Inspection, VPN, and PKI Management API Emulation and Dataset v1.4.0

**ID**: REQ-ITEST-059\
**Intent**: Emulate PQC, HTTPS, VPN, CA, and interoperable Management APIs on the enterprise raw dataset with R82.20 payload fidelity.\
**Non-goals**: Altering the 9 legacy manifest counts or modifying production SDK transport/cache/adapter modules.

Dataset `v1.5.5` SHALL provide deterministic PQC, HTTPS, VPN, CA, and interoperable fixtures without changing the 9 legacy counts, including 19 VPN communities covering the full PQC classification spectrum. `FileReplayApiMock` SHALL serve all 11 plural/rulebase and 7 singular commands under `enforce_api_contract=True` with pagination, `details-level`, `filter`, HTTP 404 misses, version gating, `where-used`, delete blocking, overlays, reset isolation, and nested remote-access encryption.

#### Scenario: SCN-ITEST-059-1 — Dataset v1.4.0 generates deterministic PQC, HTTPS, VPN, CA, and interoperable fixtures while preserving all 9 legacy manifest counts

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `DATASET_VERSION` (`"1.5.5"`), all 9 legacy manifest counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`) SHALL remain unchanged, and additive PQC/HTTPS/VPN/CA counts SHALL be populated with byte-for-byte deterministic parity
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

- **GIVEN** the generated `v1.5.5` dataset loaded into `FileReplayApiMock` and `CheckPointReplayHttpServer` with `enforce_api_contract=True` on `v2.2`
- **WHEN** callers query `show-vpn-community-remote-access` / `show-vpn-communities-remote-access` and `show-vpn-community-star` / `show-vpn-communities-star` across PQC-active domains
- **THEN** `vpn-community-remote-access` SHALL nest `encryption-method`, `ike-phase-1`, and `ike-phase-2` under `"encryption"` (without flat top-level `"encryption-method"` or `"encryption-suite"`), while substring `filter` and `where-used` continue to resolve nested `"encryption"` fields
- **AND** `vpn-community-star` on even PQC-active domains (`Perimeter`, `Partner_DMZ`) SHALL set `use-multiple-key-exchanges` to `false` while still populating `"multiple-key-exchanges"` (so callers must gate on `use-multiple-key-exchanges is True`), whereas odd PQC-active domains (`Branch`, `DC_Pod`) SHALL set `use-multiple-key-exchanges` to `true` with `"multiple-key-exchanges"` populated
- **AND** on `Perimeter` and `Partner_DMZ`, `where-used` for `uid-mke-<dom>-pqc1024` SHALL list the additive `uid-vpn-meshed-<dom>-pqc-ready` community (active `use-multiple-key-exchanges: true` reference) while `uid-vpn-star-<dom>-hub` SHALL NOT appear (stale `use-multiple-key-exchanges: false` reference)

#### Scenario: SCN-ITEST-059-6 — Dataset v1.5.5 adds 7 deterministic VPN communities covering the full PQC classification spectrum while preserving all original fixture shapes

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED` and the generated `v1.5.5` dataset loaded into `FileReplayApiMock(enforce_api_contract=True)` on `v2.2`
- **WHEN** callers inspect `manifest["counts"]`, query singular `show-vpn-community-meshed` / `show-vpn-community-star` for all 7 new communities, and run `where-used` on their member gateways and `uid-mke-<dom>-pqc1024` objects
- **THEN** manifest totals SHALL equal `total_vpn_communities_meshed=9`, `total_vpn_communities_star=6`, `total_vpn_communities_remote_access=4`, and all 12 original VPN communities SHALL remain byte-for-byte unmodified
- **AND** the 4 `VPN_Meshed_<dom>_PQC_Ready` communities (`Branch` gw-004/006, `Perimeter` dmz-02/04, `DC_Pod` vm-gw-03/maestro-sg-04, `Partner_DMZ` onearm-03/04) SHALL carry `aes-256`/`sha384`/`group-20` phase-1 with active `uid-mke-<dom>-pqc1024` refs in both phases and zero interoperable-device peers, each singular lookup SHALL resolve, and `where-used` SHALL list each community for its member gateways and MKE objects
- **AND** `VPN_Star_Perimeter_QSKE_Off` SHALL set `use-multiple-key-exchanges: false` with the `multiple-key-exchanges` key absent, `VPN_Star_Branch_Kyber_Draft` SHALL omit both MKE keys with `group-19`, and `VPN_Meshed_DC_Pod_Unused_Legacy` SHALL carry explicit `"gateways": []` with `3des`/`sha1`/`group-2` and `"prefer ikev2 but support ikev1"`, staying safe from gateway and MKE `where-used` results

### Requirement: Deterministic Dataset v1.5.4 Built-In Log Fixtures and Rolling-Window Materialization

**ID**: REQ-ITEST-061\
**Intent**: Provide deterministic, gateway- and rule-referenced HTTPS Inspection PQC dual-leg, canonical R82.20 `blade: "VPN"` IKE negotiation, and Firewall/VPN/IPS/Application Control/Audit log fixtures whose rolling windows stay non-empty on any date, aligned to R82.20 SmartLog field names.\
**Non-goals**: Altering any of the 9 legacy manifest counts, 10 Wave M2 PQC/HTTPS/VPN/CA counts, `total_https_inspection_logs` (`48`), `total_audit_logs` (`18`), `total_vpn_ike_logs` (`20`), or adding metadata-empty `Session` rows to HTTPS Inspection fixtures.

Dataset `v1.5.5` SHALL generate deterministic per-domain log fixtures (`logs/<domain>.json`) using `relative_age_seconds` offsets covering HTTPS Inspection PQC postures, Bypass, TLS failure, `Control`, canonical R82.20 `blade: "VPN"` IKE negotiation records (hybrid PQC and classical), Firewall, `VPN-1 & FireWall-1`, IPS, Application Control, and Audit logs (`total_logs=176`, `total_https_inspection_logs=48`, `total_audit_logs=18`, `total_vpn_ike_logs=20`).

#### Scenario: SCN-ITEST-061-1 — Dataset v1.5.2 preserves all 9 legacy, 10 Wave M2, HTTPS, and Audit counts while adding deterministic cross-referenced VPN IKE log fixtures

- **GIVEN** `generate_enterprise_raw_dataset()` running with `DEFAULT_SEED`
- **WHEN** the dataset is generated into a fresh directory and compared against `tests/fixtures/enterprise_raw_dataset/`
- **THEN** `manifest["version"]` SHALL equal `"1.5.5"`, all 9 legacy counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`), all 10 Wave M2 PQC/HTTPS/VPN/CA counts, `total_https_inspection_logs` (`48`), and `total_audit_logs` (`18`) SHALL remain unchanged, while `total_logs` SHALL equal `176` and `total_vpn_ike_logs` SHALL equal `20` with byte-for-byte deterministic parity
- **AND** every generated log entry SHALL store `relative_age_seconds` (no wall-clock timestamps on disk) and reference only real policy-enforcing gateways (never L2 Virtual Switches such as `dc-pod-vsw207`) and exact dataset HTTPS/access rule UIDs and names

#### Scenario: SCN-ITEST-061-2 — Built-in HTTPS Inspection logs cover all four PQC dual-leg postures, Bypass, TLS failure, and Control filtering

- **GIVEN** the generated dataset `v1.5.5` loaded into `FileReplayApiMock`
- **WHEN** `show-logs` queries `Branch`, `Perimeter`, `DC_Pod`, and `Partner_DMZ` with `blade:"HTTPS Inspection"` and `blade:"HTTPS Inspection" AND NOT type:Control`
- **THEN** each PQC-active domain SHALL expose `Inspect` logs (`type: "Connection"`) using `client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, and `gateway_to_server_group` covering `both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, and `both_legs_classical` (TLSv1.3 and legacy TLSv1.2), plus `Bypass` logs (`type: "Session"`, `HTTPS_inspection_rule_name`, `bypass_reason`, `resource`, `proxied_server_ip`) and TLS failure alerts (`type: "Connection"`, `failure_details`)
- **AND** `blade:"HTTPS Inspection" AND NOT type:Control` SHALL exclude the `type: "Control"` records while retaining all 11 `Inspect`, `Bypass`, and TLS failure entries per PQC-active domain

#### Scenario: SCN-ITEST-061-3 — Relative-age timestamps materialize cleanly across all rolling-window and custom time frames with optional reference_time

- **GIVEN** a `FileReplayApiMock` with built-in relative-age logs and an optional pinned UTC `reference_time`
- **WHEN** `show-logs` queries every rolling-window `time-frame` (`last-hour`, `today`, `last-24-hours`, `yesterday`, `this-week`, `last-7-days`, `this-month`, `last-30-days`, `all-time`) and a multi-day `custom` range
- **THEN** every materialized log entry SHALL carry `"time": {"iso-8601": "<YYYY-MM-DDTHH:MM:SSZ>", "posix": <epoch_ms>}` with internal `relative_age_seconds` stripped
- **AND** each rolling-window and multi-day `custom` time frame SHALL return deterministic non-empty slices relative to `reference_time` (or current UTC when unpinned)

#### Scenario: SCN-ITEST-061-4 — Built-in blade:"VPN" IKE negotiation logs model hybrid PQC and classical correlation while blade:"IPsec VPN" returns 0

- **GIVEN** the generated dataset `v1.5.5` loaded into `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **WHEN** `show-logs` queries PQC-active domains (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) with `blade:"VPN"`, `blade:"IPsec VPN"`, `blade:"VPN-1 & FireWall-1"`, `cookiei:...`, `srckeyid:...`, `methods:"*ML-KEM*"`, `methods:"AKE1: ML-KEM 1024."`, `peer_gateway:<ip>`, `peer_gateway_attr:"Peer_<domain>_External_GW_01"`, and free-text `"ML-KEM 1024"` / `"Peer_<domain>_External_GW_01"`
- **THEN** each PQC-active domain SHALL return 5 `blade: "VPN"` records (20 total) carrying `vpn_feature_name: "IKE"`, `action: "Key Install"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]`, IP-literal `peer_gateway` (`198.51.101.{10 + dom_idx}`), and `peer_gateway_attr: [{"isCHKPObject": "true", "resolved": "Peer_<domain>_External_GW_01"}]` without legacy synthetic keys (`ike_version`, `ike_phase`, `ike_methods`, `message`): a 3-record hybrid PQC tunnel sharing `(orig, cookiei)` (Initial without `cookier`, Intermediate with `cookier` and `methods: ["AKE1: ML-KEM 1024."]`, and Auth with `cookier`, `srckeyid`, `dstkeyid`, `ike_ids`, and `community: "VPN_Meshed_<domain>_PQC"`) and a 2-record classical IKEv2 tunnel sharing `(orig, cookiei)` with no Intermediate (Initial without `cookier` and Auth with `cookier`, `srckeyid`, `dstkeyid`, `ike_ids`, and `community: "VPN_Star_<domain>_Hub"`)
- **AND** `_replay_log_filter.py` SHALL match `list[str]` (`methods`) and nested `Mapping` (`peer_gateway_attr`) values for field and free-text queries while `blade:"VPN"` remains strict exact scalar match, `blade:"IPsec VPN"` returns `0` records, and `blade:"VPN-1 & FireWall-1"` Encrypt/Decrypt records remain intact

### Requirement: Canonical Collection-Key Resolution, Split-Brain Prevention, and Empty-Domain Fallbacks

**ID**: REQ-ITEST-064\
**Intent**: Align `FileReplayApiMock` collection-key resolution with real Check Point Management API semantics by prioritizing domain-specific keys over generic `"objects"`, preventing split-brain duplicate keys, and providing canonical empty-collection fallbacks for brand-new overlay domains.\
**Non-goals**: Modifying production SDK response models, `pager.py`, or `rulebase/collector.py` (canonical keys already consumed there).

`FileReplayApiMock` SHALL resolve collection keys with domain-specific keys (`"packages"`, `"access-layers"`, `"https-layers"`, `"threat-layers"`) preceding `"objects"`, provide empty-collection fallbacks for `show-packages` / `show-access-layers`, and eliminate redundant `"objects"` duplication from generated fixtures while remaining 100% backward-compatible with legacy dual-key or `"objects"`-only datasets.

#### Scenario: SCN-ITEST-064-1 — Canonical key priority serves "packages" and "access-layers" with empty-domain fallbacks

- **GIVEN** a `FileReplayApiMock` loaded with the `v1.5.5` dataset and an overlay domain lacking `show-packages.json` / `show-access-layers.json`
- **WHEN** `api_call("show-packages")` and `api_call("show-access-layers")` execute on both a normal domain and the overlay domain
- **THEN** responses SHALL use `"packages"` and `"access-layers"` as collection keys (never `"objects"`), matching the generated `v1.5.5` fixture shape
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
