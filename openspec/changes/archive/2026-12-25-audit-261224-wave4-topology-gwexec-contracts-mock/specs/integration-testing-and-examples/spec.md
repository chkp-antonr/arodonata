# Integration Testing and Examples Delta Specification

## MODIFIED Requirements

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
