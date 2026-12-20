# Spec Delta: Audit Wave 1 – Topology External Reconciliation, Scoring Consistency, and Leader Error Redaction

## MODIFIED Requirements

### Requirement: Extensible Evidence Delta Confidence Scoring

**ID**: REQ-TOPO-013\
**Intent**: Quantify path reliability transparently using configurable signed evidence deltas and conflict penalties.\
**Non-goals**: Policy rule inference evidence (`REQ-TOPO-014`).
`TopologyService` SHALL compute endpoint and flow confidence in `[0.0, 1.0]` by summing configurable signed evidence deltas (`TopologyConfidenceWeights`) and attaching `confidence`, `is_standby_path`, and `confidence_factors` to each `TrafficFlowMatch` and `AffectedGatewayCandidate`. The `has_live_routes` flag SHALL derive from effective entries remaining after annotation-`ignore` filtering (and `manual` synthesis), so default and `source_types` paths agree.

#### Scenario: SCN-TOPO-013-1 — Delta confidence reflects route agreement, detect-only anti-spoofing, conflicts, and standby annotations

- **WHEN** `find_affected_gateways()` evaluates (a) matching live route + `Prevent` topology, (b) live route on `eth1` conflicting with static topology on `eth2`, and (c) static topology annotated as `standby_dynamic`
- **THEN** case (a) SHALL clamp to `confidence=1.0`
- **AND** case (b) SHALL yield a high penalized confidence that increases when static topology has `trust_static_topology=False`
- **AND** case (c) SHALL set `is_standby_path=True` with `admin_standby_dynamic` recorded in `confidence_factors`

#### Scenario: SCN-TOPO-013-2 — has_live_routes reflects annotation-filtered effective entries

- **GIVEN** gateway entries whose only live-route sources are fully dropped by annotation-`disposition="ignore"` records (or whose only surviving live evidence is a synthesized `manual` entry)
- **WHEN** `_build_effective_gateway_entries()` produces `(effective_entries, has_live_routes, ...)` for the default and `source_types` paths
- **THEN** `has_live_routes` SHALL be computed from the filtered effective entries, so an all-ignored live-route set reports `has_live_routes=False` and both evaluation paths agree
- **AND** a gateway retaining at least one non-ignored live-route entry SHALL report `has_live_routes=True`

### Requirement: Scoped Exclusion Deletion, Gateway-Wide Ignore Precedence, and Uniform CLI SID Redaction

**ID**: REQ-TOPO-028\
**Intent**: Prevent accidental global exclusion wipes, align gateway-wide ignore precedence with SCN-TOPO-026-2, and ensure uniform SID redaction and VSX bundle failure integrity.\
**Non-goals**: Adding IPv6 gateway topology or changing default 192.0.2.0/24 exclusion CIDR values.
Gateway-filtered `delete_topology_network_exclusions()` SHALL preserve global/wildcard exclusions (schema recreation reseeds defaults), gateway-wide `ignore` SHALL suppress `policy_inferred` matching while honoring specific overrides, and gateway CLI execution SHALL scrub active and cached SIDs uniformly, keeping failed VSX bundles failed. Coalescing-leader failure messages SHALL invoke `redact_sid(..., known_sids=...)` unconditionally, redacting header-shaped SIDs even when empty.

#### Scenario: SCN-TOPO-028-1 — Gateway-filtered exclusion deletion preserves global and wildcard exclusions and incompatible recreation reseeds defaults

- **GIVEN** global (`192.0.2.0/24`), wildcard (`mgmt_name="*"`), and gateway-specific exclusions in storage
- **WHEN** `delete_topology_network_exclusions()` is called by gateway filter with `scope=None`, or `arodonata_topology_network_exclusions` is dropped and recreated on schema mismatch
- **THEN** gateway-filtered deletion SHALL delete only matching gateway-scoped records for the specified `mgmt_name` and preserve global and wildcard rows
- **AND** incompatible table recreation SHALL reseed the default global exclusion

#### Scenario: SCN-TOPO-028-2 — Gateway-wide ignore suppresses policy_inferred while honoring more-specific confirmed or manual annotations

- **GIVEN** a gateway carrying both a gateway-wide `('*', '*')` `disposition="ignore"` annotation and a more-specific `confirmed`, `manual`, or `standby_dynamic` interface/CIDR annotation
- **WHEN** `find_affected_gateways()` evaluates candidate impact for a target CIDR
- **THEN** `policy_inferred` matching SHALL remain suppressed while L3 matching honors the more-specific annotation entries
- **AND** gateways with no remaining specific entries SHALL remain excluded

#### Scenario: SCN-TOPO-028-3 — Gateway CLI results scrub active and cached SIDs uniformly and failed VSX bundles never promote followers to success

- **GIVEN** SSH or `cprid` gateway CLI execution when active write or cached SIDs exist, or a failed VSX bundle execution with `error_code=None`
- **WHEN** `execute_gateway_cli()` or `collect_gateway_routes()` returns or coalesces VSX bundle results, including a coalescing-leader flight failure
- **THEN** `stdout`, `stderr`, `error_message`, and `bundle_stdout` SHALL redact both active and cached SIDs uniformly, and the coalescing-leader `error_message` SHALL be passed through `redact_sid(..., known_sids=...)` unconditionally (never skipped when `known_sids` is empty)
- **AND** failed VSX bundle slices SHALL resolve `error_code` to `vsx_bundle_run_failed` (never `vs_context_error`) so coalesced followers remain `success=False`

### Requirement: Reconciler Routing-Defined vs Undefined Interface Split and Actionable Report Helpers

**ID**: REQ-TOPO-044\
**Intent**: Split routing-defined vs undefined reconciliation and expose non-breaking actionable report helpers.\
**Non-goals**: Changing Pydantic serialization schemas or removing `resolved_by_routing` from `discrepancies`.
Only non-external routing-defined interfaces SHALL emit `resolved_by_routing` (`info`); undefined or external ones MUST emit `missing_in_topology`. In static-vs-live reconciliation, only full-span default routes (prefix_len 0) SHALL be skipped on `topology_zone="external"` entries; non-default live routes there SHALL proceed through static coverage and annotation suppression. `is_actionable`, `actionable_discrepancies`, and `active_discrepancies_count` SHALL be `@property` accessors.

#### Scenario: SCN-TOPO-044-1 — Routing-defined interfaces emit resolved_by_routing while undefined, empty, missing, and external interfaces emit missing_in_topology

- **GIVEN** a policy-enforcing gateway with cached live routes across interfaces configured as `network defined by routing`, `defined by routes`, `not defined`, empty `behind_mode`, missing in SmartConsole, and `is_external=True` with stale `behind_mode`, where the external-interface live route genuinely carries `topology_zone="external"` and a non-default prefix, plus a separate full-span `0.0.0.0/0` live route tagged `topology_zone="external"`
- **WHEN** `reconcile_gateway_topology()` executes
- **THEN** only the non-external `network defined by routing` and `defined by routes` interfaces SHALL emit `resolved_by_routing` (`severity="info"`, `is_actionable=False`)
- **AND** `not defined`, empty, missing, and `is_external=True` interfaces SHALL emit `missing_in_topology` (`severity="warning"`, `is_actionable=True`, or `severity="info"` / `is_actionable=False` when suppressed by annotation or `trust_static_topology=False`)
- **AND** the non-default external-interface live route SHALL reach the same-interface static coverage check and emit `missing_in_topology` (unless covered by a same-interface static interval – the extractor's full-span `external_interface` entries keep properly modeled gateways quiet), while the full-span external `0.0.0.0/0` route SHALL remain skipped in this phase (handled exclusively by the default-route phase)

#### Scenario: SCN-TOPO-044-2 — Actionable discrepancy helpers filter non-actionable items without altering Pydantic serialization

- **GIVEN** a `TopologyReconciliationReport` containing `resolved_by_routing`, suppressed `info` discrepancies, and unsuppressed `warning` discrepancies
- **WHEN** callers inspect `report.actionable_discrepancies`, `report.active_discrepancies_count`, `model_dump()`, and `model_json_schema()`
- **THEN** `report.discrepancies` SHALL retain `resolved_by_routing`, `report.actionable_discrepancies` SHALL contain only unsuppressed non-`info` non-`resolved_by_routing` items, and `report.active_discrepancies_count` SHALL equal `len(report.actionable_discrepancies)`
- **AND** `model_dump()` and `model_json_schema()` keys on `TopologyDiscrepancy` and `TopologyReconciliationReport` SHALL remain unchanged
