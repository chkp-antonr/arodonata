# Spec Delta

## ADDED Requirements

### Requirement: Scoped Exclusion Deletion, Gateway-Wide Ignore Precedence, and Uniform CLI SID Redaction

**ID**: REQ-TOPO-028\
**Intent**: Prevent accidental global exclusion wipes, align gateway-wide ignore precedence with SCN-TOPO-026-2, and ensure uniform SID redaction and VSX bundle failure integrity.\
**Non-goals**: Adding IPv6 gateway topology or changing default 192.0.2.0/24 exclusion CIDR values.

Filter-based `delete_topology_network_exclusions()` with gateway filters SHALL preserve global and wildcard exclusions (and incompatible schema recreation SHALL reseed defaults), gateway-wide `ignore` annotations SHALL suppress `policy_inferred` matching while honoring specific overrides, and gateway CLI execution SHALL scrub active and cached SIDs uniformly while keeping failed VSX bundles failed.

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
- **WHEN** `execute_gateway_cli()` or `collect_gateway_routes()` returns or coalesces VSX bundle results
- **THEN** `stdout`, `stderr`, `error_message`, and `bundle_stdout` SHALL redact both active and cached SIDs uniformly
- **AND** failed VSX bundle slices SHALL resolve `error_code` to `vsx_bundle_run_failed` (never `vs_context_error`) so coalesced followers remain `success=False`
