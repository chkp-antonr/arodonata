# Spec Delta

## ADDED Requirements

### Requirement: Global WriteSession Topology Isolation, Gaia OSPF/Inactive Route Parsing, and Tied ECMP Matching

**ID**: REQ-TOPO-025\
**Intent**: Prevent uncommitted Global WriteSessions from poisoning non-Global SQL topology tables and eliminate Gaia OSPF/ECMP/wildcard-annotation drops.\
**Non-goals**: Changing topology confidence score weights (`REQ-TOPO-013`).

Shared SQL topology refreshes (`apply_overlay=False`) MUST exclude active `WriteSession` domains (including `'Global'`) from live lookups/merges and redact Global SIDs. Gaia `clish` parsing MUST match protocol codes case-sensitively, accept multi-token OSPF/BGP-default codes, and reject inactive `'i'` routes. Reconciliation MUST honor `"*"` annotations across Phases 1–3 and `trust_static_topology=False` in Phase 3, and flow matching MUST keep all tied ECMP interfaces.

#### Scenario: SCN-TOPO-025-1 — Active Global WriteSession does not leak into non-Global SQL topology cache

- **GIVEN** an active uncommitted `WriteSession` on `"Global"` modifying a Global network group referenced by a `"Corp"` gateway
- **WHEN** `refresh_topology(domains=["Corp"], mode="force")` executes with `apply_overlay=False`
- **THEN** shared SQL topology persistence for `"Corp"` SHALL NOT query or merge uncommitted `"Global"` `WriteSession` objects
- **AND** any active `"Global"` `WriteSession` SID SHALL be included in exception redaction lists

#### Scenario: SCN-TOPO-025-2 — Gaia clish parser handles OSPF subtypes and rejects inactive i routes

- **GIVEN** Gaia `clish -c "show route"` output containing `O IA`, `O E1`, `O N2`, `B D`, and lowercase inactive `i` routes
- **WHEN** `parse_clish_show_route()` parses the table
- **THEN** `O IA`/`O E*`/`O N*` routes SHALL be parsed as `ospf_route` and `B D` as `bgp_route`
- **AND** lowercase inactive `i` routes SHALL be ignored rather than ingested as active routes

#### Scenario: SCN-TOPO-025-3 — Wildcard annotations, trust_static_topology=False, and tied ECMP legs are honored

- **GIVEN** an interface-wide `"*"` confirmation/suppression annotation or `trust_static_topology=False`, or a gateway with tied ECMP live routes across `eth1` and `eth2`
- **WHEN** `reconcile_gateway_topology()` or `find_affected_gateways()` runs
- **THEN** Phases 1–3 SHALL honor `"*"` annotations and Phase 3 SHALL honor `trust_static_topology=False`
- **AND** `find_affected_gateways()` SHALL evaluate all tied ECMP live-route interfaces (`eth1` and `eth2`) without alphabetical truncation or false same-prefix self-matches
