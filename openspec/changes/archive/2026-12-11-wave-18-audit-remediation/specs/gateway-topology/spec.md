# Spec Delta

## ADDED Requirements

### Requirement: Domain-Isolated VSX Coalescing Fallback, Fail-Closed Route Outputs, and IPv6 Static-Route Normalization

**ID**: REQ-TOPO-035\
**Intent**: Prevent cross-domain CPRID fallback leakage under VSX/SMO SSH coalescing, prevent empty route outputs from wiping cached live routes, and preserve IPv6 next-hop static routes.\
**Non-goals**: Changing cross-domain SSH read-only coalescing optimization when SSH succeeds (`REQ-TOPO-034`).

`TopologyService` SHALL isolate domain-scoped CPRID fallback execution per `(mgmt_name, domain_name, node_key)` whenever cross-domain SSH coalescing falls back to CPRID, fail closed without replacing cached routes when repository `run-script` returns `{}` or VSX CLI output is empty/marker-less, and normalize `ipv6-nexthop`/`ipv6_nexthop` static routes and inline IPv6 objects.

#### Scenario: SCN-TOPO-035-1 — Cross-domain SSH failure falls back to domain-scoped CPRID per follower domain

- **GIVEN** Domain A and Domain B Virtual Gateways on the same VSX/SMO chassis coalesced for primary SSH route collection, where SSH fails with a non-identity error
- **WHEN** route collection falls back to CPRID
- **THEN** Domain A's CPRID execution result or failure SHALL NOT be fanned out to Domain B followers
- **AND** Domain B followers SHALL execute CPRID strictly within Domain B's own `(mgmt_name, domain_name, node_key)` coalescing scope

#### Scenario: SCN-TOPO-035-2 — Empty repository run-script payload and empty/marker-less VSX output fail closed without wiping routes

- **GIVEN** cached live topology routes for a gateway or VSX system and a refresh where repository `run-script` returns `{}` or VSX route output is empty/whitespace or missing `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `TopologyService` collects and reconciles gateway routes
- **THEN** the execution SHALL fail closed (`cprid_empty_payload` or `route_output_malformed`) and increment failed gateway counts
- **AND** `replace_domain_topology()` SHALL NOT wipe previously cached live routes for that gateway

#### Scenario: SCN-TOPO-035-3 — VSX IPv6 static routes with ipv6-nexthop keys and inline IPv6 objects hydrate cleanly

- **GIVEN** a VSX `show-generic-objects` static-route payload specifying `ipv6-nexthop` / `ipv6_nexthop` or inline `ipv6_address` / `subnet6` / `ipv6-address-first..last` fields
- **WHEN** topology normalizer and `_unpack_topology_raw_object()` process the payload
- **THEN** the IPv6 static route and inline IPv6 object bounds SHALL be preserved accurately without being silently dropped
