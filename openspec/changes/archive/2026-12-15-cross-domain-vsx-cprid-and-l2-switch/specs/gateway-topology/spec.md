# Spec Delta

## MODIFIED Requirements

### Requirement: Cross-Domain VSX Target Resolution, VSNext VGW Resilience, and Virtual Switch Exclusion

**ID**: REQ-TOPO-033\
**Intent**: Ensure CLI route collection reaches cross-domain VSX systems and VSNext Virtual Gateways cleanly while ignoring L2-only Virtual Switches.\
**Non-goals**: Reclassifying `Asset` models in cache storage (`REQ-CACHE-029`).

`TopologyService` route target resolution SHALL map cross-domain VSX Virtual Systems onto physical chassis members carrying `node_domain_name` (while keeping `domain_name` as the VS domain), hydrate uncached cross-domain parent domains (`mode="smart"` without whole-MDS scans), route CPRID execution via `node_domain_name` while persisting routes under `domain_name`, handle VSNext SMO/CPRID fallback, and exclude `virtual_switch` assets.

#### Scenario: SCN-TOPO-033-1 — Cross-Domain Legacy VSX CLI Target Resolution

- **GIVEN** a Legacy VSX Virtual System managed in one domain (such as `Dom-App`) whose parent VSX chassis and members reside in another domain (such as `Dom-Core`)
- **WHEN** `resolve_gateway_cli_targets()` or `TopologyService.collect_gateway_routes()` targets the cross-domain Virtual System
- **THEN** CLI targets SHALL resolve to the physical VSX cluster members across domains with `domain_name="Dom-App"` and `node_domain_name="Dom-Core"` rather than falling back to the unroutable Virtual System object

#### Scenario: SCN-TOPO-033-2 — VSNext Virtual Gateway SSH Refusal Handling and Fallback

- **GIVEN** a VSNext Virtual Gateway whose management IP refuses direct SSH port 22 connections because `sshd` runs only on its parent SMO chassis (`VS 0`)
- **WHEN** `TopologyService.collect_gateway_routes()` collects routes for the Virtual Gateway
- **THEN** collection SHALL execute via a configured or discovered parent SMO chassis context when available, or attempt `cprid` `run-script` fallback when `fallback_to_cprid=True`
- **AND** when neither SMO mapping nor `cprid` succeeds, failure diagnostics SHALL surface an actionable VSNext SMO requirement error without leaking secrets

#### Scenario: SCN-TOPO-033-3 — Virtual Switch Exclusion from Topology and Route Collection

- **GIVEN** a Legacy VSX or VSNext `virtual_switch` asset (such as `vsw207`) in a domain inventory
- **WHEN** `TopologyService.refresh_gateway_topology()` or `collect_gateway_routes()` runs for that domain
- **THEN** the `virtual_switch` asset SHALL be excluded from policy-gateway topology extraction and live route collection targets

#### Scenario: SCN-TOPO-033-4 — Cross-domain VSX CPRID executes in physical node domain while persisting routes under VS domain

- **GIVEN** a cross-domain Virtual System in `Dom-App` hosted on a physical VSX chassis in `Dom-Core` whose domain is initially uncached when `collect_gateway_routes(domains=["Dom-App"])` runs
- **WHEN** route collection executes via CPRID in `repository`, `inline`, or `auto` mode
- **THEN** parent-domain hydration SHALL refresh `Dom-Core` (`mode="smart"`) without triggering a whole-MDS scan, and CPRID sessions, `AutoScriptModeResolver`, and `run-script` calls SHALL target `Dom-Core`
- **AND** collected routes, policy metadata, `GatewayRouteCollectionStatus.domain_name`, and `DomainSyncState` SHALL persist under `Dom-App`

### Requirement: Domain-Isolated VSX Coalescing Fallback, Fail-Closed Route Outputs, and IPv6 Static-Route Normalization

**ID**: REQ-TOPO-035\
**Intent**: Prevent cross-domain CPRID fallback leakage under VSX/SMO SSH coalescing, prevent empty route outputs from wiping cached live routes, and preserve IPv6 next-hop static routes.\
**Non-goals**: Changing cross-domain SSH read-only coalescing optimization when SSH succeeds (`REQ-TOPO-034`).

`TopologyService` SHALL isolate CPRID fallback execution by `(mgmt_name, normalize_domain_key(node_domain_name), node_key)` whenever cross-domain SSH coalescing falls back to CPRID, fail closed without replacing cached routes when repository `run-script` returns `{}` or VSX CLI output is empty/marker-less, and normalize `ipv6-nexthop`/`ipv6_nexthop` static routes and inline IPv6 objects.

#### Scenario: SCN-TOPO-035-1 — Cross-domain SSH failure falls back to domain-scoped CPRID per follower domain

- **GIVEN** Domain A and Domain B targets coalesced on the same SSH host with distinct CPRID execution domains (`DomA` vs `DomB`), AND cross-domain VSs sharing one physical VSX parent in `Dom-Core`
- **WHEN** SSH fails with a non-identity error and route collection falls back to CPRID
- **THEN** targets with distinct execution domains (`DomA` vs `DomB`) SHALL remain strictly isolated on CPRID fallback without cross-domain fan-out
- **AND** cross-domain VSs sharing the same physical VSX parent in `Dom-Core` SHALL coalesce on the single `(mgmt_name, "dom-core", node_key)` CPRID flight while persisting routes under each VS's own `domain_name`

#### Scenario: SCN-TOPO-035-2 — Empty repository run-script payload and empty/marker-less VSX output fail closed without wiping routes

- **GIVEN** cached live topology routes for a gateway or VSX system and a refresh where repository `run-script` returns `{}` or VSX route output is empty/whitespace or missing `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `TopologyService` collects and reconciles gateway routes
- **THEN** the execution SHALL fail closed (`cprid_empty_payload` or `route_output_malformed`) and increment failed gateway counts
- **AND** `replace_domain_topology()` SHALL NOT wipe previously cached live routes for that gateway

#### Scenario: SCN-TOPO-035-3 — VSX IPv6 static routes with ipv6-nexthop keys and inline IPv6 objects hydrate cleanly

- **GIVEN** a VSX `show-generic-objects` static-route payload specifying `ipv6-nexthop` / `ipv6_nexthop` or inline `ipv6_address` / `subnet6` / `ipv6-address-first..last` fields
- **WHEN** topology normalizer and `_unpack_topology_raw_object()` process the payload
- **THEN** the IPv6 static route and inline IPv6 object bounds SHALL be preserved accurately without being silently dropped
