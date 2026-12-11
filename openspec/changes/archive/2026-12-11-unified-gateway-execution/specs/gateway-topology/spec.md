# Spec Delta

## ADDED Requirements

### Requirement: Split SSH/CPRID Concurrency and SSH VSX/SMO Bundle Coalescing for Route Collection

**ID**: REQ-TOPO-034\
**Intent**: Ensure route collection achieves full SSH parallelism and single-session VSX/SMO coalescing without altering existing `arodonata-collect-routes-v1` markers or DI contracts.\
**Non-goals**: Changing route text parsers (`REQ-TOPO-031`), `arodonata-collect-routes-v1` marker format (`REQ-TOPO-030`), or `GatewayCliPort` method signatures.

`TopologyService.collect_gateway_routes()` SHALL enforce independent SSH vs. CPRID concurrency limits and coalesce multiple VS/VGW targets sharing a physical VSX or SMO chassis into a single SSH execution flight while preserving the `arodonata-collect-routes-v1` script contract and existing `GatewayCliPort`/`GatewayCliCallable` dependency injection.

#### Scenario: SCN-TOPO-034-1 — Route collection enforces separate SSH and CPRID concurrency limits

- **GIVEN** `gateway_ssh_concurrency=10` and `route_collect_concurrency=2` with mixed SSH-reachable gateways and CPRID-fallback gateways
- **WHEN** `TopologyService.collect_gateway_routes()` executes across the fleet
- **THEN** SSH targets SHALL execute up to `10` concurrent flights without blocking on CPRID's `2`-slot per-MDS limit
- **AND** CPRID fallback targets SHALL remain bounded by `gateway_cprid_concurrency` / `route_collect_concurrency`

#### Scenario: SCN-TOPO-034-2 — Multiple VS or VGW targets coalesce into a single SSH execution per SMO/VSX chassis

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) hosted on one VSX or SMO chassis (`sgsin-vsn8220-78`) with an SSH `GatewayCliPort` active
- **WHEN** `TopologyService.collect_gateway_routes()` runs against those targets
- **THEN** only one SSH CLI execution SHALL be issued against the physical chassis and each VS target SHALL receive its sliced route table cleanly
- **AND** legacy `arodonata-collect-routes-v1` repository scripts SHALL continue parsing without format changes
