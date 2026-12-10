# Spec Delta

## ADDED Requirements

### Requirement: Targeted Route Failure Surfacing, Fail-Closed Malformed CLI Parsing, Safe Unfiltered Delete Guards, and Default Parity

**ID**: REQ-TOPO-029\
**Intent**: Prevent failed targeted route refreshes and marker-less empty CLI output from reporting success or wiping cached live routes, block accidental all-row exclusion/annotation wipes, and eliminate `include_global` default drift during reconciliation.\
**Non-goals**: Changing LPM/ECMP scoring (`REQ-TOPO-004`) or VSX route script formatting (`REQ-TOPO-007`).

Targeted `refresh_topology(collect_routes=True)` SHALL record domains with `failed_gateways > 0` in `failed_domains` with redacted logs, empty/marker-less non-VSX CLI output and empty CPRID payloads SHALL fail closed without deleting cached live routes, unfiltered deletes SHALL require explicit confirmation, and `reconcile_gateway_topology()` SHALL forward `include_global`.

#### Scenario: SCN-TOPO-029-1 — Targeted refresh_topology(collect_routes=True) surfaces route collection failures

- **GIVEN** a targeted `refresh_topology(domain="DomA", collect_routes=True)` run where gateway route collection fails (`failed_gateways > 0`)
- **WHEN** the targeted refresh completes
- **THEN** the refresh SHALL emit a SID-redacted `WARNING` log, record `"DomA"` in `RefreshOutcome.failed_domains`, and omit `"DomA"` from `refreshed_domains`

#### Scenario: SCN-TOPO-029-2 — Empty or marker-less non-VSX CLI output fails closed without wiping cached live routes

- **GIVEN** a gateway with previously cached live routes where `cprid` returns an unexpected payload lacking task/message keys or non-VSX CLI stdout lacks `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `decode_cprid_task_output()` and route collection process the output
- **THEN** collection SHALL treat the node result as failed (`route_output_malformed`) and preserve existing cached live routes rather than calling `replace_domain_topology(..., [])`

#### Scenario: SCN-TOPO-029-3 — Unfiltered exclusion/annotation deletes require confirmation and reconcile forwards include_global

- **GIVEN** a library call to `delete_topology_network_exclusions()` or `delete_topology_annotations()` with `ids=None` and all filter/scope parameters `None`, OR `reconcile_gateway_topology(domain=None, collect_routes=True)`
- **WHEN** deletion or reconciliation runs
- **THEN** unfiltered all-`None` deletion SHALL raise `ValidationError` unless `all=True` or `scope="global"` is explicitly passed, preserving the non-reseeded global default
- **AND** `reconcile_gateway_topology()` SHALL forward `include_global=(domain == "Global")` to `collect_gateway_routes()` and align client/service defaults
