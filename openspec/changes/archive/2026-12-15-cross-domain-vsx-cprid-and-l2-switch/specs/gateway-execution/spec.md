# Spec Delta

## MODIFIED Requirements

### Requirement: Unified Target Resolution, VSX/SMO Coalescing, and Non-SIC Host Guard

**ID**: REQ-GWEXEC-004\
**Intent**: Resolve Check Point policy, cluster, VSX, VSNext SMO, and non-SIC management/MHO hosts uniformly while preventing wasted connections or invalid CPRID calls.\
**Non-goals**: Discovering unmanaged third-party network devices outside Check Point inventory or explicit targets.

Unified target resolution SHALL map gateways, cluster members, cross-domain VSX parents (setting `node_domain_name` to the physical node domain, keeping VS `domain_name`, hydrating uncached parent domains without whole-MDS scans), VSNext SMOs, and non-SIC hosts (excluding `virtual_switch`) into targets, route CPRID sessions/auto-mode/coalescing via `node_domain_name`, coalesce VS/VGW on SSH and CPRID repository, and block non-SIC CPRID fallback (`non_sic_requires_ssh`).

#### Scenario: SCN-GWEXEC-004-1 — VSX and VSNext targets coalesce into one execution per SMO chassis over both SSH and CPRID

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) resolving to the same parent SMO chassis (`sgsin-vsn8220-78`)
- **WHEN** `collect_gateway_commands()` executes over SSH or CPRID repository mode
- **THEN** the orchestrator SHALL execute a single leader flight against the SMO chassis and slice per-VS results for all targeted Virtual Systems

#### Scenario: SCN-GWEXEC-004-2 — Non-SIC hosts skip CPRID fallback and virtual switches are excluded

- **GIVEN** a target set containing a `management_server`, `mds`, `log_server`, `maestro_orchestrator` (`mho`), an explicit raw SSH host, and a `virtual_switch` (`VSID 500`)
- **WHEN** targets are resolved and executed without SSH connectivity
- **THEN** `virtual_switch` SHALL be excluded, non-SIC targets SHALL NOT invoke `run-script` over CPRID, and failed non-SIC targets SHALL report `error_code="non_sic_requires_ssh"`

#### Scenario: SCN-GWEXEC-004-3 — Cross-domain VSX targets preserve node_domain_name for CPRID routing and hydrate uncached parent domains

- **GIVEN** a Virtual System in `Dom-App` referencing a cross-domain VSX chassis in an initially uncached `Dom-Core` domain when `collect_gateway_commands(domains=["Dom-App"])` executes
- **WHEN** targets are hydrated and CPRID executes in `repository`, `inline`, or `auto` mode
- **THEN** `Dom-Core` SHALL be hydrated (`mode="smart"`) without scanning unrelated MDS domains, `GatewayCliTarget` and `NodeExecutionResult` SHALL retain `domain_name="Dom-App"` and `node_domain_name="Dom-Core"`, and CPRID `run-script`, sessions, `AutoScriptModeResolver`, and coalescing SHALL target `Dom-Core`

## ADDED Requirements

### Requirement: Public CPRID Execution-Domain Resolution for Repository Script Provisioning

**ID**: REQ-GWEXEC-015\
**Intent**: Expose a single authoritative SDK seam so downstream consumers (`FPCR_v2`, `MMP_v2`) provision repository scripts in the exact physical CMA domains without duplicating VSX parent resolution.\
**Non-goals**: Writing or mutating repository scripts during read-only domain discovery (`REQ-GWEXEC-006`).

`extract_cprid_execution_domains()` SHALL extract sorted unique non-empty CPRID execution domains per `mgmt_name` from `GatewayCliTarget` sequences while excluding non-SIC targets. `ArodonataClient`, `GatewayExecutionService`, and `TopologyService` SHALL expose `resolve_cprid_execution_domains(*, mgmt_name=None, domain=None, domains=None, gateways=None, include_global=False)` reusing unified target hydration and resolution without whole-MDS scans (`EA-024`).

#### Scenario: SCN-GWEXEC-015-1 — extract_cprid_execution_domains returns sorted unique physical domains excluding non-SIC targets

- **GIVEN** `GatewayCliTarget` items spanning cross-domain VSX members (`domain_name="Dom-App"`, `node_domain_name="Dom-Core"`), standalone gateways, and non-SIC hosts (`management_server`, `raw_ssh`)
- **WHEN** `extract_cprid_execution_domains(targets)` is called
- **THEN** it SHALL return `{mgmt_name: sorted_unique_domains}` using `node_domain_name or domain_name`, deduplicated case-insensitively with non-SIC targets excluded

#### Scenario: SCN-GWEXEC-015-2 — resolve_cprid_execution_domains hydrates cross-domain VSX parents without whole-MDS scan and excludes virtual switches

- **GIVEN** a cached cross-domain VS in `Dom-App` with an uncached physical VSX parent in `Dom-Core`, a `virtual_switch`, and a Domain Log Server in `Dom-App`
- **WHEN** `ArodonataClient.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"])` executes
- **THEN** it SHALL hydrate `Dom-Core` (`mode="smart"`) without scanning unrelated domains and return `{"mds1": ["Dom-Core"]}` excluding both `virtual_switch` and non-SIC hosts without calling `add-repository-script` or `publish`

#### Scenario: SCN-GWEXEC-015-3 — Unresolved VS parents and failed parent hydration fail closed without emitting VS domain

- **GIVEN** a cross-domain VS whose parent domain fails to hydrate (`failed_domains` non-empty) OR an unlinked VS with no resolved physical VSX parent (`node_domain_unresolved=True`)
- **WHEN** `resolve_cprid_execution_domains()` or `extract_cprid_execution_domains()` executes
- **THEN** parent-domain hydration failure SHALL raise `CacheError` (propagating `CancelledError` / `ServerIdentityError` unmodified)
- **AND** targets with `node_domain_unresolved=True` SHALL be excluded rather than emitting the logical VS domain as a CPRID execution domain
