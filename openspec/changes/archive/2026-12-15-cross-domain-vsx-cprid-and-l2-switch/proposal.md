# Proposal

## Why

Live-lab (`rocky_fpcr`) MDSM testing exposed two upstream defects in cross-domain VSX handling: (1) CPRID `run-script` calls for cross-domain Virtual Systems (e.g., `Dom-App`) were dispatched in the Virtual System's domain instead of the physical VSX member's parent domain (`Dom-Core`), failing with HTTP 404 `generic_err_object_not_found`, and (2) L2 Virtual Switches loaded via CPMI `show-generic-objects` (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, empty `ipaddr`, absent `network-security-blades`) were misclassified as policy-enforcing `virtual_system` assets. Downstream applications (`FPCR_v2`, `MMP_v2`) also lack a public SDK seam to discover the exact physical CMA domains where repository scripts must be provisioned prior to execution.

## What Changes

- **Cross-Domain VSX CPRID Execution Domain (`node_domain_name`)**:
  - Add `node_domain_name: str = ""` to `GatewayCliTarget` and `NodeExecutionResult` (auto-defaulting to `domain_name` in `model_post_init` for backward compatibility; non-breaking).
  - Preserve `node.domain_name` on `GatewayCliTarget.node_domain_name` in `resolve_gateway_cli_targets()` while keeping `GatewayCliTarget.domain_name` set to the Virtual System's `domain_name`.
  - Route `CpridExecutor` (`run_inline` and `run_repository`), `cprid_session_getter` (aligning `route_collection.py` with `normalize_domain_key`), `AutoScriptModeResolver` (in `route_collection.py`, `route_executor.py`, and `CpridGatewayTransport`), and `VsxNodeCoalescer` CPRID flight isolation via `exec_domain = target.node_domain_name or target.domain_name`.
  - Keep `replace_domain_topology()`, `_resolve_gateway_policy_metadata()`, `DomainSyncState`, `GatewayRouteCollectionStatus.domain_name`, and `NodeExecutionResult.domain_name` keyed strictly by the Virtual System's own `domain_name`.
  - Hydrate uncached cross-domain parent domains (`mode="smart"`) on demand when a caller requests a domain subset (`domains=[...]`) whose matched Virtual Systems reference a parent in another uncached domain, without triggering a whole-MDS domain scan (`EA-024`).
- **Public Downstream Seam for Script-Provisioning Domains**:
  - Add `extract_cprid_execution_domains(targets)` in `arodonata.core.services.gateway_exec.resolver` (re-exported via `gateway_exec`, `core.services`, and `arodonata`), excluding non-SIC targets via `is_non_sic_target`.
  - Add `resolve_cprid_execution_domains(*, mgmt_name=None, domain=None, domains=None, gateways=None, include_global=False) -> dict[str, list[str]]` on `ArodonataClient`, `GatewayExecutionService`, and `TopologyService`, reusing the unified target hydration and `resolve_gateway_cli_targets()` pipeline.
- **L2 Virtual Switch CPMI (`show-generic-objects`) Classification**:
  - Update `_is_l2_virtual_switch()` in `arodonata.core.models.assets` to inspect CPMI `ipaddr`/`ipaddr6`, `isBridge`, and `firewall` fields alongside `ipv4-address`/`ipv6-address` and `network-security-blades`, classifying `isBridge=True` or `firewall="NOT_MINUS_INSTALLED"` (even with absent `network-security-blades`) as `asset_role="virtual_switch"` (`is_policy_target=False`, `is_execution_target=False`) while guarding Bridge-mode L2 Firewall Virtual Systems (`firewall="INSTALLED"` or `True` or active blades or IP) and minimal L3 VS stubs as `virtual_system`.
  - Re-evaluate `classify_asset()` when `VSXRelationshipManager._merge_generic_vsx_objects()` merges generic-object fields onto an existing asset.
- **Post-Incident Loop (External Assumptions, Quirks Docs, Contracts, ADR-014, Replay Barriers)**:
  - Register `EA-035` and `EA-036` in `openspec/external-assumptions.yaml` and document them in `docs/troubleshooting/checkpoint-api-quirks.md` and `docs/troubleshooting/checkpoint-ops-quirks.md`.
  - Harden `FileReplayApiMock` (`_replay_run_script.py`) to reject `run-script` targets owned by another domain with HTTP 404 `generic_err_object_not_found`, and update `enterprise_raw_dataset` (`_dataset_heterogeneous.py`) with the realistic CPMI `vsw207` shape.
  - Create `docs/adr/ADR-014-cross-domain-vsx-execution-domain-and-l2-switch-boundary.md` and update `GatewayExecutionService.yaml` and `TopologyService.yaml`.

## Capabilities

### New Capabilities

- None – all changes extend existing capabilities cleanly.

### Modified Capabilities

- `gateway-topology`: Update `REQ-TOPO-033` (cross-domain `node_domain_name` CPRID routing, VS `domain_name` route persistence, targeted parent-domain hydration) and `REQ-TOPO-035` (CPRID fallback isolation keyed by `node_domain_name`).
- `gateway-execution`: Update `REQ-GWEXEC-004` (`node_domain_name` routing, coalescing, auto-mode, and targeted parent hydration) and add `REQ-GWEXEC-015` (public `extract_cprid_execution_domains` and `resolve_cprid_execution_domains` downstream seam).
- `cache-and-sync`: Update `REQ-CACHE-029` (CPMI `show-generic-objects` L2 Virtual Switch classification with Bridge-mode L2 Firewall VS guard and generic-object merge reclassification).
- `integration-testing-and-examples`: Add `REQ-ITEST-051` (`FileReplayApiMock` cross-domain `run-script` HTTP 404 ownership barrier and realistic CPMI `vsw207` dataset fixture).

## Impact

- **Models & Core Services**: `src/arodonata/core/models/{assets.py,topology.py,gateway_exec.py}`, `src/arodonata/core/services/_asset_linking.py`, `src/arodonata/core/services/gateway_exec/{resolver.py,_cprid_executor.py,_coalescer.py,_transports.py,_hydration.py,orchestrator.py,__init__.py}`, `src/arodonata/core/services/topology/{route_collection.py,route_executor.py,service.py}`, `src/arodonata/core/services/__init__.py`.
- **Client & Top-Level Exports**: `src/arodonata/client/gateway_exec.py`, `src/arodonata/__init__.py`.
- **Testing & Replay Harness**: `src/arodonata/testing/{_replay_run_script.py,_dataset_heterogeneous.py,_dataset_common.py}`, `tests/fixtures/enterprise_raw_dataset/`, `tests/unit/test_topology_gateway_exec.py`, `tests/unit/test_asset_classification.py`, `tests/unit/test_gateway_exec_*.py`, `tests/property/test_gateway_exec_invariants.py`.
- **Governance & Docs**: `openspec/contracts/{GatewayExecutionService.yaml,TopologyService.yaml}`, `openspec/external-assumptions.yaml`, `docs/adr/ADR-014-cross-domain-vsx-execution-domain-and-l2-switch-boundary.md`, `docs/adr/README.md`, `docs/troubleshooting/checkpoint-{api,ops}-quirks.md`.
- **External assumptions**: `EA-016, EA-024, EA-029, EA-030, EA-035, EA-036`
