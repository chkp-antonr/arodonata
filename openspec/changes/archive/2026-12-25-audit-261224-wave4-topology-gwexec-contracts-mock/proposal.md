# Proposal

## Why

The 2026-12-24 deep repository audit (`docs/_audit_/2612241938-deep-audit.md`) identified 12 remaining confirmed defects (Wave 4: `DA-003`, `DA-005`, `DA-012`, `DA-013`, `DA-014`, `DA-015`, `DA-016`, `DA-026`, `DA-028`, `DA-031`, `DA-033`, `DA-035`) spanning topology delete guards, `TaskGroup` `ServerIdentityError` propagation, non-SIC SSH error preservation, duplicated SSH/CPRID transport primitives, `ScriptRepositoryService` task decoding, `AsyncSshGatewayCliAdapter` stale-retry classification, hybrid single-tier LPM scoring, contract AST/ADR hygiene, and `show-logs` filter/spec parity. Remediating these 12 findings in one focused wave closes the remaining High, Medium, and targeted Low audit items without scope creep.

## What Changes

- **Fail-Closed Topology Delete Guards (`DA-003`)**: Validate `mgmt_name`, `domain`, `gateway_uid`, `scope`, and `all` fail-closed in `delete_topology_annotations()` and `delete_topology_network_exclusions()` before the unfiltered-delete guard, and defensively restrict non-`None` `scope` to `{"global", "gateway"}` inside `TopologyCacheMixin.get_topology_network_exclusions()`.
- **`TaskGroup` `ServerIdentityError` Preservation (`DA-005`)**: Add a shared `extract_prioritized_exception()` helper that walks nested `BaseExceptionGroup` trees and returns the first `ServerIdentityError` if present, replacing paired `except* ServerIdentityError` / `except* Exception` blocks in `GatewayExecutionService` (`collect_gateway_commands`, `run_gateway_script`) and `topology/route_collection.py` so `ServerIdentityError` is never overwritten or re-wrapped in an `ExceptionGroup`.
- **Non-SIC Post-Dispatch SSH Error Preservation (`DA-012`)**: Restrict `non_sic_requires_ssh` synthesis in `execute_over_chain()` to cases where `skipped_non_sic_cprid` is True and either `last_res is None` or `is_verified_pre_dispatch_failure(last_res)` is True, preserving post-dispatch SSH `error_code` and `dispatch_phase` as well as `fallback=False` failures.
- **Shared SSH/CPRID Transport Primitives Consolidation (`DA-013`, `DA-016`, `DA-028`)**: Extract and reuse shared primitives in `gateway_exec/_transports.py` and `gateway_exec/_cprid_executor.py` for timeout-enforcing `GatewayCliPort`/`GatewayCliCallable` invocation, unified per-MDS ceiling + call-scoped narrowing semaphores (with strict `concurrency` validation), `AutoScriptModeResolver` execution, and dedicated CPRID session caching, delegating from `topology/route_executor.py`, `topology/route_collection.py`, and `topology/service.py`.
- **Fail-Closed `ScriptRepositoryService` Task Decoding (`DA-015`)**: Gate legacy top-level output synthesis strictly on `"tasks" not in res.data`, and fall through to outer `task_status` in `_decode_single_task_entry()` whenever `task-details` contains no `dict` items.
- **`AsyncSshGatewayCliAdapter` Stale-Retry Classification (`DA-031`)**: Capture `first_pre_dispatch` before retrying a stale connection and pass `timeout=self._connect_timeout, pre_dispatch=first_pre_dispatch` when reconnect fails (`fresh_entry is None`) and `pre_dispatch=(first_pre_dispatch and _is_pre_exec_channel_error(retry_exc, ...))` when execution fails on `fresh_entry`.
- **Hybrid Single-Tier LPM Propagation (`DA-035`)**: Propagate `prefer_live_tier` into `_score_interface_group()` from both `_locate_intervals_on_gateway()` callsites and replace the ad-hoc `"routing" in mode_lower` check in `policy_rules.py` with `_is_routing_defined_behind_mode(nif.behind_mode)`.
- **Contract AST Gate, ADR-019 Headers & `show-logs` Alignment (`DA-014`, `DA-033`, `DA-026`)**: Emit `f"{base}.{alias.name}"` for non-wildcard `ast.ImportFrom` aliases in `scripts/check_contracts.py`; add `ADR-019` to `GatewayExecutionService.yaml` and `AsyncSshGatewayCliAdapter.yaml`; permit optional horizontal whitespace after `:` before a valid value token in `_replay_log_filter.py` while keeping fail-closed rejection on dangling `field:`; align `SCN-ITEST-061-2` and `SCN-ITEST-061-4` to canonical R82.20 / `EA-044` / `EA-049` fixtures without modifying dataset fixtures or version `v1.5.6`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `gateway-topology`: Strengthen `REQ-TOPO-029` (fail-closed delete filter/scope/bool validation), `REQ-TOPO-020` (unwrapped `ServerIdentityError` preservation in multi-exception `TaskGroup`), `REQ-TOPO-007` (callable timeout enforcement and unified per-MDS ceiling + narrowing semaphore with strict `concurrency` validation), and `REQ-TOPO-045` (hybrid single-tier LPM propagation inside `_score_interface_group()`).
- `gateway-execution`: Strengthen `REQ-GWEXEC-007` (stale-retry `dispatch_phase` and `connect_timeout` accuracy), `REQ-GWEXEC-008` and `REQ-GWEXEC-011` (post-dispatch SSH error preservation on non-SIC targets and unwrapped `ServerIdentityError` preservation in `TaskGroup`), and `REQ-GWEXEC-012` (fail-closed `ScriptRepositoryService` decoding when `tasks` is present with non-dict `task-details`).
- `integration-testing-and-examples`: Strengthen `REQ-ITEST-045` (AST forbidden-import gate covering parent-package and relative submodule imports) and align `REQ-ITEST-061` (`show-logs` optional horizontal whitespace after `:` and canonical R82.20 / `EA-044` / `EA-049` scenario assertions).

## Impact

- **Affected source files**:
  - `src/arodonata/core/services/topology/diagnostics.py`, `src/arodonata/adapters/storage/cache/topology.py`
  - `src/arodonata/core/services/gateway_exec/_transports.py`, `src/arodonata/core/services/gateway_exec/_cprid_executor.py`, `src/arodonata/core/services/gateway_exec/orchestrator.py`
  - `src/arodonata/core/services/topology/route_executor.py`, `src/arodonata/core/services/topology/route_collection.py`, `src/arodonata/core/services/topology/service.py`, `src/arodonata/core/services/topology/_shared.py`
  - `src/arodonata/core/services/scripts/execution.py`
  - `src/arodonata/adapters/ssh/asyncssh_adapter.py`
  - `src/arodonata/core/services/topology/scoring.py`, `src/arodonata/core/services/topology/policy_rules.py`
  - `scripts/check_contracts.py`
  - `openspec/contracts/GatewayExecutionService.yaml`, `openspec/contracts/AsyncSshGatewayCliAdapter.yaml`
  - `src/arodonata/testing/_replay_log_filter.py`
- **Tests**: Unit regression tests with `@pytest.mark.spec(...)` markers across topology, gateway execution, asyncssh adapter, script execution, contract gate, and `show-logs` test suites.
- **External assumptions**: `EA-044`, `EA-049` (existing verified assumptions; no dataset fixture or version changes).
