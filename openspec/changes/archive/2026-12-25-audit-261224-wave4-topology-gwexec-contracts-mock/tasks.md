# Tasks – Audit Remediation Wave 4

## 1. Fail-Closed Topology Delete Guards (`DA-003`)

- [x] 1.1 Add fail-closed filter/scope/bool validation before the unfiltered-delete guard in `delete_topology_annotations()` and `delete_topology_network_exclusions()` (`src/arodonata/core/services/topology/diagnostics.py`, returning validated non-empty strings unchanged for exact-match parity), defensively reject non-`None` `scope` outside `{"global", "gateway"}` in `TopologyCacheMixin.get_topology_network_exclusions()` (`src/arodonata/adapters/storage/cache/topology.py`), and update `INV-TOPO-005` in `openspec/contracts/TopologyService.yaml`.
- [x] 1.2 Add `@pytest.mark.spec("SCN-TOPO-029-3")` / `@pytest.mark.invariant("INV-TOPO-005")` regression tests covering `gateway_uid=""`, `gateway_uid="   "`, `scope=""`, `scope="Gateway"`, `scope="bogus"`, `domain="Corp", scope="bogus"`, non-`bool` `all`, and direct `TopologyCacheMixin.get_topology_network_exclusions(scope="bogus")`.

## 2. `TaskGroup` `ServerIdentityError` Preservation (`DA-005`)

- [x] 2.1 Add `extract_prioritized_exception()` in `src/arodonata/core/services/gateway_exec/_transports.py` and replace paired `except* ServerIdentityError` / `except* Exception` blocks in `src/arodonata/core/services/gateway_exec/orchestrator.py` and `src/arodonata/core/services/topology/route_collection.py` with single `except BaseExceptionGroup as eg:` handlers (re-raising unwrapped `ServerIdentityError`, scrubbing non-identity `Exception` via `scrub_exception_preserving_type`, and re-raising `eg` for non-`Exception` `BaseException` leaves).
- [x] 2.2 Add `@pytest.mark.spec("SCN-TOPO-020-3")`, `@pytest.mark.spec("SCN-GWEXEC-008-3")`, and `@pytest.mark.spec("SCN-GWEXEC-011-2")` tests proving unwrapped `ServerIdentityError` propagates when sibling `TaskGroup` tasks simultaneously raise `ServerIdentityError` and `RuntimeError`.

## 3. Non-SIC Post-Dispatch SSH Error Preservation (`DA-012`)

- [x] 3.1 Narrow `non_sic_requires_ssh` synthesis in `execute_over_chain()` (`src/arodonata/core/services/gateway_exec/_transports.py`) to `is_non_sic_target(target) and skipped_non_sic_cprid and (last_res is None or is_verified_pre_dispatch_failure(last_res))`.
- [x] 3.2 Add `@pytest.mark.spec("SCN-GWEXEC-008-5")` and `@pytest.mark.spec("SCN-GWEXEC-011-4")` tests covering post-dispatch SSH failures (`ssh_timeout`, `ssh_output_limit_exceeded`, `bundle_output_malformed`) and `fallback=False` on non-SIC targets.

## 4. Consolidate Shared SSH/CPRID Transport Primitives (`DA-013`, `DA-016`, `DA-028`)

- [x] 4.1 Add shared helpers in `src/arodonata/core/services/gateway_exec/_transports.py` (`invoke_gateway_cli`, stamping `dispatch_phase="unknown"` on callable timeout) and `src/arodonata/core/services/gateway_exec/_cprid_executor.py` (`run_with_auto_script_mode`, `make_cprid_session_getter` registering created SIDs synchronously before any subsequent `await`), and delegate from `CliPortGatewayTransport`, `CpridGatewayTransport`, `GatewayExecutionService`, `topology/route_executor.py`, `topology/route_collection.py`, and `topology/service.py`.
- [x] 4.2 Unify `TopologyService` per-MDS CPRID ceiling + call-scoped outer-narrowing semaphores (`topology/_shared.py`, `topology/service.py`, `topology/route_collection.py`, `topology/route_executor.py`, updating `TopologyService.yaml` concurrency model), validate non-`None` `concurrency` via `validate_positive_int(concurrency, label="concurrency")` before single-flight coalescing, and enforce `asyncio.wait_for(..., timeout=timeout)` with `cli_timeout` formatting and `dispatch_phase="unknown"` for `GatewayCliCallable` in `_execute_ssh_gateway_cli()`.
- [x] 4.3 Add `@pytest.mark.spec("SCN-TOPO-007-2")`, `@pytest.mark.spec("SCN-TOPO-007-3")`, and `@pytest.mark.spec("SCN-GWEXEC-012-1")` tests covering hanging `GatewayCliCallable` timeout + fallback/error code (and proving timed-out ad-hoc `run_gateway_script(fallback=True)` does not invoke CPRID), concurrent `collect_gateway_routes()` calls with differing `concurrency` respecting the single per-MDS ceiling, and `ValidationError` on `concurrency=0/-1/True/False`.

## 5. Fail-Closed `ScriptRepositoryService` Task Decoding (`DA-015`)

- [x] 5.1 Update `_decode_single_task_entry()` and `_decode_run_script_tasks()` in `src/arodonata/core/services/scripts/execution.py` to fall through to outer `task_status` when `task-details` has no `dict` entries and gate legacy top-level output synthesis strictly on `"tasks" not in res.data`, and update `INV-SCRIPT-003` in `openspec/contracts/ScriptRepositoryService.yaml`.
- [x] 5.2 Add `@pytest.mark.spec("SCN-GWEXEC-012-3")` / `@pytest.mark.invariant("INV-SCRIPT-003")` tests covering `{"tasks": [{"status": "failed", "task-details": [None]}], "output": "ok"}` and multi-task payloads with one failed non-dict `task-details` task + one succeeded task.

## 6. `AsyncSshGatewayCliAdapter` Stale-Retry Classification (`DA-031`)

- [x] 6.1 Capture `first_pre_dispatch` before retrying in `AsyncSshGatewayCliAdapter.execute()` (`src/arodonata/adapters/ssh/asyncssh_adapter.py`) and pass `timeout=self._connect_timeout, pre_dispatch=first_pre_dispatch` when `fresh_entry is None` and `pre_dispatch=(first_pre_dispatch and _is_pre_exec_channel_error(retry_exc, self._ssh_mod))` when `fresh_entry is not None`.
- [x] 6.2 Add `@pytest.mark.spec("SCN-GWEXEC-007-3")` tests in `tests/unit/test_asyncssh_adapter.py` for both reconnect failure after pre-exec `ChannelOpenError` and `ChannelOpenError` after post-dispatch retry.

## 7. Hybrid Single-Tier LPM Propagation (`DA-035`)

- [x] 7.1 Add `prefer_live_tier: bool = True` to `_score_interface_group()` in `src/arodonata/core/services/topology/scoring.py`, forward it from both `_locate_intervals_on_gateway()` callsites, and replace the ad-hoc `"routing" in mode_lower` check in `src/arodonata/core/services/topology/policy_rules.py` with `_is_routing_defined_behind_mode(nif.behind_mode)`.
- [x] 7.2 Add `@pytest.mark.spec("SCN-TOPO-045-2")` unit test proving a narrower static prefix on an interface beats a broader live route on the same interface when `prefer_live_tier=False`, and add a parametrized `@pytest.mark.spec("SCN-TOPO-045-1")` / `@pytest.mark.invariant("INV-TOPO-007")` regression test for `policy_rules.py` `behind_mode` classification.

## 8. Contract AST Gate, ADR-019 Headers & `show-logs` Alignment (`DA-014`, `DA-033`, `DA-026`)

- [x] 8.1 Update `_collect_imported_modules()` in `scripts/check_contracts.py` to emit `f"{base}.{alias.name}"` for non-wildcard `ast.ImportFrom` aliases (both absolute and relative) and add `@pytest.mark.spec("SCN-ITEST-045-2")` tests in `tests/unit/test_check_contracts.py`.
- [x] 8.2 Add `ADR-019` to the top-level `adr:` lists in `openspec/contracts/GatewayExecutionService.yaml` and `openspec/contracts/AsyncSshGatewayCliAdapter.yaml`.
- [x] 8.3 Allow optional horizontal whitespace (`" "` / `"\t"`) after `:` before a quoted or bare non-operator value token in `src/arodonata/testing/_replay_log_filter.py` while keeping fail-closed `LogFilterSyntaxError` on dangling `field:` (including case-insensitive `AND`/`OR`/`NOT`), and execute the documented spaced and tab-separated filter queries in `tests/unit/test_wave_m3_show_logs.py` without modifying dataset fixtures or version `v1.5.6`.
- [x] 8.4 Verify external assumption registry continuity for `EA-030`, `EA-044`, and `EA-049` (keeping existing offline Dataset `v1.5.6` guards for unverified `EA-044` / `EA-049` with live-lab probes tracked in `tests/integration/b1/`) by running `uv run python scripts/check_external_assumptions.py`.

## 9. Verification & Archive

- [x] 9.1 Run all 12 deterministic quality rails (NotebookLM bundle rebuild & diff check, `ruff check`, `ruff format --check`, `markdownlint-cli`, `mypy src`, `pytest --cov`, `check_branch_coverage.py`, `openspec schema validate`, `openspec validate --all --strict`, `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_api_contract_doubles.py`, `check_outbound_boundary.py`).
- [x] 9.2 Archive `audit-261224-wave4-topology-gwexec-contracts-mock`, sync delta specs, re-verify NotebookLM/markdownlint/openspec/traceability, and run Gate B (`/openspec-gate pr`).
