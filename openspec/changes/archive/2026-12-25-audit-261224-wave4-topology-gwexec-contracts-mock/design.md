# Design – Audit Remediation Wave 4: Topology, Gateway Exec, Contracts & Mock Hygiene

## Context

Wave 4 remediates 12 confirmed findings from `docs/_audit_/2612241938-deep-audit.md`:

- **High**: `DA-003` (topology delete guard bypass), `DA-005` (`TaskGroup` `except*` overwriting or re-wrapping `ServerIdentityError`).
- **Medium**: `DA-012` (non-SIC post-dispatch SSH error clobbering), `DA-013` (missing `GatewayCliCallable` timeout in topology), `DA-014` (contract AST gate missing parent-package/relative submodule imports), `DA-015` (`ScriptRepositoryService` dropping failed tasks with non-dict `task-details`), `DA-016` (split per-MDS CPRID semaphores and unvalidated `concurrency` in `TopologyService`), `DA-026` (`show-logs` spaced filter syntax & spec alignment), `DA-028` (duplicated SSH/CPRID transport orchestration between `topology/` and `gateway_exec/`).
- **Low**: `DA-031` (`AsyncSshGatewayCliAdapter` stale-retry `dispatch_phase`/`connect_timeout`), `DA-033` (missing `ADR-019` contract headers), `DA-035` (`prefer_live_tier=False` not propagated to `_score_interface_group()`).

## Goals / Non-Goals

- **Goals**:
  - Eliminate all 12 defects with fail-closed validation, clean shared helpers (respecting `gateway_exec/orchestrator.py` and `testing/` LOC budgets), and targeted `@pytest.mark.spec(...)` regression tests.
  - Consolidate shared SSH/CPRID transport primitives (`timeout`-enforcing CLI call, unified ceiling + outer-narrowing semaphore acquisition, `AutoScriptModeResolver` execution, dedicated CPRID session caching) in `gateway_exec/_transports.py` and `gateway_exec/_cprid_executor.py`, delegating from `topology/`.
- **Non-Goals**:
  - Pure optional Low refactorings (`DA-036`–`DA-040`).
  - Regenerating `tests/fixtures/enterprise_raw_dataset/` or bumping dataset version `v1.5.6`.
  - Package version bump, `CHANGELOG.md` edit, or git commit/push/PR.

## Decisions

### A. Fail-Closed Topology Delete Guards (`DA-003`)

In `src/arodonata/core/services/topology/diagnostics.py`:

- Add three private validators:
  - `_validate_optional_non_empty_str(value: str | None, *, label: str) -> str | None`: if `value is None` return `None`; reject `not isinstance(value, str) or not value.strip()` with `ValidationError`; return `value` unchanged (no stripping) so exact-match equality in `get_topology_annotations()` and `get_topology_network_exclusions()` is preserved.
  - `_validate_strict_bool(value: bool, *, label: str) -> bool`: reject `not isinstance(value, bool)` with `ValidationError`; return `value`.
  - `_validate_optional_exclusion_scope(scope: str | None) -> str | None`: if `scope is None` return `None`; reject `not isinstance(scope, str) or scope not in ("global", "gateway")` with `ValidationError`; return `scope`.
- Apply all validators BEFORE the unfiltered-delete guard in both `delete_topology_annotations()` and `delete_topology_network_exclusions()`.
- In `src/arodonata/adapters/storage/cache/topology.py` (`TopologyCacheMixin.get_topology_network_exclusions()`), defensively validate `if scope is not None and (not isinstance(scope, str) or scope not in ("global", "gateway")): raise ValidationError(...)` before building the SQL query.
- Update `openspec/contracts/TopologyService.yaml` `INV-TOPO-005` statement to reflect fail-closed empty/invalid filter, scope, and bool rejection.

### B. `TaskGroup` `except*` `ServerIdentityError` Preservation (`DA-005`)

- Add `extract_prioritized_exception(eg: BaseExceptionGroup[BaseException]) -> BaseException` in `src/arodonata/core/services/gateway_exec/_cprid_executor.py` (exported in `__all__`):
  - Recursively flatten `BaseExceptionGroup` trees (depth-first, preserving order).
  - Return the first leaf matching `isinstance(exc, ServerIdentityError)` if any exists.
  - Otherwise return the first leaf matching `isinstance(exc, Exception)` if any exists.
  - Otherwise return the first leaf `BaseException`.
- In `src/arodonata/core/services/gateway_exec/orchestrator.py` (both `collect_gateway_commands()` and `run_gateway_script()`):
  - Replace paired `except* ServerIdentityError` / `except* Exception` with:
    - `except BaseExceptionGroup as eg:`
    - `extracted = extract_prioritized_exception(eg)`
    - If `isinstance(extracted, ServerIdentityError)` or `isinstance(extracted, Exception)`: store `pending_exc = extracted` (handled after `finally` logout and `known_secrets` collection via `raise scrub_exception_preserving_type(pending_exc, known_secrets) from None`, which preserves `ServerIdentityError` unwrapped and scrubs non-identity `Exception` leaves per `INV-GWEXEC-004`).
    - Otherwise (pure non-`Exception` `BaseException` leaves such as `CancelledError`/`KeyboardInterrupt`): re-raise `eg` directly.
- In `src/arodonata/core/services/topology/route_collection.py` (both inner per-gateway `TaskGroup` and outer multi-gateway `TaskGroup`):
  - Replace paired raising `except* ServerIdentityError` / `except* Exception` with `except BaseExceptionGroup as eg:`:
    - Extract `exc = extract_prioritized_exception(eg)`.
    - If `isinstance(exc, ServerIdentityError)`: `raise exc from None`.
    - Elif `isinstance(exc, Exception)`: scrub known SIDs via `scrub_exception_preserving_type(exc, known_sids)` and `raise ... from None`.
    - Else: `raise`.

### C. Preserve Post-Dispatch SSH Error & `dispatch_phase` on Non-SIC Targets (`DA-012`)

- In `src/arodonata/core/services/gateway_exec/_transports.py`, narrow the post-loop `non_sic_requires_ssh` rewrite condition from:
  `is_non_sic_target(target) and (skipped_non_sic_cprid or "cprid" in transport_order) and (last_res is None or not last_res.success)`
  to:
  `is_non_sic_target(target) and skipped_non_sic_cprid and (last_res is None or is_verified_pre_dispatch_failure(last_res))`
- When `last_res` is a post-dispatch SSH failure (`ssh_timeout`, `ssh_signal_terminated`, `ssh_output_limit_exceeded`, `bundle_output_malformed`) or `fallback=False` stopped the loop before visiting `"cprid"` (`skipped_non_sic_cprid` is `False`), `execute_over_chain()` preserves `last_res.error_code` and `last_res.dispatch_phase`.

### D. Consolidate Shared SSH/CPRID Transport Primitives (`DA-013`, `DA-016`, `DA-028`)

1. **Timeout-enforcing CLI invocation (`DA-013`, `DA-028`)**:
   - Add `invoke_gateway_cli(cli: GatewayCliPort | GatewayCliCallable, target: GatewayCliTarget, script: str, *, timeout: float) -> GatewayCliResult | str` in `gateway_exec/_cprid_executor.py` (alongside `acquire_shared_and_narrowing`, keeping `gateway_exec/_cprid_executor.py` as a cycle-free leaf shared by both `gateway_exec/_transports.py` and `topology/`):
     - If `isinstance(cli, GatewayCliPort)`: `return await cli.execute_command(target, script, timeout=timeout)`.
     - Else: `return await asyncio.wait_for(cli(target, script), timeout=timeout)`.
   - Use `invoke_gateway_cli()` in both `CliPortGatewayTransport.execute()` (`gateway_exec/_transports.py`) and `_execute_ssh_gateway_cli()` (`topology/route_executor.py`).
   - Callable timeouts stamp `dispatch_phase="unknown"` in both `CliPortGatewayTransport.execute()` and `_execute_ssh_gateway_cli()` (so `is_verified_pre_dispatch_failure()` returns `False` and `run_gateway_script(fallback=True)` never re-executes a timed-out ad-hoc callable via CPRID).
   - In `_execute_ssh_gateway_cli()`, add an explicit `except TimeoutError:` block producing `msg = f"SSH CLI execution timed out after {timeout:g}s."`, returning `(GatewayCliResult(success=False, stdout="", stderr=msg, exit_code=1, executor="ssh", error_code="cli_timeout", error_message=msg, dispatch_phase="unknown"), msg)` when `not fallback_to_cprid`, or `(None, msg)` when `fallback_to_cprid=True`.
2. **Unified per-MDS ceiling + call-scoped narrowing semaphores (`DA-016`, `DA-028`)**:
   - In `topology/_shared.py`, change `_LoopTopologyState.route_collect_sems` to `dict[str, asyncio.Semaphore]` (keyed solely by `mgmt_key`, matching `GatewayExecutionService`) and `route_ssh_sem: asyncio.Semaphore | None = None`.
   - In `topology/service.py`, update `_get_route_collect_semaphore(self, mgmt_key: str) -> asyncio.Semaphore` (sized to `max(1, int(self._settings.effective_gateway_cprid_concurrency))`) and `_get_route_ssh_semaphore(self) -> asyncio.Semaphore` (sized to `max(1, int(self._settings.gateway_ssh_concurrency))`).
   - Validate `concurrency` strictly with a `None` guard (`if concurrency is not None: eff_cprid_concurrency = validate_positive_int(concurrency, label="concurrency")`) at the top of BOTH `TopologyService.collect_gateway_routes()` and `route_collection.collect_gateway_routes()` BEFORE building any single-flight coalescing key or invoking any transport.
   - Create a call-scoped `call_cprid_sems: dict[str, asyncio.Semaphore]` when `eff_cprid_concurrency < cprid_ceiling` and pass `(shared_sem, narrowing_sem)` into `execute_gateway_cli()` using `acquire_shared_and_narrowing()` from `gateway_exec/_cprid_executor.py`.
   - Update `openspec/contracts/TopologyService.yaml` `concurrency.model` to document the unified per-MDS ceiling + call-scoped outer-first narrowing semaphore (`ADR-014`).
3. **Shared `AutoScriptModeResolver` execution & dedicated CPRID session caching (`DA-028`)**:
   - Add `run_with_auto_script_mode(...)` in `gateway_exec/_cprid_executor.py` encapsulating the `AutoScriptModeResolver` state machine (resolved fast-path, `acquire_probe_turn` / `preclaimed_probe`, `resolve_probe`, `abort_probe_if_unresolved`, optional `on_fallback_inline` callback) and delegate from both `CpridGatewayTransport.execute()` and `topology/route_executor.py`.
   - Add `make_cprid_session_getter(api, sessions_dict, *, session_name)` in `gateway_exec/_cprid_executor.py` encapsulating locked `(m_name, normalize_domain_key(d_name))` session creation and caching (matching the existing key normalization in both `orchestrator.py` and `route_collection.py`), storing `sessions_dict[key] = created` synchronously immediately after `await api.create_dedicated_session(...)` with zero intermediate `await` points so cancellation cannot orphan a created SID before it is registered for `finally` logout. Delegate from `orchestrator.py` and `topology/route_collection.py`.

### E. Fail-Closed `ScriptRepositoryService` Task Decoding (`DA-015`)

- In `src/arodonata/core/services/scripts/execution.py`:
  - In `_decode_single_task_entry()`: filter `dict_details = [d for d in details if isinstance(d, dict)] if isinstance(details, list) else []`; enter the detail loop only `if dict_details:`, otherwise fall through to building the task-level `ScriptTargetExecutionResult` from outer `task_status` (`success=task_ok and bool(res.success)`).
  - In `_decode_run_script_tasks()`: gate legacy top-level output synthesis strictly on `not target_results and isinstance(res.data, dict) and "tasks" not in res.data`.
- Update `openspec/contracts/ScriptRepositoryService.yaml` `INV-SCRIPT-003` statement to explicitly cover non-dict `task-details` fall-through and `"tasks" not in res.data` gating.

### F. `AsyncSshGatewayCliAdapter` Stale-Retry Classification (`DA-031`)

- In `src/arodonata/adapters/ssh/asyncssh_adapter.py`:
  - Before entering the stale-retry block, capture `first_pre_dispatch = _is_pre_exec_channel_error(exc, self._ssh_mod)`.
  - Inside `except Exception as retry_exc:`:
    - When `fresh_entry is None`: return `self._format_failure_result(retry_exc, timeout=self._connect_timeout, pre_dispatch=first_pre_dispatch)`.
    - When `fresh_entry is not None`: return `self._format_failure_result(retry_exc, timeout=eff_timeout, pre_dispatch=(first_pre_dispatch and _is_pre_exec_channel_error(retry_exc, self._ssh_mod)))`.

### G. Hybrid Single-Tier LPM Propagation (`DA-035`)

- In `src/arodonata/core/services/topology/scoring.py`:
  - Add `prefer_live_tier: bool = True` to `_score_interface_group()`.
  - Update the `best_entry` sort key first element to `0 if (not prefer_live_tier or e.source_type in (*LIVE_ROUTE_SOURCES, "manual")) else 1`.
  - Pass `prefer_live_tier=prefer_live_tier` from both `_locate_intervals_on_gateway()` callsites (Case 1 and Case 2).
- In `src/arodonata/core/services/topology/policy_rules.py`, replace `("routing" in mode_lower or not mode_lower or "not defined" in mode_lower)` with `(_is_routing_defined_behind_mode(nif.behind_mode) or not mode_lower or "not defined" in mode_lower)`.

### H. Contract AST Gate, ADR-019 Headers & `show-logs` Alignment (`DA-014`, `DA-033`, `DA-026`)

- `scripts/check_contracts.py`: in `_collect_imported_modules()`, for both `node.level == 0` and relative `ast.ImportFrom`, after appending the base module `resolved` (when non-empty), also emit `(f"{resolved}.{alias.name}", node.lineno)` for every `alias` in `node.names` where `alias.name != "*"`.
- `openspec/contracts/GatewayExecutionService.yaml` & `openspec/contracts/AsyncSshGatewayCliAdapter.yaml`: add `ADR-019` to the top-level `adr:` arrays.
- `src/arodonata/testing/_replay_log_filter.py`: after `expr[next_idx] == ":"`, advance `val_start` past optional horizontal whitespace (`" "` / `"\t"`), then reject if `val_start >= n` or `expr[val_start] in "\r\n()"` or if the bare word read at `val_start` is empty, matches the tokenizer's case-insensitive boolean operator check (`val.upper() in ("AND", "OR", "NOT")`), or is immediately followed by `:` (e.g. `field: other:val`).

## External Assumptions

| EA ID | Status | Summary |
| --- | --- | --- |
| `EA-030` | `live-verified` | Check Point Management API `run-script` / `show-task` payload shape (`tasks[].status`, `task-details[].statusCode`, Base64 `responseMessage`). |
| `EA-044` | `unverified` | R82.20 SmartLog HTTPS Inspection log fields (`type: "Session"`, `https_inspection_action: "Bypass"`, `action: "Drop"` on TLS failure); offline Dataset `v1.5.6` guard is maintained without mutating fixtures, with live-lab probe tracked in `tests/integration/b1/`. |
| `EA-049` | `unverified` | R82.20 SmartLog `blade: "VPN"` IKE negotiation records (`ike_ids`, `srckeyid`/`dstkeyid` on Auth records); offline Dataset `v1.5.6` guard is maintained without mutating fixtures, with live-lab probe tracked in `tests/integration/b1/`. |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | Topology delete guards reject empty/whitespace/non-`str` filters, invalid/miscased `scope`, and non-`bool` `all` before querying DB (preserving exact-match string values); `ScriptRepositoryService` never falls through to top-level `output` when `"tasks"` is present and never drops failed tasks with non-dict `task-details`; `_replay_log_filter.py` still rejects dangling `field:` before EOF, `)`, newline, or case-insensitive boolean operators (`AND`/`OR`/`NOT`); callable timeouts stamp `dispatch_phase="unknown"` to block ad-hoc CPRID re-execution. |
| Trust / Secret / Auth Boundary | `extract_prioritized_exception()` with `except BaseExceptionGroup` guarantees `ServerIdentityError` / `PeerAddressBlockedError` is never overwritten or re-wrapped in `ExceptionGroup` across concurrent `TaskGroup` runs while preserving SID scrubbing via `scrub_exception_preserving_type` on non-identity `Exception` leaves and never swallowing `CancelledError`/`KeyboardInterrupt`. |
| Concurrency / Cleanup / Idempotency | `TopologyService` validates `concurrency` (when non-`None`) before single-flight coalescing and enforces a single shared per-MDS CPRID ceiling semaphore + outer-first call-scoped narrowing semaphore via `acquire_shared_and_narrowing`; `GatewayCliCallable` is bounded by `asyncio.wait_for(..., timeout=timeout)` so hung callbacks release `node_lock` and `ssh_semaphore`; `make_cprid_session_getter` registers created SIDs synchronously before any subsequent `await`; `AutoScriptModeResolver` probe turns always clean up in `finally`. |
| Real Seam Verification | Unit tests exercise real `TopologyService` + SQLite cache (`DA-003`), real `asyncio.TaskGroup` multi-exception cancellation (`DA-005`), real `execute_over_chain()` (`DA-012`), real `AsyncSshGatewayCliAdapter` stale-retry paths (`DA-031`), real `scripts/check_contracts.py` AST parsing (`DA-014`), and real `FileReplayApiMock` `show-logs` queries (`DA-026`). |
| ADR Trigger | Not required – existing Accepted `ADR-014` (already cited in `TopologyService.yaml`) governs split SSH/CPRID concurrency ceilings and outer-first narrowing, and existing Accepted `ADR-019` governs dispatch-phase gating and bounded streaming refusal (added to `GatewayExecutionService.yaml` and `AsyncSshGatewayCliAdapter.yaml`); no new architectural decision is introduced. |
