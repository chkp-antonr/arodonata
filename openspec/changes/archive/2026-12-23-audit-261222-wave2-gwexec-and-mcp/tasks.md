# Tasks: Audit 261222 Wave 2 – Gateway Execution, SSH Streaming & MCP Correctness

## 1. DA-005 – Ad-hoc SSH → CPRID fallback gating

- [x] 1.1 Add `dispatch_phase` optional field to `GatewayCliResult` (`core/models/topology.py`) with
      `pre_dispatch` / `post_dispatch` / `unknown` semantics.
- [x] 1.2 Mark every `AsyncSshGatewayCliAdapter` failure site with the correct phase (acquire/missing-host/pre-exec
      channel = pre-dispatch; process results, output cap, timeouts after dispatch, signals = post-dispatch).
- [x] 1.3 Add `is_verified_pre_dispatch_failure()` classification in `_transports.py` with the pre-dispatch
      error-code allow-list for legacy results.
- [x] 1.4 Gate `execute_over_chain()` fallback for `bundle is None` on verified pre-dispatch failures only;
      keep `bundle is not None` behavior unchanged.
- [x] 1.5 Regression: execution-count test proving post-dispatch SSH failure (nonzero exit, timeout,
      `ssh_output_limit_exceeded`, and `ssh_signal_terminated`) on `run_gateway_script` never executes via CPRID,
      while a pre-dispatch connect/auth failure still falls back when `fallback=True` (`SCN-GWEXEC-005-4`).

## 2. DA-009 – Empty `tasks: []` fails closed

- [x] 2.1 `decode_cprid_task_output()`: return `cprid_empty_payload` when `"tasks"` is a list with no valid task
      dicts or is present but not a list, before any top-level output check; preserve `"tasks"`-absent legacy shapes.
- [x] 2.2 `_decode_run_script_tasks()`: skip the top-level synthesized result when `"tasks"` is present but
      invalid (non-list, or list with no valid dicts); return the fail-closed `cprid_empty_payload` outcome.
- [x] 2.3 Regressions for both decoders with `{"tasks": [], "responseMessage": "b2s="}` and
      `{"tasks": [], "output": "ok"}` plus a present-but-non-list `{"tasks": null, "output": "ok"}` shape for
      `decode_cprid_task_output` (`SCN-GWEXEC-012-3`).

## 3. DA-011 – VS-wrapped ad-hoc stdout validation

- [x] 3.1 Thread `wrap_vs_context` into `execute_over_chain()`; validate successful wrapped stdout with
      `parse_bundle_stdout` + `has_valid_bundle_payload`; malformed/empty → `bundle_output_malformed` +
      `post_dispatch`.
- [x] 3.2 Reconcile the outdated marker-less-success expectation in
      `test_run_gateway_script_adhoc_with_vs_wrapping_never_writes_repository` with `SCN-GWEXEC-008-2`.
- [x] 3.3 Regressions: empty wrapped stdout and marker-less wrapped stdout fail with `bundle_output_malformed`
      and do not re-execute on CPRID (`SCN-GWEXEC-008-5`).

## 4. DA-013 – Bounded streaming or pre-dispatch fail-closed (run-only SSH)

- [x] 4.1 `_run_on_entry`: when `max_output_bytes` is set and the connection lacks `create_process`, fail
      pre-dispatch with `ssh_bounded_streaming_unsupported` before calling `conn.run`; delete the post-buffering
      size check.
- [x] 4.2 Update `test_asyncssh_adapter.py` run-only cap expectations and add the run-only fail-closed +
      `conn.run`-never-called regression (`SCN-GWEXEC-011-5`).

## 5. DA-010 – `cache_control(scope="domains")` validation & quota

- [x] 5.1 Remove the early-return bypass; validate/deduplicate `domain`/`domains` selectors and reject `C > L`
      fan-out and unsupported selectors before `client.get_domains(...)`.
- [x] 5.2 Apply live-quota proportional charging and rollback for the domains scope.
- [x] 5.3 Regressions: singular `domain`, plural `domains`, `C > L` rejection, quota consumption, and rollback
      on failure (`SCN-MCP-005-4`, `SCN-MCP-014-3`).

## 6. DA-015 – Invocation-owned quota rollback

- [x] 6.1 Record `owner_token` per consumed slot in `MCPToolQuotaManager`; generate the token per invocation in
      `mcp_tool_guard` (`uuid4().hex`) stored only on the per-invocation ContextVar state, never on shared
      per-client state.
- [x] 6.2 Extend `rollback_consumed(..., owner_token=None)` with owner-scoped removal, backward compatible when
      `owner_token is None`.
- [x] 6.3 Pass the invocation token from warm-hit rollback call sites (`errors.py`, `rulebase.py`, `_cache.py`).
- [x] 6.4 Controlled same-client concurrency regression: A's warm-hit rollback preserves B's newer live slot
      (`SCN-MCP-014-3`).

## 7. Governance & Verification

- [x] 7.1 Update contracts: `GatewayExecutionService.yaml` (`run_gateway_script` guarantees/forbids),
      `AsyncSshGatewayCliAdapter.yaml` (`INV-SSH-003` bounded-streaming statement).
- [x] 7.2 Create `docs/adr/ADR-019-dispatch-phase-gated-adhoc-fallback-and-bounded-streaming-refusal.md`
      (Gate A confirmed ADR trigger) and index it in `docs/adr/README.md`; cite it from the design ADR Trigger row.
- [x] 7.3 Sync delta specs and rebuild NotebookLM/plugin references deterministically.
- [x] 7.4 Full rails: `ruff check`, `ruff format --check`, `mypy src`, `markdownlint-cli --fix`,
      `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`,
      `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`,
      `check_api_contract_doubles.py`, `check_outbound_boundary.py`, `./pytest.sh cov` (combined ≥ 90%, pure
      branch ≥ 85%).
- [x] 7.5 Final verification: `scripts/check_external_assumptions.py` passes with the extended `EA-031`
      statement and no new `EA-*` entries; `scripts/check_contracts.py` validates the updated contracts against
      `ADR-019`.
