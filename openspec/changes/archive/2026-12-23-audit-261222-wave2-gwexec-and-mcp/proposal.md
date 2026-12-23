# Proposal: Audit 261222 Wave 2 – Gateway Execution, SSH Streaming & MCP Correctness

## Why

The deep audit `docs/_audit_/2612221203-deep-audit.md` confirmed six P1/P2 findings where the implementation
diverges from the deployed `gateway-execution` and `mcp-server` specs, allowing duplicate remote execution,
false success, unbounded memory growth, and quota accounting errors:

- `DA-005` (HIGH): `execute_over_chain()` falls back SSH → CPRID on **every** unsuccessful result. For ad-hoc
  scripts (`bundle is None`, `run_gateway_script`) CPRID fallback re-executes the same script inline after a
  post-dispatch SSH failure (nonzero exit, timeout, output cap, signal, mid-execution disconnect), violating
  `REQ-GWEXEC-007` ("never re-executing ad-hoc scripts after command dispatch").
- `DA-009` (HIGH): `decode_cprid_task_output()` and `_decode_run_script_tasks()` report success for
  `{"tasks": []}` when a top-level `responseMessage`/`output` exists, violating `SCN-GWEXEC-012-3` and
  `INV-SCRIPT-003` ("fail closed on empty `{"tasks": []}`").
- `DA-011` (HIGH): VS-wrapped ad-hoc stdout (`run_gateway_script(..., wrap_vs_context=True)`) is only validated
  when parsing yields a truthy SGM map; empty or marker-less stdout preserves `success=True` instead of failing
  closed with `bundle_output_malformed` as `SCN-GWEXEC-008-2` requires.
- `DA-013` (MEDIUM): On run-only SSH connections (no `create_process`), `AsyncSshGatewayCliAdapter` materializes
  unbounded stdout/stderr in memory and only then checks `max_output_bytes`, violating `REQ-GWEXEC-011` /
  `INV-SSH-003` ("bounded fail-closed without unbounded memory growth").
- `DA-010` (HIGH): `cache_control(action="refresh", scope="domains")` early-returns before selector validation
  and proportional live-quota charging, ignoring the public `domain`/`domains` selectors and bypassing the
  `C > L` fan-out rejection and quota accounting required by `REQ-MCP-005`, `REQ-MCP-014`, and `REQ-MCP-020`.
- `DA-015` (MEDIUM): `MCPToolQuotaManager.rollback_consumed()` removes newest deque slots by count without
  invocation ownership, so concurrent same-client invocations can roll back each other's live slots
  (`REQ-MCP-014` accounting accuracy).

## What Changes

- Add an additive optional `dispatch_phase` classification (`pre_dispatch` / `post_dispatch` / `unknown`) to
  `GatewayCliResult`; `AsyncSshGatewayCliAdapter` and the transport helpers populate it at every failure site.
- In `execute_over_chain()`, for ad-hoc scripts (`bundle is None`), permit transport fallback only on **verified
  pre-dispatch** failures (connect/auth/host-key-adjacent, unconfigured, missing host, unsupported, non-SIC,
  bounded-streaming-unsupported); block fallback on post-dispatch or unclassified failures. Declarative
  read-only bundle fallback (`bundle is not None`) is unchanged.
- Validate VS-wrapped ad-hoc stdout inside the transport chain: empty or marker-less output (no command/VS/error
  markers) becomes `success=False` with `error_code="bundle_output_malformed"` and is treated as post-dispatch,
  so it never triggers a duplicate ad-hoc execution.
- Make a present-but-invalid `tasks: []` list an unconditional `cprid_empty_payload` failure in **both** CPRID
  decoders before any top-level `responseMessage`/`response-message`/`output` consideration; keep `"tasks"`-absent
  legacy payloads working exactly as before.
- Fail closed **pre-dispatch** with `error_code="ssh_bounded_streaming_unsupported"` when
  `max_output_bytes` is configured and the pooled connection lacks `create_process`; remove the post-buffering
  size check from the run-only path. `max_output_bytes=None` run-only behavior is unchanged.
- Rework `cache_control(scope="domains")`: validate/deduplicate the singular `domain` and plural `domains`
  selectors before any API call, reject `C > L` fan-out and unsupported selectors per spec, and apply the same
  proportional live-quota charging and rollback as the other cache refresh scopes.
- Give quota slots invocation ownership: each consumed slot records an optional `owner_token` generated per tool
  invocation; `rollback_consumed(..., owner_token=...)` removes only that invocation's slots (backward
  compatible when `owner_token` is `None`).

## Impact

- Affected specs: `gateway-execution` (`REQ-GWEXEC-005`, `REQ-GWEXEC-007`, `REQ-GWEXEC-008`, `REQ-GWEXEC-011`,
  `REQ-GWEXEC-012`), `mcp-server` (`REQ-MCP-005`, `REQ-MCP-014`, `REQ-MCP-020`).
- Affected contracts: `GatewayExecutionService.yaml` (`run_gateway_script` guarantees/forbids),
  `AsyncSshGatewayCliAdapter.yaml` (`INV-SSH-003`), `ScriptRepositoryService.yaml` (unchanged statements, now
  actually honored).
- Public behavior changes (intended, fail-closed): ad-hoc post-dispatch SSH failures no longer re-execute via
  CPRID; wrapped ad-hoc malformed/empty stdout fails with `bundle_output_malformed`; run-only SSH connections
  under `max_output_bytes` fail pre-dispatch with `ssh_bounded_streaming_unsupported`; `{"tasks": []}` payloads
  that previously "succeeded" now fail with `cprid_empty_payload`; `cache_control(scope="domains")` charges live
  quota and validates selectors.
- No version bump, no changelog, no new external assumptions; wave 3 items are explicitly out of scope.
