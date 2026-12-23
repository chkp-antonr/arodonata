# Design: Audit 261222 Wave 2 – Gateway Execution, SSH Streaming & MCP Correctness

## Context

Six audit findings cluster into two domains: gateway execution fail-closed semantics (`DA-005`, `DA-009`,
`DA-011`, `DA-013`) and MCP quota accounting (`DA-010`, `DA-015`). All remediations are internal control-flow
hardening; no new Check Point command, payload, or server mode is introduced.

## Decisions

### D1 – Dispatch-phase classification on `GatewayCliResult` (DA-005)

- Add additive optional field `dispatch_phase: Literal["pre_dispatch", "post_dispatch", "unknown"] = "unknown"`
  to `GatewayCliResult` (`core/models/topology.py`). Additive default keeps every existing construction site
  valid and preserves wire/serialization compatibility (`extra="ignore"` model).
- `AsyncSshGatewayCliAdapter` marks every failure site explicitly:
  - `pre_dispatch`: `missing_ssh_host`, connection acquire failures (connect/auth/host-key-adjacent exceptions
    routed through `_format_failure_result`), pre-exec `ChannelOpenError` before the script was written, and the
    new `ssh_bounded_streaming_unsupported` (see D4).
  - `post_dispatch`: process results (`_build_process_result`), `ssh_output_limit_exceeded`, execution timeouts
    after dispatch, `ssh_signal_terminated`, and post-dispatch channel/stream breaks.
- `execute_over_chain()` gate: when `bundle is None` and the current transport result is unsuccessful, the chain
  advances to the next transport **only** if the failure is verified pre-dispatch. Verification is
  `dispatch_phase == "pre_dispatch"`, or (legacy results without an explicit phase) `error_code` in the minimal
  allow-list of unconfigured/unsupported transport-result codes (`missing_ssh_host`, `non_sic_requires_ssh`,
  `ssh_bounded_streaming_unsupported` only; `no_available_transport` is an orchestrator-generated final result and
  is deliberately excluded because it never appears as a transport result being gated). `unknown` fails closed: no
  fallback.
- Declarative bundles (`bundle is not None`) keep today's fallback semantics untouched (read-only idempotent
  re-execution is the documented purpose of the chain per `SCN-GWEXEC-005-2`).
- Rejected alternative: message heuristics on `stderr` (fragile, locale-dependent, secret-leak surface). The
  explicit field keeps classification at the only site that knows the dispatch state.

### D2 – VS-wrapped ad-hoc stdout validation (DA-011)

- `execute_over_chain()` gains an optional `vs_wrapped: bool = False` parameter (passed by
  `run_gateway_script(..., wrap_vs_context=True)`). The existing bundle branch (`bundle is not None`, already an
  unconditional parse + `has_valid_bundle_payload` check of successful results inside the chain, including empty
  stdout) is left byte-for-byte unchanged. The new `vs_wrapped` branch applies the same validation to successful
  ad-hoc VS-wrapped results: empty output and marker-less output yield
  `success=False, error_code="bundle_output_malformed", dispatch_phase="post_dispatch"`.
- Because the wrapper already executed on the gateway, a malformed wrapped ad-hoc result is post-dispatch: the
  D1 gate blocks any next-transport re-execution. For bundles the existing malformed-then-fallback behavior is
  unchanged.
- The outdated marker-less-success expectations in `test_run_gateway_script_adhoc_with_vs_wrapping_never_writes_repository`
  are reconciled with `SCN-GWEXEC-008-2` (the fake CLI must emit wrapped VS marker output to succeed).

### D3 – Present-but-invalid `tasks` fails closed before top-level output (DA-009)

- `decode_cprid_task_output()`: when the `"tasks"` key is **present** but invalid as a task source, return
  `(False, "", "cprid_empty_payload")` immediately, before the top-level `responseMessage` / `response-message`
  / `output` extraction. Invalid means: a `list` containing no valid task dicts, or a present value that is not a
  list at all (`{"tasks": null}`, `{"tasks": {}}`, `{"tasks": "ok"}`). `"tasks"`-absent payloads (legacy
  `task-details`/`status`/top-level shapes) keep their current behavior; no test or spec requires success for a
  present-but-invalid `tasks` plus top-level output, so no compatibility carve-out is kept.
- `_decode_run_script_tasks()`: detect `"tasks"` present-but-invalid (non-list, or list with zero valid dicts) and
  skip the top-level `responseMessage` synthesized result; the existing empty-`target_results` path then returns
  `success=False` with `error_code="cprid_empty_payload"`. Failed outer calls keep raising through
  `_classify_api_error`.

### D4 – Bounded streaming or pre-dispatch fail-closed on run-only connections (DA-013)

- In `_run_on_entry`, when `self._max_output_bytes is not None` and the connection lacks a callable
  `create_process`, return a `pre_dispatch` failure with `error_code="ssh_bounded_streaming_unsupported"`
  **without calling `conn.run`**, instead of buffering the full output and checking afterwards.
  `asyncssh`'s `run()` offers no bounded read seam; failing closed before dispatch is the only way to honor
  `INV-SSH-003` ("bounded fail-closed without unbounded memory growth") without a silent cap bypass.
- The dead post-buffering byte check in the run path is removed (`max_output_bytes is None` keeps the
  unrestricted run-only behavior, which remains the documented default).
- D1 interplay: because the script was never dispatched, ad-hoc executions may still fall back to CPRID for
  these connections; `ssh_bounded_streaming_unsupported` is in the pre-dispatch allow-list.

### D5 – `cache_control(scope="domains")` selector validation and proportional quota (DA-010)

- Remove the early-return bypass: `scope="domains"` flows through the same path as the other scopes – validate
  and deduplicate the singular `domain` and plural `domains` selectors, reject `C > L` fan-out and unsupported
  selector shapes before any `get_domains` call, then apply live-quota proportional charging with rollback on
  failure (see the mcp-server delta for the exact selector/charging rules).

### D6 – Invocation-owned quota rollback (DA-015)

- `_ActiveQuotaState` generates a per-invocation `owner_token: str`; consumed slots in the `general_dq` /
  `live_dq` structures record it. `rollback_consumed(client_id, *, general=0, live=0, owner_token=None)` removes
  only slots whose token equals `owner_token` when provided (newest-first within the owner), and keeps the
  legacy newest-first-by-count behavior when `owner_token is None`.
- Callers that roll back a warm-hit/failed slot pass their invocation token, so a concurrent same-client
  invocation's newer slot is never evicted.
- **Token lifecycle (Gate A finding 2):** the token is minted per tool invocation inside `mcp_tool_guard`
  (`uuid4().hex`) and stored only on the per-invocation `_ActiveQuotaState` seeded into the
  `_ACTIVE_MCP_QUOTA_STATE` ContextVar, never on shared per-client state in `MCPToolQuotaManager`. The manager's
  consume APIs accept the token as an explicit argument; dequeues/evictions drop tokens with the slot. Because
  each invocation sees its own ContextVar value, concurrent same-client invocations cannot overwrite each other's
  token, and rollback filters strictly by the rolling-back invocation's own token.

## External Assumptions

No new live-lab assumptions are introduced; the table lists the only EA touched by this change. `EA-016` (MDS API) is reused unchanged.

| ID | Assumption touched | Verification |
| --- | --- | --- |
| EA-031 | Extended (docs-verified): bounded incremental stream capture exists only on the AsyncSSH `create_process()` path, while `run()` returns a completed process result only after full output materialization | AsyncSSH `run()`/`create_process()` API docs registered as evidence URLs in `openspec/external-assumptions.yaml` |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | All five execution paths fail closed: post-dispatch ad-hoc never re-executes; `unknown` phase blocks fallback; empty `tasks: []` fails; malformed wrapped stdout fails; run-only over-cap connections fail pre-dispatch instead of buffering. |
| Trust / Secret / Auth Boundary | No new secrets or logging; `dispatch_phase` is an enum string only; error messages keep `redact_sid()`; quota tokens are opaque random strings, never client credentials. |
| Concurrency / Cleanup / Idempotency | Owner-token rollback is O(deque) under the existing lock; per-invocation tokens cannot leak across invocations; transport gate adds no shared state; removed buffering reduces OOM pressure. |
| Real Seam Verification | Regressions run on real seams: orchestrator transport chain with execution counters, decoders with real payload shapes, `AsyncSshGatewayCliAdapter` with fake connections lacking `create_process`, MCP quota manager with two concurrent invocations sharing a `client_id`. |
| ADR Trigger | Required and created: `ADR-019-dispatch-phase-gated-adhoc-fallback-and-bounded-streaming-refusal.md` (trigger 1: `run_gateway_script` contract guarantees/forbids and `INV-SSH-003` are altered and five REQ-GWEXEC requirements are modified; trigger 2: the obvious simpler solutions, stderr message heuristics and post-buffering best-effort caps, are explicitly rejected). |

## Risks & Migration

- Downstreams relying on the buggy double-execution or `tasks: []` false-success now observe failures; this is
  the intended fail-closed drift correction and is called out in the proposal impact section.
- Legacy custom `GatewayCliPort` transports that surface pre-dispatch failures as bare unsuccessful results are
  treated as `unknown` and no longer trigger ad-hoc fallback; they can opt in by setting
  `dispatch_phase="pre_dispatch"` or using an allow-listed `error_code`.
