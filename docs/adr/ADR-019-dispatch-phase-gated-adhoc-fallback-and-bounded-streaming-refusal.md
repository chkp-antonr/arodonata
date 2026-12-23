# ADR-019: Dispatch-Phase-Gated Ad-Hoc Transport Fallback and Pre-Dispatch Bounded-Streaming Refusal

**Status:** Accepted · **Date:** 2026-12-23 · **Related:** REQ-GWEXEC-005, REQ-GWEXEC-007, REQ-GWEXEC-008, REQ-GWEXEC-011, REQ-GWEXEC-012, EA-016, EA-031, ADR-010

## Context

Deep audit `2612221203` (Wave 2 findings `DA-005`, `DA-011`, `DA-013`) confirmed that the transport-chain and SSH-adapter
boundaries drawn in ADR-010 were only half-enforced for ad-hoc scripts. ADR-010 scoped the *adapter-level* stale retry
(`allow_stale_retry`, pre-exec `ChannelOpenError`), but the *outer* chain in `execute_over_chain()` still fell back from
SSH to CPRID on every unsuccessful result, so `run_gateway_script()` re-executed a mutating ad-hoc script inline via
CPRID after a post-dispatch SSH failure (nonzero exit, timeout, `ssh_output_limit_exceeded`, signal termination, or
mid-execution disconnect). The same chain skipped output validation for `wrap_vs_context=True` ad-hoc results whenever
parsing yielded no SGM map, so empty or marker-less stdout stayed `success=True` in violation of `SCN-GWEXEC-008-2`.
Separately, the `max_output_bytes` guarantee (`INV-SSH-003`, "bounded fail-closed without unbounded memory growth")
silently degraded on run-only connections lacking `create_process`: `conn.run()` materialized the entire remote output
before the byte check ever ran.

## Decision

- **Dispatch-phase classification as a first-class result field:** `GatewayCliResult` gains an additive optional
  `dispatch_phase: "pre_dispatch" | "post_dispatch" | "unknown"` (default `unknown`). Only the transport adapter knows
  whether bytes reached the gateway, so `AsyncSshGatewayCliAdapter` stamps every failure site (`missing_ssh_host`,
  connect/acquire errors, and pre-exec `ChannelOpenError` as `pre_dispatch`; process results, output-cap, timeouts
  after dispatch, and signal termination as `post_dispatch`).
- **Ad-hoc fallback gated on verified pre-dispatch failures:** when `bundle is None`, the chain advances to the next
  transport only if the failure is verified pre-dispatch (explicit `pre_dispatch` phase, or a legacy `error_code` in
  a minimal unconfigured/unsupported allow-list: `missing_ssh_host`, `non_sic_requires_ssh`,
  `ssh_bounded_streaming_unsupported`). `post_dispatch` and `unknown` fail closed without re-execution. Declarative
  read-only bundle fallback (`bundle is not None`) is deliberately unchanged: re-running an idempotent read-only
  bundle is the documented purpose of the chain (`SCN-GWEXEC-005-2`).
- **VS-wrapped ad-hoc stdout validated inside the chain:** a successful `wrap_vs_context=True` transport result whose
  stdout is empty or parses without any command/VS/error marker is rewritten in-chain to
  `success=False, error_code="bundle_output_malformed", dispatch_phase="post_dispatch"`, which the fallback gate then
  blocks from duplicate re-execution.
- **Run-only connections refuse bounded work pre-dispatch:** with `max_output_bytes` configured and no callable
  `create_process` on the pooled connection, the adapter returns `ssh_bounded_streaming_unsupported`
  (`pre_dispatch`) without invoking `conn.run`, instead of buffering first; the pre-dispatch phase keeps CPRID
  fallback available for ad-hoc scripts on such connections.

## Rejected Alternatives

- **`stderr` message heuristics for dispatch-phase classification:** string matching is fragile across locales,
  shells, and secret-redaction, and would misclassify exactly the disconnect/timeout cases this ADR exists to gate;
  the explicit enum keeps classification at the only site that observes dispatch state.
- **Streaming `conn.run()` output through a bounded wrapper:** `asyncssh.SSHClientConnection.run()` returns a
  completed process result and exposes no incremental read seam; wrapping would mean reimplementing `create_process`
  streaming while pretending to honor a limit the connection cannot guarantee. Refusing pre-dispatch is the only way
  to keep `INV-SSH-003` unconditional.
- **Trusting the adapter-level stale-retry guard as the ad-hoc protection:** the guard (`allow_stale_retry=False`)
  correctly prevents adapter-internal re-execution but is invisible to the outer chain, which re-dispatches the same
  script through a different transport – proving that fallback gating must live in `execute_over_chain()` itself.
- **Keeping post-buffering cap checks as a "best-effort" path for run-only connections:** a cap enforced after full
  materialization defeats the OOM-protection purpose of `max_output_bytes` and silently diverges per connection type.

## Consequences

- `SCN-GWEXEC-005-4` (execution-count regressions for post-dispatch nonzero exit, timeout, output-cap, and signal
  failures versus pre-dispatch fallback), `SCN-GWEXEC-008-5` (empty/marker-less wrapped stdout), and
  `SCN-GWEXEC-011-5` (run-only refusal with `conn.run` never invoked) become the deterministic barriers for this
  class of regression.
- Downstreams that relied on the pre-fix double-execution recovery or marker-less wrapped success now observe
  fail-closed errors (`SCN-GWEXEC-008-2` alignment); custom transports with bare unsuccessful results are treated as
  `unknown` and can opt into pre-dispatch fallback by stamping `dispatch_phase="pre_dispatch"`.
- `EA-031` is extended to register the AsyncSSH `run()` vs `create_process()` API surface underpinning the
  bounded-streaming capability check.
