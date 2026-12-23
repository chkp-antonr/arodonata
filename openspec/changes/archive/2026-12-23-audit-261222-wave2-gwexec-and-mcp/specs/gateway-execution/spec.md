# Spec Delta: Audit 261222 Wave 2 – Gateway Execution Fail-Closed Remediation

## MODIFIED Requirements

### Requirement: Pluggable Transport Chain, Split Concurrency, and One-Time Script Execution

**ID**: REQ-GWEXEC-005\
**Intent**: Maximize SSH throughput without saturating MDS CPRID queues, keep transport ordering extensible for future Gaia API adapters, and support ad-hoc scripts cleanly.\
**Non-goals**: Implementing a built-in HTTP Gaia API adapter in this change.

Gateway execution SHALL support an ordered pluggable transport chain (default `["ssh", "cprid"]`, extensible via `GatewayTransportPort`) with independent SSH (`gateway_ssh_concurrency`) and CPRID (`gateway_cprid_concurrency`) semaphores, zero-arg CPRID `repository`/`inline`/`auto` fallback, and `run_gateway_script()` one-time execution with optional `wrap_vs_context=True`. Ad-hoc (`bundle is None`) fallback advances on verified pre-dispatch failures only (`SCN-GWEXEC-005-4`).

#### Scenario: SCN-GWEXEC-005-1 — Independent SSH and CPRID semaphores avoid MDS API starvation

- **GIVEN** `gateway_ssh_concurrency=10` and `gateway_cprid_concurrency=2` with targets falling back partially from SSH to CPRID
- **WHEN** `collect_gateway_commands()` runs concurrently across all targets
- **THEN** up to 10 SSH flights SHALL run concurrently without blocking on CPRID slots, while concurrent CPRID tasks per MDS stay capped at `2`

#### Scenario: SCN-GWEXEC-005-2 — Pluggable GatewayTransportPort chain falls back cleanly across registered transports

- **GIVEN** a custom `GatewayTransportPort` adapter registered in the transport chain alongside `"ssh"` and `"cprid"`
- **WHEN** the primary transport fails or is unavailable and `fallback=True`
- **THEN** the orchestrator SHALL fall back sequentially along the configured transport order and record `executor` on each target outcome

#### Scenario: SCN-GWEXEC-005-3 — One-time run_gateway_script executes ad-hoc bash with optional VS wrapping

- **GIVEN** an ad-hoc shell script passed to `run_gateway_script(..., wrap_vs_context=True)`
- **WHEN** executed over SSH or `cprid` inline mode
- **THEN** the script SHALL execute wrapped in `CP.sh`/`vsenv.sh` VS context switching without writing any entry to Check Point Script Repository

#### Scenario: SCN-GWEXEC-005-4 — Ad-hoc post-dispatch transport failures block CPRID re-execution while verified pre-dispatch failures still fall back

- **GIVEN** `run_gateway_script(..., fallback=True)` where the SSH transport first returns an unsuccessful `GatewayCliResult` marked `dispatch_phase="post_dispatch"` (nonzero exit, `ssh_timeout`, or `ssh_output_limit_exceeded`), and separately one marked `dispatch_phase="pre_dispatch"` (connect/auth failure) or carrying an allow-listed unconfigured `error_code`
- **WHEN** the transport chain evaluates fallback to `cprid`
- **THEN** post-dispatch or `unknown`-phase failures SHALL terminate the chain with the original failed result and SHALL NOT invoke any CPRID `run-script` call for the ad-hoc script
- **AND** verified pre-dispatch failures SHALL still fall back to the next transport exactly once, and declarative-bundle (`bundle is not None`) fallback SHALL remain unchanged

### Requirement: Optional Pooled Async SSH Gateway CLI Adapter

**ID**: REQ-GWEXEC-007\
**Intent**: Provide fast, zero-MDS-load multiplexed SSH execution out of the box behind `arodonata[ssh]` with strict host-key verification and safe failover resilience.\
**Non-goals**: Supporting interactive `/etc/cli.sh` PTY login shells lacking `/bin/bash`.

`AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) SHALL pool `asyncssh` connections per `(host, port, username)` over `/bin/bash -s` with idle TTL cleanup and deterministic `close()`, enforce `SshHostKeyVerifier` (`known_hosts`/`tofu`/`strict`) failing closed on mismatches, and permit stale mid-stream retry by default only for declarative bundles (`bundle is not None`) and pre-exec `ChannelOpenError`, never re-executing ad-hoc scripts after command dispatch.

#### Scenario: SCN-GWEXEC-007-1 — Connection pool reuses multiplexed SSH connections and disposes cleanly on close

- **GIVEN** `AsyncSshGatewayCliAdapter` executing multiple commands against the same `(host, port, username)`
- **WHEN** commands run sequentially or concurrently and `await adapter.close()` is later called
- **THEN** the adapter SHALL establish a single underlying SSH connection reused across channels until idle TTL expiry
- **AND** `close()` SHALL close all pooled connections deterministically

#### Scenario: SCN-GWEXEC-007-2 — Host-key verification fails closed on mismatch or untrusted strict host

- **GIVEN** a target presenting an altered host key under `tofu`/`known_hosts` or an unknown key under `strict`
- **WHEN** `AsyncSshGatewayCliAdapter` probes or connects to the host
- **THEN** connection SHALL fail closed with `ServerIdentityError` without executing remote commands or proceeding to CPRID fallback

#### Scenario: SCN-GWEXEC-007-3 — Broken pooled connection triggers eviction and single fresh reconnect on SMO failover

- **GIVEN** an active pooled SSH connection to an ElasticXL SMO VIP whose underlying peer fails over on reuse
- **WHEN** `AsyncSshGatewayCliAdapter` executes a declarative bundle (`bundle is not None`) or hits pre-exec `ChannelOpenError` vs. an ad-hoc script (`bundle is None` / `allow_stale_retry=False`) encountering post-dispatch `BrokenPipeError`
- **THEN** declarative bundles and pre-exec `ChannelOpenError` SHALL evict the dead connection and retry once on a fresh connection, whereas ad-hoc scripts SHALL evict without re-executing
- **AND** every unsuccessful `GatewayCliResult` returned by the adapter SHALL carry `dispatch_phase` classification (`pre_dispatch` before the script reached the gateway, `post_dispatch` after command dispatch, `unknown` when unclassified)

### Requirement: Gateway Execution Shell Safety, Fail-Closed Outcomes, Transport Isolation, and SSH Hardening

**ID**: REQ-GWEXEC-008\
**Intent**: Prevent remote shell command injection, fail-open execution telemetry, custom transport TaskGroup aborts, and SSH pool/host-key/trust-store security regressions.\
**Non-goals**: Changing `GatewayCommandBundle` public field defaults or adding interactive SSH shells (`REQ-GWEXEC-001`, `REQ-GWEXEC-007`).

Gateway VS compilation SHALL safely quote all `vs_name` and `vs_scope` values (`_emit_explicit_vs_list_block`, `compile_adhoc_vs_wrapped_script`), fail closed on failed `gexec`/bundle/VS-wrapped ad-hoc outcomes and single-VS slicing, isolate custom `GatewayTransportPort` exceptions per target, serialize SSH pool `close()`/retries while translating `HostKeyNotVerifiable` into `ServerIdentityError`, and enforce POSIX trust-store/lock-file checks.

#### Scenario: SCN-GWEXEC-008-1 — Explicit VS scope and ad-hoc VS wrapper reject and quote unsafe VS names

- **GIVEN** a target Virtual System name or explicit `vs_scope` item containing shell metacharacters (such as `VS_$(id)` or quotes/newlines)
- **WHEN** `compile_adhoc_vs_wrapped_script()`, `run_gateway_script(wrap_vs_context=True)`, or `GatewayCommandBundle` compilation runs
- **THEN** `_emit_explicit_vs_list_block()` SHALL reference shell-quoted `$_target_vs` rather than raw `{clean_name}` interpolation inside double-quoted `echo` commands
- **AND** `compile_adhoc_vs_wrapped_script()` and `run_gateway_script()` SHALL reject unsafe `vs_name` / `vs_scope` tokens with `ValidationError` before emitting or executing bash scripts

#### Scenario: SCN-GWEXEC-008-2 — Failed gexec, empty/malformed bundle output, VS-wrapped ad-hoc failure, and single-VS targets fail closed

- **GIVEN** a bundled or ad-hoc VS-wrapped gateway command where `gexec` exits non-zero, stdout lacks valid SGM/bundle markers, an inner command exits non-zero, or a single VS target (`vsid > 0` or `vs_name` set) receives multi-VS bundle output
- **WHEN** `GatewayExecutionService.collect_gateway_commands()` or `run_gateway_script()` builds `NodeExecutionResult`
- **THEN** `NodeExecutionResult.success` SHALL be `False` with a non-zero `exit_code` and explicit error code (`bundle_output_malformed` on marker-less/empty bundle output, triggering fallback when enabled)
- **AND** single-VS targets on multi-VS bundles SHALL enforce `slice_sgms_for_vs()` regardless of whether other domains were coalesced on that chassis

#### Scenario: SCN-GWEXEC-008-3 — Custom GatewayTransportPort non-identity exceptions isolate per target and fall back cleanly

- **GIVEN** a pluggable `GatewayTransportPort` raising an unexpected exception (other than `ServerIdentityError`) for one gateway while a secondary transport is configured
- **WHEN** `GatewayExecutionService` executes across a multi-gateway fleet
- **THEN** `_execute_over_chain()` SHALL catch non-identity exceptions as failed `GatewayCliResult` entries so secondary transport fallback runs and sibling fleet targets are never aborted by `TaskGroup`
- **AND** `ServerIdentityError` SHALL continue propagating fail-closed immediately without fallback

#### Scenario: SCN-GWEXEC-008-4 — AsyncSshGatewayCliAdapter enforces pool close/retry safety, HostKeyNotVerifiable fail-closed, and POSIX trust-store hygiene

- **GIVEN** `AsyncSshGatewayCliAdapter` operating concurrently with `close()`, stale connection retries, `asyncssh.HostKeyNotVerifiable`, or filesystem `known_hosts` / TOFU lock files
- **WHEN** SSH connections open, verify host keys, retry, or close concurrently
- **THEN** `close()` SHALL synchronize with connect locks via `_closed`, failed retry entries SHALL be evicted from the pool, and `asyncssh.HostKeyNotVerifiable` or key-extraction errors SHALL raise `ServerIdentityError` or `TrustStoreError` fail-closed
- **AND** `known_hosts` and TOFU lock paths SHALL reject symlinks (`O_NOFOLLOW`), unsafe ownership, and group/world-writable permissions (`0o700` dirs / `0o600` lock files)

#### Scenario: SCN-GWEXEC-008-5 — Empty or marker-less VS-wrapped ad-hoc stdout fails closed as bundle_output_malformed without duplicate execution

- **GIVEN** `run_gateway_script(..., wrap_vs_context=True, fallback=True)` whose transport reports `success=True` with empty stdout, or with non-empty stdout that contains no VS/command/error markers and therefore parses to an SGM map without any command, VS result, or error
- **WHEN** the transport chain validates the successful wrapped result
- **THEN** the result SHALL be replaced by `success=False`, `error_code="bundle_output_malformed"`, non-zero `exit_code`, and `dispatch_phase="post_dispatch"`
- **AND** because the wrapper already executed on the gateway, the `REQ-GWEXEC-005` ad-hoc gate SHALL block any next-transport re-execution of the same script

### Requirement: SSH Adapter SSRF Pinning, Signal/Timeout Semantics, Bounded Output, and Trust-Store Hygiene

**ID**: REQ-GWEXEC-011\
**Intent**: Eliminate SSH silent signal-exit success, SSRF/DNS-rebinding exposure, `known_hosts` injection/TOCTOU/symlink/event-loop-blocking hazards, unbounded output OOM, and cancellation leaks.\
**Non-goals**: Changing `SshHostKeyVerifier.verify()` from synchronous to async or adding interactive SSH PTY support (`REQ-GWEXEC-007`).

`AsyncSshGatewayCliAdapter` SHALL map `exit_status=None` to `ssh_signal_terminated`, `TimeoutError` to `ssh_timeout`, enforce optional `PeerAddressPolicy` pinning (`PeerAddressBlockedError` without CPRID fallback), optional `max_output_bytes`, `allow_stale_retry`, and cancellation-safe `close()`. Host/`key_type` checks and `known_hosts` verifiers SHALL reject newline/control injection, refuse symlinks (`TrustStoreError`), use `O_NOFOLLOW` + `fstat`, and serialize per-host TOFU connects.

#### Scenario: SCN-GWEXEC-011-1 — Signal-terminated and timed-out SSH commands fail closed with explicit error codes

- **GIVEN** an SSH process completing with `exit_status=None` (`exit_signal="TERM"`) or exceeding `timeout` (`TimeoutError`)
- **WHEN** `AsyncSshGatewayCliAdapter.execute()` processes the completion or timeout
- **THEN** signal termination SHALL return `success=False`, non-zero `exit_code`, and `error_code="ssh_signal_terminated"`, and timeout SHALL return `success=False`, `error_code="ssh_timeout"`, and non-empty `stderr`/`error_message`

#### Scenario: SCN-GWEXEC-011-2 — PeerAddressPolicy pins resolved SSH IP and fails closed without CPRID fallback

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., peer_address_policy=policy)` targeting a hostname or IP blocked by `policy` or unpinned when `require_pinned_hostnames=True`
- **WHEN** `execute()` or `GatewayExecutionService.collect_gateway_commands(..., fallback=True)` connects
- **THEN** allowed hostnames SHALL connect to the policy-pinned IP literal while verifying host keys against logical `(host, port)`, and blocked peers SHALL raise `PeerAddressBlockedError` before TCP connect without falling back to CPRID

#### Scenario: SCN-GWEXEC-011-3 — Host/key-type injection guard, symlink/TOCTOU refusal, and loop-scoped per-host TOFU serialization

- **GIVEN** a host or `key_type` containing whitespace/newlines/control/NUL bytes, a symlinked `known_hosts` under `StrictSshHostKeyVerifier`, an unwritable lock file, or concurrent in-process TOFU connections across same and distinct hosts
- **WHEN** `RawSshTarget`, `host_key_verifiers`, or `AsyncSshGatewayCliAdapter._open_connection()` validate or persist keys
- **THEN** unsafe host/`key_type` tokens SHALL raise `ValidationError`/`TrustStoreError`, `StrictSshHostKeyVerifier` symlink/FIFO targets and lock-file `OSError` SHALL raise `TrustStoreError`, reads/appends SHALL use `O_RDONLY | O_NOFOLLOW` + `os.fstat(fd)`, and concurrent unknown-host TOFU connects SHALL serialize per `(known_hosts_path, host, port)` on loop-scoped locks while distinct hosts overlap concurrently

#### Scenario: SCN-GWEXEC-011-4 — Bounded SSH output cap and cancellation-safe pool close

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., max_output_bytes=N)` receiving output exceeding `N` bytes or `adapter.close()` cancelled mid-cleanup across pooled connections
- **WHEN** `execute()` or `close()` runs
- **THEN** oversized output SHALL be bounded fail-closed without unbounded memory growth, and `close()` SHALL finish closing every pooled connection before re-raising `CancelledError`

#### Scenario: SCN-GWEXEC-011-5 — Run-only SSH connections under max_output_bytes fail closed pre-dispatch without buffering or dispatching

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., max_output_bytes=N)` whose pooled connection exposes only `run()` and lacks `create_process`
- **WHEN** `execute()` selects the execution path
- **THEN** the adapter SHALL return `success=False`, `error_code="ssh_bounded_streaming_unsupported"`, and `dispatch_phase="pre_dispatch"` without invoking `conn.run` and without materializing any remote output in memory
- **AND** the same connection without `max_output_bytes` SHALL keep the existing unrestricted `run()` behavior, and connections with `create_process` SHALL keep bounded streaming with `ssh_output_limit_exceeded`

### Requirement: Lifecycle, Coalescer Slot Reclamation, Unified Semaphores, and Fail-Closed CPRID/Bootstrap

**ID**: REQ-GWEXEC-012\
**Intent**: Ensure closed orchestrators, cancelled coalescer flights, callable transports, shared concurrency pools, CPRID/script task decoders, and offline bootstrap generation fail closed without leaks or race bypasses.\
**Non-goals**: Altering `GatewayTransportPort` or `GatewayCliPort` method signatures (`REQ-GWEXEC-005`).

`GatewayExecutionService` SHALL reject post-`close()` calls fail-closed, close transports before raising `CancelledError`, bound callables by `timeout`, and enforce shared SSH/CPRID semaphores. Multi-VS coalescing SHALL reclaim cancelled/failed slots without unretrieved-future warnings. CPRID/script decoding SHALL fail closed on empty `tasks`, missing `status`, or failed outer `task_status`, and `build_mgmt_cli_bootstrap_script()` SHALL raise `ValidationError` on errored statuses.

#### Scenario: SCN-GWEXEC-012-1 — Closed GatewayExecutionService, cancellation-safe close, callable timeout, and unified semaphores

- **GIVEN** a `GatewayExecutionService` after `await svc.close()`, a cancellation during `close()`, a `GatewayCliCallable` hanging past `timeout`, or concurrent calls passing differing `ssh_concurrency`/`cprid_concurrency` values
- **WHEN** methods execute or `close()` is invoked
- **THEN** post-`close()` executions SHALL fail closed, `close()` SHALL finish closing all transports before propagating `CancelledError`, `CliPortGatewayTransport` SHALL enforce `timeout` on callables, and per-call concurrency overrides SHALL never exceed the service's shared SSH or per-management CPRID semaphore ceiling

#### Scenario: SCN-GWEXEC-012-2 — VsxNodeCoalescer handles cancelled futures and reclaims failed SSH/CPRID slots cleanly

- **GIVEN** a `VsxNodeCoalescer` flight where the leader is cancelled or fails with 0 or N followers
- **WHEN** another caller subsequently targets the same SSH or domain CPRID key
- **THEN** checking existing futures SHALL NOT raise `CancelledError` on `.exception()`, failed/cancelled slots SHALL be reclaimed cleanly across both `run_ssh_flight` and `run_domain_cprid_flight`, and no `"Future exception was never retrieved"` warning SHALL be emitted

#### Scenario: SCN-GWEXEC-012-3 — CPRID and ScriptRepositoryService task decoders fail closed on empty or contradictory statuses

- **GIVEN** a `run-script` response with `{"tasks": []}` (including `{"tasks": [], "responseMessage": "b2s="}` and `{"tasks": [], "output": "ok"}` shapes), a present `tasks` value that is not a list, a task entry lacking `"status"`, or an outer `task["status"] == "failed"` paired with `detail["statusCode"] == "succeeded"`
- **WHEN** `decode_cprid_task_output()` or `_decode_run_script_tasks()` decodes the response
- **THEN** a present `tasks` value that is not a list, or a list containing no valid task dicts, SHALL fail closed with `cprid_empty_payload` before any top-level `responseMessage`/`response-message`/`output` is considered
- **AND** decoding SHALL return `success=False` (`cprid_empty_payload` / `task_failed`) and never allow an inner `"succeeded"` detail to override a failed outer `task_status`
- **AND** payloads where the `"tasks"` key is entirely absent SHALL keep their legacy top-level decoding behavior

#### Scenario: SCN-GWEXEC-012-4 — Offline mgmt_cli bootstrap fails closed on errored RepositoryScriptStatus

- **GIVEN** a `RepositoryScriptStatus` sequence containing `exists=False` with `error_code="repository_script_permission_denied"` or `"repository_script_unsupported"`
- **WHEN** `build_mgmt_cli_bootstrap_script()` evaluates the statuses
- **THEN** it SHALL raise `ValidationError` instead of skipping the errored domain or emitting `"# All target domains already match."`
