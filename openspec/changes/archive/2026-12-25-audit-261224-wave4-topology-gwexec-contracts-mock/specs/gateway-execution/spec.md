# Gateway Execution Delta Specification

## MODIFIED Requirements

### Requirement: Optional Pooled Async SSH Gateway CLI Adapter

**ID**: REQ-GWEXEC-007\
**Intent**: Provide fast, zero-MDS-load multiplexed SSH execution out of the box behind `arodonata[ssh]` with strict host-key verification and safe failover resilience.\
**Non-goals**: Supporting interactive `/etc/cli.sh` PTY login shells lacking `/bin/bash`.

`AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) SHALL pool `asyncssh` connections per `(host, port, username)` over `/bin/bash -s` with idle TTL cleanup and deterministic `close()`, enforce `SshHostKeyVerifier` (`known_hosts`/`tofu`/`strict`), and allow stale retry only for bundles or pre-exec `ChannelOpenError`, preserving accurate `dispatch_phase` and `connect_timeout` on retries.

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
- **WHEN** `AsyncSshGatewayCliAdapter` executes a declarative bundle (`bundle is not None`) or hits pre-exec `ChannelOpenError` vs. an ad-hoc script (`bundle is None` / `allow_stale_retry=False`) encountering post-dispatch `BrokenPipeError`, including when the stale retry fails during reconnect (`fresh_entry is None`) or hits `ChannelOpenError` after a post-dispatch first failure
- **THEN** declarative bundles and pre-exec `ChannelOpenError` SHALL evict the dead connection and retry once on a fresh connection, whereas ad-hoc scripts SHALL evict without re-executing
- **AND** every unsuccessful `GatewayCliResult` returned by the adapter SHALL carry accurate `dispatch_phase` classification (`pre_dispatch` when reconnect fails after a pre-exec `ChannelOpenError` with `self._connect_timeout`, `post_dispatch` whenever the initial attempt already passed dispatch even if the retry hits `ChannelOpenError`, `unknown` when unclassified)

### Requirement: Gateway Execution Shell Safety, Fail-Closed Outcomes, Transport Isolation, and SSH Hardening

**ID**: REQ-GWEXEC-008\
**Intent**: Prevent remote shell command injection, fail-open execution telemetry, custom transport TaskGroup aborts, clobbered non-SIC post-dispatch SSH errors, and SSH pool/host-key/trust-store security regressions.\
**Non-goals**: Changing `GatewayCommandBundle` public field defaults or adding interactive SSH shells (`REQ-GWEXEC-001`, `REQ-GWEXEC-007`).

Gateway VS compilation SHALL quote all `vs_name`/`vs_scope` values, fail closed on `gexec`/bundle/VS-wrapped ad-hoc errors and single-VS slicing, preserve post-dispatch SSH errors on non-SIC targets, isolate custom transport exceptions while propagating unwrapped `ServerIdentityError` across `TaskGroup`, serialize SSH `close()`/retries, and enforce POSIX trust-store checks.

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

- **GIVEN** a pluggable `GatewayTransportPort` raising an unexpected exception (other than `ServerIdentityError`) for one gateway while a secondary transport is configured, OR sibling tasks in a `TaskGroup` simultaneously raising `ServerIdentityError` and a non-identity `Exception`
- **WHEN** `GatewayExecutionService` executes across a multi-gateway fleet
- **THEN** `_execute_over_chain()` SHALL catch non-identity exceptions as failed `GatewayCliResult` entries so secondary transport fallback runs and sibling fleet targets are never aborted by `TaskGroup`
- **AND** `ServerIdentityError` SHALL continue propagating unwrapped and fail-closed immediately without fallback and without being overwritten by any sibling exception

#### Scenario: SCN-GWEXEC-008-4 — AsyncSshGatewayCliAdapter enforces pool close/retry safety, HostKeyNotVerifiable fail-closed, and POSIX trust-store hygiene

- **GIVEN** `AsyncSshGatewayCliAdapter` operating concurrently with `close()`, stale connection retries, `asyncssh.HostKeyNotVerifiable`, or filesystem `known_hosts` / TOFU lock files
- **WHEN** SSH connections open, verify host keys, retry, or close concurrently
- **THEN** `close()` SHALL synchronize with connect locks via `_closed`, failed retry entries SHALL be evicted from the pool, and `asyncssh.HostKeyNotVerifiable` or key-extraction errors SHALL raise `ServerIdentityError` or `TrustStoreError` fail-closed
- **AND** `known_hosts` and TOFU lock paths SHALL reject symlinks (`O_NOFOLLOW`), unsafe ownership, and group/world-writable permissions (`0o700` dirs / `0o600` lock files)

#### Scenario: SCN-GWEXEC-008-5 — Empty or marker-less VS-wrapped ad-hoc stdout fails closed as bundle_output_malformed without duplicate execution

- **GIVEN** `run_gateway_script(..., wrap_vs_context=True, fallback=True)` (including on non-SIC targets with default `["ssh", "cprid"]` transport order) whose transport reports `success=True` with empty stdout, or with non-empty stdout that contains no VS/command/error markers and therefore parses to an SGM map without any command, VS result, or error
- **WHEN** the transport chain validates the successful wrapped result
- **THEN** the result SHALL be replaced by `success=False`, `error_code="bundle_output_malformed"`, non-zero `exit_code`, and `dispatch_phase="post_dispatch"` (never overwritten by `non_sic_requires_ssh` on non-SIC targets)
- **AND** because the wrapper already executed on the gateway, the `REQ-GWEXEC-005` ad-hoc gate SHALL block any next-transport re-execution of the same script

### Requirement: SSH Adapter SSRF Pinning, Signal/Timeout Semantics, Bounded Output, and Trust-Store Hygiene

**ID**: REQ-GWEXEC-011\
**Intent**: Eliminate SSH silent signal-exit success, SSRF/DNS-rebinding exposure, `known_hosts` injection/TOCTOU/symlink/event-loop-blocking hazards, unbounded output OOM, and cancellation leaks.\
**Non-goals**: Changing `SshHostKeyVerifier.verify()` from synchronous to async or adding interactive SSH PTY support (`REQ-GWEXEC-007`).

`AsyncSshGatewayCliAdapter` SHALL map `exit_status=None` to `ssh_signal_terminated`, `TimeoutError` to `ssh_timeout`, enforce `PeerAddressPolicy` pinning, `max_output_bytes`, `allow_stale_retry`, and cancel-safe `close()`. Post-dispatch SSH and `fallback=False` failures on non-SIC targets SHALL preserve `error_code`/`dispatch_phase`. Trust stores SHALL reject injection/symlinks and serialize TOFU.

#### Scenario: SCN-GWEXEC-011-1 — Signal-terminated and timed-out SSH commands fail closed with explicit error codes

- **GIVEN** an SSH process completing with `exit_status=None` (`exit_signal="TERM"`) or exceeding `timeout` (`TimeoutError`)
- **WHEN** `AsyncSshGatewayCliAdapter.execute()` processes the completion or timeout
- **THEN** signal termination SHALL return `success=False`, non-zero `exit_code`, and `error_code="ssh_signal_terminated"`, and timeout SHALL return `success=False`, `error_code="ssh_timeout"`, and non-empty `stderr`/`error_message`

#### Scenario: SCN-GWEXEC-011-2 — PeerAddressPolicy pins resolved SSH IP and fails closed without CPRID fallback

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., peer_address_policy=policy)` targeting a hostname or IP blocked by `policy` or unpinned when `require_pinned_hostnames=True`, including when a sibling task in the same `TaskGroup` raises a non-identity `Exception`
- **WHEN** `execute()` or `GatewayExecutionService.collect_gateway_commands(..., fallback=True)` or `run_gateway_script(..., fallback=True)` connects
- **THEN** allowed hostnames SHALL connect to the policy-pinned IP literal while verifying host keys against logical `(host, port)`, and blocked peers SHALL raise unwrapped `PeerAddressBlockedError` before TCP connect without falling back to CPRID and without being overwritten by sibling exceptions

#### Scenario: SCN-GWEXEC-011-3 — Host/key-type injection guard, symlink/TOCTOU refusal, and loop-scoped per-host TOFU serialization

- **GIVEN** a host or `key_type` containing whitespace/newlines/control/NUL bytes, a symlinked `known_hosts` under `StrictSshHostKeyVerifier`, an unwritable lock file, or concurrent in-process TOFU connections across same and distinct hosts
- **WHEN** `RawSshTarget`, `host_key_verifiers`, or `AsyncSshGatewayCliAdapter._open_connection()` validate or persist keys
- **THEN** unsafe host/`key_type` tokens SHALL raise `ValidationError`/`TrustStoreError`, `StrictSshHostKeyVerifier` symlink/FIFO targets and lock-file `OSError` SHALL raise `TrustStoreError`, reads/appends SHALL use `O_RDONLY | O_NOFOLLOW` + `os.fstat(fd)`, and concurrent unknown-host TOFU connects SHALL serialize per `(known_hosts_path, host, port)` on loop-scoped locks while distinct hosts overlap concurrently

#### Scenario: SCN-GWEXEC-011-4 — Bounded SSH output cap and cancellation-safe pool close

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., max_output_bytes=N)` receiving output exceeding `N` bytes, a non-SIC target encountering post-dispatch SSH errors (`ssh_timeout`, `ssh_output_limit_exceeded`, `ssh_signal_terminated`) or `fallback=False` failures, or `adapter.close()` cancelled mid-cleanup across pooled connections
- **WHEN** `execute()`, `execute_over_chain()`, or `close()` runs
- **THEN** oversized output SHALL be bounded fail-closed without unbounded memory growth, post-dispatch SSH errors and `fallback=False` failures on non-SIC targets SHALL preserve their original `error_code` and `dispatch_phase` (synthesizing `non_sic_requires_ssh` only when CPRID was actually skipped on a non-SIC target with no prior dispatch), and `close()` SHALL finish closing every pooled connection before re-raising `CancelledError`

#### Scenario: SCN-GWEXEC-011-5 — Run-only SSH connections under max_output_bytes fail closed pre-dispatch without buffering or dispatching

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., max_output_bytes=N)` whose pooled connection exposes only `run()` and lacks `create_process`
- **WHEN** `execute()` selects the execution path
- **THEN** the adapter SHALL return `success=False`, `error_code="ssh_bounded_streaming_unsupported"`, and `dispatch_phase="pre_dispatch"` without invoking `conn.run` and without materializing any remote output in memory
- **AND** the same connection without `max_output_bytes` SHALL keep the existing unrestricted `run()` behavior, and connections with `create_process` SHALL keep bounded streaming with `ssh_output_limit_exceeded`

### Requirement: Lifecycle, Coalescer Slot Reclamation, Unified Semaphores, and Fail-Closed CPRID/Bootstrap

**ID**: REQ-GWEXEC-012\
**Intent**: Ensure closed orchestrators, cancelled coalescer flights, callable transports, shared concurrency pools, CPRID/script task decoders, and offline bootstrap generation fail closed without leaks or race bypasses.\
**Non-goals**: Altering `GatewayTransportPort` or `GatewayCliPort` method signatures (`REQ-GWEXEC-005`).

`GatewayExecutionService` SHALL reject post-`close()` calls, close transports before raising `CancelledError`, bound callables by `timeout`, and enforce shared SSH/CPRID ceilings. Coalescing SHALL reclaim cancelled/failed slots cleanly. CPRID/script decoding SHALL fail closed on empty `tasks`, non-dict `task-details`, or failed outer `task_status`; bootstrap SHALL reject errored statuses.

#### Scenario: SCN-GWEXEC-012-1 — Closed GatewayExecutionService, cancellation-safe close, callable timeout, and unified semaphores

- **GIVEN** a `GatewayExecutionService` after `await svc.close()`, a cancellation during `close()`, a `GatewayCliCallable` hanging past `timeout`, or concurrent calls passing differing `ssh_concurrency`/`cprid_concurrency` values
- **WHEN** methods execute or `close()` is invoked
- **THEN** post-`close()` executions SHALL fail closed, `close()` SHALL finish closing all transports before propagating `CancelledError`, `CliPortGatewayTransport` SHALL enforce `timeout` on callables, and per-call concurrency overrides SHALL never exceed the service's shared SSH or per-management CPRID semaphore ceiling

#### Scenario: SCN-GWEXEC-012-2 — VsxNodeCoalescer handles cancelled futures and reclaims failed SSH/CPRID slots cleanly

- **GIVEN** a `VsxNodeCoalescer` flight where the leader is cancelled or fails with 0 or N followers
- **WHEN** another caller subsequently targets the same SSH or domain CPRID key
- **THEN** checking existing futures SHALL NOT raise `CancelledError` on `.exception()`, failed/cancelled slots SHALL be reclaimed cleanly across both `run_ssh_flight` and `run_domain_cprid_flight`, and no `"Future exception was never retrieved"` warning SHALL be emitted

#### Scenario: SCN-GWEXEC-012-3 — CPRID and ScriptRepositoryService task decoders fail closed on empty or contradictory statuses

- **GIVEN** a `run-script` response with `{"tasks": []}` (including `{"tasks": [], "responseMessage": "b2s="}` and `{"tasks": [], "output": "ok"}` shapes), a present `tasks` value that is not a list, a failed task whose `task-details` contains only non-dict items (such as `{"tasks": [{"status": "failed", "task-details": [None]}], "output": "ok"}` or alongside a succeeded sibling task), a task entry lacking `"status"`, or an outer `task["status"] == "failed"` paired with `detail["statusCode"] == "succeeded"`
- **WHEN** `decode_cprid_task_output()` or `_decode_run_script_tasks()` decodes the response
- **THEN** a present `tasks` key SHALL NEVER trigger legacy top-level `responseMessage`/`response-message`/`output` synthesis, and a task whose `task-details` contains no `dict` entries SHALL fall through to a task-level `ScriptTargetExecutionResult` preserving outer `task_status`
- **AND** decoding SHALL return `success=False` (`cprid_empty_payload` / `task_failed`) and never allow an inner `"succeeded"` detail or sibling succeeded task to override a failed outer `task_status`
- **AND** payloads where the `"tasks"` key is entirely absent SHALL keep their legacy top-level decoding behavior

#### Scenario: SCN-GWEXEC-012-4 — Offline mgmt_cli bootstrap fails closed on errored RepositoryScriptStatus

- **GIVEN** a `RepositoryScriptStatus` sequence containing `exists=False` with `error_code="repository_script_permission_denied"` or `"repository_script_unsupported"`
- **WHEN** `build_mgmt_cli_bootstrap_script()` evaluates the statuses
- **THEN** it SHALL raise `ValidationError` instead of skipping the errored domain or emitting `"# All target domains already match."`
