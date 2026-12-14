# Spec Delta: gateway-execution

## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: Deterministic Bundle Framing, Sentinel Separation, and N-Squared Fan-Out Guard

**ID**: REQ-GWEXEC-010\
**Intent**: Ensure non-`gexec` `all_sgms` fallbacks, non-newline outputs, duplicate/unresolvable VS markers, `gexec` partial failures, ad-hoc outputs, and nested global wrappers behave deterministically and fail closed.\
**Non-goals**: Introducing randomized runtime nonces that break deterministic compilation (`REQ-GWEXEC-001`) or altering `arodonata-collect-routes-v1` markers (`REQ-TOPO-030`).

`compile_gateway_command_bundle()` SHALL run non-`gexec` fallback `bash` without `</dev/null`, emit `\n` before static end markers, use `vsid=-1` (`unresolved:<name>`) for unresolvable VSs, order sections `global` then `local` then `all_sgms`, and reject static global wrappers inside `all_sgms`/`gexec` with `ValidationError`. `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` SHALL keep errors, bypass `global`-only slicing, and skip unwrapped parsing.

#### Scenario: SCN-GWEXEC-010-1 — Non-gexec fallback executes piped bash and preserves non-newline command output

- **GIVEN** a bundle with `sgm_scope="all_sgms"` and a command lacking a trailing newline (`printf "ok"`) executed in an environment without `gexec`
- **WHEN** the compiled script executes its `else`-branch directly under `bash` and stdout is passed to `parse_bundle_stdout()`
- **THEN** the piped Base64 inner script SHALL execute in full without `</dev/null` truncation and emit `===ARODONATA_CMD_END ... rc=0===` on its own line
- **AND** `parse_bundle_stdout()` SHALL return `success=True`, `exit_code=0`, and `stdout="ok"` while preserving byte-identical compilation across repeated calls

#### Scenario: SCN-GWEXEC-010-2 — Unresolvable VS sentinel, duplicate VS error preservation, and partial-SGM gexec failures

- **GIVEN** an unresolvable VS name in explicit `vs_scope`, duplicate `vs_key` slices where the first failed, or `gexec` emitting partial `[1_01]` lines followed by `===ARODONATA_GEXEC_ERROR rc=7===`
- **WHEN** `compile_gateway_command_bundle()` and `parse_bundle_stdout()` process the script and stdout
- **THEN** unresolvable VS names SHALL emit `vsid=-1` (`unresolved:<name>`) without colliding with `VS0`, duplicate VS merges SHALL retain prior `error`, `raw_stdout`, and `success=False`, and `gexec_errors` SHALL fail closed even when `gexec_saw_sgm=True`

#### Scenario: SCN-GWEXEC-010-3 — Strict gexec line regex, fail-closed VS slicing, global-only bypass, and ad-hoc parsing

- **GIVEN** `[FW1]`/`[CPUpdates]`/`[ERROR]` lines in stdout, a multi-SGM bundle where one SGM failed or lacks the requested VS, a `global`-only bundle on a VS target, or `run_gateway_script()` with `wrap_vs_context=False` vs. `True`
- **WHEN** `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` execute
- **THEN** `_GEXEC_LINE_RE` SHALL NOT misclassify `[FW1]`/`[CPUpdates]`/`[ERROR]` as SGM IDs, `slice_sgms_for_vs()` SHALL fail closed (`overall_ok=False`) on failed or missing SGMs while `global`-only bundles bypass VS slicing, `wrap_vs_context=False` SHALL skip `parse_bundle_stdout()`, and `wrap_vs_context=True` SHALL collect `VsExecutionResult.error`

#### Scenario: SCN-GWEXEC-010-4 — Deterministic global-local-all_sgms ordering and static N-squared misuse guard

- **GIVEN** a bundle combining `global`, `local`, and `all_sgms` commands, plus a command invoking `g_cppcap`, `g_fw`, `g_tcpdump`, `g_all`, `gexec`, or `gclish` directly at command position or inside `bash -c`/`sh -c`/`eval`/`$(...)`/backticks/`xargs` within `sgm_scope="all_sgms"` or `shell="gexec"` vs. harmless text arguments (`echo g_all`, `command -v gexec`)
- **WHEN** `GatewayCommand` / `compile_gateway_command_bundle()` validates and compiles the bundle
- **THEN** valid mixed bundles SHALL emit sections strictly in `global` then `local` then `all_sgms` order, statically detected global wrappers inside `all_sgms`/`gexec` SHALL raise `ValidationError`, and non-command mentions (`echo`, `grep`, `command -v`, file paths) SHALL remain accepted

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

- **GIVEN** a `run-script` response with `{"tasks": []}`, a task entry lacking `"status"`, or an outer `task["status"] == "failed"` paired with `detail["statusCode"] == "succeeded"`
- **WHEN** `decode_cprid_task_output()` or `_decode_run_script_tasks()` decodes the response
- **THEN** decoding SHALL return `success=False` (`cprid_empty_payload` / `task_failed`) and never allow an inner `"succeeded"` detail to override a failed outer `task_status`

#### Scenario: SCN-GWEXEC-012-4 — Offline mgmt_cli bootstrap fails closed on errored RepositoryScriptStatus

- **GIVEN** a `RepositoryScriptStatus` sequence containing `exists=False` with `error_code="repository_script_permission_denied"` or `"repository_script_unsupported"`
- **WHEN** `build_mgmt_cli_bootstrap_script()` evaluates the statuses
- **THEN** it SHALL raise `ValidationError` instead of skipping the errored domain or emitting `"# All target domains already match."`

### Requirement: Strict Numeric/String Input Validation and Unconditional Secret/SID Hygiene

**ID**: REQ-GWEXEC-013\
**Intent**: Block `bool`-to-`int` coercion, `NaN`/`inf`, non-positive limits, NUL bytes, port-blind target deduplication, and silent SID/SSH credential leaks even when `known_sids` is empty.\
**Non-goals**: Rejecting outer whitespace in `SCN-GWEXEC-009-3` or altering `AsyncSshGatewayCliAdapter._password` / `_passphrase` test attributes.

Numeric, boolean, and string inputs across gateway execution, `ScriptRepositoryService`, and `AsyncSshGatewayCliAdapter` SHALL reject `bool`, `NaN`/`inf`, non-positive bounds/ports, and NUL bytes with `ValidationError` (preserving `SCN-GWEXEC-009-3`), keep `ssh_port` in `RawSshTarget` dedupe, apply regex `redact_sid()` even when `known_sids` is empty, collect SSH secrets, scrub `vs_name`/`sgm_id`/`args`/exceptions, and mask secrets in `AsyncSshGatewayCliAdapter` `repr`/`str`.

#### Scenario: SCN-GWEXEC-013-1 — Bool coercion, invalid bounds, NUL bytes, and port-distinct RawSshTarget deduplication

- **GIVEN** `bool` (`True`/`False`), `<= 0`, `NaN`/`inf`, or NUL byte inputs to `RawSshTarget`, `GatewayCommand`, `GatewayCommandBundle`, `validate_vs_token`, `compile_adhoc_vs_wrapped_script`, `compile_gateway_command_bundle`, `GatewayExecutionService`, `ScriptRepositoryService`, `AsyncSshGatewayCliAdapter`, or two `RawSshTarget` entries sharing a host with different ports
- **WHEN** validation or target resolution executes
- **THEN** invalid inputs SHALL raise `ValidationError` while `SCN-GWEXEC-009-3` trimmed strings remain valid, and distinct `(host, port)` `RawSshTarget` entries SHALL NOT collapse into one target

#### Scenario: SCN-GWEXEC-013-2 — Unconditional regex SID redaction, adapter secret collection, and safe repr/str

- **GIVEN** regex-patterned SIDs when `known_sids` is `None`/empty, SSH secrets on an `AsyncSshGatewayCliAdapter` instance, sensitive tokens in `vs_name`/`sgm_id`/`RepositoryScriptExecutionOutcome.args`/`TaskGroup` errors, or `repr(adapter)` / `str(adapter)`
- **WHEN** scrubbers, orchestrator error propagation, or `test_secret_canary.py` run
- **THEN** regex `redact_sid()` SHALL redact patterned SIDs unconditionally, `_collect_known_secrets()` SHALL include adapter secrets, `vs_name`/`sgm_id`/`args`/`TaskGroup` exceptions SHALL be scrubbed, and `AsyncSshGatewayCliAdapter` SHALL pass `test_secret_canary.py` leak checks

### Requirement: Modular Decomposition Under 700 LOC and v2 Class Contracts with Property Oracles

**ID**: REQ-GWEXEC-014\
**Intent**: Keep all `gateway_exec`, `scripts`, and `adapters/ssh` modules maintainable under 700 LOC without breaking `MMP_v2`/`FPCR_v2` imports, and enforce architectural boundaries and invariants via v2 contracts and Hypothesis oracles.\
**Non-goals**: Breaking top-level `arodonata` exports or PyInstaller paths `arodonata.adapters.ssh` and `arodonata.core.services.gateway_exec`.

The gateway-execution, script-repository, and SSH adapter packages SHALL remain modular at `<= 700` LOC per file while preserving all public `arodonata` exports, `arodonata.adapters.ssh` and `arodonata.core.services.gateway_exec` package paths, `@traced` span metadata, and logger names. `GatewayExecutionService`, `ScriptRepositoryService`, and `AsyncSshGatewayCliAdapter` SHALL enforce v2 class contracts backed by `ADR-010`, external assumptions, and Hypothesis property invariants.

#### Scenario: SCN-GWEXEC-014-1 — Module decomposition stays <= 700 LOC with full MMP_v2 and FPCR_v2 import compatibility

- **GIVEN** decomposed modules under `arodonata.core.services.gateway_exec`, `arodonata.core.services.scripts`, and `arodonata.adapters.ssh`
- **WHEN** `test_wave5_domain_engines.py` checks LOC ceilings and downstream imports (`arodonata.*`, `arodonata.adapters.ssh.*`, `arodonata.core.services.gateway_exec.*`)
- **THEN** every module SHALL be `<= 700` LOC and all public/test re-exports, `@traced` metadata, and logger names SHALL remain identical

#### Scenario: SCN-GWEXEC-014-2 — v2 class contracts and Hypothesis property oracles validate boundaries and invariants

- **GIVEN** `GatewayExecutionService.yaml`, `ScriptRepositoryService.yaml`, `AsyncSshGatewayCliAdapter.yaml`, `docs/adr/ADR-010-gateway-exec-hardening-and-ssh-contracts.md`, and property suites in `tests/property/`
- **WHEN** `scripts/check_contracts.py`, `scripts/check_external_assumptions.py`, `scripts/check_spec_traceability.py`, and `pytest` execute
- **THEN** all `INV-GWEXEC-*`, `INV-SCRIPT-*`, and `INV-SSH-*` invariants SHALL be verified by property/unit tests and all contract, ADR, assumption, and traceability gates SHALL pass
