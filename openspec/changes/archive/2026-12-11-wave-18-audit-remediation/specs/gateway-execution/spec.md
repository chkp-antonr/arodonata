# Spec Delta

## ADDED Requirements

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
