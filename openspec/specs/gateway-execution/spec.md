# gateway-execution Specification

## Purpose

Provide a unified, transport-pluggable gateway CLI and script execution engine supporting zero-argument declarative bundles, Scalable Platform multi-SGM execution, pooled SSH, and Read-Only CPRID fallback.

## Requirements

### Requirement: Declarative Command Bundle Specification and Zero-Argument Script Compilation

**ID**: REQ-GWEXEC-001\
**Intent**: Allow downstream applications to declare gateway CLI commands once and compile them into safe, deterministic, zero-argument scripts.\
**Non-goals**: Parsing vendor-specific output semantics such as routing tables or PQC certificates (`REQ-TOPO-031`).

`compile_gateway_command_bundle()` SHALL compile `GatewayCommandBundle` definitions into deterministic, zero-argument bash scripts that source `CP.sh` and `vsenv.sh`, switch L3 VS contexts outside pipeline subshells (restoring `vsenv 0` on `EXIT` and skipping `VSID 500`), pass `</dev/null` to `clish`/`gclish`, emit delimited section markers, and raise `ValidationError` on blank or unsafe names/keys.

#### Scenario: SCN-GWEXEC-001-1 — Zero-argument deterministic bundle compilation across VSX and VSNext

- **GIVEN** a `GatewayCommandBundle` containing `bash`, `clish`, `gclish`, and `gexec` commands with `vs_scope="all"`
- **WHEN** `compile_gateway_command_bundle()` compiles the bundle twice
- **THEN** both outputs SHALL be byte-identical zero-argument bash scripts (`$# == 0`, no `eval "$1"`), sourcing `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh`
- **AND** the script SHALL iterate L3 VSs outside pipeline subshells, skip `VSID 500` / Virtual Switches, verify `CTX%05d` in `$FWDIR`, restore `vsenv 0` via `EXIT` trap, and pass `</dev/null` to `clish`/`gclish`

#### Scenario: SCN-GWEXEC-001-2 — Invalid bundle names, command keys, or empty command sets fail validation

- **GIVEN** a `GatewayCommandBundle` with an empty `commands` mapping, a blank or shell-unsafe `name`, or a command key containing whitespace or control characters
- **WHEN** `GatewayCommandBundle` or `compile_gateway_command_bundle()` validates the definition
- **THEN** validation SHALL fail immediately with `ValidationError`

### Requirement: Scalable Platform Multi-SGM Fan-Out and Default Down-Member Inclusion

**ID**: REQ-GWEXEC-002\
**Intent**: Collect consistent per-SGM and global Security Group views on Maestro and ElasticXL without quoting or lock races, while reaching PNOTE-down SGMs with live OS/Sync.\
**Non-goals**: Modifying `arodonata-collect-routes-v1` repository script markers (`REQ-TOPO-030`).

When executing commands with `sgm_scope="all_sgms"` or `shell="gexec"` on Scalable Platforms, the compiled script SHALL execute via `gexec [-a] -x <timeout> -c "echo <b64> | base64 -d | bash" </dev/null` with remote `vsenv` switching and `[<sgm_id>]` line-prefix parsing, defaulting `include_down_sgms=True` (`-a`) and falling back to `"local"` on non-scalable hosts, while `sgm_scope="global"` SHALL run via `gclish` under `sgm_id="global"`.

#### Scenario: SCN-GWEXEC-002-1 — Multi-SGM Base64 gexec fan-out includes PNOTE-down SGMs by default

- **GIVEN** an ElasticXL or Maestro cluster with `include_down_sgms=True` (default) where member `1_01` is `Inactive` (`DOWN`) with reachable OS/Sync and `1_02` and `2_01` are `Active`
- **WHEN** a bundle with `sgm_scope="all_sgms"` compiles and executes across VS contexts
- **THEN** the script SHALL invoke `gexec -a -x <timeout>` with a Base64-encoded inner script switching `vsenv` remotely inside each SGM
- **AND** the parser SHALL demultiplex `[1_01]`, `[1_02]`, and `[2_01]` line prefixes cleanly into separate SGM entries

#### Scenario: SCN-GWEXEC-002-2 — Opting out of down SGMs omits -a and non-scalable hosts fall back to local

- **GIVEN** `include_down_sgms=False` on a Scalable Platform OR a standalone Gaia gateway lacking `gexec`
- **WHEN** a command with `sgm_scope="all_sgms"` compiles and executes
- **THEN** `include_down_sgms=False` SHALL omit `-a` (`gexec -x <timeout>`) so only UP SGMs run
- **AND** non-scalable hosts lacking `gexec` SHALL execute locally and record output under `sgm_id="local"`

#### Scenario: SCN-GWEXEC-002-3 — Mixed global and per-SGM scopes in one bundle

- **GIVEN** a bundle containing one command with `sgm_scope="global"` (`shell="clish"`) and another with `sgm_scope="all_sgms"` (`shell="clish"`)
- **WHEN** the bundle runs on a Scalable Platform
- **THEN** the `global` command SHALL execute via `gclish -c ... </dev/null` under `sgm_id="global"` while the `all_sgms` command records per-blade results under each `<sgm_id>`

### Requirement: Hierarchical Execution Outcome, Optional SGM Deduplication, and Secret Redaction

**ID**: REQ-GWEXEC-003\
**Intent**: Return raw, structured, secret-free command outputs so downstream applications can parse and store inventory independently without losing per-SGM drift visibility.\
**Non-goals**: Persisting raw command outputs in Arodonata SQL cache tables.

Gateway command execution SHALL return a hierarchical `GatewayExecutionOutcome` organized by `node -> sgm_id -> vs -> command_key`, preserve all per-SGM records by default (`dedupe_sgms=False`), optionally collapse identical SGM outputs with `matching_sgm_ids` when `dedupe_sgms=True`, and scrub all active, cached, and SSH credentials across every text field via `redact_sid()`.

#### Scenario: SCN-GWEXEC-003-1 — Per-SGM drift preserved verbatim by default

- **GIVEN** a 3-SGM ElasticXL cluster where `1_01` and `1_02` have identical output and `2_01` has drifted parameters
- **WHEN** `collect_gateway_commands()` completes with default `dedupe_sgms=False`
- **THEN** the node result SHALL retain three distinct SGM entries (`1_01`, `1_02`, `2_01`) with per-VS and per-command `stdout`, `stderr`, `exit_code`, and `success`

#### Scenario: SCN-GWEXEC-003-2 — Optional dedupe_sgms=True collapses identical SGM slices while keeping drift distinct

- **GIVEN** per-SGM results where `1_01` and `1_02` have identical command outputs (ignoring host/export header lines when configured) and `2_01` differs
- **WHEN** `dedupe_sgms=True` is requested
- **THEN** `1_01` and `1_02` SHALL collapse into one entry listing `matching_sgm_ids=["1_01", "1_02"]` while `2_01` remains separate

#### Scenario: SCN-GWEXEC-003-3 — Active SIDs, cached SIDs, and SSH secrets are scrubbed across all outcome fields

- **GIVEN** active `WriteSession` SIDs, cached read-only SIDs, or SSH password/passphrase secrets present in command stdout, stderr, or transport error messages
- **WHEN** `GatewayExecutionOutcome` or `GatewayCliResult` is assembled
- **THEN** all text fields (`stdout`, `stderr`, `error_message`, `raw_stdout`) SHALL redact every sensitive token before returning or logging

### Requirement: Unified Target Resolution, VSX/SMO Coalescing, and Non-SIC Host Guard

**ID**: REQ-GWEXEC-004\
**Intent**: Resolve Check Point policy, cluster, VSX, VSNext SMO, and non-SIC management/MHO hosts uniformly while preventing wasted connections or invalid CPRID calls.\
**Non-goals**: Discovering unmanaged third-party network devices outside Check Point inventory or explicit targets.

Unified target resolution SHALL map gateways, cluster members, cross-domain VSX parents, VSNext SMO chassis, and non-SIC hosts (excluding `virtual_switch`) into execution targets, coalesce multiple VS/VGW targets on one VSX/SMO chassis into a single execution across both SSH and CPRID repository transports, and disable CPRID fallback on non-SIC targets with `non_sic_requires_ssh` diagnostics.

#### Scenario: SCN-GWEXEC-004-1 — VSX and VSNext targets coalesce into one execution per SMO chassis over both SSH and CPRID

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) resolving to the same parent SMO chassis (`sgsin-vsn8220-78`)
- **WHEN** `collect_gateway_commands()` executes over SSH or CPRID repository mode
- **THEN** the orchestrator SHALL execute a single leader flight against the SMO chassis and slice per-VS results for all targeted Virtual Systems

#### Scenario: SCN-GWEXEC-004-2 — Non-SIC hosts skip CPRID fallback and virtual switches are excluded

- **GIVEN** a target set containing a `management_server`, `mds`, `log_server`, `maestro_orchestrator` (`mho`), an explicit raw SSH host, and a `virtual_switch` (`VSID 500`)
- **WHEN** targets are resolved and executed without SSH connectivity
- **THEN** `virtual_switch` SHALL be excluded, non-SIC targets SHALL NOT invoke `run-script` over CPRID, and failed non-SIC targets SHALL report `error_code="non_sic_requires_ssh"`

### Requirement: Pluggable Transport Chain, Split Concurrency, and One-Time Script Execution

**ID**: REQ-GWEXEC-005\
**Intent**: Maximize SSH throughput without saturating MDS CPRID queues, keep transport ordering extensible for future Gaia API adapters, and support ad-hoc scripts cleanly.\
**Non-goals**: Implementing a built-in HTTP Gaia API adapter in this change.

Gateway execution SHALL support an ordered pluggable transport chain (default `["ssh", "cprid"]`, extensible via `GatewayTransportPort`) with independent SSH (`gateway_ssh_concurrency`) and CPRID (`gateway_cprid_concurrency`) semaphores, zero-arg CPRID `repository`/`inline`/`auto` fallback, and `run_gateway_script()` one-time execution with optional `wrap_vs_context=True`.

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

### Requirement: Fixed Bundle Repository Script Lifecycle and Offline `mgmt_cli` Bootstrap

**ID**: REQ-GWEXEC-006\
**Intent**: Let RW administrators or offline tooling provision fixed zero-arg bundle scripts once so RO API key jobs can invoke CPRID fallback safely with zero arguments.\
**Non-goals**: Prompting interactive UI sessions or persisting credentials to disk.

`check_command_bundle_script()`, `ensure_command_bundle_script()`, and `delete_command_bundle_script()` SHALL inspect read-only, idempotently publish under RW credentials, and delete fixed `GatewayCommandBundle` repository scripts without implicit writes during collection, while `build_mgmt_cli_bootstrap_script()` and `build_mgmt_cli_cleanup_script()` SHALL generate safe Base64 `mgmt_cli -r true` shell scripts.

#### Scenario: SCN-GWEXEC-006-1 — Strict read-only check/execution vs. idempotent RW ensure

- **GIVEN** a `GatewayCommandBundle` named `"pqc-audit-v1"` that is missing or outdated in domain `"DomA"`
- **WHEN** `check_command_bundle_script()` or `collect_gateway_commands(..., cprid_script_mode="repository")` runs with a Read-Only API key
- **THEN** no WriteSession, `add-repository-script`, `set-repository-script`, or `publish` call SHALL occur
- **AND** calling `ensure_command_bundle_script()` with RW credentials SHALL idempotently create/update and publish `"pqc-audit-v1"` (skipping writes when already matching)

#### Scenario: SCN-GWEXEC-006-2 — Offline mgmt_cli bootstrap and cleanup scripts escape identifiers safely

- **GIVEN** domain statuses for a `GatewayCommandBundle` (`missing`, `outdated`, `ok`)
- **WHEN** `build_mgmt_cli_bootstrap_script()` and `build_mgmt_cli_cleanup_script()` generate `mgmt_cli -r true` shell scripts
- **THEN** bootstrap scripts SHALL encode the compiled zero-arg body via `script-body-base64` only for `missing`/`outdated` domains with `shlex.quote` escaping
- **AND** domain or management names containing control characters or newlines SHALL raise `ValidationError`

### Requirement: Optional Pooled Async SSH Gateway CLI Adapter

**ID**: REQ-GWEXEC-007\
**Intent**: Provide fast, zero-MDS-load multiplexed SSH execution out of the box behind `arodonata[ssh]` with strict host-key verification and SMO failover resilience.\
**Non-goals**: Supporting interactive `/etc/cli.sh` PTY login shells lacking `/bin/bash`.

`AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) SHALL maintain a pooled, multiplexed `asyncssh` connection pool per `(host, port, username)` executing over `/bin/bash` with idle TTL cleanup and deterministic `close()`, enforce pluggable `SshHostKeyVerifier` verification (`known_hosts`/`tofu`/`strict`) failing closed on mismatches, and evict broken pooled connections for one fresh retry on SMO VIP failover.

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

- **GIVEN** an active pooled SSH connection to an ElasticXL SMO VIP whose underlying peer failed over (`BrokenPipeError` / channel disconnect on reuse)
- **WHEN** `AsyncSshGatewayCliAdapter` attempts to execute a command on that pooled connection
- **THEN** the adapter SHALL evict the dead connection from the pool and retry once on a fresh SSH connection before reporting failure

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

### Requirement: Allow-List Validation of Virtual System Names and Scope Tokens

**ID**: REQ-GWEXEC-009\
**Intent**: Make shell safety of Virtual System names a positive guarantee that holds for every possible input rather than a list of known-bad characters.\
**Non-goals**: Changing quoting of validated values in generated scripts (`REQ-GWEXEC-008`) or the handling of numeric VSIDs.

`vs_name` and string `vs_scope` items passed to `collect_gateway_commands()`, `run_gateway_script()`, and gateway topology collection SHALL be accepted only when they consist of ASCII letters, digits, `_`, `.`, and `-`, are 1–64 characters long, and do not start with `-`. Any other value SHALL raise `ValidationError` before a script is compiled or a transport is contacted.

#### Scenario: SCN-GWEXEC-009-1 — Names outside the allow-list are rejected before execution

- **GIVEN** a `vs_name` or `vs_scope` item containing `#`, `%`, `=`, a non-ASCII character, or a leading `-`
- **WHEN** a gateway command bundle or ad-hoc script is requested
- **THEN** `ValidationError` SHALL be raised naming the offending value
- **AND** no SSH or CPRID transport call SHALL be made

#### Scenario: SCN-GWEXEC-009-2 — Every accepted name appears in the script only as inert data

- **GIVEN** any string accepted by Virtual System name validation
- **WHEN** a gateway script is compiled with it
- **THEN** the compiled script SHALL parse without syntax errors under `bash -n`
- **AND** shell tokenization of the script SHALL yield the name only as a complete word or inside a quoted string

#### Scenario: SCN-GWEXEC-009-3 — Conventional Virtual System names remain accepted

- **GIVEN** names such as `VS_1`, `vs-edge-01`, `DMZ.vsx`, and `VS0`
- **WHEN** they are validated
- **THEN** each SHALL be accepted unchanged apart from surrounding whitespace removal
