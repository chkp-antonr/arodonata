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

Unified target resolution SHALL map gateways, cluster members, cross-domain VSX parents (setting `node_domain_name` to the physical node domain, keeping VS `domain_name`, hydrating uncached parent domains without whole-MDS scans), VSNext SMOs, and non-SIC hosts (excluding `virtual_switch`) into targets, route CPRID sessions/auto-mode/coalescing via `node_domain_name`, coalesce VS/VGW on SSH and CPRID repository, and block non-SIC CPRID fallback (`non_sic_requires_ssh`).

#### Scenario: SCN-GWEXEC-004-1 — VSX and VSNext targets coalesce into one execution per SMO chassis over both SSH and CPRID

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) resolving to the same parent SMO chassis (`sgsin-vsn8220-78`)
- **WHEN** `collect_gateway_commands()` executes over SSH or CPRID repository mode
- **THEN** the orchestrator SHALL execute a single leader flight against the SMO chassis and slice per-VS results for all targeted Virtual Systems

#### Scenario: SCN-GWEXEC-004-2 — Non-SIC hosts skip CPRID fallback and virtual switches are excluded

- **GIVEN** a target set containing a `management_server`, `mds`, `log_server`, `maestro_orchestrator` (`mho`), an explicit raw SSH host, and a `virtual_switch` (`VSID 500`)
- **WHEN** targets are resolved and executed without SSH connectivity
- **THEN** `virtual_switch` SHALL be excluded, non-SIC targets SHALL NOT invoke `run-script` over CPRID, and failed non-SIC targets SHALL report `error_code="non_sic_requires_ssh"`

#### Scenario: SCN-GWEXEC-004-3 — Cross-domain VSX targets preserve node_domain_name for CPRID routing and hydrate uncached parent domains

- **GIVEN** a Virtual System in `Dom-App` referencing a cross-domain VSX chassis in an initially uncached `Dom-Core` domain when `collect_gateway_commands(domains=["Dom-App"])` executes
- **WHEN** targets are hydrated and CPRID executes in `repository`, `inline`, or `auto` mode
- **THEN** `Dom-Core` SHALL be hydrated (`mode="smart"`) without scanning unrelated MDS domains, `GatewayCliTarget` and `NodeExecutionResult` SHALL retain `domain_name="Dom-App"` and `node_domain_name="Dom-Core"`, and CPRID `run-script`, sessions, `AutoScriptModeResolver`, and coalescing SHALL target `Dom-Core`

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

#### Scenario: SCN-GWEXEC-010-5 — Healthy Virtual System slicing survives broken sibling VS on a coalesced chassis

- **GIVEN** a coalesced VSX/VSNext bundle where the matched Virtual System succeeded but an unrelated sibling VS in `vs_results` failed (`sgm.success=False` from the all-VS conjunction) while `sgm.error` is `None` and every top-level SGM command succeeded
- **WHEN** `slice_sgms_for_vs()` slices the coalesced result down to the healthy Virtual System
- **THEN** the SGM slice SHALL stay `success=True` with `overall_ok=True` because SGM-level health is decoupled from unrelated sibling VS failures
- **AND** SGM-level `error`, failed top-level SGM commands, missing Virtual Systems, and manually constructed failed `SgmExecutionResult` objects without sibling VS failures SHALL still fail closed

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

#### Scenario: SCN-GWEXEC-013-3 — Bare explicit SIDs are scrubbed from RepositoryScriptExecutionOutcome.args on every decode path

- **GIVEN** a `run-script` invocation whose formatted `args` string embeds a bare explicit session identifier from `known_sids` that matches no `redact_sid()` regex pattern, passed positionally or as `--sid <explicit>`
- **WHEN** `_decode_run_script_tasks()` builds `RepositoryScriptExecutionOutcome` on the empty-`target_results` path or the normal path
- **THEN** the `args` value SHALL be scrubbed with `redact_sid(args, known_sids=known_sids)` before construction so `outcome.args`, its `repr()`, and any report derived from it never contain the raw SID
- **AND** every other `RepositoryScriptExecutionOutcome` construction site SHALL pass only pre-scrubbed `args`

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

### Requirement: Public CPRID Execution-Domain Resolution for Repository Script Provisioning

**ID**: REQ-GWEXEC-015\
**Intent**: Expose a single authoritative SDK seam so downstream consumers (`FPCR_v2`, `MMP_v2`) provision repository scripts in the exact physical CMA domains without duplicating VSX parent resolution.\
**Non-goals**: Writing or mutating repository scripts during read-only domain discovery (`REQ-GWEXEC-006`).

`extract_cprid_execution_domains()` SHALL extract sorted unique non-empty CPRID execution domains per `mgmt_name` from `GatewayCliTarget` sequences while excluding non-SIC targets. `ArodonataClient`, `GatewayExecutionService`, and `TopologyService` SHALL expose `resolve_cprid_execution_domains(*, mgmt_name=None, domain=None, domains=None, gateways=None, include_global=False)` reusing unified target hydration and resolution without whole-MDS scans (`EA-024`).

#### Scenario: SCN-GWEXEC-015-1 — extract_cprid_execution_domains returns sorted unique physical domains excluding non-SIC targets

- **GIVEN** `GatewayCliTarget` items spanning cross-domain VSX members (`domain_name="Dom-App"`, `node_domain_name="Dom-Core"`), standalone gateways, and non-SIC hosts (`management_server`, `raw_ssh`)
- **WHEN** `extract_cprid_execution_domains(targets)` is called
- **THEN** it SHALL return `{mgmt_name: sorted_unique_domains}` using `node_domain_name or domain_name`, deduplicated case-insensitively with non-SIC targets excluded

#### Scenario: SCN-GWEXEC-015-2 — resolve_cprid_execution_domains hydrates cross-domain VSX parents without whole-MDS scan and excludes virtual switches

- **GIVEN** a cached cross-domain VS in `Dom-App` with an uncached physical VSX parent in `Dom-Core`, a `virtual_switch`, and a Domain Log Server in `Dom-App`
- **WHEN** `ArodonataClient.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"])` executes
- **THEN** it SHALL hydrate `Dom-Core` (`mode="smart"`) without scanning unrelated domains and return `{"mds1": ["Dom-Core"]}` excluding both `virtual_switch` and non-SIC hosts without calling `add-repository-script` or `publish`

#### Scenario: SCN-GWEXEC-015-3 — Unresolved VS parents and failed parent hydration fail closed without emitting VS domain

- **GIVEN** a cross-domain VS whose parent domain fails to hydrate (`failed_domains` non-empty) OR an unlinked VS with no resolved physical VSX parent (`node_domain_unresolved=True`)
- **WHEN** `resolve_cprid_execution_domains()` or `extract_cprid_execution_domains()` executes
- **THEN** parent-domain hydration failure SHALL raise `CacheError` (propagating `CancelledError` / `ServerIdentityError` unmodified)
- **AND** targets with `node_domain_unresolved=True` SHALL be excluded rather than emitting the logical VS domain as a CPRID execution domain
