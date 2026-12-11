# Design

## Context

See `proposal.md` for motivation. The current codebase exhibits concrete structural bottlenecks verified across source inspection and live `IL-POC` captures:

- **Coupled Route-Collection Plumbing (`src/arodonata/core/services/topology/route_{scripts,executor,collection}.py`, ~2,175 LOC)**: Contains battle-tested target resolution (`simple-gateway`, `simple-cluster`, cross-domain `CpmiVs*`/`vs_slot_obj`, VSNext SMO), netns-safe `vsenv.sh` iteration, SSH-to-CPRID fallback (`inline`/`repository`/`auto`), and VSX bundle coalescing—but binds all orchestration strictly to route-collection markers.
- **Transport Bottlenecks (`route_collection.py`, `config.py`)**: Arodonata has no built-in SSH adapter behind `GatewayCliPort`, `should_coalesce` is disabled whenever `eff_cli is not None` (preventing SSH VSX/SMO coalescing), and a single `mgmt_sem` caps SSH concurrency to `route_collect_concurrency` (default `2`) despite zero MDS load from SSH.
- **Live ElasticXL + VSNext Empirical Findings (`sgsin-vsn8220-78` R82.20 3-member & `jptyo-exl8210-76` R82.10)**:
  - Pooled SSH executes in ~3.5 s across 9 nodes vs. ~28 s via `mgmt_cli` CPRID (which plateaus past 2–3 concurrent tasks per MDS).
  - SGMs in the same cluster diverge in local `show configuration` and per-VS dynamic routing, and `gclish` differs from local `clish`.
  - `gexec -a -x <tmo> -c "echo <b64> | base64 -d | bash" </dev/null` delivers deterministic `[1_01]`/`[1_02]`/`[2_01]` line-prefixed multiplexing without quoting bugs, `g_all --vs` `CLINFR0139`/`CLINFR0771` lock races, `gclish` `tcgetattr()` errors, or `asg_route` ~40 s latency.
  - When member `1_01` went `Inactive` (`clusterXL_admin down`), SMO VIP `.78` failed over to `1_02` with the same ED25519 host key, breaking any warm pooled SSH socket (`Broken pipe`), and `gexec -a` still reached `1_01` (useful for PNOTE-down LOM/OS diagnostics).

## Goals / Non-Goals

**Goals:**

- Extract shared gateway target resolution, VS/SGM compilation, demultiplexing, coalescing, and transport orchestration into `core/services/gateway_exec/` so `topology/route_*` becomes a thin route-parsing consumer (~600–900 net LOC growth).
- Provide an optional pooled `AsyncSshGatewayCliAdapter` under `arodonata[ssh]` (`asyncssh`) with pluggable `SshHostKeyVerifier` and stale-connection eviction/retry on SMO VIP failover.
- Support declarative `GatewayCommandBundle` compilation into zero-arg scripts (`include_down_sgms=True` default, `sgm_scope`, `vs_scope`, `shell`) plus `check`/`ensure`/`delete` and offline `mgmt_cli -r true` bootstrap generation.
- Keep `GatewayTransportPort` open for future adapters (such as Gaia API) without breaking `GatewayCliPort`, `arodonata-collect-routes-v1`, or legacy downstream callers (`MMP`).

**Non-Goals:**

- Implementing domain-specific parsers (PQC certificates, CBOM, BGP/VPN state, or inventory table storage)—downstream applications remain sovereign over parsing and persistence.
- Implementing an HTTP `/gaia_api` adapter in this change (only keeping the transport port extensible).
- Supporting interactive `/etc/cli.sh` PTY `expert` escalation on SSH accounts lacking `/bin/bash` login shells.
- Persisting SSH host-key trust stores in Arodonata SQL cache tables (host apps inject `SshHostKeyVerifier` or use file-backed `known_hosts` / `tofu`).
- Altering legacy `arodonata-collect-routes-v1` script markers or removing `GatewayCliPort` / `GatewayCliCallable`.

## Decisions

### 1. Hexagonal Extraction (`core/services/gateway_exec/` + `GatewayTransportPort` + `SshHostKeyVerifier`)

- **Decision**: Introduce pure models in `core/models/gateway_exec.py`, pure protocols (`GatewayTransportPort`, `SshHostKeyVerifier`) in `core/ports/__init__.py`, and orchestration in `core/services/gateway_exec/` (`compiler.py`, `parser.py`, `resolver.py`, `orchestrator.py`, `lifecycle.py`). Refactor `topology/route_{scripts,executor,collection}.py` to delegate target resolution, coalescing, and split-semaphore execution while keeping `arodonata-collect-routes-v1` untouched.
- **Alternatives considered**: Extending `topology/route_executor.py` in place with generic hooks; rejected because route-specific markers (`===ARODONATA_IP_ROUTE_START===`) and `ParsedCliRoute` assumptions would leak into generic execution.

### 2. Zero-Argument Bundle Compiler & `gexec -a -x <tmo>` + Base64 Multi-SGM Protocol

- **Decision**: Compile `GatewayCommandBundle` into a deterministic, zero-argument bash script (`$# == 0`) with explicit section markers (`===ARODONATA_CMD_START <key>===`, `===ARODONATA_CMD_END <key> rc=<code>===`) inside VS markers (`===ARODONATA_VS_START ...===`). For `sgm_scope="all_sgms"` or `shell="gexec"`, wrap the inner VS/command script in Base64 and invoke `gexec [-a] -x <tmo> -c "echo <b64> | base64 -d | bash" </dev/null` when `gexec` exists, defaulting `include_down_sgms=True` (`-a`) and falling back to local execution (`sgm_id="local"`) on non-scalable appliances. For `sgm_scope="global"`, invoke `gclish -c ... </dev/null` (falling back to `clish`).
- **Rationale**: Base64 eliminates multi-layer shell quoting issues; `[<sgm_id>]` line prefixes prevent output-header spoofing; `-a` preserves diagnostics on PNOTE-down SGMs with live OS/Sync while `-x <tmo>` bounds truly dead blades.
- **Alternatives considered**: `g_all --vs` (triggers `CLINFR0139`/`CLINFR0771` and argument-splitting races), `g_allc` (always reports diffs due to `# Configuration of ...` hostname/timestamp headers), `asg_route --vs all` (~40 s, consumes `stdin`, IPv4-only), and `eval "$1"` repository wrappers (arbitrary remote execution risk for RO callers).

### 3. Hierarchical Outcome Model & Optional Python-Side `dedupe_sgms`

- **Decision**: Return `GatewayExecutionOutcome` -> `node` -> `sgm_id` (`"local"`, `"global"`, `"1_01"`, ...) -> `vs` (`vsid`, `vs_name`) -> `command_key`. Retain all per-SGM slices verbatim by default (`dedupe_sgms=False`) and provide opt-in `dedupe_sgms=True` to collapse byte-identical (or header-normalized) SGM entries with `matching_sgm_ids`.
- **Rationale**: Preserves SGM drift visibility without forcing a single inventory storage schema on `MMP_v2` vs. `FPCR_v2`.

### 4. Pooled `AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) & Stale-Socket Eviction

- **Decision**: Place `asyncssh>=2.17.0` under `[project.optional-dependencies] ssh` (and `all` / `dev`), implement `AsyncSshGatewayCliAdapter` in `adapters/ssh/asyncssh_adapter.py` (satisfying `GatewayCliPort` and `GatewayTransportPort`), pool multiplexed connections keyed by `(host, port, username)` with idle TTL cleanup and `close()`, enforce `SshHostKeyVerifier` (`known_hosts` / `tofu` / `strict`) failing closed with `ServerIdentityError`, and evict broken/EOF pooled connections to retry once on a fresh connection.
- **Alternatives considered**: Subprocess `ssh -M` `ControlMaster`; rejected due to `/tmp` socket-file cleanup issues across async containers/Docker and non-portable process management.

### 5. Split Concurrency Semaphores & Unified SSH/CPRID Coalescing

- **Decision**: Separate `gateway_ssh_concurrency` (default `10`) from `gateway_cprid_concurrency` (default `0` -> `route_collect_concurrency`, typically `2`). Acquire SSH or CPRID semaphores based on active transport rather than wrapping SSH inside the MDS CPRID semaphore, and enable VSX/SMO leader-follower coalescing for both SSH and CPRID repository executions.

### 6. Non-SIC Guard & Offline `mgmt_cli` Bootstrap Generator

- **Decision**: Automatically disable CPRID fallback for `management_server`, `mds`, `log_server`, `maestro_orchestrator` (`mho`), and explicit unlinked raw SSH targets (`non_sic_requires_ssh` when SSH is unavailable). Provide `build_mgmt_cli_bootstrap_script()` / `build_mgmt_cli_cleanup_script()` with `shlex.quote` and strict control-character validation for air-gapped or strict-RBAC provisioning.

## Risks / Trade-offs

- **Truly Powered-Off SGM Latency (`include_down_sgms=True`)** -> Mitigated by bounding `gexec` with `-x <gateway_gexec_timeout>` (default `30 s`, overridable per bundle/call) and allowing `include_down_sgms=False` opt-out for latency-critical sweeps.
- **Base64 Command-Line Length on Large Bundles** -> Mitigated by validating compiled inner script byte length against safe POSIX `ARG_MAX` limits (raising `ValidationError` early) and piping large scripts over SSH stdin when running locally (`sgm_scope="local"`).
- **Stale Pooled SSH Connection During SMO Failover** -> Mitigated by bounded `gateway_ssh_connect_timeout` plus automatic dead-socket eviction and single reconnect retry before falling back to CPRID.
- **Optional `asyncssh` Import Hygiene** -> Mitigated by gating `AsyncSshGatewayCliAdapter` behind lazy `__getattr__` export in `arodonata/__init__.py` and testing base imports without `asyncssh`.

## Migration Plan

1. Strictly additive release: all existing `ArodonataClient`, `TopologyService`, `ScriptRepositoryService`, `GatewayCliPort`, and `arodonata-collect-routes-v1` APIs remain backward compatible.
2. Downstream apps (`FPCR_v2`, `MMP_v2`) can adopt `arodonata[ssh]` + `collect_gateway_commands` / `ensure_command_bundle_script` incrementally while legacy `MMP` continues unmodified.
