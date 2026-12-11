# Proposal

## Why

Live-lab benchmarks across nine Check Point gateways demonstrate that pooled multiplexed SSH executes CLI collection in ~3.5 s with zero MDS load, whereas CPRID `run-script` takes ~28 s and saturates around 2–3 concurrent tasks per MDS. Today, Arodonata's Check Point execution plumbing (cluster/VSX/VSNext SMO resolution, `vsenv.sh` namespace switching, SSH-to-CPRID fallback, VSX bundle coalescing, and Script Repository lifecycle) is tightly coupled to route collection in `topology/route_*`, lacks a built-in pooled SSH adapter, disables VSX coalescing over SSH, and throttles SSH with CPRID's concurrency cap—forcing downstream applications (`MMP_v2`, `FPCR_v2`) to duplicate transport routers, `gexec`/`gclish` wrappers, and repository-script provisioning (or resort to unsafe `eval "$1"` repository scripts). Live ElasticXL R82.10/R82.20 and 3-member VSNext (`1_01`, `1_02`, `2_01`) failover probes also proved that cluster members diverge in local Gaia config, `gexec -a -x <tmo>` with Base64 payloads cleanly multiplexes per-SGM streams (including PNOTE-down members whose OS/Sync remains reachable for diagnostics such as LOM IP), and pooled SSH must evict stale sockets upon SMO VIP failover.

## What Changes

- Introduce a unified, strictly additive **Gateway Execution** capability (`gateway-execution`) extracting and generalizing target resolution (including non-SIC management/MHO hosts), VS/SGM shell compilation, pluggable transport orchestration (`ssh` -> `cprid` -> extensible `GatewayTransportPort` for future transports such as Gaia API), and zero-argument Script Repository bundle lifecycle (`check`/`ensure`/`delete` plus offline `mgmt_cli -r true` bootstrap/cleanup scripts).
- Add an optional `arodonata[ssh]` extra (`asyncssh`) providing a pooled, multiplexed `AsyncSshGatewayCliAdapter` with pluggable host-key verification (`known_hosts`/`tofu`/`strict`) and single-retry stale-connection eviction on SMO VIP failover.
- Add declarative `GatewayCommandBundle` compilation emitting deterministic, zero-argument, self-detecting bash scripts supporting `shell` (`bash` | `clish` | `gclish` | `gexec`), `sgm_scope` (`local` | `all_sgms` | `global`), `vs_scope` (`auto` | `all` | `vs0` | explicit list), `include_down_sgms: bool = True` by default (`gexec -a -x <tmo>`), hierarchical per-node/per-SGM/per-VS outcomes, and optional `dedupe_sgms: bool = False` result collapsing.
- Upgrade `TopologyService.collect_gateway_routes()` to enforce independent SSH vs. CPRID concurrency limits and coalesce VSX/SMO bundles over SSH while keeping `arodonata-collect-routes-v1`, existing `GatewayCliPort`/`GatewayCliCallable` DI, and legacy downstream applications (`MMP`) 100% backward compatible.
- Add validated SSH/CPRID execution settings to `ArodonataSettings` (with full secret masking) and expose additive `ArodonataClient` facade methods.
- No breaking changes.

## Capabilities

### New Capabilities

- `gateway-execution`: Declarative command bundles, zero-argument script compilation, multi-SGM `gexec` + Base64 fan-out, hierarchical per-node/per-SGM/per-VS outcomes, unified target resolution (including non-SIC hosts), pluggable SSH->CPRID transport orchestration with split concurrency, fixed repository-script lifecycle + `mgmt_cli` bootstrap generation, and optional pooled `AsyncSshGatewayCliAdapter` (`arodonata[ssh]`).

### Modified Capabilities

- `gateway-topology`: Adopt split SSH/CPRID concurrency and SSH VSX/SMO bundle coalescing in `collect_gateway_routes()` without altering `arodonata-collect-routes-v1` wire format.
- `configuration`: Add validated `ArodonataSettings` gateway execution and optional SSH pool/host-key settings with full secret serialization masking.
- `client-and-facade`: Expose additive `ArodonataClient` gateway-execution facade methods and lazy `arodonata[ssh]` extra import semantics.

## Impact

- New models, ports, and services in `src/arodonata/core/models/gateway_exec.py`, `src/arodonata/core/ports/__init__.py`, and `src/arodonata/core/services/gateway_exec/`.
- New optional SSH adapter in `src/arodonata/adapters/ssh/` gated behind `[project.optional-dependencies] ssh = ["asyncssh>=2.17.0"]` in `pyproject.toml` (included in `all` and `dev` groups).
- Updates to `src/arodonata/core/config.py`, `src/arodonata/core/services/topology/route_*.py`, `src/arodonata/client/`, `src/arodonata/__init__.py`, `src/arodonata/testing/`, `scripts/check_spec_traceability.py`, `openspec/schemas/arodonata/schema.yaml`, and synced docs/AI Builder references.
- Estimated net LOC growth: ~600–900 LOC after extracting shared orchestration logic from `topology/route_*`.
