# Gateway Topology Delta Specification

## MODIFIED Requirements

### Requirement: Live Gateway Route Collection via SSH Dependency Injection and CPRID Fallback

**ID**: REQ-TOPO-007\
**Intent**: Collect live gateway routing tables safely via injected SSH or `cprid` fallback with VSX context checks, callable timeout enforcement, unified per-MDS concurrency ceilings, and route-scale protection.\
**Non-goals**: CPRID script mode selection (`REQ-TOPO-008`) or targeted gateway filtering (`REQ-TOPO-009`).

`TopologyService.collect_gateway_routes()` SHALL collect live IPv4 routes via `GatewayCliPort` or timeout-bounded `GatewayCliCallable` first, falling back to `run-script` (`cprid`) under `fallback_to_cprid=True`. Per-call `concurrency` SHALL be validated strictly (rejecting `bool`/`<= 0`) and bounded by a single shared per-MDS CPRID ceiling semaphore with outer-first narrowing.

#### Scenario: SCN-TOPO-007-1 — Cluster and VSX Virtual System route collection via SSH DI and vsenv context switching

- **WHEN** `collect_gateway_routes()` runs for a `CpmiGatewayCluster` (two `cluster-member` nodes) and a VSX `CpmiVsNetobj` (`vsid=3` on `VSX-GW-01`)
- **THEN** it SHALL resolve the cluster to its `cluster-member` targets and the Virtual System to `VSX-GW-01` (`vsid=3`)
- **AND** the executed script SHALL switch context via `vsenv "$vsid" >/dev/null 2>&1 </dev/null`, verify `$FWDIR` contains `CTX00003`, and run `ip -4 route show </dev/null`
- **AND** parsed route intervals SHALL be persisted in `arodonata_gateway_topology`

#### Scenario: SCN-TOPO-007-2 — Automatic fallback from SSH callback to Management API run-script

- **GIVEN** an injected SSH `gateway_cli` callback that raises a connection error or hangs past `timeout` for a remote gateway while `fallback_to_cprid=True` (or `fallback_to_cprid=False`)
- **WHEN** `collect_gateway_routes()` runs
- **THEN** a hanging `GatewayCliCallable` SHALL time out via `asyncio.wait_for(..., timeout=timeout)` and produce a non-empty `SSH CLI execution timed out after <timeout>s.` error with `error_code="cli_timeout"` when `fallback_to_cprid=False`
- **AND** when `fallback_to_cprid=True`, `TopologyService` SHALL run the route collection script via Management API `run-script`, poll `show-task`, Base64-decode `task-details[].responseMessage`, and parse the routes

#### Scenario: SCN-TOPO-007-3 — Per-physical-node VSX serialization, MDS concurrency cap, and single-flight route collection

- **WHEN** `collect_gateway_routes()` runs across multiple Virtual Systems sharing `VS0` alongside independent gateways, when concurrent calls target the same MDS with differing `concurrency` arguments, when `concurrency` is `bool` or `<= 0`, or when identical calls overlap concurrently
- **THEN** CLI/`cprid` execution SHALL be serialized per physical `node_uid` on `VS0` without blocking independent gateways, concurrent calls with differing `concurrency` values SHALL share one per-MDS ceiling semaphore sized to `settings.effective_gateway_cprid_concurrency` (with outer-first call-scoped narrowing when `concurrency < ceiling`), invalid `concurrency` (`bool`, `0`, `< 0`) SHALL raise `ValidationError` before any transport call, and identical concurrent calls SHALL coalesce into a single in-flight collection

#### Scenario: SCN-TOPO-007-4 — Large routing table cap and clish bypass protect gateways holding BGP full-view tables

- **WHEN** `collect_gateway_routes()` runs on a gateway exceeding `max_routes_per_gateway` (or `10000` kernel routes for `clish`)
- **THEN** the collection script SHALL skip `clish -c "show route"` when kernel routes exceed `10000` lines
- **AND** collected routes SHALL be truncated at `max_routes_per_gateway` with a warning recorded in `GatewayRouteCollectionStatus.warnings`

### Requirement: Modular Topology Package Compatibility, Boundary SID Redaction, and Fail-Fast TLS Identity Propagation

**ID**: REQ-TOPO-020\
**Intent**: Guarantee backward-compatible shim re-exports and logger method hooking for the modular `arodonata.core.services.topology` package, enforce SID redaction at model and service boundaries, and fail fast on unwrapped `ServerIdentityError` across live route collection and targeted refresh.\
**Non-goals**: Internal submodule file naming beyond public `topology` / shim compatibility (`REQ-CLIENT-018`).

`topology_service` and `route_collector` SHALL re-export `arodonata.core.services.topology` with shared `logger` identity while omitting internal `collect_gateway_routes` from `__all__`; boundary models, `ScriptRepositoryService`, route collection, and targeted refresh SHALL redact SIDs; and unwrapped `ServerIdentityError` SHALL propagate fail-fast even across multi-exception `TaskGroup` runs.

#### Scenario: SCN-TOPO-020-1 — Shims preserve exact re-export identity and logger method interception while omitting internal orchestration exports

- **WHEN** callers import `TopologyService`, shared helpers, normalizers, or route-collection utilities from `arodonata.core.services.topology_service` or `arodonata.core.services.route_collector` and monkeypatch `topology_service.logger.warning`
- **THEN** imported symbols SHALL reference the exact canonical objects in `arodonata.core.services.topology`, warnings emitted by topology submodules SHALL be intercepted by the patched `logger.warning`, and `arodonata.core.services.topology.__all__` SHALL omit internal `collect_gateway_routes`

#### Scenario: SCN-TOPO-020-2 — Boundary models, ScriptRepositoryService, route collection, and targeted refresh scrub patterned and dedicated SIDs

- **GIVEN** exceptions, API error payloads, task outputs, or `gateway_cli` return values containing `X-chkp-sid`, JSON `"sid"`, `Authorization: Bearer`, or bare dedicated `arodonata-route-collect` / `arodonata-run-repo-script` SID tokens across direct SSH (`fallback_to_cprid=False`), `_vs_error=` stdout, repository mode without `cprid_session_getter`, `collect_gateway_routes`, or targeted `stream_refresh_topology(gateways=...)`
- **THEN** all resulting `GatewayCliResult`, `GatewayRouteCollectionStatus`, `DomainSyncState`, `DomainSyncFailedEvent`, `SyncCompletedEvent`, `RefreshOutcome`, `ScriptTargetExecutionResult`, `RepositoryScriptExecutionOutcome`, and `WARNING` log messages SHALL scrub every SID token with `***REDACTED***`

#### Scenario: SCN-TOPO-020-3 — Fatal ServerIdentityError propagates fail-fast across route collection and targeted refresh with SSH None fallback parity

- **GIVEN** a `ServerIdentityError` raised during SSH execution, inline or repository `cprid`, `AutoScriptModeResolver` probing, multi-gateway `collect_gateway_routes` (including when a sibling task in the same `TaskGroup` simultaneously raises a non-identity `Exception`), or multi-domain targeted `stream_refresh_topology(gateways=...)` / `refresh_topology(gateways=...)`
- **THEN** the unwrapped `ServerIdentityError` (never re-wrapped in an `ExceptionGroup` and never overwritten by a sibling exception) SHALL propagate immediately, cancel sibling route-collection tasks, preserve domain `routes` sync states (no `"failed"` downgrade), skip unvisited domains in targeted refresh without emitting `DomainSyncFailedEvent`, log out any opened dedicated sessions, and omit spurious SSH error prefixes when `gateway_cli` returns `None` during `cprid` fallback

### Requirement: Targeted Route Failure Surfacing, Fail-Closed Malformed CLI Parsing, Safe Unfiltered Delete Guards, and Default Parity

**ID**: REQ-TOPO-029\
**Intent**: Prevent failed targeted route refreshes and marker-less empty CLI output from reporting success or wiping cached live routes, block accidental all-row exclusion/annotation wipes via empty/invalid filter arguments, and eliminate `include_global` default drift during reconciliation.\
**Non-goals**: Changing LPM/ECMP scoring (`REQ-TOPO-004`) or VSX route script formatting (`REQ-TOPO-007`).

Targeted `refresh_topology(collect_routes=True)` SHALL record `failed_gateways > 0` domains in `failed_domains` with redacted logs, empty/marker-less CLI output and CPRID payloads SHALL fail closed without wiping live routes, unfiltered deletes SHALL validate all filter/scope/bool args fail-closed before confirmation guards, and `reconcile_gateway_topology()` SHALL forward `include_global`.

#### Scenario: SCN-TOPO-029-1 — Targeted refresh_topology(collect_routes=True) surfaces route collection failures

- **GIVEN** a targeted `refresh_topology(domain="DomA", collect_routes=True)` run where gateway route collection fails (`failed_gateways > 0`)
- **WHEN** the targeted refresh completes
- **THEN** the refresh SHALL emit a SID-redacted `WARNING` log, record `"DomA"` in `RefreshOutcome.failed_domains`, and omit `"DomA"` from `refreshed_domains`

#### Scenario: SCN-TOPO-029-2 — Empty or marker-less non-VSX CLI output fails closed without wiping cached live routes

- **GIVEN** a gateway with previously cached live routes where `cprid` returns an unexpected payload lacking task/message keys or non-VSX CLI stdout lacks `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `decode_cprid_task_output()` and route collection process the output
- **THEN** collection SHALL treat the node result as failed (`route_output_malformed`) and preserve existing cached live routes rather than calling `replace_domain_topology(..., [])`

#### Scenario: SCN-TOPO-029-3 — Unfiltered exclusion/annotation deletes require confirmation and reconcile forwards include_global

- **GIVEN** a library call to `delete_topology_network_exclusions()` or `delete_topology_annotations()` with `ids=None` and all filter/scope parameters `None`, OR with empty/whitespace/non-`str` `mgmt_name`/`domain`/`gateway_uid`/`scope`, invalid or miscased `scope` (outside `{"global", "gateway"}`), or non-`bool` `all`, OR `reconcile_gateway_topology(domain=None, collect_routes=True)`
- **WHEN** deletion or reconciliation runs
- **THEN** invalid or empty filter/scope/bool inputs and unfiltered all-`None` deletion (unless `all=True` or `scope="global"` is explicitly passed) SHALL raise `ValidationError` before querying or deleting any rows, preserving all existing annotations and exclusions including the non-reseeded global `192.0.2.0/24` default
- **AND** `TopologyCacheMixin.get_topology_network_exclusions()` SHALL defensively reject any non-`None` `scope` outside `{"global", "gateway"}` with `ValidationError`
- **AND** `reconcile_gateway_topology()` SHALL forward `include_global=(domain == "Global")` to `collect_gateway_routes()` and align client/service defaults

### Requirement: Hybrid Static and Routing-Defined Live Route Prediction in find_affected_gateways

**ID**: REQ-TOPO-045\
**Intent**: Opt into cached live routes strictly on non-external routing-defined interfaces during static-filtered prediction.\
**Non-goals**: Synthesizing static entries in `extractor.py` or triggering live MDSM/SSH/CPRID calls.

`find_affected_gateways()` SHALL accept keyword-only `include_routing_defined_live_routes: bool = False` (fail-closed `ValidationError` on non-`bool`), scoping cached `LIVE_ROUTE_SOURCES` to non-external routing-defined interfaces by 4-tuple with hybrid single-tier LPM propagated through `_score_interface_group()`, scoring, external fallback, and tie-break guards.

#### Scenario: SCN-TOPO-045-1 — Selective cached live route inclusion strictly on non-external routing-defined interfaces scoped by 4-tuple

- **GIVEN** cached static topology and live routes (`connected_route`, `ospf_route`, `bgp_route`, `gaia_static_route`, IPv4 and IPv6) across routing-defined, `not defined`, empty, `specific`, `interface ip and net mask`, `is_external=True`, and cross-gateway/cross-domain same-named interfaces
- **WHEN** `find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_routing_defined_live_routes=...)` runs with `False` vs `True`
- **THEN** `False` SHALL preserve static-only behavior while `True` SHALL include cached `LIVE_ROUTE_SOURCES` strictly for non-external routing-defined interfaces matching `(mgmt_name, domain_name, gateway_uid, interface_name)`
- **AND** live routes on `not defined`, empty, `specific`, `connected`, `is_external=True`, and other gateways/domains SHALL remain excluded

#### Scenario: SCN-TOPO-045-2 — Hybrid mode honors exclusions, prefix caps, scoring/LPM guards, static-first external fallback, deterministic tie-breaking, zero API/CLI calls, and fail-closed bool validation

- **GIVEN** a gateway combining static-mode interfaces, routing-defined live routes (including a narrower static prefix and a broader live route sharing the same interface), exclusions, prefix caps, annotations, cluster drift, and external interfaces
- **WHEN** `find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_routing_defined_live_routes=True)` executes (or is passed a non-`bool`)
- **THEN** retained live routes SHALL honor exclusions (`192.0.2.0/24` and gateway exclusions), `min_internal_prefix_len`, `min_internal_ipv6_prefix_len`, `min_confidence`, `include_annotations`, and `include_standby`, with zero extra MDSM API or CLI calls
- **AND** sibling static interfaces SHALL incur zero false `conflict_missing_in_live_routes` penalties, narrower static `/24` SHALL beat broader live BGP `/16` both across interfaces and on the same interface under `prefer_live_tier=False`, static `external_interface` SHALL beat live `0.0.0.0/0` (falling back to live `0.0.0.0/0` when absent), `connected_route` SHALL deterministically beat `ospf_route` on identical CIDRs, and non-`bool` inputs SHALL raise `ValidationError`
