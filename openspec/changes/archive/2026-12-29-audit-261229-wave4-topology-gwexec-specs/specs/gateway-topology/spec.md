# Spec Delta: gateway-topology

## MODIFIED Requirements

### Requirement: Isolated VSX Coalescing, Accurate LPM/Export Scoring, Atomic Route Streaming, and Scrubbed Topology Errors

**ID**: REQ-TOPO-022\
**Intent**: Ensure VSX coalesced execution isolates per-VS errors, topology streaming orders completion events accurately, LPM/export/VSID matching covers nested/manual/spaced targets, and topology/script errors scrub bare SIDs.\
**Non-goals**: Base VSX repository bundle parsing (`REQ-TOPO-008`) or LPM penalty weights (`REQ-TOPO-010`).

Topology and script services SHALL isolate per-VS bundle slice errors during VSX coalescing, hold `SyncCompletedEvent` until route collection completes, match annotations strictly on LPM `best_entry`, filter manual gateways across all canonical identifiers, resolve spaced VS names in `awk`, and scrub bare SIDs across write/topology error paths.

#### Scenario: SCN-TOPO-022-1 — Coalescing leader VS slice failure does not fail healthy sibling Virtual Systems

- **GIVEN** a physical VSX node hosting an alphabetically first broken Virtual System (`vs_context_error` or `vs_not_found_in_bundle`) alongside healthy sibling Virtual Systems
- **WHEN** `collect_gateway_routes()` runs in `"repository"` or `"auto"` mode
- **THEN** healthy sibling Virtual Systems SHALL still extract and persist their route slices while only the broken Virtual System records its error

#### Scenario: SCN-TOPO-022-2 — Streamed topology refresh, LPM annotation lookup, manual gateway export, and spaced VSID resolution

- **GIVEN** `stream_refresh_topology(collect_routes=True)`, overlapping interface subnets (`10.0.0.0/8` `standby_dynamic` + `10.10.1.0/24`), manual-only annotation gateways, or space-containing VS names without numeric `vsid`
- **WHEN** topology refresh streams, flows score, prefixes export by gateway name/composite ID, or inline/SSH route scripts run `vsx stat -l`
- **THEN** `SyncCompletedEvent` SHALL be yielded only after route collection completes, `_score_interface_group` SHALL match annotations for LPM `best_entry`, `export_topology_prefixes` SHALL match manual gateways by name/UID/composite ID, and `awk` SHALL resolve spaced VS names

#### Scenario: SCN-TOPO-022-3 — ScriptRepositoryService write paths and targeted topology refresh scrub bare SIDs and map permission errors

- **GIVEN** an active or isolated `WriteSession` in `ensure_repository_script` / `delete_repository_script`, or an exception during targeted topology refresh or lazy package loading
- **WHEN** a `SessionError`, `AuthenticationError`, or generic `Exception` embeds a bare session SID
- **THEN** `ScriptRepositoryService` SHALL map permission errors to `RepositoryScriptPermissionError` consistently and all error/log/event outputs SHALL scrub bare cached and active SIDs via `known_sids`

#### Scenario: SCN-TOPO-022-4 — SSH-to-inline-CPRID fallback accepts VSX-bundle-framed output through one shared validation ladder

- **GIVEN** a coalesced VSX/SMO route-collection leader whose SSH transport fails and falls back to inline CPRID (`cprid_script_mode="inline"`, or `"auto"` without a provisioned repository script) returning `VSX_BUNDLE_START_MARKER`-framed multi-VS output, including a `vs_name`-only VSNext VGW target (`vsid=None`) whose bundle never emits `===ARODONATA_VSID_RESOLVED=` or one sibling Virtual System emitting `===ARODONATA_VS_ERROR`
- **WHEN** `_run_inline_cprid()` validates successful `run-script` output
- **THEN** the bundle SHALL be accepted with `bundle_stdout` populated instead of being flipped to `success=False` by the single-VS `has_vs_err`/`missing_vsid_res` checks, delegating per-VS slicing and broken-sibling error isolation to `extract_vs_slice_from_bundle()`
- **AND** all four route-collection transport sites (SSH `str`, SSH `GatewayCliResult`, inline CPRID, repository CPRID) SHALL funnel successful output through one shared fail-closed ladder so `vsx_bundle_missing` and `route_output_malformed` semantics stay identical across transports

### Requirement: Dual-Stack IPv4/IPv6 Topology Persistence, Extraction, Exclusions, and Flow Matching

**ID**: REQ-TOPO-032\
**Intent**: Provide first-class IPv6 and dual-stack topology extraction, storage, exclusions, reconciliation, and candidate gateway prediction alongside IPv4.\
**Non-goals**: Packet-level NAT64/NAT46 header rewriting simulation beyond IPv6 prefix visibility.

`GatewayTopologyEntry`, `TopologyNetworkExclusion`, and SQL topology persistence SHALL support `ip_version` (`4` or `6`), IPv6 interface metadata, and portable 128-bit sortable hex bounds alongside nullable IPv4 integer bounds without 64-bit overflow, extract static and live IPv6 routes, isolate LPM, exclusions, and reconciliation by `ip_version`, and match IPv6, dual-stack IPv6, and NAT64 endpoints in `TopologyService.find_affected_gateways()`.

#### Scenario: SCN-TOPO-032-1 — Portable 128-Bit IPv6 Persistence on SQLite and PostgreSQL

- **GIVEN** IPv6 `GatewayTopologyEntry` and `TopologyNetworkExclusion` records whose 128-bit bounds exceed signed 64-bit `BIGINT` limits
- **WHEN** entries are persisted and queried through SQL cache storage
- **THEN** SQL records SHALL store `ip_version`, fixed-width sortable 128-bit hex bounds (`ip_first_hex`, `ip_last_hex`), and nullable IPv4 integer bounds without integer overflow
- **AND** IPv6 intervals SHALL round-trip identically between Python models and SQL storage

#### Scenario: SCN-TOPO-032-2 — Static and Live IPv6 Topology Extraction and Scoped Exclusions

- **GIVEN** gateways with IPv6 interface subnets, IPv6 `specific` objects/groups, VSX IPv6 static routes, external `::/0` interfaces, live IPv6 routes, and `ip_version=6` exclusions
- **WHEN** `TopologyService.refresh_gateway_topology()`, `collect_gateway_routes()`, and `reconcile_gateway_topology()` run
- **THEN** static and live IPv6 prefixes SHALL be extracted, filtered by `ip_version=6` exclusions, and reconciled strictly within `ip_version=6`
- **AND** `::/0` and `0.0.0.0/0` intervals SHALL remain isolated so IPv4 and IPv6 ranges never collide

#### Scenario: SCN-TOPO-032-3 — IPv6, Dual-Stack IPv6, and NAT64 Flow Matching

- **GIVEN** cached static and live IPv6 topology covering multi-hop paths, dual-stack IPv6 segments, and NAT64 IPv6 destination prefixes (such as `2001:db8:192:64::/96`)
- **WHEN** `TopologyService.find_affected_gateways()` evaluates IPv6 source and destination flows
- **THEN** the service SHALL return matching gateway candidates with accurate `src_interface`, `dst_interface`, and LPM confidence metadata
- **AND** IPv4 topology intervals SHALL NOT satisfy or conflict with IPv6 queries

#### Scenario: SCN-TOPO-032-4 — Live-Route Conflict Scoring Stays Address-Family Isolated

- **GIVEN** a dual-stack gateway holding static IPv6 (`interface_connected`/`interface_specific`) prefixes plus collected live routes for only one address family (e.g. IPv4 only, zero IPv6 live routes)
- **WHEN** `find_affected_gateways()`, `_locate_intervals_on_gateway()`, or `export_topology_prefixes()` score static prefixes of the opposite family
- **THEN** live-route evidence SHALL be scoped strictly to the queried/exported prefix `ip_version`, so IPv4-only live routes never append `conflict_missing_in_live_routes` or `conflict_routed_to_other_interface_static` penalties to IPv6 static matches (and vice versa)
- **AND** live routes sharing the queried prefix's `ip_version` SHALL still trigger the full static/live conflict penalties

#### Scenario: SCN-TOPO-032-5 — Static IPv6 Expansion Preserves Integer-Zero Prefix-Length Keys

- **GIVEN** an IPv6 network object with `subnet6="::"` whose prefix length is encoded as integer `0` under `prefix-length6`, `prefix_length6`, `ipv6-prefix-length`, `ipv6_prefix_length`, or `mask-length6`
- **WHEN** `_expand_cp_object()` resolves the EA-026 IPv6 prefix-length key chain via `_first_present()`
- **THEN** the `::/0` interval SHALL be expanded and persisted instead of being silently dropped by a falsy `or` chain
- **AND** non-zero prefix lengths SHALL expand unchanged while missing or blank prefix keys SHALL still drop the interval
