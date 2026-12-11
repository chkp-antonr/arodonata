# Spec Delta

## ADDED Requirements

### Requirement: VSX Netns-Safe Bundle Execution, Environment Sourcing, and L3 VS CLISH Collection

**ID**: REQ-TOPO-030\
**Intent**: Ensure VSX and VSNext route collection switches network namespaces reliably in non-login shells and captures dynamic routing protocols per Virtual System.\
**Non-goals**: Parsing Gaia route text formats (`REQ-TOPO-031`) or resolving VSX parent targets (`REQ-TOPO-033`).

Generated gateway route-collection scripts SHALL source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when readable, switch Virtual Systems outside pipeline subshells around `vsenv`, restore `vsenv 0` on exit, capture IPv4 and IPv6 kernel routes, run `clish` IPv4/IPv6 route commands inside L3 VS contexts (`vsid > 0`, skipping Virtual Switches), and prefer `clish` over `gclish` on ElasticXL SMO.

#### Scenario: SCN-TOPO-030-1 — Netns-Safe VS Iteration and Namespace Restoration

- **GIVEN** a multi-VS Legacy VSX or VSNext gateway where `vsenv` invokes `vsset $$ $VSID` against the parent shell PID
- **WHEN** the repository bundle script iterates Virtual System slices
- **THEN** the loop SHALL execute `vsenv` in the main shell rather than a pipeline subshell so each VS slice captures its own network namespace routes
- **AND** the script SHALL restore `vsenv 0` before exiting

#### Scenario: SCN-TOPO-030-2 — Environment Sourcing in Non-Login SSH Shells

- **GIVEN** a non-login SSH session (`bash -s`) where `/etc/profile.d/vsenv.sh` is not pre-loaded
- **WHEN** any route-collection script checks `vsenv` availability or switches VS context
- **THEN** the script SHALL source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when readable before invoking `command -v vsenv`
- **AND** VSX detection SHALL succeed without falling back to non-VSX single-context collection

#### Scenario: SCN-TOPO-030-3 — L3 Virtual System CLISH Collection and Virtual Switch Skipping

- **GIVEN** a VSX or VSNext chassis with L3 Virtual Systems (`vsid > 0`) and a `Virtual Switch` context (such as `VSID 500`)
- **WHEN** `TopologyService.collect_gateway_routes()` runs route collection on the chassis or ElasticXL SMO
- **THEN** the script SHALL run `clish -c "show route"` and `clish -c "show ipv6 route"` inside each L3 VS context and prefer `clish` over `gclish` on ElasticXL SMO
- **AND** `Virtual Switch` contexts SHALL remain skipped during CLI route collection

### Requirement: Gaia `proto 7`, Multi-Version CLISH, and Non-Data Route Filtering

**ID**: REQ-TOPO-031\
**Intent**: Classify Gaia R81.20–R82.20 dynamic and static routes accurately while stripping non-data control-plane, sync, loopback, and VSX internal kernel subnets.\
**Non-goals**: IPv6 database schema changes and LPM matching (`REQ-TOPO-032`).

Live route parsing SHALL map Gaia Linux `proto 7` without misclassifying logical static routes as connected, prefer `clish` protocol tags (`S`, `O`, `O E`, `B`, `C`) over `ip route`, parse R81.20 (`via 0.0.0.0` as `nexthop=None`), R82+ (`cost None`, `active age`), wrapped comments/IPv6 BGP rows, and `gclish` SGM headers, and exclude loopbacks (`loop*`), sync/IPC/mgmt-switch interfaces, and VSX kernel-only internal subnets.

#### Scenario: SCN-TOPO-031-1 — Gaia `proto 7` Mapping and CLISH Protocol Precedence

- **GIVEN** combined `ip route` output containing `proto 7` routes (including logical static routes without `via`) alongside `clish` output (`S`, `O`, `O E`, `B`, `C`)
- **WHEN** `TopologyService.collect_gateway_routes()` parses the route tables
- **THEN** logical static `proto 7` routes without `via` SHALL normalize as `gaia_static_route` rather than `connected_route`
- **AND** matching `clish` protocol classifications (`ospf_route`, `bgp_route`, `gaia_static_route`, `connected_route`) SHALL take precedence over generic `proto 7` fallback entries

#### Scenario: SCN-TOPO-031-2 — Multi-Version CLISH, Wrapped BGP, and `gclish` Edge Cases

- **GIVEN** live output across R81.20 (`age`, `via 0.0.0.0`), R82+ (`cost None`, `active age`), wrapped interface comment tokens (`Lic`), wrapped two-line IPv6 BGP peer rows, and `gclish` `1_01:`/`1_02:` SGM headers
- **WHEN** the CLI route parsers process those outputs
- **THEN** `via 0.0.0.0` logical static routes SHALL store `nexthop=None`, `cost None` BGP routes SHALL parse cleanly without failing, and wrapped comment lines SHALL NOT create spurious routes
- **AND** `gclish` SGM headers (`1_01:`, `1_02:`) and two-line IPv6 BGP peer entries SHALL parse without parse failures or leaked errors

#### Scenario: SCN-TOPO-031-3 — Non-Data Interface and Legacy VSX Internal Subnet Filtering

- **GIVEN** route tables containing `loop00`, ElasticXL/VSNext/ClusterXL/VSX sync or IPC interfaces (`Sync`, `eth*-Sync`, `cpfifo_*`, `br500`, `wrpj*`, `(S)` sync flags), and Legacy VSX kernel-only subnets (`192.168.196.0/28`..`48/28`, `fd9a::1ffe::/112`) absent from `clish`
- **WHEN** live routes are parsed into topology entries
- **THEN** routes referencing loopback, sync, IPC, or `mgmt-switch` interfaces SHALL be excluded from L3 topology entries
- **AND** Legacy VSX kernel-only internal cluster subnets absent from `clish` SHALL be excluded so they do not pollute L3 topology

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

### Requirement: Cross-Domain VSX Target Resolution, VSNext VGW Resilience, and Virtual Switch Exclusion

**ID**: REQ-TOPO-033\
**Intent**: Ensure CLI route collection reaches cross-domain VSX systems and VSNext Virtual Gateways cleanly while ignoring L2-only Virtual Switches.\
**Non-goals**: Reclassifying `Asset` models in cache storage (`REQ-CACHE-029`).

`TopologyService` route target resolution and collection SHALL resolve cross-domain Legacy VSX Virtual Systems to their parent VSX chassis members across domains, support VSNext Virtual Gateways whose SSH port 22 refuses connections via configured or discovered SMO chassis execution and `cprid` `run-script` fallback with clear diagnostics, and exclude `virtual_switch` assets from topology indexing and route collection.

#### Scenario: SCN-TOPO-033-1 — Cross-Domain Legacy VSX CLI Target Resolution

- **GIVEN** a Legacy VSX Virtual System managed in one domain (such as `Dom-App`) whose parent VSX chassis and members reside in another domain (such as `Dom-Core`)
- **WHEN** `resolve_gateway_cli_targets()` or `TopologyService.collect_gateway_routes()` targets the cross-domain Virtual System
- **THEN** CLI targets SHALL resolve to the physical VSX cluster members across domains rather than falling back to the unroutable Virtual System object

#### Scenario: SCN-TOPO-033-2 — VSNext Virtual Gateway SSH Refusal Handling and Fallback

- **GIVEN** a VSNext Virtual Gateway whose management IP refuses direct SSH port 22 connections because `sshd` runs only on its parent SMO chassis (`VS 0`)
- **WHEN** `TopologyService.collect_gateway_routes()` collects routes for the Virtual Gateway
- **THEN** collection SHALL execute via a configured or discovered parent SMO chassis context when available, or attempt `cprid` `run-script` fallback when `fallback_to_cprid=True`
- **AND** when neither SMO mapping nor `cprid` succeeds, failure diagnostics SHALL surface an actionable VSNext SMO requirement error without leaking secrets

#### Scenario: SCN-TOPO-033-3 — Virtual Switch Exclusion from Topology and Route Collection

- **GIVEN** a Legacy VSX or VSNext `virtual_switch` asset (such as `vsw207`) in a domain inventory
- **WHEN** `TopologyService.refresh_gateway_topology()` or `collect_gateway_routes()` runs for that domain
- **THEN** the `virtual_switch` asset SHALL be excluded from policy-gateway topology extraction and live route collection targets
