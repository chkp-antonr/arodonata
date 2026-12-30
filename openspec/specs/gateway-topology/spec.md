# Gateway Topology and Candidate Matching Specification

## Purpose

Defines Check Point gateway interface topology extraction (`TopologyService`), static and live CLI route resolution into `arodonata_gateway_topology`, health diagnostics and live-route reconciliation (`get_topology_diagnostics`, `reconcile_gateway_topology`), persistent administrator annotations (`arodonata_topology_annotations`), delta-based confidence scoring, and affected gateway / policy package candidate matching (`find_affected_gateways`) across simple gateways, clusters, and VSX Virtual Systems.

## Requirements

### Requirement: Extensible Multi-Source Topology Schema

**ID**: REQ-TOPO-001\
**Intent**: Allow static API definitions, VPN domains, live CLI routes, and manual prefixes to coexist safely without clobbering unrelated sources on refresh.\
**Non-goals**: Extracting individual interface or route sources (`REQ-TOPO-003`..`REQ-TOPO-007`).

Each persisted `GatewayTopologyEntry` in `arodonata_gateway_topology` SHALL carry a `source_type` discriminator (covering static API definitions, VPN encryption domains, live CLI routes, and manual entries) and `anti_spoofing_mode` metadata so distinct topology sources coexist without overwriting unrelated categories during refresh.

#### Scenario: SCN-TOPO-001-1 — Multiple topology sources coexist per gateway interface

- **GIVEN** an interface storing static intervals (`"interface_connected"`, `"interface_specific"`, `"external_interface"`), `"vpn_domain"`, `"vs_static_route"`, or `"manual"` entries
- **AND** CLI-collected route intervals (`"connected_route"`, `"gaia_static_route"`, `"clish_route"`, `"bgp_route"`, `"ospf_route"`)
- **WHEN** `refresh_topology(collect_routes=False)` refreshes static topology
- **THEN** `arodonata_gateway_topology` SHALL preserve and query all intervals for `(gateway_uid, interface_name)` with each interval's `source_type`, `source_ref`, and `anti_spoofing_mode`
- **AND** existing CLI-collected route and `"manual"` entries SHALL remain intact

### Requirement: Policy-Enforcing Gateway Target Selection

**ID**: REQ-TOPO-002\
**Intent**: Index topology strictly for policy-enforcing gateways, clusters, and Virtual Systems rather than cluster members or physical VSX hosts.\
**Non-goals**: Routing CLI target expansion to cluster members and VSX hosts (`REQ-TOPO-007`).

`TopologyService` SHALL index topology only for policy-enforcing gateway assets (`simple-gateway`, `simple-cluster`, `CpmiGatewayCluster`, `virtual-system`, `CpmiVsNetobj`, `CpmiVsClusterNetobj`), skipping cluster members (`cluster-member`, `CpmiClusterMember`, `CpmiVsxClusterMember`), physical VSX hosts (`vsx-gateway`, `vsx-cluster`, `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`), and management servers (`checkpoint-host`, `mds`).

#### Scenario: SCN-TOPO-002-1 — Cluster topology is derived from the cluster object while members and VSX hosts are skipped

- **GIVEN** a domain containing a `CpmiGatewayCluster`, its `cluster-member` nodes, a `CpmiVsxNetobj` physical host (`VS0`), and a `CpmiVsNetobj` Virtual System
- **WHEN** `refresh_topology` processes the domain
- **THEN** `TopologyService` SHALL build topology entries only for the `CpmiGatewayCluster` and the `CpmiVsNetobj` Virtual System
- **AND** it SHALL emit zero topology rows for `cluster-member` or `CpmiVsxNetobj` assets

### Requirement: Static Interface Topology Extraction and Detail Fallback

**ID**: REQ-TOPO-003\
**Intent**: Extract normalized IPv4 intervals and Anti-Spoofing modes from Check Point gateway interface definitions with on-demand detail fallback.\
**Non-goals**: Specific-group object resolution without bulk scans (`REQ-TOPO-004`) or VPN domain expansion (`REQ-TOPO-005`).

`TopologyService` SHALL normalize interface definitions across `show-gateways-and-servers`, `show-simple-gateway`, `show-simple-cluster`, and `show-generic-object` payloads, extracting Anti-Spoofing (`"prevent"`, `"detect"`, `"off"`, `"unknown"`), connected subnets (`"network defined by the interface ip and net mask"`), `"external"` interfaces (`leads-to-internet: true`), and logging a warning on unresolvable route-based or undefined interfaces.

#### Scenario: SCN-TOPO-003-1 — Connected subnet and specific group behind interfaces expand into IPv4 intervals

- **GIVEN** a gateway with `eth0` (`leads-to-internet: true`) and `eth1` (`10.10.1.1/24`, `"network defined by the interface ip and net mask"`)
- **AND** `eth2` configured with `"specific"` group `"G_App_Subnets"` (`10.20.1.5`, `10.20.2.0/24`, nested `10.20.3.10-10.20.3.20`) and Anti-Spoofing `"prevent"`
- **WHEN** `TopologyService` extracts interface topology
- **THEN** it SHALL persist `"external"` (`source_type="external_interface"`, `0.0.0.0/0`) for `eth0` and `10.10.1.0/24` (`source_type="interface_connected"`) for `eth1`
- **AND** it SHALL persist three expanded intervals (`10.20.1.5/32`, `10.20.2.0/24`, `10.20.3.10-10.20.3.20`) with `source_type="interface_specific"` and `anti_spoofing_mode="prevent"` for `eth2`

#### Scenario: SCN-TOPO-003-2 — Interface with routing-defined or undefined topology logs a warning and is skipped

- **WHEN** a non-external gateway interface has `ip-address-behind-this-interface` set to `"network defined by routing"` (without static route records) or `"not defined"`
- **THEN** `TopologyService` SHALL emit a structured warning log identifying the gateway, domain, interface name, and topology setting
- **AND** it SHALL skip static interval creation for that interface

#### Scenario: SCN-TOPO-003-3 — On-demand detail fallback when gateway summary lacks interface topology

- **GIVEN** a policy-enforcing gateway or cluster in `arodonata_assets` whose `show-gateways-and-servers` summary lacks `interfaces` or topology settings
- **WHEN** `TopologyService` extracts topology for that asset
- **THEN** it SHALL query `show-simple-gateway`, `show-simple-cluster`, or `show-generic-object` (`details-level="full"`) for that UID before extracting intervals

### Requirement: On-Demand Specific Group Expansion Without Bulk Object Scans

**ID**: REQ-TOPO-004\
**Intent**: Keep cold topology refreshes fast in large domains by resolving referenced groups and objects on demand without downloading all hosts.\
**Non-goals**: Full domain object cache synchronization (`REQ-CACHE-005`).

`TopologyService` SHALL recursively resolve `"specific"` network and group objects behind gateway interfaces across the domain and `"Global"` using fresh cached objects or targeted single-object/group API lookups, without triggering bulk default-object-type refreshes (`show-hosts`, `show-dns-domains`) or falsely stamping whole-domain object slices as synced.

#### Scenario: SCN-TOPO-004-1 — Cold topology refresh resolves specific and VPN domain references on demand without bulk show-hosts

- **GIVEN** a cold database on domains holding thousands of `host` and `dns-domain` objects where gateways reference a `"specific"` or `vpn-domain` group `"G_App_Subnets"`
- **WHEN** `refresh_topology` or `stream_refresh_topology` runs
- **THEN** it SHALL synchronize gateway assets and resolve `"G_App_Subnets"` and transitive member UIDs via targeted object/group lookups
- **AND** it SHALL persist resolved objects without marking whole-domain `"host"` or `"group"` slices as fully synced
- **AND** it SHALL execute zero full-domain `show-hosts` or `show-dns-domains` paginated queries

### Requirement: VPN Encryption Domain Topology Extraction

**ID**: REQ-TOPO-005\
**Intent**: Include Check Point gateway VPN encryption domains in topology intervals and candidate confidence scoring.\
**Non-goals**: Specific interface behind-IP topology (`REQ-TOPO-003`) or evidence-delta weights (`REQ-TOPO-013`).

During topology extraction, the system SHALL extract each policy-enforcing gateway or cluster `vpn-domain` (`encryption-domain`) reference, recursively expand the referenced network or group object from cached domain and `"Global"` objects into IPv4 intervals with `source_type="vpn_domain"`, and apply the `vpn_encryption_domain` confidence delta when matching endpoints against those intervals.

#### Scenario: SCN-TOPO-005-1 — Gateway encryption domain group expands into vpn_domain intervals and contributes vpn_encryption_domain confidence

- **GIVEN** a gateway or cluster whose `vpn-domain` (`encryption-domain`) references group `"G_VPN_Encryption_Domain"` (`10.77.1.0/24`, `10.77.2.0/24`)
- **WHEN** `refresh_topology` extracts topology and `find_affected_gateways` matches an endpoint in `10.77.1.0/24`
- **THEN** `arodonata_gateway_topology` SHALL persist `10.77.1.0/24` and `10.77.2.0/24` with `source_type="vpn_domain"`
- **AND** `confidence_factors` on the match SHALL include the `vpn_encryption_domain` (`+0.45`) delta

### Requirement: VSX Virtual System Static Route Topology Resolution

**ID**: REQ-TOPO-006\
**Intent**: Map Check Point Management API VSX static routes onto the corresponding Virtual System interface intervals.\
**Non-goals**: VSX slot relationship linking (`REQ-CACHE-010`) or live CLI route collection (`REQ-TOPO-007`).

For VSX Virtual Systems (`virtual-system`, `CpmiVsNetobj`, `CpmiVsClusterNetobj`), `TopologyService` SHALL extract static routes from Check Point Management API generic objects (`CpmiVsSlotObj`, `CpmiVsNetobj`, `CpmiVsClusterNetobj` via `routes`, `routes_installed`, or `routing_table`) and associate each routed destination network with the corresponding VS interface (`source_type="vs_static_route"`).

#### Scenario: SCN-TOPO-006-1 — VS static route next-hop IP resolves to the matching VS connected interface

- **GIVEN** a Virtual System with `wrp128` (`192.168.100.2/30`), `eth1.50` (`10.50.0.1/24`), static route `172.16.80.0/24` via `10.50.0.254`, and default route `0.0.0.0/0` via `192.168.100.1`
- **WHEN** `TopologyService` resolves VS static routes
- **THEN** it SHALL bind `172.16.80.0/24` to `eth1.50` with `source_type="vs_static_route"` and `topology_zone="internal"`
- **AND** it SHALL mark `wrp128` as an `"external"` interface (`source_type="vs_static_route"`, `0.0.0.0/0`)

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

### Requirement: CPRID Script Execution Modes for Route Collection

**ID**: REQ-TOPO-008\
**Intent**: Support pre-approved repository scripts, inline scripts, and automatic fallback when collecting gateway routes via `run-script`.\
**Non-goals**: General-purpose application repository scripts (`REQ-CLIENT-012`) or `ArodonataSettings` validation (`REQ-CONFIG-005`).

`collect_gateway_routes()`, `refresh_topology()`, `stream_refresh_topology()`, and `reconcile_gateway_topology()` SHALL honor `cprid_script_mode` (`"inline" | "repository" | "auto"`), `repository_script_name`, and `repository_script_args_fn` overrides, defaulting `"repository"` mode to zero-argument canonical execution with self-detecting multi-VS VSX bundling and per-node coalescing.

#### Scenario: SCN-TOPO-008-1 — Repository mode executes canonical pre-approved script across standalone, cluster, and VSX gateways

- **GIVEN** an account holding `run-repository-script` without `run-one-time-script`
- **WHEN** `collect_gateway_routes(..., cprid_script_mode="repository")` runs across standalone, cluster, and VSX (`vsid=3`, `vs_name="VS_DMZ"`) targets with `repository_script_args_fn=None`
- **THEN** `TopologyService` SHALL send `run-script` with `script-type="repository"`, `script-name=settings.cprid_repository_script_name`, and omitted `"args"` (plus zero `"script"`/`"script-base64"` fields) so least-privilege repository profiles succeed without `"Insufficient permissions to run this script with arguments."`
- **AND** it SHALL parse Gaia/Clish/VSX route markers identically to inline mode, or fail closed with `error_code="repository_script_not_found"` or `"repository_script_permission_denied"`

#### Scenario: SCN-TOPO-008-2 — Host application overrides repository script name and positional arguments builder

- **WHEN** `collect_gateway_routes(..., cprid_script_mode="repository", repository_script_name="corp-routes-v2", repository_script_args_fn=custom_fn)` runs
- **THEN** `TopologyService` SHALL invoke `"corp-routes-v2"` with `"script-type": "repository"` and pass `custom_fn(target, max_routes)` as `"args"`

#### Scenario: SCN-TOPO-008-3 — Auto mode falls back per domain on missing repository script while preserving strict repository errors

- **GIVEN** `"DomainA"` having `arodonata-collect-routes-v1` and `"DomainB"` lacking it
- **WHEN** `collect_gateway_routes(..., cprid_script_mode="auto")` runs vs `cprid_script_mode="repository"`
- **THEN** in `"auto"` mode, `"DomainA"` SHALL use `"script-type": "repository"` and `"DomainB"` SHALL fall back per domain to inline `"one time"` execution (cached per flight)
- **AND** in `"repository"` mode, `"DomainB"` SHALL fail with `error_code="repository_script_not_found"` without sending an inline script

#### Scenario: SCN-TOPO-008-4 — Zero-argument VSX self-detection bundle coalesces per physical VSX node and isolates per-VS errors

- **GIVEN** a VSX gateway or cluster hosting multiple L3 Virtual Systems (and optionally an L2 Virtual Switch or a failing VS context) collected in `"repository"` mode with `repository_script_args_fn=None`
- **WHEN** the canonical zero-argument route-collection script runs once per physical VSX node
- **THEN** the script SHALL auto-detect VSX via `vsx stat -l </dev/null`, iterate L3 Virtual Systems/Virtual Routers (`VSID > 0`, skipping Virtual Switches) with `vsenv` and `CTX%05d` verification, isolate single-VS errors via `===ARODONATA_VS_ERROR ...===`, and emit `===ARODONATA_VSX_BUNDLE_START===` / `===ARODONATA_VS_START vsid=<id> name=<name>===` ... `===ARODONATA_VS_END===` / `===ARODONATA_VSX_BUNDLE_END===`
- **AND** `collect_gateway_routes()` SHALL coalesce sibling Virtual Systems sharing `(mgmt_name, domain_name, node_key)` onto one `run-script` call per physical node per run, extract each VS slice by `vsid` (or `vs_name` fallback), enforce `max_routes_per_gateway`, and preserve backward-compatible single-context execution when explicit positional arguments are supplied

### Requirement: Targeted Per-Gateway Topology and Route Refresh

**ID**: REQ-TOPO-009\
**Intent**: Allow incremental refresh of a single modified gateway without re-querying or deleting untouched gateways in large domains.\
**Non-goals**: Whole-domain topology sync-state stamping (`REQ-CACHE-011`).

`TopologyService.refresh_topology()` and `TopologyService.collect_gateway_routes()` SHALL accept an optional `gateways: Sequence[str] | None` filter (matching gateway UID, name, `id`, or `asset_id`) that refreshes and replaces cached topology and route intervals strictly for the specified gateways without re-querying or deleting cached topology rows for other gateways in the domain.

#### Scenario: SCN-TOPO-009-1 — Refreshing a single modified gateway in a large domain preserves other gateways

- **WHEN** `refresh_topology(mgmt_name="mds1", domains=["Corp"], gateways=["gw-branch-42"], collect_routes=True, mode="force")` runs
- **THEN** `TopologyService` SHALL query Management API gateway details and collect live routes ONLY for `"gw-branch-42"`
- **AND** it SHALL atomically replace only `"gw-branch-42"` rows in `arodonata_gateway_topology` while leaving all other gateways in `"Corp"` untouched

### Requirement: Persistent Administrator Topology Annotations and IPAM Prefix Export

**ID**: REQ-TOPO-010\
**Intent**: Preserve operator overrides and IPAM metadata across topology refreshes and allow exporting the annotated prefix inventory.\
**Non-goals**: Confidence delta scoring formulas (`REQ-TOPO-013`).

The cache layer SHALL persist `TopologyAnnotation` records in `arodonata_topology_annotations` across topology refreshes, supporting gateway/interface `trust_static_topology` overrides, prefix dispositions (`"confirmed"`, `"standby_dynamic"`, `"ignore"`, `"manual"`), and IPAM fields (`zone`, `site`, `comment`, `custom_metadata`), while `TopologyService.export_topology_prefixes()` exports the annotated prefix inventory.

#### Scenario: SCN-TOPO-010-1 — Annotations survive topology refresh and enrich IPAM prefix export

- **GIVEN** a `TopologyAnnotation` marking `10.90.0.0/24` on `gw1:eth1` as `disposition="standby_dynamic"`, `zone="DMZ-Partner"`, `site="Branch-SPB"`, `comment="Backup BGP path"`, and `10.99.0.0/24` as `disposition="ignore"`
- **WHEN** `refresh_topology(mode="force")` and `export_topology_prefixes()` execute
- **THEN** both annotations SHALL survive `refresh_topology` intact and `10.99.0.0/24` SHALL be excluded from active candidate matching
- **AND** `export_topology_prefixes()` SHALL include `10.90.0.0/24` with `zone="DMZ-Partner"`, `site="Branch-SPB"`, `comment="Backup BGP path"`, and `disposition="standby_dynamic"`

### Requirement: Affected Gateway LPM Candidate Matching and Exclusion

**ID**: REQ-TOPO-011\
**Intent**: Identify gateways whose interfaces traverse source-to-destination traffic via LPM while eliminating same-interface and external-only false positives.\
**Non-goals**: Package metadata attachment (`REQ-TOPO-012`) or policy-rule inference (`REQ-TOPO-014`).

`TopologyService.find_affected_gateways()` SHALL match `sources` and `destinations` against internal intervals first (longest-prefix match) and external interfaces second (`0.0.0.0/0`), excluding any gateway where pairs share one interface (`src_interface == dst_interface`), both hit `external`, or confidence falls below `min_confidence`.

#### Scenario: SCN-TOPO-011-1 — Traffic between two internal interfaces or between internal and external interfaces matches

- **GIVEN** Gateway A (`10.10.1.0/24` on `eth1`, `external` on `eth0`, `"Perimeter_Pkg"` in `"Corp"`) and Gateway C (`192.168.1.0/24` on `eth1`, `external` on `eth0`)
- **AND** Gateway B (`10.10.1.0/24` on `bond0.10`, `8.8.8.0/24` on `bond0.20`, `"Core_Pkg"` in `"DC"`)
- **WHEN** `find_affected_gateways(sources=["10.10.1.25"], destinations=["8.8.8.8"])` runs
- **THEN** it SHALL return Gateway B (`match_type="internal_to_internal"`, `bond0.10 -> bond0.20`, domain `"DC"`, package `"Core_Pkg"`)
- **AND** it SHALL return Gateway A (`match_type="internal_to_external"`, `eth1 -> eth0`, domain `"Corp"`, package `"Perimeter_Pkg"`) with `matched_sources=["10.10.1.25"]` and `matched_destinations=["8.8.8.8"]`
- **AND** it SHALL exclude Gateway C because both endpoints fall back to Gateway C's `eth0` (`external == external`)

#### Scenario: SCN-TOPO-011-2 — Traffic where both source and destination sit behind the same internal interface is excluded

- **WHEN** `find_affected_gateways(sources=["10.10.1.10"], destinations=["10.10.1.99"])` runs against a gateway where both addresses match `10.10.1.0/24` on `eth1`
- **THEN** that gateway SHALL be excluded because `src_interface == dst_interface == "eth1"`

### Requirement: Affected Gateway Candidate Package Enrichment, Source Filtering, and Input Ordering

**ID**: REQ-TOPO-012\
**Intent**: Give callers deterministic input-ordered flow matches, linked policy packages/layers, and control over evaluated interval sources.\
**Non-goals**: LPM exclusion logic (`REQ-TOPO-011`) or confidence-delta math (`REQ-TOPO-013`).

`TopologyService.find_affected_gateways()` SHALL honor `source_types` and `include_annotations` filters, attach domain, `installed_access_policy`, `policy_packages`, `access_layers`, and `matched_flows`, and populate `matched_sources` and `matched_destinations` per gateway in the caller's input order.

#### Scenario: SCN-TOPO-012-1 — Multi-gateway and transit topology filters matched_sources and matched_destinations per gateway in input order

- **GIVEN** multiple `sources` and `destinations` traversing a 4-gateway topology including `GW3` acting as a multi-interface transit gateway and `GW4` behind `GW3`
- **WHEN** `find_affected_gateways(sources, destinations)` runs
- **THEN** each returned `AffectedGatewayCandidate` SHALL list only the unique `source_query` and `destination_query` strings from its cross-interface `matched_flows` in exact caller input order
- **AND** any gateway where all pairs resolve to `src_interface == dst_interface` or `external == external` SHALL be excluded

#### Scenario: SCN-TOPO-012-2 — Policy package resolution combines asset policy metadata and rulebase installation targets

- **GIVEN** an affected gateway with `raw_data["policy"]["access-policy-name"] = "Standard_Policy"` or an entry in cached `PolicyPackageInfo.raw_data["installation-targets"]`
- **WHEN** `find_affected_gateways()` builds the candidate
- **THEN** it SHALL populate `installed_access_policy` and `policy_packages=[installed_policy]` (assigning the single active installed policy) alongside ordered `access_layers` when cached

#### Scenario: SCN-TOPO-012-3 — Static-only source_types and disabled annotations filter out live route and manual intervals

- **GIVEN** a cache containing static interface intervals, live `bgp_route` entries, and `manual` annotations
- **WHEN** `find_affected_gateways(sources, destinations, source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False)` runs
- **THEN** matching SHALL evaluate strictly intervals matching `source_types` and ignore `TopologyAnnotation` overrides without mutating cached rows

### Requirement: Extensible Evidence Delta Confidence Scoring

**ID**: REQ-TOPO-013\
**Intent**: Quantify path reliability transparently using configurable signed evidence deltas and conflict penalties.\
**Non-goals**: Policy rule inference evidence (`REQ-TOPO-014`).
`TopologyService` SHALL compute endpoint and flow confidence in `[0.0, 1.0]` by summing configurable signed evidence deltas (`TopologyConfidenceWeights`) and attaching `confidence`, `is_standby_path`, and `confidence_factors` to each `TrafficFlowMatch` and `AffectedGatewayCandidate`. The `has_live_routes` flag SHALL derive from effective entries remaining after annotation-`ignore` filtering (and `manual` synthesis), so default and `source_types` paths agree.

#### Scenario: SCN-TOPO-013-1 — Delta confidence reflects route agreement, detect-only anti-spoofing, conflicts, and standby annotations

- **WHEN** `find_affected_gateways()` evaluates (a) matching live route + `Prevent` topology, (b) live route on `eth1` conflicting with static topology on `eth2`, and (c) static topology annotated as `standby_dynamic`
- **THEN** case (a) SHALL clamp to `confidence=1.0`
- **AND** case (b) SHALL yield a high penalized confidence that increases when static topology has `trust_static_topology=False`
- **AND** case (c) SHALL set `is_standby_path=True` with `admin_standby_dynamic` recorded in `confidence_factors`

#### Scenario: SCN-TOPO-013-2 — has_live_routes reflects annotation-filtered effective entries

- **GIVEN** gateway entries whose only live-route sources are fully dropped by annotation-`disposition="ignore"` records (or whose only surviving live evidence is a synthesized `manual` entry)
- **WHEN** `_build_effective_gateway_entries()` produces `(effective_entries, has_live_routes, ...)` for the default and `source_types` paths
- **THEN** `has_live_routes` SHALL be computed from the filtered effective entries, so an all-ignored live-route set reports `has_live_routes=False` and both evaluation paths agree
- **AND** a gateway retaining at least one non-ignored live-route entry SHALL report `has_live_routes=True`

### Requirement: Policy and NAT Rule Topology Inference and Confidence Evidence

**ID**: REQ-TOPO-014\
**Intent**: Reinforce gateway candidates using installed Access/NAT rules and discover one-arm gateways when `include_policy_inferred=True`.\
**Non-goals**: Interface-only LPM matching (`REQ-TOPO-011`).

`find_affected_gateways()` SHALL evaluate enabled, non-negated, non-`Any` Access/NAT rules in each gateway's installed policy package (`install_on`-aware), awarding `+policy_rule_evidence` in `confidence_factors` to cross-interface L3 candidates and returning one-arm or incomplete-topology gateways whose installed rules explicitly cover `sources` and `destinations` as `match_type="policy_inferred"` when `include_policy_inferred=True`.

#### Scenario: SCN-TOPO-014-1 — Cross-interface L3 gateway receives policy_rule_evidence bonus from matching Access or NAT rules

- **GIVEN** a multi-interface L3 gateway whose installed policy contains an enabled non-`Any` Access or NAT rule (`original` or `translated` traffic) covering `10.10.1.25` and `10.20.2.50` for that gateway or `"Policy Targets"`
- **WHEN** `find_affected_gateways(sources=["10.10.1.25"], destinations=["10.20.2.50"])` matches that gateway
- **THEN** `confidence_factors` on the matched flow and candidate SHALL include `ConfidenceDelta(code="policy_rule_evidence", delta=0.25, ...)`

#### Scenario: SCN-TOPO-014-2 — One-arm Cisco ACI service-graph gateway is discovered via installed EPG policy while unrelated one-arm gateways are excluded

- **GIVEN** 10 single-interface `external` one-arm gateways (`corp-aci-onearm-01`..`10`) where only `corp-aci-onearm-03` has an installed rule permitting or translating `10.160.10.0/24` to `10.160.20.0/24`
- **WHEN** `find_affected_gateways(sources=["10.160.10.15"], destinations=["10.160.20.25"], include_policy_inferred=...)` runs
- **THEN** with `include_policy_inferred=True`, it SHALL return only `corp-aci-onearm-03` (`match_type="policy_inferred"`, `policy_rule_evidence` in `confidence_factors`) and exclude the other 9 one-arm gateways
- **AND** with `include_policy_inferred=False`, it SHALL exclude all 10 one-arm gateways

### Requirement: Static Topology Health Diagnostics and One-Arm Classification

**ID**: REQ-TOPO-015\
**Intent**: Audit static gateway topology completeness without raising false warnings on valid internal-only firewalls or one-arm gateways.\
**Non-goals**: Live CLI routing reconciliation (`REQ-TOPO-016`).

`TopologyService.get_topology_diagnostics()` SHALL inspect policy-enforcing gateways and interfaces for completeness and trust (`not_defined`, `routing_defined_without_routes`, `anti_spoofing_detect_or_off`, `unresolved_specific`, `empty_specific`, `missing_ip_mask`, `no_interfaces`), treating internal-only gateways as valid and classifying single-interface or external-only gateways as `one_arm_topology` (`severity="info"`).

#### Scenario: SCN-TOPO-015-1 — Diagnostics report incomplete interfaces and Detect-mode anti-spoofing without false positives on internal-only or one-arm gateways

- **GIVEN** Gateway 1 (`eth1` `not defined`, `eth2` `network defined by routing` without routes, `eth3` `specific` with Anti-Spoofing `Detect`)
- **AND** internal-only Gateway 2 (`eth1` and `eth2`) plus single-interface `one_arm` Gateway 3
- **WHEN** `get_topology_diagnostics()` runs
- **THEN** it SHALL emit warnings for Gateway 1 (`not_defined`, `routing_defined_without_routes`, `anti_spoofing_detect_or_off`)
- **AND** it SHALL emit zero warnings for internal-only Gateway 2 and report Gateway 3 as `code="one_arm_topology"` with `severity="info"`

### Requirement: Static Topology vs Live Routing Reconciliation and Cluster Drift Detection

**ID**: REQ-TOPO-016\
**Intent**: Detect anti-spoofing staleness, interface mismatches, cluster member routing drift, and policy-vs-topology gaps automatically.\
**Non-goals**: Static completeness checks without routing comparison (`REQ-TOPO-015`).

`TopologyService.reconcile_gateway_topology()` SHALL compare SmartConsole static topology against live CLI routes, across cluster members, and optionally against gateway-targeted policy rules (`check_policy=True`), returning a `TopologyReconciliationReport` of typed discrepancies while honoring `TopologyAnnotation` dispositions.

#### Scenario: SCN-TOPO-016-1 — Reconciliation detects stale anti-spoofing subnets, interface mismatches, and cluster member drift

- **GIVEN** Cluster A with static `10.50.0.0/24` and `10.60.0.0/24` on `eth1`, `10.70.0.0/24` on `eth2`, live routes showing `10.50.0.0/24` on `eth1`, `10.60.0.0/24` absent, `10.70.0.0/24` on `eth1`, and `10.80.0.0/24` on `eth1` on `member-1` only
- **WHEN** `reconcile_gateway_topology()` evaluates Cluster A
- **THEN** it SHALL report `stale_in_topology` for `10.60.0.0/24`, `interface_mismatch` for `10.70.0.0/24`, and `missing_in_topology` plus `cluster_member_drift` for `10.80.0.0/24`
- **AND** it SHALL classify `default_route_mismatch` and `resolved_by_routing` where applicable, and suppress `stale_in_topology` when `10.60.0.0/24` is annotated `standby_dynamic`

#### Scenario: SCN-TOPO-016-2 — Policy reconciliation flags gateway-targeted rules whose explicit networks are absent from gateway topology and routes

- **GIVEN** a gateway with internal topology `10.10.0.0/16` and an enabled Access or NAT rule targeting that gateway in `install_on` with explicit `source=192.168.50.0/24` and `destination=192.168.60.0/24` outside all internal intervals
- **WHEN** `reconcile_gateway_topology(..., check_policy=True)` runs
- **THEN** it SHALL emit a `TopologyDiscrepancy` with `discrepancy_type="policy_topology_mismatch"` naming the gateway, rule, and unmatched networks

### Requirement: Enterprise Raw-Replay Scale Verification for Multi-Hop, ECMP, LPM, and Batch Topology Queries

**ID**: REQ-TOPO-017\
**Intent**: Verify topology synchronization, diagnostics, reconciliation, and batch LPM candidate matching at enterprise MDSM scale.\
**Non-goals**: Raw dataset fixture generation rules (`REQ-ITEST-006`).

`TopologyService` SHALL accurately synchronize, diagnose, reconcile, and resolve 7–10-hop cross-domain transit chains, parallel ECMP paths, standby BGP paths, nested `/8`–`/32` longest-prefix-match (LPM) hierarchies, and `20x20+` batch source/destination matrices when driven end-to-end from raw Check Point Management API and gateway CLI routing fixtures.

#### Scenario: SCN-TOPO-017-1 — Cold raw-replay sync, smart-cache reuse, anomaly reconciliation, and administrator annotations

- **GIVEN** the enterprise raw dataset loaded via `FileReplayApiMock` and `FileReplayCliMock`
- **WHEN** cold `refresh_topology(..., collect_routes=True)` runs, followed by `"smart"` / `"cache"` re-runs, diagnostics, reconciliation, `upsert_topology_annotations()`, and `export_topology_prefixes()`
- **THEN** cold sync SHALL populate `CachePort` from raw payloads, and subsequent `"smart"`/`"cache"` runs SHALL make zero `show-gateways-and-servers` or SSH calls while `show-last-published-session` is unchanged
- **AND** diagnostics SHALL detect `not_defined`, `routing_defined_without_routes`, `anti_spoofing_detect_or_off`, and `one_arm_topology` with zero false warnings on internal-only gateways
- **AND** reconciliation SHALL detect `stale_in_topology`, `missing_in_topology`, `interface_mismatch`, `cluster_member_drift`, and `default_route_mismatch`
- **AND** annotations (`standby_dynamic`, `ignore`, `manual`, `confirmed`, `trust_static_topology=False`, `zone`, `site`, `comment`) SHALL govern candidate matching and IPAM export

#### Scenario: SCN-TOPO-017-2 — Deep 7 to 10 hop inter-domain transit chain, ECMP, standby BGP, LPM matryoshka, and 20x20 batch matrix

- **WHEN** `find_affected_gateways()` evaluates a 7–10 hop ECMP/standby-BGP flow (`include_standby=True` vs `False`), nested `/8`–`/32` prefixes, and a `20+ x 20+` batch with nested groups and ranges
- **THEN** it SHALL return all active hops (including both ECMP legs) while filtering standby BGP hops via `include_standby`
- **AND** it SHALL select the exact most-specific interface at every `/8`–`/32` matryoshka level via LPM
- **AND** it SHALL complete the `20+ x 20+` batch from cache within the CI latency budget (< 5.0s) while preserving exact caller input order in `matched_sources` and `matched_destinations`

#### Scenario: SCN-TOPO-017-3 — Targeted single-gateway refresh after raw API and CLI mutation queries only the target gateway

- **GIVEN** a modified raw API/CLI fixture adding a new routed subnet on `target_gateway`
- **WHEN** `refresh_topology(gateways=[target_gateway], collect_routes=True)` runs
- **THEN** replay call counters SHALL confirm only `target_gateway` was queried via Management API and SSH CLI
- **AND** `find_affected_gateways()` SHALL immediately reflect the updated routing graph

### Requirement: Stateful Script Repository and Repository-Mode Run-Script Emulation in FileReplayApiMock

**ID**: REQ-TOPO-018\
**Intent**: Enable offline end-to-end testing of repository-script provisioning, session isolation, and permission enforcement.\
**Non-goals**: General replay CRUD and session emulation (`REQ-ITEST-009`..`REQ-ITEST-014`).

`FileReplayApiMock` SHALL support per-domain repository script CRUD (isolated in uncommitted write sessions until `publish`), reject non-empty `"args"` on repository `run-script` unless `allow_one_time_script=True`, emit zero-argument VSX bundles or parameterized outputs, and optionally encode `"script-body"` as Base64.

#### Scenario: SCN-TOPO-018-1 — End-to-end provisioning and restricted-permission repository execution in FileReplayApiMock

- **GIVEN** `arodonata-collect-routes-v1` provisioned via `ensure_route_collection_script` (invisible to other sessions until `publish`) and `FileReplayApiMock(allow_one_time_script=False, allow_repository_script=True)`
- **WHEN** `collect_gateway_routes(cprid_script_mode="repository")` vs `cprid_script_mode="inline"` runs across cluster and VSX replay fixtures
- **THEN** `"repository"` mode SHALL succeed without `"args"` using `script-type="repository"`, whereas `"inline"` mode SHALL fail with `error_code="repository_script_permission_denied"`

#### Scenario: SCN-TOPO-018-2 — FileReplayApiMock rejects non-empty repository args without one-time permission and emulates R82 Base64 script-body

- **GIVEN** `FileReplayApiMock(allow_one_time_script=False, allow_repository_script=True, encode_repository_script_body_base64=True)`
- **WHEN** callers invoke `run-script` (`script-type="repository"`) with non-empty `"args"` vs omitted `"args"` on a VSX host, and inspect `show-repository-script`
- **THEN** non-empty `"args"` SHALL return HTTP `400` (`err_validation_failed`, `"Insufficient permissions to run this script with arguments."`), omitted `"args"` SHALL succeed emitting the zero-arg VSX bundle, and `show-repository-script` SHALL return Base64-encoded `"script-body"` decoded cleanly by `check_repository_script`

### Requirement: Interface Topology Aggregation and Cached Policy Metadata Enrichment

**ID**: REQ-TOPO-019\
**Intent**: Provide summarized per-interface topology views and enrich cached `get_gateway_topology()` rows with installed policy package metadata.\
**Non-goals**: Flow matching and confidence scoring (`REQ-TOPO-011`..`REQ-TOPO-014`).

`TopologyService.summarize_gateway_interfaces()` SHALL aggregate `GatewayTopologyEntry` rows into `GatewayInterfaceSummary` models preserving zones, anti-spoofing modes, source types, and CIDRs/ranges, while `TopologyService.get_gateway_topology()` SHALL enrich returned entries with `installed_access_policy` and `policy_packages` from cached assets and policy packages.

#### Scenario: SCN-TOPO-019-1 — Interface summary aggregation and get_gateway_topology policy enrichment

- **WHEN** `TopologyService.summarize_gateway_interfaces(entries)` or `client.get_gateway_topology(mgmt_name, domain)` runs on cached topology entries and rulebase/asset snapshots
- **THEN** `summarize_gateway_interfaces` SHALL group rows by `(mgmt_name, domain_name, gateway_uid, interface_name)` and aggregate `topology_zone`, `source_types`, and `cidrs_and_ranges`
- **AND** `get_gateway_topology` SHALL populate `installed_access_policy` and `policy_packages` on each enriched `GatewayTopologyEntry`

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

### Requirement: Domain-Scoped Route Sync Atomicity, VSX Coalescing Isolation, and Manual Prefix Parity

**ID**: REQ-TOPO-021\
**Intent**: Prevent premature whole-domain route freshness stamps, cross-domain VSX coalescing collisions, dropped list next-hops, and swallowed `ServerIdentityError` during topology operations.\
**Non-goals**: Base VSX bundle parsing (`REQ-TOPO-008`) or LPM candidate matching (`REQ-TOPO-011`).

`TopologyService` SHALL propagate `ServerIdentityError` in group enrichment, defer domain-level `("topology", "routes")` sync state until full-domain route collection completes, key repository VSX coalescing by `(mgmt_name, domain_name, node_key)` while preserving upstream errors, unwrap list-valued Gaia/CPMI `next-hop` objects, match space-containing VS names on error markers, and include `disposition="manual"` prefixes in `export_topology_prefixes(include_ignored=True)`.

#### Scenario: SCN-TOPO-021-1 — Full-domain route sync state, VSX domain coalescing, and fail-fast TLS identity propagation

- **GIVEN** a targeted `gateways=[...]` or partial multi-gateway route collection, concurrent VSX domains sharing a chassis, or a `ServerIdentityError` during group enrichment
- **WHEN** `collect_gateway_routes()` or `refresh_topology()` executes
- **THEN** targeted or aborted per-gateway runs SHALL NOT stamp whole-domain `("topology", "routes")` `status="ok"` prematurely
- **AND** repository VSX coalescing SHALL isolate by `(mgmt_name, domain_name, node_key)`, preserve upstream command errors instead of overwriting with `vsx_bundle_missing`, publish `auto`-probed bundles, and propagate `ServerIdentityError`

#### Scenario: SCN-TOPO-021-2 — List-valued next-hops, space-containing VS error markers, and manual prefix export

- **GIVEN** a Gaia/CPMI static route with a list-valued `next-hop`, a VS error marker whose name contains spaces, or `disposition="manual"` topology annotations
- **WHEN** topology normalization, VSX bundle parsing, or `export_topology_prefixes(include_ignored=True)` runs
- **THEN** list-valued `next-hop` entries SHALL be unwrapped, space-containing VS error markers SHALL populate `VsxBundleSlice.error`, and `export_topology_prefixes(include_ignored=True)` SHALL retain all `manual` prefixes and manual-only gateways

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

### Requirement: WriteSession Cache Isolation, Server-Scoped CLI Targets, Canonical Annotations, and Zero-Prefix Routes

**ID**: REQ-TOPO-023\
**Intent**: Prevent uncommitted `WriteSession` overlays from leaking into persistent SQL topology caches, enforce clean-session checks on targeted gateway refreshes, avoid cross-management CLI target leakage, match all canonical annotation IDs, and preserve `/0` default routes.\
**Non-goals**: Coalescing leader error isolation (`REQ-TOPO-022`) or LPM penalty scoring (`REQ-TOPO-010`).

`TopologyService` SHALL skip SQL persistence during active `WriteSession` resolution, enforce clean sessions on targeted refresh, scope CLI target resolution to `gateway_asset.mgmt_name`, match all four canonical IDs in annotations, and preserve zero-length route prefixes.

#### Scenario: SCN-TOPO-023-1 — WriteSession SQL cache isolation, server-scoped CLI targets, canonical annotation IDs, and zero-prefix route normalization

- **GIVEN** an active `WriteSession` during on-demand topology object resolution, a targeted gateway refresh, multi-MDS cluster/VSX assets during `resolve_gateway_cli_targets()`, topology annotations using UID or composite IDs, or a static route with `mask-length: 0`
- **WHEN** topology resolution, targeted refresh, annotation lookup, or normalizer route parsing runs
- **THEN** on-demand object/global resolutions SHALL NOT write to persistent SQL tables under an active `WriteSession`, targeted refresh SHALL call `verify_session_clean()`, CLI targets SHALL be scoped to `gateway_asset.mgmt_name`, annotations SHALL match all 4 canonical keys, and `mask-length: 0` SHALL normalize to prefix `/0`

### Requirement: Read-Only Topology Cache Isolation, Accurate Route Parsing, and Unified Indexing

**ID**: REQ-TOPO-024\
**Intent**: Prevent `mode="cache"` SQL mutations, cold-domain route skips, dropped ECMP/`proto routed` routes, VSX bundle error masking, and drifted topology scoring or index lookups.\
**Non-goals**: Changing default confidence score weights or adding new routing protocols.

Targeted `refresh_topology(mode="cache")` MUST remain strictly read-only, `WriteSession` overlays MUST NOT leak into shared SQL topology tables, `collect_gateway_routes()` MUST hydrate missing requested domains, and single-flight coalescing MUST key on effective `cache_ttl`. CLI/API parsers and scoring MUST preserve ECMP/`proto routed` routes, `group-with-exclusion` `except` members, and same-interface live summaries.

#### Scenario: SCN-TOPO-024-1 — Read-only cache mode, WriteSession isolation, TTL coalescing, and per-domain route hydration

- **GIVEN** targeted `refresh_topology(gateways=..., mode="cache")`, an active `WriteSession` during topology refresh, concurrent callers with differing `cache_ttl`, or a partially cached multi-domain server in `collect_gateway_routes()`
- **WHEN** topology refresh or route collection executes
- **THEN** `mode="cache"` SHALL perform zero SQL writes and shared persistence SHALL ignore uncommitted `WriteSession` overlays
- **AND** single-flight coalescing SHALL isolate distinct `cache_ttl` values while `collect_gateway_routes()` hydrates any uncached requested domain

#### Scenario: SCN-TOPO-024-2 — Multi-line ECMP, Gaia proto routed, upstream bundle errors, and non-default destinations

- **GIVEN** multi-line Linux/Gaia `ip -4 route show` ECMP output, Gaia `clish` `proto routed` routes, a failed VSX `run-script` missing the leader VS, or unresolved/`subnet4`/IPv6 route dictionaries
- **WHEN** route parsers, VSX bundle extractors, or route destination normalizers execute via unified script builders
- **THEN** multi-line ECMP legs and `proto routed` BGP/OSPF upgrades SHALL be preserved, failed `run-script` tasks SHALL NOT be flipped to `success=True`, and non-default unrecognized dicts SHALL return `None` instead of `0.0.0.0/0`

#### Scenario: SCN-TOPO-024-3 — Exclusion groups, same-interface summary scoring, and case-insensitive object lookups

- **GIVEN** a `group-with-exclusion` topology object, static prefixes covered by same-interface summary live routes or wildcard annotations, or mixed-case object references in topology indexing
- **WHEN** topology object expansion, interface scoring, or index lookups run
- **THEN** `group-with-exclusion` `except` members SHALL be excluded from expanded intervals and same-interface covering live routes / wildcard annotations SHALL suppress false conflict penalties
- **AND** all topology object lookups SHALL resolve exact and `.lower()` keys uniformly through decomposed helper functions

### Requirement: Global WriteSession Topology Isolation, Gaia OSPF/Inactive Route Parsing, and Tied ECMP Matching

**ID**: REQ-TOPO-025\
**Intent**: Prevent uncommitted Global WriteSessions from poisoning non-Global SQL topology tables and eliminate Gaia OSPF/ECMP/wildcard-annotation drops.\
**Non-goals**: Changing topology confidence score weights (`REQ-TOPO-013`).

Shared SQL topology refreshes (`apply_overlay=False`) MUST exclude active `WriteSession` domains (including `'Global'`) from live lookups/merges and redact Global SIDs. Gaia `clish` parsing MUST match protocol codes case-sensitively, accept multi-token OSPF/BGP-default codes, and reject inactive `'i'` routes. Reconciliation MUST honor `"*"` annotations across Phases 1–3 and `trust_static_topology=False` in Phase 3, and flow matching MUST keep all tied ECMP interfaces.

#### Scenario: SCN-TOPO-025-1 — Active Global WriteSession does not leak into non-Global SQL topology cache

- **GIVEN** an active uncommitted `WriteSession` on `"Global"` modifying a Global network group referenced by a `"Corp"` gateway
- **WHEN** `refresh_topology(domains=["Corp"], mode="force")` executes with `apply_overlay=False`
- **THEN** shared SQL topology persistence for `"Corp"` SHALL NOT query or merge uncommitted `"Global"` `WriteSession` objects
- **AND** any active `"Global"` `WriteSession` SID SHALL be included in exception redaction lists

#### Scenario: SCN-TOPO-025-2 — Gaia clish parser handles OSPF subtypes and rejects inactive i routes

- **GIVEN** Gaia `clish -c "show route"` output containing `O IA`, `O E1`, `O N2`, `B D`, and lowercase inactive `i` routes
- **WHEN** `parse_clish_show_route()` parses the table
- **THEN** `O IA`/`O E*`/`O N*` routes SHALL be parsed as `ospf_route` and `B D` as `bgp_route`
- **AND** lowercase inactive `i` routes SHALL be ignored rather than ingested as active routes

#### Scenario: SCN-TOPO-025-3 — Wildcard annotations, trust_static_topology=False, and tied ECMP legs are honored

- **GIVEN** an interface-wide `"*"` confirmation/suppression annotation or `trust_static_topology=False`, or a gateway with tied ECMP live routes across `eth1` and `eth2`
- **WHEN** `reconcile_gateway_topology()` or `find_affected_gateways()` runs
- **THEN** Phases 1–3 SHALL honor `"*"` annotations and Phase 3 SHALL honor `trust_static_topology=False`
- **AND** `find_affected_gateways()` SHALL evaluate all tied ECMP live-route interfaces (`eth1` and `eth2`) without alphabetical truncation or false same-prefix self-matches

### Requirement: Broadened Topology SID Scrubbing, Gateway-Wide Annotations, and Strict Bundle Failure Isolation

**ID**: REQ-TOPO-026\
**Intent**: Prevent bare Global WriteSession or cached RO SID leaks across topology/sync error paths, honor gateway-wide ('*', '*') annotations, and prevent failed VSX bundle tasks from flipping followers to success=True.\
**Non-goals**: Changing Gaia route parsing rules (`REQ-TOPO-025`) or topology scoring weights (`REQ-TOPO-010`).

Topology and sync error-redaction paths MUST include both cached read-only SIDs and server-wide active `WriteSession` SIDs (including `'Global'`) in `known_sids`. Gateway-wide `('*', '*')` `TopologyAnnotation` records MUST apply `disposition` and IPAM metadata across candidate matching, reconciliation, and IPAM prefix export. Failed VSX `run-script` tasks with `error_code=None` MUST resolve to `"vsx_bundle_run_failed"` so coalesced followers are never flipped to `success=True`.

#### Scenario: SCN-TOPO-026-1 — Server-wide WriteSession and cached RO SIDs are redacted and failed VSX bundles stay failed

- **GIVEN** an active `'Global'` `WriteSession` or cached read-only SID on `"mds1"`, or a failed VSX bundle script task with `error_code=None` containing a per-VS error marker
- **WHEN** topology refresh, CLI route collection, or `DomainSyncCoordinator` records an error, or `extract_vs_slice_from_bundle()` parses the failed bundle
- **THEN** bare SIDs SHALL be scrubbed from logs, `GatewayCliResult`, `GatewayRouteCollectionStatus`, `DomainSyncFailedEvent`, and `last_error`
- **AND** `extract_vs_slice_from_bundle()` SHALL emit `error_code="vsx_bundle_run_failed"` so follower VSs remain `success=False`

#### Scenario: SCN-TOPO-026-2 — Gateway-wide ('*', '*') TopologyAnnotation disposition and IPAM fields take effect

- **GIVEN** a persisted `TopologyAnnotation` for `gw-dr-1` with default `interface_name="*"` and `cidr_or_range="*"`, `disposition="standby_dynamic"` (or `"ignore"`), and `zone`/`site`/`comment` metadata
- **WHEN** `find_affected_gateways()`, `export_topology_prefixes()`, or `reconcile_gateway_topology()` executes
- **THEN** the gateway-wide disposition and IPAM fields SHALL apply as fallback whenever no more-specific interface or CIDR annotation matches

### Requirement: Persistent Global and Per-Gateway Topology Network Exclusions

**ID**: REQ-TOPO-027\
**Intent**: Allow administrators to exclude global (such as internal Maestro/ElasticXL/VSX SGM `192.0.2.0/24`) and per-gateway IPv4 networks/ranges using CIDR containment across topology inspection, reconciliation, prediction, and IPAM export.\
**Non-goals**: Excluding `0.0.0.0/0` default routes or overriding explicit administrator `disposition="manual"` entries (`REQ-TOPO-010`).

The system SHALL persist `TopologyNetworkExclusion` rules (`scope` in `{"global", "gateway"}`, IPv4 CIDR/range bounds, `enabled`, `comment`) in `arodonata_topology_network_exclusions`, seed `192.0.2.0/24` globally once on table creation without re-seeding after deletion, and filter contained non-manual intervals across `get_gateway_topology()`, `reconcile_gateway_topology()`, `find_affected_gateways()`, and `export_topology_prefixes()`.

#### Scenario: SCN-TOPO-027-1 — Default 192.0.2.0/24 seeds once on creation and supports global and per-gateway CRUD

- **GIVEN** a freshly initialized `DatabaseManager` / `ArodonataClient` cache
- **WHEN** `get_topology_network_exclusions()` is queried, then the default `192.0.2.0/24` global exclusion is deleted or disabled, and `DatabaseManager` re-initializes on the same database
- **THEN** the initial database SHALL contain the enabled global `192.0.2.0/24` exclusion
- **AND** deleting or editing the default exclusion SHALL persist across re-initialization without re-seeding
- **AND** invalid inputs (`*`, malformed CIDRs, IPv6, `0.0.0.0/0`, or gateway-scoped rules missing domain/gateway) SHALL be rejected with `ValidationError`/`ValueError`

#### Scenario: SCN-TOPO-027-2 — CIDR containment filters contained prefixes across topology queries, reconciliation, prediction, and IPAM export

- **GIVEN** an enabled global `192.0.2.0/24` exclusion (matching `192.0.2.0/24` and `192.0.2.2/32`) and a gateway-scoped exclusion `10.99.0.0/16` targeting `gw-a` only, plus `manual` annotation entries and `0.0.0.0/0` default routes
- **WHEN** `get_gateway_topology()`, `reconcile_gateway_topology()`, `find_affected_gateways()`, and `export_topology_prefixes()` run
- **THEN** contained non-manual `192.0.2.0/24` and `192.0.2.2/32` entries SHALL be excluded across all gateways, `10.99.x.x` entries SHALL be excluded only on `gw-a`, while `manual` entries and `0.0.0.0/0` routes SHALL be preserved
- **AND** calling `get_gateway_topology(include_excluded=True)` or `export_topology_prefixes(include_excluded=True)` SHALL return the unexcluded raw entries

### Requirement: Scoped Exclusion Deletion, Gateway-Wide Ignore Precedence, and Uniform CLI SID Redaction

**ID**: REQ-TOPO-028\
**Intent**: Prevent accidental global exclusion wipes, align gateway-wide ignore precedence with SCN-TOPO-026-2, and ensure uniform SID redaction and VSX bundle failure integrity.\
**Non-goals**: Adding IPv6 gateway topology or changing default 192.0.2.0/24 exclusion CIDR values.
Gateway-filtered `delete_topology_network_exclusions()` SHALL preserve global/wildcard exclusions (schema recreation reseeds defaults), gateway-wide `ignore` SHALL suppress `policy_inferred` matching while honoring specific overrides, and gateway CLI execution SHALL scrub active and cached SIDs uniformly, keeping failed VSX bundles failed. Coalescing-leader failure messages SHALL invoke `redact_sid(..., known_sids=...)` unconditionally, redacting header-shaped SIDs even when empty.

#### Scenario: SCN-TOPO-028-1 — Gateway-filtered exclusion deletion preserves global and wildcard exclusions and incompatible recreation reseeds defaults

- **GIVEN** global (`192.0.2.0/24`), wildcard (`mgmt_name="*"`), and gateway-specific exclusions in storage
- **WHEN** `delete_topology_network_exclusions()` is called by gateway filter with `scope=None`, or `arodonata_topology_network_exclusions` is dropped and recreated on schema mismatch
- **THEN** gateway-filtered deletion SHALL delete only matching gateway-scoped records for the specified `mgmt_name` and preserve global and wildcard rows
- **AND** incompatible table recreation SHALL reseed the default global exclusion

#### Scenario: SCN-TOPO-028-2 — Gateway-wide ignore suppresses policy_inferred while honoring more-specific confirmed or manual annotations

- **GIVEN** a gateway carrying both a gateway-wide `('*', '*')` `disposition="ignore"` annotation and a more-specific `confirmed`, `manual`, or `standby_dynamic` interface/CIDR annotation
- **WHEN** `find_affected_gateways()` evaluates candidate impact for a target CIDR
- **THEN** `policy_inferred` matching SHALL remain suppressed while L3 matching honors the more-specific annotation entries
- **AND** gateways with no remaining specific entries SHALL remain excluded

#### Scenario: SCN-TOPO-028-3 — Gateway CLI results scrub active and cached SIDs uniformly and failed VSX bundles never promote followers to success

- **GIVEN** SSH or `cprid` gateway CLI execution when active write or cached SIDs exist, or a failed VSX bundle execution with `error_code=None`
- **WHEN** `execute_gateway_cli()` or `collect_gateway_routes()` returns or coalesces VSX bundle results, including a coalescing-leader flight failure
- **THEN** `stdout`, `stderr`, `error_message`, and `bundle_stdout` SHALL redact both active and cached SIDs uniformly, and the coalescing-leader `error_message` SHALL be passed through `redact_sid(..., known_sids=...)` unconditionally (never skipped when `known_sids` is empty)
- **AND** failed VSX bundle slices SHALL resolve `error_code` to `vsx_bundle_run_failed` (never `vs_context_error`) so coalesced followers remain `success=False`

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

### Requirement: Cross-Domain VSX Target Resolution, VSNext VGW Resilience, and Virtual Switch Exclusion

**ID**: REQ-TOPO-033\
**Intent**: Ensure CLI route collection reaches cross-domain VSX systems and VSNext Virtual Gateways cleanly while ignoring L2-only Virtual Switches.\
**Non-goals**: Reclassifying `Asset` models in cache storage (`REQ-CACHE-029`).

`TopologyService` route target resolution SHALL map cross-domain VSX Virtual Systems onto physical chassis members carrying `node_domain_name` (while keeping `domain_name` as the VS domain), hydrate uncached cross-domain parent domains (`mode="smart"` without whole-MDS scans), route CPRID execution via `node_domain_name` while persisting routes under `domain_name`, handle VSNext SMO/CPRID fallback, and exclude `virtual_switch` assets.

#### Scenario: SCN-TOPO-033-1 — Cross-Domain Legacy VSX CLI Target Resolution

- **GIVEN** a Legacy VSX Virtual System managed in one domain (such as `Dom-App`) whose parent VSX chassis and members reside in another domain (such as `Dom-Core`)
- **WHEN** `resolve_gateway_cli_targets()` or `TopologyService.collect_gateway_routes()` targets the cross-domain Virtual System
- **THEN** CLI targets SHALL resolve to the physical VSX cluster members across domains with `domain_name="Dom-App"` and `node_domain_name="Dom-Core"` rather than falling back to the unroutable Virtual System object

#### Scenario: SCN-TOPO-033-2 — VSNext Virtual Gateway SSH Refusal Handling and Fallback

- **GIVEN** a VSNext Virtual Gateway whose management IP refuses direct SSH port 22 connections because `sshd` runs only on its parent SMO chassis (`VS 0`)
- **WHEN** `TopologyService.collect_gateway_routes()` collects routes for the Virtual Gateway
- **THEN** collection SHALL execute via a configured or discovered parent SMO chassis context when available, or attempt `cprid` `run-script` fallback when `fallback_to_cprid=True`
- **AND** when neither SMO mapping nor `cprid` succeeds, failure diagnostics SHALL surface an actionable VSNext SMO requirement error without leaking secrets

#### Scenario: SCN-TOPO-033-3 — Virtual Switch Exclusion from Topology and Route Collection

- **GIVEN** a Legacy VSX or VSNext `virtual_switch` asset (such as `vsw207`) in a domain inventory
- **WHEN** `TopologyService.refresh_gateway_topology()` or `collect_gateway_routes()` runs for that domain
- **THEN** the `virtual_switch` asset SHALL be excluded from policy-gateway topology extraction and live route collection targets

#### Scenario: SCN-TOPO-033-4 — Cross-domain VSX CPRID executes in physical node domain while persisting routes under VS domain

- **GIVEN** a cross-domain Virtual System in `Dom-App` hosted on a physical VSX chassis in `Dom-Core` whose domain is initially uncached when `collect_gateway_routes(domains=["Dom-App"])` runs
- **WHEN** route collection executes via CPRID in `repository`, `inline`, or `auto` mode
- **THEN** parent-domain hydration SHALL refresh `Dom-Core` (`mode="smart"`) without triggering a whole-MDS scan, and CPRID sessions, `AutoScriptModeResolver`, and `run-script` calls SHALL target `Dom-Core`
- **AND** collected routes, policy metadata, `GatewayRouteCollectionStatus.domain_name`, and `DomainSyncState` SHALL persist under `Dom-App`

### Requirement: Split SSH/CPRID Concurrency and SSH VSX/SMO Bundle Coalescing for Route Collection

**ID**: REQ-TOPO-034\
**Intent**: Ensure route collection achieves full SSH parallelism and single-session VSX/SMO coalescing without altering existing `arodonata-collect-routes-v1` markers or DI contracts.\
**Non-goals**: Changing route text parsers (`REQ-TOPO-031`), `arodonata-collect-routes-v1` marker format (`REQ-TOPO-030`), or `GatewayCliPort` method signatures.

`TopologyService.collect_gateway_routes()` SHALL enforce independent SSH vs. CPRID concurrency limits and coalesce multiple VS/VGW targets sharing a physical VSX or SMO chassis into a single SSH execution flight while preserving the `arodonata-collect-routes-v1` script contract and existing `GatewayCliPort`/`GatewayCliCallable` dependency injection.

#### Scenario: SCN-TOPO-034-1 — Route collection enforces separate SSH and CPRID concurrency limits

- **GIVEN** `gateway_ssh_concurrency=10` and `route_collect_concurrency=2` with mixed SSH-reachable gateways and CPRID-fallback gateways
- **WHEN** `TopologyService.collect_gateway_routes()` executes across the fleet
- **THEN** SSH targets SHALL execute up to `10` concurrent flights without blocking on CPRID's `2`-slot per-MDS limit
- **AND** CPRID fallback targets SHALL remain bounded by `gateway_cprid_concurrency` / `route_collect_concurrency`

#### Scenario: SCN-TOPO-034-2 — Multiple VS or VGW targets coalesce into a single SSH execution per SMO/VSX chassis

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) hosted on one VSX or SMO chassis (`sgsin-vsn8220-78`) with an SSH `GatewayCliPort` active
- **WHEN** `TopologyService.collect_gateway_routes()` runs against those targets
- **THEN** only one SSH CLI execution SHALL be issued against the physical chassis and each VS target SHALL receive its sliced route table cleanly
- **AND** legacy `arodonata-collect-routes-v1` repository scripts SHALL continue parsing without format changes

### Requirement: Domain-Isolated VSX Coalescing Fallback, Fail-Closed Route Outputs, and IPv6 Static-Route Normalization

**ID**: REQ-TOPO-035\
**Intent**: Prevent cross-domain CPRID fallback leakage under VSX/SMO SSH coalescing, prevent empty route outputs from wiping cached live routes, and preserve IPv6 next-hop static routes.\
**Non-goals**: Changing cross-domain SSH read-only coalescing optimization when SSH succeeds (`REQ-TOPO-034`).

`TopologyService` SHALL isolate CPRID fallback execution by `(mgmt_name, normalize_domain_key(node_domain_name), node_key)` whenever cross-domain SSH coalescing falls back to CPRID, fail closed without replacing cached routes when repository `run-script` returns `{}` or VSX CLI output is empty/marker-less, and normalize `ipv6-nexthop`/`ipv6_nexthop` static routes and inline IPv6 objects.

#### Scenario: SCN-TOPO-035-1 — Cross-domain SSH failure falls back to domain-scoped CPRID per follower domain

- **GIVEN** Domain A and Domain B targets coalesced on the same SSH host with distinct CPRID execution domains (`DomA` vs `DomB`), AND cross-domain VSs sharing one physical VSX parent in `Dom-Core`
- **WHEN** SSH fails with a non-identity error and route collection falls back to CPRID
- **THEN** targets with distinct execution domains (`DomA` vs `DomB`) SHALL remain strictly isolated on CPRID fallback without cross-domain fan-out
- **AND** cross-domain VSs sharing the same physical VSX parent in `Dom-Core` SHALL coalesce on the single `(mgmt_name, "dom-core", node_key)` CPRID flight while persisting routes under each VS's own `domain_name`

#### Scenario: SCN-TOPO-035-2 — Empty repository run-script payload and empty/marker-less VSX output fail closed without wiping routes

- **GIVEN** cached live topology routes for a gateway or VSX system and a refresh where repository `run-script` returns `{}` or VSX route output is empty/whitespace or missing `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `TopologyService` collects and reconciles gateway routes
- **THEN** the execution SHALL fail closed (`cprid_empty_payload` or `route_output_malformed`) and increment failed gateway counts
- **AND** `replace_domain_topology()` SHALL NOT wipe previously cached live routes for that gateway

#### Scenario: SCN-TOPO-035-3 — VSX IPv6 static routes with ipv6-nexthop keys and inline IPv6 objects hydrate cleanly

- **GIVEN** a VSX `show-generic-objects` static-route payload specifying `ipv6-nexthop` / `ipv6_nexthop` or inline `ipv6_address` / `subnet6` / `ipv6-address-first..last` fields
- **WHEN** topology normalizer and `_unpack_topology_raw_object()` process the payload
- **THEN** the IPv6 static route and inline IPv6 object bounds SHALL be preserved accurately without being silently dropped

### Requirement: Optional Internal Supernet Prefix-Length Filtering on find_affected_gateways

**ID**: REQ-TOPO-036\
**Intent**: Allow downstream topology predictors (such as `FPCR_v2`) to suppress overly broad internal IPv4 supernets during `find_affected_gateways()` without shallow-copying private `client._topology_service` or monkey-patching `_cache`.\
**Non-goals**: Changing default `find_affected_gateways()` behavior when `min_internal_prefix_len` is `None` (`REQ-TOPO-007`) or introducing redundant overlapping boolean flags such as `static_only`.

`ArodonataClient.find_affected_gateways()` and `TopologyService.find_affected_gateways()` SHALL accept an optional keyword-only `min_internal_prefix_len: int | None = None` (`0..32`, rejecting `bool` or out-of-range values with `ValidationError`). When set, internal IPv4 entries broader than `min_internal_prefix_len` SHALL be excluded prior to matching while `external` (`0.0.0.0/0`), non-internal zones, and IPv6 entries SHALL remain preserved.

#### Scenario: SCN-TOPO-036-1 — min_internal_prefix_len filters broad internal IPv4 supernets while preserving external 0.0.0.0/0 and specific internal subnets

- **GIVEN** a gateway with a broad internal IPv4 CIDR (`10.0.0.0/8`), a broad internal IPv4 range (`10.0.0.0-10.255.255.255`), a specific internal IPv4 subnet (`10.20.30.0/24`), and an external default entry (`0.0.0.0/0`, `topology_zone="external"`)
- **WHEN** a caller invokes `client.find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False, include_policy_inferred=False, min_internal_prefix_len=16)`
- **THEN** both the `10.0.0.0/8` CIDR and the `10.0.0.0-10.255.255.255` range SHALL be excluded based on address span while `10.20.30.0/24` and `external` `0.0.0.0/0` SHALL remain eligible
- **AND** calling `find_affected_gateways()` with `min_internal_prefix_len=None` (default) SHALL preserve prior behavior unchanged

#### Scenario: SCN-TOPO-036-2 — Invalid min_internal_prefix_len values fail closed with ValidationError

- **WHEN** a caller passes `min_internal_prefix_len=-1`, `min_internal_prefix_len=33`, or a boolean (`True`/`False`) to `find_affected_gateways()`
- **THEN** the call SHALL raise `ValidationError` fail-closed before reading or matching topology entries

### Requirement: Algebraic AddressSpan, Topology Enums, Strict Entry Validation, and IPv6 Canonicalization

**ID**: REQ-TOPO-037\
**Intent**: Replace unvalidated integer interval bounds and inconsistent IPv6 normalization with closed algebraic types and strict Pydantic post-init validation while preserving all downstream `FPCR_v2` / `MMP_v2` schemas and `SCN-TOPO-027-1`.\
**Non-goals**: Changing `GatewayTopologyEntry` JSON field names, adding new entries to `DEFAULT_TOPOLOGY_EXCLUDED_CIDRS`, or breaking `typing.get_args(...)` on existing `Literal` aliases.

Arodonata MUST expose validated `AddressSpan` (aliased as `IPInterval`), `AddressFamily`, and closed topology `StrEnum` kinds compatible with existing `Literal` types and `STATIC_TOPOLOGY_SOURCES`. `GatewayTopologyEntry` MUST auto-derive `prefix_len` for IPv6/ranges when omitted and reject `bool`, inverted bounds, out-of-range integers, or family mismatches. Annotations, exclusions, and lookups MUST strip `%scope` and canonicalize IPv6 while keeping `len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1`.

#### Scenario: SCN-TOPO-037-1 — AddressSpan invariants and topology enum compatibility

- **WHEN** callers construct `AddressSpan` (or `IPInterval`) with valid IPv4/IPv6 bounds and invoke `.contains()`, `.overlaps()`, `.span_len()`, or `.is_default_route()`
- **THEN** all operations SHALL enforce matching address families and reject `bool`, `lo > hi`, out-of-range addresses, or invalid `prefix_len` with `ValidationError`
- **AND** `AddressFamily` and the eight topology `StrEnum`s SHALL remain 100% compatible with existing `Literal` aliases, `sorted(STATIC_TOPOLOGY_SOURCES)`, and JSON schemas

#### Scenario: SCN-TOPO-037-2 — GatewayTopologyEntry auto-derives IPv6 and range prefix_len and validates bounds

- **WHEN** `GatewayTopologyEntry` is instantiated without explicit `prefix_len` for an IPv6 CIDR/range or IPv4 range
- **THEN** `prefix_len` SHALL auto-derive using `128` bits for IPv6 and `32` bits for IPv4 rather than defaulting to `32`
- **AND** `bool` fields, `ip_first_int > ip_last_int`, out-of-range integers, or IPv4/IPv6 family mismatches SHALL raise a validation error

#### Scenario: SCN-TOPO-037-3 — Annotations and exclusions strip scope IDs and canonicalize IPv6 without altering default exclusions

- **GIVEN** a `TopologyAnnotation` or `TopologyNetworkExclusion` with non-canonical IPv6 (`"2001:0db8::/32"` or `"fe80::1%eth0"`)
- **WHEN** persisted, indexed, or matched via `_lookup_topology_annotation`
- **THEN** `%scope` suffixes SHALL be stripped and IPv6 CIDRs/ranges SHALL canonicalize (`"2001:db8::/32"`) so expanded and compressed forms match identically
- **AND** `DEFAULT_TOPOLOGY_EXCLUDED_CIDRS` SHALL continue seeding exactly one default exclusion (`len == 1`)

### Requirement: Dual-Stack Flow Isolation, Symmetric ECMP/External Scoring, and IPv6 Prefix Filtering

**ID**: REQ-TOPO-038\
**Intent**: Close cross-family one-arm policy leaks, string-tie ECMP self-matches, asymmetric static/external tie collapsing, and missing IPv6 supernet / `bool` guards in `find_affected_gateways()`.\
**Non-goals**: Changing `min_internal_prefix_len` (`0..32`) semantics (`REQ-TOPO-036`) or altering confidence weight defaults.

`find_affected_gateways()` MUST isolate one-arm inference by `ip_version`, suppress same-interval ECMP self-matches by `(ip_version, lo, hi)`, keep all tied ECMP interfaces across all sources, and emit all tied external fallback interfaces deterministically. It SHALL accept `min_internal_ipv6_prefix_len: int | None = None` (`0..128`, rejecting `bool`, preserving `external ::/0`) and reject `bool` for `min_confidence` and `cache_ttl` with `ValidationError`.

#### Scenario: SCN-TOPO-038-1 — One-arm policy inference isolates address families and ECMP self-match compares interval bounds

- **WHEN** a one-arm gateway evaluates dual-stack sources/destinations against rules or an ECMP tie mixes CIDR `10.0.0.0/24` and range `10.0.0.0-10.0.0.255` across identical interfaces
- **THEN** `_infer_one_arm_policy_flows` SHALL skip pairs with `dst_ep.ip_version != src_ep.ip_version`
- **AND** `_match_l3_cross_interface_flows` SHALL suppress ECMP self-matches whenever source and destination intervals share the same `(ip_version, lo, hi)` bounds

#### Scenario: SCN-TOPO-038-2 — min_internal_ipv6_prefix_len and bool validation on find_affected_gateways

- **WHEN** `find_affected_gateways()` is invoked with `min_internal_ipv6_prefix_len` in `0..128` (or `bool`/out-of-range values for `min_internal_ipv6_prefix_len`, `min_confidence`, or `cache_ttl`)
- **THEN** internal IPv6 entries broader than `min_internal_ipv6_prefix_len` SHALL be excluded while `external ::/0` and IPv4 entries remain eligible
- **AND** `bool` or out-of-range inputs on `min_internal_ipv6_prefix_len`, `min_confidence`, or `cache_ttl` SHALL fail closed with `ValidationError`

#### Scenario: SCN-TOPO-038-3 — Symmetric ECMP tie preservation and deterministic multi-external fallback

- **WHEN** multiple internal interfaces tie at the best `(tier, is_ext, best_span, -best_plen, -conf)` rank (including static/VS routes) or multiple external interfaces qualify in fallback
- **THEN** all tied internal candidates SHALL be returned sorted deterministically by `interface_name`
- **AND** all tied external fallback candidates not already matched internally SHALL be returned deterministically sorted by `(interface_name, cidr_or_range, source_ref)`

### Requirement: Dual-Stack Normalization, Per-AF Route Quotas, Per-AF Reconciliation, and Refresh Error Propagation

**ID**: REQ-TOPO-039\
**Intent**: Eliminate IPv6 metadata drops, `%scope` leaks, IPv4-vs-IPv6 `max_routes` starvation, false cross-AF reconciliation drift, and silent route-collection errors in full `refresh_topology()`.\
**Non-goals**: Changing OS shell script markers in `route_scripts.py` or introducing global external exclusions in `DEFAULT_TOPOLOGY_EXCLUDED_CIDRS`.

Topology extraction and CLI parsers MUST strip `%scope` before IPv6 parsing, handle `prefix-length6`/`ipv6-prefix-length` and CIDR in `ipv6-address`, retain dual-stack inline `specific-network`, filter unroutable IPv6 (`fe80::/10`, `ff00::/8`, `::1/128`, `::/128`) at extraction, parse `::` as `::/0`, enforce per-family `max_routes` quotas, emit IPv6 metadata cleanly, reconcile per `ip_version`, and report `failed_gateways > 0` on full `collect_routes=True` refreshes.

#### Scenario: SCN-TOPO-039-1 — Static IPv6 normalization, dual-stack inline specific-network, and non-routable IPv6 filtering

- **GIVEN** Check Point interface payloads with `fe80::1%eth0`, `prefix-length6`/`ipv6-prefix-length`, CIDR-suffixed `ipv6-address`, snake_case inline group members, or dual-stack inline `specific-network` dicts
- **WHEN** `_normalize_interface`, `_unpack_topology_raw_object`, and static extraction process the payloads
- **THEN** `%scope` SHALL be stripped before IPv6 parsing, both IPv4 and IPv6 inline CIDRs SHALL be retained, and `fe80::/10`, `ff00::/8`, `::1/128`, and `::/128` (excluding `::/0`) SHALL be filtered out

#### Scenario: SCN-TOPO-039-2 — CLI IPv6 default routes, per-family max_routes quotas, and interface_ipv6 population

- **WHEN** `parse_ip_route_show`, `parse_clish_show_route`, `parse_combined_cli_routes_with_status`, and `routes_to_topology_entries` process IPv4 + IPv6 tables exceeding `max_routes` on IPv4 alongside `::` or `default dev eth0`
- **THEN** bare `"::"` SHALL parse as `::/0`, `default dev eth0` SHALL honor `default_ip_version`, IPv4 and IPv6 SHALL each receive independent `max_routes` quotas without IPv4 starving IPv6, and `ip_version=6` entries SHALL carry `interface_ipv6` / `interface_ipv6_mask_length` without IPv4 metadata

#### Scenario: SCN-TOPO-039-3 — Per-AF static-vs-live reconciliation and full refresh_topology failure propagation

- **WHEN** a gateway has static IPv4 + IPv6 topology with only IPv4 live routes collected, or `refresh_topology(..., collect_routes=True)` / `stream_refresh_topology(..., collect_routes=True)` encounters `failed_gateways > 0`
- **THEN** reconciliation SHALL compare static vs live entries per `ip_version` and SHALL NOT mark static IPv6 entries `stale_in_topology` when no IPv6 routes were collected
- **AND** `RefreshOutcome.failed_domains` (and streaming failure events) SHALL record redacted domain errors whenever `failed_gateways > 0`

### Requirement: TopologyService Class Contract v2, ADR-009, and Hypothesis Property Oracles

**ID**: REQ-TOPO-040\
**Intent**: Lock topology layer boundaries, IPv6/interval algebra, parser resilience, and SID/delete safety behind a machine-checked v2 class contract and executable Hypothesis property oracles.\
**Non-goals**: Requiring live Check Point lab hardware in offline property suites (`tests/property/`).

`TopologyService` SHALL be governed by `openspec/contracts/TopologyService.yaml` (v2 schema with `concurrency`, `guarantees`, `enforces`, and forbidden layer imports) and `ADR-009`, declaring `INV-TOPO-001` through `INV-TOPO-005` (`check_kind: property`). Every invariant MUST be verified in `tests/property/test_topology_invariants.py`, including an exact 64-address point-set oracle on `/26` IPv4 and `/122` IPv6 spaces, 128-bit SQLite round-trips, parser fuzzing, and SID/bounds safety.

#### Scenario: SCN-TOPO-040-1 — TopologyService v2 contract, ADR-009, and exact 64-address point-set / AF-isolation oracles

- **WHEN** `scripts/check_contracts.py` validates `openspec/contracts/TopologyService.yaml` and Hypothesis runs `tests/property/test_topology_invariants.py`
- **THEN** all `INV-TOPO-001..005` markers SHALL trace to `tests/property/test_topology_invariants.py` and `TopologyService` SHALL contain zero forbidden imports
- **AND** `_is_range_covered_by_intervals`, `_subtract_int_intervals`, `group-with-exclusion`, and `_locate_intervals_on_gateway` SHALL match exact 64-address point-set oracles on `10.0.0.0/26` and `2001:db8::/122`, with zero cross-AF, same-interface, external-external, or self-match flows

#### Scenario: SCN-TOPO-040-2 — 128-bit SQLite round-trip, route parser fuzzing, and SID/validation safety oracles

- **WHEN** Hypothesis fuzzes 128-bit IPv6 persistence through `SqlCacheAdapter`, mixed valid/malformed CLI route strings, SID-bearing CLI results, `find_affected_gateways` parameter bounds, and unfiltered delete calls
- **THEN** values `> 2^63 - 1` up to `ffff:...:ffff/128` SHALL round-trip identically via SQLite with `ip_first_int IS NULL` for IPv6 and canonicalized annotations/exclusions
- **AND** parsers SHALL raise zero unhandled exceptions, preserve IPv6 under IPv4 overflow, scrub SIDs from `GatewayCliResult`/`GatewayRouteCollectionStatus`, and fail closed on invalid bounds or unfiltered deletes

### Requirement: Sub-Quadratic Topology Reconciliation Indexing and Non-Blocking CPU Offload

**ID**: REQ-TOPO-041\
**Intent**: Eliminate O(S * R) reconciliation hotspots and prevent large topology or CLI route workloads from blocking single-worker asyncio event loops while preserving exact interval semantics and deterministic ordering.\
**Non-goals**: Changing discrepancy schemas, confidence weights, or public TopologyService method signatures.

Topology reconciliation SHALL use O(N log N) dual-stack merged-interval indexing (`MergedIntervalIndex`) and a static binary interval tree (`ContainingIntervalIndex`) preserving `route_by_if` order, achieving O((S + R) log(S + R) + K log R) in Phases 2–4 while keeping `reconciler.py` and `_interval_index.py` `<= 700 LOC`. Aggregate Phases 1–3 (`>= 256` entries) and CLI parsing (`>= 32,768` chars) SHALL offload to a lazy 2-worker `ThreadPoolExecutor`.

#### Scenario: SCN-TOPO-041-1 — Indexed reconciliation and interval structures match brute-force oracles across IPv4 and IPv6

- **GIVEN** dual-stack IPv4/IPv6 static and live route entries including adjacent CIDRs, `/0`, `/32`, `/128`, duplicates across interfaces, and `vpn-domain`
- **WHEN** `MergedIntervalIndex`, `ContainingIntervalIndex`, and indexed reconciliation run in `tests/property/test_topology_interval_index.py`
- **THEN** `covers`, `overlaps`, containing matches (including `other_if_matches[0]` order), and discrepancies SHALL match linear/brute-force oracles 100%

#### Scenario: SCN-TOPO-041-2 — Large-scale reconciliation scales sub-quadratically and offloads heavy parsing and Phases 1–3 off the event loop

- **GIVEN** a gateway with `2,000` static entries and `5,000` live routes (or many sub-threshold gateways totaling `>= 256` entries), or CLI stdout `>= 32,768` chars
- **WHEN** `reconcile_gateway_topology()` or `collect_gateway_routes()` runs
- **THEN** reconciliation SHALL finish in `< 0.5s` (`< 2.5s` under coverage) with bounded node-visit / `1x`-vs-`4x` scaling, heavy parsing and aggregate Phases 1–3 SHALL execute on the lazy dedicated executor, and `reconciler.py` and `_interval_index.py` SHALL stay `<= 700 LOC`

### Requirement: Targeted BFS Object Loading Across Topology Operations

**ID**: REQ-TOPO-042\
**Intent**: Bound topology refresh, diagnostics, fallback extraction, and policy-rule matching memory to `O(referenced)` objects on large MDSMs.\
**Non-goals**: Database schema migration or cross-CMA `Global` deduplication (deferred to Wave 4B).

`TopologyService` SHALL NEVER execute unfiltered whole-domain object cache reads during topology refresh, diagnostics, fallback extraction, or policy-rule matching (`find_affected_gateways` / `reconcile_gateway_topology`). It MUST load only referenced seed objects and transitive members via chunked (`<= 500`) case-insensitive cache+`WriteSession` lookups, and bypass `arodonata_objects` on `mode="force"`.

#### Scenario: SCN-TOPO-042-1 — All five topology entry points enforce filtered cache queries and force refresh skips object cache

- **GIVEN** a multi-domain cache with an assertion spy wrapping `get_objects()` that raises `AssertionError` on any call lacking a non-empty `uids` or `names` filter
- **WHEN** `stream_refresh_topology(mode="force")`, `stream_refresh_topology(mode="smart")`, targeted `refresh_topology(gateways=...)`, `get_topology_diagnostics()`, policy-rule matching in `find_affected_gateways()`, and cold-topology fallback execute
- **THEN** zero unfiltered `get_objects()` calls SHALL occur across all five entry points
- **AND** `mode="force"` topology refresh SHALL execute zero `get_objects()` reads against `arodonata_objects`
- **AND** passing `objects=None` with `force_object_refresh=True` and `allow_live_detail=False` SHALL fail closed with `ValidationError`

#### Scenario: SCN-TOPO-042-2 — Scale test bounds hydrated objects and peak memory on domains with 20000+ hosts

- **GIVEN** a domain cache holding `20,000+` unrelated `host` objects and gateways referencing ~20 `"specific"` and `vpn-domain` objects
- **WHEN** topology extraction or `get_topology_diagnostics()` executes
- **THEN** the count of hydrated `CPObject` instances SHALL stay `O(referenced)` rather than `O(domain_size)`
- **AND** peak `tracemalloc` allocation during the operation SHALL remain strictly below `25 MB`

#### Scenario: SCN-TOPO-042-3 — Targeted cache BFS handles case-insensitive refs, WriteSession overlays, composite IDs, and 500-item SQLite chunking

- **GIVEN** cached local and `"Global"` objects referenced by mixed-case names, UIDs, composite `id`/`object_id` strings, active `WriteSession` upserts/deletions, and groups expanding past `500` referenced objects on SQLite
- **WHEN** targeted topology resolution expands transitive `members` and `group-with-exclusion` `include`/`except` references
- **THEN** case-insensitive matches, local-over-Global precedence, and uncommitted `WriteSession` creations/edits/deletions SHALL apply before treating any reference as missing
- **AND** queries exceeding `500` items SHALL chunk into batches of `<= 500` without hitting SQLite's `999` bind-parameter limit

#### Scenario: SCN-TOPO-042-4 — Policy rulebase matching hydrates only referenced rule objects and incrementally loads new endpoint seeds

- **GIVEN** a domain rulebase snapshot containing `Any`/`Original` sentinels, inline IP/CIDR literals, named network/group rule targets, and `install_on` object references
- **WHEN** policy-rule matching loads the domain object index and later receives additional endpoint `seed_terms`
- **THEN** only non-`Any`/non-`Original`/non-IP rule references and unresolved `seed_terms` SHALL be queried from cache
- **AND** repeated index lookups with new `seed_terms` SHALL incrementally hydrate only the newly requested terms

### Requirement: Singular-First Typed Name Lookup and Bounded show-objects Fallback

**ID**: REQ-TOPO-043\
**Intent**: Prevent substring `show-objects` queries from triggering multi-page full-object downloads during on-demand topology name resolution on large domains.\
**Non-goals**: UID-based `show-object` lookup ordering (`REQ-TOPO-004`) or CPCRUD cold-cache fallback (`REQ-CPCRUD-004`).

When resolving a topology object reference by name via the Management API, `TopologyService` SHALL first query exact typed commands (`show-group`, `show-network`, `show-address-range`, `show-host`, `show-group-with-exclusion`) with `details-level="full"`. Universal `show-objects` SHALL run strictly as a last-resort fallback with `details-level="standard"`, early stop on exact match, and a `5`-page cap, followed by one `show-object(uid=..., details-level="full")` fetch.

#### Scenario: SCN-TOPO-043-1 — Name resolution hits exact typed singular commands before universal show-objects

- **GIVEN** a gateway referencing a named network, host, range, or group that is absent from cache
- **WHEN** `TopologyService` resolves that name on demand against `FileReplayApiMock`
- **THEN** it SHALL query `show-group`, `show-network`, `show-address-range`, `show-host`, and `show-group-with-exclusion` with `details-level="full"` before calling `show-objects`
- **AND** universal `show-objects` SHALL NOT be called when an exact typed command succeeds

#### Scenario: SCN-TOPO-043-2 — Rare-type or case-mismatched name falls back to bounded standard show-objects with early stop and single full show-object

- **GIVEN** a topology reference matching a rare object type or case-mismatched name not returned by exact typed singular commands across multiple `show-objects` pages
- **WHEN** `TopologyService` falls back to `show-objects`
- **THEN** `show-objects` SHALL run with `details-level="standard"`, stop early as soon as an exact name match is found, and never exceed `5` pages
- **AND** the matched object's UID SHALL then be fetched once via `show-object(uid=..., details-level="full")`
- **AND** hitting the `5`-page cap without a match (`paging_limit_exceeded`) SHALL emit a structured warning without negative caching, while `ServerIdentityError`, auth, session, and transport errors SHALL propagate

### Requirement: Reconciler Routing-Defined vs Undefined Interface Split and Actionable Report Helpers

**ID**: REQ-TOPO-044\
**Intent**: Split routing-defined vs undefined reconciliation and expose non-breaking actionable report helpers.\
**Non-goals**: Changing Pydantic serialization schemas or removing `resolved_by_routing` from `discrepancies`.
Only non-external routing-defined interfaces SHALL emit `resolved_by_routing` (`info`); undefined or external ones MUST emit `missing_in_topology`. In static-vs-live reconciliation, only full-span default routes (prefix_len 0) SHALL be skipped on `topology_zone="external"` entries; non-default live routes there SHALL proceed through static coverage and annotation suppression. `is_actionable`, `actionable_discrepancies`, and `active_discrepancies_count` SHALL be `@property` accessors.

#### Scenario: SCN-TOPO-044-1 — Routing-defined interfaces emit resolved_by_routing while undefined, empty, missing, and external interfaces emit missing_in_topology

- **GIVEN** a policy-enforcing gateway with cached live routes across interfaces configured as `network defined by routing`, `defined by routes`, `not defined`, empty `behind_mode`, missing in SmartConsole, and `is_external=True` with stale `behind_mode`, where the external-interface live route genuinely carries `topology_zone="external"` and a non-default prefix, plus a separate full-span `0.0.0.0/0` live route tagged `topology_zone="external"`
- **WHEN** `reconcile_gateway_topology()` executes
- **THEN** only the non-external `network defined by routing` and `defined by routes` interfaces SHALL emit `resolved_by_routing` (`severity="info"`, `is_actionable=False`)
- **AND** `not defined`, empty, missing, and `is_external=True` interfaces SHALL emit `missing_in_topology` (`severity="warning"`, `is_actionable=True`, or `severity="info"` / `is_actionable=False` when suppressed by annotation or `trust_static_topology=False`)
- **AND** the non-default external-interface live route SHALL reach the same-interface static coverage check and emit `missing_in_topology` (unless covered by a same-interface static interval – the extractor's full-span `external_interface` entries keep properly modeled gateways quiet), while the full-span external `0.0.0.0/0` route SHALL remain skipped in this phase (handled exclusively by the default-route phase)

#### Scenario: SCN-TOPO-044-2 — Actionable discrepancy helpers filter non-actionable items without altering Pydantic serialization

- **GIVEN** a `TopologyReconciliationReport` containing `resolved_by_routing`, suppressed `info` discrepancies, and unsuppressed `warning` discrepancies
- **WHEN** callers inspect `report.actionable_discrepancies`, `report.active_discrepancies_count`, `model_dump()`, and `model_json_schema()`
- **THEN** `report.discrepancies` SHALL retain `resolved_by_routing`, `report.actionable_discrepancies` SHALL contain only unsuppressed non-`info` non-`resolved_by_routing` items, and `report.active_discrepancies_count` SHALL equal `len(report.actionable_discrepancies)`
- **AND** `model_dump()` and `model_json_schema()` keys on `TopologyDiscrepancy` and `TopologyReconciliationReport` SHALL remain unchanged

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
