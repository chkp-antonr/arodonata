# Proposal

## Why

Live read-only verification against the multi-version Check Point `IL-POC` Topology Lab (`mds6a`/`mds6b`/`mlm6` R82.20 HA, Standalone R81.20/R82/R82.20, ClusterXL R82.10, Legacy VSX R82, ElasticXL R82.10, and ElasticXL+VSNext R82.20) exposed several silent correctness failures and coverage gaps across `arodonata_v2`. Most critically:

1. **VSX/VSNext live route collection silently returns VS 0 routes for every Virtual System** because `build_route_collection_repository_script()` pipes `_vs_list` into `while ... read`, running `vsenv` inside a Bash subshell while Check Point's `/etc/profile.d/vsenv.sh` calls `vsset $$ $VSID` (which mutates the parent shell's network namespace rather than the subshell), and because route scripts do not source `/etc/profile.d/vsenv.sh` before checking `command -v vsenv` on non-login SSH shells.
2. **All VSX/VSNext dynamic routes (OSPF/BGP) are misclassified as static routes**, because Gaia `routed` installs dynamic routes in Linux with `proto 7` (unmapped in `route_parsers.py`) while route collection scripts skip `clish -c "show route"` for `vsid > 0`. Meanwhile, Legacy VSX internal cluster kernel subnets (`192.168.196.0/28..48/28`, `fd9a::1ffe::/112`) and non-data loopbacks/sync/IPC/mgmt-switch interfaces (`loop00`, `Sync`, `eth*-Sync`, `cpfifo_*`, `br500`, `wrpj*`, `(S)` sync interfaces, `VSID 500`) pollute topology.
3. **End-to-end IPv6 topology is completely uncollected, unpersisted, and unsearchable**, causing `find_affected_gateways()` to return zero candidates on all IPv6 multi-hop, dual-stack IPv6, and NAT64/NAT46 lab flows.
4. **Cross-domain Legacy VSX Virtual Systems and VSNext Virtual Gateways lack executable CLI targets**: cross-domain `CpmiVsClusterNetobj` assets have `parent_asset_id=None` while `vs_slot_obj` stubs hold the chassis link in another domain; VSNext Virtual Gateways appear as unlinked `simple-gateway` objects (`hardware="Open server"`) whose direct IPs return TCP `Connection refused` on SSH port 22 because `sshd` runs exclusively on the SMO chassis (`VS 0`).
5. **Asset classification, HA Dual-MDS sync, and replay fixtures diverge from live R81.20–R82.20 behavior**: `ElasticXL` has `platform_family="unknown"`; L2-only Legacy VSX Virtual Switches (`vsw207`) are flagged as firewall policy targets; Domain Log Servers (`*_dls` with `secondary=True`) are misclassified as `management_server`; `show-mdss` nested `CPVersion` dicts are not normalized; configuring HA MDS peers (`mds6a,mds6b`) in `MGMT_SERVERS` duplicates every domain and triggers Check Point's 70s login rate-limit; and `arodonata.testing` replay fixtures omit these real shapes.

## What Changes

- **VSX Netns-Safe Collection & Multi-Version CLI Parsing**:
  - Source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when readable in route collection scripts, remove pipeline subshells around `vsenv`, restore `vsenv 0` on script exit, collect `clish -c "show route"` and `clish -c "show ipv6 route"` inside L3 VS contexts (`vsid > 0`, skipping Virtual Switches / `VSID 500`), and prefer `clish` over `gclish` on ElasticXL SMO.
  - Map Gaia Linux `proto 7` accurately without misclassifying logical static routes as connected, prefer `clish` protocol tags (`S`, `O`, `O E`, `B`, `C`) over `ip route`, handle R81.20 (`via 0.0.0.0`, `age`), R82+ (`cost None`, `active age`), wrapped interface comments, wrapped two-line IPv6 BGP peer output, and `gclish` SGM headers, and filter loopbacks (`loop*`), sync/IPC/mgmt-switch plumbing, and Legacy VSX kernel-only internal subnets.
- **Dual-Stack IPv4/IPv6 Topology Schema, Extraction, Exclusions, and Flow Matching**:
  - Extend `GatewayTopologyEntry`, `TopologyNetworkExclusion`, `ParsedCliRoute`, and SQLite/PostgreSQL tables (`arodonata_gateway_topology`, `arodonata_topology_network_exclusions`) with `ip_version` (`4` or `6`), IPv6 interface metadata, and fixed-width 128-bit hex range bounds (`ip_first_hex`/`ip_last_hex`) alongside nullable IPv4 `BigInteger` bounds.
  - Partition LPM, static extraction (`specific` IPv6 objects, VSX IPv6 static routes, external `::/0`), live IPv6 CLI routes, exclusions, reconciliation, diagnostics, and `find_affected_gateways()` matching strictly by `ip_version` (supporting IPv6, dual-stack IPv6, and NAT64 destination prefixes).
- **Cross-Domain VSX, VSNext VGW, and Asset Normalization**:
  - Classify `hardware="ElasticXL"` as `platform_family="elasticxl"`, Domain Log Servers (`logging-and-status=True`, `network-policy-management=False`) as `asset_role="log_server"` regardless of `secondary=True`, L2-only Legacy VSX Virtual Switches as `asset_role="virtual_switch"` (`is_policy_target=False`, excluded from topology indexing and route collection), and nested `CPVersion` dicts as string versions.
  - Reconcile standalone `vs_slot_obj` cross-domain references in `VSXRelationshipManager` and `resolve_gateway_cli_targets()`, and support VSNext Virtual Gateway collection via SMO chassis mapping or `cprid` `run-script` fallback when direct SSH refuses port 22.
- **HA Dual-MDS Deduplication & Replay Fixture Fidelity**:
  - Deduplicate active domain ownership across HA MDS peer entries when running unscoped (`mgmt_name=None`) multi-server discovery/sync while keeping explicit `show-global-domain` payloads (`{"name": "Global", ...}`).
  - Update `arodonata.testing` replay dataset and `FileReplayApiMock` to emulate all observed live-lab API/CLI shapes and fix `examples/03_gateway_relationships.py` handling of empty `EXAMPLE_DOMAIN=""`.

## Capabilities

### New Capabilities

### Modified Capabilities

- `gateway-topology`: VSX netns-safe bundle scripts, `vsenv.sh` sourcing, L3 VS `clish` collection, `proto 7` + R81.20/R82+ CLISH/BGP/`gclish` parsing, non-data interface and VSX internal kernel subnet filtering, dual-stack IPv4/IPv6 topology persistence/extraction/exclusions/matching, cross-domain VSX target resolution, VSNext VGW resilience, and Virtual Switch exclusion.
- `cache-and-sync`: `elasticxl` platform classification, `virtual_switch` non-policy-target role, `*_dls` `log_server` classification fix, nested `CPVersion` dict normalization, and cross-domain `vs_slot_obj` reconciliation.
- `sessions-and-mdm`: HA Multi-MDS peer domain deduplication during unscoped multi-server sync and strict non-empty `show-global-domain` selector contract.
- `integration-testing-and-examples`: Realistic multi-version Check Point API and CLI fixtures in `arodonata.testing` (`FileReplayApiMock`, replay dataset generator), `show-global-domain` selector enforcement, and `examples/03_gateway_relationships.py` empty `EXAMPLE_DOMAIN=""` normalization.

## Impact

- **Core Topology & Assets**: `src/arodonata/core/models/topology.py`, `src/arodonata/core/models/assets.py`, `src/arodonata/core/services/_asset_linking.py`, `src/arodonata/core/services/topology/{_shared,_exclusions,normalizer,extractor,scoring,flow_matching,diagnostics,reconciler,route_scripts,route_parsers,route_executor,route_collection,service}.py`.
- **Sessions, Domains & Config**: `src/arodonata/core/config.py`, `src/arodonata/core/services/_domain_discovery.py`, `src/arodonata/core/services/domain_service.py`.
- **Storage Adapters & Schema Auto-Migration**: `src/arodonata/adapters/storage/tables.py`, `src/arodonata/adapters/storage/cache/mappers.py`, `src/arodonata/adapters/storage/cache/topology.py` (new columns/indexes trigger `arodonata_schema_version` auto-migration).
- **Testing & Examples**: `src/arodonata/testing/*`, `tests/unit/*`, `examples/03_gateway_relationships.py`, plus `uv run python docs/scripts/build_notebooklm_docs.py` after `openspec/specs/` sync.
