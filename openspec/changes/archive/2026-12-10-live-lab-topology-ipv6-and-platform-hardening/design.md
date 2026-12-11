# Design

## Context

See `proposal.md` for live-lab motivation. The current codebase exhibits concrete structural assumptions verified directly against source and live `IL-POC` captures:

- **Route scripts (`src/arodonata/core/services/topology/route_scripts.py`)**: `build_route_collection_repository_script()` iterates Virtual Systems with `printf '%s\n' "$_vs_list" | while ...; do ... vsenv "$vid" ...; done` (line 259), executing `vsenv` in a pipeline subshell while Check Point's `/etc/profile.d/vsenv.sh` mutates `$$` (the parent PID). Neither `build_route_collection_script()` nor the repository bundle script sources `/etc/profile.d/vsenv.sh`, only IPv4 `ip -4 route show` is collected, and `clish -c "show route"` is skipped whenever `vsid > 0`.
- **Route parsers (`src/arodonata/core/services/topology/route_parsers.py`)**: `_IP_ROUTE_PROTO_MAP` lacks `"7"` (Gaia `routed`), `_SKIP_IF_NAMES` only excludes `{"lo", "loopback"}`, and `_CLISH_ROUTE_RE` is IPv4-only.
- **IPv4-only topology models and storage (`src/arodonata/core/models/topology.py`, `src/arodonata/adapters/storage/tables.py`)**: `GatewayTopologyEntry`, `TopologyNetworkExclusion`, `GatewayTopologyRecord`, `TopologyNetworkExclusionRecord`, `extractor.py`, `scoring.py`, `flow_matching.py`, `_exclusions.py`, and `reconciler.py` store `BigInteger` `ip_first_int`/`ip_last_int` capped at `MAX_IPV4_INT`, which cannot hold 128-bit IPv6 addresses in SQLite/PostgreSQL.
- **Cross-domain VSX & VSNext (`src/arodonata/core/services/_asset_linking.py`, `src/arodonata/core/services/topology/route_scripts.py`)**: `resolve_gateway_cli_targets()` only inspects `gateway_asset.parent_*`; standalone `type="vs_slot_obj"` assets live in the chassis domain rather than the child VS domain; and VSNext VGWs are unlinked `simple-gateway` assets whose direct SSH port 22 returns `Connection refused`.
- **Asset normalization & MDS discovery (`src/arodonata/core/models/assets.py`, `src/arodonata/core/services/_domain_discovery.py`)**: `AssetPlatform` lacks `"elasticxl"`, `_classify_host_ckp_blades()` puts `"secondary"` ahead of log-server classification, L2-only Virtual Switches (`vsw207`) classify as policy targets, `Asset.from_cp_dict()` expects `version` to be a string rather than a `CPVersion` dict, and multi-server MDS discovery treats both HA peers (`mds6a`, `mds6b`) independently.

## Goals / Non-Goals

**Goals:**

- Fix VSX/VSNext bundle subshell namespace switching, environment sourcing, and L3 VS IPv4/IPv6 `clish` collection without breaking POSIX/Gaia shell compatibility or leaving VS namespaces dirty.
- Accurately parse Gaia R81.20–R82.20 routes (`proto 7`, `via 0.0.0.0`, `cost None`, `active age`, wrapped comments, wrapped IPv6 BGP, `gclish` headers) and eliminate loopback, sync, IPC, `mgmt-switch`, and VSX internal kernel subnet noise.
- Support dual-stack IPv4 and IPv6 topology end-to-end across SQLite and PostgreSQL without 64-bit integer overflow.
- Resolve cross-domain VSX targets reliably, handle VSNext VGW SSH refusal gracefully (SMO chassis routing or `cprid` fallback), normalize asset roles/platforms/`CPVersion`, deduplicate HA Dual-MDS domains cleanly, and align `arodonata.testing` fixtures and `examples/03_gateway_relationships.py`.

**Non-Goals:**

- Mutating live Check Point appliances or installing custom daemons/keys inside VSNext VGW namespaces.
- Simulating packet-level NAT64/NAT46 header translation (LPM prefix visibility in `find_affected_gateways()` suffices).
- Changing public WriteSession/CPCRUD semantics or non-topology caches outside the listed tables and services.

## Decisions

### 1. Netns-Safe VSX Bundle Loop & `vsenv.sh` Sourcing (`route_scripts.py`)

- **Decision**: Source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` (guarded by `[ -r ... ] && . ...`) at the start of both `build_route_collection_script()` and `build_route_collection_repository_script()`. Replace the `printf ... | while read` pipe in `build_route_collection_repository_script()` with non-piped iteration (`while ...; do ...; done <<EOF ... EOF` or FD redirection / temp file so `while` always executes in the main shell where `$$` matches the active PID), register an `EXIT` trap or explicit cleanup to run `vsenv 0`, run `ip -4 route show`, `ip -6 route show`, `clish -c "show route"`, and `clish -c "show ipv6 route"` inside each L3 VS (`vsid >= 0`, keeping the `Virtual Switch` / `VSID 500` skip filter), and prefer `clish` over `gclish` on ElasticXL SMO.
- **Rationale**: In Bash/sh on Gaia, the RHS of a pipeline forks a subshell whose `$BASHPID != $$`; Check Point's `vsenv` invokes `vsset $$ $VSID`, mutating the parent process netns while leaving the subshell pinned to VS 0. Using non-piped input keeps `vsenv` in the same process as `$$`. Preferring `clish` on SMO avoids `gclish` `tcgetattr()` errors in non-TTY sessions and empty `1_02:` non-forwarding SGM noise.
- **Alternatives considered**: Spawning explicit `ip netns exec CTX...` commands; rejected because Check Point Gaia supports `vsenv` officially across both Legacy VSX and VSNext when invoked outside a subshell, whereas direct `ip netns` bypasses `$FWDIR`/`$VAR` context setup required by `clish`.

### 2. Multi-Version CLI Parsing, `proto 7`, and Non-Data Noise Filtering (`route_parsers.py`)

- **Decision**:
  - Map Linux `proto 7` (Gaia `routed`) in `_IP_ROUTE_PROTO_MAP` to `gaia_static_route`, and prevent `_build_ip_cli_route()` from reclassifying `proto 7` routes without `via` (e.g., R81.20 logical static routes) as `connected_route`.
  - When `clish` output is present for a context (`vsid >= 0`), merge `clish` routes (`S`, `O`, `O E`, `B`, `C`) with precedence over `ip route` for matching `(ip_version, cidr, interface_name)` so OSPF/BGP routes on VS 0 and `vsid > 0` classify accurately.
  - Extend `parse_clish_show_route()` for IPv4 and IPv6: normalize `via 0.0.0.0` (or `via ::`) on logical routes to `nexthop=None`, accept `cost None` and optional `active` before `age`, ignore trailing wrapped comment lines (such as `Lic`), tolerate `gclish` per-SGM headers (`1_01:`, `1_02:`), and parse two-line wrapped IPv6 `show bgp peers` rows.
  - Filter non-data interfaces matching loopback patterns (`lo`, `loopback`, `loop\d+`), sync/IPC/mgmt-switch patterns (`Sync`, `eth\d+-Sync`, `cpfifo_.*`, `br500`, `wrpj.*`), interfaces flagged `(S)`/`(LS)` when `cphaprob -a if` output is present, and Legacy VSX kernel-only internal subnets (`192.168.196.0/24` internal `/28`s and `fd9a::1ffe::/96` internal `/112`s when absent from `clish`).
- **Rationale**: Live captures across R81.20–R82.20 proved `ip route` cannot distinguish Static/OSPF/BGP (`proto 7`) and leaks VSX internal CCP/IPC subnets absent from `clish`.

### 3. Portable Dual-Stack IPv4/IPv6 Persistence & LPM (`models/topology.py`, `tables.py`, `topology/*`)

- **Decision**:
  - Add `ip_version: Literal[4, 6] = 4`, `interface_ipv6: str | None = None`, and `interface_ipv6_mask_length: int | None = None` on `GatewayTopologyEntry`, plus `ip_version: Literal[4, 6] = 4` on `TopologyNetworkExclusion` and `ParsedCliRoute`.
  - On `GatewayTopologyRecord` and `TopologyNetworkExclusionRecord`, store `ip_version: int = 4`, fixed-width 32-char lowercase zero-padded hex columns `ip_first_hex: str` and `ip_last_hex: str` (indexed, encoding full 128-bit values via `f"{val:032x}"` – IPv4 values stored identically at 32 hex digits and isolated by `ip_version`), and make `ip_first_int`/`ip_last_int` nullable `BigInteger` (populated for `ip_version == 4`, `None` for `ip_version == 6`). SQL range/point containment queries compare `(ip_version, ip_first_hex, ip_last_hex)` lexicographically, while Python domain models retain arbitrary-precision `int` `ip_first_int`/`ip_last_int`.
  - Partition all interval containment, LPM, default-route fallback (`0.0.0.0/0` vs `::/0`), exclusions, diagnostics, reconciliation, and `dst_match_cache` keys (`(ip_version, first, last)`) by `ip_version`.
  - Enable IPv6 static extraction (`interface_connected`, `specific_network`/`specific_group` IPv6 members, `vsx_static_route` IPv6 routes, `interface_external` `::/0`), IPv6 policy-rule expansion (`_ExpandedPolicyRule`), and IPv6/dual-stack/NAT64 destination matching (e.g., `2001:db8:192:64::/96`, `64:ff9b::/96`) in `find_affected_gateways()`.
- **Rationale**: SQLite `INTEGER` and PostgreSQL `BIGINT` max out at signed 64-bit (`2^63 - 1`), whereas IPv6 requires 128 bits. Fixed-width 32-char lowercase hex strings preserve exact numeric ordering across SQLite and PostgreSQL without dialect-specific `NUMERIC(39)` arithmetic quirks or precision loss, while keeping Python interval math identical for both families.
- **Alternatives considered**: `NUMERIC(39, 0)` (slow/inconsistent bind coercion on `aiosqlite`) or two `hi`/`lo` 64-bit integer columns (complex inequality range predicates in SQL).

### 4. Cross-Domain VSX `vs_slot_obj` Linking & VSNext VGW Collection (`_asset_linking.py`, `route_scripts.py`, `route_executor.py`, `route_collection.py`)

- **Decision**:
  - Extend `VSXRelationshipManager.reconcile_cross_domain()` to correlate standalone `type="vs_slot_obj"` assets (which already reside in the VSX chassis domain with `parent_uid`/`parent_asset_id`) with cross-domain `CpmiVsClusterNetobj`/`CpmiVsNetobj` assets in other domains under the same `mgmt_name` (matching slot name / suffix after `<gw>_` and optional `targetCustomer` domain metadata), updating parent links on the VS and chassis without mutating `vs_slot_obj` into a policy target.
  - Ensure `resolve_gateway_cli_targets()` consults cross-domain cached assets under `mgmt_name` so targeted single-domain route collection still resolves parent VSX cluster members residing in another domain.
  - For VSNext Virtual Gateways (`simple-gateway`, `hardware="Open server"`, `parent_asset_id=None`, where direct SSH port 22 refuses connections): support resolving an explicit SMO chassis mapping (setting/annotation or bundle-matched `hardware="ElasticXL"` chassis carrying a matching VS name/IP) to run commands on the SMO chassis (`vsenv <vsid>`) over SSH, always allow automatic fallback to `cprid` `run-script` on SSH connection failure when `fallback_to_cprid=True`, and emit clear actionable diagnostics identifying VSNext SMO routing when both SSH and `cprid` fail.
- **Rationale**: Cross-domain VSs in `Dom-App` failed CLI resolution solely because `vs_slot_obj` linking only checked `raw_data["vs_slots"]` rather than standalone `vs_slot_obj` `Asset` rows, and VSNext VGWs intentionally run no `sshd` in VGW namespaces (`sshd` lives on SMO VS 0).

### 5. Asset Classification & `CPVersion` Normalization (`core/models/assets.py`)

- **Decision**:
  - Add `"elasticxl"` to `AssetPlatform` and map `hardware` containing `"elasticxl"` to `"elasticxl"`.
  - Add `"virtual_switch"` to `AssetRole` (excluded from `POLICY_TARGET_ROLES` and `EXECUTION_TARGET_ROLES`) and classify `CpmiVsClusterNetobj`/`CpmiVsNetobj` objects with no `ipv4_address`, no `ipv6_address`, and empty `network_security_blades` (or explicit virtual-switch class/type metadata) as `"virtual_switch"`.
  - Update `_classify_host_ckp_blades()` so `logging-and-status=True` without `network-policy-management=True` (nor `primary=True`) classifies as `"log_server"` even when `"secondary": True` is set (fixing `*_dls` Domain Log Servers).
  - Normalize `Asset.from_cp_dict()` `version` values: when `version` is a mapping (`CPVersion` dict), extract `display-name` or `name` as a string.

### 6. HA Multi-MDS Peer Deduplication & `show-global-domain` Contract (`config.py`, `_domain_discovery.py`, `domain_service.py`)

- **Decision**:
  - Add `deduplicate_ha_mds_domains: bool = True` to `ArodonataSettings`. During unscoped multi-server operations (`mgmt_name=None`), detect configured management servers belonging to the same HA MDS cluster (overlapping `show-mdss` server IPs or domains with identical `(domain_uid, active_ip)`), assign ownership of each domain to the peer whose configured host/MDS IP matches `active_mds_ip` (deterministic alphabetical tie-break when unavailable), skip duplicate sync work on standby peers, and log a `WARNING` alerting the operator to the dual-HA peer configuration (preventing duplicate rows and 70s login rate-limit exhaustion). Calls with explicit `mgmt_name=...` bypass deduplication.
  - Keep explicit non-empty `{"name": "Global", "details-level": "full"}` on all `show-global-domain` calls.

### 7. Replay Dataset & Example Normalization (`src/arodonata/testing/*`, `examples/03_gateway_relationships.py`)

- **Decision**: Extend dataset generators and `FileReplayApiMock` (`_replay_dispatch.py`, `_replay_cli.py`, `_replay_run_script.py`) to include ElasticXL, VSNext VGWs + `VSID 500`, cross-domain `vs_slot_obj`, `Virtual Switch`, `*_dls`, `CPVersion` dicts in `show-mdss`, ClusterXL member-only Sync, `show-global-domain` `{}` rejection, and realistic R81.20/R82+/IPv6/wrapped-BGP/kernel-noise CLI outputs. Normalize `os.getenv("EXAMPLE_DOMAIN") or None` in `examples/03_gateway_relationships.py`.

## Risks / Trade-offs

- **SQLite / PostgreSQL Schema Auto-Migration** -> Adding `ip_version`, `interface_ipv6`, `ip_first_hex`, and `ip_last_hex` changes `arodonata_schema_version`. Re-syncing cached topology populates `ip_first_hex`/`ip_last_hex` cleanly; ensure migration/upgrade drops or migrates legacy topology rows lacking `ip_first_hex` safely in `adapters/storage/database.py`.
- **Dual-MDS Deduplication During Active Switchover** -> Routing a domain to its cached `active_mds_ip` peer could briefly point to a recently demoted peer until the 1-hour domain TTL or manual refresh runs -> mitigate by re-probing active ownership on failed primary calls or `cache_mode="refresh"`.
- **Virtual Switch Detection Heuristic** -> A newly created but unconfigured VS with empty interfaces/blades might temporarily lack IPs -> check Virtual Switch indicators alongside empty `ipv4_address`/`ipv6_address`/`network_security_blades` carefully and allow explicit override if Check Point `generic-object` metadata marks Virtual Switch explicitly.

## Migration Plan

1. Deploy `tables.py` + `database.py` schema migration so existing SQLite/PostgreSQL caches rebuild or backfill `arodonata_gateway_topology` and `arodonata_topology_network_exclusions` with `ip_version` and hex bounds.
2. Refresh cached assets (`refresh_assets(cache_mode="refresh")`) and topology (`refresh_gateway_topology(cache_mode="refresh")`, `collect_gateway_routes(cache_mode="refresh")`) to re-link cross-domain VSs, reclassify Virtual Switches/Domain Log Servers/`ElasticXL`, and populate IPv6 topology.

## Open Questions

- **VSNext VGW `cprid` `run-script` Behavior Live**: While direct SSH port 22 to VSNext VGWs (`vgw-app-exl` `.81`, `vgw-core-exl` `.82`) returns `Connection refused`, does Management API `run-script` (CPRID over SIC) succeed directly against those Virtual Gateway objects from `mds6a`? Verify in a non-mutating check during `/openspec-apply-change` before finalizing whether `cprid` fallback works natively or SMO chassis routing is required as the primary path for VSNext VGWs.
