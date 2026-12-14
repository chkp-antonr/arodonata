# Proposal

## Why

As Wave 3 of the four-layer hardening initiative on `arodonata_v2` (following `transport`, `rulebase` 2A, and `reports` 2B), auditing `src/arodonata/core/services/topology/` and `src/arodonata/core/models/topology.py` exposed real IPv6 and interval-algebra bug classes alongside missing class-contract and property-oracle barriers: `GatewayTopologyEntry.prefix_len` defaults to `32` for IPv6 intervals without validating `bool`/bounds/address-family mismatches; `%scope` suffixes (e.g. `fe80::1%eth0`) leak into `.compressed` / `str(net)` and IPv6 annotations/exclusions lack canonicalization; one-arm policy inference crosses address families while CIDR-vs-range ECMP self-match checks compare raw strings; `min_internal_prefix_len` lacks an IPv6 counterpart and `bool` guards on `min_confidence`/`cache_ttl`; static ECMP ties collapse asymmetrically and external fallback drops secondary external interfaces; dual-stack inline `specific-network` objects, `prefix-length6`, and non-routable IPv6 filtering are incomplete; `routes_to_topology_entries` misses IPv6 interface metadata and leaks IPv4 into `ip_version=6` entries, bare `"::"` parses as `/128`, and a shared `max_routes` counter lets IPv4 starve IPv6; static-vs-live reconciliation flags static IPv6 when only IPv4 routes are collected; and full `refresh_topology(..., collect_routes=True)` drops `failed_gateways > 0` from `RefreshOutcome.failed_domains`.

## What Changes

- **Algebraic Interval & Closed Enum Types (`src/arodonata/core/primitives.py`, `src/arodonata/core/models/topology.py`):**
  - Introduce a closed `@dataclass(frozen=True, slots=True)` `AddressSpan(ip_version: Literal[4, 6], lo: int, hi: int, prefix_len: int)` in `primitives.py` with strict `__post_init__` validation (rejecting `bool`, `lo > hi`, out-of-range integers beyond `MAX_IPV4_INT`/`MAX_IPV6_INT`, and out-of-range `prefix_len` beyond `0..32` / `0..128`) plus `.contains()`, `.overlaps()`, `.span_len()`, and `.is_default_route()`, keeping `IPInterval = AddressSpan` as a backward-compatible alias.
  - Add `AddressFamily(IntEnum)` (`IPV4 = 4`, `IPV6 = 6`) and `StrEnum`s (`TopologySourceKind`, `TopologyZoneKind`, `AntiSpoofingKind`, `FlowMatchKind`, `AnnotationDispositionKind`, `ExclusionScopeKind`, `DiagnosticCodeKind`, `DiscrepancyKind`) in `models/topology.py`, 100% compatible with existing `Literal[...]` aliases, `sorted(STATIC_TOPOLOGY_SOURCES)`, and downstream JSON schemas.
  - Harden `GatewayTopologyEntry.model_post_init`: derive `prefix_len` via `effective_range_prefix_len(..., bits=128 if ip_version == 6 else 32)` when `prefix_len` is omitted, and strictly validate `ip_version` consistency, `bool` rejection, and `0 <= ip_first_int <= ip_last_int <= max_ip`.
  - Canonicalize IPv6 CIDRs/ranges and strip `%scope` in `TopologyAnnotation`, `TopologyNetworkExclusion`, and `_lookup_topology_annotation` while preserving `len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1` (`SCN-TOPO-027-1`).
- **Confirmed IPv6 & Interval Bug Closures (`src/arodonata/core/services/topology/`, `src/arodonata/client/topology.py`):**
  - `flow_matching.py`: enforce `if dst_ep.ip_version != src_ep.ip_version: continue` in `_infer_one_arm_policy_flows` and replace string `matched_cidr` comparison with interval-bound `(ip_version, ip_first_int, ip_last_int)` comparison for ECMP self-match suppression.
  - `policy_matcher.py`, `service.py`, `client/topology.py`: add optional `min_internal_ipv6_prefix_len: int | None = None` (`0..128`, rejecting `bool` with `ValidationError`, preserving `external ::/0`) and reject `bool` in `min_confidence` and `cache_ttl`, preserving `min_internal_prefix_len` and downstream compatibility.
  - `scoring.py`: preserve all tied ECMP interfaces symmetrically across all sources (`scoring.py:689-719`) and return all tied external fallback interfaces deterministically (`scoring.py:761-813`).
  - `normalizer.py`, `objects.py`, `extractor.py`: strip/validate IPv6 `%scope` before `IPv6Address`/`ip_network`, support `prefix-length6`/`ipv6-prefix-length` and CIDR suffixes in `ipv6-address`, retain both IPv4 and IPv6 families in inline `specific-network`, support snake_case keys in `_unpack_topology_raw_object`, and filter non-routable IPv6 (`fe80::/10`, `ff00::/8`, `::1/128`, `::/128`, preserving `::/0`) during static extraction.
  - `route_parsers.py`, `route_collection.py`: pass `interface_ipv6` / `interface_ipv6_mask_length` into `routes_to_topology_entries` without writing IPv4 interface metadata onto `ip_version=6` entries; parse bare `"::"` as `::/0` and family-aware `default dev eth0`; enforce independent per-address-family `max_routes` quotas in `parse_combined_cli_routes_with_status` (`continue` rather than `break` so large IPv4 tables never starve IPv6).
  - `reconciler.py`, `refresh.py`: reconcile static internal intervals against live routes independently per `ip_version`; propagate `failed_gateways > 0` into `RefreshOutcome.failed_domains` (and streaming failure events) during full `refresh_topology(..., collect_routes=True)` / `stream_refresh_topology(..., collect_routes=True)`.
- **Class Contract (`openspec/contracts/TopologyService.yaml`), `ADR-009`, & Hypothesis Oracles (`tests/property/test_topology_invariants.py`):**
  - Add v2 contract `openspec/contracts/TopologyService.yaml` (`INV-TOPO-001..005`, `check_kind: property`, `concurrency`, `guarantees`, `enforces`, forbidden imports) and `docs/adr/ADR-009-topology-ipv6-invariants-and-interval-algebra.md` (`Proposed` -> `Accepted` upon implementation).
  - Add Hypothesis property and 64-address exact point-set oracle tests (`10.0.0.0/26` and `2001:db8::/122`) in `tests/property/test_topology_invariants.py`.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `gateway-topology`: Add `AddressSpan` (with `IPInterval` alias), `AddressFamily` and `StrEnum` topology kinds, strict `GatewayTopologyEntry` IPv6/range validation, `%scope` sanitization and IPv6 canonicalization, `min_internal_ipv6_prefix_len` and `bool` parameter guards, symmetric ECMP and external fallback scoring, dual-stack inline/parser/reconciler/refresh fixes, `TopologyService.yaml` contract, and Hypothesis point-set/round-trip/parser oracles (`REQ-TOPO-037`, `REQ-TOPO-038`, `REQ-TOPO-039`, `REQ-TOPO-040`).

## Impact

- **Affected modules:** `src/arodonata/core/primitives.py`, `src/arodonata/core/models/topology.py`, `src/arodonata/core/models/__init__.py`, `src/arodonata/core/services/topology/{_shared,extractor,flow_matching,normalizer,objects,policy_matcher,reconciler,refresh,route_collection,route_parsers,scoring,service}.py`, `src/arodonata/client/topology.py`, `src/arodonata/__init__.py`.
- **Backward compatibility preserved:** `find_affected_gateways(..., min_internal_prefix_len: int | None = None)`, `STATIC_TOPOLOGY_SOURCES`, `is_policy_enforcing_gateway`, `arodonata.core.services.topology_service` (`_normalize_interface`), JSON schemas (`GatewayTopologyEntry`, `TopologyReconciliationReport`, `GatewayRouteCollectionStatus`), and `len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1` (`SCN-TOPO-027-1`).
- **Contracts, ADR, & tests:** `openspec/contracts/TopologyService.yaml`, `docs/adr/ADR-009-topology-ipv6-invariants-and-interval-algebra.md`, `docs/adr/README.md`, `tests/property/test_topology_invariants.py`, `tests/unit/test_topology_*.py`.
- **External assumptions:** `EA-016`, `EA-P1`, `EA-026`, `EA-027`.
