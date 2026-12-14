# Spec Delta

## ADDED Requirements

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
