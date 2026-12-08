# Spec Delta

## MODIFIED Requirements

### Requirement: Dedicated Service Cache Table and Selective Refresh

**ID**: REQ-CACHE-007\
**Intent**: Keep service synchronization modular and avoid overwriting cached service slices during targeted refreshes.\
**Non-goals**: Network object caching (`REQ-CACHE-005`) or gateway topology extraction (`REQ-CACHE-011`).

`ServiceCacheService` and `CachePort` SHALL persist service objects in `arodonata_services` (`CPService`), tracking `(mgmt_name, domain_name, "services", item_type)` in `arodonata_domain_sync_state` atomically (preferring `from-session` over UTC `Z`-suffixed `from-date` in `"smart-fast"` mode), refreshing `("service-tcp", "service-udp", "service-icmp", "service-icmp6", "service-group")` by default and other types on demand via `types`.

#### Scenario: SCN-CACHE-007-1 — Default service refresh loads core variable service types

- **WHEN** `await client.refresh_services(mode="smart")` runs without an explicit `types` list
- **THEN** the service SHALL synchronize `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, and `service-group` rows into `arodonata_services`
- **AND** it SHALL record each type's `last_published_at`, `last_session_uid`, and `synced_at` in `arodonata_domain_sync_state` in the same atomic transaction

#### Scenario: SCN-CACHE-007-2 — Explicit service types sync on demand without wiping other cached service types

- **GIVEN** a domain with `service-tcp` already cached in `arodonata_services`
- **WHEN** `await client.refresh_services(types=["service-other"])` is called
- **THEN** only `service-other` rows SHALL be fetched and replaced in `arodonata_services` (preserving existing `service-tcp` rows)
- **AND** `arodonata_domain_sync_state` SHALL record the sync state for `item_type="service-other"`

## ADDED Requirements

### Requirement: IPv6 and Dual-Stack Network Object Persistence and Search

**ID**: REQ-CACHE-026\
**Intent**: Persist IPv6 network and address-range attributes cleanly and support address-family-isolated IPv6 and dual-stack object search and structured queries.\
**Non-goals**: Gateway topology interval persistence or live IPv6 routing table collection (`REQ-TOPO-*`).

`CPObject` (`arodonata_objects`) SHALL persist `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last` via additive nullable columns with indexes on `ipv6_address` and `subnet6` (`Asset` indexing `ipv6_address`). `SearchService` (`search_objects`, `query_objects`, `describe_objects`) SHALL match IPv6 addresses, CIDRs, ranges, and dual-stack objects/assets strictly per address family using RFC-5952 normalization and expose `subnet6`/`mask_length6`.

#### Scenario: SCN-CACHE-026-1 — CPObject and Asset persist IPv6 fields and migrate in place

- **GIVEN** a pre-existing `arodonata_objects` cache table and Check Point `network`, `address-range`, and dual-stack `host` payloads carrying `ipv6-address`, `subnet6`, `mask-length6`, `ipv6-address-first`, and `ipv6-address-last`
- **WHEN** database initialization runs, `CPObject.from_cp_dict()` hydrates objects, and `CachePort` persists and reads them back
- **THEN** missing IPv6 columns and `ipv6_address`/`subnet6` indexes SHALL migrate in place without dropping existing cached rows
- **AND** round-tripped `CPObject` records SHALL preserve `ipv6_address`, `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last`

#### Scenario: SCN-CACHE-026-2 — Search matches IPv6 addresses, CIDRs, ranges, dual-stack objects, and asset interface IPv6 with AF isolation

- **GIVEN** cached IPv6 `host`, `network`, `address-range`, dual-stack objects, and `Asset` entries with interface `ipv6-address` alongside IPv4 objects
- **WHEN** `SearchService.search_objects()` queries IPv6 addresses (expanded or RFC-5952 compressed), IPv6 CIDRs, IPv6 ranges, IPv6 wildcards, or `exact_match=True`
- **THEN** IPv6, dual-stack, and asset interface IPv6 entries SHALL match within IPv6 regardless of expanded vs. compressed notation
- **AND** IPv4 queries (such as `10.0.0.1`) SHALL NEVER match IPv6 prefixes such as `::/96`, and IPv6 queries SHALL NEVER match IPv4 objects

#### Scenario: SCN-CACHE-026-3 — query_objects and describe_objects support IPv6 ip_subnet filtering and subnet6/mask_length6 grouping

- **GIVEN** cached IPv6 and dual-stack `CPObject` records
- **WHEN** `query_objects(ip_subnet="2001:db8::/32")`, `query_objects(group_by=["subnet6", "mask_length6"])`, or `describe_objects()` is called
- **THEN** `query_objects` SHALL filter matching IPv6/dual-stack objects via `ip_subnet` and group by `subnet6` and `mask_length6`
- **AND** `describe_objects()` SHALL include `ipv6_address`, `subnet6`, and `mask_length6` in `filterable_fields`
