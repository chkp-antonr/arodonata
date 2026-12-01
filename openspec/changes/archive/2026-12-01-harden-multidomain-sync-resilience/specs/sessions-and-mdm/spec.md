# Spec Delta

## ADDED Requirements

### Requirement: Hardened Active MDS IP Resolution and Concurrency Grouping Fallback

**ID**: REQ-SESS-020\
**Intent**: Prevent missing or non-standard `show-domains` `multi-domain-server` fields from falling back to per-CMA `active_ip` and collapsing per-MDS concurrency protection across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`.\
**Non-goals**: Changing per-MDS `concurrent_limit` or `domain_sync_concurrency` defaults (`REQ-SESS-007`, `REQ-CONFIG-001`) or single-domain SmartCenter synthesis (`REQ-SESS-001`).

`DomainService` and `AMgmtClient` SHALL resolve `active_mds_ip` across Check Point R80.40–R82 `show-domains` and `show-mdss` response shapes (dict with or without IP, string name/UID/IP literal, `ip-address`, `multi-domain-server-ip`, and `show-mdss` `domains` mappings with RBAC `standard` fallback), and SHALL group per-MDS sync semaphores, `RateLimiter`, and `LoginGate` by `active_mds_ip` falling back to configured `endpoint.host` rather than per-CMA `active_ip`.

#### Scenario: SCN-SESS-020-1 — show-domains and show-mdss resolve active_mds_ip across R80.40–R82 payload shapes

- **GIVEN** Check Point `show-domains` responses where `servers[]` carries `multi-domain-server` as a dict with `ipv4-address`/`ip-address`, a dict with only `name` or `uid`, a string MDS name or UID, a string IP literal, a `multi-domain-server-ip` field, dict-shaped `servers`, log-server alongside management-server entries, or omitted `multi-domain-server` paired with `show-mdss` (`full` or RBAC-fallback `standard`)
- **WHEN** `DomainService` or `AMgmtClient` discovers and parses MDS domains
- **THEN** discovery SHALL invoke `show-mdss` whenever any domain server lacks an inline MDS IP (falling back to `details-level="standard"` if `full` is RBAC-rejected), match by name (exact/case-insensitive), UID, or `show-mdss` `domains` membership, and prefer management servers over log servers
- **AND** each `DomainInfo.active_mds_ip` SHALL resolve to the hosting MDS member IP rather than the domain's per-CMA `active_ip`

#### Scenario: SCN-SESS-020-2 — Unresolved MDS IP falls back to configured endpoint host and preserves per-MDS concurrency cap

- **GIVEN** multiple customer domains on the same `mgmt_name` (`endpoint.host="10.198.33.10"`) with distinct per-CMA `active_ip` values (`10.198.33.141`, `.142`, ..., `.149`) where `show-domains` lacks MDS IP metadata and `show-mdss` fails or returns empty, OR pre-existing cached rows where `active_mds_ip == active_ip` contradicts `servers`
- **WHEN** `DomainSyncCoordinator.ensure()` synchronizes domains and `AMgmtClient` acquires `RateLimiter` and `LoginGate` slots
- **THEN** `DomainInfo.active_mds_ip` and the concurrency grouping keys for `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate` SHALL fall back to canonical `endpoint.host` (`"10.198.33.10"`) rather than per-CMA `active_ip`
- **AND** concurrent domain syncs on that MDS SHALL remain strictly bounded by `settings.domain_sync_concurrency` (default `2`) instead of spawning separate per-CMA buckets

#### Scenario: SCN-SESS-020-3 — Distinct resolved MDS member IPs retain parallel per-MDS-member concurrency

- **GIVEN** an MDS cluster with two distinct MDS members (`10.10.0.1` and `10.10.0.2`) resolved from `show-domains` or `show-mdss` hosting customer domains across both members
- **WHEN** `DomainSyncCoordinator.ensure()` and `AMgmtClient` synchronize domains across the cluster
- **THEN** domains hosted on `10.10.0.1` and `10.10.0.2` SHALL remain partitioned into distinct per-MDS-member groups with independent `domain_sync_concurrency`, `RateLimiter`, and `LoginGate` buckets
