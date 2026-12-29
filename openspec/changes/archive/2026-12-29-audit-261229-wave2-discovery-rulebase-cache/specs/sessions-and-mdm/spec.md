# Spec Delta: sessions-and-mdm

## MODIFIED Requirements

### Requirement: Hardened Active MDS IP Resolution and Concurrency Grouping Fallback

**ID**: REQ-SESS-020\
**Intent**: Prevent missing or non-standard `show-domains` `multi-domain-server` fields from falling back to per-CMA `active_ip` and collapsing per-MDS concurrency protection across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`.\
**Non-goals**: Changing per-MDS `concurrent_limit` or `domain_sync_concurrency` defaults (`REQ-SESS-007`, `REQ-CONFIG-001`) or single-domain SmartCenter synthesis (`REQ-SESS-001`).

`DomainService` and `AMgmtClient` SHALL resolve `active_mds_ip` across Check Point R80.40–R82 `show-domains` and `show-mdss` response shapes (dict with or without IP, string name/UID/IP literal, `ip-address`, `multi-domain-server-ip`, and `show-mdss` `domains` mappings with RBAC `standard` fallback), and SHALL group per-MDS sync semaphores, `RateLimiter`, and `LoginGate` by `active_mds_ip` falling back to configured `endpoint.host` rather than per-CMA `active_ip`.

#### Scenario: SCN-SESS-020-1 — show-domains and show-mdss resolve active_mds_ip across R80.40–R82 payload shapes

- **GIVEN** Check Point `show-domains` responses where `servers[]` carries `multi-domain-server` as a dict with `ipv4-address`/`ip-address`, a dict with only `name` or `uid`, a string MDS name or UID, a string IP literal, a `multi-domain-server-ip` field, dict-shaped `servers`, log-server alongside management-server entries, or omitted `multi-domain-server` paired with `show-mdss` (`full` or RBAC-fallback `standard`)
- **WHEN** `DomainService` or `AMgmtClient` discovers and parses MDS domains
- **THEN** discovery SHALL invoke `show-mdss` whenever a multi-domain response or a server declaring `multi-domain-server` lacks an inline MDS IP (skipping unnecessary `show-mdss` calls for single-object responses without `multi-domain-server`, and falling back to `details_level="standard"` if `full` is RBAC-rejected), match by name (exact/case-insensitive), UID, or `show-mdss` `domains` membership, and prefer management servers over log servers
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

#### Scenario: SCN-SESS-020-4 — extract_mds_cluster_ips resolves every R80.40–R82 server MDS IP variant for HA cluster grouping

- **GIVEN** cached `DomainInfo.servers` entries where `multi-domain-server` is a dict with `ip-address` or `ipv6-address`, a dict carrying only `name` or `uid` resolvable through the `show-mdss` name map (case-insensitive), a plain string MDS name, or a flat `multi-domain-server-ip` field
- **WHEN** `extract_mds_cluster_ips()` builds the HA cluster member IP set used for per-MDS concurrency grouping and session cleanup targeting
- **THEN** every server entry SHALL resolve its hosting MDS IP through the same `_extract_server_mds_ip()` precedence used by domain parsing (nested IP keys, then name/UID lookups against `mds_ip_by_name`, then flat MDS IP keys) instead of only `multi-domain-server.ipv4-address`
- **AND** all collected IPs (including `mds_ip_by_name` values) SHALL be canonicalized before being returned

### Requirement: Post-Send Login Fail-Closed Behavior, Partial Discovery Safety, and Paginated Session Cleanup

**ID**: REQ-SESS-021\
**Intent**: Eliminate post-send credential re-transmission, silent multi-page domain truncation, keepalive misrouting, and 100-session cleanup truncation.\
**Non-goals**: Changing pre-send connect-phase login failover or adding new Check Point API login parameters.

Post-send login failures SHALL fail closed without CMA failover or credential re-transmission, incomplete multi-page `show-domains` discovery SHALL record a failed discovery state without suppressing smart retries, explicit customer-domain `keepalive` calls SHALL route via cached domain active IPs, and automated session cleanup SHALL paginate beyond 100 sessions and skip live discards when pagination coverage is incomplete.

#### Scenario: SCN-SESS-021-1 — Post-send login transport errors and read timeouts fail closed without failover or credential re-transmission

- **GIVEN** a `login` request that has already transmitted credentials (`request_sent=True` or read-phase timeout)
- **WHEN** the server responds with an oversized body, redirect, connection reset, or read timeout
- **THEN** login SHALL fail closed immediately with the transport or timeout error without CMA failover or credential retry

#### Scenario: SCN-SESS-021-2 — Mid-pagination show-domains failure marks discovery failed without suppressing smart retries

- **GIVEN** an MDS server whose `show-domains` response spans multiple pages and page 2 or later fails or stalls
- **WHEN** `get_domains()` completes domain discovery for that server
- **THEN** discovery SHALL record a `failed` sync state without marking the server refreshed, preserving subsequent `cache_mode="smart"` retry eligibility

#### Scenario: SCN-SESS-021-3 — Explicit customer-domain keepalive routes via cached domain active IP and SessionCleaner paginates beyond 100 sessions

- **GIVEN** a cached customer domain with `active_ip` when an external SID absent from the SID cache runs `keepalive`, or a server with more than 100 visible sessions during session cleanup
- **WHEN** `keepalive` executes or automated session cleanup runs
- **THEN** `keepalive` SHALL resolve the domain's cached active IP rather than the MDS system IP
- **AND** session cleanup SHALL paginate `show-sessions` beyond 100 entries and log a warning and return `False` if bounded pagination truncates

#### Scenario: SCN-SESS-021-4 — Malformed or contradictory first-page show-domains total marks discovery partial and preserves cached domains

- **GIVEN** a successful first `show-domains` page whose `total` is non-integer, `bool`, negative, `total > 0` with an empty `objects` list, `total == 0` with a non-empty `objects` list, or absent while `from`/`to` pagination markers are present or the page is full (`len(objects) == limit`)
- **WHEN** `discover_mds_domains()` evaluates the first page
- **THEN** discovery SHALL be marked `is_partial=True` with a descriptive `partial_error`
- **AND** `DomainService._discover_server_domains()` SHALL persist discovered rows upsert-only, record a `failed` sync state, and never invoke `replace_domains` pruning so cached domains absent from the incomplete listing survive
- **AND** the partial branch SHALL short-circuit BEFORE any standalone `SMC User` or fallback `Global` synthesis, so a contradictory empty first page never persists synthetic `smc:`/`global:` rows and never issues `show-global-domain`

#### Scenario: SCN-SESS-021-5 — Duplicate-heavy show-domains pages reconcile unique coverage against the advertised total

- **GIVEN** an MDS server whose remaining `show-domains` pages mix new and duplicate entries so the raw page offset reaches the advertised `total` while unique `(uid, name)` coverage stays below it
- **WHEN** `_paginate_remaining_domains()` terminates
- **THEN** it SHALL return `is_partial=True` with a coverage-shortfall error whenever the count of unique discovered domains is below the advertised `total`
- **AND** `DomainService` SHALL keep existing cached domain rows (upsert-only) instead of pruning against the incomplete set
