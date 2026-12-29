# Cache, Synchronization, and Search Specification

## Purpose

Defines the database-backed cache and distributed locking layer (`CachePort`, `LockPort`, `arodonata_*` tables) with schema hash auto-migration (`arodonata_schema_version`), selective object, service, asset, and topology synchronization (`ObjectService`, `ServiceCacheService`, `AssetRefreshService`, `TopologyService`, `DomainSyncCoordinator`), cross-domain VSX enrichment, and recursive object/group search (`SearchService`).

## Requirements

### Requirement: Schema Hash Auto-Migration and Multi-Backend Persistence

**ID**: REQ-CACHE-001\
**Intent**: Initialize and evolve Arodonata SQL tables safely across concurrent workers sharing a host PostgreSQL or SQLite database.\
**Non-goals**: Cache synchronization policies (`REQ-CACHE-004`, `REQ-CACHE-005`) or distributed work locks (`REQ-CACHE-003`).

The SQL persistence layer SHALL support PostgreSQL (`asyncpg`) and SQLite (`aiosqlite`), prefix all Arodonata tables with `arodonata_` (`ARODONATA_TABLE_NAMES`), serialize migration across workers (session-level `pg_advisory_lock` with fail-closed `pg_advisory_unlock` and connection invalidation on PostgreSQL, or `BEGIN IMMEDIATE` on SQLite) with double-checked `schema_hash` and table verification, and drop legacy v1 tables ONLY on positive column fingerprints (`mdm_dmn` or `mgmt_dmn_key`).

#### Scenario: SCN-CACHE-001-1 — Unchanged schema hash skips table inspection

- **GIVEN** the cross-worker initialization lock (`pg_advisory_lock` or `BEGIN IMMEDIATE`) is acquired
- **WHEN** `arodonata_schema_version` already contains the current `schema_hash` and all tables in `ARODONATA_TABLE_NAMES` exist
- **THEN** schema initialization SHALL skip per-table column/index migration inspection and mark the cache initialized immediately
- **AND** if any table in `ARODONATA_TABLE_NAMES` was dropped out-of-band, it SHALL re-run table creation even when `schema_hash` matched

#### Scenario: SCN-CACHE-001-2 — Schema evolution applies missing columns and records new hash

- **GIVEN** a database shared with host application tables (`SQLModel.metadata`) where Arodonata's schema hash is absent from `arodonata_schema_version`
- **WHEN** database initialization runs inside the serialized migration lock
- **THEN** it SHALL inspect only `arodonata_*` tables in `ARODONATA_TABLE_NAMES`, create new Arodonata tables with naive UTC timestamp columns, and apply missing columns/indexes (or recreate `arodonata_*` tables when column types or `NOT NULL` constraints change)
- **AND** it SHALL insert the new `schema_hash` row into `arodonata_schema_version`

#### Scenario: SCN-CACHE-001-3 — Legacy v1 cache table with incompatible primary key is dropped and recreated

- **GIVEN** an incompatible `arodonata_*` table or a legacy v1 table (`domains` / `sid_cache`) matching `mdm_dmn` or `mgmt_dmn_key`
- **AND** an unprefixed host table (`domains`, `sid_cache`, `distributed_locks`, `domain_sync_state`) lacking that v1 fingerprint
- **WHEN** database initialization runs
- **THEN** it SHALL drop only positively fingerprinted legacy v1 tables and recreate incompatible `arodonata_*` tables
- **AND** it SHALL leave unprefixed host tables completely untouched

#### Scenario: SCN-CACHE-001-4 — Local SQLite cache directory and database file enforce owner-only permissions

- **WHEN** `DatabaseManager` initializes a file-backed local SQLite cache database (`sqlite+aiosqlite:///...`, non-memory)
- **THEN** its parent directory SHALL be created with mode `0700` and the database file SHALL enforce owner-only read/write permissions (`0600`) to protect cached `arodonata_sid_cache` rows at rest

#### Scenario: SCN-CACHE-001-5 — PostgreSQL migration advisory lock releases cleanly and invalidates pooled connection fail-closed

- **GIVEN** `DatabaseManager.initialize()` executing on PostgreSQL across Phase 1 DDL, Phase 2 per-batch legacy migration, and Phase 3 `arodonata_schema_version` finalization
- **WHEN** initialization completes normally, raises a mid-migration exception or `asyncio.CancelledError`, or encounters `pg_advisory_unlock` returning `False` or raising
- **THEN** it SHALL acquire session-level `pg_advisory_lock` before Phase 1 and release `pg_advisory_unlock` + `commit()` in `finally:` under `shielded_best_effort`, rolling back any active transaction before unlock
- **AND** it SHALL call `conn.invalidate()` fail-closed whenever rollback/unlock raises, times out, or returns `False` while acquired so no pooled connection returns holding the lock

### Requirement: Human-Readable Composite Identifiers Across Cached Entities

**ID**: REQ-CACHE-002\
**Intent**: Allow duplicate-named Check Point entities to coexist cleanly under UID primary keys while exposing human-readable lookup keys.\
**Non-goals**: Resolving cross-domain ambiguity at query time (`REQ-CACHE-014`).

`CPObject` (`arodonata_objects`), `CPService` (`arodonata_services`), and `Asset` (`arodonata_assets`) SHALL keep `id = "{mgmt_name}:{domain_name}:{uid}"` as primary key while persisting non-unique indexed human-readable keys (`object_id`, `service_id`, `asset_id` formatted as `"{mgmt_name}:{domain_name}:{name}"`) and dual UID/human-readable links on `GroupMembershipNode`.

#### Scenario: SCN-CACHE-002-1 — Duplicate-named objects with distinct UIDs coexist with identical human-readable IDs

- **GIVEN** a domain containing two Check Point objects or services with the same `name` (such as `email`) and distinct `uid` values
- **WHEN** both entities are cached
- **THEN** both rows SHALL be stored without collision under distinct `id` primary keys (`"{mgmt_name}:{domain_name}:{uid}"`)
- **AND** both rows SHALL expose the same indexed `object_id` or `service_id` (`"{mgmt_name}:{domain_name}:{name}"`)

#### Scenario: SCN-CACHE-002-2 — Object rename during incremental sync updates object_id in place

- **GIVEN** a cached Check Point object renamed on the management server
- **WHEN** `"smart-fast"` (`show-changes`) or a full refresh synchronizes the domain
- **THEN** the existing row keyed by `id = "{mgmt_name}:{domain_name}:{uid}"` SHALL update in place with the new `name` and recomputed `object_id = "{mgmt_name}:{domain_name}:{new_name}"`
- **AND** no orphaned row under the old name SHALL remain

#### Scenario: SCN-CACHE-002-3 — Group membership traversal includes human-readable group composite IDs

- **WHEN** `SearchService.search_objects()` resolves containing parent groups for matched objects
- **THEN** each `GroupMembershipNode` in `SearchResult.memberships` SHALL populate `id` (`"{mgmt_name}:{domain_name}:{uid}"`), `object_id` (`"{mgmt_name}:{domain_name}:{name}"`), `parent_uids`, and `parent_object_ids`

### Requirement: Database-Backed Distributed Locks

**ID**: REQ-CACHE-003\
**Intent**: Serialize critical domain sync operations across processes without stale locks outliving crashed workers.\
**Non-goals**: Per-MDS-member API concurrency semaphores (`REQ-SESS-007`).

`LockPort` SHALL coordinate cross-process critical sections using `arodonata_distributed_locks` with explicit lock expiration (`expires_at`) evaluated against the database server's UTC clock, owner-verified lock renewal (`renew` / heartbeat) and `release`, and retry resilience against transient database serialization/deadlock errors.

#### Scenario: SCN-CACHE-003-1 — Expired lock reclamation

- **GIVEN** a `lock_key` row in `arodonata_distributed_locks` whose `expires_at` is in the past according to the database server's UTC clock
- **WHEN** a worker acquires `lock_key`
- **THEN** the lock adapter SHALL atomically reclaim the expired lock for the new `owner_id`
- **AND** `release(lock_key, owner_id)` SHALL delete the row ONLY when `owner_id` matches the active holder

#### Scenario: SCN-CACHE-003-2 — Active sync renews distributed lock before TTL expiration

- **GIVEN** a long-running domain object, service, asset, or rulebase refresh holding a lock in `arodonata_distributed_locks`
- **WHEN** synchronization remains active across renewal intervals
- **THEN** `DomainSyncCoordinator` SHALL periodically renew `expires_at` via a background heartbeat so active syncs never lose their lock mid-flight

### Requirement: Concurrent Multi-Domain Sync Coordination and Failure Isolation

**ID**: REQ-CACHE-004\
**Intent**: Maximize multi-domain refresh throughput per MDS without overwhelming endpoints, duplicating in-flight syncs, or masking real failures.\
**Non-goals**: Type-specific object, service, asset, or rulebase refresh logic (`REQ-CACHE-005`..`REQ-CACHE-012`).

`DomainSyncCoordinator` SHALL refresh domains concurrently per MDS member (`active_mds_ip`, up to `settings.domain_sync_concurrency`) via `asyncio.TaskGroup` while coalescing concurrent same-scope syncs, emit structured `arlogi` progress logs (`DEBUG` on start/completion/skip/batch; `WARNING` on failure), record `sid`-redacted errors without falsely failing `LockAcquisitionError`, and avoid implicit warm-up on `get_domains()`.

#### Scenario: SCN-CACHE-004-1 — Parallel domain refresh per MDS member and background first-use warm-up

- **GIVEN** multiple domains hosted across one or more MDS members
- **WHEN** `DomainSyncCoordinator.ensure()` refreshes domains and `get_domains()` runs
- **THEN** domains SHALL refresh concurrently up to `settings.domain_sync_concurrency` (default `min(2, max(1, concurrent_limit - 1))`) per `active_mds_ip`, reusing the caller's active MDS permit on re-entrant coordinator calls
- **AND** concurrent in-process syncs for the same `(mgmt_name, domain_name, scope)` SHALL coalesce, writes SHALL batch safely, and a fatal `ServerIdentityError` SHALL cancel sibling tasks immediately
- **AND** `get_domains()` SHALL return domains without implicitly triggering background object-cache warm-up (`start_object_cache_warmup` is invoked explicitly)

#### Scenario: SCN-CACHE-004-2 — Refresh failure visibility, unreachable server resilience, and InvalidCredentialsError handling

- **GIVEN** a domain staleness probe or refresh failing with an API/auth error (`InvalidCredentialsError`, etc.), a server failing `get_domains()` during `mgmt_name=None` refresh, or a domain hitting `LockAcquisitionError`
- **WHEN** a multi-domain or multi-server refresh executes
- **THEN** genuine errors (including failed server domain discovery) SHALL be recorded in `RefreshOutcome.failed_domains`, `arodonata_domain_sync_state.last_error`, and `DomainSyncFailedEvent` (`WARNING` log) with `sid`s redacted
- **AND** previously cached objects SHALL remain intact and synchronization SHALL continue on all reachable servers
- **AND** `LockAcquisitionError` SHALL NOT overwrite `arodonata_domain_sync_state.status` as `"failed"` or emit a false failure event

#### Scenario: SCN-CACHE-004-3 — Domain and wildcard invalidation persists across scopes until each scope refreshes

- **GIVEN** `invalidate_domain(mgmt_name, domain)` or `invalidate_domain(mgmt_name, None)` (wildcard) is invoked within `cache_ttl`
- **WHEN** only one scope or domain (`"objects"`, `"services"`, `"assets"`, `"rulebase"`, or `"topology"`) subsequently runs a `"smart"` or `"smart-fast"` sync
- **THEN** only slices whose `synced_at` is newer than the invalidation timestamp SHALL be treated as fresh, preserving invalidation for every other invalidated domain and scope until each refreshes

### Requirement: Object Cache Refresh Modes and Incremental Sync

**ID**: REQ-CACHE-005\
**Intent**: Synchronize network objects accurately using head-stamp comparisons and incremental diffs without leaving partial state on error.\
**Non-goals**: On-demand `application-site` objects (`REQ-CACHE-006`) or service tables (`REQ-CACHE-007`).

`ObjectService` SHALL support four `CacheMode` values (`"cache"`, `"smart"`, `"smart-fast"`, and `"force"`), default to syncing `settings.default_object_types` (defaulting to `("host", "network", "address-range", "group", "dns-domain")`) into `arodonata_objects`, track revision state per `(mgmt_name, domain_name, scope, item_type)` in `arodonata_domain_sync_state` within the same atomic transaction using dialect `ON CONFLICT` upserts, and expose `refresh_objects` and `stream_refresh_objects`.

#### Scenario: SCN-CACHE-005-1 — Smart/Check refresh reloads only stale domains atomically and handles never-published domains

- **GIVEN** domains with differing `show-last-published-session` timestamps/UIDs or never-published domains (`last_published_at=None`)
- **WHEN** `await client.refresh_objects(mode="smart")` or a read helper with `cache_mode="smart"` runs
- **THEN** the coordinator SHALL compare `show-last-published-session` (`last_published_at` and `last_session_uid`, preserving `None` for never-published domains) against `arodonata_domain_sync_state`
- **AND** it SHALL verify the shared session is clean (failing closed if `show-session` fails) and reload only missing or stale `item_type` slices and sync-state rows in one atomic transaction under a renewed domain lock
- **AND** it SHALL emit `DomainSyncStartedEvent`, `DomainSyncCompletedEvent`, `DomainSyncSkippedEvent`, and `SyncCompletedEvent` alongside `DEBUG` progress logs

#### Scenario: SCN-CACHE-005-2 — Incremental refresh applies show-changes diff or falls back safely

- **GIVEN** stale `item_type` rows with a known baseline in `arodonata_domain_sync_state`
- **WHEN** `await client.refresh_objects(mode="smart-fast")` or a read helper with `cache_mode="smart-fast"` runs
- **THEN** the service SHALL query `show-changes` preferring `from-session` (`last_session_uid`) over UTC `Z`-suffixed `from-date`, unwrap `new-object`/`old-object`, delete removed objects, upsert changes via `ON CONFLICT`, and update sync state atomically
- **AND** if changes exceed `max_incremental_changes` (default `500`) or any error occurs, it SHALL fall back automatically to an atomic type-scoped reload

### Requirement: On-Demand Application-Site Object Model and Synchronization

**ID**: REQ-CACHE-006\
**Intent**: Cache Check Point `application-site` URL lists and regex flags on demand without bloating default network-object syncs.\
**Non-goals**: Declarative CPCRUD `application-site` planning and patching (`REQ-CPCRUD-006`, `REQ-CPCRUD-007`).

`CPObject` and `ObjectService` SHALL support `APPLICATION_SITE_OBJECT_TYPES` (`application-site`, `application-site-category`, `application-site-group`) on demand via `types=[...]` or opt-in `ArodonataSettings.default_object_types` using bulk `show-application-site*` and incremental `show-object` queries, while `HybridStateReader` queries `show-application-site`, hydrating `primary_category`, `url_list`, and `urls_defined_as_regular_expression`.

#### Scenario: SCN-CACHE-006-1 — CPObject hydrates application-site URL list and regex flag from Check Point dict and DB cache

- **GIVEN** a Check Point `application-site` payload containing `primary-category`, `url-list`, and `urls-defined-as-regular-expression`
- **WHEN** `CPObject.from_cp_dict()` or `CachePort` hydrates the object
- **THEN** `CPObject` SHALL expose `type == "application-site"`, `primary_category`, `url_list` as `list[str]`, and `urls_defined_as_regular_expression` as `bool | None`

#### Scenario: SCN-CACHE-006-2 — On-demand refresh and incremental update of application-site objects

- **WHEN** `refresh_objects(types=["application-site"])`, `get_objects(types=["application-site"])`, or incremental `smart-fast` refresh runs
- **THEN** `ObjectService` SHALL use `show-application-sites` for full reload and `show-object` for single-UID incremental `smart-fast` updates
- **AND** it SHALL persist rows in `arodonata_objects` with `item_type="application-site"` in `arodonata_domain_sync_state` and return hydrated `CPObject` entries

#### Scenario: SCN-CACHE-006-3 — Custom settings.default_object_types propagates to object sync, search, and MCP list_objects

- **GIVEN** `ArodonataSettings(default_object_types=...)` (or `ARODONATA_DEFAULT_OBJECT_TYPES`) configured with `APPLICATION_SITE_OBJECT_TYPES` or a custom subset of object types
- **WHEN** `ObjectService.refresh_objects(types=None)`, `ObjectService.get_objects(types=None)`, `SearchService.search_objects(..., types=None)`, or MCP `list_objects(types=None)` executes
- **THEN** each path SHALL synchronize and inspect `settings.default_object_types` (while explicit `types=[...]` overrides the setting)
- **AND** `SearchService.search_objects(..., max_depth > 0)` SHALL automatically include `application-site-category` and `application-site-group` when syncing any `APPLICATION_SITE_OBJECT_TYPES` entry for membership traversal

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

### Requirement: Asset and Gateway Cache Synchronization

**ID**: REQ-CACHE-008\
**Intent**: Cache gateway, cluster, VSX, and management assets safely in `arodonata_assets` with real-time progress streaming.\
**Non-goals**: Parent-child relationship enrichment across domains (`REQ-CACHE-009`, `REQ-CACHE-010`).

`AssetRefreshService` (`refresh_assets`, `stream_refresh_assets`) and `CachePort` SHALL persist gateways, clusters, cluster members, VSX gateways/clusters (via encapsulated `generic-object` topology queries), and management servers in `arodonata_assets` concurrently via `DomainSyncCoordinator` (`scope="assets"`, `item_type="*"`) with UID primary keys (`id`) and indexed composite identifiers (`asset_id`).

#### Scenario: SCN-CACHE-008-1 — Concurrent domain asset collection with interleaved SSE events

- **WHEN** `stream_refresh_assets()` runs across multiple servers and domains
- **THEN** it SHALL collect domains concurrently per MDS member (`settings.domain_sync_concurrency`) and persist rows in `arodonata_assets` (avoiding collision with host `assets` tables)
- **AND** it SHALL emit typed `SyncProgressEvent` items (convertible to SSE events) tagged with `mgmt_name` and `domain`
- **AND** it SHALL link cluster members and VSX virtual systems (`parent_id`, `parent_asset_id`, `member_asset_ids`, `virtual_system_asset_ids`) and update `arodonata_domain_sync_state` (`scope="assets"`, `item_type="*"`)

### Requirement: Cluster and Cross-Domain VSX Parent-Child Topology Enrichment

**ID**: REQ-CACHE-009\
**Intent**: Reconcile parent-child links across clusters and cross-domain VSX Virtual Systems on the same management server.\
**Non-goals**: VSX slot object metadata retrieval (`REQ-CACHE-010`).

`ClusterRelationshipManager` and `VSXRelationshipManager` SHALL enrich cached `arodonata_assets` rows with bidirectional parent-child topology attributes (`parent_uid`, `parent_name`, `parent_id`, `parent_asset_id`, `member_uids`, `member_asset_ids`, `virtual_system_uids`, and `virtual_system_asset_ids`), including cross-domain VSX parent/child links on the same `mgmt_name`.

#### Scenario: SCN-CACHE-009-1 — Cluster members and VSX virtual systems link bidirectionally to parent containers

- **WHEN** `ClusterRelationshipManager` and `VSXRelationshipManager` enrich gateway, cluster, cluster-member, VSX, and virtual-system assets on `mgmt_name`
- **THEN** child assets SHALL populate `parent_uid`, `parent_name`, `parent_id` (`"{mgmt_name}:{parent_domain}:{parent_uid}"`), and `parent_asset_id` (`"{mgmt_name}:{parent_domain}:{parent_name}"`)
- **AND** parent cluster or VSX containers SHALL list all child `member_uids`, `member_asset_ids`, `virtual_system_uids`, and `virtual_system_asset_ids` across domains on `mgmt_name`

#### Scenario: SCN-CACHE-009-2 — Cross-domain VSX gateway and Virtual System topology reconciliation

- **GIVEN** a VSX gateway (`vsx_gateway` or `vsx_cluster`) cached in domain `"VSX"` and its Virtual System (`virtual_system`) cached in `"Domain4"` on `"mds"`
- **WHEN** asset relationship reconciliation runs across `mgmt_name`
- **THEN** the Virtual System SHALL populate `parent_uid`, `parent_name`, `parent_id` (`"mds:VSX:<vsx-uid>"`), and `parent_asset_id` (`"mds:VSX:<vsx-name>"`)
- **AND** the parent VSX asset SHALL populate `virtual_system_uids` and `virtual_system_asset_ids` (`["mds:Domain4:<vs-name>"]`)

### Requirement: VSX Slot Generic Object Enrichment for Cross-Domain Virtual Systems

**ID**: REQ-CACHE-010\
**Intent**: Recover missing VSX parent links and slot route/interface metadata stored in Check Point VSX slot generic objects.\
**Non-goals**: Translating slot routes into `GatewayTopologyEntry` intervals (`REQ-TOPO-006`).

`VSXRelationshipManager` SHALL query `com.checkpoint.objects.vsx_classes.dummy.CpmiVsxSlotObj` (`vsid == 0`) and `com.checkpoint.objects.vsx_classes.dummy.CpmiVsSlotObj` (`vsid > 0`) alongside `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`, `CpmiVsNetobj`, and `CpmiVsClusterNetobj`, linking cross-domain Virtual Systems via `targetCustomer` and `vsxGateway` and preserving slot `interfaces`, `interfaces_installed`, `routes`, and `routes_installed`.

#### Scenario: SCN-CACHE-010-1 — VSX slot objects in the VSX domain link a Virtual System in a tenant domain and attach VS routes

- **GIVEN** a VSX domain storing `CpmiVsxSlotObj` (`vsid=0`, `vsxGateway="vsx-uid"`) and `CpmiVsSlotObj` (`vsid=1`, `name="VS_Tenant"`, `targetCustomer="TenantDomain"`, `vsxGateway="vsx-uid"`, `routes=[...]`)
- **AND** `"VS_Tenant"` (`CpmiVsNetobj`) in `"TenantDomain"` lacking a direct `vsx-gateway` field
- **WHEN** `VSXRelationshipManager` reconciles VSX relationships on `"mds1"`
- **THEN** it SHALL link `"mds1:TenantDomain:VS_Tenant"` to parent `"mds1:VSXDomain:<vsx-name>"`
- **AND** it SHALL merge the slot's `routes` and `interfaces` metadata onto `"VS_Tenant"`'s `raw_data`

### Requirement: Gateway Interface Topology Persistence and Coordinator Synchronization

**ID**: REQ-CACHE-011\
**Intent**: Store normalized gateway IPv4 intervals persistently and refresh them safely under domain sync coordination.\
**Non-goals**: Detailed interface extraction, route collection, and candidate matching logic (`REQ-TOPO-001`..`REQ-TOPO-018`).

`CachePort` and the SQL persistence layer SHALL persist normalized gateway topology intervals in `arodonata_gateway_topology` (registered in `ARODONATA_TABLE_NAMES`), and `TopologyService` (`refresh_topology`, `stream_refresh_topology`) SHALL synchronize domain topology under `DomainSyncCoordinator` (`scope="topology"`, `item_type="*"`) with atomic per-domain replacement (`replace_domain_topology`).

#### Scenario: SCN-CACHE-011-1 — Atomic domain topology replacement and sync state recording

- **WHEN** `await client.refresh_topology(mgmt_name="mds1", domains=["Domain4"], mode="force")` completes
- **THEN** `TopologyService` SHALL ensure domain assets and network objects are fresh and compute all `GatewayTopologyEntry` rows for `"Domain4"`
- **AND** it SHALL atomically replace existing `"Domain4"` rows in `arodonata_gateway_topology` alongside `arodonata_domain_sync_state` (`scope="topology"`, `item_type="*"`)
- **AND** `SearchService.get_cache_status()` SHALL expose `"topology"` freshness

### Requirement: Exclusive Coordinator-Synchronized Rulebase Cache Writes

**ID**: REQ-CACHE-012\
**Intent**: Prevent read-only report consumers from overwriting newer rulebase snapshots outside distributed lock and sync-state coordination.\
**Non-goals**: Rulebase package/layer fetching and numbering semantics (`REQ-RULE-001`..`REQ-RULE-004`).

Shared `arodonata_rulebase_*` cache tables SHALL be written exclusively under `DomainSyncCoordinator` per-domain distributed locks after `verify_session_clean` succeeds and within an atomic transaction that updates `arodonata_domain_sync_state` (`scope="rulebase"`, `item_type="*"`); read-only consumers (including `arodonata.reports`) SHALL NEVER invoke `CachePort.replace_domain_rulebase` directly out-of-band.

#### Scenario: SCN-CACHE-012-1 — Concurrent report generation cannot overwrite a newer stamped rulebase snapshot

- **GIVEN** `refresh_rulebases` updating `arodonata_rulebase_*` and `arodonata_domain_sync_state` concurrently with `collect_change_report`
- **WHEN** `collect_change_report` performs rule placement numbering
- **THEN** `collect_change_report` SHALL NOT perform unlocked `replace_domain_rulebase` writes that could clobber the newer stamped rulebase snapshot

### Requirement: Cache-First Object Search with Recursive Group Membership Resolution

**ID**: REQ-CACHE-013\
**Intent**: Search cached objects, assets, and active write overlays cleanly across IP, CIDR, range, wildcard, and exact selectors with parent group chains.\
**Non-goals**: Cross-domain ambiguity errors when looking up a single named container (`REQ-CACHE-014`).

`SearchService.search_objects()` SHALL classify comma-separated search terms (IPv4, CIDR, address range, wildcard, UID, composite ID, or name), support `exact_match: bool = False` across cached objects (including `application-site`, `application-site-category`, and `application-site-group` URLs, categories, and descriptions) with active `WriteSession` overlays, and resolve parent group/category memberships up to `max_depth` (default 2) into `SearchResult`.

#### Scenario: SCN-CACHE-013-1 — Search resolves direct matches and containing groups with human-readable composite IDs

- **WHEN** `await client.search_objects("10.1.10.50", max_depth=2)` or `await client.search_objects("mds:General:hWebHost", max_depth=2)` is called
- **THEN** it SHALL return a `SearchResult` containing matching objects (reflecting any uncommitted `WriteSession` overlay in the current context)
- **AND** `SearchResult.memberships` SHALL contain direct and transitive parent `GroupMembershipNode` entries with `id`, `object_id`, `parent_uids`, and `parent_object_ids`

#### Scenario: SCN-CACHE-013-2 — Exact-match search avoids partial name matches and wider supernets

- **GIVEN** a domain containing `.example.com`, `sub.example.com`, and a wider `10.0.0.0/8` supernet alongside `10.192.13.0/24`
- **WHEN** `search_objects(".example.com", exact_match=True)` or `search_objects("10.192.13.0/24, 192.168.1.10", exact_match=True)` is called
- **THEN** name search SHALL match only `.example.com` without matching `sub.example.com` (while wildcard terms `*.example.com` use anchored `fnmatchcase`)
- **AND** IPv4/CIDR search SHALL match only exact hosts/subnets or narrower contained subnets, excluding wider containing supernets such as `10.0.0.0/8`

#### Scenario: SCN-CACHE-013-3 — Mixed object and gateway type filters partition cleanly between objects and assets

- **WHEN** `await client.search_objects(query, types=["host", "network", "gateway"], cache_mode="smart")` is called
- **THEN** `ObjectService` SHALL strip asset/service types (`"gateway"`, etc.) before calling Check Point `show-*` object endpoints so `arodonata_objects` refreshes without `"Requested API type: not found"`
- **AND** `SearchService.search_objects()` SHALL refresh and match gateway/cluster/VSX assets (primary `ipv4_address` and interface IPs) from `arodonata_assets`

#### Scenario: SCN-CACHE-013-4 — Application-site types sync opt-in, hydrate categories/URLs, match raw and regex-unescaped terms, and traverse category/site-group memberships

- **GIVEN** `DEFAULT_OBJECT_TYPES` stays restricted to core network types `("host", "network", "address-range", "group", "dns-domain")` (excluding built-in-heavy `application-site*` from default sync/warm-up) and cached `application-site`, `application-site-category`, and `application-site-group` objects carry `primary_category`, `additional_categories`, `description`, and regex-escaped `url_list` entries (e.g., `\.windowsupdate\.com`)
- **WHEN** `APPLICATION_SITE_OBJECT_TYPES` / explicit `types=[...]`, `normalize_object_type()`, and `resolve_object_query_command()` resolve application-site types, `CPObject` round-trips through SQLite/PostgreSQL cache mappers, and `matches_classified_term()` / `resolve_group_memberships()` run
- **THEN** aliases (`app-site`, `site-category`, `app-site-group`) SHALL map to `show-application-sites`, `show-application-site-categories`, and `show-application-site-groups`, and cache round-trip SHALL preserve `primary_category`, `additional_categories`, `url_list`, `urls_defined_as_regular_expression`, `description`, and `groups`
- **AND** search matching SHALL match raw and regex-unescaped URLs and categories (exact, wildcard, substring) plus `description` (wildcard/substring only), and membership resolution SHALL traverse both `application-site-category` and `application-site-group` parent edges

### Requirement: Cross-Domain Group Member Resolution with Ambiguity Detection

**ID**: REQ-CACHE-014\
**Intent**: Prevent non-deterministic group member expansion when an unqualified group name exists in multiple cached domains.\
**Non-goals**: Multi-domain search queries (`REQ-CACHE-013`) or MCP response envelope formatting (`REQ-MCP-003`).

`SearchService.get_group_members()` SHALL reject blank `group_name_or_uid` inputs with `ValidationError`, and when `domain` is `None` (not a `mgmt:domain:name` composite ID) SHALL enforce `cache_mode="cache"` (`include_global=True`) on multi-domain MDS (`> 1` non-global cached domains) while permitting single-domain SMC or cold caches to probe `show-domains` when `cache_mode != "cache"`, raising `AmbiguousObjectError` if multiple domains match.

#### Scenario: SCN-CACHE-014-1 — Cross-domain group member lookup enforces MDS cache-only guard without whole-MDS sync

- **GIVEN** a multi-domain MDS cache where `"SharedGroup"` exists in two distinct domains under `mgmt_name`
- **WHEN** `SearchService.get_group_members(mgmt_name, None, "SharedGroup")` is called
- **THEN** it SHALL execute zero remote domain refreshes (`cache_mode="cache"`, while single-domain SMC or cold caches MAY probe `show-domains` when `cache_mode != "cache"`)
- **AND** it SHALL raise `AmbiguousObjectError` enumerating the matching domains and composite identifiers

### Requirement: In-Flight Sync Probe Invalidation Preservation

**ID**: REQ-CACHE-015\
**Intent**: Prevent concurrent publish or explicit domain invalidations from being lost when an in-flight smart staleness probe or sync completes.\
**Non-goals**: Multi-scope wildcard invalidation storage semantics (`REQ-CACHE-004`).

Domain and wildcard invalidations recorded via `invalidate_domain()` while a staleness probe or slice refresh is in flight SHALL survive probe or sync completion so pre-invalidation cache states are never marked fresh for remaining `cache_ttl` windows.

#### Scenario: SCN-CACHE-015-1 — Domain invalidation during in-flight smart probe survives probe completion

- **GIVEN** a domain cache whose synced head matches the initial `show-last-published-session` probe response
- **WHEN** `WriteSession` publish or `invalidate_domain(mgmt_name, domain)` executes after the staleness probe started (under advancing or frozen clocks) and the earlier probe later receives the pre-publish response
- **THEN** probe completion SHALL NOT stamp `synced_at` or record an invalidation sequence ahead of the in-flight invalidation
- **AND** subsequent `"smart"` or `"smart-fast"` reads within `cache_ttl` SHALL still treat the domain slice as invalidated

### Requirement: Start-Epoch Slice Timestamping and Mid-Sync Invalidation Preservation

**ID**: REQ-CACHE-016\
**Intent**: Prevent domain or wildcard invalidations arriving while a slice refresh is executing from being masked by post-sync completion timestamps.\
**Non-goals**: Fresh-slice staleness probe invalidation preservation (`REQ-CACHE-015`) or multi-scope invalidation storage (`REQ-CACHE-004`).

When `ArodonataClient` synchronizes cached domain slices (`objects`, `services`, `assets`, `rulebase`, or `topology`), persisted `DomainSyncState.synced_at` timestamps SHALL record the pre-probe synchronization start time rather than completion time, and any `WriteSession` publish or `invalidate_domain()` call occurring during probe, lock acquisition, or slice execution SHALL preserve invalidation on subsequent `"smart"` and `"smart-fast"` reads.

#### Scenario: SCN-CACHE-016-1 — Mid-handler domain invalidation survives slice sync completion under advancing and frozen clocks

- **GIVEN** an in-flight `ArodonataClient` domain slice synchronization (`refresh_objects`, `refresh_services`, `refresh_assets`, `refresh_rulebases`, `refresh_package_rulebase`, or `refresh_topology`) whose staleness probe started at `T0`
- **WHEN** `WriteSession` publish or `invalidate_domain(mgmt_name, domain)` runs at `T1` while slice fetching or lock acquisition is still in progress (`T0 <= T1 <= T2` under advancing or frozen clocks) and the slice completes at `T2`
- **THEN** persisted `DomainSyncState.synced_at` SHALL reflect `T0` rather than `T2` and sequence watermarks SHALL NOT advance past the `T1` invalidation
- **AND** a subsequent `"smart"` or `"smart-fast"` read within `cache_ttl` SHALL treat the domain slice as invalidated instead of skipping server re-verification

### Requirement: Lock-Serialized Per-Management Cross-Domain VSX Reconciliation

**ID**: REQ-CACHE-017\
**Intent**: Prevent unlocked cross-domain VSX asset overwrites, unintended writes during `cache` mode, and bare-UID collisions across multiple management servers.\
**Non-goals**: Single-domain asset synchronization (`REQ-CACHE-008`) or cluster enrichment (`REQ-CACHE-009`).

`AssetRefreshService` SHALL skip cross-domain VSX reconciliation when `mode == "cache"` or no domains were written, partition asset lookups by `(mgmt_name, uid)` to avoid cross-management UID collisions, and serialize cross-domain VSX updates under a per-management distributed lock.

#### Scenario: SCN-CACHE-017-1 — Cross-domain VSX reconciliation skips cache mode and serializes per management server

- **GIVEN** multi-management cached assets with overlapping UIDs across `mgmt_name`s or concurrent `refresh_assets()` calls
- **WHEN** `get_assets(cache_mode="cache")` or `refresh_assets()` executes
- **THEN** `mode == "cache"` (and no-op refreshes) SHALL perform zero cross-domain asset writes
- **AND** active refreshes SHALL key assets by `(mgmt_name, uid)` and serialize cross-domain VSX updates under a per-management distributed lock

### Requirement: Unified Typed Cache Sync Pipeline, Modular Search Package, and Shared VSX Linking

**ID**: REQ-CACHE-018\
**Intent**: Eliminate behavioral drift between duplicated object/service sync pipelines and improve modularity across `SearchService` and `VSXRelationshipManager` while preserving full backward compatibility.\
**Non-goals**: Cache SQL schema layout (`REQ-CACHE-001`) or cross-domain VSX distributed locking (`REQ-CACHE-017`).

`ObjectService` and `ServiceCacheService` SHALL share a unified typed sync/overlay pipeline, `SearchService` SHALL delegate through `arodonata.core.services.search` with full `search_service` import and `@traced` compatibility, and `AssetRefreshService` SHALL share cluster and VSX linking helpers.

#### Scenario: SCN-CACHE-018-1 — Unified typed cache sync and overlay pipeline keeps object and service parity

- **GIVEN** concurrent or sequential incremental (`smart-fast`), full (`force`), and `WriteSession`-overlay reads on `ObjectService` and `ServiceCacheService`
- **WHEN** `refresh_objects()`, `refresh_services()`, `get_objects()`, or `get_services()` executes
- **THEN** both services SHALL share identical incremental fallback, sync-progress emission, and `WriteSession` overlay semantics without type-normalization drift

#### Scenario: SCN-CACHE-018-2 — Decomposed search package and shared asset linking preserve public APIs and telemetry

- **GIVEN** imports from `arodonata.core.services.search_service` and VSX/cluster assets spanning single-domain and cross-domain enrichment
- **WHEN** callers invoke `SearchService` methods, `classify_search_term()`, `VSXRelationshipManager.enrich()`, and `reconcile_cross_domain()`
- **THEN** all exported symbols, `@traced` span names/qualnames, and hexagonal AST layer boundaries SHALL remain preserved
- **AND** cluster, local VSX, and cross-domain VSX parent-child links and slot metadata SHALL reconcile consistently without duplicated link loops

### Requirement: Vendor-Neutral Asset Role and Platform Classification

**ID**: REQ-CACHE-019\
**Intent**: Expose vendor-neutral Asset role, platform, and target flags.\
**Non-goals**: Customer hostname rules or live SSH probing.

`Asset` SHALL expose `management_blades`, `asset_role`, `platform_family`, `is_policy_target`, and `is_execution_target` from API metadata; asset enrichment SHALL inherit parent cluster fields and isolate VSX links; and asset/search/MCP queries SHALL normalize `"mds"`/`"CpmiMds"` and support role/platform filtering consistently.

#### Scenario: SCN-CACHE-019-1 — Vendor-neutral role classification across gateways, clusters, VSX, management, and log servers

- **GIVEN** raw Check Point asset payloads for standalone gateways (`simple-gateway`, `CpmiGatewayPlain`), clusters (`simple-cluster`, `CpmiGatewayCluster`), cluster members (`cluster-member`, `CpmiClusterMember`), VSX hosts/clusters/members/virtual systems, `mds`, `checkpoint-host` / `CpmiHostCkp` servers with `management-blades` or `network-security-blades`, and `interoperable-device`
- **WHEN** `Asset.from_cp_dict()` or `classify_asset_role()` classifies each asset
- **THEN** `asset_role` SHALL resolve deterministically across `"gateway"`, `"cluster"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster"`, `"vsx_cluster_member"`, `"virtual_system"`, `"management_server"`, `"mds"`, `"log_server"`, `"interoperable_device"`, and `"unknown"`
- **AND** `is_policy_target` SHALL match `is_policy_enforcing_gateway()` (`True` only for `"gateway"`, `"cluster"`, and `"virtual_system"`, preserving `CpmiHostCkp` with `firewall=True` as `"gateway"`), while `is_execution_target` SHALL be `True` only for OS-backed execution hosts (`"gateway"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster_member"`, `"management_server"`, `"mds"`, `"log_server"`)

#### Scenario: SCN-CACHE-019-2 — Vendor-neutral platform family classification across Gaia, Gaia Embedded, Maestro, CloudGuard, and Open Server

- **GIVEN** Check Point asset payloads with vendor `os-name`, `hardware`, or `raw_data` platform metadata (and ignoring arbitrary `name`, `comments`, or `tags`)
- **WHEN** `Asset.from_cp_dict()` or `classify_asset_platform()` classifies `platform_family`
- **THEN** it SHALL classify `"gaia_embedded"` before generic `"gaia"`, `"maestro"` (`MHO`/`SMO`/`SGM`/`Orchestrator`/`Scalable Platform`), `"cloudguard"` (CloudGuard/AWS/Azure/GCP/VMSS), `"open_server"`, `"gaia"`, or `"unknown"` strictly from vendor attributes

#### Scenario: SCN-CACHE-019-3 — Cluster member metadata inheritance and re-classification during ClusterRelationshipManager enrichment

- **GIVEN** a parent cluster (`simple-cluster`, `CpmiGatewayCluster`, `vsx-cluster`, or `CpmiVsxClusterNetobj`) carrying `hardware`, `os_name`, and `version`, and linked child members missing one or more of those fields
- **WHEN** `ClusterRelationshipManager.enrich()` enriches the assets
- **THEN** each linked member SHALL inherit missing `hardware`, `os_name`, and `version` from its parent cluster without overwriting non-empty member values
- **AND** `ClusterRelationshipManager` SHALL recompute member `asset_role` (promoting `"cluster_member"` under a VSX cluster parent to `"vsx_cluster_member"`), `platform_family`, `is_policy_target`, and `is_execution_target`

#### Scenario: SCN-CACHE-019-4 — Cache persistence, in-place schema migration, and role/platform filtering and grouping

- **GIVEN** an existing `arodonata_assets` cache table (including legacy rows with `NULL` classification columns) and newly synced assets
- **WHEN** `DatabaseManager.initialize()` evolves the schema, `Asset` rows are round-tripped through `arodonata_assets`, and callers invoke `get_assets()`, `get_gateways()`, `query_objects()`, `describe_objects()`, MCP `list_assets()`, or MCP `query_objects()`
- **THEN** missing classification columns SHALL migrate in place without wiping cached rows and legacy `NULL` rows SHALL auto-classify on hydration
- **AND** `get_assets()`, `get_gateways()`, and MCP `list_assets()` SHALL support `roles` and `platforms` filtering, while `query_objects()` and `describe_objects()` SHALL support filtering (`roles`, `platforms`, `is_policy_target`, `is_execution_target`) and `group_by` across `asset_role`, `platform_family`, `is_policy_target`, and `is_execution_target` (including `"role"` and `"platform"` aliases)

#### Scenario: SCN-CACHE-019-5 — Canonical MDS asset routing, VSX member/self-link isolation, and MCP query_objects asset-scope parity

- **GIVEN** `"mds"` / `"CpmiMds"` assets, `vsx_cluster_member`/`vs_netobj` underscore aliases, VSX/cluster parent-child link candidates (parent lists, slot objects, pass-2 cluster links), and MCP `query_objects` calls grouping by `role`/`asset_role`/`platform`/`platform_family`/`is_policy_target`/`is_execution_target` with `types=None`
- **WHEN** callers normalize aliases, query, look up, search, enrich VSX/cluster relationships, or invoke MCP `query_objects`
- **THEN** every `ASSET_TYPE_EQUIVALENTS` alias (including `vsx_cluster_member` and `vs_netobj`) and `"mds"`/`"CpmiMds"` SHALL normalize and route cleanly to `scope="assets"`, and VSX/cluster enrichment SHALL exclude cluster members, VSX parents, Virtual Systems (from cluster members), and self-links across parent lists, slots, and cross-domain links
- **AND** MCP `query_objects` SHALL pass normalized `group_by` and asset classification filters to scope resolution so live quota, cold-cache auto-upgrade, and `cache_age_seconds` evaluate against `scope="assets"`

### Requirement: Single-Flight Coalescing Freshness Integrity and Hardened SQLite Cache Permissions

**ID**: REQ-CACHE-020\
**Intent**: Prevent stale or offline single-flight operations from suppressing concurrent smart refreshes and ensure existing SQLite cache files reject symlinks and enforce owner-only permissions.\
**Non-goals**: Base domain sync lock heartbeats (`REQ-CACHE-004`) or schema hash auto-migration (`REQ-CACHE-001`).

`DomainSyncCoordinator` SHALL prevent `mode="cache"`, looser-TTL skips, and mid-flight-invalidated flights from suppressing concurrent `mode="smart"` waiters or mislabeling fresh slices as `"failed"`, and `DatabaseManager` SHALL reject SQLite symlinks and tighten pre-existing SQLite cache files to `0o600`.

#### Scenario: SCN-CACHE-020-1 — Single-flight coalescing preserves mid-flight invalidations, mode="cache" isolation, and fresh sibling slices

- **GIVEN** concurrent `DomainSyncCoordinator.stream_ensure()` callers across `mode="cache"`, `mode="smart"` with differing `cache_ttl` values, or mid-flight `invalidate_domain()` calls
- **WHEN** a `mode="cache"` or TTL-skipped leader completes, an invalidation arrives mid-flight, or one stale item type fails while sibling item types already passed
- **THEN** waiters requiring server verification or observing newer invalidations SHALL NOT skip syncing, and sibling `fresh_types` SHALL retain `status="ok"`

#### Scenario: SCN-CACHE-020-2 — DatabaseManager rejects SQLite symlinks and enforces 0o600 on pre-existing cache files

- **GIVEN** a pre-existing SQLite cache path that is a symlink (including a dangling symlink) or an owner-owned regular file with `0644` permissions
- **WHEN** `DatabaseManager.initialize()` opens the SQLite engine
- **THEN** symlinks and non-regular files SHALL fail closed before SQLite opens them, and pre-existing regular files with group/other permission bits SHALL be tightened to `0o600`

### Requirement: Hardened SQLite Paths, Race-Free VSX Reconciliation, and Unified Search Filtering

**ID**: REQ-CACHE-021\
**Intent**: Prevent SQLite permission bypasses, cross-domain VSX upsert races, stale cold-failure timestamps, discovery secret leaks, and search filter inconsistencies.\
**Non-goals**: Changing SQLite/PostgreSQL schema table columns or `Asset` classification taxonomy (`REQ-CACHE-019`).

Database initialization MUST validate regular-file/symlink safety and `0o600` permissions even on concurrent creation or injected SQLite engines. Cross-domain VSX reconciliation MUST update only VSX-linking columns on existing rows, cold failures MUST preserve `synced_at=None`, discovery logs and `ApiQueryResult.__repr__` MUST scrub secrets, and search MUST handle `ip_subnet` on `Asset` and `types=[]`.

#### Scenario: SCN-CACHE-021-1 — SQLite hardening, cold failure synced_at, invalidation watermark, and discovery redaction

- **GIVEN** concurrent SQLite file initialization or an injected file-backed SQLite engine, a failed cold domain sync, a mid-flight domain-list invalidation, or a failing `show-domains` response
- **WHEN** `DatabaseManager` initializes, sync/discovery failures record state, or `DomainListRefreshTracker.mark_refreshed()` completes
- **THEN** SQLite paths SHALL verify non-symlink regular files with `0o600` mode, cold failed slices SHALL retain `synced_at=None`, and mid-flight invalidations SHALL remain preserved
- **AND** domain discovery warnings and `ApiQueryResult.__repr__` SHALL redact SIDs and secrets

#### Scenario: SCN-CACHE-021-2 — Race-free partial VSX reconciliation and strict member exclusions

- **GIVEN** concurrent per-domain `refresh_assets()` runs alongside cross-domain VSX reconciliation, or mixed cluster/VSX payloads containing Virtual Systems and VSX cluster members
- **WHEN** `reconcile_cross_domain()` persists VSX links or `ClusterRelationshipManager.enrich()` links hierarchy relationships
- **THEN** cross-domain reconciliation SHALL update only VSX-linking columns conditionally on existing rows without overwriting concurrent domain refreshes or resurrecting deleted assets
- **AND** Virtual Systems SHALL be excluded from cluster member lists and VSX members excluded from VSX parent candidates per `SCN-CACHE-019-5`

#### Scenario: SCN-CACHE-021-3 — Asset ip_subnet matching, empty types=[] short-circuit, and shared type partitioning

- **GIVEN** cached `Asset` rows with primary or interface IPs queried with `ip_subnet`, or a `search_objects()` / `query_objects()` call with `types=[]`
- **WHEN** `SearchService` partitions entity types and evaluates queries
- **THEN** `query_objects(ip_subnet=...)` SHALL evaluate CIDR/range containment against `Asset` primary and interface IPv4 addresses
- **AND** explicit `types=[]` SHALL return zero matches without refreshing or querying default types via one unified type-partitioning helper

### Requirement: External SQLite URI Hardening, Complete Incremental Sync, and Failure Cooldown Tracking

**ID**: REQ-CACHE-022\
**Intent**: Close world-readable SQLite cache leaks, silent >10-session smart-fast sync truncation, and bypassed discovery-failure cooldowns.\
**Non-goals**: Changing SQL table schemas (`REQ-CACHE-001`) or cache TTL configuration (`REQ-CACHE-004`).

SQLite cache initialization MUST resolve `file:` URI paths, reject symlinks, and enforce `0o700`/`0o600` permissions even for externally injected `AsyncEngine` files created on first connect. `smart-fast` incremental sync MUST paginate `show-changes` or fall back to full reload whenever Check Point truncates sessions (`to < total`). Domain discovery MUST track failure timestamps independently of `synced_at` for the 5-second cooldown.

#### Scenario: SCN-CACHE-022-1 — External SQLite AsyncEngine and file: URI paths enforce 0o600 and symlink safety

- **GIVEN** an externally constructed file-backed SQLite `AsyncEngine` targeting a non-existent path or a `sqlite+aiosqlite:///file:/path/cache.db?uri=true` URL
- **WHEN** `ArodonataClient` initializes storage
- **THEN** the database directory SHALL be hardened to `0o700`, symlink targets SHALL be rejected, and the newly created SQLite file SHALL be `0o600` (never `0o644`)

#### Scenario: SCN-CACHE-022-2 — smart-fast sync handles >10 published sessions and honors discovery failure cooldown

- **GIVEN** more than 10 sessions were published since the cached head, or `show-domains` fails after TTL expiry
- **WHEN** `refresh_objects`/`refresh_services(mode="smart-fast")` or `resolve_target_domains()` runs
- **THEN** `smart-fast` sync SHALL paginate `show-changes` (or fall back to atomic full reload when `to < total`) so no sessions are dropped before stamping the new head
- **AND** subsequent `resolve_target_domains()` calls within 5 seconds of the failure SHALL honor the cooldown without issuing an immediate redundant `mode="force"` retry

### Requirement: Fail-Fast Non-Transient Lock Errors, Bounded Incremental Sync, Cooldown Preservation, and Multi-Domain Queries

**ID**: REQ-CACHE-023\
**Intent**: Prevent non-transient DB faults from causing lock spin-waits, prevent detached DB/lock cleanup on cancellation, bound smart-fast show-changes polling, honor discovery failure cooldowns, and honor domains filters in query_objects.\
**Non-goals**: Altering distributed lock table DDL (`REQ-CACHE-003`) or smart-fast object-type change detection rules (`REQ-CACHE-005`).

Distributed lock operations MUST re-raise non-transient database errors immediately and complete release/reconciliation cleanup within a bounded cancel-resilient wait without detaching DB writes or swallowing `CancelledError`. Per-server domain invalidation MUST honor the 5-second failure cooldown. `smart-fast` incremental sync MUST enforce a bounded `show-changes` page ceiling. `query_objects()` MUST apply `domains=[...]` across `describe` and list/count queries.

#### Scenario: SCN-CACHE-023-1 — Non-transient lock DB errors fail fast and post-invalidation discovery errors honor cooldown

- **GIVEN** a non-transient database error on `arodonata_distributed_locks` or a failing `show-domains` call immediately following `invalidate_domain(mgmt_name, None)`
- **WHEN** `LockPort.lock()` runs or subsequent `smart` calls invoke `DomainService` within 5 seconds
- **THEN** non-transient lock database errors SHALL propagate immediately without spinning for `login_max_wait` or masking sync errors as `skipped_domains`
- **AND** `DomainListRefreshTracker` SHALL honor the 5-second failure cooldown even while the server was previously invalidated

#### Scenario: SCN-CACHE-023-2 — Smart-fast show-changes pagination enforces a page ceiling and falls back to full reload

- **GIVEN** a warm domain where concurrent publishing of untracked entities produces many `show-changes` pages keeping tracked delta count below `max_incremental_changes`
- **WHEN** `refresh_objects(..., mode="smart-fast")` or `refresh_services(..., mode="smart-fast")` runs
- **THEN** incremental sync SHALL abort pagination once the `show-changes` page cap is reached and fall back to an atomic type-scoped full reload

#### Scenario: SCN-CACHE-023-3 — query_objects honors domains filter in describe and when domain_name is also supplied

- **GIVEN** cached inventory across `"Domain1"`, `"Domain2"`, and `"Domain3"`
- **WHEN** `query_objects()` is called with `domains=["Domain1", "Domain2"]` and `aggregate="describe"`, or with `domain_name="Domain1", domains=["Domain1", "Domain2"]`
- **THEN** `describe` SHALL evaluate cold-cache state and aggregate totals strictly across `"Domain1"` and `"Domain2"`
- **AND** list/count queries SHALL return rows from both `"Domain1"` and `"Domain2"` rather than dropping sibling domains

#### Scenario: SCN-CACHE-023-4 — Cancel-resilient bounded cleanup prevents detached DB writes in lock release, VSX reconciliation, and rate-limiter slots

- **GIVEN** an active `SqlLockAdapter.lock()`, `AssetRefreshService.refresh_assets()`/`stream_refresh_assets()` VSX reconciliation cleanup, or `RateLimiter.slot()` releasing a DB slot lock when `asyncio.CancelledError` arrives during cleanup
- **WHEN** the coroutine unwinds through its `finally` block
- **THEN** the inner release or reconciliation task SHALL complete within its bounded deadline before unwinding (never detaching a live DB write)
- **AND** pending `CancelledError` SHALL propagate cleanly while non-transient lock release errors still propagate when `body_err is None` and never mask an active `body_err`

### Requirement: Sync Lock-Loss Abort, Bounded Local Cache Queries, and Formal VSX Port Contract

**ID**: REQ-CACHE-024\
**Intent**: Prevent unlocked concurrent cache writes after lock-renewal loss, prevent unbounded full-table memory exhaustion in local search/query paths, and enforce formal port boundaries for conditional VSX link updates.\
**Non-goals**: Base lock acquisition retries (`REQ-CACHE-003`) or VSX reconciliation linking rules (`REQ-CACHE-017`, `REQ-CACHE-021`).

The sync coordinator SHALL cancel an in-flight domain sync immediately when lock renewal returns `False` or raises a non-transient error and record a failed sync outcome. Local `query_objects`/`describe_objects` paths SHALL push SQL-expressible filters down to cache adapters, use a lightweight existence probe for cold-cache checks, and enforce a bounded local scan cap. `AssetCachePort` SHALL declare conditional VSX link updates formally and fail closed when unsupported.

#### Scenario: SCN-CACHE-024-1 — Sync heartbeat aborts in-flight handler on lock renewal failure or non-transient DB error

- **GIVEN** an active locked domain sync whose periodic `LockPort.renew()` call returns `False` or raises a non-transient database error
- **WHEN** the heartbeat loop observes the renewal failure
- **THEN** the coordinator SHALL cancel the in-flight sync handler before unlocked cache writes complete
- **AND** it SHALL emit a `DomainSyncFailedEvent` and record the domain as failed without stamping `status="ok"`

#### Scenario: SCN-CACHE-024-2 — Local cache queries push down SQL filters, avoid full-table cold probes, and cap unbounded scans

- **GIVEN** cached objects, services, and assets across multiple domains or management servers
- **WHEN** `query_objects()` or `describe_objects()` executes with domain sets, object/service/asset types, or asset role/platform/policy flags, OR probes an empty cache
- **THEN** the cache adapter SHALL filter matching domains, types, and asset columns in SQL and use a lightweight `EXISTS` probe instead of hydrating full tables
- **AND** an unfiltered local scan exceeding the configured safety cap SHALL fail closed with a `ValidationError` instructing the caller to narrow filters

#### Scenario: SCN-CACHE-024-3 — Conditional VSX link reconciliation uses formal AssetCachePort and LockPort contracts

- **GIVEN** `AssetService` performing cross-domain VSX reconciliation with an `AssetCachePort` and explicit `LockPort`
- **WHEN** the cache adapter implements `AssetCachePort.update_assets_vsx_links` vs when a custom test double lacks it
- **THEN** reconciliation SHALL acquire the explicit `LockPort` without private-attribute `getattr` duck-typing and invoke `update_assets_vsx_links`
- **AND** if conditional VSX updating is unavailable, reconciliation SHALL fail closed by skipping the write with a warning instead of falling back to full-row `upsert_assets()`

#### Scenario: SCN-CACHE-024-4 — Delayed post-lock failure recording never regresses a newer cross-worker ok sync state

- **GIVEN** two workers syncing the same domain slice where Worker A loses or releases its distributed lock and records its failure late, while Worker B commits a newer `status="ok"` `DomainSyncState` in between
- **WHEN** Worker A persists its `status="failed"` slice metadata after the lock was released or lost
- **THEN** failures observed while still holding the distributed lock SHALL be recorded inside the lock before release
- **AND** any post-release or lock-lost failure upsert SHALL skip overwriting a persisted slice whose `status="ok"` carries a `synced_at` at or after the failing run's start timestamp, preserving Worker B's newer successful state
- **AND** the failing worker SHALL still report the domain as failed in its own event stream and result bookkeeping, and single-worker failure recording for slices without a newer `ok` state SHALL behave exactly as before

### Requirement: Accurate Distributed Lock Holder Diagnostics and Deadlock-Free Cross-Worker Sync Contention Handling

**ID**: REQ-CACHE-025\
**Intent**: Ensure distributed lock collision logs identify the true lock holder and expiration rather than the failed requester, and enable bounded cross-worker wait/coalescing without holding MDS semaphore permits or risking deadlocks.\
**Non-goals**: Changing `arodonata_distributed_locks` DDL (`REQ-CACHE-001`), mid-flight lock renewal heartbeat semantics (`REQ-CACHE-024`), or in-process single-flight coalescing (`REQ-CACHE-020`).

`SqlLockAdapter` SHALL report the actual active lock holder (`holder_owner_id`, `holder_expires_at`) alongside `requester_owner_id` and `lock_key` on `LockAcquisitionError`. `DomainSyncCoordinator` SHALL emit `DomainSyncStartedEvent` only after acquiring the domain lock and, when `sync_lock_wait_timeout > 0`, SHALL release the per-MDS semaphore permit before waiting/polling for cross-worker completion or lock release, never holding a distributed lock while awaiting an MDS permit.

#### Scenario: SCN-CACHE-025-1 — LockAcquisitionError reports actual active holder owner_id and expires_at alongside requester

- **GIVEN** `worker-holder-A` holds an active lock on `sync:mds1:AMER-04:objects` in `arodonata_distributed_locks` with expiration `T_exp`
- **WHEN** `worker-requester-B` fails to acquire that lock via `SqlLockAdapter.lock()` (either on active-row check or concurrent insert `IntegrityError`)
- **THEN** `SqlLockAdapter` SHALL raise `LockAcquisitionError` exposing `lock_key="sync:mds1:AMER-04:objects"`, `holder_owner_id="worker-holder-A"`, `holder_expires_at=T_exp`, and `requester_owner_id="worker-requester-B"`
- **AND** the error message SHALL clearly distinguish the active holder (`held by owner='worker-holder-A'`) and its expiration timestamp from `requester='worker-requester-B'`

#### Scenario: SCN-CACHE-025-2 — Immediate skip default emits holder diagnostics without premature DomainSyncStartedEvent

- **GIVEN** `sync_lock_wait_timeout=0.0` (default) and another worker holds `sync:mds1:AMER-04:objects`
- **WHEN** `DomainSyncCoordinator.stream_ensure()` runs for `AMER-04`
- **THEN** the coordinator SHALL NOT emit `DomainSyncStartedEvent` or `DomainSyncFailedEvent`, SHALL keep `arodonata_domain_sync_state.status` unchanged, and SHALL emit `DomainSyncSkippedEvent` containing the active `holder_owner_id`, `holder_expires_at`, and `requester_owner_id` in message and `details`

#### Scenario: SCN-CACHE-025-3 — Bounded cross-worker wait releases MDS semaphore permit and coalesces on sibling worker completion

- **GIVEN** `sync_lock_wait_timeout > 0` on an MDS with `domain_sync_concurrency=1`, where `worker-A` holds the lock on `DomLocked` while `DomFree` is also queued on the same MDS
- **WHEN** `worker-B` runs `DomainSyncCoordinator.ensure()` across `["DomLocked", "DomFree"]`
- **THEN** `worker-B` SHALL immediately release the per-MDS semaphore permit upon `LockAcquisitionError` so `DomFree` synchronizes concurrently without starvation or deadlock
- **AND** if `worker-A` finishes and commits fresh `DomainSyncState` within `sync_lock_wait_timeout` in `"smart"`/`"smart-fast"` mode, `worker-B` SHALL coalesce cross-worker and emit `DomainSyncSkippedEvent` with the populated fresh cache
- **AND** if `worker-A` releases the lock without fresh state (or in `"force"` mode), `worker-B` SHALL re-acquire the MDS permit and lock to complete synchronization; if `sync_lock_wait_timeout` expires while still held, `worker-B` SHALL skip cleanly with holder diagnostics

#### Scenario: SCN-CACHE-025-4 — Re-entrant coordinator calls never wait on contended distributed locks while holding outer MDS permits

- **GIVEN** `sync_lock_wait_timeout > 0` and a re-entrant `DomainSyncCoordinator` call executing while the current task already holds an outer per-MDS permit
- **WHEN** the inner call encounters a distributed lock held by another worker
- **THEN** the coordinator SHALL skip immediately without blocking on `sync_lock_wait_timeout` while holding the outer MDS permit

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

### Requirement: Multi-MDS Domain Set Resolution, Race-Safe Probe Refresh, Bounded Local Search, and Legacy Asset Parity

**ID**: REQ-CACHE-027\
**Intent**: Prevent missing-domain omissions on multi-MDS syncs, probe-race sync regressions, unbounded local search hydration, and dropped legacy migrated assets.\
**Non-goals**: Changing remote Check Point sync pagination limits or adding new cache tables.

Multi-MDS target domain resolution SHALL trigger forced discovery whenever any requested domain name is absent across matched domains, unlocked fresh-slice probe refreshes SHALL update sync timestamps conditionally without regressing concurrent worker state, and local search/lookup paths SHALL push filters to SQL and enforce `max_cache_scan_rows` while preserving filter parity for migrated legacy asset rows with NULL classification columns.

#### Scenario: SCN-CACHE-027-1 — Multi-MDS target domain resolution triggers forced discovery whenever any requested domain name is absent

- **GIVEN** two MDS servers both caching a shared domain name (`Global`) while a newly added domain is absent from cache
- **WHEN** a smart sync targets both the shared domain name and the uncached domain name with `mgmt_name=None`
- **THEN** target domain resolution SHALL detect the missing domain name by set membership and trigger `cache_mode="force"` discovery

#### Scenario: SCN-CACHE-027-2 — Unlocked fresh-slice probe timestamp refresh never regresses a newer concurrent worker sync state

- **GIVEN** an unlocked staleness probe observing a fresh slice while another worker concurrently completes a locked sync for a newer published session
- **WHEN** the probe records its verified timestamp
- **THEN** the conditional state update SHALL NOT overwrite the newer worker's `last_published_at`, `last_session_uid`, or `object_count`

#### Scenario: SCN-CACHE-027-3 — Local search and lookup paths push filters to SQL and enforce max_cache_scan_rows while preserving migrated legacy asset filters

- **GIVEN** a cache exceeding `max_cache_scan_rows` or containing legacy `arodonata_assets` rows migrated in place before classification columns existed
- **WHEN** `search_objects()`, `find_object()`, `resolve_group_with_members()`, or `query_objects()` runs
- **THEN** local search and lookup paths SHALL push domain/type filters to SQL, enforce `max_cache_scan_rows` fail-closed (using a lightweight distinct-domain probe for implicit domain detection), and return migrated legacy asset rows matching role/platform/target filters

### Requirement: Fail-Closed VSX Enrichment, Strict Session Cleanliness Probe, and Consistent Rulebase Snapshot Reads

**ID**: REQ-CACHE-028\
**Intent**: Prevent incomplete VSX enrichment, fail-open `show-session` text bypasses, skipped lock-contended VSX reconciles, and torn multi-table rulebase reads from corrupting shared cache state.\
**Non-goals**: Changing `DomainSyncCoordinator` locking order (`REQ-CACHE-003`, `REQ-CACHE-004`).

VSX `show-generic-objects` enrichment SHALL ignore only explicit unsupported-class responses (propagating transport, auth, and server errors), cross-domain VSX reconciliation SHALL persist a pending marker when lock-contended, `verify_session_clean()` SHALL fail closed on every `show-session` failure, and `get_domain_rulebase()` reads SHALL execute inside a consistent snapshot transaction.

#### Scenario: SCN-CACHE-028-1 — Transient VSX generic-object failures do not commit status='ok' and contended VSX reconcile retries

- **GIVEN** a VSX domain where `show-generic-objects` encounters a transient timeout/5xx error (vs explicit unsupported-class response), OR cross-domain VSX reconcile hits `LockAcquisitionError`
- **WHEN** `refresh_assets()` runs across domains
- **THEN** transport, auth, and 5xx `show-generic-objects` failures SHALL propagate (recording `status="failed"` rather than `status="ok"`) while explicit unsupported-class responses remain tolerated
- **AND** lock-contended cross-domain VSX reconciliation SHALL record a per-management pending marker so a subsequent `refresh_assets()` executes reconciliation even when `wrote_any` is `False`

#### Scenario: SCN-CACHE-028-2 — verify_session_clean fails closed on command_not_found, unknown command, and not implemented errors

- **GIVEN** a `show-session` response returning `success=False` with `"command_not_found"`, `"unknown command"`, or `"not implemented"` error text
- **WHEN** `DomainSyncCoordinator` or topology refresh calls `verify_session_clean()` before writing shared cache tables
- **THEN** `verify_session_clean()` SHALL raise `DirtySessionError` with `sid`s redacted rather than returning silently

#### Scenario: SCN-CACHE-028-3 — Rulebase cache reads execute in a consistent snapshot transaction

- **GIVEN** concurrent `replace_domain_rulebase()` writes and `get_domain_rulebase()` / `get_domain_rulebase_packages()` reads
- **WHEN** the reader loads package layers, layers, sections, and rules
- **THEN** all `SELECT` statements SHALL run within one consistent snapshot transaction (`REPEATABLE READ` read-only on PostgreSQL / explicit `BEGIN` on SQLite) so mixed old/new rulebase snapshots cannot be returned

### Requirement: ElasticXL Platform, Virtual Switch and Log Server Roles, CPVersion Normalization, and `vs_slot_obj` Linking

**ID**: REQ-CACHE-029\
**Intent**: Align asset role/platform classification, nested MDS version parsing, and cross-domain VSX slot linking with observed R81.20–R82.20 Check Point API payloads.\
**Non-goals**: Live gateway SSH/CPRID route collection target selection (`REQ-TOPO-033`).

`Asset` classification SHALL map `hardware="ElasticXL"` to `elasticxl`, Domain Log Servers (`logging-and-status=True`, `network-policy-management=False`) to `log_server`, unwrap `CPVersion` dicts, correlate `vs_slot_obj` across domains, and classify empty-IP `CpmiVsClusterNetobj`/`CpmiVsNetobj` payloads (`ipv4/ipv6-address`, `ipaddr/6`) with `isBridge=True` or `firewall="NOT_MINUS_INSTALLED"` and no active blades as `virtual_switch` (keeping Bridge VS and stubs as `virtual_system`).

#### Scenario: SCN-CACHE-029-1 — ElasticXL Platform, Domain Log Server Role, and CPVersion Dict Extraction

- **GIVEN** raw Check Point responses containing an ElasticXL gateway (`hardware="ElasticXL"`), a Domain Log Server (`logging-and-status=True`, `secondary=True`, `network-policy-management=False`), and an MDS object whose `version` field is a nested `CPVersion` dict (`{"name": "R82.20", "display-name": "R82.20", "type": "CPVersion"}`)
- **WHEN** `Asset.from_cp_dict()` normalizes and classifies those objects
- **THEN** the ElasticXL asset SHALL receive `platform_family="elasticxl"`
- **AND** the Domain Log Server SHALL receive `asset_role="log_server"` (not `"management_server"`), and the MDS `version` SHALL normalize to `"R82.20"`

#### Scenario: SCN-CACHE-029-2 — Virtual Switch Non-Policy-Target Classification

- **GIVEN** a Legacy VSX Virtual Switch (`CpmiVsClusterNetobj` or `CpmiVsNetobj`) with `ipv4-address=None`, `ipv6-address=None`, and empty `network-security-blades={}`
- **WHEN** `Asset` classification runs
- **THEN** the asset SHALL receive `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`

#### Scenario: SCN-CACHE-029-3 — Cross-Domain `vs_slot_obj` Asset Correlation

- **GIVEN** a cross-domain Virtual System (`CpmiVsClusterNetobj` with `parent_asset_id=None` in `Dom-App`) and a corresponding standalone `vs_slot_obj` asset linked to the parent VSX chassis in `Dom-Core`
- **WHEN** `VSXRelationshipManager.reconcile_cross_domain()` reconciles cached assets across domains for that management server
- **THEN** the cross-domain Virtual System SHALL receive the parent VSX chassis's `parent_uid`, `parent_name`, `parent_id`, and `parent_asset_id`
- **AND** the `vs_slot_obj` stub SHALL remain excluded from `is_policy_target=True`

#### Scenario: SCN-CACHE-029-4 — CPMI show-generic-objects L2 Virtual Switch classification guards Bridge-mode L2 Firewall VS and minimal stubs

- **GIVEN** CPMI `show-generic-objects` payloads for (1) an L2 Virtual Switch (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, absent `network-security-blades`), (2) a Bridge-mode L2 Firewall VS (`isBridge=True` with `firewall="INSTALLED"`, `firewall=True`, unrecognized `firewall`, active `network-security-blades`, or non-empty `ipaddr`), and (3) a minimal L3 VS stub lacking IP, `isBridge`, `firewall`, and `network-security-blades`, plus pre-existing cached VS rows
- **WHEN** `Asset` classification, `VSXRelationshipManager` generic-object merging, or cache read hydration runs
- **THEN** the CPMI L2 Virtual Switch SHALL classify (and reclassify upon generic-object merge or cache read) as `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`
- **AND** both the Bridge-mode L2 Firewall VS (including unrecognized `firewall` values) and the minimal L3 VS stub SHALL classify as `asset_role="virtual_system"` (`is_policy_target=True`)
- **AND** `get_assets(roles=["virtual_switch"])` and `get_assets(is_policy_target=False)` SHALL admit pre-upgrade VS child rows persisted with `asset_role="virtual_system"` as SQL candidates so read hydration self-heals them, while healed rows SHALL be excluded from `roles=["virtual_system"]` and `is_policy_target=True` results by post-hydration filtering

### Requirement: Discovery Failure Visibility, SQL-Pushed Inventory Filters, SQLite Listener Cleanup, and Lossless CPObject Mapping

**ID**: REQ-CACHE-030\
**Intent**: Prevent partial/cached domain rows from hiding `show-domains` failures, ensure `limit` applies after SQL filtering and `WriteSession` overlay merges, avoid mutating SQLAlchemy listeners on external SQLite engines, and preserve `CPObject` application-site/metadata fields on direct cache writes.\
**Non-goals**: Altering `DomainSyncCoordinator` smart TTL calculations (`REQ-CACHE-004`).

`collect_discovery_failures()` SHALL surface failed System Data discovery unless all requested domains resolved cleanly; inventory getters SHALL push filters into SQL and apply `limit` after overlay merges; `DatabaseManager` SHALL NEVER attach or remove SQLAlchemy `connect` or `checkout` listeners on external SQLite engines; and `_cp_object_to_row()` SHALL preserve `CPObject` fields in `raw_data`.

#### Scenario: SCN-CACHE-030-1 — collect_discovery_failures reports failed show-domains even with preserved cached domains

- **GIVEN** an MDS server whose System Data `domains` sync state is `status="failed"` while previously cached or partial page-1 domains remain in `arodonata_domains`
- **WHEN** a non-`"cache"` sync calls `collect_discovery_failures()` without an all-satisfied explicit domain subset
- **THEN** `collect_discovery_failures()` SHALL include `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` in `failed_domains` and emit `DomainSyncFailedEvent` while still allowing sync over preserved domains
- **AND** `resolve_target_domains()` SHALL synthesize lightweight placeholder `DomainInfo` rows only under `mode="cache"`, so live-sync modes (`smart`, `smart-fast`, `force`) resolve zero domains after a cold discovery failure
- **AND** synthesized `domain:{mgmt_name}:{name}` placeholder rows SHALL never count as cleanly resolved explicit domains when evaluating the all-satisfied early return

#### Scenario: SCN-CACHE-030-2 — Inventory getters push filters into SQL and defer limit until after WriteSession overlay merge

- **GIVEN** cached assets/objects/services across multiple roles, platforms, and `"Global"` alongside an active `WriteSession` overlay
- **WHEN** `get_assets(roles=..., platforms=..., limit=...)` or `get_objects(include_global=False, limit=...)` / `get_services(...)` runs
- **THEN** `roles`, `platforms`, and `exclude_global` SHALL be evaluated in SQL before `LIMIT` and final `limit` truncation SHALL happen after merging active `WriteSession` overlay entries

#### Scenario: SCN-CACHE-030-3 — DatabaseManager detaches SQLite connect listener on close and CPObject round-trips losslessly

- **GIVEN** an external SQLite `AsyncEngine` shared across multiple `DatabaseManager` lifecycles with a sibling `connect` listener, or a `CPObject` constructed directly with `primary_category`/`url_list`/`description`/`groups` without `raw_data`
- **WHEN** `DatabaseManager` initializes, executes queries, and closes, or `_cp_object_to_row()` / `_row_to_cp_object()` round-trips the object
- **THEN** `DatabaseManager` SHALL attach and remove zero `connect`/`checkout` listeners on `external_engine.sync_engine` before, during, and after its lifecycle without disturbing sibling listeners
- **AND** `_cp_object_to_row()` SHALL populate canonical Check Point `raw_data` keys so all application-site and metadata fields survive cache round-trips

### Requirement: Lossless and Idempotent Store/Load for All Cached Model Types

**ID**: REQ-CACHE-031\
**Intent**: Guarantee that no caller-settable field of a cached model is dropped or altered by persistence, for any value and for models constructed without `raw_data`.\
**Non-goals**: Changing table schemas, the documented defaulting of `original_domain` to `domain_name`, or naive-UTC timestamp normalization.

For `DomainInfo`, `CPObject`, `CPService`, `Asset`, `GatewayTopologyEntry`, topology annotations and exclusions, and every cached rulebase entry type, storing a model through `CachePort` and loading it back SHALL return a model equal to the original on all caller-settable fields. Storing the loaded model again SHALL produce an identical stored row.

#### Scenario: SCN-CACHE-031-1 — Arbitrary CPObject built without raw_data survives store and load

- **GIVEN** any valid `CPObject` constructed directly with `raw_data={}` and arbitrary `description`, `groups`, `tags`, `members`, and `application-site` fields
- **WHEN** it is stored and loaded back
- **THEN** every caller-settable field SHALL equal the original value

#### Scenario: SCN-CACHE-031-2 — Store/load is idempotent for every cached model type

- **GIVEN** any valid instance of each cached model type
- **WHEN** it is stored, loaded, and stored again
- **THEN** the second stored row SHALL be identical to the first

#### Scenario: SCN-CACHE-031-3 — Limit equals truncation of the unlimited result under an overlay

- **GIVEN** a cache holding objects, services, and assets and an active `WriteSession` overlay with pending adds, edits, and deletes
- **WHEN** a query runs with `limit=n` and again with no limit using the same filters
- **THEN** the limited result SHALL equal the first `n` items of the unlimited result

### Requirement: Typed Cache Query Models and Fail-Closed RawFilter Validation

**ID**: REQ-CACHE-032\
**Intent**: Express rich object and service cache predicates in `arodonata.core` without leaking SQLAlchemy or dialect syntax into callers.\
**Non-goals**: Rulebase cache queries or arbitrary SQL expression passthrough (`REQ-RULE-001`).

`arodonata` SHALL export frozen `RawFilter`, `ObjectQuery`, and `ServiceQuery` models in `arodonata.core` (re-exported from `arodonata`). `RawFilter(path, op, value=None)` SHALL enforce a strict dot-separated JSON path allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and validate value types fail-closed with `ValidationError` across `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, and `any_icontains`.

#### Scenario: SCN-CACHE-032-1 — Valid RawFilter paths and typed operator payloads construct cleanly

- **WHEN** a caller constructs `RawFilter` instances with allow-listed Check Point paths (including hyphenated keys such as `nat-settings.auto-rule` or `ipv4-address`) and valid payloads for `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, or `any_icontains`
- **THEN** each `RawFilter` SHALL validate cleanly as an immutable model
- **AND** `ObjectQuery` and `ServiceQuery` SHALL accept `mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `tags`, `name_pattern`, `exclude_global`, `raw_filters`, `limit`, `offset`, and allow-listed `order_by` (plus `port` and `protocol` on `ServiceQuery`)

#### Scenario: SCN-CACHE-032-2 — Invalid RawFilter paths, operators, or value types fail closed with ValidationError

- **WHEN** a caller passes an empty path, SQL/JSONPath metacharacters (such as quotes, `$`, `[0]`, whitespace, or `..`), a path exceeding 128 characters or 8 segments, an unknown operator, or an incompatible `value` type (such as `str` for `in` or non-`str` for `contains`)
- **THEN** `RawFilter` construction SHALL raise `ValidationError` fail-closed

#### Scenario: SCN-CACHE-032-3 — ObjectQuery and ServiceQuery reject conflicting scopes and invalid pagination or ordering

- **WHEN** a caller constructs `ObjectQuery` or `ServiceQuery` with both `domain_name` and `domains`, a negative `limit` or `offset`, or a non-allow-listed `order_by` column
- **THEN** query construction SHALL raise `ValidationError` fail-closed

### Requirement: Dialect-Isolated Cache Query Compilation and WriteSession Overlay Parity

**ID**: REQ-CACHE-033\
**Intent**: Guarantee identical, SQL-injection-free query results across SQLite, PostgreSQL, and active `WriteSession` overlays across local and deduplicated shared tables.\
**Non-goals**: Database schema migration (`REQ-CACHE-001`) or live Check Point API refresh modes (`REQ-CACHE-005`).

`ObjectCachePort` and `ServiceCachePort` implementations SHALL compile `ObjectQuery`, `ServiceQuery`, and `RawFilter` strictly inside the storage adapter using parameterized bind values, strict JSON type discrimination (`bool` vs `int` vs `str`), escaped `LIKE` patterns for `name_pattern`, and safe post-filtering prior to `offset`/`limit` for `tags`, `any_*` array operators, and active `WriteSession` overlays.

#### Scenario: SCN-CACHE-033-1 — SQLite query execution matches pure-Python reference oracle across generated queries

- **GIVEN** arbitrary cached `CPObject` and `CPService` datasets containing nested dicts, scalar arrays, missing keys, `null` values, tags, and wildcard characters in names
- **WHEN** `ObjectCachePort.get_objects(query=...)` and `ServiceCachePort.get_services(query=...)` execute on SQLite
- **THEN** the returned ordered entity lists SHALL match an independent pure-Python reference evaluator 1-to-1 across all operators, `tags` (`ANY` case-insensitive), `name_pattern` (escaped `LIKE` with `*`/`?`), `order_by`, `offset`, and `limit`

#### Scenario: SCN-CACHE-033-2 — Strict JSON type discrimination prevents bool, int, and str coercion

- **GIVEN** cached objects whose `raw_data` holds JSON `true`, integer `1`, and string `"true"` at queried paths
- **WHEN** `RawFilter` evaluates `eq`, `ne`, or `in` with `True`, `1`, or `"true"`, or `exists` / `eq(None)` / `ne(None)` on missing or `null` paths
- **THEN** `True` SHALL match only JSON boolean `true` (never integer `1` or string `"true"`), `eq(None)` and `exists(False)` SHALL match missing or `null` paths, and `ne(x)` for non-`None` `x` SHALL require the path to exist (non-`null`) and differ from `x`

#### Scenario: SCN-CACHE-033-3 — Active WriteSession overlay merges before filtering, ordering, and pagination

- **GIVEN** an active `WriteSession` with pending object or service additions, edits, and deletions matching the query scope
- **WHEN** `ObjectService.get_objects(query=...)` or `ServiceCacheService.get_services(query=...)` executes with `tags`, `name_pattern`, `raw_filters`, `order_by`, `offset`, and `limit`
- **THEN** `offset` and `limit` SHALL be applied strictly after merging the `WriteSession` overlay, evaluating all query predicates on merged items, and sorting by `order_by`

#### Scenario: SCN-CACHE-033-4 — PostgreSQL dialect compilation uses parameterized JSONB expressions without DDL changes

- **WHEN** the storage query compiler renders `ObjectQuery` and `ServiceQuery` statements for the PostgreSQL dialect
- **THEN** every `RawFilter` predicate SHALL emit parameterized `CAST(...raw_data AS JSONB)` / `jsonb_extract_path` / `jsonb_extract_path_text` expressions across local and shared/reference branches with bind parameters and zero user-value string interpolation
- **AND** existing `arodonata_objects` and `arodonata_services` table DDL SHALL remain unchanged (deduplication uses additive tables in `ARODONATA_TABLE_NAMES`)

### Requirement: Backward-Compatible Typed Query Forwarding Across Ports, Services, and Client Facade

**ID**: REQ-CACHE-034\
**Intent**: Allow downstream consumers to adopt typed cache queries incrementally without breaking existing flat-kwarg callers.\
**Non-goals**: Removing or deprecating existing flat keyword arguments on `ArodonataClient` (`REQ-CLIENT-003`).

`ObjectCachePort.get_objects`, `ServiceCachePort.get_services`, `ObjectService.get_objects`, `ServiceCacheService.get_services`, and `ArodonataClient.{get_objects, get_services}` SHALL accept keyword-only `query` (and `raw_filters` on client/search read methods) alongside existing flat kwargs, preserving flat-kwarg behavior when `query` is omitted and failing closed with `ValidationError` when `query` is combined with conflicting flat filter arguments.

#### Scenario: SCN-CACHE-034-1 — Existing flat keyword arguments preserve identical behavior

- **WHEN** callers invoke `ArodonataClient.get_objects(...)`, `ArodonataClient.get_services(...)`, `ObjectCachePort.get_objects(...)`, or `ServiceCachePort.get_services(...)` using only existing flat keyword arguments
- **THEN** each call SHALL return identical results to pre-change behavior without requiring `ObjectQuery` or `ServiceQuery`

#### Scenario: SCN-CACHE-034-2 — Client and SearchService forward query and raw_filters and reject conflicting arguments

- **WHEN** callers pass `query=ObjectQuery(...)` or `raw_filters=[...]` to `ArodonataClient.get_objects`, `ArodonataClient.get_services`, or `ArodonataClient.query_objects` (`SearchService.query_objects`)
- **THEN** the typed query and `raw_filters` SHALL be forwarded and enforced consistently with `WriteSession` overlays
- **AND** passing `query=...` together with any conflicting flat filter argument (such as `mgmt_name`, `domain`, `domains`, `types`, `names`, `uids`, `include_global`, `exclude_global`, `limit`, or `raw_filters`) SHALL raise `ValidationError`

### Requirement: Shared-DB Coexistence with External SQLite WAL Engines and Listener Cleanup

**ID**: REQ-CACHE-035\
**Intent**: Guarantee that host applications sharing a SQLite WAL `AsyncEngine` with `ArodonataClient(engine=...)` can safely evolve foreign `app_*` tables alongside `ARODONATA_TABLE_NAMES` without schema interference or SQLAlchemy listener mutation across client lifecycles.\
**Non-goals**: Managing or migrating host application tables outside `ARODONATA_TABLE_NAMES` (`REQ-CACHE-001`).

When operating on a caller-supplied external SQLite WAL `AsyncEngine` with foreign `app_*` tables, `DatabaseManager.initialize()` SHALL manage strictly the tables in `ARODONATA_TABLE_NAMES`, leave foreign `app_*` tables and WAL mode untouched, perform zero SQLAlchemy `connect`/`checkout` listener attachment or removal across the client lifecycle, and leave the caller's engine open upon `close()`.

#### Scenario: SCN-CACHE-035-1 — External SQLite WAL engine preserves foreign app_* tables and matches ARODONATA_TABLE_NAMES exactly

- **GIVEN** a caller-owned file-based SQLite WAL `AsyncEngine` containing pre-existing foreign tables (`app_tenants`, `app_jobs`) populated with rows
- **WHEN** `ArodonataClient(engine=external_engine)` initializes, executes cache writes/reads, and closes
- **THEN** the set of `arodonata_*` tables created in the database SHALL equal `ARODONATA_TABLE_NAMES` exactly
- **AND** `app_tenants` and `app_jobs` schemas, data rows, and SQLite WAL journal mode SHALL remain completely untouched

#### Scenario: SCN-CACHE-035-2 — Closing ArodonataClient on an external SQLite engine leaves zero leaked SQLAlchemy connect listeners

- **GIVEN** a caller-owned SQLite `AsyncEngine` with recorded baseline counts of SQLAlchemy `connect` and `checkout` event listeners on `external_engine.sync_engine`
- **WHEN** one or more `ArodonataClient(engine=external_engine)` instances are created, initialized, queried, and closed
- **THEN** before, during, and after every client lifecycle, both `connect` and `checkout` listener counts on `external_engine.sync_engine` SHALL remain strictly equal to the baseline counts
- **AND** `external_engine` SHALL remain open and usable for subsequent host-application queries

### Requirement: Case-Insensitive Exact Query Filtering and Streaming Chunked Object Hydration

**ID**: REQ-CACHE-036\
**Intent**: Support case-insensitive exact `names`/`uids` lookup across SQLite and PostgreSQL without adding functional indexes and eliminate simultaneous ORM-plus-Pydantic RAM doubling on large `get_objects()` and `get_services()` reads.\
**Non-goals**: Changing default case-sensitive `ObjectQuery`/`ServiceQuery` matching when `case_insensitive=False` (`REQ-CACHE-033`) or adding functional database indexes.

`ObjectQuery` and `ServiceQuery` SHALL accept `case_insensitive: bool = False` (rejecting non-`bool` with `ValidationError`) compiling `LOWER(...) IN (...)` for PostgreSQL/ASCII SQLite tokens and `arodonata_lower(...) IN (...)` for non-ASCII SQLite tokens. Both `ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` MUST stream `1000`-row chunks, expunging each record, applying post-filter pagination inline, and closing via `shielded_best_effort`.

#### Scenario: SCN-CACHE-036-1 — Case-insensitive ObjectQuery and ServiceQuery match mixed-case names and UIDs across SQLite execution and PostgreSQL SQL compilation

- **GIVEN** cached objects and services with mixed-case ASCII and Unicode `name` and `uid` values and callers passing `case_insensitive=True` or invalid non-`bool` values
- **WHEN** `ObjectQuery` / `ServiceQuery` validates, compiles for PostgreSQL, and executes on SQLite (including pre-warmed external `StaticPool` and `NullPool` engines)
- **THEN** SQLite SHALL keep SQL `IN` filtering via `lower(...) IN (...)` (ASCII) and lazily registered per-connection `arodonata_lower(...) IN (...)` (non-ASCII, with zero engine-level listener attachment) without hydrating unrelated rows in Python, and PostgreSQL SHALL emit parameterized `lower(...) IN (...)` clauses
- **AND** non-`bool` `case_insensitive` inputs SHALL fail closed with `ValidationError`

#### Scenario: SCN-CACHE-036-2 — Streaming chunked get_objects keeps ORM identity-map bounded and preserves post-filter offset and limit semantics

- **GIVEN** `2,500+` cached objects queried with `get_objects()` (both full scans and post-filtered `tags` / `raw_filters` with `offset` and `limit`)
- **WHEN** `get_objects()` streams results in `1,000`-row partitions across `aiosqlite` and `asyncpg`
- **THEN** each ORM record SHALL be expunged immediately after hydration without clearing the active session identity map prematurely, and `stream.close()` SHALL run inside `shielded_best_effort(...)` in `finally:` even on mid-stream `CancelledError` or early `limit` break
- **AND** post-filtered `offset` and `limit` results SHALL match unlimited hydration sliced identically

#### Scenario: SCN-CACHE-036-3 — Streaming chunked get_services keeps ORM identity-map bounded and preserves post-filter pagination

- **GIVEN** `2,500+` cached services (including shared `data domain` and local services) queried with `get_services()`
- **WHEN** `get_services()` streams results in `1,000`-row partitions with `tags` / `raw_filters`, `offset`, `limit`, or mid-stream `CancelledError`
- **THEN** each ORM record SHALL be expunged individually so `session.identity_map` stays empty, `stream.close()` SHALL execute inside `shielded_best_effort(...)`, and post-filtered `offset`/`limit` results SHALL match unlimited hydration sliced identically

#### Scenario: SCN-CACHE-036-4 — Active WriteSession overlay prefilter honors case_insensitive names and uids

- **GIVEN** an active `WriteSession` in the query scope with a cached object or service named `web` (or UID `AbC-1`) and a typed query passing `names=["Web"]` (or `uids=["ABC-1"]`) with `case_insensitive=True`
- **WHEN** `ObjectService.get_objects(query=...)` or `ServiceCacheService.get_services(query=...)` merges the `WriteSession` overlay before filtering
- **THEN** the overlay `names`/`uids` prefilter SHALL match case-insensitively so mixed-case rows survive the merge and the case-aware matcher evaluates them
- **AND** with `case_insensitive=False` (including flat-kwarg callers) the prefilter SHALL keep exact case-sensitive matching unchanged

### Requirement: Cross-CMA Shared Object and Service Deduplication Storage

**ID**: REQ-CACHE-037\
**Intent**: Eliminate N-domain payload and index duplication of inherited `Global` and built-in `Check Point Data` / `IPS Data` objects and services while preserving 100% transparent domain-scoped read models.\
**Non-goals**: Changing public `CPObject`/`CPService` schemas, altering `exclude_global` semantics, or modifying Check Point live API queries (`REQ-CACHE-005`, `REQ-CACHE-007`).

`ObjectCachePort` and `ServiceCachePort` SHALL deduplicate `Global` (`global domain`) and built-in (`data domain`) objects and services into canonical shared rows plus per-domain reference rows across `"Global"` and CMAs. Reads SHALL project `domain_name`, `id`, `object_id`/`service_id`, and `original_domain` identically to flat storage while preserving `exclude_global`, single-UID lookups, `has_cached_objects`, and `list_distinct_object_domains`.

#### Scenario: SCN-CACHE-037-1 — Shared Global and data domain objects and services deduplicate to one canonical row across CMAs and Global

- **GIVEN** objects and services from `"Global"` (`domain.domain-type == "global domain"`) and built-in `data domain` catalogs (`"Check Point Data"`, `"IPS Data"`) persisted across `"Global"` and multiple CMAs
- **WHEN** `replace_domain_objects`, `replace_domain_services`, `upsert_objects`, or `upsert_services` persists those entities
- **THEN** only one canonical payload row per `(mgmt_name, uid)` SHALL exist in the shared object/service tables alongside one lightweight reference row per visible `(mgmt_name, domain_name, uid)`
- **AND** querying each CMA or `"Global"` SHALL return hydrated `CPObject` / `CPService` models with `domain_name`, `id = "{mgmt_name}:{domain_name}:{uid}"`, `object_id`/`service_id = "{mgmt_name}:{domain_name}:{name}"`, and `original_domain` preserved
- **AND** `exclude_global=True` with `domain_name=None` SHALL omit only `"Global"` rows while explicit `domain_name="<cma>"` SHALL continue returning both local and inherited CMA rows

#### Scenario: SCN-CACHE-037-2 — Deduplicated queries match pure-Python reference oracle across mixed local and shared datasets

- **GIVEN** mixed local CMA, `"Global"`, `"Check Point Data"`, and `"IPS Data"` `CPObject` and `CPService` datasets persisted across multiple domains and management servers
- **WHEN** generated `ObjectQuery` and `ServiceQuery` requests execute with `raw_filters`, `name_pattern`, `case_insensitive`, `tags`, `exclude_global`, `order_by`, `offset`, `limit`, and active `WriteSession` overlays
- **THEN** SQLite execution results SHALL match the independent pure-Python reference oracle 1-to-1

#### Scenario: SCN-CACHE-037-3 — Single-UID lookups, cache presence checks, and distinct domain listings remain consistent across local and shared tables

- **GIVEN** domains holding only local objects, only shared references, or a mixture of both
- **WHEN** callers invoke `get_object_by_uid`, `get_service_by_uid`, `has_cached_objects`, or `list_distinct_object_domains`
- **THEN** single-UID lookups SHALL resolve both local and shared entities with exact domain projection
- **AND** `has_cached_objects` and `list_distinct_object_domains` SHALL reflect domains present in either local or reference tables accurately

### Requirement: Shared-Cache Authority, Mutual Exclusion, Orphan GC, and In-Place Legacy Migration

**ID**: REQ-CACHE-038\
**Intent**: Keep canonical shared payloads authoritative, prevent CMA syncs from polluting `"Global"` state or leaking orphaned rows, and upgrade existing legacy databases without data loss or timeout loops.\
**Non-goals**: Resetting `arodonata_domain_sync_state` or forcing cold re-syncs during schema upgrades (`REQ-CACHE-001`).

Authoritative `"Global"` syncs SHALL take precedence over CMA-inferred shared rows, and CMA syncs with `include_global=False` SHALL NOT pollute `"Global"` presence or offline `"Global"` queries. All write paths MUST maintain atomic local-vs-reference mutual exclusion and orphan GC, and schema initialization SHALL migrate legacy shared rows via SQL-pushed filtering in resumable committed `5000`-row batches while stamping `legacy_shared_migrated_at` for O(1) future skips.

#### Scenario: SCN-CACHE-038-1 — CMA sync with include_global=False auto-seeds cma_inferred shared rows without polluting Global presence or overwriting global_authoritative rows

- **GIVEN** a management server whose `"Global"` domain has not yet been synced
- **WHEN** a CMA domain syncs with `include_global=False` carrying inherited `Global` or `data domain` objects/services
- **THEN** canonical shared rows SHALL be auto-seeded with `cma_inferred` authority and updated by subsequent CMA syncs while `has_cached_objects(mgmt, "Global")` stays `False` and `get_objects(mgmt, "Global", cache_mode="cache")` returns `[]`
- **AND** once `"Global"` syncs (`global_authoritative`), subsequent CMA syncs SHALL NOT overwrite `global_authoritative` canonical payloads with older CMA revisions
- **AND** if deleting or replacing `"Global"` references leaves non-Global CMA references for the same `uid`, `source_authority` SHALL be demoted to `cma_inferred` atomically in the same locked transaction so future CMA syncs can refresh the canonical row

#### Scenario: SCN-CACHE-038-2 — Atomic write paths enforce local and ref mutual exclusion and garbage-collect unreferenced shared rows

- **GIVEN** local and shared entities updated or deleted across `replace_domain_*`, `upsert_*`, `apply_*_diff`, and `delete_*_by_uids` (including multi-domain duplicate-UID batches)
- **WHEN** an entity transitions between local and shared ownership or its last domain reference is removed
- **THEN** `(mgmt_name, domain_name, uid)` SHALL never exist simultaneously in both local and reference tables
- **AND** unreferenced shared rows with zero remaining references SHALL be deleted atomically (orphan GC)

#### Scenario: SCN-CACHE-038-3 — Upgrading a pre-populated legacy SQLite database migrates duplicated rows in 5000-row batches without dropping tables or resetting sync state

- **GIVEN** a pre-existing legacy database containing duplicated `"Global"`, `"Check Point Data"`/`"IPS Data"` (`data domain`), and CMA inherited rows alongside local CMA rows (including malformed JSON strings, JSON arrays, `null`, or non-object `domain` payloads) and populated `arodonata_domain_sync_state`
- **WHEN** `DatabaseManager.initialize()` runs on SQLite or compiles the candidate predicate for PostgreSQL
- **THEN** local CMA rows SHALL be filtered out in SQL (`(raw_data -> 'domain') ->> 'domain-type'` without `CAST(... AS JSONB)` on PostgreSQL; `json_valid()`-guarded `json_extract()` on SQLite) without raising on malformed JSON, and shared rows SHALL migrate in two-pass keyset-paginated `5000`-row committed batches preserving `global_authoritative` precedence and `(updated_at, id)` tie-breaking
- **AND** existing `arodonata_domain_sync_state` entries SHALL remain intact and subsequent cache queries SHALL return identical hydrated objects and services without re-syncing

#### Scenario: SCN-CACHE-038-4 — Interrupted multi-batch legacy migration preserves committed batches and resumes cleanly

- **GIVEN** a pre-existing legacy database whose shared rows span multiple migration batches
- **WHEN** `DatabaseManager.initialize()` fails after committing batch 1 and is subsequently retried
- **THEN** batch 1 rows SHALL already be committed in shared/reference tables and removed from the local table while `arodonata_schema_version` does not yet record the new `schema_hash`
- **AND** the retry `initialize()` SHALL complete all remaining batches with exact `ADR-013` parity, untouched `arodonata_domain_sync_state`, and final `schema_hash` + `legacy_shared_migrated_at` stamping

#### Scenario: SCN-CACHE-038-5 — Pre-v2.10.2 schema version upgrades add legacy_shared_migrated_at and skip future legacy scans in O(1)

- **GIVEN** a pre-`v2.10.2` database whose `arodonata_schema_version` table has only `(schema_hash, applied_at)` or a migrated database where any `arodonata_schema_version` row has `legacy_shared_migrated_at IS NOT NULL` (even alongside marker-less rows)
- **WHEN** `DatabaseManager.initialize()` runs during upgrade or on a subsequent `schema_hash` change
- **THEN** pre-`v2.10.2` upgrades SHALL add nullable `legacy_shared_migrated_at` via savepoint-guarded `ALTER TABLE` before querying `SchemaVersionRecord`, preserve existing `schema_hash` rows, and stamp `legacy_shared_migrated_at` upon completion
- **AND** subsequent `schema_hash` changes SHALL evaluate `EXISTS(SELECT 1 FROM arodonata_schema_version WHERE legacy_shared_migrated_at IS NOT NULL)` and skip legacy shared-cache scanning in O(1) with zero queries against `arodonata_objects` or `arodonata_services`

### Requirement: Zero-Listener External SQLite Lazy Connection Initialization

**ID**: REQ-CACHE-039\
**Intent**: Eliminate `RuntimeError: deque mutated during iteration` races on shared external SQLite engines while preserving `arodonata_lower`, non-downgrading `PRAGMA busy_timeout`, and clean transaction semantics.\
**Non-goals**: Changing owned SQLite engine setup (`_owns_engine=True`), PostgreSQL session behavior, or table DDL (`REQ-CACHE-001`).

When bound to a caller-supplied external SQLite `AsyncEngine`, `DatabaseManager` SHALL NEVER attach or remove SQLAlchemy engine or pool event listeners and SHALL lazily initialize `arodonata_lower` and non-downgrading `PRAGMA busy_timeout` per connection inside `run_sync` prior to migration `BEGIN IMMEDIATE` and session yield while preserving clean transaction state (`in_transaction() == False`).

#### Scenario: SCN-CACHE-039-1 — External SQLite engines perform zero listener mutation and enforce non-downgrading busy_timeout

- **GIVEN** an external SQLite `AsyncEngine` (`StaticPool`, `NullPool`, or file-backed `QueuePool`) optionally pre-configured with a higher host `PRAGMA busy_timeout` (e.g. `60000` ms)
- **WHEN** `DatabaseManager` instances with default (`30000` ms) or higher (`45000` ms) `busy_timeout_ms` initialize, query, and close
- **THEN** zero `connect` or `checkout` listeners SHALL be attached or removed on the external engine (enforced both at runtime and via static AST checks restricting `event.listen`/`event.remove` to owned engine creation)
- **AND** `arodonata_lower` SHALL work on every checked-out connection (including `NullPool`, reconnected/invalidated connections, and defensive `conn_record is None` fairies), higher host `busy_timeout` SHALL never be downgraded, and a later `DatabaseManager` with a higher `busy_timeout_ms` SHALL raise a lower timeout cleanly

#### Scenario: SCN-CACHE-039-2 — External SQLite session initialization preserves clean transaction state across session.begin() and rulebase snapshot reads

- **GIVEN** an external SQLite `AsyncEngine` (`StaticPool` or `NullPool`) bound to `DatabaseManager`
- **WHEN** `DatabaseManager.initialize()` runs migration lock acquisition or callers enter `async with db.session() as session:` and execute `async with session.begin():` or rulebase snapshot reads
- **THEN** lazy per-connection initialization SHALL run strictly before `BEGIN IMMEDIATE` in `initialize()` and without triggering SQLAlchemy transaction autobegin (`conn.in_transaction() == False` and `session.in_transaction() == False` on `session()` entry)
- **AND** `async with session.begin():`, `session.commit()`, and rulebase snapshot reads SHALL succeed cleanly without autobegin conflicts

#### Scenario: SCN-CACHE-039-3 — Concurrent external SQLite client lifecycle churn and host queries complete without listener deque mutation races

- **GIVEN** a shared external SQLite `AsyncEngine` (file-backed WAL `QueuePool` and pre-warmed `StaticPool`) with a host `connect` listener executing `PRAGMA journal_mode = WAL`
- **WHEN** multiple `DatabaseManager(engine=shared_engine)` and `ArodonataClient(engine=shared_engine)` instances concurrently create, initialize, execute non-ASCII `arodonata_lower` queries and `session.begin()` transactions, and close alongside parallel host `shared_engine.connect()` queries
- **THEN** all concurrent tasks SHALL complete with zero `RuntimeError: deque mutated during iteration` errors, zero listener count delta at every lifecycle stage, and preserved higher host `busy_timeout`

### Requirement: Structured Predicate Pushdown Before the Cache Scan Cap in `query_objects`

**ID**: REQ-CACHE-040\
**Intent**: Selective filters and `include_global=False` exclusions must not trigger false scan-cap failures.\
**Non-goals**: Asset pushdown (`REQ-CACHE-024`) or the scan-cap ceiling value.

`query_objects()`, `describe_objects()`, `search_objects()`, and `SearchService` fallback find helpers SHALL forward pushdown-safe structured predicates and `exclude_global=True` (when `include_global=False` and no explicit domain filter is given) to typed cache queries before scan-cap enforcement. Cache `name_pattern` SHALL match `name` or composite identifier columns identically in SQL and Python.

#### Scenario: SCN-CACHE-040-1 — Selective predicate over a cache larger than the scan cap returns the match

- **GIVEN** a cache with `max_cache_scan_rows=100` containing more than 100 non-matching
  objects/services and exactly one row matching `port="443"` (or `protocol`, `name_pattern`, or
  `tags`)
- **WHEN** `query_objects()` runs with that single selective predicate
- **THEN** the query SHALL return the single matching row instead of raising `ValidationError`
- **AND** the scan cap SHALL count only rows that survive the pushed predicates
- **AND** post-filtered streams SHALL enforce a bounded examined-row budget
  (`max_scanned_rows`) and fail closed with `ValidationError` on sparse matches instead of
  scanning arbitrarily

#### Scenario: SCN-CACHE-040-2 — Scan cap still fails closed when genuinely matching rows exceed it

- **GIVEN** a cache with `max_cache_scan_rows=100` containing more than 100 rows that all match the
  selective predicate
- **WHEN** `query_objects()` runs with that predicate
- **THEN** the query SHALL raise `ValidationError` instructing the caller to narrow filters
  (fail-closed bounded scan preserved)

#### Scenario: SCN-CACHE-040-3 — `name_pattern` identifier parity between SQL compilation and the Python evaluator

- **GIVEN** cached objects and services whose `name` does not contain a pattern but whose composite
  `id` or `object_id`/`service_id` does
- **WHEN** `ObjectQuery`/`ServiceQuery` executes with that `name_pattern` and `query_objects()`
  pushes it down
- **THEN** the SQL result SHALL match the pure-Python evaluator 1-to-1, including composite
  identifier matches, and `query_objects()` SHALL keep returning composite-ID matches it returned
  before pushdown
- **AND** patterns whose `fnmatch` character-class or backslash semantics would diverge from SQL
  `LIKE` SHALL stay Python-only (never under-fetched)

#### Scenario: SCN-CACHE-040-4 — WriteSession staged items stay visible and filtered under pushdown

- **GIVEN** an active `WriteSession` staging additions/edits and more cached DB rows than the scan
  cap
- **WHEN** `query_objects()` runs with pushed `tags`/`name_pattern`/`port`/`protocol` predicates
- **THEN** staged overlay items SHALL remain visible in the result, SHALL be filtered by the same
  Python predicates, and SHALL not be dropped or double-counted by the scan cap

#### Scenario: SCN-CACHE-040-5 — SQL exclude_global pushdown prevents Global rows from tripping scan-cap errors

- **GIVEN** a cache with `max_cache_scan_rows=100` where `"Global"` contains more than 100 objects, services, or assets and local CMA `"Corp"` contains a few rows
- **WHEN** `query_objects(include_global=False)`, `describe_objects(include_global=False)`, or `search_objects(..., include_global=False)` runs with no explicit domain filter
- **THEN** SQL queries SHALL push `exclude_global=True` before applying `limit = scan_cap + 1` and `max_scanned_rows`
- **AND** all three calls SHALL succeed and return only `"Corp"` data without raising a false scan-cap `ValidationError`
