# Database Schema Reference (22 `arodonata_*` Tables)

Arodonata v2 persists all cached topology, shared sessions, distributed locks, objects, services, cross-CMA deduplicated shared catalogs and per-domain references, gateway/VSX assets, gateway topology intervals, administrator topology annotations, topology network exclusions, and normalized policy rulebases across **22 SQLModel tables** defined in `src/arodonata/adapters/storage/tables.py` (`ARODONATA_TABLE_NAMES`).

Both **PostgreSQL (`postgresql+asyncpg://`)** and **SQLite (`sqlite+aiosqlite://`)** are first-class supported backends.

---

## 1. Host Application Coexistence & Auto-Migration Design

Arodonata v2 is engineered to share a single database and `SQLModel.metadata` registry safely with host applications (such as **FPCR v2**):

1. **Strict `arodonata_` Table Namespace (`ARODONATA_TABLE_NAMES`)**:
   - Every table owned by Arodonata is prefixed with `arodonata_` (all 22 tables in `ARODONATA_TABLE_NAMES`).
   - `DatabaseManager.initialize()` inspects and migrates **only** tables in `ARODONATA_TABLE_NAMES`. Any host application tables in the same database or `SQLModel.metadata` (such as a host app's own `assets`, `domains`, or `sid_cache` table) are never touched, altered, or dropped.
2. **SHA-256 Schema Hash Auto-Migration (`arodonata_schema_version`)**:
   - `DatabaseManager` computes a deterministic SHA-256 digest (`compute_schema_hash()`) over the table names, column names, SQL types, primary keys, nullability, and indexes of all 22 `arodonata_*` tables.
   - If the current `schema_hash` is already recorded in `arodonata_schema_version` and all 22 tables exist, startup skips column inspection and completes rapidly.
   - When the schema evolves, `_is_table_schema_incompatible()` checks for breaking structural drift: primary key mismatch, orphaned `NOT NULL` columns lacking defaults, legacy timezone-aware `TIMESTAMPTZ` columns, coarse column type family changes, or tightened/newly added `NOT NULL` columns without defaults. Compatible additions use savepoint-protected (`begin_nested()`) `ALTER TABLE` statements; incompatible cache tables are dropped and recreated before recording the new `schema_hash`.
3. **Cross-Worker Migration Serialization & Resumable SQL-Pushed Deduplication Upgrade (`ADR-018`)**:
   - Multi-worker Uvicorn/Gunicorn startups are serialized using session-level `SELECT pg_advisory_lock(...)` (with `shielded_best_effort` rollback-before-unlock and fail-closed `conn.invalidate()` on unlock failure/timeout) on PostgreSQL and per-batch `BEGIN IMMEDIATE` on SQLite, with a double-check of `arodonata_schema_version` after acquiring the lock. PostgreSQL deployments behind PgBouncer/pgpool must run `DatabaseManager.initialize()` over a direct or session-mode connection (not transaction-mode pooling).
   - When upgrading an existing pre-deduplication database (upgrading to `22` tables), `DatabaseManager` runs a 3-phase resumable migration (Phase 1 DDL commit -> Phase 2 per-batch committed two-pass SQL-pushed keyset `LIMIT 5000` migration -> Phase 3 `arodonata_schema_version` commit) without dropping tables or clearing `arodonata_domain_sync_state`. Once `legacy_shared_migrated_at` is stamped on `arodonata_schema_version`, future `schema_hash` changes skip legacy shared-cache scanning in O(1). Stop prior-release writers before starting upgraded workers (non-rolling upgrade across the schema boundary).
4. **Legacy v1 Table Fingerprint Cleanup**:
   - If upgrading an existing database from Arodonata v1, `DatabaseManager` drops legacy unprefixed `domains` or `sid_cache` tables **only** if they contain positive v1 column fingerprints (`mdm_dmn` or `mgmt_dmn_key`), guaranteeing zero risk to unprefixed host tables.
5. **Naive UTC Timestamp Uniformity (`DateTime(timezone=False)`)**:
   - Every timestamp column in Arodonata uses `Column(DateTime(timezone=False))` normalized via `to_naive_utc()` (`tzinfo=None` in UTC), preventing `asyncpg` offset-naive vs offset-aware errors on PostgreSQL.
6. **UID Primary Keys (`id`) + Human-Readable Composite Identifiers (`object_id`, `service_id`, `asset_id`)**:
   - Check Point permits distinct objects in the same domain (or visible from `Global`) to share the same `name` across different object classes (e.g., built-in objects named `email`) while having distinct `uid` values, and allows existing objects to be renamed across publishes.
   - Therefore, `arodonata_objects`, `arodonata_services`, and `arodonata_assets` retain a UID-based primary key `id = "{mgmt_name}:{domain_name}:{uid}"` (preventing primary-key collisions and orphaned rows on rename during `smart-fast` incremental sync) while simultaneously exposing an indexed, non-unique human-readable composite identifier:
     - `CPObject.object_id` (`arodonata_objects.object_id`): `"{mgmt_name}:{domain_name}:{name}"`
     - `CPService.service_id` (`arodonata_services.service_id`): `"{mgmt_name}:{domain_name}:{name}"`
     - `Asset.asset_id` (`arodonata_assets.asset_id`): `"{mgmt_name}:{domain_name}:{name}"`
   - Rich `application-site` properties (`primary_category`, `url_list`, `urls_defined_as_regular_expression`, `description`) are stored in `arodonata_objects.raw_data` and hydrated onto `CPObject` on read.
   - In addition, `arodonata_assets` maintains dual UID and human-readable parent/child topology links (`parent_uid`, `parent_name`, `parent_id`, `parent_asset_id`, `member_uids`, `member_asset_ids`, `virtual_system_uids`, and `virtual_system_asset_ids`), supporting both intra-domain clusters and **cross-domain VSX topology** (where a physical VSX gateway/cluster resides in an infrastructure domain like `VSX` and its Virtual Systems reside in tenant domains like `Domain4`).

---

## 2. Entity-Relationship Diagram (22 Tables)

```mermaid
erDiagram
    arodonata_schema_version {
        string schema_hash PK
        datetime applied_at
        datetime legacy_shared_migrated_at
    }
    arodonata_distributed_locks {
        string lock_key PK
        string owner_id "INDEX"
        datetime acquired_at
        datetime expires_at "INDEX"
    }
    arodonata_domains {
        string id PK "mgmt_name:name"
        string mgmt_name "INDEX"
        string uid "INDEX"
        string name "INDEX"
        string domain_type
        string active_ip
        string active_mds_ip "INDEX"
        boolean is_global "INDEX"
        datetime updated_at
    }
    arodonata_sid_cache {
        string id PK "mgmt_name:domain_name:auth_identity"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string sid "REDACTED in repr"
        string server_ip
        string session_uid
        string auth_identity
        datetime created_at
        datetime last_used_at
        datetime expires_at
    }
    arodonata_domain_sync_state {
        string id PK "mgmt_name:domain_name:scope:item_type"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string scope "INDEX: domains|objects|services|assets|rulebase|topology"
        string item_type "INDEX: host|network|*|..."
        datetime last_published_at
        string last_session_uid
        datetime synced_at
        string status "idle|syncing|ok|failed"
        int object_count
        string last_error
    }
    arodonata_objects {
        string id PK "mgmt_name:domain_name:uid"
        string object_id "INDEX: mgmt_name:domain_name:name"
        string uid "INDEX"
        string name "INDEX"
        string type "INDEX: host|network|address-range|group|dns-domain|application-site"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string original_domain "INDEX"
        string ipv4_address "INDEX"
        string ipv6_address "INDEX"
        string subnet4 "INDEX"
        int mask_length4
        string subnet6 "INDEX"
        int mask_length6
        string ipv6_address_first
        string ipv6_address_last
        string fqdn "INDEX"
        json members
    }
    arodonata_services {
        string id PK "mgmt_name:domain_name:uid"
        string service_id "INDEX: mgmt_name:domain_name:name"
        string uid "INDEX"
        string name "INDEX"
        string type "INDEX: service-tcp|service-udp|service-icmp|service-icmp6|service-group|..."
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string original_domain "INDEX"
        string port "INDEX"
        string protocol "INDEX"
        json members
    }
    arodonata_assets {
        string id PK "mgmt_name:domain_name:uid"
        string asset_id "INDEX: mgmt_name:domain_name:name"
        string uid "INDEX"
        string name "INDEX"
        string type "INDEX: simple-gateway|CpmiGatewayCluster|vsx-gateway|..."
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string ipv4_address "INDEX"
        string ipv6_address "INDEX"
        string parent_uid "INDEX"
        string parent_id "INDEX: mgmt_name:parent_domain:parent_uid"
        string parent_asset_id "INDEX: mgmt_name:parent_domain:parent_name"
        json member_uids
        json member_asset_ids
        json virtual_system_uids
        json virtual_system_asset_ids
        json interfaces
        json network_security_blades
        json management_blades
        string asset_role "INDEX"
        string platform_family "INDEX"
        boolean is_policy_target "INDEX"
        boolean is_execution_target "INDEX"
    }
    arodonata_gateway_topology {
        string id PK "mgmt_name:domain_name:gw_uid:iface:src_type:cidr"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string gateway_id "INDEX"
        string gateway_asset_id "INDEX"
        string gateway_uid "INDEX"
        string gateway_name "INDEX"
        string interface_name "INDEX"
        string topology_zone "INDEX"
        string source_type "INDEX"
        bigint ip_first_int "INDEX"
        bigint ip_last_int "INDEX"
        int prefix_len
    }
    arodonata_topology_annotations {
        string id PK "mgmt_name:domain_name:gw_uid:iface:cidr"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string gateway_uid "INDEX"
        string gateway_name "INDEX"
        string interface_name "INDEX"
        string cidr_or_range "INDEX"
        boolean trust_static_topology
        string disposition "INDEX"
        string zone
        string site
        json custom_metadata
    }
    arodonata_topology_network_exclusions {
        string id PK "scope:mgmt_name:domain_name:gw_uid:cidr"
        string scope "INDEX"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string gateway_uid "INDEX"
        string gateway_name "INDEX"
        string cidr_or_range "INDEX"
        bigint ip_first_int "INDEX"
        bigint ip_last_int "INDEX"
        boolean enabled "INDEX"
        string comment
        datetime updated_at
    }
    arodonata_rulebase_package_layer {
        string id PK "mgmt_name:domain_name:package_uid:rulebase_type:layer_uid"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string package_uid "INDEX"
        string package_name "INDEX"
        string rulebase_type "INDEX: access|https|threat|nat"
        string layer_uid "INDEX"
        string layer_name "INDEX"
        int position
    }
    arodonata_rulebase_layer {
        string id PK "mgmt_name:domain_name:uid"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string uid "INDEX"
        string name "INDEX"
        string rulebase_type "INDEX: access|https|threat"
        string parent_layer_uid "INDEX"
        string parent_rule_uid "INDEX"
        string implicit_cleanup_action
    }
    arodonata_rulebase_section {
        string id PK "mgmt_name:domain_name:layer_uid:uid"
        string mgmt_name "INDEX"
        string domain_name "INDEX"
        string layer_uid "INDEX"
        string layer_name "INDEX"
        string rulebase_type "INDEX"
        string uid "INDEX"
        string name "INDEX"
        int position
        json rule_uids
    }
    arodonata_rulebase_access {
        string id PK "mgmt_name:domain_name:layer_uid:uid"
        string layer_uid "INDEX"
        string section_uid "INDEX"
        string uid "INDEX"
        string name "INDEX"
        int position
        string rule_number
        boolean enabled
        string action
        string inline_layer_uid
        json source
        json destination
        json service
    }
    arodonata_rulebase_nat {
        string id PK "mgmt_name:domain_name:package_uid:uid"
        string package_uid "INDEX"
        string section_uid "INDEX"
        string uid "INDEX"
        string name "INDEX"
        int position
        string rule_number
        string method
        string original_source
        string translated_source
    }
    arodonata_rulebase_https {
        string id PK "mgmt_name:domain_name:layer_uid:uid"
        string layer_uid "INDEX"
        string section_uid "INDEX"
        string uid "INDEX"
        string name "INDEX"
        int position
        string rule_number
        string action
        json site_category
    }
    arodonata_rulebase_threat {
        string id PK "mgmt_name:domain_name:layer_uid:uid"
        string layer_uid "INDEX"
        string section_uid "INDEX"
        string uid "INDEX"
        string name "INDEX"
        int position
        string rule_number
        string action
        json protected_scope
    }
    arodonata_shared_objects {
        string id PK "mgmt_name:uid"
        string uid "UNIQUE (mgmt_name, uid)"
        string name "INDEX (mgmt_name, type, name)"
        string type "INDEX"
        string mgmt_name "INDEX"
        string original_domain "INDEX"
        string source_authority "INDEX: global_authoritative|cma_inferred"
        string ipv4_address "INDEX"
        string subnet4 "INDEX"
        json members
        json raw_data
    }
    arodonata_object_refs {
        string id PK "mgmt_name:domain_name:uid"
        string mgmt_name "INDEX (mgmt_name, domain_name, type)"
        string domain_name "INDEX"
        string uid "INDEX (mgmt_name, uid)"
        string type "INDEX"
        string original_domain "INDEX"
        datetime updated_at
    }
    arodonata_shared_services {
        string id PK "mgmt_name:uid"
        string uid "UNIQUE (mgmt_name, uid)"
        string name "INDEX (mgmt_name, type, name)"
        string type "INDEX"
        string mgmt_name "INDEX"
        string original_domain "INDEX"
        string source_authority "INDEX: global_authoritative|cma_inferred"
        string port "INDEX"
        string protocol "INDEX"
        json members
        json raw_data
    }
    arodonata_service_refs {
        string id PK "mgmt_name:domain_name:uid"
        string mgmt_name "INDEX (mgmt_name, domain_name, type)"
        string domain_name "INDEX"
        string uid "INDEX (mgmt_name, uid)"
        string type "INDEX"
        string original_domain "INDEX"
        datetime updated_at
    }

    arodonata_domains ||--o{ arodonata_domain_sync_state : "tracks sync per scope/item_type"
    arodonata_domains ||--o{ arodonata_objects : "contains local"
    arodonata_domains ||--o{ arodonata_object_refs : "references shared"
    arodonata_object_refs }o--|| arodonata_shared_objects : "projects canonical payload"
    arodonata_domains ||--o{ arodonata_services : "contains local"
    arodonata_domains ||--o{ arodonata_service_refs : "references shared"
    arodonata_service_refs }o--|| arodonata_shared_services : "projects canonical payload"
    arodonata_domains ||--o{ arodonata_assets : "contains"
    arodonata_domains ||--o{ arodonata_gateway_topology : "contains"
    arodonata_domains ||--o{ arodonata_topology_annotations : "contains"
    arodonata_domains ||--o{ arodonata_topology_network_exclusions : "scopes exclusions (or wildcard)"
    arodonata_assets ||--o{ arodonata_gateway_topology : "exposes interface intervals"
    arodonata_domains ||--o{ arodonata_rulebase_package_layer : "contains"
    arodonata_rulebase_package_layer }o--|| arodonata_rulebase_layer : "orders layer"
    arodonata_rulebase_layer ||--o{ arodonata_rulebase_section : "divides into sections"
    arodonata_rulebase_layer ||--o{ arodonata_rulebase_access : "contains access rules"
    arodonata_rulebase_layer ||--o{ arodonata_rulebase_https : "contains https rules"
    arodonata_rulebase_layer ||--o{ arodonata_rulebase_threat : "contains threat rules"
    arodonata_rulebase_package_layer ||--o{ arodonata_rulebase_nat : "contains nat rules"
```

---

## 3. Detailed Table Catalog

### 3.1 Infrastructure, Sessions & Synchronization Tables

#### 1. `arodonata_schema_version` (`SchemaVersionRecord`)

Tracks applied SQLModel metadata SHA-256 hashes so workers skip redundant table migration inspections.

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `schema_hash` | `str` | `PK` | 64-char SHA-256 hex digest of the 22 `arodonata_*` table schemas |
| `applied_at` | `datetime` | `NOT NULL` | Naive UTC timestamp when the schema version was applied |
| `legacy_shared_migrated_at` | `datetime \| None` | — | Nullable naive UTC timestamp stamped once `ADR-013` legacy shared-cache migration completes so future `schema_hash` bumps skip legacy scanning in O(1) (`ADR-018`) |

#### 2. `arodonata_distributed_locks` (`DistributedLockRecord`)

Coordinates cross-process critical sections (per-domain cache refreshes, `LoginGate` serialization, and distributed `RateLimiter` slots).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `lock_key` | `str` | `PK` | Resource identifier (e.g., `sync:mdsm-prod:Domain4:objects`) |
| `owner_id` | `str` | `INDEX` | Unique holder token (`uuid4`) verified on `renew()` and `release()` |
| `acquired_at` | `datetime` | `NOT NULL` | Naive UTC acquisition timestamp |
| `expires_at` | `datetime` | `INDEX, NOT NULL` | Naive UTC expiration timestamp (periodically extended by background heartbeat) |

#### 3. `arodonata_sid_cache` (`SIDCacheRecord`)

Persistent shared read-only Check Point session store. Strictly omits `sid` from `__repr__` and `__str__`. When sharing a PostgreSQL database with host applications, isolate `arodonata_sid_cache` in a dedicated schema/role with least-privilege `SELECT`/`UPDATE`/`DELETE` grants, enable `ARODONATA_SID_CACHE_KEY` (`sid_cache_encryption_key` with `arodonata[crypto]`) to encrypt `sid` at rest via AES-256-GCM, or set `ARODONATA_PERSIST_SID_CACHE=false` for in-memory-only SID reuse.

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite key `"{mgmt_name}:{domain_name}:{auth_identity}"` (or `"{mgmt_name}:{domain_name}"` when `auth_identity` is `None`) |
| `mgmt_name` | `str` | `INDEX` | Management server logical name |
| `domain_name` | `str` | `INDEX` | Normalized domain name (`"System Data"` / `SYSTEM_DOMAIN_KEY` for SMS or MDS system domain) |
| `sid` | `str` | `repr=False` | Check Point session token (redacted in all representations; AES-256-GCM encrypted when `sid_cache_encryption_key` is configured) |
| `server_ip` | `str` | `NOT NULL` | Active CMA or MDS IP where this session resides |
| `tls_identity_host` | `str \| None` | — | Canonical TLS identity hostname pinned for certificate SAN/subject validation |
| `session_uid` | `str \| None` | — | Check Point session UID from `login` response |
| `auth_identity` | `str \| None` | — | Credential-bound `AuthContext.identity_key` (`"{principal}:{24-char-digest}"` derived via `PBKDF2-HMAC-SHA256` for passwords or `HMAC-SHA256` for API keys; treat password-derived digests as sensitive) |
| `created_at` | `datetime` | `NOT NULL` | Naive UTC creation timestamp |
| `last_used_at` | `datetime` | `NOT NULL` | Naive UTC last API call timestamp |
| `expires_at` | `datetime \| None` | — | Naive UTC local expiry (`last_used_at + session_expire_seconds`) |

#### 4. `arodonata_domain_sync_state` (`DomainSyncStateRecord`)

Unified synchronization state tracker per `(mgmt_name, domain_name, scope, item_type)`. Updated atomically inside the same database transaction as cache data writes.

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite key `"{mgmt_name}:{domain_name}:{scope}:{item_type}"` |
| `mgmt_name` | `str` | `INDEX` | Management server logical name |
| `domain_name` | `str` | `INDEX` | Domain name |
| `scope` | `str` | `INDEX` | `"domains"`, `"objects"`, `"services"`, `"assets"`, `"rulebase"`, or `"topology"` |
| `item_type` | `str` | `INDEX` | Specific type (e.g., `"host"`, `"service-tcp"`) or `"*"` for whole-scope syncs |
| `last_published_at` | `datetime \| None` | — | Domain's `show-last-published-session` timestamp (`None` if never published) |
| `last_session_uid` | `str \| None` | — | Last published Check Point session UID (used for `show-changes from-session` and `HybridStateReader`) |
| `synced_at` | `datetime \| None` | — | Naive UTC timestamp of the last successful sync |
| `status` | `str` | — | `"idle"`, `"syncing"`, `"ok"`, or `"failed"` |
| `object_count` | `int` | — | Count of cached rows for this `(scope, item_type)` slice |
| `last_error` | `str \| None` | — | Sanitized (`redact_sid`) error message if the last sync failed |

---

### 3.2 Topology, Objects, Services & Assets Tables

#### 5. `arodonata_domains` (`DomainRecord`)

Cached MDSM/SMS domain topology discovered via `show-domains` (plus synthesized `Global` domain on MDSM).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | `"{mgmt_name}:{name}"` |
| `mgmt_name` | `str` | `INDEX` | Management server logical name |
| `uid` | `str` | `INDEX` | Check Point domain UID |
| `name` | `str` | `INDEX` | Domain name (e.g., `"Domain4"`, `"Global"`, `"System Data"`) |
| `domain_type` | `str` | — | `"domain"`, `"global"` / `"global-domain"` / `"global domain"`, or `"smc-user"` |
| `active_ip` | `str \| None` | — | Active CMA IPv4/IPv6 address |
| `active_mds_ip` | `str \| None` | `INDEX` | Hosting MDS member IP (used to group per-MDS-member sync concurrency) |
| `standby_ips` | `list[str]` (JSON) | `NOT NULL` | Standby CMA IPs for automatic failover |
| `servers` | `list[dict]` (JSON) | `NOT NULL` | Full CMA server entries from Check Point API |
| `is_global` | `bool` | `INDEX` | `True` for the MDSM `Global` domain |
| `raw_data` | `dict` (JSON) | `NOT NULL` | Full sanitized API payload |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |

#### 6. `arodonata_objects` (`CPObjectRecord`)

Cached network objects (`host`, `network`, `address-range`, `group`, `dns-domain`, `application-site`, etc.).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | `"{mgmt_name}:{domain_name}:{uid}"` |
| `object_id` | `str` | `INDEX` | Human-readable composite key `"{mgmt_name}:{domain_name}:{name}"` |
| `uid` | `str` | `INDEX` | Check Point object UID |
| `name` | `str` | `INDEX` | Object name |
| `type` | `str` | `INDEX` | Canonical object type (`"host"`, `"network"`, `"address-range"`, `"group"`, `"dns-domain"`, `"application-site"`) |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain context |
| `original_domain` | `str \| None` | `INDEX` | Owning domain reported by Check Point (`domain.name` inside `raw_data`, distinguishing local vs `Global` objects) |
| `ipv4_address`, `ipv6_address` | `str \| None` | `INDEX` (`ipv4_address`, `ipv6_address`) | Host IPv4 / IPv6 address |
| `subnet4`, `mask_length4`, `subnet_mask` | `str / int` | `INDEX` (`subnet4`) | IPv4 network CIDR subnet and mask (`0..32`) |
| `subnet6`, `mask_length6` | `str / int \| None` | `INDEX` (`subnet6`) | IPv6 network CIDR subnet and mask (`0..128`) |
| `ipv4_address_first`, `ipv4_address_last` | `str \| None` | — | IPv4 address range bounds |
| `ipv6_address_first`, `ipv6_address_last` | `str \| None` | — | IPv6 address range bounds |
| `fqdn`, `is_sub_domain` | `str \| None / bool \| None` | `INDEX` (`fqdn`) | DNS domain FQDN and subdomain flag |
| `members` | `list[str]` (JSON) | `NOT NULL` | Member UIDs for `group` objects |
| `comments`, `color`, `tags`, `nat_settings` | `str / JSON` | `NOT NULL` (`comments`, `tags`, `nat_settings`) | Metadata, tag names, and automatic NAT settings |
| `raw_data`, `updated_at` | `JSON / datetime` | `NOT NULL` | Full API payload (hydrating `application-site` URLs/categories) and naive UTC timestamp |

#### 7. `arodonata_services` (`CPServiceRecord`)

Dedicated cache table for service objects (`service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, `service-group`, and on-demand `service-other`, `service-sctp`, `service-dce-rpc`, `service-rpc`, `service-citrix-tcp`, `service-compound-tcp`, `service-gtp`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | `"{mgmt_name}:{domain_name}:{uid}"` |
| `service_id` | `str` | `INDEX` | Human-readable composite key `"{mgmt_name}:{domain_name}:{name}"` |
| `uid`, `name`, `type` | `str` | `INDEX` | Service UID, name, and canonical type |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain |
| `original_domain` | `str \| None` | `INDEX` | Owning domain reported by Check Point |
| `port`, `protocol` | `str \| None` | `INDEX` | Port/range string (e.g., `"443"`, `"8080-8090"`) and protocol |
| `icmp_type`, `icmp_code` | `int \| None` | — | ICMP type and code |
| `members` | `list[str]` (JSON) | `NOT NULL` | Member service UIDs for `service-group` |
| `session_timeout`, `match_for_any` | `int \| None / bool \| None` | — | Service session timeout and `match-for-any` flag |
| `comments`, `tags`, `raw_data`, `updated_at` | `str / JSON / datetime` | `NOT NULL` | Metadata, tag names, raw payload, and naive UTC timestamp (`color` is nullable) |

#### 8. `arodonata_assets` (`AssetRecord`)

Cached gateways, clusters, cluster members, VSX gateways/clusters/virtual systems, and management servers, enriched with parent/child topology links by `ClusterRelationshipManager` and `VSXRelationshipManager`.

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | `"{mgmt_name}:{domain_name}:{uid}"` |
| `asset_id` | `str` | `INDEX` | Human-readable composite key `"{mgmt_name}:{domain_name}:{name}"` |
| `uid`, `name`, `type` | `str` | `INDEX` | Asset UID, name, and type (`simple-gateway`, `CpmiGatewayCluster`, `CpmiClusterMember`, `vsx-gateway`, `vsx-cluster-netobj`, `virtual-system`, etc.) |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain context |
| `ipv4_address`, `ipv6_address` | `str \| None` | `INDEX` (`ipv4`, `ipv6`) | Management IPv4 / IPv6 address |
| `version`, `os_name`, `hardware`, `sic_status` | `str \| None` | — | Check Point version (e.g. `"R82"`), Gaia OS, appliance model, and SIC trust status |
| `parent_uid`, `parent_name` | `str \| None` | `INDEX` (`parent_uid`) | Parent cluster or VSX container UID and name |
| `parent_id`, `parent_asset_id` | `str \| None` | `INDEX` | Parent composite UID key (`"{mgmt_name}:{parent_domain}:{parent_uid}"`) and human-readable key (`"{mgmt_name}:{parent_domain}:{parent_name}"`) |
| `member_uids`, `member_asset_ids` | `list[str]` (JSON) | `NOT NULL` | Child cluster member UIDs and human-readable `asset_id` values |
| `virtual_system_uids`, `virtual_system_asset_ids` | `list[str]` (JSON) | `NOT NULL` | Child VSX virtual system UIDs and human-readable `asset_id` values |
| `interfaces` | `list[dict]` (JSON) | `NOT NULL` | Normalized network interfaces (`name`, `ipv4-address`, `ipv4-network-mask`, `topology`) |
| `network_security_blades` | `dict` (JSON) | `NOT NULL` | Enabled software blades (`firewall`, `ips`, `url-filtering`, `anti-bot`, etc.) |
| `management_blades` | `dict \| None` (JSON) | — | Enabled management blades (`multi-domain-server`, `network-policy-management`, `logging-and-status`, etc.); nullable for in-place `ALTER TABLE` evolution |
| `asset_role` | `str \| None` | `INDEX` | Normalized vendor-neutral role (`gateway`, `cluster`, `cluster_member`, `vsx_gateway`, `vsx_cluster`, `vsx_cluster_member`, `virtual_system`, `management_server`, `mds`, `log_server`, `interoperable_device`, `unknown`); legacy `NULL` rows auto-classify on read |
| `platform_family` | `str \| None` | `INDEX` | Normalized vendor platform (`gaia`, `gaia_embedded`, `maestro`, `cloudguard`, `open_server`, `unknown`); legacy `NULL` rows auto-classify on read |
| `is_policy_target` | `bool \| None` | `INDEX` | `True` for policy-enforcing targets (`gateway`, `cluster`, `virtual_system`); legacy `NULL` rows auto-classify on read |
| `is_execution_target` | `bool \| None` | `INDEX` | `True` for OS-backed CLI/upgrade hosts (`gateway`, `cluster_member`, `vsx_gateway`, `vsx_cluster_member`, `management_server`, `mds`, `log_server`); legacy `NULL` rows auto-classify on read |
| `comments`, `raw_data`, `updated_at` | `str / JSON / datetime` | `NOT NULL` | Metadata, raw payload, and naive UTC timestamp (`color` is nullable) |

---

### 3.3 Normalized Rulebase Cache Tables (SmartConsole-in-SQL)

Arodonata v2 normalizes policy packages, layers, section headers, and rules across **7 dedicated tables** so SmartConsole hierarchical rule numbers (`1`, `2.1`, `3`), inline layers, and Global domain placeholders can be queried and filtered locally in milliseconds without hitting the Check Point API.

#### 9. `arodonata_rulebase_package_layer` (`RulebasePackageLayerRecord`)

Links each policy package (`package_uid`, `package_name`) to its ordered access, HTTPS, threat, and NAT layers (`layer_uid`, `layer_name`, `rulebase_type`, `position`).

#### 10. `arodonata_rulebase_layer` (`RulebaseLayerRecord`)

Stores every access, HTTPS, and threat layer (`uid`, `name`, `rulebase_type`), including inline layers (`parent_layer_uid`, `parent_rule_uid`), `is_global`, `shared`, and `implicit_cleanup_action` (`"Drop"` or `"Accept"`).

#### 11. `arodonata_rulebase_section` (`RulebaseSectionRecord`)

Stores rulebase section headers (`layer_uid`, `uid`, `name`, `position`, `from_rule`, `to_rule`, and ordered `rule_uids` list) stitched cleanly across 100-rule API pagination boundaries.

#### 12. `arodonata_rulebase_access` (`AccessRuleRecord`)

Stores access-control rules (`layer_uid`, `section_uid`, `uid`, `name`, `position`, `rule_number`, `enabled`, `action`, `inline_layer_uid`, `inline_layer_name`, `placeholder_domain_layer_uid`, `source`, `destination`, `service`, `source_negate`, `destination_negate`, `service_negate`, `track`, `install_on`, `comments`, `raw_data`).

#### 13. `arodonata_rulebase_nat` (`NatRuleRecord`)

Stores NAT rules (`package_uid`, `package_name`, `section_uid`, `uid`, `name`, `position`, `rule_number`, `enabled`, `method`, `auto_generated`, `original_source`, `original_destination`, `original_service`, `translated_source`, `translated_destination`, `translated_service`, `install_on`, `comments`, `raw_data`).

#### 14. `arodonata_rulebase_https` (`HttpsRuleRecord`)

Stores HTTPS inspection rules (`layer_uid`, `section_uid`, `uid`, `name`, `position`, `rule_number`, `enabled`, `action`, `inline_layer_uid`, `source`, `destination`, `service`, `site_category`, `certificate`, `track`, `install_on`, `comments`, `raw_data`).

#### 15. `arodonata_rulebase_threat` (`ThreatRuleRecord`)

Stores Threat Prevention rules (`layer_uid`, `section_uid`, `uid`, `name`, `position`, `rule_number`, `enabled`, `action`, `protected_scope`, `source`, `destination`, `service`, `track`, `install_on`, `comments`, `raw_data`).

---

### 3.4 Gateway Topology & Annotation Tables

#### 16. `arodonata_gateway_topology` (`GatewayTopologyRecord`)

Stores pre-expanded dual-stack IPv4/IPv6 topology intervals (`[ip_first_hex..ip_last_hex]`, plus 64-bit integer `[ip_first_int..ip_last_int]` for IPv4) behind gateway and Virtual System interfaces from static topology extraction, VPN encryption domains, VSX provisioning routes, and live CLI routing tables (26 columns, 14 indexes).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite key `"{mgmt_name}:{domain_name}:{gateway_uid}:{interface_name}:{source_type}:{cidr_or_range}"` |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain context |
| `gateway_id`, `gateway_asset_id` | `str` | `INDEX` | Gateway UID key (`"{mgmt_name}:{domain_name}:{gateway_uid}"`) and human-readable key (`"{mgmt_name}:{domain_name}:{gateway_name}"`) |
| `gateway_uid`, `gateway_name` | `str` | `INDEX` | Enforcing gateway/cluster/VS UID and name |
| `gateway_type` | `str` | `NOT NULL` | Gateway asset type (default `"simple-gateway"`) |
| `interface_name` | `str` | `INDEX` | Gateway interface name (`eth0`, `bond0.10`, `wrp128`) |
| `ip_version` | `int` | `INDEX, NOT NULL` | Address family (`4` or `6`, default `4`) |
| `interface_ipv4`, `interface_mask_length` | `str \| int \| None` | — | Primary IPv4 and mask prefix length of the interface |
| `interface_ipv6`, `interface_ipv6_mask_length` | `str \| int \| None` | — | Primary IPv6 and mask prefix length of the interface |
| `topology_zone` | `str` | `INDEX` | `"internal"`, `"external"`, or `"dmz"` |
| `leads_to_dmz` | `bool` | `NOT NULL` | Whether Check Point marks this interface as leading to a DMZ |
| `anti_spoofing_mode` | `str` | `NOT NULL` | `"prevent"`, `"detect"`, `"off"`, or `"unknown"` |
| `source_type` | `str` | `INDEX` | `"interface_connected"`, `"interface_specific"`, `"external_interface"`, `"vpn_domain"`, `"vs_static_route"`, `"gaia_static_route"`, `"bgp_route"`, `"ospf_route"`, `"kernel_route"`, or `"manual"` |
| `source_ref`, `cidr_or_range` | `str` | `NOT NULL` | Backing Check Point group/object/route reference and CIDR or IP range string |
| `ip_first_hex`, `ip_last_hex` | `str` | `INDEX, NOT NULL` | Fixed-width sortable hexadecimal start/end bounds for dual-stack IPv4/IPv6 queries |
| `ip_first_int`, `ip_last_int` | `int \| None` (`BigInteger`) | `INDEX` | Nullable unsigned 32-bit IPv4 start/end stored as 64-bit integer (`NULL` for IPv6) |
| `prefix_len` | `int` | `NOT NULL` | Effective prefix specificity (`/0`..`/32` or `/0`..`/128`) for longest-prefix matching |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |

#### 17. `arodonata_topology_annotations` (`TopologyAnnotationRecord`)

Stores persistent administrator overrides (`ignore`, `standby_dynamic`), static-topology trust hints, and IPAM site/zone metadata preserved across full `force` topology refreshes (15 columns, 7 indexes).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite annotation key scoped by server, domain, gateway, interface, and CIDR |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain context |
| `gateway_uid`, `gateway_name` | `str` | `INDEX` | Target gateway UID and optional name |
| `interface_name` | `str` | `INDEX` | Target interface name or `"*"` wildcard |
| `cidr_or_range` | `str` | `INDEX` | Target CIDR/IP range or `"*"` wildcard |
| `trust_static_topology` | `bool \| None` | — | Optional confidence override trusting static topology over live routing conflicts |
| `disposition` | `str \| None` | `INDEX` | Optional `"ignore"` (suppresses interface from matching) or `"standby_dynamic"` |
| `topology_zone` | `str \| None` | — | Optional zone override (`"internal"`, `"external"`, `"dmz"`) |
| `zone`, `site`, `comment` | `str` | `NOT NULL` | Organizational zone/site metadata and administrator note |
| `custom_metadata` | `dict` (JSON) | `NOT NULL` | Extensible JSON metadata exported alongside prefixes (`export_topology_prefixes()`) |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |

#### 18. `arodonata_topology_network_exclusions` (`TopologyNetworkExclusionRecord`)

Stores persistent global or gateway-scoped IPv4/IPv6 network exclusions (15 columns, 12 indexed fields) used during gateway location matching to ignore lab, documentation, or overlapping overlay CIDRs. Automatically seeded on fresh initialization or incompatible table recreation with RFC 5737 `192.0.2.0/24` (`scope="global"`, `mgmt_name="*"`, `domain_name="*"`, `gateway_uid="*"`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite exclusion key scoped by `scope`, `mgmt_name`, `domain_name`, `gateway_uid`, and `cidr_or_range` |
| `scope` | `str` | `INDEX, NOT NULL` | Exclusion scope (`"global"` or `"gateway"`; default `"global"`) |
| `mgmt_name` | `str` | `INDEX, NOT NULL` | Target management server or `"*"` wildcard (default `"*"`) |
| `domain_name` | `str` | `INDEX, NOT NULL` | Target domain name or `"*"` wildcard (default `"*"`) |
| `gateway_uid` | `str` | `INDEX, NOT NULL` | Target gateway UID or `"*"` wildcard (default `"*"`) |
| `gateway_name` | `str` | `INDEX, NOT NULL` | Optional target gateway name (`""` when wildcard/unset) |
| `ip_version` | `int` | `INDEX, NOT NULL` | Address family (`4` or `6`, default `4`) |
| `cidr_or_range` | `str` | `INDEX, NOT NULL` | Excluded IPv4/IPv6 CIDR or range string |
| `ip_first_hex`, `ip_last_hex` | `str` | `INDEX, NOT NULL` | Fixed-width sortable hexadecimal start/end bounds for dual-stack IPv4/IPv6 queries |
| `ip_first_int`, `ip_last_int` | `int \| None` (`BigInteger`) | `INDEX` | Nullable unsigned 32-bit IPv4 start/end stored as 64-bit integer (`NULL` for IPv6) |
| `enabled` | `bool` | `INDEX, NOT NULL` | Whether the exclusion is active (default `True`) |
| `comment` | `str` | `NOT NULL` | Administrator rationale or seeded default description (`""` default) |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |

---

### 3.5 Cross-CMA Shared Deduplication Tables (`ADR-013`)

#### 19. `arodonata_shared_objects` (`SharedObjectRecord`)

Stores one canonical payload row per `(mgmt_name, uid)` for `global domain` (`"Global"`) and `data domain` (`"Check Point Data"`, `"IPS Data"`) network objects referenced by `"Global"` or one or more CMAs, eliminating cross-CMA `raw_data` and B-tree index duplication (`REQ-CACHE-037`, `REQ-CACHE-038`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Canonical key `"{mgmt_name}:{uid}"` |
| `uid` | `str` | `UNIQUE (mgmt_name, uid)` | Object UUID |
| `name`, `type` | `str` | `INDEX (mgmt_name, type, name)` | Object name and Check Point class (`host`, `network`, `group`, ...) |
| `mgmt_name` | `str` | `INDEX` | Management server identifier |
| `original_domain` | `str \| None` | `INDEX` | Originating domain name (e.g. `"Global"`, `"Check Point Data"`) |
| `source_authority` | `str` | `INDEX` | `"global_authoritative"` (synced from `"Global"`) or `"cma_inferred"` (auto-seeded/updated from CMA) |
| Scalar / JSON payload | various | matching `arodonata_objects` | Address, subnet, members, tags, `nat_settings`, `raw_data`, `updated_at` (`DateTime(timezone=False)`) |

#### 20. `arodonata_object_refs` (`ObjectRefRecord`)

Lightweight per-domain visibility and type linkage joining `(mgmt_name, domain_name, uid)` to `arodonata_shared_objects` (`INV-CACHE-005`: mutually exclusive with `arodonata_objects`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Domain-scoped composite key `"{mgmt_name}:{domain_name}:{uid}"` |
| `mgmt_name`, `domain_name`, `type` | `str` | `INDEX (mgmt_name, domain_name, type)` | Domain visibility scope and authoritative per-domain object type |
| `uid` | `str` | `INDEX (mgmt_name, uid)` | Object UUID joining to `arodonata_shared_objects` |
| `original_domain` | `str \| None` | `INDEX` | Originating domain name projected onto hydrated `CPObject.original_domain` |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |

#### 21. `arodonata_shared_services` (`SharedServiceRecord`)

Stores one canonical payload row per `(mgmt_name, uid)` for `global domain` and `data domain` (`"Check Point Data"`, `"IPS Data"`) services (`ADR-013`, `REQ-CACHE-037`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Canonical key `"{mgmt_name}:{uid}"` |
| `uid` | `str` | `UNIQUE (mgmt_name, uid)` | Service UUID |
| `name`, `type` | `str` | `INDEX (mgmt_name, type, name)` | Service name and class (`service-tcp`, `service-udp`, `service-group`, ...) |
| `mgmt_name` | `str` | `INDEX` | Management server identifier |
| `original_domain` | `str \| None` | `INDEX` | Originating domain name |
| `source_authority` | `str` | `INDEX` | `"global_authoritative"` or `"cma_inferred"` |
| Scalar / JSON payload | various | matching `arodonata_services` | `port`, `protocol`, `icmp_type`, `icmp_code`, `members`, `session_timeout`, `match_for_any`, `tags`, `raw_data`, `updated_at` |

#### 22. `arodonata_service_refs` (`ServiceRefRecord`)

Lightweight per-domain visibility and type linkage joining `(mgmt_name, domain_name, uid)` to `arodonata_shared_services` (`INV-CACHE-005`: mutually exclusive with `arodonata_services`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Domain-scoped composite key `"{mgmt_name}:{domain_name}:{uid}"` |
| `mgmt_name`, `domain_name`, `type` | `str` | `INDEX (mgmt_name, domain_name, type)` | Domain visibility scope and authoritative per-domain service type |
| `uid` | `str` | `INDEX (mgmt_name, uid)` | Service UUID joining to `arodonata_shared_services` |
| `original_domain` | `str \| None` | `INDEX` | Originating domain name projected onto hydrated `CPService.original_domain` |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |
