# Arodonata v2 — Capabilities, DB Schema, MCP Surface & Canonical OpenSpec Specifications

This bundle combines the Downstream Integration Guide (`docs/CAPABILITIES.md`), the complete 18-table SQLModel database schema (`docs/architecture/database-schema.md` + `src/arodonata/adapters/storage/tables.py`), the consolidated MCP Server specification (`docs/mcp/index.md`), all 14 canonical OpenSpec capability specifications (`openspec/specs/*/spec.md`), accepted Architecture Decision Records (`docs/adr/`), class contracts (`openspec/contracts/*.yaml`), and the external-assumption registry (`openspec/external-assumptions.yaml`).


---

## Part 1: Downstream Integration Guide (`docs/CAPABILITIES.md`)

# Arodonata v2: Capabilities & Downstream Integration Guide

**Version:** 2.9.1 · **Status:** Canonical Architecture Specification · **Date:** December 2026

## 1. Executive Summary & Architectural Role

**Arodonata v2** is an async-first Python 3.13+ platform library, hexagonal SDK, Policy-as-Code (`CPCRUD`) engine, auditable change report generator, and Streamable-HTTP MCP server for Check Point Security Management and Multi-Domain Security Management (MDSM).

In the enterprise automation ecosystem (such as **FPCR v2**, web portals, CLIs, and AI agent platforms), **Arodonata acts as the single authoritative engine for all Check Point interactions**:

- Native `aiohttp` transport, post-handshake SHA-256 certificate verification (`pinned`, `tofu`, `lab-memory`), per-MDS-member rate limiting, and `70s` login throttle recovery (`LoginGate`).
- Database-backed caching across **18 `arodonata_*`-prefixed SQLModel tables** (PostgreSQL `asyncpg` and SQLite `aiosqlite`) with SHA-256 schema hash auto-migration, naive UTC timestamp uniformity (`tzinfo=None`), and distributed locks (`arodonata_distributed_locks`).
- Incremental (`show-changes`) and full synchronization across domains, objects, services, assets (gateways/clusters/VSX), and rulebases with typed streaming progress events (`SyncProgressEvent`).
- Isolated write sessions (`WriteSession`) with `contextvars`-bound `SessionOverlay` for read-your-own-writes isolation prior to `publish`.
- Declarative Policy-as-Code (`CPCRUDService`): offline JSON Schema validation, `HybridStateReader`, two-axis conflict policies (`NameConflictPolicy` × `IpConflictPolicy`), dual-stack and IPv6 object/service/NAT (`nat64`/`nat46`) planning, pre-publish staleness verification (`DomainStamp`), staged session handoff (`take-over-session`), compensating rollback generation (`inverse`), and full lifecycle support for IPv4/IPv6 network objects, services (`service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`), `application-site` custom URL/regex objects, groups, and rules.
- Normalized 7-table rulebase cache with exact SmartConsole hierarchical rule numbering (`1`, `2.1`, `3`), reverse UID lookup (`locate_rules`), and local IPv4/IPv6/ICMP/ICMPv6 rulebase filtering (`filter_rulebase`, including `output_format="cpcrud"`).
- Auditable change evidence collection and offline multi-format rendering (`HTML`, `Markdown`, `JSON`).
- Consolidated Model Context Protocol (`arodonata.mcp`) server with 15 cache-aligned core tools and 5 tamper-proof HMAC-signed CPCRUD tools (20 total).

### Core Architectural Principle for Downstream Consumers

> **"Delegate, Never Duplicate"**
> Downstream applications MUST NOT implement custom Check Point HTTP callers, bespoke SQL cache tables for Check Point objects/rules, manual `sid` session pools, custom rulebase numbering parsers, or ad-hoc object naming algorithms. Consumer applications act strictly as business workflow orchestrators, state machines, user interfaces, and authorization/audit coordinators.

---

## 2. Capability Catalog & Consumer Contracts

| Capability Area | Canonical Arodonata v2 Module | Primary Classes / Functions | Configuration Source |
| --- | --- | --- | --- |
| **Unified Facade** | `arodonata` / `arodonata.client` | `ArodonataClient`, `ArodonataSettings` | `ARODONATA_*` / `MGMT_*` env vars |
| **Storage & Locks** | `arodonata.adapters.storage` | `DatabaseManager`, `SqlCacheAdapter`, `SqlLockAdapter`, `ARODONATA_TABLE_NAMES` | `ARODONATA_DATABASE_URL` |
| **Transport & Sessions** | `arodonata.adapters.checkpoint` | `AMgmtClient`, `TrustPolicy`, `RateLimiter`, `LoginGate`, `TaskWaiter` | `ARODONATA_TLS_TRUST`, `ARODONATA_CONCURRENT_LIMIT` |
| **Contexts & Overlays** | `arodonata.core.context` | `WriteSession`, `SessionOverlay`, `AuthContext`, `UserContext` | Python `contextvars` |
| **Sync, Search & Query** | `arodonata.core.services` | `DomainSyncCoordinator`, `ObjectService`, `ServiceCacheService`, `AssetRefreshService`, `SearchService` | `CacheMode` (`cache`, `smart`, `smart-fast`, `force`) |
| **Rulebase & Numbering** | `arodonata.rulebase` | `CachedRulebaseSource`, `RulebaseRefreshService`, `fetch_paged_rulebase`, `rule_to_cpcrud_operation` | `RuleFormat` (`markdown`, `model_friendly`, `raw`, `cpcrud`) |
| **Declarative CPCRUD** | `arodonata.cpcrud` | `CPCRUDService`, `Plan`, `ApplyReport`, `NamingPrefixes`, `StagedSessionInfo` | `checkpoint_ops_schema.json` |
| **Evidence & Reports** | `arodonata.reports` | `collect_change_report`, `render_change_report`, `build_change_report` | `SessionScope`, `RangeScope`, `RenderOptions` (`html`, `markdown`, `json`, `pdf`) |
| **MCP Integration** | `arodonata.mcp` | `create_mcp_server`, `create_asgi_app`, `ArodonataMCPSettings` | `ARODONATA_MCP_*` env vars |
| **Unified Gateway Exec & SSH** | `arodonata.core.services.gateway_exec`, `arodonata.adapters.ssh` | `GatewayExecutionService`, `GatewayCommandBundle`, `GatewayExecutionOutcome`, `AsyncSshGatewayCliAdapter` | `ARODONATA_GATEWAY_SSH_*`, `ARODONATA_GATEWAY_GEXEC_TIMEOUT` |

---

## 3. Deep-Dive: Host Application Integration Patterns

### 3.1 Shared `AsyncEngine` & Namespace Coexistence

Host applications (such as FastAPI backends using SQLAlchemy/SQLModel) can pass their existing `AsyncEngine` directly to `ArodonataClient(engine=host_engine)`.

- **Non-Destructive Ownership (`owns_engine=False`)**: When an external `AsyncEngine` is passed, `await client.close()` closes Arodonata's HTTP transport and background tasks **without** disposing the host application's `AsyncEngine`.
- **Strict Table Namespace Isolation (`arodonata_*`)**: All 18 Arodonata tables are prefixed with `arodonata_` (`ARODONATA_TABLE_NAMES`). `DatabaseManager.initialize()` inspects and migrates only `arodonata_*` tables, completely ignoring any host application tables registered in `SQLModel.metadata` (even if the host app has tables named `assets`, `domains`, or `distributed_locks`).
- **Naive UTC Timestamp Uniformity**: All Arodonata models and database columns use naive UTC (`DateTime(timezone=False)`, `tzinfo=None` via `to_naive_utc()` and `utc_now()`), eliminating `asyncpg` offset-naive vs offset-aware `DataError` crashes on PostgreSQL.

```python
from sqlalchemy.ext.asyncio import create_async_engine
from arodonata import ArodonataClient, ArodonataSettings

engine = create_async_engine("postgresql+asyncpg://app:secret@db:5432/fpcr")
settings = ArodonataSettings()

client = ArodonataClient(settings, engine=engine)
await client.initialize()
# ... serve requests ...
await client.close()  # Leaves `engine` open for the host application
```

### 3.2 Streaming Synchronization to Web UIs (SSE)

Every batch refresh method (`refresh_objects`, `refresh_services`, `refresh_assets`, `refresh_rulebases`) and CPCRUD execution (`cpcrud.apply`) has a paired async generator (`stream_refresh_*`, `cpcrud.stream_apply`, `stream_publish_staged_session`) yielding typed domain events (`SyncProgressEvent`, `CPCRUDEvent`).

To stream progress over HTTP Server-Sent Events (SSE), convert domain events at the HTTP boundary using `arodonata.adapters.sse.to_sse_event`:

```python
from arodonata.adapters.sse import to_sse_event

async for event in client.stream_refresh_objects(domains=["Domain4"], mode="smart-fast"):
    sse = to_sse_event(event)
    yield sse.encode()  # "event: ...\ndata: {...}\n\n"
```

### 3.3 Exact Search, Human-Readable Composite IDs, Cross-Domain Structured Queries, and Rule-to-CPCRUD Export

1. **Human-Readable Composite Identifiers (`object_id`, `service_id`, `asset_id`) & Dual Topology Links**:
   - Every cached entity carries both a collision-safe UID primary key (`id = "{mgmt_name}:{domain_name}:{uid}"`) and an indexed human-readable composite identifier (`object_id`, `service_id`, or `asset_id = "{mgmt_name}:{domain_name}:{name}"`).
   - Gateway, cluster, and VSX assets (`Asset` / `arodonata_assets`) expose both UID and human-readable parent/child links (`parent_uid`, `parent_name`, `parent_id`, `parent_asset_id`, `member_uids`, `member_asset_ids`, `virtual_system_uids`, `virtual_system_asset_ids`), automatically resolving cross-domain VSX-to-Virtual-System relationships across domains on the same management server.
   - `find_object()`, `get_group_members()`, `search_objects()`, and `query_objects()` accept raw UIDs, object names, or composite identifiers (e.g., `"mds:Domain4:hWebHost"` or `"mds:VSX:VSX-Cluster-01"`).
2. **Exact vs Substring Search**: Pass `exact_match=True` to `await client.search_objects(".example.com", exact_match=True)` when validating whether an exact FQDN or object name exists without matching subdomains (`sub.example.com`). Each `GroupMembershipNode` in `SearchResult.memberships` includes `id`, `object_id`, `parent_uids`, and `parent_object_ids`.
3. **Cross-Domain Structured Queries (`query_objects`)**: Use `await client.query_objects(types=["host", "network"], group_by=["domain_name", "type"], aggregate="count")` to build dashboard summaries or filter across domains (`scope_origin="local" | "global" | "all"`, plus `object_id`, `service_id`, `asset_id`, `parent_id`, `parent_asset_id`) without writing raw SQL against cache tables.
4. **Exporting Existing Rules to CPCRUD (`output_format="cpcrud"`)**: Use `await client.filter_rulebase(mgmt, domain, layer="Standard Network", filter_query="10.1.10.50", output_format="cpcrud")` (or IPv6/CIDR/protocol queries such as `"2001:db8::/64"` or `"icmp6/128"`) or `rule_to_cpcrud_operation(rule)` to convert cached rules directly into schema-valid CPCRUD rule dicts for modification or migration.

### 3.4 Staged CPCRUD Sessions for Approval Workflows

When a workflow requires peer review before publishing to Check Point:

```python
# Phase 1: Stage changes in a dedicated Check Point session without publishing
plan = await client.cpcrud.plan(template)
report = await client.cpcrud.apply(plan, no_publish=True, keep_session=True)
staged_uid = report.staged_sessions[0].session_uid

# Phase 2a: Collect a rich HTML/Markdown/PDF ChangeReport from the unpublished session!
evidence = await client.build_change_report(
    [{"mgmt_name": mgmt, "domain": "Domain4", "session_uids": [staged_uid]}],
    formats=["html", "markdown", "pdf"],
)

# Phase 2b: After human approval, adopt via take-over-session and publish (or discard)
await client.publish_staged_session(mgmt, "Domain4", session_uid=staged_uid)
# Or on rejection:
# await client.discard_staged_session(mgmt, "Domain4", session_uid=staged_uid)
```

### 3.5 Universal Check Point Script Repository Facade

`ArodonataClient` exposes application-agnostic Script Repository management and execution via `ScriptRepositoryService` (`client.script_service`):

- **Read-only inspection (`sid_cache`)**: `get_repository_script`, `list_repository_scripts`, and `check_repository_script(..., expected_body=...)` inspect scripts without opening write sessions or calling `publish`.
- **Idempotent provisioning (`WriteSession`)**: `ensure_repository_script` normalizes line endings (`\r\n` -> `\n`), short-circuits with `action="unchanged"` and zero publishes when the script body (and any explicitly supplied `comments`/`color`/`tags`) already matches, and otherwise creates/updates inside an isolated `WriteSession` (or reuses an active matching `WriteSession`) without polluting `SessionOverlay`.
- **Execution (`script-type="repository"`)**: `run_repository_script(mgmt_name, script_name_or_uid, targets, *, domain=None, args=None, ...)` forwards caller `args` verbatim (`str`) or space-joined (`Sequence[str]`) over a dedicated non-read-only session (without `publish` or `discard`) and Base64-decodes per-target `show-task` results into `RepositoryScriptExecutionOutcome`, mapping missing scripts or insufficient permissions to `RepositoryScriptNotFoundError` / `RepositoryScriptPermissionError`.
- **Route collection consumer**: `TopologyService.collect_gateway_routes()` consumes this layer when `cprid_script_mode` is `"repository"` or `"auto"`, defaulting to `"inline"` for backward compatibility and providing `check_route_collection_script` / `ensure_route_collection_script`.

### 3.6 Public Downstream Seams: SSRF Guard, Re-Exports & Consumer Testing Kit (`ADR-005`)

- **Native SSRF / Peer-IP Pinning (`PeerAddressPolicy`, `PeerAddressBlockedError`)**: Pass `peer_address_policy=PeerAddressPolicy(peer_ip_validator=..., pinned_ips={...}, require_pinned_hostnames=True)` to `TrustPolicy` or `ArodonataClient`. Enforcement runs pre-connect (`_resolve_host`), on pooled reuse, and post-connect (`peername`) while preserving hostname SNI (`server_hostname`), per-SNI `VerifiedConnectionPool` isolation, `3xx` rejection, and fail-closed `PeerAddressBlockedError(ServerIdentityError)` blocking of poisoned dynamic CMA/failover IPs with zero retries.
- **Top-Level Downstream Re-Exports**: Import `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` directly from `arodonata` instead of `arodonata.adapters.*`.
- **Static Supernet Filtering**: Pass `min_internal_prefix_len=16` to `client.find_affected_gateways(...)` alongside `source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False, include_policy_inferred=False` to exclude broad internal IPv4 CIDRs and ranges while keeping external `0.0.0.0/0` intact.
- **Consumer Testing Kit & Port Conformance (`arodonata.testing`)**: Use `make_replay_client(profile=...)` / `async with replay_client(profile=...) as client:` with `mock.register_command_override(...)` and `mock.seed_domain_object(...)` instead of hand-rolled `ArodonataClientLike` fakes, and validate custom `GatewayTransportPort` / `SshHostKeyVerifier` adapters via `assert_gateway_transport_port_conformance(...)` and `assert_ssh_host_key_verifier_conformance(...)`.

### 3.6 Unified Gateway Command Execution & Async SSH

`GatewayExecutionService` (`client.collect_gateway_commands`, `client.run_gateway_script`, `client.compile_gateway_command_bundle`) compiles multi-command `GatewayCommandBundle` specs into zero-argument self-detecting bash scripts (`vsenv.sh` + `gexec -x <timeout>` + Base64 inner payloads) and cascades transports cleanly (`ssh` via optional `arodonata[ssh]` `AsyncSshGatewayCliAdapter`, custom `GatewayTransportPort` via `client.set_gateway_transport()`, or Management API `cprid`), with independent SSH/CPRID concurrency semaphores, cross-domain VSX/SMO coalescing, SGM deduplication (`dedupe_sgms=True`), non-SIC/raw SSH target support, and offline `mgmt_cli` bootstrap generation (`build_mgmt_cli_bootstrap_script`, `build_mgmt_cli_cleanup_script`).


---

## Part 2: 18-Table Database Schema (`docs/architecture/database-schema.md`)

# Database Schema Reference (18 `arodonata_*` Tables)

Arodonata v2 persists all cached topology, shared sessions, distributed locks, objects, services, gateway/VSX assets, gateway topology intervals, administrator topology annotations, topology network exclusions, and normalized policy rulebases across **18 SQLModel tables** defined in `src/arodonata/adapters/storage/tables.py` (`ARODONATA_TABLE_NAMES`).

Both **PostgreSQL (`postgresql+asyncpg://`)** and **SQLite (`sqlite+aiosqlite://`)** are first-class supported backends.

---

## 1. Host Application Coexistence & Auto-Migration Design

Arodonata v2 is engineered to share a single database and `SQLModel.metadata` registry safely with host applications (such as **FPCR v2**):

1. **Strict `arodonata_` Table Namespace (`ARODONATA_TABLE_NAMES`)**:
   - Every table owned by Arodonata is prefixed with `arodonata_` (all 18 tables in `ARODONATA_TABLE_NAMES`).
   - `DatabaseManager.initialize()` inspects and migrates **only** tables in `ARODONATA_TABLE_NAMES`. Any host application tables in the same database or `SQLModel.metadata` (such as a host app's own `assets`, `domains`, or `sid_cache` table) are never touched, altered, or dropped.
2. **SHA-256 Schema Hash Auto-Migration (`arodonata_schema_version`)**:
   - `DatabaseManager` computes a deterministic SHA-256 digest (`compute_schema_hash()`) over the table names, column names, SQL types, primary keys, nullability, and indexes of all 18 `arodonata_*` tables.
   - If the current `schema_hash` is already recorded in `arodonata_schema_version` and all 18 tables exist, startup skips column inspection and completes rapidly.
   - When the schema evolves, `_is_table_schema_incompatible()` checks for breaking structural drift: primary key mismatch, orphaned `NOT NULL` columns lacking defaults, legacy timezone-aware `TIMESTAMPTZ` columns, coarse column type family changes, or tightened/newly added `NOT NULL` columns without defaults. Compatible additions use savepoint-protected (`begin_nested()`) `ALTER TABLE` statements; incompatible cache tables are dropped and recreated before recording the new `schema_hash`.
3. **Cross-Worker Migration Serialization**:
   - Multi-worker Uvicorn/Gunicorn startups are serialized using `SELECT pg_advisory_xact_lock(...)` on PostgreSQL and `BEGIN IMMEDIATE` on SQLite, with a double-check of `arodonata_schema_version` after acquiring the lock.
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

## 2. Entity-Relationship Diagram (18 Tables)

```mermaid
erDiagram
    arodonata_schema_version {
        string schema_hash PK
        datetime applied_at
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

    arodonata_domains ||--o{ arodonata_domain_sync_state : "tracks sync per scope/item_type"
    arodonata_domains ||--o{ arodonata_objects : "contains"
    arodonata_domains ||--o{ arodonata_services : "contains"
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
| `schema_hash` | `str` | `PK` | 64-char SHA-256 hex digest of the 18 `arodonata_*` table schemas |
| `applied_at` | `datetime` | `NOT NULL` | Naive UTC timestamp when the schema version was applied |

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
| `fqdn`, `is_sub_domain` | `str / bool` | `INDEX` (`fqdn`) | DNS domain FQDN and subdomain flag |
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
| `mgmt_name`, `domain_name`, `original_domain` | `str` | `INDEX` | Server, domain, and owning domain |
| `port`, `protocol` | `str \| None` | `INDEX` | Port/range string (e.g., `"443"`, `"8080-8090"`) and protocol |
| `icmp_type`, `icmp_code` | `int \| None` | — | ICMP type and code |
| `members` | `list[str]` (JSON) | `NOT NULL` | Member service UIDs for `service-group` |
| `session_timeout`, `match_for_any` | `int / bool` | — | Service session timeout and `match-for-any` flag |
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

Stores pre-expanded 64-bit integer IPv4 topology intervals (`[ip_first_int..ip_last_int]`) behind gateway and Virtual System interfaces from static topology extraction, VPN encryption domains, VSX provisioning routes, and live CLI routing tables (21 columns, 11 indexes).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite key `"{mgmt_name}:{domain_name}:{gateway_uid}:{interface_name}:{source_type}:{cidr_or_range}"` |
| `mgmt_name`, `domain_name` | `str` | `INDEX` | Server and domain context |
| `gateway_id`, `gateway_asset_id` | `str` | `INDEX` | Gateway UID key (`"{mgmt_name}:{domain_name}:{gateway_uid}"`) and human-readable key (`"{mgmt_name}:{domain_name}:{gateway_name}"`) |
| `gateway_uid`, `gateway_name` | `str` | `INDEX` | Enforcing gateway/cluster/VS UID and name |
| `gateway_type` | `str` | `NOT NULL` | Gateway asset type (default `"simple-gateway"`) |
| `interface_name` | `str` | `INDEX` | Gateway interface name (`eth0`, `bond0.10`, `wrp128`) |
| `interface_ipv4`, `interface_mask_length` | `str \| int \| None` | — | Primary IPv4 and mask prefix length of the interface |
| `topology_zone` | `str` | `INDEX` | `"internal"`, `"external"`, or `"dmz"` |
| `leads_to_dmz` | `bool` | `NOT NULL` | Whether Check Point marks this interface as leading to a DMZ |
| `anti_spoofing_mode` | `str` | `NOT NULL` | `"prevent"`, `"detect"`, `"off"`, or `"unknown"` |
| `source_type` | `str` | `INDEX` | `"interface_connected"`, `"interface_specific"`, `"external_interface"`, `"vpn_domain"`, `"vs_static_route"`, `"gaia_static_route"`, `"bgp_route"`, `"ospf_route"`, `"kernel_route"`, or `"manual"` |
| `source_ref`, `cidr_or_range` | `str` | `NOT NULL` | Backing Check Point group/object/route reference and CIDR or IP range string |
| `ip_first_int`, `ip_last_int` | `int` (`BigInteger`) | `INDEX, NOT NULL` | Unsigned 32-bit IPv4 start/end stored as 64-bit integer for portable SQL interval queries |
| `prefix_len` | `int` | `NOT NULL` | Effective prefix specificity (`/0`..`/32`) for longest-prefix matching |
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

Stores persistent global or gateway-scoped IPv4 network exclusions (12 columns, 9 indexed fields) used during gateway location matching to ignore lab, documentation, or overlapping overlay CIDRs. Automatically seeded on fresh initialization or incompatible table recreation with RFC 5737 `192.0.2.0/24` (`scope="global"`, `mgmt_name="*"`, `domain_name="*"`, `gateway_uid="*"`).

| Column | Type | Key / Index | Description |
| --- | --- | --- | --- |
| `id` | `str` | `PK` | Composite exclusion key scoped by `scope`, `mgmt_name`, `domain_name`, `gateway_uid`, and `cidr_or_range` |
| `scope` | `str` | `INDEX, NOT NULL` | Exclusion scope (`"global"` or `"gateway"`; default `"global"`) |
| `mgmt_name` | `str` | `INDEX, NOT NULL` | Target management server or `"*"` wildcard (default `"*"`) |
| `domain_name` | `str` | `INDEX, NOT NULL` | Target domain name or `"*"` wildcard (default `"*"`) |
| `gateway_uid` | `str` | `INDEX, NOT NULL` | Target gateway UID or `"*"` wildcard (default `"*"`) |
| `gateway_name` | `str` | `INDEX, NOT NULL` | Optional target gateway name (`""` when wildcard/unset) |
| `cidr_or_range` | `str` | `INDEX, NOT NULL` | Excluded IPv4 CIDR or range string |
| `ip_first_int`, `ip_last_int` | `int` (`BigInteger`) | `INDEX, NOT NULL` | Unsigned 32-bit IPv4 start/end stored as 64-bit integer for portable SQL interval queries |
| `enabled` | `bool` | `INDEX, NOT NULL` | Whether the exclusion is active (default `True`) |
| `comment` | `str` | `NOT NULL` | Administrator rationale or seeded default description (`""` default) |
| `updated_at` | `datetime` | `NOT NULL` | Naive UTC update timestamp |


---

### Canonical SQLModel Table Definitions (`src/arodonata/adapters/storage/tables.py`)

```python
"""SQLModel table definitions for Arodonata v2 persistence (`SQLite` and `PostgreSQL`)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Column, DateTime
from sqlmodel import Field, SQLModel

from arodonata.core.errors import REDACTED_PLACEHOLDER
from arodonata.core.models.common import to_naive_utc, utc_now


def _ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize a datetime loaded from or written to SQLite/PostgreSQL to naive UTC (tzinfo=None)."""
    return to_naive_utc(dt)


class SchemaVersionRecord(SQLModel, table=True):
    """Tracks applied SQLModel metadata SHA-256 hashes to skip redundant migration checks."""

    __tablename__ = "arodonata_schema_version"

    schema_hash: str = Field(primary_key=True)
    applied_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class DistributedLockRecord(SQLModel, table=True):
    """Cross-process distributed lock row with expiration timestamp in `arodonata_distributed_locks`."""

    __tablename__ = "arodonata_distributed_locks"

    lock_key: str = Field(primary_key=True)
    owner_id: str = Field(index=True)
    acquired_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )
    expires_at: datetime = Field(
        sa_column=Column(DateTime(timezone=False), nullable=False, index=True),
    )


class DomainRecord(SQLModel, table=True):
    """Cached Check Point domain metadata in `arodonata_domains`."""

    __tablename__ = "arodonata_domains"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    domain_type: str = Field(default="domain")
    active_ip: str | None = Field(default=None)
    active_mds_ip: str | None = Field(default=None, index=True)
    standby_ips: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    servers: list[dict[str, Any]] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    is_global: bool = Field(default=False, index=True)
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class SIDCacheRecord(SQLModel, table=True):
    """Persistent shared read-only session cache row in `arodonata_sid_cache`.

    Strictly omits `sid` from `__repr__` and `__str__`.
    """

    __tablename__ = "arodonata_sid_cache"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    sid: str = Field(repr=False)
    server_ip: str
    tls_identity_host: str | None = Field(default=None)
    session_uid: str | None = Field(default=None)
    auth_identity: str | None = Field(default=None)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )
    last_used_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )
    expires_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=False), nullable=True),
    )

    def __repr__(self) -> str:
        return (
            f"SIDCacheRecord(id={self.id!r}, mgmt_name={self.mgmt_name!r}, "
            f"domain_name={self.domain_name!r}, server_ip={self.server_ip!r}, "
            f"sid={REDACTED_PLACEHOLDER!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class DomainSyncStateRecord(SQLModel, table=True):
    """Unified per-`(mgmt_name, domain_name, scope, item_type)` synchronization state in `arodonata_domain_sync_state`."""

    __tablename__ = "arodonata_domain_sync_state"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    scope: str = Field(index=True)
    item_type: str = Field(default="*", index=True)
    last_published_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=False), nullable=True),
    )
    last_session_uid: str | None = Field(default=None)
    synced_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=False), nullable=True),
    )
    status: str = Field(default="idle")
    object_count: int = Field(default=0)
    last_error: str | None = Field(default=None)


class CPObjectRecord(SQLModel, table=True):
    """Cached network object row in `arodonata_objects`."""

    __tablename__ = "arodonata_objects"

    id: str = Field(primary_key=True)
    object_id: str = Field(default="", index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    type: str = Field(index=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    original_domain: str | None = Field(default=None, index=True)
    ipv4_address: str | None = Field(default=None, index=True)
    ipv6_address: str | None = Field(default=None, index=True)
    subnet4: str | None = Field(default=None, index=True)
    mask_length4: int | None = Field(default=None)
    subnet_mask: str | None = Field(default=None)
    ipv4_address_first: str | None = Field(default=None)
    ipv4_address_last: str | None = Field(default=None)
    subnet6: str | None = Field(default=None, index=True)
    mask_length6: int | None = Field(default=None)
    ipv6_address_first: str | None = Field(default=None)
    ipv6_address_last: str | None = Field(default=None)
    fqdn: str | None = Field(default=None, index=True)
    is_sub_domain: bool | None = Field(default=None)
    members: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    comments: str = Field(default="")
    color: str | None = Field(default=None)
    tags: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    nat_settings: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class CPServiceRecord(SQLModel, table=True):
    """Cached service object row in `arodonata_services`."""

    __tablename__ = "arodonata_services"

    id: str = Field(primary_key=True)
    service_id: str = Field(default="", index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    type: str = Field(index=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    original_domain: str | None = Field(default=None, index=True)
    port: str | None = Field(default=None, index=True)
    protocol: str | None = Field(default=None, index=True)
    icmp_type: int | None = Field(default=None)
    icmp_code: int | None = Field(default=None)
    members: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    session_timeout: int | None = Field(default=None)
    match_for_any: bool | None = Field(default=None)
    comments: str = Field(default="")
    color: str | None = Field(default=None)
    tags: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class AssetRecord(SQLModel, table=True):
    """Cached gateway, cluster, cluster member, VSX, or management server asset row in `arodonata_assets`."""

    __tablename__ = "arodonata_assets"

    id: str = Field(primary_key=True)
    asset_id: str = Field(default="", index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    type: str = Field(index=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    ipv4_address: str | None = Field(default=None, index=True)
    ipv6_address: str | None = Field(default=None, index=True)
    version: str | None = Field(default=None)
    os_name: str | None = Field(default=None)
    hardware: str | None = Field(default=None)
    sic_status: str | None = Field(default=None)
    parent_uid: str | None = Field(default=None, index=True)
    parent_name: str | None = Field(default=None)
    parent_id: str | None = Field(default=None, index=True)
    parent_asset_id: str | None = Field(default=None, index=True)
    member_uids: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    member_asset_ids: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    virtual_system_uids: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    virtual_system_asset_ids: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    interfaces: list[dict[str, Any]] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    network_security_blades: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    management_blades: dict[str, Any] | None = Field(
        default=None,
        sa_column=Column(JSON, nullable=True),
    )
    asset_role: str | None = Field(default=None, index=True)
    platform_family: str | None = Field(default=None, index=True)
    is_policy_target: bool | None = Field(default=None, index=True)
    is_execution_target: bool | None = Field(default=None, index=True)
    comments: str = Field(default="")
    color: str | None = Field(default=None)
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class RulebasePackageLayerRecord(SQLModel, table=True):
    """Cached policy package to ordered layer/NAT linkage in `arodonata_rulebase_package_layer`."""

    __tablename__ = "arodonata_rulebase_package_layer"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    package_uid: str = Field(index=True)
    package_name: str = Field(index=True)
    rulebase_type: str = Field(index=True)
    layer_uid: str = Field(index=True)
    layer_name: str = Field(index=True)
    position: int = Field(default=0)
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class RulebaseLayerRecord(SQLModel, table=True):
    """Cached rulebase layer row in `arodonata_rulebase_layer`."""

    __tablename__ = "arodonata_rulebase_layer"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    rulebase_type: str = Field(index=True)
    parent_layer_uid: str | None = Field(default=None, index=True)
    parent_rule_uid: str | None = Field(default=None, index=True)
    is_global: bool = Field(default=False)
    shared: bool = Field(default=False)
    implicit_cleanup_action: str | None = Field(default=None)
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class RulebaseSectionRecord(SQLModel, table=True):
    """Cached rulebase section header row in `arodonata_rulebase_section`."""

    __tablename__ = "arodonata_rulebase_section"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    layer_uid: str = Field(index=True)
    layer_name: str = Field(index=True)
    rulebase_type: str = Field(index=True)
    uid: str = Field(index=True)
    name: str = Field(index=True)
    position: int = Field(default=0)
    from_rule: int | None = Field(default=None)
    to_rule: int | None = Field(default=None)
    rule_uids: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class AccessRuleRecord(SQLModel, table=True):
    """Cached access-control rule row in `arodonata_rulebase_access`."""

    __tablename__ = "arodonata_rulebase_access"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    layer_uid: str = Field(index=True)
    layer_name: str = Field(index=True)
    section_uid: str | None = Field(default=None, index=True)
    section_name: str | None = Field(default=None)
    uid: str = Field(index=True)
    name: str = Field(default="", index=True)
    rule_type: str = Field(default="access-rule")
    position: int = Field(default=0)
    rule_number: str | None = Field(default=None)
    enabled: bool = Field(default=True)
    action: str | None = Field(default=None)
    inline_layer_uid: str | None = Field(default=None)
    inline_layer_name: str | None = Field(default=None)
    placeholder_domain_layer_uid: str | None = Field(default=None)
    source: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    destination: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    service: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    source_negate: bool = Field(default=False)
    destination_negate: bool = Field(default=False)
    service_negate: bool = Field(default=False)
    track: str | None = Field(default=None)
    install_on: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    comments: str = Field(default="")
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class NatRuleRecord(SQLModel, table=True):
    """Cached NAT rule row in `arodonata_rulebase_nat`."""

    __tablename__ = "arodonata_rulebase_nat"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    package_uid: str = Field(index=True)
    package_name: str = Field(index=True)
    section_uid: str | None = Field(default=None, index=True)
    section_name: str | None = Field(default=None)
    uid: str = Field(index=True)
    name: str = Field(default="", index=True)
    rule_type: str = Field(default="nat-rule")
    position: int = Field(default=0)
    rule_number: str | None = Field(default=None)
    enabled: bool = Field(default=True)
    method: str | None = Field(default=None)
    auto_generated: bool = Field(default=False)
    original_source: str | None = Field(default=None)
    original_destination: str | None = Field(default=None)
    original_service: str | None = Field(default=None)
    translated_source: str | None = Field(default=None)
    translated_destination: str | None = Field(default=None)
    translated_service: str | None = Field(default=None)
    install_on: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    comments: str = Field(default="")
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class HttpsRuleRecord(SQLModel, table=True):
    """Cached HTTPS inspection rule row in `arodonata_rulebase_https`."""

    __tablename__ = "arodonata_rulebase_https"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    layer_uid: str = Field(index=True)
    layer_name: str = Field(index=True)
    section_uid: str | None = Field(default=None, index=True)
    section_name: str | None = Field(default=None)
    uid: str = Field(index=True)
    name: str = Field(default="", index=True)
    rule_type: str = Field(default="https-rule")
    position: int = Field(default=0)
    rule_number: str | None = Field(default=None)
    enabled: bool = Field(default=True)
    action: str | None = Field(default=None)
    inline_layer_uid: str | None = Field(default=None)
    source: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    destination: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    service: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    site_category: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    certificate: str | None = Field(default=None)
    track: str | None = Field(default=None)
    install_on: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    comments: str = Field(default="")
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class ThreatRuleRecord(SQLModel, table=True):
    """Cached Threat Prevention rule row in `arodonata_rulebase_threat`."""

    __tablename__ = "arodonata_rulebase_threat"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    layer_uid: str = Field(index=True)
    layer_name: str = Field(index=True)
    section_uid: str | None = Field(default=None, index=True)
    section_name: str | None = Field(default=None)
    uid: str = Field(index=True)
    name: str = Field(default="", index=True)
    rule_type: str = Field(default="threat-rule")
    position: int = Field(default=0)
    rule_number: str | None = Field(default=None)
    enabled: bool = Field(default=True)
    action: str | None = Field(default=None)
    protected_scope: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    source: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    destination: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    service: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    track: str | None = Field(default=None)
    install_on: list[str] = Field(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    comments: str = Field(default="")
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class GatewayTopologyRecord(SQLModel, table=True):
    """Cached pre-expanded IPv4/IPv6 topology interval behind a gateway interface in `arodonata_gateway_topology`."""

    __tablename__ = "arodonata_gateway_topology"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    gateway_id: str = Field(default="", index=True)
    gateway_asset_id: str = Field(default="", index=True)
    gateway_uid: str = Field(index=True)
    gateway_name: str = Field(index=True)
    gateway_type: str = Field(default="simple-gateway")
    interface_name: str = Field(index=True)
    ip_version: int = Field(default=4, index=True)
    interface_ipv4: str | None = Field(default=None)
    interface_mask_length: int | None = Field(default=None)
    interface_ipv6: str | None = Field(default=None)
    interface_ipv6_mask_length: int | None = Field(default=None)
    topology_zone: str = Field(default="internal", index=True)
    leads_to_dmz: bool = Field(default=False)
    anti_spoofing_mode: str = Field(default="unknown")
    source_type: str = Field(default="interface_connected", index=True)
    source_ref: str = Field(default="")
    cidr_or_range: str = Field(default="")
    ip_first_hex: str = Field(default="", index=True)
    ip_last_hex: str = Field(default="", index=True)
    ip_first_int: int | None = Field(
        default=None,
        sa_column=Column(BigInteger, nullable=True, index=True),
    )
    ip_last_int: int | None = Field(
        default=None,
        sa_column=Column(BigInteger, nullable=True, index=True),
    )
    prefix_len: int = Field(default=32)
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class TopologyAnnotationRecord(SQLModel, table=True):
    """Persistent administrator override, standby route marker, or IPAM metadata in `arodonata_topology_annotations`."""

    __tablename__ = "arodonata_topology_annotations"

    id: str = Field(primary_key=True)
    mgmt_name: str = Field(index=True)
    domain_name: str = Field(index=True)
    gateway_uid: str = Field(index=True)
    gateway_name: str = Field(default="", index=True)
    interface_name: str = Field(default="*", index=True)
    cidr_or_range: str = Field(default="*", index=True)
    trust_static_topology: bool | None = Field(default=None)
    disposition: str | None = Field(default=None, index=True)
    topology_zone: str | None = Field(default=None)
    zone: str = Field(default="")
    site: str = Field(default="")
    comment: str = Field(default="")
    custom_metadata: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON, nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


class TopologyNetworkExclusionRecord(SQLModel, table=True):
    """Persistent global or per-gateway IPv4/IPv6 network exclusion in `arodonata_topology_network_exclusions`."""

    __tablename__ = "arodonata_topology_network_exclusions"

    id: str = Field(primary_key=True)
    scope: str = Field(default="global", index=True)
    mgmt_name: str = Field(default="*", index=True)
    domain_name: str = Field(default="*", index=True)
    gateway_uid: str = Field(default="*", index=True)
    gateway_name: str = Field(default="", index=True)
    ip_version: int = Field(default=4, index=True)
    cidr_or_range: str = Field(index=True)
    ip_first_hex: str = Field(default="", index=True)
    ip_last_hex: str = Field(default="", index=True)
    ip_first_int: int | None = Field(default=None, sa_column=Column(BigInteger, nullable=True, index=True))
    ip_last_int: int | None = Field(default=None, sa_column=Column(BigInteger, nullable=True, index=True))
    enabled: bool = Field(default=True, index=True)
    comment: str = Field(default="")
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=False), nullable=False),
    )


ARODONATA_TABLE_NAMES: frozenset[str] = frozenset(
    {
        SchemaVersionRecord.__tablename__,
        DistributedLockRecord.__tablename__,
        DomainRecord.__tablename__,
        SIDCacheRecord.__tablename__,
        DomainSyncStateRecord.__tablename__,
        CPObjectRecord.__tablename__,
        CPServiceRecord.__tablename__,
        AssetRecord.__tablename__,
        RulebasePackageLayerRecord.__tablename__,
        RulebaseLayerRecord.__tablename__,
        RulebaseSectionRecord.__tablename__,
        AccessRuleRecord.__tablename__,
        NatRuleRecord.__tablename__,
        HttpsRuleRecord.__tablename__,
        ThreatRuleRecord.__tablename__,
        GatewayTopologyRecord.__tablename__,
        TopologyAnnotationRecord.__tablename__,
        TopologyNetworkExclusionRecord.__tablename__,
    }
)
```

---

## Part 3: Consolidated MCP Server & Tools (`docs/mcp/index.md`)

# Model Context Protocol (MCP) Server & Consolidated Tool Surface

Arodonata v2 includes a production-hardened **Streamable-HTTP Model Context Protocol (MCP) server** (`arodonata[mcp]`) that can run either as a standalone CLI (`arodonata-mcp`) or embedded as an ASGI sub-application (`create_mcp_server`, `create_asgi_app`) inside a FastAPI or Starlette host.

---

## 1. Consolidated Tool Surface Optimization (v2 Architecture)

In Arodonata v2, the MCP tool surface was redesigned and consolidated into **15 cache-aligned core tools** (plus **5 opt-in tamper-proof CPCRUD tools** when `ARODONATA_MCP_CPCRUD=true`, **20 tools total**).

### Why We Consolidated the MCP Tools

Early MCP servers often expose dozens of 1-to-1 wrappers over raw Check Point API endpoints (`show-hosts`, `show-networks`, `show-access-layers`, `show-packages`, etc.). That causes three major problems for LLM agents:

1. **Tool Selection Ambiguity & Context Bloat**: Too many overlapping tool schemas consume thousands of prompt tokens and cause models to pick the wrong endpoint.
2. **Unbounded Output Overflow**: Raw Check Point API calls or unanchored substring searches on large enterprise domains return thousands of objects and blow up the LLM context window.
3. **N+1 API Round-Trips**: Answering questions like *"How many hosts and networks exist per domain?"* or *"What packages and layers exist in Domain4?"* previously required dozens of sequential tool calls.

Arodonata v2 solves all three problems with **progressive disclosure**, **multi-table unified lookup**, **SQL-free cached aggregation**, and **hybrid cache/live execution**:

| Tool Category | Tool Name | Optimization & Key Capabilities |
| --- | --- | --- |
| **Collection Listing** | `list_domains` | Lists discovered domains (`arodonata_domains`) with `active_ip`, `active_mds_ip`, `standby_ips`, `is_global`, `source`, and `cache_age_seconds` |
| **Collection Listing** | `list_objects` | Lists cached network objects (`host`, `network`, `address-range`, `group`, `dns-domain`) with `id`, `object_id`, pagination (`from`, `to`, `total`), and type normalization |
| **Collection Listing** | `list_services` | Lists cached services (`arodonata_services` with `id` and `service_id`), accepting both short (`"tcp"`, `"udp"`, `"icmp"`, `"group"`) and canonical (`"service-tcp"`, etc.) `types` filters |
| **Collection Listing** | `list_assets` | Lists cached gateways, clusters, cluster members, VSX gateways/virtual systems, and management servers (`arodonata_assets` with `id`, `asset_id`, `parent_id`, `parent_asset_id`, `member_asset_ids`, `virtual_system_asset_ids`), with optional `parent` UID/name/`asset_id` filtering |
| **Multi-Table Entity Lookup** | `show_object` | Searches across **`arodonata_objects`**, **`arodonata_services`**, **`arodonata_assets`** (including gateway `interfaces`, `network_security_blades`, `member_uids`, `member_asset_ids`, `virtual_system_asset_ids`), and **`arodonata_rulebase_layer` / `package_layer`** by UID, exact name, or composite ID (`object_id`/`service_id`/`asset_id`) using **3-tier matching** (`exact`, strict `wildcard` via `fnmatchcase`, and paginated `substring_candidates` fallback) |
| **Structured Analytics** | `query_objects` | Executes cross-domain filtering (`name_pattern`, `ip_subnet`, `port`, `protocol`, `tags`, `scope_origin="all"\|"local"\|"global"`, `object_id`, `service_id`, `asset_id`, `parent_id`, `parent_asset_id`), `group_by`, and aggregation (`aggregate="list"\|"count"\|"describe"`) over cached SQL tables in a single tool call |
| **Cache Management** | `cache_control` | Unified cache inspection (`action="status"`, returning per-domain/per-type freshness from `arodonata_domain_sync_state`) and scoped refresh (`action="refresh"`, `scope="domains"\|"objects"\|"services"\|"assets"\|"rulebase"`) |
| **Search & Membership** | `search_objects` | Multi-term IP/CIDR/range/wildcard/UID/composite-ID/name search with `exact_match: bool = False` and recursive parent group resolution (`max_depth`, including `object_id` and `parent_object_ids`) |
| **Search & Membership** | `get_group_members` | Expands direct or recursive members of a network `group`, `service-group`, gateway cluster (`member_uids` / `member_asset_ids`), or VSX container (`virtual_system_uids` / `virtual_system_asset_ids`, including cross-domain Virtual Systems) by UID, name, or composite ID |
| **Policy & Rulebase** | `show_rulebase` | **Catalog + Rulebase Hybrid**: when `package` and `layer` are omitted (or unmatched), returns the domain's cached packages and layers catalog! When specified, evaluates `filter` locally against cached rules/objects/services (`markdown`, `model_friendly`, `raw`, `cpcrud`) or switches to live API when `show_hits` / `cache_mode="live"` is used |
| **Policy & Rulebase** | `locate_rules` | Resolves rule UIDs or layer UIDs into exact SmartConsole hierarchical rule numbers (`1`, `2.1`) and package/layer paths across a domain |
| **Gateway Topology** | `locate_gateways` | Matches IP/CIDR targets against cached gateway topology intervals (`arodonata_gateway_topology`), annotations, and network exclusions |
| **Audit & Compliance** | `change_report` | Collects and renders auditable session change reports (`SessionScope` or `RangeScope`) in `markdown`, `json`, or `html` with full `sid` redaction |
| **Escape Hatch** | `api_call` | Executes direct Check Point Web API commands (`where-used`, `show-sessions`, `keepalive`). Enforces a strict read-only command allowlist when `ARODONATA_MCP_ALLOW_WRITE_API=false`, and isolates allowed write calls in a dedicated session |
| **API Reference** | `api_reference` | Inspects built-in Check Point Management Web API command schemas, required/optional parameters, and examples offline |
| **Opt-in CPCRUD** | `cpcrud_validate` | Offline JSON Schema validation of declarative CPCRUD templates (`ARODONATA_MCP_CPCRUD=true`) |
| **Opt-in CPCRUD** | `cpcrud_plan` | Generates a deterministic CPCRUD `Plan` signed with an in-memory **HMAC-SHA256** key (`plan_signature` + `plan_id`) |
| **Opt-in CPCRUD** | `cpcrud_apply` | Verifies the `plan_id` or HMAC `plan_signature` (rejecting model-forged or modified plans), executes inside an isolated `WriteSession`, and supports staging (`no_publish=True, keep_session=True`) |
| **Opt-in CPCRUD** | `cpcrud_inverse` | Generates a compensating rollback template from a verified `Plan` and `ApplyReport` |
| **Opt-in CPCRUD** | `cpcrud_staged_session` | Adopts a staged session (`session_uid`) via `take-over-session` and either publishes (`action="publish"`, invalidating domain cache) or discards (`action="discard"`) cleanly |

---

## 2. Deep-Dive into Key Tool Behaviors

### 2.1 Three-Tier Matching in `show_object`

When an LLM calls `show_object(uid_or_name=..., mgmt_name=..., domain=..., obj_type=None, limit=20, offset=0)`:

1. **Tier 1 — Exact Match (`match_type="exact"`)**:
   - If `uid_or_name` contains no `*` or `?` wildcards and matches an exact UID or case-insensitive name in `arodonata_objects`, `arodonata_services`, `arodonata_assets`, or `arodonata_rulebase_layer` / `arodonata_rulebase_package_layer`, `show_object` returns that single entity with full details (including gateway `interfaces`, `network_security_blades`, `member_uids`, and `virtual_system_uids`).
2. **Tier 2 — Strict Explicit Wildcard (`match_type="wildcard"`)**:
   - If `uid_or_name` contains `*` or `?` (e.g. `"web-*-prod"` or `"*.example.com"`), it evaluates anchored `fnmatchcase` strictly against the pattern without adding implicit leading/trailing wildcards. If `total == 1`, it returns the full object; if `total > 1`, it returns a paginated candidate slice (`limit` default `20`, max `500`).
3. **Tier 3 — Paginated Substring Candidate Fallback (`match_type="substring_candidates"`)**:
   - If `uid_or_name` has no wildcard and no exact match exists in cache, instead of failing with a bare `"not found"` error or dumping thousands of objects, `show_object` searches for case-insensitive substring matches across cached names and returns up to `limit` (`20`) compact candidate summaries (`uid`, `name`, `type`, `domain_name`, `summary`) with `from`, `to`, and `total` so the LLM can pick the exact object on the next turn.

### 2.2 Progressive Disclosure via `query_objects` & `show_rulebase`

- **Schema & Inventory Discovery (`query_objects(aggregate="describe")`)**:
  - Calling `query_objects(mgmt_name="mdsm-prod", aggregate="describe")` returns all available domains, per-type object/service/asset counts, and the exact list of filterable and groupable fields (`domain_name`, `type`, `original_domain`, `color`, `protocol`, `port`, etc.).
- **Cross-Domain Counting (`query_objects(aggregate="count", group_by=["domain_name", "type"])`)**:
  - Counts objects and services across all domains in a single SQL query, supporting `scope_origin="local"` (domain-owned only) vs `"global"` (`original_domain == "Global"`).
- **Guided Rulebase Discovery (`show_rulebase`)**:
  - Calling `show_rulebase(mgmt_name="mdsm-prod", domain="Domain4")` **without** `package` or `layer` (or with a misspelled layer name) automatically returns `"mode": "catalog"` containing all cached `packages` (`arodonata_rulebase_package_layer`) and `layers` (`arodonata_rulebase_layer`, including inline layers and `implicit_cleanup_action`).

### 2.3 Pre-Login Domain Validation & Actionable `ToolFailure`

Every domain-scoped MCP tool validates `domain` against the cached `arodonata_domains` table (triggering a single domain-list refresh on cache miss) **before** attempting any Check Point login. If an invalid domain name is passed, the tool returns an actionable error listing the valid domain names on that server instead of triggering unnecessary failed logins.

---

## 3. Running & Embedding the MCP Server

### 3.1 Standalone CLI (`arodonata-mcp`)

```bash
# Start with static bearer token authentication (default)
export ARODONATA_MCP_AUTH_MODE=static
export ARODONATA_MCP_TOKEN_VARS=TEAM_ALPHA_MCP_TOKEN
export TEAM_ALPHA_MCP_TOKEN="a-very-long-random-secret-token-at-least-32-chars"

uv run arodonata-mcp --host 127.0.0.1 --port 8000 --path /mcp
```

### 3.2 Embedding in FastAPI / Starlette (`create_mcp_server` & `create_asgi_app`)

See [`examples/12_mcp_embedded.py`](../examples/12-mcp-embedded.md) for a complete runnable example mounting Arodonata's MCP server inside a FastAPI application with custom host-level tools:

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI
from arodonata import ArodonataClient, ArodonataMCPSettings, create_asgi_app, create_mcp_server

client = ArodonataClient()
mcp_settings = ArodonataMCPSettings(auth_mode="host", path="/mcp")
mcp_server = create_mcp_server(client, mcp_settings=mcp_settings)
mcp_asgi = create_asgi_app(client, mcp_settings=mcp_settings, server=mcp_server)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with client, mcp_asgi.lifespan(app):
        yield


app = FastAPI(lifespan=lifespan)
app.mount("/mcp", mcp_asgi)
```

---

## 4. MCP Configuration & Security Reference (`ArodonataMCPSettings`)

| Env Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `ARODONATA_MCP_HOST` | `str` | `"127.0.0.1"` | Bind address for standalone `arodonata-mcp` |
| `ARODONATA_MCP_PORT` | `int` | `8000` | Bind TCP port (`1..65535`) |
| `ARODONATA_MCP_PATH` | `str` | `"/mcp"` | Streamable-HTTP mount path |
| `ARODONATA_MCP_AUTH_MODE` | `"static" \| "host" \| "jwt" \| "none"` | `"static"` | Authentication mode (`"host"` and `"jwt"` are for embedded ASGI mode only; standalone CLI exits with code `2` if used) |
| `ARODONATA_MCP_TOKEN_VARS` | `list[str]` (CSV) | `[]` | Env var names holding bearer tokens (`>= 32` chars); each var name becomes `client_id` in `UserContext` |
| `ARODONATA_MCP_TOKENS` | `list[str]` (CSV) | `[]` | Direct `"client_id=secret"`, `"client_id:secret"`, or bare base64 token secrets (`>= 32` chars; safe with trailing `=` base64 padding) |
| `ARODONATA_MCP_ENABLE_DNS_REBINDING_PROTECTION` | `bool` | `True` | Enforces `Host` (`HTTP 421`) and `Origin` (`HTTP 403`) header allowlists |
| `ARODONATA_MCP_ALLOWED_HOSTS` | `list[str]` (CSV) | `127.0.0.1:*,localhost:*,[::1]:*` | Permitted `Host` headers (validates numeric ports on wildcard `:port` patterns) |
| `ARODONATA_MCP_ALLOWED_ORIGINS` | `list[str]` (CSV) | `http(s)://localhost:*`, `127.0.0.1:*` | Permitted browser `Origin` headers |
| `ARODONATA_MCP_ALLOW_WRITE_API` | `bool` | `False` | When `False`, `api_call` permits only the explicit read-only allowlist (`show-*`, `where-used`, `keepalive`); when `True`, mutating calls run in an isolated dedicated session |
| `ARODONATA_MCP_CPCRUD` | `bool` | `False` | Registers the 5 tamper-proof HMAC-signed CPCRUD tools (`cpcrud_validate`, `cpcrud_plan`, `cpcrud_apply`, `cpcrud_inverse`, `cpcrud_staged_session`) |
| `ARODONATA_MCP_ALLOW_INSECURE_UNAUTHENTICATED` | `bool` | `False` | Explicit opt-in required to pair `ARODONATA_MCP_AUTH_MODE=none` with non-loopback `host`, disabled DNS rebinding protection, wildcard or non-loopback allowlist entries, `allow_write_api=true`, or `cpcrud=true` (emits a `SECURITY WARNING`) |
| `ARODONATA_MCP_TOOL_RATE_LIMIT_PER_MINUTE` | `int` | `120` | Sliding-window per-caller (`client_id[:user_id]`) tool invocation limit per minute across all MCP tools (`0` disables enforcement) |
| `ARODONATA_MCP_LIVE_TOOL_RATE_LIMIT_PER_MINUTE` | `int` | `30` | Stricter per-caller sliding-window limit per minute for live/mutating tools, cold/stale `smart` syncs, domain-miss refreshes, and `show_object` live fallbacks (`0` disables enforcement) |
| `ARODONATA_MCP_JSON_RESPONSE` | `bool` | `False` | Return JSON responses instead of SSE streams on Streamable-HTTP POST |
| `ARODONATA_MCP_STATELESS_HTTP` | `bool` | `False` (`True` when `auth_mode="host"`) | Enable stateless Streamable-HTTP mode per request; `create_asgi_app(auth_mode="host")` defaults this to `True` and refuses explicit `False` unless `allow_stateful_host_auth=True` |
| `ARODONATA_MCP_ALLOW_STATEFUL_HOST_AUTH` | `bool` | `False` | Explicit opt-in required to run `auth_mode="host"` with `stateless_http=False` in single-tenant deployments |
| `ARODONATA_MCP_SERVER_NAME` | `str` | `"arodonata-mcp"` | Server identifier reported in MCP initialization |

### 4.1 Security, Multi-Tenant Isolation, Single-Process Scope & Quota Semantics

- **Service-Account Server-Wide Visibility Trust Boundary**: The MCP server authenticates callers at the HTTP/ASGI boundary (`client_id[:user_id]`), while backend Check Point queries execute using the `ArodonataClient` service account's configured `mgmt_names` and domain permissions. Do not expose a single shared MCP endpoint to mutually untrusted tenants expecting per-domain Check Point RBAC partitioning; run separate service-account-scoped MCP instances or enforce domain filtering in an enclosing host gateway.
- **Embedded `auth_mode="host"` Default `stateless_http=True`**: When embedding via `create_asgi_app(..., auth_mode="host")`, the enclosing host ASGI middleware MUST bind `UserContext` on every incoming HTTP request. `create_asgi_app()` defaults `stateless_http=True` in `auth_mode="host"` so every request attributes quotas and CPCRUD ownership to its own `UserContext` principal rather than pinning the initialize-time principal. Passing explicit `stateless_http=False` in `auth_mode="host"` raises `ConfigurationError` unless `allow_stateful_host_auth=True` (`ARODONATA_MCP_ALLOW_STATEFUL_HOST_AUTH=true`) is explicitly enabled for single-tenant use.
- **Single-Process Deployment Contract (In-Memory State)**: `MCPToolQuotaManager` sliding-window counters, CPCRUD `plan_hmac_key` / `plan_store`, `last_report`, and staged session registries (`staged_session_store`) are **process-local in-memory state**. Deploy one worker process per MCP endpoint (e.g., `uvicorn --workers 1`), or re-plan after restarts/worker failovers — plans signed in another worker process or prior process lifetime are rejected as process-local HMAC mismatches.
- **Per-Caller CPCRUD Isolation**: `cpcrud_plan`, `cpcrud_apply`, `cpcrud_inverse`, and `cpcrud_staged_session` scope HMAC signatures, `plan_store`, `last_report`, and `staged_session_store` strictly by resolved caller identity (`client_id[:user_id]`). If `staged_session_store` exceeds `MAX_STORED_PLANS`, same-caller sessions are evicted before other callers' entries, cleanly discarded, and logged out with a SID-redacted `WARNING`.
- **Smart-Sync Live Quotas**: Cached reads served from fresh warm cache (`cache_mode="cache"` or `cache_mode="smart"` within `cache_ttl`) consume only `tool_rate_limit_per_minute`, while cold/stale `smart` syncs, domain-list cache misses, multi-scope/composite-ID syncs, proportional domain/scope fan-out (`cache_control`, `change_report`), and `show_object` live fallbacks charge `live_tool_rate_limit_per_minute`. In `show_rulebase` catalog discovery mode (when `package` and `layer` are omitted), live-only flags emit an explicit `hint_message` and unused live quota is rolled back when served purely from warm cache.


---

## Part 4: Canonical OpenSpec System Specifications (`openspec/specs/`)


---

### OpenSpec Capability: `ai-builder` (`openspec/specs/ai-builder/spec.md`)

# ai-builder Specification

## Purpose

Defines packaging isolation, consolidated Check Point quirk knowledge bundles, compact SDK quick-reference generation, and multi-agent skill/playbook contracts for authoring lightweight Check Point automation scripts on top of Arodonata and `arlogi`.

## Requirements

### Requirement: Python Distribution Packaging Isolation

**ID**: REQ-AIBUILD-001\
**Intent**: Keep `uv add arodonata` and `pip install arodonata` lightweight and free of large NotebookLM bundles or plugin manifests while shipping the compact `arodonata-aibuilder` skill assets inside the wheel.\
**Non-goals**: Publishing `plugins/arodonata-aibuilder` as an importable Python runtime module inside `arodonata`.

Both wheel and source distribution (`sdist`) builds of the `arodonata` package MUST exclude `docs-notebooklm/`, plugin root manifests (`plugin.json`, `.claude-plugin/`, `README.md`), `openspec/`, and `examples/`, while packaging the compact `arodonata-aibuilder` skill assets as `arodonata/_aibuilder_skill/` inside the wheel (and preserving `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/` in `sdist` for wheel builds from source).

#### Scenario: SCN-AIBUILD-001-1 — Wheel and sdist exclude plugin manifests and NotebookLM bundles while bundling skill assets

- **GIVEN** the repository contains `docs-notebooklm/` bundles and `plugins/arodonata-aibuilder/` assets
- **WHEN** wheel and source distribution package targets are inspected from `pyproject.toml`
- **THEN** wheel packages SHALL target `src/arodonata` with `force-include` bundling `plugins/arodonata-aibuilder/skills/arodonata-aibuilder` as `arodonata/_aibuilder_skill`
- **AND** sdist `exclude` SHALL keep `docs-notebooklm/`, `docs/_html/`, `openspec/`, and `examples/` excluded while `sdist.force-include` includes only the skill directory

#### Scenario: SCN-AIBUILD-001-2 — Built wheel and sdist artifacts ship skill assets cleanly without plugin manifests or docs-notebooklm

- **GIVEN** `plugins/arodonata-aibuilder/` and `docs-notebooklm/` contain tracked files in the repository
- **WHEN** Hatchling wheel and sdist build file sets are constructed from `pyproject.toml`
- **THEN** the wheel artifact SHALL contain `arodonata/_aibuilder_skill/SKILL.md` alongside Python package files and exclude `docs-notebooklm/`, `plugin.json`, and `.claude-plugin/`
- **AND** the sdist artifact SHALL exclude `docs-notebooklm/` and `plugins/arodonata-aibuilder/plugin.json` while including `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/SKILL.md`

### Requirement: Check Point API and Operational Quirks Knowledge Bundle

**ID**: REQ-AIBUILD-002\
**Intent**: Ensure LLM context bundles and documentation sites carry authoritative Check Point API and operational automation pitfalls in one synchronized build.\
**Non-goals**: Modifying runtime `ArodonataClient` transport or asset classification logic.

The documentation bundle build MUST include Check Point Management API quirks, Check Point operational automation quirks (gateway/cluster/VSX boundaries, Gaia `python3` vs. Gaia Embedded `sh` execution, `cpinfo`/`cplp`/CPUSE collection, CDT workflows, MDSM Global/Local rules, and CLI SQLite + `arlogi` usage), and all tracked runnable examples without embedding live secrets or session identifiers.

#### Scenario: SCN-AIBUILD-002-1 — Generated guide bundle includes API and operational quirks

- **GIVEN** `docs/troubleshooting/checkpoint-api-quirks.md` and `docs/troubleshooting/checkpoint-ops-quirks.md` exist in the documentation tree
- **WHEN** the documentation bundle build executes
- **THEN** `docs-notebooklm/01-guide-and-concepts.md` and the portable HTML staging directory SHALL include both quirk documents with resolved snippets
- **AND** MkDocs navigation SHALL expose both troubleshooting guides without broken links

#### Scenario: SCN-AIBUILD-002-2 — Generated examples bundle includes all tracked runnable examples

- **GIVEN** tracked example guides exist in `docs/examples/` (including `01` through `13`)
- **WHEN** the documentation bundle build executes
- **THEN** `docs-notebooklm/03-examples-and-recipes.md` SHALL embed every tracked example guide in deterministic order

### Requirement: Deterministic Agent SDK Quick-Reference Generation

**ID**: REQ-AIBUILD-003\
**Intent**: Provide AI coding agents with a compact, up-to-date signature cheat sheet extracted from the actual `arodonata` codebase so generated scripts never hallucinate SDK methods or model fields.\
**Non-goals**: Replacing the full multi-thousand-line `docs-notebooklm/02-api-reference.md` reference.

The documentation bundle build MUST generate a deterministic, compact Markdown SDK quick-reference summarizing current `arodonata.__version__`, public `ArodonataClient` and `ScriptRepositoryService` signatures, key fields of `Asset`, `CPObject`, and `CPService`, `CPCRUDService` and `ApiReferenceEngine` entry points, `arodonata.testing` replay helpers, and idiomatic `arlogi` CLI logging setup.

#### Scenario: SCN-AIBUILD-003-1 — SDK quick-reference matches public package exports and signatures

- **GIVEN** the current `arodonata` source tree in `src/arodonata`
- **WHEN** the documentation bundle build generates the compact SDK quick-reference
- **THEN** the output Markdown SHALL match `arodonata.__version__` and include verified signatures and model fields for `ArodonataClient`, `Asset`, `CPObject`, `CPService`, `ScriptRepositoryService`, `CPCRUDService`, and `ApiReferenceEngine`
- **AND** re-running the generator without source edits SHALL produce byte-identical output

#### Scenario: SCN-AIBUILD-003-2 — Valid default-factory rendering and complete arodonata.testing method coverage

- **GIVEN** Pydantic fields using `lambda` `default_factory` expressions (including `ArodonataSettings.tls_known_hosts_path`) and public methods on `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **WHEN** the documentation bundle build generates `docs-notebooklm/05-sdk-quickref.md`
- **THEN** lambda-backed defaults SHALL render valid Python expressions without invalid `lambda: ...()` syntax
- **AND** `FileReplayApiMock` and `CheckPointReplayHttpServer` sections SHALL include all public methods and properties without `[:8]` truncation

### Requirement: Multi-Agent Plugin Manifest and Skill Entry Contract

**ID**: REQ-AIBUILD-004\
**Intent**: Ship a portable, version-synchronized multi-agent plugin bundle usable in Antigravity, Claude Code, Codex CLI, Cursor, and Gemini CLI.\
**Non-goals**: Bundling pre-configured live Check Point MCP server credentials or environment-specific TLS trust stores inside the plugin.

The repository MUST provide a self-contained plugin at `plugins/arodonata-aibuilder/` containing an Antigravity `plugin.json` using strictly supported top-level fields, a Claude Code `.claude-plugin/plugin.json` manifest synchronized with `arodonata.__version__`, an English multi-agent `README.md`, and a portable `skills/arodonata-aibuilder/SKILL.md` entry point without bundling unconfigured MCP server definitions.

#### Scenario: SCN-AIBUILD-004-1 — Antigravity and Claude Code manifests match schema and package version

- **GIVEN** `plugins/arodonata-aibuilder/plugin.json` and `plugins/arodonata-aibuilder/.claude-plugin/plugin.json` exist in the repository
- **WHEN** both JSON manifests are parsed and compared against `arodonata.__version__` and `pyproject.toml` commitizen configuration
- **THEN** `plugin.json` SHALL contain only allowed Antigravity top-level fields (`name`, `displayName`, `description`, `version`, `author`, `homepage`, `repository`, `suggestedPrompts`) with `name == "arodonata-aibuilder"` and up to three non-empty `suggestedPrompts`
- **AND** both manifests SHALL match `arodonata.__version__`, appear in `[tool.commitizen].version_files`, and omit any bundled `mcp_config.json`

#### Scenario: SCN-AIBUILD-004-2 — Universal skill entry point exposes valid frontmatter and progressive-disclosure links

- **GIVEN** `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/SKILL.md` and `plugins/arodonata-aibuilder/README.md` exist
- **WHEN** YAML frontmatter and relative Markdown references inside `SKILL.md` are inspected
- **THEN** `SKILL.md` SHALL declare `name: arodonata-aibuilder` and a non-empty `description` covering Check Point automation with Arodonata
- **AND** every referenced `references/*.md` and `templates/*` path SHALL resolve to an existing file inside the skill directory

### Requirement: Deterministic Skill Reference Synchronization

**ID**: REQ-AIBUILD-005\
**Intent**: Keep skill-bundled SDK signatures and Check Point quirk references synchronized with `src/arodonata` and `docs/troubleshooting/` without manual copy-paste drift.\
**Non-goals**: Overwriting hand-authored CLI architecture or replay-testing skill guides during doc rebuilds.

The documentation bundle build MUST deterministically synchronize `sdk-quickref.md`, `checkpoint-api-quirks.md`, and `checkpoint-ops-quirks.md` into `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/` with all snippets resolved and byte-identical to canonical documentation sources, while preserving hand-authored CLI and replay-testing references free of live secrets or session identifiers.

#### Scenario: SCN-AIBUILD-005-1 — Synced skill references match canonical quickref and quirk sources byte-for-byte

- **GIVEN** canonical documentation in `docs/troubleshooting/` and the current `src/arodonata` source tree
- **WHEN** `sync_plugin_references()` runs during the documentation bundle build
- **THEN** `references/sdk-quickref.md` SHALL be byte-identical to `docs-notebooklm/05-sdk-quickref.md`
- **AND** `references/checkpoint-api-quirks.md` and `references/checkpoint-ops-quirks.md` SHALL match their snippet-resolved canonical sources with zero `[MISSING SNIPPET:` markers

#### Scenario: SCN-AIBUILD-005-2 — Hand-authored references are preserved and satisfy security hygiene

- **GIVEN** hand-authored `references/cli-architecture-and-arlogi.md` and `references/replay-testing-guide.md` exist alongside synced references
- **WHEN** `sync_plugin_references()` executes and all Markdown files under `plugins/arodonata-aibuilder/` are inspected
- **THEN** hand-authored reference files SHALL remain intact without being overwritten or deleted
- **AND** no file under `plugins/arodonata-aibuilder/` SHALL contain live secrets, `X-chkp-sid:` headers, or private key blocks

### Requirement: Runnable Script and Offline Replay Starter Templates

**ID**: REQ-AIBUILD-006\
**Intent**: Give AI coding agents ready-to-adapt, verified Python 3.13 / `uv` CLI script and offline `FileReplayApiMock` test starters that compile and pass immediately.\
**Non-goals**: Shipping customer-specific playbooks or live SmartCenter integration harnesses inside the starter templates.

The `arodonata-aibuilder` skill MUST include verified starter templates under `templates/` providing a single-file PEP 723 `uv` script (`cli_script_pep723.py`), a multi-file `uv` project manifest (`cli_project_pyproject.toml`), and an offline replay test (`test_script_replay.py`) demonstrating `ArodonataClient`, native `Asset` classification, `arlogi`, and `FileReplayApiMock`.

#### Scenario: SCN-AIBUILD-006-1 — Starter Python and TOML templates parse cleanly and follow SDK conventions

- **GIVEN** `cli_script_pep723.py`, `cli_project_pyproject.toml`, and `test_script_replay.py` exist under `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/templates/`
- **WHEN** the Python templates are parsed with `ast.parse` and the TOML template is parsed with `tomllib.loads`
- **THEN** all templates SHALL parse without syntax errors and reference `arodonata` and `arlogi`
- **AND** `cli_script_pep723.py` SHALL include a PEP 723 `# /// script` block, `arlogi.setup_logging(..., json_file_only=False)`, `--dry-run`, and native `Asset` classification filtering

#### Scenario: SCN-AIBUILD-006-2 — Starter replay template executes offline against FileReplayApiMock

- **GIVEN** `templates/test_script_replay.py` is loaded in an offline test environment with no network access
- **WHEN** its replay test coroutine executes against `FileReplayApiMock` and `ArodonataClient`
- **THEN** the test SHALL pass cleanly, verifying mocked Check Point asset/object retrieval and native `Asset` role/platform classification without live credentials

### Requirement: Plugin Replay Documentation Accuracy and Governance Port-Summary Alignment

**ID**: REQ-AIBUILD-007\
**Intent**: Keep AI-builder plugin testing documentation and repository governance docs aligned with actual `FileReplayApiMock`, `ArodonataSettings`, and hexagonal port boundaries.\
**Non-goals**: Adding new starter templates or changing plugin manifest fields (`REQ-AIBUILD-004`).

`plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/replay-testing-guide.md` MUST document only valid `FileReplayApiMock` `manage_repository_scripts` modes (`"write"`, `"read"`, `"none"`) and valid `ArodonataSettings` parameters (`mgmt_ip`, `mgmt_port`, `tls_trust`, `tls_fingerprints`, `server.snapshot_state()`). Repository governance docs (`AGENTS.md`, `openspec/config.yaml`) MUST accurately reflect `LockPort` and segregated `CachePort` sub-protocols.

#### Scenario: SCN-AIBUILD-007-1 — Plugin replay guide and governance port docs match live SDK and testing contracts

- **GIVEN** `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/replay-testing-guide.md`, `AGENTS.md`, and `openspec/config.yaml`
- **WHEN** documented `FileReplayApiMock` modes, `ArodonataSettings` / `CheckPointReplayHttpServer` snippets, and `core` hexagonal port summaries are checked against `src/arodonata`
- **THEN** `replay-testing-guide.md` SHALL reference only `"write"`, `"read"`, `"none"` and valid `ArodonataSettings` / `CheckPointReplayHttpServer` APIs
- **AND** `AGENTS.md` and `openspec/config.yaml` SHALL name `LockPort` and segregated `CachePort` sub-protocols alongside `ApiPort`

### Requirement: Bundled Python Skill Installer CLI

**ID**: REQ-AIBUILD-008\
**Intent**: Let Python developers install and refresh the `arodonata-aibuilder` coding skill directly from their installed `arodonata` package using pure stdlib Python without `npx`, `uv`, or a local repository clone.\
**Non-goals**: Installing global OS-wide plugins outside the requested project directory or introducing third-party CLI dependencies.

`arodonata` MUST provide a pure-stdlib `arodonata-skill` CLI (`python -m arodonata.skill_cli`) with `install` and `path` subcommands that resolve the bundled skill across wheel and editable layouts, install to both `.claude/skills/` and `.agents/skills/` in copy mode by default, and refuse overwrites unless `--force` is given.

#### Scenario: SCN-AIBUILD-008-1 — arodonata-skill install populates both skill targets cleanly and guards overwrites

- **GIVEN** an empty project directory with no cloned `arodonata_v2` repository
- **WHEN** `arodonata-skill install --project <dir>` executes with default flags, is invoked again without `--force`, and is re-run with `--force` or `--target`/`--mode` overrides
- **THEN** the default install SHALL copy `SKILL.md`, `references/`, and `templates/` into both `.claude/skills/arodonata-aibuilder` and `.agents/skills/arodonata-aibuilder`
- **AND** re-running without `--force` SHALL exit non-zero before mutating existing targets, while `--force`, `--target claude|agents`, and `--mode symlink` SHALL succeed cleanly

#### Scenario: SCN-AIBUILD-008-2 — arodonata-skill path and built wheel resolve bundled skill assets via stdlib only

- **GIVEN** either an installed wheel package layout (`arodonata/_aibuilder_skill`) or an editable repository checkout
- **WHEN** `resolve_skill_source_dir()` or `python -m arodonata.skill_cli path` runs in an isolated subprocess
- **THEN** it SHALL resolve and print a directory containing `SKILL.md` using only the Python standard library and without importing third-party CLI packages
- **AND** Hatchling wheel builds from `pyproject.toml` SHALL include `arodonata/_aibuilder_skill/SKILL.md`

### Requirement: Symlink-Safe Forced Skill Reinstallation and Mode Switching

**ID**: REQ-AIBUILD-009\
**Intent**: Allow `arodonata-skill install --force` to refresh an existing symlinked skill installation or switch cleanly between symlink and copy modes without false self-overlap errors.\
**Non-goals**: Permitting project directories that genuinely reside inside the skill source directory (`REQ-AIBUILD-008`).

The overlap guard in `arodonata-skill install` MUST resolve only the parent directory when an existing destination is already a symlink, so `--force` can safely unlink and reinstall symlinked skill targets or switch between `--mode symlink` and `--mode copy`.

#### Scenario: SCN-AIBUILD-009-1 — Forced reinstall and mode switch succeed on an existing skill symlink

- **GIVEN** a target project where `arodonata-skill install --mode symlink` previously installed `.claude/skills/arodonata-aibuilder` and `.agents/skills/arodonata-aibuilder` as symlinks to the skill source
- **WHEN** `arodonata-skill install --mode symlink --force` or `arodonata-skill install --mode copy --force` executes
- **THEN** the overlap guard SHALL NOT raise a self-overlap `ValueError`, SHALL replace the existing symlinks cleanly, and SHALL still reject non-`--force` runs with `FileExistsError`


---

### OpenSpec Capability: `api-reference` (`openspec/specs/api-reference/spec.md`)

# Check Point API Reference Engine Specification

## Purpose

Defines the bundled multi-version Check Point API schema index (`cp_api_index.json.gz`, covering Management API `v1.9` through `v2.2` and Gaia API `v2.0.1`), lazy in-memory `ApiReferenceEngine`, two-step command discovery (`search_commands` and `describe_command` with dynamic version filtering), and offline request payload validation (`validate_payload`).

## Requirements

### Requirement: Bundled Multi-Version API Schema Index and Lazy Loading

**ID**: REQ-APIREF-001\
**Intent**: Provide offline access to multi-version Check Point API schemas without startup overhead or network dependencies.\
**Non-goals**: Inferring default management server versions from client topology (handled by `ArodonataClient`, `REQ-CLIENT-014`).

`arodonata.api_reference` SHALL package the compressed multi-version Check Point API schema bundle (`cp_api_index.json.gz`, covering Management API `v1.9`, `v2`, `v2.1`, `v2.2` and Gaia API `v2.0.1`) inside the installed distribution, load and decompress it lazily in memory via zero-argument `get_api_reference()` / `ApiReferenceEngine.default()` (or custom index files via `ApiReferenceEngine.from_path(path)`), and perform zero network or database calls.

#### Scenario: SCN-APIREF-001-1 — Default bundled index loads lazily without network or database access

- **GIVEN** an offline process with no `ArodonataClient` or database configured
- **WHEN** `get_api_reference()` or `ApiReferenceEngine.default()` is called
- **THEN** it SHALL decompress the bundled `cp_api_index.json.gz` into memory once and cache the singleton instance for subsequent calls
- **AND** it SHALL expose `meta` (`versions`, `latest`, `commands_count`, `shared_objects_count`, `enums_count`)
- **AND** it SHALL perform zero network or database calls

### Requirement: Version-Aware Command Search

**ID**: REQ-APIREF-002\
**Intent**: Allow callers and agents to discover relevant Check Point API commands quickly without loading full schemas.\
**Non-goals**: Returning full per-command field definitions and nested object schemas (`REQ-APIREF-003`).

`ApiReferenceEngine.search_commands` (and top-level helper `search_api_commands`) SHALL provide ranked lightweight command summaries filtered by `version`, `category`, `crud_type`, and `api_family`.

#### Scenario: SCN-APIREF-002-1 — Step 1 search filters by API version, CRUD type, and category

- **WHEN** `search_commands("export-access-rulebase", version="v1.9")` and `search_commands("export-access-rulebase", version="v2.2")` are called
- **THEN** the `v1.9` search SHALL exclude commands introduced after `v1.9`
- **AND** the `v2.2` search SHALL return the matching command summary with `added_in`, `supported_versions`, and `short_description`

### Requirement: Version-Filtered Command Schema Inspection

**ID**: REQ-APIREF-003\
**Intent**: Expose accurate, version-scoped request schemas and examples on demand for one or more commands.\
**Non-goals**: Ranking or searching commands by keyword (`REQ-APIREF-002`) or validating user payloads (`REQ-APIREF-004`).

`ApiReferenceEngine.describe_command` (and top-level helper `describe_api_command`) SHALL accept one or more command names and return resolved schemas (`fields`, `field_alternatives`, `nested_objects`, `enums`, `example`) dynamically filtered to the target API version for `"management"` commands while preserving fields for non-management (`"gaia"`/`"cme"`) commands.

#### Scenario: SCN-APIREF-003-1 — Step 2 describe dynamically filters fields and nested objects by target version

- **WHEN** `describe_command("add-interface", version="v1.9")` and `describe_command("add-interface", version="v2.2")` are called
- **THEN** the `v1.9` schema SHALL include `v1.9`-only fields (such as `gateway-owner` and `anti-spoofing-enabled`) and omit `v2+`-only fields
- **AND** the `v2.2` schema SHALL include only fields and nested objects valid in `v2.2`

#### Scenario: SCN-APIREF-003-2 — Batch describe accepts multiple command names in a single call

- **WHEN** `describe_command(["add-host", "set-host"], version="v2.2")` is called with a list of command names
- **THEN** it SHALL return resolved command descriptions for each requested command
- **AND** it SHALL report any unknown or version-unsupported command names clearly

#### Scenario: SCN-APIREF-003-3 — Gaia and CME commands preserve fields and validate payloads under default v2.2 and v2.0.1

- **GIVEN** bundled `"gaia"` and `"cme"` commands (such as `gaia-show-interface`, `cme-azure`, `cme-management`)
- **WHEN** `describe_command()` or `validate_payload()` is called with default `version="v2.2"` or `version="v2.0.1"`
- **THEN** non-management commands SHALL retain their `fields` and nested objects without management-version stripping and validate valid payloads as `valid=True`

### Requirement: Offline Request Payload Validation Against Versioned Schema

**ID**: REQ-APIREF-004\
**Intent**: Catch invalid commands, missing required parameters, and incompatible fields offline before sending requests.\
**Non-goals**: CPCRUD declarative template schema validation (`REQ-CPCRUD-001`) or server-side semantic checks.

`ApiReferenceEngine.validate_payload(command, payload, *, version="v2.2")` (and `validate_api_payload`) SHALL validate a candidate request `payload` dictionary offline against the command's schema for `version`, reporting structured validation errors for unknown or version-unsupported commands and fields, missing `required` fields, unsatisfied or conflicting `field_alternatives`, invalid types, and enum `valid_values` mismatches.

#### Scenario: SCN-APIREF-004-1 — Payload validation catches missing required fields and version-unsupported parameters

- **WHEN** `validate_payload("add-host", {"color": "invalid-color"}, version="v2.2")` is called
- **THEN** it SHALL return `valid=False` with zero network or database calls
- **AND** the errors SHALL identify missing required fields (`name` and `ip-address` / `ipv4-address` / `ipv6-address`) and the invalid enum value for `color`

### Requirement: Fail-Closed Root Payload Type Validation

**ID**: REQ-APIREF-005\
**Intent**: Reject non-dictionary API payloads cleanly instead of coercing them into empty dicts and performing unused nested schema copies.\
**Non-goals**: Implementing recursive deep validation of nested object payloads (`REQ-APIREF-004`).

`ApiReferenceEngine.validate_payload()` MUST return `valid=False` with an `invalid_type` issue when `payload` is neither `None` nor a `dict`, and MUST skip unused recursive nested-object and enum deep-copying during payload validation.

#### Scenario: SCN-APIREF-005-1 — Non-dict payloads fail validation with invalid_type

- **GIVEN** a caller invokes `validate_payload("show-hosts", ["not-a-dict"])` or passes a string/integer payload
- **WHEN** `ApiReferenceEngine.validate_payload()` evaluates the payload
- **THEN** the result SHALL return `valid=False` with an `"invalid_type"` validation issue rather than coercing to `{}` and reporting `valid=True`


---

### OpenSpec Capability: `cache-and-sync` (`openspec/specs/cache-and-sync/spec.md`)

# Cache, Synchronization, and Search Specification

## Purpose

Defines the database-backed cache and distributed locking layer (`CachePort`, `LockPort`, `arodonata_*` tables) with schema hash auto-migration (`arodonata_schema_version`), selective object, service, asset, and topology synchronization (`ObjectService`, `ServiceCacheService`, `AssetRefreshService`, `TopologyService`, `DomainSyncCoordinator`), cross-domain VSX enrichment, and recursive object/group search (`SearchService`).

## Requirements

### Requirement: Schema Hash Auto-Migration and Multi-Backend Persistence

**ID**: REQ-CACHE-001\
**Intent**: Initialize and evolve Arodonata SQL tables safely across concurrent workers sharing a host PostgreSQL or SQLite database.\
**Non-goals**: Cache synchronization policies (`REQ-CACHE-004`, `REQ-CACHE-005`) or distributed work locks (`REQ-CACHE-003`).

The SQL persistence layer SHALL support PostgreSQL (`asyncpg`) and SQLite (`aiosqlite`), prefix all Arodonata tables with `arodonata_` (`ARODONATA_TABLE_NAMES`), serialize migration across workers (`pg_advisory_xact_lock` / `BEGIN IMMEDIATE`) with double-checked `schema_hash` and table verification, and drop legacy unprefixed v1 tables ONLY when a positive v1 column fingerprint (`mdm_dmn` or `mgmt_dmn_key`) exists.

#### Scenario: SCN-CACHE-001-1 — Unchanged schema hash skips table inspection

- **GIVEN** the cross-worker initialization lock (`pg_advisory_xact_lock` or `BEGIN IMMEDIATE`) is acquired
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
**Intent**: Prevent non-transient DB faults from causing 15-minute lock spin-waits, bound smart-fast show-changes polling, honor discovery failure cooldowns after invalidation, and honor domains filters in query_objects.\
**Non-goals**: Altering distributed lock table DDL (`REQ-CACHE-003`) or smart-fast object-type change detection rules (`REQ-CACHE-005`).

Distributed lock operations MUST re-raise non-transient database errors immediately instead of treating them as lock contention. Per-server domain invalidation MUST still honor the 5-second failure cooldown after a subsequent `show-domains` failure. `smart-fast` incremental sync MUST enforce a bounded `show-changes` page ceiling before falling back to full reload. `query_objects()` MUST apply `domains=[...]` across `aggregate="describe"` and multi-domain list/count queries.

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

`Asset` normalization and classification SHALL map `hardware="ElasticXL"` to `platform_family="elasticxl"`, classify Domain Log Servers (`logging-and-status=True`, `network-policy-management=False`, even if `secondary=True`) as `asset_role="log_server"`, mark L2-only VSX Virtual Switches as `asset_role="virtual_switch"` (`is_policy_target=False`), unwrap nested `CPVersion` dicts, and correlate standalone `vs_slot_obj` assets across domains in `VSXRelationshipManager`.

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

### Requirement: Discovery Failure Visibility, SQL-Pushed Inventory Filters, SQLite Listener Cleanup, and Lossless CPObject Mapping

**ID**: REQ-CACHE-030\
**Intent**: Prevent partial/cached domain rows from hiding `show-domains` failures, ensure `limit` applies after SQL filtering and `WriteSession` overlay merges, avoid leaking SQLAlchemy `connect` listeners on external engines, and preserve `CPObject` application-site/metadata fields on direct cache writes.\
**Non-goals**: Altering `DomainSyncCoordinator` smart TTL calculations (`REQ-CACHE-004`).

`collect_discovery_failures()` SHALL surface failed System Data discovery unless all requested domains resolved cleanly; inventory getters SHALL push filters into SQL and apply `limit` after overlay merges; `DatabaseManager.close()` SHALL detach its SQLite `connect` listener; and `_cp_object_to_row()` SHALL preserve `CPObject` fields in `raw_data`.

#### Scenario: SCN-CACHE-030-1 — collect_discovery_failures reports failed show-domains even with preserved cached domains

- **GIVEN** an MDS server whose System Data `domains` sync state is `status="failed"` while previously cached or partial page-1 domains remain in `arodonata_domains`
- **WHEN** a non-`"cache"` sync calls `collect_discovery_failures()` without an all-satisfied explicit domain subset
- **THEN** `collect_discovery_failures()` SHALL include `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` in `failed_domains` and emit `DomainSyncFailedEvent` while still allowing sync over preserved domains

#### Scenario: SCN-CACHE-030-2 — Inventory getters push filters into SQL and defer limit until after WriteSession overlay merge

- **GIVEN** cached assets/objects/services across multiple roles, platforms, and `"Global"` alongside an active `WriteSession` overlay
- **WHEN** `get_assets(roles=..., platforms=..., limit=...)` or `get_objects(include_global=False, limit=...)` / `get_services(...)` runs
- **THEN** `roles`, `platforms`, and `exclude_global` SHALL be evaluated in SQL before `LIMIT` and final `limit` truncation SHALL happen after merging active `WriteSession` overlay entries

#### Scenario: SCN-CACHE-030-3 — DatabaseManager detaches SQLite connect listener on close and CPObject round-trips losslessly

- **GIVEN** an external SQLite `AsyncEngine` shared across multiple `DatabaseManager` lifecycles, or a `CPObject` constructed directly with `primary_category`/`url_list`/`description`/`groups` without `raw_data`
- **WHEN** `DatabaseManager.close()` executes or `_cp_object_to_row()` / `_row_to_cp_object()` round-trips the object
- **THEN** `DatabaseManager.close()` SHALL remove its registered SQLite `connect` listener cleanly without disturbing sibling listeners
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
**Intent**: Guarantee identical, SQL-injection-free query results across SQLite, PostgreSQL, and active `WriteSession` overlays without modifying database table DDL.\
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
- **THEN** every `RawFilter` predicate SHALL emit parameterized `CAST(raw_data AS JSONB)` / `jsonb_extract_path` / `#>>` expressions with bind parameters and zero user-value string interpolation
- **AND** existing `arodonata_objects` and `arodonata_services` table DDL and `arodonata_schema_version` hash SHALL remain unchanged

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
**Intent**: Guarantee that host applications sharing a SQLite WAL `AsyncEngine` with `ArodonataClient(engine=...)` can safely evolve foreign `app_*` tables alongside `ARODONATA_TABLE_NAMES` without schema interference or SQLAlchemy `connect` listener leaks across client lifecycles.\
**Non-goals**: Managing or migrating host application tables outside `ARODONATA_TABLE_NAMES` (`REQ-CACHE-001`).

When operating on a caller-supplied external SQLite WAL `AsyncEngine` with foreign `app_*` tables, `DatabaseManager.initialize()` SHALL manage strictly the tables in `ARODONATA_TABLE_NAMES`, leave foreign `app_*` tables and WAL mode untouched, and detach every SQLAlchemy `connect` listener it registered upon `close()` without disposing the caller's engine.

#### Scenario: SCN-CACHE-035-1 — External SQLite WAL engine preserves foreign app_* tables and matches ARODONATA_TABLE_NAMES exactly

- **GIVEN** a caller-owned file-based SQLite WAL `AsyncEngine` containing pre-existing foreign tables (`app_tenants`, `app_jobs`) populated with rows
- **WHEN** `ArodonataClient(engine=external_engine)` initializes, executes cache writes/reads, and closes
- **THEN** the set of `arodonata_*` tables created in the database SHALL equal `ARODONATA_TABLE_NAMES` exactly
- **AND** `app_tenants` and `app_jobs` schemas, data rows, and SQLite WAL journal mode SHALL remain completely untouched

#### Scenario: SCN-CACHE-035-2 — Closing ArodonataClient on an external SQLite engine leaves zero leaked SQLAlchemy connect listeners

- **GIVEN** a caller-owned SQLite `AsyncEngine` with a recorded baseline count of SQLAlchemy `connect` event listeners on `external_engine.sync_engine`
- **WHEN** one or more `ArodonataClient(engine=external_engine)` instances are created, initialized, and closed sequentially
- **THEN** after every `await client.close()`, the SQLAlchemy `connect` listener count on `external_engine.sync_engine` SHALL return to the exact baseline count
- **AND** `external_engine` SHALL remain open and usable for subsequent host-application queries


---

### OpenSpec Capability: `change-reports` (`openspec/specs/change-reports/spec.md`)

# Auditable Session Change Report Specification

## Purpose

Defines read-only collection (`collect_change_report`), rulebase placement numbering (`apply_session_rule_placement`), dry-run CPCRUD plan conversion (`build_change_report_from_plan`), and multi-format rendering (`render_change_report`, `build_change_report`) of Check Point policy session change evidence (`ChangeReport`) across explicit session UIDs (`SessionScope`) and published session/date ranges (`RangeScope`).

## Requirements

### Requirement: Scope Validation and Read-Only Change Collection

**ID**: REQ-REPORT-001\
**Intent**: Collect auditable Check Point session change evidence safely in read-only mode while bounding UID resolution calls and validating scopes.\
**Non-goals**: Synthesizing field diffs or filtering background `"System"` maintenance noise (`REQ-REPORT-002`).

`collect_change_report(api, cache, scopes, ...)` SHALL validate `SessionScope` and `RangeScope` inputs strictly (raising `pydantic.ValidationError` or `ChangeReportInputError` on invalid bounds or naive datetimes), bind unkeyed `OwnedSession` only to single-session scopes, query `show-changes` strictly read-only without mutating `CachePort` tables, deduplicate sessions, and record partial failures as `ReportWarning` entries.

#### Scenario: SCN-REPORT-001-1 — Single-session change collection via to-session query and container filtering

- **GIVEN** a `SessionScope` requesting changes for explicit `session_uids`
- **WHEN** `collect_change_report` queries Check Point `show-changes`
- **THEN** it SHALL pass `{"to-session": s_uid, "details-level": "full"}` (omitting `from-session: s_uid` because `from-session` is exclusive in Check Point)
- **AND** it SHALL filter returned `changes[]` containers to the matching `session-uid`
- **AND** it SHALL classify `modified-objects` entries containing `new-object` without `old-object` as `"added"`

#### Scenario: SCN-REPORT-001-2 — Timezone-aware date range conversion, early-stop descending pagination, and exact publish-time filtering

- **GIVEN** a `RangeScope` with timezone-aware `from_date` and/or `to_date`
- **WHEN** `collect_change_report` queries published sessions in the range
- **THEN** it SHALL omit unsupported `from` and `to` server date parameters from `show-sessions`
- **AND** it SHALL convert bounds to UTC and filter returned sessions client-side by exact UTC publish timestamp
- **AND** when `from_date` is set without `from_session` or `to_session`, it SHALL stop descending `show-sessions` pagination early once a confirmed descending page drops older than `from_date` minus a 5-minute safety margin, while continuing full pagination on ascending/unparsed pages or session-bounded ranges

#### Scenario: SCN-REPORT-001-3 — Reference UID name resolution with bounded show-object lookups

- **GIVEN** `show-changes` returning bare UIDs in `new-object` or `old-object` snapshots (including removed `group.members`, removed rule cell references, `layer`, or NAT fields) not yet named
- **WHEN** `collect_change_report` resolves referenced object names
- **THEN** it SHALL recursively index nested `{uid, name}` dictionaries across `old-object` and `new-object`
- **AND** it SHALL resolve up to `200` (`MAX_UID_LOOKUPS`) distinct remaining bare UIDs per report via cache first and read-only `show-object` calls second
- **AND** it SHALL substitute resolved names into rule fields, object summaries, `FieldDiff` values (`old_value`, `new_value`, `added_items`, `removed_items`), and `RuleChangeEntry.layer_name` (when `layer_uid` resolves)
- **AND** it SHALL emit a `names_unresolved` `ReportWarning` if the lookup cap is exceeded or a lookup fails

#### Scenario: SCN-REPORT-001-4 — Multi-session scope does not bind an unkeyed OwnedSession across multiple sessions

- **GIVEN** a `SessionScope` listing multiple UIDs in `session_uids` with an unkeyed `OwnedSession` (`session_uid` empty/`None`), or an `OwnedSession` whose `mgmt_name`/`domain` disagrees with the scope
- **WHEN** `SessionScope.resolve_owned_session` resolves the owned session for a target session
- **THEN** it SHALL NOT match that unkeyed or mismatched `OwnedSession` to arbitrary sessions in the scope

### Requirement: Snapshot-Based Field Diff Synthesis and System Noise Filtering

**ID**: REQ-REPORT-002\
**Intent**: Provide accurate rule and object diffs from `show-changes` snapshots while hiding noisy `"System"` maintenance records by default.\
**Non-goals**: Live or cached rulebase numbering (`REQ-REPORT-003`) or output format rendering (`REQ-REPORT-005`).

When collecting modified rules and objects from `show-changes`, the collector SHALL synthesize `FieldDiff` entries (`old_value`, `new_value`, `added_items`, `removed_items`) from `old-object` and `new-object` snapshots for any changed tracked fields not already covered by explicit `field-changes`, enrich object summaries, and omit background `"System"` maintenance non-rule objects unless `RenderOptions.include_system_objects` is `True`.

#### Scenario: SCN-REPORT-002-1 — Rule list cell partial removal and sole-member Any replacement

- **GIVEN** `show-changes` returning a modified rule with `old-object` and `new-object` snapshots and no explicit `field-changes`
- **WHEN** items are removed from a multi-item list field (`source`, `destination`, `service`), or a sole remaining member is replaced with `Any` alongside disabling the rule
- **THEN** `RuleChangeEntry.field_diffs` SHALL populate `removed_items` (and `Any` in `added_items` when replaced by `Any`) plus scalar diffs (`enabled`, `comments`)
- **AND** it SHALL NOT report false-positive cell diffs when an unchanged referenced group has internal member edits

#### Scenario: SCN-REPORT-002-2 — Explicit field-changes merge cleanly with snapshot diffs

- **GIVEN** a `modified-objects` entry providing explicit `field-changes` for a subset of modified fields alongside `old-object` and `new-object` snapshots with additional changed fields
- **WHEN** the collector builds `field_diffs`
- **THEN** it SHALL preserve explicit `field-changes` entries and append synthesized `FieldDiff` entries only for changed tracked fields absent from `field-changes`

#### Scenario: SCN-REPORT-002-3 — Non-rule object member diffs and enriched object summaries

- **GIVEN** `show-changes` returning modified, added, or deleted non-rule objects (`group`, `host`, `network`, `address-range`, `service-*`)
- **WHEN** the collector processes those entries
- **THEN** it SHALL compute `FieldDiff` entries (`added_items`/`removed_items` for `members`, and before/after values for `comments` and address/service attributes)
- **AND** it SHALL populate `ObjectChangeEntry.summary_fields` and `summary` with IPv4/IPv6 addresses, CIDR subnets, ranges, service ports/protocols, resolved `members`, and `comments`

#### Scenario: SCN-REPORT-002-4 — Background Check Point System maintenance objects excluded by default

- **GIVEN** a non-`"System"` user session whose `show-changes` includes non-deleted (`added`/`modified`) non-rule objects with post-change `meta-info.last-modifier == "System"`
- **AND** internal records such as `IpsProtectionUserSettings`, `cp-trusted-ca-certificate`, or `TrustedCaPackageConf`
- **WHEN** the collector builds `SessionChangeReport.object_changes`
- **THEN** it SHALL exclude those `"System"` non-rule entries by default without emitting a `ReportWarning` (logging the filtered count at `DEBUG`)
- **AND** it SHALL never exclude `deleted` objects or filter by `old-object.meta-info.last-modifier`, and SHALL include them when `RenderOptions.include_system_objects` is `True`
- **AND** it SHALL preserve the complete sanitized `show-changes` payload in `ChangeReport.raw_responses`

### Requirement: Owned Session Live Numbering and Cached Snapshot Fallback

**ID**: REQ-REPORT-003\
**Intent**: Attach SmartConsole-accurate rule numbers to change reports without ever leaking SIDs or performing unsafe cache writes.\
**Non-goals**: Coordinator-managed rulebase cache synchronization (`REQ-CACHE-012`, `REQ-CLIENT-013`).

The change report builder SHALL number added, modified, moved, and deleted rules according to SmartConsole hierarchy using a verified `OwnedSession` in-memory snapshot, the domain's cached rulebase snapshot, or a coordinator-delegated / in-memory published rulebase fallback when the cache is cold, skipping placement for object-only sessions and NEVER calling `CachePort.replace_domain_rulebase` directly from `arodonata.reports`.

#### Scenario: SCN-REPORT-003-1 — Object-only session skips rulebase placement and omits numbering banner

- **GIVEN** a `SessionChangeReport` containing zero `rule_changes`
- **WHEN** `apply_session_rule_placement` runs
- **THEN** it SHALL return immediately without calling `show-session`, `collect_domain_rulebase_snapshot`, or `CachePort.get_domain_rulebase`
- **AND** it SHALL set `numbering_source = "not_applicable"` and `numbering_basis = ""`, and HTML/Markdown output SHALL omit the numbering basis banner/line

#### Scenario: SCN-REPORT-003-2 — Read-only live numbering via OwnedSession with strict SID hygiene

- **GIVEN** a `SessionScope` supplying an `OwnedSession` matching an unpublished session with rule changes
- **WHEN** `apply_session_rule_placement` verifies ownership and domain via `show-session`
- **THEN** it SHALL read `show-packages` and `show-*-rulebase` strictly read-only into memory without publishing, discarding, logging out, or calling `CachePort` writes
- **AND** it SHALL label the session `"Numbering read live in the owned session at <time> UTC"` (`numbering_source = "owned_session"`)
- **AND** it SHALL NEVER include or log the `sid` in `ChangeReport`, `RawResponse`, HTML, JSON, Markdown, or `repr()`

#### Scenario: SCN-REPORT-003-3 — Post-publish live numbering via clean OwnedSession before logout

- **GIVEN** a `SessionScope` supplying an `OwnedSession` bound to an already-published session (`session_uid` or single-session scope, matching `mgmt_name`/`domain`)
- **AND** `show-session` confirms a non-discarded session on the expected domain with `changes == 0`, `locks == 0`, and `number-of-published-changes == 0`
- **WHEN** `apply_session_rule_placement` numbers the session's rules
- **THEN** it SHALL read the published rulebase live in memory without calling `CachePort.replace_domain_rulebase` or emitting `owned_session_not_used`
- **AND** it SHALL set `numbering_source = "live_published"` and basis `"Numbering read live after publish at <time> UTC"`

#### Scenario: SCN-REPORT-003-4 — Graceful fallback when OwnedSession is already published or expired

- **GIVEN** an `OwnedSession` that fails `show-session`, is `discarded`, targets a different domain, omits `changes`/`locks`, reports non-zero activity on a post-publish session, or mismatches an unpublished UID
- **WHEN** `apply_session_rule_placement` runs
- **THEN** it SHALL record an `owned_session_not_used` or `owned_session_error` warning
- **AND** it SHALL fall back to numbering from the domain's cached rulebase snapshot (or cold-cache fallback)

#### Scenario: SCN-REPORT-003-5 — Cold-cache on-demand live published rulebase fallback

- **GIVEN** a session with rule changes where no usable `OwnedSession` handled numbering and `CachePort.get_domain_rulebase` is empty
- **WHEN** invoked via `ArodonataClient`
- **THEN** `ArodonataClient` SHALL delegate cache warming to `RulebaseRefreshService` / `DomainSyncCoordinator` (enforcing distributed locks and `DomainSyncState` stamps) before reading cache
- **AND** when called standalone without coordinator warming (no `refresh_rulebase_fn` executed), it SHALL attempt read-only in-memory `collect_domain_rulebase_snapshot` without writing to `CachePort` or double-fetching after coordinator sync
- **AND** that live fallback SHALL set `numbering_source = "live_published"` and basis `"Numbering read live from published rulebase at <time> UTC"`
- **AND** only if live collection fails or is empty SHALL it fall back to `"Numbering from cached rulebase snapshot (unavailable)"` (`numbering_source = "unnumbered"`)

### Requirement: Offline Dry-Run ChangeReport Synthesis from CPCRUD Plan

**ID**: REQ-REPORT-004\
**Intent**: Allow operators to preview and archive dry-run CPCRUD plans in the exact same evidence report format as live sessions.\
**Non-goals**: Live `show-changes` collection (`REQ-REPORT-001`) or executing a `Plan` (`REQ-CPCRUD-010`).

`arodonata.reports` SHALL provide `build_change_report_from_plan(plan, ...)` to convert a CPCRUD `Plan` offline into a `ChangeReport` compatible with `render_change_report()`, capturing object, group, and rule creates, deletes, and field-level add/remove diffs without opening Check Point sessions.

#### Scenario: SCN-REPORT-004-1 — Dry-run ChangeReport renders HTML and JSON offline with added and removed item diffs

- **GIVEN** a multi-action `Plan` containing object creates (`Outcome.CREATE`), group member deltas (`Outcome.UPDATE` with `add`/`remove`), and incremental rule cell diffs (`Outcome.UPDATE` on `source`/`destination`/`service`)
- **WHEN** `build_change_report_from_plan(plan)` converts the plan and `render_change_report(report, formats=["html", "json"])` renders it
- **THEN** `build_change_report_from_plan` SHALL produce a valid `ChangeReport` with zero Check Point API calls
- **AND** it SHALL populate `ObjectChangeEntry.field_diffs` and `RuleChangeEntry.field_diffs` (`added_items` and `removed_items`)
- **AND** `render_change_report` SHALL emit self-contained SmartConsole-styled HTML and round-trippable JSON containing no `sid`s or errors

### Requirement: Multi-Format Evidence Rendering and Safe Markup Escaping

**ID**: REQ-REPORT-005\
**Intent**: Render portable, XSS-safe HTML, JSON, Markdown, and PDF change reports offline with complete SmartConsole visual fidelity.\
**Non-goals**: Querying live Check Point APIs during rendering (`REQ-REPORT-001`) or PDF pagination and font-fallback layout rules (`REQ-REPORT-013`).

`render_change_report(report, formats, options)` SHALL render a `ChangeReport` offline (without Check Point access) into any requested subset of `"html"`, `"json"`, `"markdown"`, and `"pdf"` (raising `UnsupportedFormat` for unrecognized formats), escaping all Check Point strings in every format while allowing safe inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[text](http/https/mailto)`) in `RenderOptions.title` and `header_fields`.

#### Scenario: SCN-REPORT-005-1 — Self-contained HTML evidence output

- **GIVEN** a `ChangeReport` with rule changes, section context, object changes, and field diffs
- **WHEN** `render_change_report(report, formats=["html"], options=...)` (or `formats=["md"]`) runs
- **THEN** it SHALL return a `RenderedReportBundle` (normalizing `"md"` to `"markdown"`) whose `.html` attribute contains a self-contained UTF-8 HTML document (`bytes`) with inline CSS, zero `<script>` tags, and zero external network assets
- **AND** the HTML SHALL render SmartConsole-styled dark-blue headers (`#253245`), yellow section banner rows (`<tr class="section-row">` on `#eee8aa` with `▾ <section_name> (<section_range>)`), and shaded `.col-num` rule cells
- **AND** it SHALL display change badges (`NEW`, `DELETED`, `MODIFIED`, `MOVED`), disabled `✗` markers, and `Accept`/`Drop` action indicators
- **AND** it SHALL show inline `- <name>` / `+ <name>` / `before → after` cell diffs, plus `Field Diffs` tables when `RenderOptions.include_field_diffs=True`
- **AND** all Check Point object/rule strings SHALL be HTML-escaped while safe inline markdown in `title` and `header_fields` is rendered

#### Scenario: SCN-REPORT-005-2 — Inline diff markers in Markdown rule and object tables

- **GIVEN** a `ChangeReport` containing modified rules or objects with `field_diffs`
- **WHEN** `render_change_report(report, formats=["markdown"], ...)` runs
- **THEN** it SHALL render removed items (`[-<name>]`), added/replacement items (`[+<name>]`), and scalar `before -> after` transitions inline in `Rule Changes` (including `Track`) and `Object Changes` cells
- **AND** when `RenderOptions.include_field_diffs=True`, it SHALL emit detailed Markdown `Field Diffs` tables for both rule changes and object changes symmetrically to HTML
- **AND** it SHALL escape pipe characters, newlines, and raw HTML tags in Check Point strings

#### Scenario: SCN-REPORT-005-3 — Round-trip JSON serialization with format_version check

- **GIVEN** a `ChangeReport` serialized to `"json"`
- **WHEN** it is reloaded via `ChangeReport.model_validate_json(...)`
- **THEN** it SHALL re-render into identical HTML or Markdown without network access
- **AND** it SHALL reject JSON payloads whose `format_version` is newer than supported by the installed library

### Requirement: Fail-Closed Range Bounds, Safe Inline Markup, and Accurate Placement/Diff Reporting

**ID**: REQ-REPORT-006\
**Intent**: Prevent unbounded session history leaks, HTML/Markdown injection via inline markup or CR/CRLF splits, false `MOVED` flags, and spurious empty field diffs in change reports.\
**Non-goals**: Base scope validation (`REQ-REPORT-001`) or offline plan synthesis (`REQ-REPORT-004`).

`collect_change_report()` SHALL return empty matches with a `ReportWarning` when `RangeScope.from_session` or `to_session` UID is absent, verify `OwnedSession` liveness/domain with shared read-only fallback (`sid=None`), prefix nested `old_rule_number` values accurately, omit empty `FieldDiff`s for reordered unordered lists, preserve dotted `rule_number` strings in dry-run plan reports, and sanitize inline Markdown links, backtick spans, and CR/CRLF characters.

#### Scenario: SCN-REPORT-006-1 — Missing RangeScope UID fails closed and OwnedSession falls back cleanly

- **GIVEN** a `RangeScope` referencing a nonexistent `from_session` or `to_session` UID, OR an expired/wrong-domain `OwnedSession`
- **WHEN** `ArodonataClient.get_change_report()` collects session changes
- **THEN** a missing `RangeScope` UID SHALL return zero matched sessions with a `ReportWarning` instead of falling back to full domain history
- **AND** an unusable `OwnedSession` SHALL fall back to the shared read-only session (`sid=None`) with a warning while preserving report evidence

#### Scenario: SCN-REPORT-006-2 — Nested rule placement, order-only list diffs, and dotted plan rule numbers remain accurate

- **GIVEN** modified rules inside inline or Global-placeholder layers, unordered list fields whose items were only reordered, or dry-run `plan_report` actions with dotted `rule_number` strings (e.g., `"2.1"`)
- **WHEN** change reports or dry-run plan reports are synthesized
- **THEN** nested in-place edits SHALL NOT be falsely flagged as `MOVED` and deleted rules SHALL preserve layer prefixes
- **AND** reordered unordered Check Point list fields SHALL produce zero empty `FieldDiff`s and dotted `rule_number` strings SHALL be preserved

#### Scenario: SCN-REPORT-006-3 — Inline Markdown links, multiline code spans, and CR/CRLF comments are safely escaped

- **GIVEN** Check Point object names, comments, or descriptions containing multiline backtick code spans, unsafe `href` characters/schemes, or `\r`/`\r\n` line breaks
- **WHEN** `render_safe_inline_markdown_md` or Markdown/HTML report renderers format evidence
- **THEN** multiline inline tokens, unsafe `href` targets, and raw HTML tags SHALL be neutralized and `\r`/`\n` normalized so table rows and headings cannot be broken or injected

### Requirement: Canonical Object Summary Schema Across Diffs, Plans, and Renderers

**ID**: REQ-REPORT-007\
**Intent**: Prevent modified-object detail tables and dry-run plan reports from dropping Check Point attributes due to diverged duplicate summary formatters.\
**Non-goals**: Base report layout structure (`REQ-REPORT-002`) or inline Markdown escaping rules (`REQ-REPORT-006`).

`collect_change_report()` and `build_change_report_from_plan()` SHALL use a single canonical object summary field registry across summary construction, summary token splitting, and HTML/Markdown cell rendering so `ip-protocol`, `icmp-type`, `icmp-code`, `primary-category`, `urls-defined-as-regular-expression`, `url-list`, `description`, `subnet6`, `mask-length6`, and `ipv6-address-first/last` are preserved uniformly on created, modified, deleted, and planned objects.

#### Scenario: SCN-REPORT-007-1 — Unified object summary formatter preserves protocol, ICMP, URL, description, and IPv6 fields

- **GIVEN** modified or planned `service-icmp`, `service-other`, `application-site`, `network`, or `address-range` objects carrying `icmp-type`/`icmp-code`, `ip-protocol`, `primary-category`, `urls-defined-as-regular-expression`, `url-list`, `description`, or IPv6 subnet/range fields
- **WHEN** `build_change_report()`, `build_change_report_from_plan()`, or `render_change_report()` renders object summaries and `Details` cells
- **THEN** all present canonical attributes SHALL be emitted in plain summaries, dry-run plan summaries, and both HTML and Markdown modified-object `Details` cells without silent field loss
- **AND** `_SUMMARY_SPLIT_RE` token parsing SHALL recognize every emitted canonical key consistently across collectors and renderers

### Requirement: Fail-Closed Timestamp Bounds, Validated Owned-Session Forwarding, and Nested Markdown Escaping

**ID**: REQ-REPORT-008\
**Intent**: Prevent unparsed bound sessions from leaking full domain history, avoid reusing invalidated `OwnedSession` instances or unredacted `known_names`, and block nested Markdown links/images inside bold/italic spans.\
**Non-goals**: Dry-run plan report field summaries (`REQ-REPORT-007`).

`collect_change_report()` SHALL fail closed when a requested `from_session`/`to_session` lacks a parseable timestamp, omit invalidated `OwnedSession` instances from downstream resolution/placement, redact substituted `known_names`, and neutralize nested Markdown links and images inside `**bold**` and `*italic*` spans.

#### Scenario: SCN-REPORT-008-1 — Unparsed range bounds fail closed, invalidated OwnedSession stops propagating, and known_names are redacted

- **GIVEN** a `RangeScope(from_session=...)` whose bound session exists without a parseable timestamp, or a `SessionScope` whose `OwnedSession` fails `show-session`/`show-changes` while `show-object` resolves a name containing a SID
- **WHEN** `collect_change_report()` filters sessions, resolves bare UIDs, and runs rule placement
- **THEN** the unparsed range bound SHALL fail closed with a warning and empty session set instead of returning full domain history
- **AND** invalidated `OwnedSession` instances SHALL NOT be forwarded to bare-UID lookup/placement, and substituted names SHALL pass `redact_sid(..., known_sids=...)`

#### Scenario: SCN-REPORT-008-2 — render_safe_inline_markdown_md blocks nested javascript: links and external images inside bold/italic spans

- **GIVEN** Markdown `title` or `header_fields` strings containing `**[label](javascript:alert(1))**` or `*![beacon](https://example.invalid/x.png)*`
- **WHEN** `render_safe_inline_markdown_md()` renders the Markdown report
- **THEN** nested `[` and `]` characters inside `**...**` and `*...*` spans SHALL be escaped so no active Markdown links or external image beacons are emitted

### Requirement: RangeScope Target Session Date Omission, Warning Schema Parity, and Single-Warning OwnedSession Context

**ID**: REQ-REPORT-009\
**Intent**: Ensure `to_session`-bounded ranges omit server-side date filters symmetrically with `from_session`, keep `WarningCode` aligned with emitted codes, and centralize `OwnedSession` invalidation cleanly.\
**Non-goals**: Unparsed timestamp fail-closed behavior (`REQ-REPORT-008`) or inline Markdown escaping (`REQ-REPORT-008`).

`RangeScope` SHALL always omit unsupported `from` and `to` server date parameters on `show-sessions` (including when `to_session` is paired with `from_date`/`to_date`), `WarningCode` SHALL include `"range_session_not_found"`, and `_OwnedSessionContext` SHALL track and disable failing `OwnedSession` credentials cleanly with a single warning.

#### Scenario: SCN-REPORT-009-1 — RangeScope to_session server-date omission, range_session_not_found schema parity, and single-disable OwnedSession context

- **GIVEN** a `RangeScope(to_session=..., from_date=..., to_date=...)` alongside a `SessionScope` whose `OwnedSession` fails on initial `show-session`
- **WHEN** `collect_change_report()` discovers target sessions and collects metadata/changes/UIDs
- **THEN** `show-sessions` SHALL omit `from` and `to` parameters when `to_session` is set, `WarningCode` SHALL validate `"range_session_not_found"`, and `_OwnedSessionContext` SHALL disable the failing `OwnedSession` once with a single warning so subsequent calls never reuse it

### Requirement: Backslash-Safe Markdown Escaping, Owned-Session Fallback, and Partial-Slice Warming

**ID**: REQ-REPORT-010\
**Intent**: Prevent Markdown table/link escape bypasses, keep healthy `OwnedSession` instances active across single `show-object` 404s, warm partial rulebase slices, and align `WarningCode`.\
**Non-goals**: Changing HTML report styling or Check Point `show-changes` task polling intervals.

Markdown cell and inline sanitizers across reports and rulebase filters MUST escape literal backslashes before delimiter characters via shared core helpers. Single `show-object` 404 errors MUST fall back read-only without disabling healthy `OwnedSession` contexts, partial single-package slices MUST trigger full-domain warming, and `WarningCode` MUST include `"range_session_timestamp_missing"`.

#### Scenario: SCN-REPORT-010-1 — Backslash-safe Markdown cell and inline escaping

- **GIVEN** Check Point rule or object fields containing backslashes followed by `[`, `]`, `|`, or backticks
- **WHEN** change reports or filtered rulebase Markdown tables render those fields
- **THEN** shared escaping helpers SHALL escape literal backslashes prior to Markdown delimiters so active links and GFM table column splits are prevented
- **AND** inline code spans SHALL preserve ordinary backslashes without breaking table cells

#### Scenario: SCN-REPORT-010-2 — OwnedSession 404 recovery, partial-slice warming, and WarningCode completeness

- **GIVEN** an unpublished `OwnedSession` encountering a single `show-object` 404, a cached domain holding only a partial `package:<type>:<uid>` rulebase slice without `item_type="*"`, or a `RangeScope` session missing timestamps
- **WHEN** `collect_change_report()` resolves UIDs, places rule numbers, or emits `ReportWarning` codes
- **THEN** a single `show-object` 404 SHALL retry read-only without disabling `OwnedSession` for subsequent lookups or live numbering
- **AND** missing full-domain sync state (`sync_state is None`) SHALL trigger coordinator warming and `WarningCode` SHALL declare `"range_session_timestamp_missing"`

### Requirement: Sanitized RenderOptions Title and Header Fields

**ID**: REQ-REPORT-011\
**Intent**: Ensure explicit RenderOptions overrides never re-introduce SIDs or secrets into HTML or Markdown change reports.\
**Non-goals**: Changing HTML/Markdown layout structure (`REQ-REPORT-003`).

`RenderOptions` MUST redact Check Point session identifiers (`sid`) from `title` and sanitize sensitive keys and values inside `header_fields` identically to `ChangeReport`. Both HTML and Markdown report renderers MUST also enforce title and header sanitization before rendering overrides.

#### Scenario: SCN-REPORT-011-1 — Explicit RenderOptions title and header_fields redact SIDs and secrets

- **GIVEN** a caller constructs `RenderOptions(title="Report sid=secret123", header_fields={"X-chkp-sid": "secret123", "Note": "sid=abc"})`
- **WHEN** `build_change_report()` or `render_change_report()` renders HTML or Markdown output
- **THEN** neither the rendered HTML nor Markdown document SHALL contain the raw SID or secret values
- **AND** `RenderOptions` fields themselves SHALL store the sanitized values upon instantiation

### Requirement: Change Report Rulebase Refresh Failure Live Fallback and Warning Visibility

**ID**: REQ-REPORT-012\
**Intent**: Ensure failed coordinator rulebase warming during change-report placement still attempts read-only live published-rulebase fallback and records SID-redacted warnings.\
**Non-goals**: Changing placement numbering rules (`REQ-REPORT-003`) or HTML/Markdown escaping (`REQ-REPORT-002`).

When coordinator rulebase warming fails during change-report placement, the placement resolver SHALL leave `warmed_via_coordinator` unset, fall back to read-only live published-rulebase collection, and append SID-redacted `ReportWarning` entries for refresh and fallback failures.

#### Scenario: SCN-REPORT-012-1 — Failed coordinator rulebase warming falls through to live published-rulebase fallback with ReportWarning

- **GIVEN** `get_change_report()` running against a cold cache where `refresh_rulebase_fn()` raises an error (other than `ServerIdentityError`)
- **WHEN** placement resolves rulebase numbering
- **THEN** `warmed_via_coordinator` SHALL remain `False` so `collect_domain_rulebase_snapshot()` still executes as a read-only live fallback
- **AND** SID-redacted `ReportWarning` entries SHALL be recorded in `report.warnings` for refresh failure (and any live-fallback failure)

### Requirement: Offline Landscape A4 PDF Evidence Rendering

**ID**: REQ-REPORT-013\
**Intent**: Produce single-file, ticket-ready Landscape A4 PDF evidence offline with deterministic multi-session pagination, repeated table headers, and SID/markup safety.\
**Non-goals**: PNG image rasterization, headless-browser HTML-to-PDF conversion, or returning binary PDF blobs from the MCP `change_report` tool.

`render_change_report()` and `build_change_report()` SHALL accept `"pdf"` (case-insensitive) and populate `RenderedReportBundle.pdf` (`bytes`, accessible via `bundle["pdf"]` and `"pdf" in bundle`) with a valid Landscape A4 PDF rendered offline, starting each subsequent session on a new page, repeating rule and object table headers across page breaks, escaping markup safely, and redacting all SIDs while leaving default `formats` unchanged.

#### Scenario: SCN-REPORT-013-1 — Valid Landscape A4 PDF bundle with multi-session pagination and SmartConsole tables

- **GIVEN** a multi-session `ChangeReport` spanning multiple domains with added, modified, deleted, and moved rules, section headers, object changes, field diffs, warnings, and safe inline markdown in `title` and `header_fields`
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the report offline
- **THEN** `RenderedReportBundle.pdf` SHALL contain valid PDF bytes (`%PDF-` header, `bundle["pdf"] == bundle.pdf`, `"pdf" in bundle`) with Landscape A4 page dimensions (`841.89 x 595.28 pt` within 1 pt tolerance) and at least one page per session
- **AND** extracted PDF text SHALL contain the report title, header fields, session metadata, rule numbers and status badges, inline diffs, object details, and warnings without failing on large multi-item rules

#### Scenario: SCN-REPORT-013-2 — Markup escaping, SID redaction, and Unicode/fallback PDF rendering

- **GIVEN** a `ChangeReport` and `RenderOptions` containing XML/HTML metacharacters (`<script>`, `&`, `<font>`), unsafe `javascript:` links, SID-like strings, and non-ASCII Unicode text (such as Cyrillic comments and `→`/`✗`/`✓` markers)
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the PDF both with a Unicode TrueType font and under the built-in Helvetica fallback path
- **THEN** rendering SHALL succeed without XML parser errors or active markup injection
- **AND** raw SID values SHALL NOT appear anywhere in the generated PDF bytes or extracted text

#### Scenario: SCN-REPORT-013-3 — Dry-run plans, JSON round-trip, default formats compatibility, and unknown format errors

- **GIVEN** a `ChangeReport` synthesized via `build_change_report_from_plan(plan)` or reloaded via `ChangeReport.model_validate_json(...)`
- **WHEN** rendered with default `formats`, explicit `formats=("pdf",)`, or an unrecognized format (such as `"docx"`)
- **THEN** default `formats` SHALL keep `RenderedReportBundle.pdf` as `None` (`"pdf" not in bundle`)
- **AND** explicit `"pdf"` SHALL produce valid Landscape A4 PDF bytes offline while unrecognized formats SHALL raise `UnsupportedFormat`

### Requirement: PDF Large-Rule/Multi-Warning Resilience, Strictly-Descending Early-Stop Pagination, and WarningCode Parity

**ID**: REQ-REPORT-014\
**Intent**: Prevent ReportLab PDF rendering hangs/crashes on large section-first rules or warning bursts, prevent premature `RangeScope` early-stop truncation on equal-timestamp or single-item pages, ensure `WarningCode` typing parity, and unify duplicated renderer cell/header logic.\
**Non-goals**: Changing default non-PDF `formats=("html", "markdown", "json")` behavior (`REQ-REPORT-005`).

PDF change report rendering SHALL avoid `NOSPLIT` + `splitInRow=1` layout deadlocks on oversized section-first rules and render warnings as individually splittable table rows (`splitByRow=1, splitInRow=1`); `RangeScope` early-stop pagination SHALL require `len(dts) >= 2 and dts[0] > dts[-1]`; `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`; and HTML/Markdown/PDF renderers SHALL share header and row-cell preparation helpers.

#### Scenario: SCN-REPORT-014-1 — PDF renderer handles 120-object section-first rule and 80+ warnings without loop or LayoutError

- **GIVEN** a `ChangeReport` containing a section whose first rule references 120 host objects (exceeding one Landscape A4 page) and 80+ `ReportWarning` entries
- **WHEN** `render_change_report(..., formats=("pdf",))` generates the PDF
- **THEN** ReportLab SHALL complete cleanly in bounded pages without entering an infinite page-split loop or raising `LayoutError`
- **AND** ASCII transliteration fallback SHALL emit `"-"` for bullet characters (`\u2022`) cleanly

#### Scenario: SCN-REPORT-014-2 — RangeScope early-stop ignores single-item and equal-timestamp pages

- **GIVEN** a multi-page `show-sessions` stream whose page 1 contains a single item or equal publish timestamps older than `from_date` followed by newer sessions on page 2
- **WHEN** `RangeScope(from_date=...)` evaluates the early-stop predicate
- **THEN** pagination SHALL continue until a page has at least two parseable timestamps in strictly descending order (`dts[0] > dts[-1]`) before stopping early

#### Scenario: SCN-REPORT-014-3 — WarningCode includes rulebase refresh/fallback warnings and shared renderer avoids UID highlight collisions

- **GIVEN** rulebase refresh or fallback errors emitted by `placement.py`, or multiple rules sharing a UID across different `(rulebase_type, layer)` contexts
- **WHEN** `ReportWarning(code=...)` is type-checked or HTML/Markdown/PDF renderers highlight `field_diffs`
- **THEN** `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`
- **AND** shared formatting helpers SHALL compute `changed_f` per rule change without cross-rule UID dict collisions

### Requirement: Closed Report Algebraic Types, Decision Unions, and ChangeReportService Facade

**ID**: REQ-REPORT-015\
**Intent**: Replace unconstrained report string literals and implicit placement/range states with closed algebraic types and a contract-checked `ChangeReportService` facade while preserving 100% downstream compatibility.\
**Non-goals**: Changing `OwnedSession.sid` `str` compatibility or removing existing module-level report functions (`REQ-REPORT-001`, `REQ-REPORT-003`).

Report operations (`ChangeOp`), output formats (`ReportFormatKind`), numbering sources (`NumberingSource`), and warning codes (`ReportWarningCode`, including `range_bounds_inverted`) SHALL be modeled as closed `StrEnum`s alongside flat `Literal` aliases, `PlacementDecision` and `RangeBounds` unions SHALL dispatch via exhaustive `match` + `assert_never`, and `ChangeReportService` SHALL expose the same report API with full backward compatibility.

#### Scenario: SCN-REPORT-015-1 — Closed report StrEnums preserve str/Literal compatibility and flat get_args(WarningCode)

- **GIVEN** `ChangeOp`, `ReportFormatKind`, `NumberingSource`, and `ReportWarningCode` exported from `arodonata.reports` alongside `ChangeOperation`, `ReportFormat`, and `WarningCode`
- **WHEN** callers construct `ChangeReport`, `RuleChangeEntry`, `ObjectChangeEntry`, `SessionChangeReport`, or `ReportWarning` using either enum members or legacy string literals, or inspect `typing.get_args(WarningCode)`
- **THEN** enum members SHALL compare equal to their string values, `get_args(WarningCode)` SHALL retain all 13 flat warning code literals including `"range_bounds_inverted"`, and `OwnedSession.sid` SHALL remain compatible with `str` subclasses used by downstream patches

#### Scenario: SCN-REPORT-015-2 — PlacementDecision, RangeBounds, and ChangeReportService dispatch cleanly with module-level parity

- **GIVEN** `PlacementDecision` (`OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered`), `RangeBounds` (`DateRange | SessionRange | HybridRange`), and `ChangeReportService`
- **WHEN** callers invoke `ChangeReportService` methods (`collect`, `render`, `build`, `from_plan`, `apply_placement`) or existing module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`)
- **THEN** `PlacementDecision` and `RangeBounds` SHALL resolve every case via exhaustive `match` + `assert_never`
- **AND** `ChangeReportService` SHALL produce identical outputs and preserve existing `@traced` span names and function signatures on module-level entry points

### Requirement: PDF/Markdown Hardening, Accurate Collector/Placement Logic, and End-to-End known_sids Hygiene

**ID**: REQ-REPORT-016\
**Intent**: Eliminate ReportLab XML corruption, PDF layout crashes, Markdown inline-code/table escapes, false NAT classifications, premature range early-stops, silent inverted range bounds, unsafe bool/int coercions, ambiguous rule placement, and incomplete SID redaction.\
**Non-goals**: Splitting the PDF renderer module or changing Check Point `show-changes` polling intervals (`REQ-REPORT-013`, `REQ-REPORT-014`).

PDF rendering SHALL transliterate symbols strictly before XML escaping, omit unsafe `KeepTogether` on overflowing diff blocks, and strip footer newlines; Markdown rendering SHALL split inline tokens before flattening newlines and escape pipe/bracket delimiters; collectors and placement SHALL use exact rulebase tokens, monotone full-page early-stop, explicit `range_bounds_inverted` warnings, safe bool/int parsing, package/layer-filtered placement, and end-to-end `known_sids` redaction.

#### Scenario: SCN-REPORT-016-1 — PDF renderer preserves valid XML markup, avoids KeepTogether LayoutError, and strips footer newlines

- **GIVEN** a `ChangeReport` with safe inline links (`[link](https://example.test)`), `▾`/`→` symbols, multi-line titles/headers, and a `FieldDiff` containing 120+ items or many rows rendered with `force_builtin_fonts=True` or Unicode fonts
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` generates Landscape A4 PDF bytes
- **THEN** ASCII symbol transliteration SHALL run strictly before XML escaping so `<a href="...">` and ReportLab tags never fail parsing
- **AND** oversized `FieldDiff` blocks SHALL NOT trigger `KeepTogether` `LayoutError`, and PDF footer text SHALL strip `\r`/`\n` characters

#### Scenario: SCN-REPORT-016-2 — Markdown inline code and object-summary cells escape pipes and brackets safely without entity mangling

- **GIVEN** `RenderOptions.title` / `header_fields` containing single-line code spans with pipes and ampersands (`` `a | b & c` ``) or multiline backticks, plus `ObjectChangeEntry` summaries with `members` or `url-list`
- **WHEN** `render_safe_inline_markdown_md()` or Markdown report rendering formats the document
- **THEN** inline tokens SHALL be split before newline flattening so multiline backticks are escaped as plain text while single-line code spans use `escape_markdown_code` (`\|` escaped, no `&amp;`/`&lt;` mangling)
- **AND** Markdown object-summary lists (`members=\[...\]`, `url-list=\[...\]`, and extra list diffs) SHALL escape `[` and `]` delimiters

#### Scenario: SCN-REPORT-016-3 — Collector, plan_report, and placement fix NAT misclassification, non-monotone early-stop, inverted bounds, bool/int parsing, and location filtering

- **GIVEN** objects/rules named `"destination"`, non-monotone `show-sessions` pages (`[T10, T12, T8]`), inverted `RangeScope` bounds (`from_session` newer than `to_session`), string `"false"` or `bool` `locks`, uppercase `"Rule-Number"` diffs, or multi-package `locate_rules_in_snapshot` matches
- **WHEN** `collect_change_report()`, `build_change_report_from_plan()`, or `apply_session_rule_placement()` executes
- **THEN** exact/token rulebase matching SHALL classify `"destination"` as `"access"` (never `"nat"`), `_build_range_stop_predicate()` SHALL require non-increasing timestamps across the whole page before stopping early, and inverted `RangeScope` bounds SHALL emit a `range_bounds_inverted` warning on all internal collection paths
- **AND** string booleans (`"false"`) SHALL parse to `False`, non-numeric/`bool` `locks` SHALL default safely without crashing, move detection SHALL match `rule-number`/`position` case-insensitively, and placement SHALL filter `matched_locs` using truthiness checks on `package_uid`/`package_name`/`layer_uid` (treating `""` as absent) when present

#### Scenario: SCN-REPORT-016-4 — End-to-end known_sids redaction covers warnings, raw responses, placement, and all 4 output formats

- **GIVEN** caller-supplied `known_sids` (via `SessionScope.owned_sessions` or explicit `known_sids=...`) embedded inside session errors, `RawResponse` payloads, placement errors, `RenderOptions`, or `ChangeReport` fields
- **WHEN** `collect_change_report()`, `apply_session_rule_placement()`, `render_change_report()`, or `build_change_report()` runs across `"html"`, `"markdown"`, `"json"`, and `"pdf"`
- **THEN** none of the `known_sids` values SHALL appear in `ChangeReport` models, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF bytes/text, or logs

### Requirement: ChangeReportService Class Contract and Hypothesis Renderer/Range Oracles

**ID**: REQ-REPORT-017\
**Intent**: Lock down `ChangeReportService` boundaries and safety/correctness invariants with a machine-checked class contract and Hypothesis property/oracle suites.\
**Non-goals**: Modifying `ApiTransport` runtime semantics outside stabilizing the transport property test (`REQ-TRANS-019`).

`ChangeReportService` SHALL declare `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`) checked by `scripts/check_contracts.py`, `collector.py` SHALL remain `<= 700 LOC`, and Hypothesis property/oracle suites SHALL verify all 4 renderers under adversarial inputs, `RangeScope` early-stop equivalence against a full-scan oracle, and deterministic pooled-socket expiry in transport property tests.

#### Scenario: SCN-REPORT-017-1 — ChangeReportService contract and Wave-5 LOC bounds pass gate checks

- **GIVEN** `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004` with `enforces` and `guarantees`) and `src/arodonata/reports/`
- **WHEN** `scripts/check_contracts.py` and Wave-5 LOC assertions run
- **THEN** `ChangeReportService` SHALL satisfy all forbidden-import boundaries and invariant marker checks (`INV-REP-001..004`)
- **AND** `src/arodonata/reports/collector.py` and all Wave-5 report modules SHALL remain `<= 700 LOC`

#### Scenario: SCN-REPORT-017-2 — Hypothesis renderer, range early-stop oracle, and transport property suites pass deterministically

- **GIVEN** adversarial `ChangeReport` / `RenderOptions` inputs (`<script>`, `|`, `\r\n`, `\`, `[x](javascript:...)`, `▾`, `→`, Cyrillic, 120+ diffs, `CANARY_SID`) and `show-sessions` page sequences (cross-page descending per `EA-025` with equal/missing/single-item pages, plus single-page non-monotone jitter and `from_session`/`to_session` bounds)
- **WHEN** Hypothesis property suites execute across HTML/Markdown/JSON/PDF renderers, `RangeScope` early-stop vs. full-scan oracle, and `test_transport_invariants.py` (with deterministic pool expiry before `connect_refused`)
- **THEN** renderers SHALL emit 0 unescaped HTML/JS outside inline code, exact Markdown table column counts, valid `%PDF-` bytes without `LayoutError`/`ParseError`, idempotent JSON round-trips without mutating caller models, and 0 `CANARY_SID` leaks
- **AND** under `EA-025` cross-page descending order, early-stop range collection SHALL never drop any valid session relative to the full-scan oracle while non-monotone/equal/missing pages continue full pagination, and `test_transport_invariants.py` SHALL run 100% deterministically


---

### OpenSpec Capability: `client-and-facade` (`openspec/specs/client-and-facade/spec.md`)

# Client Facade, Ports/Adapters, and Telemetry Specification

## Purpose

Defines the primary composition root and unified developer facade (`ArodonataClient`), hexagonal architectural ports (`ApiPort`, `CachePort` composed of `DomainCachePort`, `SidCachePort`, `SyncStatePort`, `ObjectCachePort`, `ServiceCachePort`, `AssetCachePort`, `TopologyCachePort`, and `RulebaseCachePort`, plus `LockPort`, `AuthProvider`, `GatewayCliPort`, `GatewayTransportPort`, `SshHostKeyVerifier`, and `RulebaseRefreshPort`), adapters (`AMgmtClient`), shared core primitives and sentinel UIDs, `contextvars`-aware session and object mutation methods, gateway topology and repository script facades, change-report and API-reference integration, and provider-agnostic OpenTelemetry instrumentation (`@traced`, `span_attrs`).

## Requirements

### Requirement: Hexagonal Composition Root and Lifecycle Management

**ID**: REQ-CLIENT-001\
**Intent**: Provide a single client entry point that owns default SQLite lifecycle, drains background tasks, and cleans up sessions deterministically.\
**Non-goals**: Underlying SQL schema migration (`REQ-CACHE-001`) or transport TLS pinning (`REQ-TRANS-002`).

`ArodonataClient` SHALL serve as the unified composition root wiring `ApiPort` (`AMgmtClient`), `CachePort`, and `LockPort` into core domain services, defaulting `engine=None` to an auto-owned in-memory SQLite engine (`sqlite+aiosqlite:///:memory:`) and cleaning up sessions, background tasks, and owned engines deterministically on `close()` / `__aexit__()`.

#### Scenario: SCN-CLIENT-001-1 — Context manager initializes database and drains or cancels background work on close

- **WHEN** `async with ArodonataClient(...) as client:` enters and exits
- **THEN** `__aenter__` SHALL initialize the cache schema (and schedule startup session cleanup if static credentials are present)
- **AND** `__aexit__` (`close()`) SHALL cancel running background warm-up tasks immediately, drain startup cleanup tasks up to the grace period, and close `AMgmtClient`
- **AND** it SHALL dispose of the SQLAlchemy engine ONLY if `client` auto-created it from `engine=None`

#### Scenario: SCN-CLIENT-001-2 — Automatic logout policy on client close

- **WHEN** `client.close(logout=None)` is called
- **THEN** the client SHALL automatically log out active Check Point sessions when it auto-created an in-memory engine (`engine=None`)
- **AND** it SHALL preserve cached read-only sessions in the database when an external persistent engine was supplied

### Requirement: Single-Flight Background Object and Service Cache Warm-Up

**ID**: REQ-CLIENT-002\
**Intent**: Warm domain object and service caches asynchronously without spawning duplicate tasks or leaking unhandled task exceptions.\
**Non-goals**: Foreground synchronous/streaming refresh coordination (`REQ-CACHE-004`, `REQ-CACHE-005`).

`ArodonataClient.start_object_cache_warmup()` SHALL coalesce concurrent in-flight background warm-up calls sharing the same 6-tuple flight key `(mgmt_name, domains, types, include_global, include_services, mode == "force")` (so `"force"` runs never coalesce with `"smart"`), handle failures with `sid`-redacted structured logging without unretrieved asyncio task warnings, and expose status via `get_warmup_status()`.

#### Scenario: SCN-CLIENT-002-1 — Concurrent warm-up calls for the same domain coalesce into one task

- **GIVEN** an in-flight warm-up task started for `(mgmt_name="mds1", domains=["Corp"], include_services=True)`
- **WHEN** `client.start_object_cache_warmup(mgmt_name="mds1", domains=["Corp"], include_services=True)` is called again while the first task is running
- **THEN** it SHALL return the existing in-flight task rather than spawning duplicate concurrent refreshes
- **AND** `client.get_warmup_status(mgmt_name="mds1")` SHALL report `"Corp"` as `"running"` until completion

#### Scenario: SCN-CLIENT-002-2 — Fire-and-forget warm-up failure logs redacted warning without unretrieved exception

- **GIVEN** a caller schedules `client.start_object_cache_warmup(mgmt_name="mds1", domains=["UnreachableCMA"])` without awaiting the returned `asyncio.Task`
- **WHEN** the background refresh raises an error
- **THEN** the client SHALL record the `sid`-redacted failure in `get_warmup_status()` and emit a structured `WARNING` log
- **AND** garbage collection SHALL produce zero `"Task exception was never retrieved"` warnings

### Requirement: Typed Read Facade and Domain Invalidation

**ID**: REQ-CLIENT-003\
**Intent**: Expose typed Pydantic v2 getters honoring `WriteSession` overlays and immediate cache invalidation after publish.\
**Non-goals**: Low-level Check Point pagination (`REQ-TRANS-006`) or search query classification (`REQ-CACHE-013`).

`ArodonataClient` SHALL expose typed getters (`get_domains`, `get_gateways`, `get_hosts`, `get_networks`, `get_address_ranges`, `get_dns_domains`, `get_groups`, `get_objects`, `get_services`, `get_object_by_uid`) with `cache_mode`/`cache_ttl`, snapshot rulebase getters (`get_access_rules`, `get_nat_rules`, `get_https_rules`, `get_threat_rules`), apply `WriteSession` overlays, and invalidate domain freshness on publish.

#### Scenario: SCN-CLIENT-003-1 — Read helpers reflect active WriteSession overlay via contextvars

- **WHEN** `await client.get_hosts(mgmt_name, domain)` or `await client.get_services(mgmt_name, domain)` runs inside `async with client.write_session(mgmt_name, domain):`
- **THEN** the returned list SHALL include objects created or updated in that `WriteSession` and exclude deleted objects
- **AND** shared database cache rows SHALL remain unmodified until `publish`

#### Scenario: SCN-CLIENT-003-2 — Publish via api_call invalidates domain freshness memos

- **WHEN** a `WriteSession` publishes or `await client.api_call(mgmt_name, "publish", domain=domain)` succeeds
- **THEN** `client.invalidate_domain(mgmt_name, domain)` SHALL be invoked automatically so the next `"smart"` or `"smart-fast"` read re-checks the domain head even within `cache_ttl`

### Requirement: Policy Package Catalog and Targeted Package Rulebase Facade Methods

**ID**: REQ-CLIENT-004\
**Intent**: Give SDK consumers fast targeted package and single-package rulebase access without full-domain scans.\
**Non-goals**: Cross-package full-domain `locate_rules` indexing (`REQ-RULE-003`, `REQ-RULE-004`).

`ArodonataClient` SHALL expose traced async facade methods `refresh_policy_packages(...)` and `refresh_package_rulebase(...)` in addition to `get_policy_packages(...)` and `get_package_rulebase(...)`, enabling targeted catalog and single-package rulebase queries without full-domain rulebase or bulk host scans.

#### Scenario: SCN-CLIENT-004-1 — Consumer refreshes policy packages and single package access sections via facade

- **WHEN** a consumer calls `await client.get_policy_packages("mds1", "Corp", cache_mode="smart")` and `await client.get_package_rulebase("mds1", "Corp", "Corp_Pkg", rulebase_type="access", cache_mode="smart")`
- **THEN** `ArodonataClient` SHALL return the domain's `PolicyPackageInfo` catalog and the numbered `PackageRulebase` for `"Corp_Pkg"`
- **AND** it SHALL execute zero full-domain NAT/HTTPS/Threat rulebase syncs or full-domain `show-hosts` downloads

### Requirement: Entity Lookup, Group Expansion, and Composite Identifier Resolution

**ID**: REQ-CLIENT-005\
**Intent**: Allow consumers to locate and expand objects, services, groups, and cluster/VSX assets uniformly by UID, name, or composite ID.\
**Non-goals**: Cross-domain disambiguation when `domain=None` (`REQ-CLIENT-006`).

`ArodonataClient.find_object()`, `ArodonataClient.get_group_members()`, `SearchService.search_objects()`, and `SearchService.query_objects()` SHALL resolve entities across `arodonata_objects`, `arodonata_services`, and `arodonata_assets` by raw `name`/`uid`, UID composite `id` (`"{mgmt_name}:{domain_name}:{uid}"`), or human-readable composite IDs (`object_id`, `service_id`, `asset_id` formatted as `"{mgmt_name}:{domain_name}:{name}"`).

#### Scenario: SCN-CLIENT-005-1 — find_object and get_group_members resolve across objects, services, and assets by UID, name, or composite ID

- **WHEN** `await client.find_object(mgmt_name, domain, name_or_uid)` or `await client.get_group_members(mgmt_name, domain, group_name_or_uid)` is called
- **AND** the target is a raw UID, object name, or composite ID (`"mds:General:hWebHost"`, `"mds:General:Cluster01"`, `"mds:VSX:VSX-Cluster-01"`)
- **THEN** `find_object` SHALL look up the target across `arodonata_objects`, `arodonata_services`, and `arodonata_assets` returning `CPObject | CPService | Asset | None` with composite IDs populated
- **AND** `get_group_members` SHALL expand direct and recursive members of a network group, `service-group`, or cluster/VSX parent asset (including cross-domain Virtual Systems) from cache

#### Scenario: SCN-CLIENT-005-2 — Structured query_objects and describe_objects expose composite ID fields

- **WHEN** `await client.describe_objects()` or `await client.query_objects(...)` is called
- **THEN** `describe_objects()` SHALL list `id`, `object_id`, `service_id`, `asset_id`, `parent_id`, and `parent_asset_id` among filterable fields
- **AND** `query_objects()` SHALL include those composite fields on returned items

### Requirement: Cache-Only Cross-Domain Entity Lookup and Ambiguity Refusal

**ID**: REQ-CLIENT-006\
**Intent**: Keep unqualified cross-domain lookups fast, strictly local to cache, and safe against multi-domain name collisions.\
**Non-goals**: Explicit-domain lookups (`REQ-CLIENT-005`).

`ArodonataClient.find_object()` and `ArodonataClient.get_group_members()` SHALL require a non-empty target (`ValidationError` on blank input); when `domain` is `None` (not a `mgmt:domain:key` composite ID), multi-domain MDS (`> 1` non-global cached domains) SHALL run strictly cache-only (`cache_mode="cache"`, `include_global=True`) while single-domain SMC or cold caches MAY probe `show-domains` when `cache_mode != "cache"`, raising `AmbiguousObjectError` on multi-domain collisions.

#### Scenario: SCN-CLIENT-006-1 — Blank target identifier rejected immediately

- **WHEN** `client.find_object(mgmt_name, domain, "")` or `client.get_group_members(mgmt_name, domain, "   ")` is called
- **THEN** the method SHALL raise `ValidationError` immediately without scanning cached or remote domains

#### Scenario: SCN-CLIENT-006-2 — Cross-domain lookup enforces MDS cache-only guard with Global visibility and raises AmbiguousObjectError on multi-domain collision

- **WHEN** `await client.find_object(mgmt_name, None, name_or_uid)` or `await client.get_group_members(mgmt_name, None, group_name_or_uid)` runs without a domain
- **THEN** on multi-domain MDS (`> 1` non-global cached domains), it SHALL search cached tables including `"Global"` (`cache_mode="cache"`) with zero remote logins or syncs (while single-domain SMC or cold caches MAY probe `show-domains` when `cache_mode != "cache"`)
- **AND** it SHALL return the match if unique to one domain, or raise `AmbiguousObjectError` listing candidate domains and composite IDs if multiple domains match

### Requirement: Context-Aware Write Sessions and Isolated Object Mutation Helpers

**ID**: REQ-CLIENT-007\
**Intent**: Guarantee atomic, isolated write sessions with read-your-own-writes overlays and automatic rollback on cancellation or error.\
**Non-goals**: Declarative multi-action CPCRUD plans (`REQ-CPCRUD-010`, `REQ-CPCRUD-011`).

`ArodonataClient` SHALL provide `contextvars`-aware session and mutation helpers (`write_session`, `auth_context`, `add_object`, `set_object`, `delete_object`), auto-wrapping standalone mutations in an isolated write session, stripping secret fields from `SessionOverlay`, and redacting secrets in `ApiCallResult`.

#### Scenario: SCN-CLIENT-007-1 — Context manager write_session publishes on success and discards on exception

- **WHEN** `async with client.write_session(mgmt_name, domain, auth=admin_auth)` is entered
- **THEN** it SHALL open an isolated write session bound to `contextvars` so nested mutations and reads share its SID and `SessionOverlay`
- **AND** secret request keys (`one-time-password`, `shared-secret`, `password`, `api-key`) SHALL be stripped from cached `raw_data`
- **AND** clean exit SHALL auto-publish (discarding before logout if `publish` returns `success=False`), and any unhandled `BaseException` (including `asyncio.CancelledError`) SHALL shield `discard` and `logout_sid`

#### Scenario: SCN-CLIENT-007-2 — Standalone object mutation helpers never dirty the shared read-only SID cache

- **WHEN** `await client.add_object(...)`, `await client.set_object(...)`, or `await client.delete_object(...)` runs outside `write_session()` without an explicit `sid`
- **THEN** it SHALL execute inside a dedicated isolated session (never using the shared `arodonata_sid_cache` session)
- **AND** `ApiCallResult.__repr__()` SHALL redact `sid` and secret payload fields

### Requirement: Gateway Topology Synchronization, Route Collection, Reconciliation, and Annotation Facade

**ID**: REQ-CLIENT-008\
**Intent**: Expose gateway topology, live SSH/CPRID route collection, diagnostics, reconciliation, and IPAM exports directly on `ArodonataClient`.\
**Non-goals**: Detailed topology extraction and LPM matching rules (`REQ-TOPO-001`..`REQ-TOPO-018`).

`ArodonataClient` SHALL accept optional `gateway_cli` (`GatewayCliPort` or async callback), expose `topology_service`, and provide traced async methods (`refresh_topology`, `stream_refresh_topology`, `collect_gateway_routes`, `get_gateway_topology`, `get_topology_diagnostics`, `reconcile_gateway_topology`, `upsert_topology_annotations`, `get_topology_annotations`, `delete_topology_annotations`, `export_topology_prefixes`).

#### Scenario: SCN-CLIENT-008-1 — Host application injects SSH callback and reconciles gateway routes via ArodonataClient

- **GIVEN** `ArodonataClient(settings, gateway_cli=ssh_exec_fn)`
- **WHEN** the host calls `collect_gateway_routes(mgmt_name="mds1", domain="Corp", gateways=["gw-01"])` and `reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", gateways=["gw-01"], check_policy=True)`
- **THEN** `ArodonataClient` SHALL invoke `ssh_exec_fn` for `"gw-01"` and persist parsed routes into `arodonata_gateway_topology`
- **AND** it SHALL return a `TopologyReconciliationReport` detailing discrepancies across SmartConsole topology, live routes, and gateway-targeted policy rules

#### Scenario: SCN-CLIENT-008-2 — Pipelined collection in one domain runs concurrently with script provisioning in another domain

- **WHEN** `collect_gateway_routes(mgmt_name="mds1", domain="DomainA", cprid_script_mode="repository")` runs concurrently with `ensure_route_collection_script("mds1", "DomainB")`
- **THEN** both operations SHALL maintain isolated session contexts without `WriteSession` `contextvars` bleed or cross-domain lock blocking

#### Scenario: SCN-CLIENT-008-3 — Topology facade methods forward targeting, script override, annotation, and export parameters

- **WHEN** callers invoke `refresh_topology(..., gateways=..., collect_routes=...)`, `stream_refresh_topology(...)`, or `collect_gateway_routes(..., cprid_script_mode=..., repository_script_name=..., repository_script_args_fn=...)`
- **AND** callers invoke `get_gateway_topology(...)`, `get_topology_diagnostics(...)`, `reconcile_gateway_topology(..., check_policy=...)`, annotation helpers, or `export_topology_prefixes(...)`
- **THEN** `ArodonataClient` SHALL trace and forward all parameters to `topology_service` (`TopologyService`) and return the corresponding typed Pydantic models

### Requirement: Affected Gateway Candidate Discovery Facade

**ID**: REQ-CLIENT-009\
**Intent**: Provide a clean, traced client method for finding affected Check Point gateways and policy packages for traffic flows.\
**Non-goals**: Underlying LPM, confidence-delta, and policy-inference matching algorithms (`REQ-TOPO-011`..`REQ-TOPO-014`).

`ArodonataClient` SHALL expose traced async `find_affected_gateways(sources, destinations, ..., min_confidence=..., include_standby=..., include_policy_inferred=..., source_types=..., include_annotations=...)` delegating to `topology_service` and returning ranked `AffectedGatewayCandidate` Pydantic models.

#### Scenario: SCN-CLIENT-009-1 — Consumer resolves affected gateways and policy packages via ArodonataClient

- **WHEN** `await client.find_affected_gateways(sources=["10.1.1.10"], destinations=["10.2.2.20"], mgmt_name="mds1", include_policy_inferred=True, cache_mode="smart")` is called
- **THEN** `ArodonataClient` SHALL synchronize topology according to `cache_mode`
- **AND** it SHALL return ranked `AffectedGatewayCandidate` models with `mgmt_name`, `domain_name`, `gateway_id`, `gateway_asset_id`, `installed_access_policy`, `policy_packages`, and `access_layers`
- **AND** each candidate SHALL populate `confidence`, `is_standby_path`, `confidence_factors`, `warnings`, and `matched_flows`

#### Scenario: SCN-CLIENT-009-2 — Consumer filters affected gateway candidates to static topology sources without annotations

- **WHEN** `await client.find_affected_gateways(sources, destinations, mgmt_name="mds1", source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False)` is called
- **THEN** `ArodonataClient` SHALL return the static-only `AffectedGatewayCandidate` list without triggering full-domain NAT/HTTPS/Threat rulebase syncs or full-domain `show-hosts` downloads

### Requirement: Script Repository Read, Check, Ensure, and Delete Facade

**ID**: REQ-CLIENT-010\
**Intent**: Manage Check Point repository scripts idempotently across read-only checks and isolated write provisioning.\
**Non-goals**: Executing repository scripts against gateway targets (`REQ-CLIENT-012`) or route-script defaults (`REQ-CLIENT-011`).

`ArodonataClient` SHALL expose traced async methods `get_repository_script`, `list_repository_scripts`, `check_repository_script`, `ensure_repository_script`, and `delete_repository_script`—decoding plaintext or Base64 `"script-body"` payloads—using shared read-only sessions for reads/checks and isolated write sessions (omitting `"repository-script"` from `SessionOverlay`) only when creation, modification, or deletion is required.

#### Scenario: SCN-CLIENT-010-1 — Read-only script check and zero-write fast path in ensure_repository_script

- **GIVEN** `"arodonata-collect-routes-v1"` already exists in `"Corp"` with matching normalized line endings (`\r\n` -> `\n`, stripped trailing whitespace) and matching explicit metadata (`comments`, `color`, `tags`)
- **WHEN** `check_repository_script` or `ensure_repository_script(mgmt_name, "arodonata-collect-routes-v1", expected_body, domain="Corp")` runs
- **THEN** the inspection SHALL run strictly read-only over cached read-only sessions without opening a `WriteSession` or calling `publish`
- **AND** `ensure_repository_script` SHALL return `EnsureRepositoryScriptResult(action="unchanged")`

#### Scenario: SCN-CLIENT-010-2 — Missing or outdated script created or updated without SessionOverlay pollution

- **GIVEN** a repository script that is absent, differs in body, or has mismatched explicit `comments`/`color`/`tags`
- **WHEN** `ensure_repository_script(mgmt_name, script_name, script_body, domain="Corp")` runs standalone or inside an active `WriteSession`
- **THEN** standalone calls SHALL open an isolated `WriteSession`, execute `add-repository-script` or `set-repository-script`, publish and invalidate `"Corp"`, and return `action="created"` or `"updated"`
- **AND** active `WriteSession` calls SHALL reuse the caller's session without auto-publishing or polluting `SessionOverlay` object caches

#### Scenario: SCN-CLIENT-010-3 — Permission error during script check or provisioning raises RepositoryScriptPermissionError

- **GIVEN** an administrator lacking `manage-repository-scripts: write` or `publish-sessions` privileges
- **WHEN** `ensure_repository_script` or `delete_repository_script` is invoked
- **THEN** `ArodonataClient` SHALL discard any uncommitted session cleanly
- **AND** it SHALL raise `RepositoryScriptPermissionError` carrying `mgmt_name`, `domain_name`, `script_ref`, and `operation` without exposing `sid` or credentials

#### Scenario: SCN-CLIENT-010-4 — Base64-encoded script-body from Check Point R82 show-repository-script decodes cleanly without false outdated drift

- **GIVEN** Check Point `show-repository-script` returns Base64-encoded script text inside the `"script-body"` field (rather than `"script-body-base64"`) for an up-to-date repository script
- **WHEN** `get_repository_script`, `check_repository_script`, or `ensure_repository_script` inspects that script
- **THEN** `RepositoryScript.script_body` SHALL decode the Base64 payload to UTF-8 text without corrupting plaintext scripts
- **AND** `check_repository_script` SHALL report `matches_expected=True` and `ensure_repository_script` SHALL return `action="unchanged"` without opening a `WriteSession`

### Requirement: Route-Collection Repository Script Convenience Helpers

**ID**: REQ-CLIENT-011\
**Intent**: Standardize checking and provisioning the canonical route-collection script using configured settings defaults.\
**Non-goals**: Arbitrary custom script provisioning (`REQ-CLIENT-010`) or execution (`REQ-CLIENT-012`).

`ArodonataClient` SHALL expose `check_route_collection_script` and `ensure_route_collection_script` helpers wrapping `check_repository_script` and `ensure_repository_script` with `settings.cprid_repository_script_name` (or an explicit `script_name` override) and the canonical route-collection repository script body.

#### Scenario: SCN-CLIENT-011-1 — Host application checks and provisions the canonical route-collection script

- **WHEN** a host application calls `await client.check_route_collection_script("mds1", "Corp")` followed by `await client.ensure_route_collection_script("mds1", "Corp")`
- **THEN** `ArodonataClient` SHALL check and provision the canonical route-collection script body in `"Corp"` using `settings.cprid_repository_script_name` (default `"arodonata-collect-routes-v1"`)

### Requirement: Universal Application-Agnostic Repository Script Execution Facade

**ID**: REQ-CLIENT-012\
**Intent**: Allow downstream applications to run any pre-approved Check Point repository script via `run-script` with non-read-only sessions.\
**Non-goals**: Route-collection fallback policies (`REQ-TOPO-008`) or inline one-time script execution.

`ArodonataClient` SHALL expose traced async `run_repository_script(mgmt_name, script_name_or_uid, targets, *, domain=None, args=None, comments=None, timeout=None, script_timeout=None)` sending `run-script` with `script-type="repository"` and caller-supplied `args` verbatim (`str`) or space-joined (`Sequence[str]`) over a dedicated non-read-only session (or active `WriteSession`) without `publish` or `discard`.

#### Scenario: SCN-CLIENT-012-1 — Universal execution forwards application script name, targets, and args verbatim

- **WHEN** `await client.run_repository_script("mds1", "app-custom-diag", ["gw-01", "gw-02"], domain="Corp", args=["--mode", "fast"])` (or `args="--mode fast"`) is called
- **THEN** `ArodonataClient` SHALL invoke `run-script` with `{"script-name": "app-custom-diag", "script-type": "repository", "targets": ["gw-01", "gw-02"], "args": "--mode fast"}` (omitting `"script"` and `"script-base64"`, or passing `"uid"` for UUID targets)
- **AND** it SHALL poll `show-task`, Base64-decode per-target outputs into `RepositoryScriptExecutionOutcome`, and inject zero route-collection or VSX logic

#### Scenario: SCN-CLIENT-012-2 — Execution outside WriteSession uses a non-read-only session without publish or discard

- **WHEN** `run_repository_script` runs outside an active `WriteSession`
- **THEN** it SHALL authenticate a dedicated non-read-only session (`read_only=False`), execute `run-script` and `show-task`, and log out cleanly without calling `publish` or `discard`
- **AND** it SHALL never reuse the shared read-only `arodonata_sid_cache` session

#### Scenario: SCN-CLIENT-012-3 — Missing script or read-only session denial maps to typed script exceptions

- **WHEN** Check Point rejects `run-script` because the script is absent or because the caller lacks `run-repository-script` (or authenticated with `read-only: true`)
- **THEN** `run_repository_script` SHALL raise `RepositoryScriptNotFoundError` or `RepositoryScriptPermissionError` respectively without falling back to inline `"one time"` script execution

### Requirement: Coordinator-Delegated Cold-Cache Rulebase Warming in Client Change Reports

**ID**: REQ-CLIENT-013\
**Intent**: Route cold-cache rulebase warming during `ArodonataClient` change reports through `DomainSyncCoordinator` locks and sync stamps.\
**Non-goals**: Standalone `collect_change_report()` in-memory fallback (`REQ-REPORT-003`).

`ArodonataClient.collect_change_report()` and `ArodonataClient.build_change_report()` SHALL wire cold-cache rulebase placement fallback through `ArodonataClient.refresh_rulebases(..., mode="smart")` so any rulebase cache population triggered during report generation obeys `DomainSyncCoordinator` distributed locks, dirty-session checks, and `DomainSyncState` stamps.

#### Scenario: SCN-CLIENT-013-1 — Cold-cache report collection via ArodonataClient warms rulebase through coordinator

- **GIVEN** a session with rule changes on a domain whose `arodonata_rulebase_*` cache is empty and no `OwnedSession` handled placement
- **WHEN** `await client.collect_change_report(scopes)` runs
- **THEN** `ArodonataClient` SHALL invoke `refresh_rulebases(mgmt_name=mgmt_name, domains=[domain_name], mode="smart")` via `DomainSyncCoordinator` rather than performing an unlocked direct `replace_domain_rulebase` write

### Requirement: Client Facade API Reference Introspection with Management Version Inference

**ID**: REQ-CLIENT-014\
**Intent**: Infer target Check Point API versions automatically from configured management servers during API schema discovery and validation.\
**Non-goals**: Underlying offline API reference index behavior (`REQ-APIREF-001`..`REQ-APIREF-004`).

`ArodonataClient` SHALL expose `api_reference` (`ApiReferenceEngine`) and convenience methods `search_api_commands(...)`, `describe_api_command(...)`, and `validate_api_payload(...)`, automatically inferring target API `version` when `version=None` from `mgmt_name` (or the sole configured server's `api_version`), falling back to the index's `latest` version (`"v2.2"`).

#### Scenario: SCN-CLIENT-014-1 — Client facade infers target API version from configured management server

- **GIVEN** an `ArodonataClient` where `"corp-mds"` is configured with `api_version="1.9"`
- **WHEN** `client.describe_api_command("add-interface", mgmt_name="corp-mds")` is called with `version=None`
- **THEN** `ArodonataClient` SHALL resolve `version="v1.9"` automatically from `"corp-mds"` settings and return the `v1.9`-filtered schema for `add-interface`

### Requirement: Provider-Agnostic OpenTelemetry Instrumentation and Secret Redaction

**ID**: REQ-CLIENT-015\
**Intent**: Provide host-controlled OpenTelemetry tracing across client operations while ensuring secrets and SIDs never enter telemetry spans.\
**Non-goals**: `ARODONATA_TRACE_MODULES` settings parsing (`REQ-CONFIG-007`).

All major client, transport, login, lock, cache, and CPCRUD entry points SHALL be decorated with `@traced` and attach `arodonata.*`-namespaced span attributes (`span_attrs`) while recursively sanitizing mappings, nested lists/tuples, and chained exception causes (`__cause__` and `__context__`) so credentials, API keys, or unredacted session SIDs are never recorded.

#### Scenario: SCN-CLIENT-015-1 — Span attributes omit None values and never expose secrets

- **WHEN** `span_attrs(**attrs)` runs inside a `@traced` operation or an exception with a chained `__cause__` / `__context__` is recorded on a span
- **THEN** non-`None` attributes SHALL be recorded under `arodonata.<key>` with recursive secret and `sid` redaction across mappings, lists, and chained exception messages
- **AND** `@traced` and `span_attrs` SHALL operate as a zero-overhead no-op when no `TracerProvider` is configured by the host application

### Requirement: Domain Events and Framework-Agnostic SSE Stream Adapter

**ID**: REQ-CLIENT-016\
**Intent**: Convert internal async `DomainEvent` generators (`SyncProgressEvent`, `CPCRUDEvent`, `StagedSessionEvent`) into standards-compliant Server-Sent Events cleanly.\
**Non-goals**: HTTP framework routing (Starlette/FastAPI `StreamingResponse` wiring belongs to host applications).

`arodonata.core.events` and `arodonata.adapters.sse` SHALL define typed Pydantic v2 `DomainEvent` subclasses (`SyncProgressEvent`, `CPCRUDEvent`, `StagedSessionEvent`) and convert async event streams via `to_sse_event()` and `stream_as_sse()` into `SSEEvent` payloads formatted as `event:` / `data:` / `id:` wire strings.

#### Scenario: SCN-CLIENT-016-1 — Domain events serialize to SSEEvent and wire-formatted SSE chunks

- **WHEN** `to_sse_event(event)` or `stream_as_sse(events)` processes `SyncProgressEvent`, `CPCRUDEvent`, or `StagedSessionEvent` instances
- **THEN** `to_sse_event()` SHALL map `event.event_type` to `SSEEvent.event` and serialize `model_dump(mode="json")` into `SSEEvent.data`
- **AND** `SSEEvent.encode()` / `stream_as_sse()` SHALL emit wire-format `event:` / `data:` chunks terminated by blank lines without owning HTTP server state

### Requirement: Extended Client Lifecycle, Streaming, Staged Session, and Service Properties Facade

**ID**: REQ-CLIENT-017\
**Intent**: Document and verify the full `ArodonataClient` facade surface so consumers rely on stable top-level methods and service accessors.\
**Non-goals**: Detailed semantics of underlying services covered in domain specs.

`ArodonataClient` SHALL expose full lifecycle, context, streaming, search, rulebase, reporting, staged-session, CLI, and API-reference methods alongside typed service properties (`db`, `cache`, `lock_port`, `api`, `amgmt`, `cpcrud`, `topology_service`, `script_service`, `api_reference`) delegating cleanly to their backing ports and domain services.

#### Scenario: SCN-CLIENT-017-1 — ArodonataClient exposes full public method and service-accessor contract

- **WHEN** a caller initializes `ArodonataClient` and inspects its service properties (`db`, `cache`, `lock_port`, `api`, `amgmt`, `cpcrud`, `topology_service`, `script_service`, `api_reference`)
- **AND** invokes `initialize()`, `user_context()`, `create_dedicated_session()`, `logout_sid()`, `invalidate_domain()`, `refresh_*`/`stream_refresh_*`, `search_objects()`, `get_cache_status()`, `get_layer_rulebase()`, `locate_rules()`, `filter_rulebase()`, `build_change_report_from_plan()`, `render_change_report()`, `publish_staged_session()`, `stream_publish_staged_session()`, `discard_staged_session()`, `set_gateway_cli()`, and `ensure_api_reference()`
- **THEN** all facade methods and service accessors SHALL resolve cleanly and delegate to their backing ports and services

### Requirement: Hexagonal Layer Boundaries, Segregated Cache Ports, and Shared Core Primitives

**ID**: REQ-CLIENT-018\
**Intent**: Enforce strict hexagonal import isolation, Interface Segregation on `CachePort`, and DRY core primitives and Check Point sentinel definitions.\
**Non-goals**: Behavioral changes to Management API pagination or cache schema migrations.

Hexagonal layers (`core`, `adapters`, `cpcrud`, `rulebase`, `reports`, `mcp`) SHALL obey AST-verified import boundaries, `CachePort` SHALL compose eight `@runtime_checkable` ISP sub-protocols matched to service consumers alongside `RulebaseRefreshPort`, and `arodonata.core.primitives` / `arodonata.core.models.sentinels` SHALL provide shared primitives and Check Point sentinel UIDs with backward-compatible re-exports.

#### Scenario: SCN-CLIENT-018-1 — Hexagonal layer import boundaries are enforced via AST across core, adapters, cpcrud, rulebase, reports, and mcp

- **WHEN** an AST boundary scan inspects every import statement (including relative, lazy, and `TYPE_CHECKING` imports) in `core`, `adapters`, `cpcrud`, `rulebase`, `reports`, and `mcp`
- **THEN** `core` SHALL have zero imports from `arodonata.adapters`, `arodonata.client`, `arodonata.mcp`, `arodonata.cpcrud`, `arodonata.reports`, `arodonata.rulebase`, `arodonata.testing`, `cpapi`, `aiohttp`, `sqlalchemy`, `sqlmodel`, `asyncpg`, or `aiosqlite`
- **AND** `adapters` SHALL not import `arodonata.client`, `arodonata.mcp`, `arodonata.cpcrud`, `arodonata.reports`, `arodonata.rulebase`, or `arodonata.testing`
- **AND** `cpcrud` SHALL not import `arodonata.adapters` or `arodonata.client`, `rulebase` SHALL not import `arodonata.cpcrud`, `arodonata.adapters`, or `arodonata.client`, `reports` SHALL not import `arodonata.adapters`, `arodonata.client`, `arodonata.mcp`, or `arodonata.testing`, and `mcp` SHALL not import `arodonata.adapters` or `arodonata.testing`

#### Scenario: SCN-CLIENT-018-2 — CachePort composes eight runtime-checkable ISP sub-protocols and RulebaseRefreshPort decouples TopologyService

- **WHEN** `SqlCacheAdapter`, `RulebaseRefreshService`, and narrowed service consumers (such as `AssetRefreshService`) are inspected at runtime
- **THEN** `SqlCacheAdapter` SHALL satisfy all eight `@runtime_checkable` sub-protocols (`DomainCachePort`, `SidCachePort`, `SyncStatePort`, `ObjectCachePort`, `ServiceCachePort`, `AssetCachePort`, `TopologyCachePort`, `RulebaseCachePort`) and `CachePort`
- **AND** `RulebaseRefreshService` SHALL satisfy `RulebaseRefreshPort`, consumers narrowed to a sub-protocol SHALL accept minimal sub-port doubles, and `TopologyService` constructed without `rulebase_refresh` SHALL log a warning and return cold package snapshots without failing

#### Scenario: SCN-CLIENT-018-3 — Canonical Check Point sentinels and core primitives resolve UID c476 as Policy Targets and preserve strict mask validation

- **WHEN** callers evaluate `arodonata.core.models.sentinels`, `arodonata.core.primitives`, legacy re-export paths, and strict CPCRUD `normalize_mask_length(..., strict=True)`
- **THEN** UID `6c488338-8eec-4103-ad21-cd461ac2c476` SHALL map strictly to `Policy Targets` (`type="Global"`) rather than `Drop`, and all moved helpers (`parse_cp_publish_timestamp`, `update_overlay_from_command`, `extract_policy_packages`, `PolicyPackageInfo`, sentinel normalizers) SHALL retain object identity at legacy import paths
- **AND** `mask_to_prefix_len` SHALL validate contiguous netmasks (accepting integral floats such as `24.0` and hostmasks only with `allow_hostmask=True`), while desired CPCRUD specs with invalid `mask_length4` or `subnet_mask` SHALL raise `ValidationError`

### Requirement: SSE Control Field Sanitization Against Frame Injection

**ID**: REQ-CLIENT-019\
**Intent**: Prevent CR/LF/NUL injection and SID leakage in SSE wire `id:` and `event:` headers.\
**Non-goals**: Multiline JSON `data:` payload serialization (`REQ-CLIENT-016`).

`SSEEvent.encode()` SHALL strip CR, LF, and NUL control characters from `id` and `event` header fields and apply SID redaction to `event` before formatting SSE wire frames.

#### Scenario: SCN-CLIENT-019-1 — SSEEvent.encode strips newlines/NUL from id and event and redacts SIDs in event

- **GIVEN** an `SSEEvent` or `to_sse_event(..., event_id=...)` input whose `id` or `event` contains `\r`, `\n`, `\x00`, or an embedded SID pattern
- **WHEN** `encode()` formats the SSE wire frame
- **THEN** the emitted frame SHALL contain zero injected `data:`/`event:` lines and SHALL scrub any SID pattern from both `id:` and `event:` headers

### Requirement: Extended Secret Redaction, Shielded Write-Session Cancellation, and Script Unsupported Error Handling

**ID**: REQ-CLIENT-020\
**Intent**: Prevent secret leakage in key-value and DB URL diagnostics, guarantee clean discard on write-session cancellation or pre-send publish failure, rollback standalone mutations cleanly, and surface unsupported script-repository responses explicitly.\
**Non-goals**: SSE wire frame formatting (`REQ-CLIENT-019`) or CLI logging configuration (`REQ-AIBUILD-003`).

`redact_sid()` SHALL mask key=value secrets and URL passwords, write-session lifecycle helpers SHALL shield discard/logout while propagating `CancelledError`/`ServerIdentityError`, standalone `_mutate_object()` SHALL discard on failure, and `ScriptRepositoryService` SHALL scrub active SIDs and map unsupported script responses cleanly.

#### Scenario: SCN-CLIENT-020-1 — Extended key-value/URL secret redaction, shielded write-session cancellation/discard, and standalone mutation rollback

- **GIVEN** text containing `password=...`/`api_key=...`/`secret=...` or `scheme://user:pass@host` URLs, a write session experiencing `CancelledError` or pre-send `publish` `TransportError`, or a standalone `_mutate_object()` failure
- **WHEN** `redact_sid()`, `run_write_session_lifecycle()`, or `_mutate_object()` executes
- **THEN** key-value and URL credentials SHALL be redacted consistently, cancellations and identity errors SHALL propagate after shielded discard/logout, and failed `_mutate_object()` calls SHALL execute `discard` without leaving dirty server state

#### Scenario: SCN-CLIENT-020-2 — Unsupported repository-script classification and active write-session SID scrubbing

- **GIVEN** a Check Point server returning an unsupported repository-script error on `show-repository-scripts` / `show-repository-script`, or an active `WriteSession` whose SID appears in `ScriptRepositoryService` errors or `RepositoryScriptStatus.error`
- **WHEN** `get_repository_script()`, `list_repository_scripts()`, `check_repository_script()`, `ensure_repository_script()`, or route script execution runs
- **THEN** unsupported errors SHALL map to `RepositoryScriptUnsupportedError`, `RouteCollectionService` SHALL handle fallback cleanly, and active `WriteSession` SIDs SHALL be scrubbed everywhere including `RepositoryScriptStatus.error`

### Requirement: Lazy MCP Package Exports, Script WriteSession Forwarding, and Staged Facade Parity

**ID**: REQ-CLIENT-021\
**Intent**: Keep base SDK imports working without `[mcp]` and keep facade session/baseline forwarding consistent across client layers.\
**Non-goals**: Moving MCP server symbols out of `arodonata.mcp` or changing staged session retention limits (`REQ-CPCRUD-011`).

Top-level `import arodonata` MUST succeed in base installations lacking the optional `[mcp]` dependencies and expose MCP helpers lazily with a clear `ImportError` when `[mcp]` is missing. Repository script CRUD/read calls MUST forward active `WriteSession` `sid` and `server_ip` to `ApiPort`, and `ArodonataClient` staged-session publish methods MUST forward `baseline_readable`, `baseline_session_uid`, and `baseline_published_at`.

#### Scenario: SCN-CLIENT-021-1 — Base package import succeeds without optional mcp dependencies

- **GIVEN** an environment with base `arodonata` installed and `mcp`/`starlette` absent
- **WHEN** caller code executes `import arodonata` and uses `ArodonataClient`
- **THEN** the import SHALL succeed without `ModuleNotFoundError`
- **AND** accessing an MCP export on `arodonata` without `[mcp]` installed SHALL raise a clear `ImportError` mentioning `arodonata[mcp]`

#### Scenario: SCN-CLIENT-021-2 — Script CRUD forwards WriteSession SID and client publish_staged_session forwards baseline stamps

- **GIVEN** an active `WriteSession` during `ensure_repository_script`/`delete_repository_script`/`get_repository_script`/`list_repository_scripts` or an explicit `baseline_*` stamp passed to `ArodonataClient.publish_staged_session`
- **WHEN** the script service or client facade executes the operation
- **THEN** all script `ApiPort` calls SHALL include the active `WriteSession` `sid` and `server_ip`
- **AND** `ArodonataClient.publish_staged_session` and `stream_publish_staged_session` SHALL forward `baseline_readable`, `baseline_session_uid`, and `baseline_published_at` without raising `TypeError`

### Requirement: Deterministic Resource Disposal and ExceptionGroup Secret Scrubbing

**ID**: REQ-CLIENT-022\
**Intent**: Guarantee transport and database disposal when session logouts fail on shutdown and prevent ExceptionGroup sub-exceptions or token fields from leaking secrets.\
**Non-goals**: Changing OpenTelemetry provider neutrality (`REQ-CLIENT-015`) or session-keepalive intervals (`REQ-SESS-016`).

`ArodonataClient.close()` and underlying client teardown MUST execute `transport.close()` and owned `db.close()` inside `try/finally` blocks while isolating per-server `logout_all()` errors. Exception-chain scrubbing for telemetry MUST recurse into `BaseExceptionGroup.exceptions`, and redaction helpers MUST mask `tokens` / `*_token` / `*_tokens` keys and JSON `"session_id"` / `"passwd"` values.

#### Scenario: SCN-CLIENT-022-1 — Client close disposes transport and database even when logout_all raises

- **GIVEN** an `ArodonataClient` with active sessions across multiple servers where one server raises `ServerIdentityError` or `ValidationError` during `logout_sid()`
- **WHEN** `await client.close()` (or context-manager exit) runs
- **THEN** `logout_all()` SHALL attempt best-effort logout for all remaining servers before propagating any `ServerIdentityError`
- **AND** both the HTTP transport session and owned database engine SHALL be closed deterministically in `finally` blocks

#### Scenario: SCN-CLIENT-022-2 — Telemetry scrubbing recurses into BaseExceptionGroup and redacts extended token and JSON secret patterns

- **GIVEN** an `ExceptionGroup` containing a sub-exception with a raw secret or JSON `"session_id"`/`"passwd"` payload, or a mapping containing `tokens` / `refresh_token`
- **WHEN** `@traced` telemetry exception scrubbing or `redact_sid()` / `sanitize_mapping()` runs
- **THEN** nested exceptions inside `BaseExceptionGroup.exceptions` SHALL be scrubbed before OpenTelemetry span recording
- **AND** `"session_id"`, `"passwd"`, `"tokens"`, and `*_token` / `*_tokens` / `*_api_keys` entries SHALL be masked

### Requirement: Comprehensive Secret Redaction, Nested Close Disposal, Warm-Up Cancellation, and Safe SSE Encoding

**ID**: REQ-CLIENT-023\
**Intent**: Close text/URL secret-redaction gaps, guarantee `close()` transport/DB disposal under outer cancellation, prevent stale `"running"` warm-up entries, and ensure valid SID-redacted SSE JSON frames.\
**Non-goals**: Changing public `ArodonataClient` signatures (`REQ-CLIENT-001`..`REQ-CLIENT-022`).

`redact_sid()` and `mask_database_url()` SHALL redact suffix-named secrets, Basic/bare Bearer/X-API-Key headers, empty-user URLs, and sensitive query parameters; `ArodonataClient.close()` SHALL nest `try/finally` disposal; pre-step cancelled warm-up tasks SHALL transition to `"cancelled"`; and `SSEEvent.encode()` SHALL emit single-line JSON with redacted fallback values.

#### Scenario: SCN-CLIENT-023-1 — Secret redaction covers refresh_token, Basic/bare Bearer, X-API-Key, empty-user URLs, and DSN query passwords

- **GIVEN** text or URLs containing `refresh_token=sec`, `client_secret: sec`, `Authorization: Basic dXNlcjpwYXNz`, bare `Bearer tok`, `X-API-Key: abc`, `redis://:pw@host`, or `postgresql://u@host/db?password=pw`
- **WHEN** `redact_sid()`, `sanitize_mapping()`, or `mask_database_url()` processes those strings or mappings
- **THEN** every secret value SHALL be replaced with `REDACTED_PLACEHOLDER` while preserving non-sensitive parameters and structure

#### Scenario: SCN-CLIENT-023-2 — Outer cancellation during close() still runs transport/logout and pre-step warm-up cancel marks status cancelled

- **GIVEN** an `ArodonataClient` with an active warm-up task cancelled during `asyncio.wait_for(client.close(), ...)` OR cancelled immediately after `start_object_cache_warmup()` before its first step
- **WHEN** `close()` unwinds or the cancelled warm-up task's done callback runs
- **THEN** `close()` SHALL still invoke `_api.close()` and `_db.close()` via nested `try/finally` cleanup
- **AND** `get_warmup_status()` SHALL mark pre-step cancelled flights `"cancelled"` with `completed_at` populated so status entries do not stay `"running"` forever

#### Scenario: SCN-CLIENT-023-3 — SSEEvent.encode preserves single-line JSON for U+2028/U+2029/U+0085 and redacts non-JSON objects

- **GIVEN** a `DomainEvent` or `SSEEvent` whose payload contains Unicode line separators (`U+2028`, `U+2029`, `U+0085`) or a non-JSON Python object in `details` containing `sid=secret_sid`
- **WHEN** `to_sse_event()` and `SSEEvent.encode()` serialize the frame
- **THEN** `encode()` SHALL emit a single valid JSON `data:` line without splitting on `U+2028`/`U+2029`/`U+0085`
- **AND** non-JSON fallback values SHALL pass through `redact_sid()` before appearing in the SSE frame

### Requirement: Additive Gateway Execution Facade and Lazy Optional SSH Package Exports

**ID**: REQ-CLIENT-024\
**Intent**: Expose unified gateway execution and bundle lifecycle methods on `ArodonataClient` while keeping base SDK imports lightweight when `arodonata[ssh]` is not installed.\
**Non-goals**: Replacing existing `collect_gateway_routes()` or `ScriptRepositoryService` facade signatures (`REQ-CLIENT-001`..`REQ-CLIENT-023`).

`ArodonataClient` SHALL expose additive gateway-execution facade methods (`collect_gateway_commands`, `run_gateway_script`, `compile_gateway_command_bundle`, `check/ensure/delete_command_bundle_script`, `build_mgmt_cli_bootstrap/cleanup_script`, `set_gateway_transport`) without altering legacy signatures; `import arodonata` MUST succeed without `arodonata[ssh]` and raise `ImportError` mentioning `arodonata[ssh]` when constructing `AsyncSshGatewayCliAdapter` without `asyncssh`.

#### Scenario: SCN-CLIENT-024-1 — ArodonataClient delegates gateway execution and bundle lifecycle without breaking legacy facades

- **GIVEN** an initialized `ArodonataClient` with configured or mock transports
- **WHEN** a caller invokes `collect_gateway_commands()`, `run_gateway_script()`, `compile_gateway_command_bundle()`, `check_command_bundle_script()`, `ensure_command_bundle_script()`, `delete_command_bundle_script()`, or `build_mgmt_cli_bootstrap_script()`
- **THEN** each method SHALL delegate cleanly to the unified execution service and return typed outcomes without altering existing `collect_gateway_routes()` or repository-script facade behavior

#### Scenario: SCN-CLIENT-024-2 — Base package import succeeds without asyncssh and fails clearly when SSH adapter is requested

- **GIVEN** a base `arodonata` environment where `asyncssh` is absent
- **WHEN** caller code runs `import arodonata` and uses non-SSH client operations vs. instantiating `AsyncSshGatewayCliAdapter`
- **THEN** `import arodonata` SHALL succeed without `ModuleNotFoundError`
- **AND** instantiating `AsyncSshGatewayCliAdapter` without `asyncssh` SHALL raise `ImportError` instructing installation of `arodonata[ssh]`

### Requirement: Complete Client/Warmup SID Redaction and Canonical Port/Governance Documentation Parity

**ID**: REQ-CLIENT-025\
**Intent**: Ensure bare SIDs cannot leak through domain discovery, warm-up status entries, or transport error messages, and keep canonical port inventories synchronized across code and governance specs.\
**Non-goals**: Changing `ArodonataClient` warm-up 6-tuple flight keys (`REQ-CLIENT-002`).

`ApiTransport._parse_cp_json_response()`, `DomainService` / `discover_mds_domains()`, and `CacheWarmupCoordinator` / `WarmupStatusEntry` SHALL scrub `known_sids` across error strings, logs, and failed-domain maps, and canonical port/documentation inventories SHALL include `GatewayTransportPort` and `SshHostKeyVerifier`.

#### Scenario: SCN-CLIENT-025-1 — Domain discovery and background warm-up scrub known_sids across logs, DB sync state, and WarmupStatusEntry

- **GIVEN** an active Check Point SID echoed inside a Check Point JSON error body or discovery exception during `discover_mds_domains()` or `CacheWarmupCoordinator` warm-up
- **WHEN** `ApiTransport` parses the error, `DomainService` records sync state, or `WarmupStatusEntry` stores `error` / `failed_domains`
- **THEN** `known_sids` SHALL be passed into `redact_sid()` before logging, DB persistence, or storing `WarmupStatusEntry` fields so the bare SID never appears in `get_warmup_status()` or logs

#### Scenario: SCN-CLIENT-025-2 — Canonical port inventories include GatewayTransportPort and SshHostKeyVerifier

- **GIVEN** `src/arodonata/core/ports/__init__.py`, `openspec/specs/client-and-facade/spec.md`, `openspec/config.yaml`, and `AGENTS.md`
- **WHEN** hexagonal port inventories and README capability/extra counts are validated
- **THEN** `GatewayTransportPort` and `SshHostKeyVerifier` SHALL be documented consistently alongside the existing core ports and README extras (`crypto`, `ssh`) and OpenSpec capability count (`14`)

### Requirement: Top-Level Downstream Seam Re-Exports and PeerAddressPolicy Wiring

**ID**: REQ-CLIENT-026\
**Intent**: Eliminate downstream imports from private `arodonata.adapters.*` modules by exporting frequently needed storage, task-polling, and TLS/SSRF primitives from top-level `arodonata` and wiring `peer_address_policy` cleanly through the client composition root.\
**Non-goals**: Removing existing imports from `arodonata.adapters.*` or `arodonata.client` (full backward compatibility for editable consumers MUST be preserved).

Top-level `arodonata` (`src/arodonata/__init__.py` and `__all__`) SHALL officially export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError`. `ArodonataClient` and `AMgmtClient` SHALL accept keyword-only `peer_address_policy: PeerAddressPolicy | None = None`, inherit `trust_policy.peer_address_policy` when omitted, and reject conflicting policies with `ConfigurationError`.

#### Scenario: SCN-CLIENT-026-1 — Top-level arodonata exports downstream primitives in `__all__` without adapter imports

- **WHEN** a downstream consumer imports `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` directly from `arodonata`
- **THEN** every symbol SHALL resolve to its canonical implementation and appear in `arodonata.__all__`
- **AND** existing imports from `arodonata.client`, `arodonata.adapters.checkpoint`, and `arodonata.adapters.storage` SHALL remain unchanged and functional

#### Scenario: SCN-CLIENT-026-2 — ArodonataClient propagates peer_address_policy into TrustPolicy, ApiTransport, and LoginCoordinator

- **GIVEN** a `PeerAddressPolicy` passed either directly to `ArodonataClient(peer_address_policy=...)` or embedded in `TrustPolicy(peer_address_policy=...)`
- **WHEN** `ArodonataClient` constructs its default `AMgmtClient` and `ApiTransport`
- **THEN** the active `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` SHALL share that exact `PeerAddressPolicy` instance without requiring callers to construct or inject a custom `ApiTransport`

#### Scenario: SCN-CLIENT-026-3 — ArodonataClient rejects conflicting peer_address_policy between client, trust_policy, and transport

- **GIVEN** two unequal `PeerAddressPolicy` instances `policy_a` and `policy_b`
- **WHEN** a caller constructs `ArodonataClient(trust_policy=TrustPolicy(..., peer_address_policy=policy_a), peer_address_policy=policy_b)` or passes an explicit `transport` carrying a differing `peer_address_policy`
- **THEN** `ArodonataClient.__init__()` SHALL raise `ConfigurationError` fail-closed


---

### OpenSpec Capability: `configuration` (`openspec/specs/configuration/spec.md`)

# Configuration and Settings Specification

## Purpose

Defines explicit, type-safe configuration resolution for Arodonata (`ArodonataSettings`) and its MCP server (`ArodonataMCPSettings`), supporting static API-key multi-server topologies, static credential authentication, and dynamic/deferred authentication without ever reading `.env` files implicitly inside the library.

## Requirements

### Requirement: Explicit Settings Precedence Without Implicit Dotenv Loading

**ID**: REQ-CONFIG-001\
**Intent**: Keep library configuration deterministic and predictable across working directories without hidden `.env` side effects.\
**Non-goals**: Standalone test harness `.env.test` loading (`REQ-ITEST-003`) or MCP token validation (`REQ-MCP-001`).

`ArodonataSettings` SHALL resolve configuration from explicit constructor keyword arguments over `os.environ` without reading `.env` files automatically, compute derived concurrency and route-limit defaults, and anchor default `tls_known_hosts_path` to `~/.config/arodonata/tls_known_hosts.json` rather than the working directory.

#### Scenario: SCN-CONFIG-001-1 — Constructor keyword overrides environment variable

- **GIVEN** `ARODONATA_CONCURRENT_LIMIT=4` is set in `os.environ`
- **WHEN** `ArodonataSettings` is instantiated with `concurrent_limit=8` (and without `domain_sync_concurrency`, `route_collect_concurrency`, or `max_routes_per_gateway` overrides)
- **THEN** `settings.concurrent_limit` SHALL equal `8`
- **AND** default `domain_sync_concurrency` SHALL be capped at `min(2, max(1, concurrent_limit - 1)) == 2` unless overridden via constructor or `ARODONATA_DOMAIN_SYNC_CONCURRENCY`
- **AND** default `route_collect_concurrency` SHALL be capped at `min(4, max(1, concurrent_limit // 2)) == 4` unless overridden via constructor or `ARODONATA_ROUTE_COLLECT_CONCURRENCY`
- **AND** default `max_routes_per_gateway` SHALL equal `50000` unless overridden via constructor or `ARODONATA_MAX_ROUTES_PER_GATEWAY`

#### Scenario: SCN-CONFIG-001-2 — Environment variable populates field by default

- **GIVEN** `ARODONATA_SESSION_TIMEOUT=900` is present in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated without keyword arguments
- **THEN** `settings.session_timeout` SHALL equal `900`

#### Scenario: SCN-CONFIG-001-3 — Default TLS known-hosts path is independent of working directory

- **GIVEN** different process working directories (`os.getcwd()`)
- **WHEN** `ArodonataSettings()` is instantiated without an explicit `tls_known_hosts_path`
- **THEN** `tls_known_hosts_path` SHALL resolve to the same absolute user-scoped path (`~/.config/arodonata/tls_known_hosts.json`) so changing `os.getcwd()` never resets TOFU trust state

### Requirement: Positional Multi-Server Topology Configuration

**ID**: REQ-CONFIG-002\
**Intent**: Support multi-server and MDSM topologies consistently via positional lists across both library and CLI entry points.\
**Non-goals**: Runtime CMA failover resolution (`REQ-SESS-001`).

The system SHALL support configuring multiple Check Point management servers via comma-separated `mgmt_names` and `mgmt_servers`, optionally paired by position with `api_keys` (or `API_KEY_VARS`), using a single consistent precedence order (`api_keys` keyword/env over `API_KEY_VARS`) across both library and CLI entry points.

#### Scenario: SCN-CONFIG-002-1 — Valid positional server and API key resolution via API_KEY_VARS

- **GIVEN** `MGMT_NAMES="mds1,sms2"`, `MGMT_SERVERS="10.0.0.1,10.0.0.2"`, `API_KEY_VARS="KEY_MDS1,KEY_MDS2"`, `KEY_MDS1="secret1"`, and `KEY_MDS2="secret2"`
- **WHEN** `ArodonataSettings()` resolves the multi-server registry
- **THEN** `mgmt_names` SHALL resolve to `["mds1", "sms2"]` and `mgmt_servers` to `["10.0.0.1", "10.0.0.2"]`
- **AND** `"mds1"` SHALL pair with `"secret1"` and `"sms2"` SHALL pair with `"secret2"`

#### Scenario: SCN-CONFIG-002-2 — Precedence of API_KEYS vs API_KEY_VARS in library vs MCP CLI

- **GIVEN** both `API_KEYS` and `API_KEY_VARS` are present in the environment
- **WHEN** configuration is loaded in library or MCP CLI mode
- **THEN** `ArodonataSettings` SHALL consistently prioritize explicit `API_KEYS` over `API_KEY_VARS` in both modes

#### Scenario: SCN-CONFIG-002-3 — Mismatched server and key counts

- **GIVEN** static API keys whose count disagrees with the number of entries in `mgmt_names` and `mgmt_servers`
- **WHEN** `ArodonataSettings` validates the server registry
- **THEN** validation SHALL raise `ConfigurationError` describing the count mismatch

### Requirement: Authentication Mode and Default Engine Resolution

**ID**: REQ-CONFIG-003\
**Intent**: Support static API keys, static credentials, and deferred dynamic auth uniformly with an auto-owned SQLite default when no engine is supplied.\
**Non-goals**: Runtime session caching and credential eviction (`REQ-SESS-002`, `REQ-SESS-003`).

The system SHALL resolve `auth_mode` to `"api_key"`, `"credential"`, or `"dynamic"` (deferred credentials when servers are configured without static keys or passwords), and SHALL default `engine=None` to an auto-owned in-memory SQLite engine (`sqlite+aiosqlite:///:memory:`) across all authentication modes.

#### Scenario: SCN-CONFIG-003-1 — Credential mode requires management server IP or topology

- **GIVEN** `username` and `password` without `mgmt_ip` or `mgmt_servers`
- **WHEN** settings initialization validates server endpoints
- **THEN** initialization SHALL raise `MissingConfigurationError` stating that a target management server address is required

#### Scenario: SCN-CONFIG-003-2 — Omitted engine auto-creates in-memory SQLite in any authentication mode

- **GIVEN** `"api_key"`, `"credential"`, or `"dynamic"` authentication mode
- **WHEN** `AMgmtClient` or `ArodonataClient` is initialized with `engine=None`
- **THEN** the client SHALL create and own an in-memory `sqlite+aiosqlite:///:memory:` engine
- **AND** `client.close()` SHALL dispose of that auto-created engine

#### Scenario: SCN-CONFIG-003-3 — Dynamic mode initializes cleanly without static credentials

- **GIVEN** `MGMT_NAMES="mds1"` and `MGMT_SERVERS="10.0.0.1"` without `api_keys` or `username`/`password`
- **WHEN** `ArodonataSettings()` initializes
- **THEN** `auth_mode` SHALL resolve to `"dynamic"` without raising `MissingConfigurationError`, deferring credentials to runtime `AuthContext` or `AuthProvider`

### Requirement: Separate Operational Timeout Budgets

**ID**: REQ-CONFIG-004\
**Intent**: Isolate connect, standard RPC, login, task-poll, and rate-limiter wait budgets so slow operations do not starve fast calls.\
**Non-goals**: Transport resend prohibition and phase classification (`REQ-TRANS-007`).

The configuration SHALL maintain distinct timeout settings for TCP/TLS connection establishment (`connect_timeout`, default 30s), standard API calls (`api_timeout`, default 120s), login attempts (`login_timeout`, default 120s), long-running server tasks (`task_timeout`, default 900s), and rate-limiter slot acquisition (`rate_limit_slot_timeout`, default 90s).

#### Scenario: SCN-CONFIG-004-1 — Default read timeout calculation on transport socket

- **GIVEN** an HTTP transport configured from `ArodonataSettings`
- **WHEN** TCP/TLS connects and executes calls with or without an explicit per-call budget
- **THEN** the TCP/TLS connect and handshake timeout SHALL equal `connect_timeout`
- **AND** calls with an explicit per-call budget SHALL use `budget + 5` seconds as the socket read timeout
- **AND** calls without an explicit per-call budget (such as `show-task` polls) SHALL use `max(api_timeout, login_timeout) + 5` seconds

### Requirement: CPRID Repository Script Execution Configuration

**ID**: REQ-CONFIG-005\
**Intent**: Configure repository-script execution mode and script naming cleanly while keeping inline execution as the backward-compatible default.\
**Non-goals**: Script provisioning and execution behavior on management servers (`REQ-CLIENT-010`, `REQ-TOPO-008`).

`ArodonataSettings` SHALL resolve `cprid_script_mode` (`"inline" | "repository" | "auto"`, default `"inline"`, env alias `ARODONATA_CPRID_SCRIPT_MODE`) and `cprid_repository_script_name` (default `"arodonata-collect-routes-v1"`, env alias `ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME`, rejecting blank strings) from constructor arguments and `os.environ` without implicitly loading `.env` files.

#### Scenario: SCN-CONFIG-005-1 — Default mode preserves backward-compatible inline execution

- **WHEN** `ArodonataSettings()` is instantiated without `cprid_script_mode` or `cprid_repository_script_name` overrides
- **THEN** `cprid_script_mode` SHALL equal `"inline"`
- **AND** `cprid_repository_script_name` SHALL equal `"arodonata-collect-routes-v1"`

#### Scenario: SCN-CONFIG-005-2 — Constructor and environment overrides resolve repository mode settings

- **GIVEN** `ARODONATA_CPRID_SCRIPT_MODE="repository"` and `ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME="custom-routes-script"` in `os.environ`
- **WHEN** `ArodonataSettings()` loads from env or receives `ArodonataSettings(cprid_script_mode="auto", cprid_repository_script_name="corp-routes")`
- **THEN** explicit constructor arguments SHALL override `os.environ` without reading `.env` files from disk

#### Scenario: SCN-CONFIG-005-3 — Invalid mode or blank repository script name rejected on settings initialization

- **WHEN** `ArodonataSettings` receives an unsupported `cprid_script_mode` (e.g., `"ssh-only"`) or a blank/whitespace-only `cprid_repository_script_name`
- **THEN** settings validation SHALL fail immediately with `pydantic.ValidationError`

### Requirement: Environment-Backed CPCRUD Naming Profile Configuration

**ID**: REQ-CONFIG-006\
**Intent**: Allow operators to standardize CPCRUD auto-naming prefixes and suffixes via environment variables without passing overrides on every call.\
**Non-goals**: Shorthand parsing and conflict resolution logic (`REQ-CPCRUD-002`, `REQ-CPCRUD-003`).

`ArodonataSettings` SHALL resolve a default `cpcrud_naming_prefixes` profile from explicit constructor arguments and `ARODONATA_CPCRUD_*` (falling back to `CPCRUD_*`) environment variables without loading `.env` files implicitly, covering host, network, range, group, service, and application-site formatting options.

#### Scenario: SCN-CONFIG-006-1 — Environment variables populate CPCRUD naming profile defaults

- **GIVEN** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"`, `ARODONATA_CPCRUD_RANGE_SEPARATOR="_"`, and `ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ`
- **AND** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_GROUP=""`, `ARODONATA_CPCRUD_AUTO_NAME_SUFFIX_GROUP="_Grp"`, `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_APP_SITE="Site_"`, and `ARODONATA_CPCRUD_APP_SITE_WILDCARD_MARKER="_"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes` SHALL reflect those configured prefixes, suffixes, range separator, compression flag, and wildcard marker without reading `.env` files

#### Scenario: SCN-CONFIG-006-2 — Secondary CPCRUD environment aliases are accepted when ARODONATA_CPCRUD variables are absent

- **GIVEN** `CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"` and `CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ` without `ARODONATA_CPCRUD_*` counterparts
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `cpcrud_naming_prefixes` SHALL resolve those `CPCRUD_*` values as fallback defaults while prioritizing `ARODONATA_CPCRUD_*` and explicit constructor arguments

#### Scenario: SCN-CONFIG-006-3 — CPCRUDService planning uses ArodonataSettings naming profile by default

- **GIVEN** an `ArodonataClient` configured with `settings.cpcrud_naming_prefixes`
- **WHEN** `client.cpcrud.plan(template)` runs without an explicit `naming_prefixes` argument or template `naming_prefixes` block
- **THEN** `CPCRUDService.plan()` SHALL apply `settings.cpcrud_naming_prefixes` when auto-naming newly created objects and services

### Requirement: OpenTelemetry Module Span Gating Configuration

**ID**: REQ-CONFIG-007\
**Intent**: Allow selective OpenTelemetry span filtering by module prefix without clobbering a host application's existing telemetry configuration.\
**Non-goals**: Span attribute sanitization and secret redaction (`REQ-CLIENT-015`).

The system SHALL support hierarchical dotted-prefix span gating via `ARODONATA_TRACE_MODULES` (`trace_modules`) without owning or resetting the host application's global `TracerProvider` unless rules are explicitly configured.

#### Scenario: SCN-CONFIG-007-1 — Empty trace_modules preserves host tracing rules

- **WHEN** `ArodonataClient` is initialized with `trace_modules=""` (the default)
- **THEN** it SHALL preserve and never overwrite any existing process-global trace gating configuration set by the host application

#### Scenario: SCN-CONFIG-007-2 — Explicit trace_modules applies longest-prefix rules

- **WHEN** `ARODONATA_TRACE_MODULES="arodonata:on,arodonata.api.client:off"` is configured
- **THEN** `trace_modules_rules` SHALL parse into `{"arodonata": True, "arodonata.api.client": False}` and apply to `@traced` spans

### Requirement: Secret and Database Credential Masking in Settings Representations

**ID**: REQ-CONFIG-008\
**Intent**: Prevent accidental credential leakage when settings objects are logged, printed, or serialized.\
**Non-goals**: Runtime `sid` redaction in call results, spans, and reports (`REQ-CLIENT-015`, `REQ-CPCRUD-011`).

`ArodonataSettings` (and `ArodonataMCPSettings.tokens`) SHALL mask all secret fields (`password`, `api_key`, `api_keys`, `tokens`, and `database_url` credentials) across `repr()`, `str()`, `model_dump()`, and `model_dump_json()` unless an explicit secret getter is invoked internally.

#### Scenario: SCN-CONFIG-008-1 — Secrets and database URL passwords masked in repr and serialization

- **GIVEN** an `ArodonataSettings` instance configured with `password`, `api_keys`, or `database_url="postgresql+asyncpg://user:secretpass@db.internal:5432/app"` (or `ArodonataMCPSettings` with `tokens`)
- **WHEN** `repr(settings)`, `str(settings)`, `settings.model_dump()`, or `settings.model_dump_json()` is called
- **THEN** all passwords, API keys, MCP tokens, and the password component of `database_url` SHALL be masked (`"***"`)

### Requirement: Operational Timeout, Cache TTL, and Sync Tuning Configuration

**ID**: REQ-CONFIG-009\
**Intent**: Expose typed, validated settings fields for multi-server API versions, ports, session TTLs, login throttling, cache windows, SQLite busy timeouts, CPCRUD schema path overrides, and topology confidence weights.\
**Non-goals**: Core required `mgmt_names`/`mgmt_servers` parsing (`REQ-CONFIG-001`) or timeout calculation rules (`REQ-CONFIG-004`).

`ArodonataSettings` SHALL expose and validate `api_versions`, `api_version`, `mgmt_port` (`1..65535`), `max_response_bytes` (`>= 1024`, default `67108864`), `max_query_pages` (`>= 1`, default `5000`), `max_query_objects` (`>= 1`, default `1000000`), `session_expire_seconds`, `login_throttle_window`, `login_max_wait`, `domain_list_ttl`, `max_incremental_changes`, `sqlite_busy_timeout_ms`, `cpcrud_schema_path`, and `topology_confidence_weights` with safe defaults and per-server resolution.

#### Scenario: SCN-CONFIG-009-1 — Operational and per-server version settings resolve with validated defaults and overrides

- **WHEN** `ArodonataSettings` is constructed with defaults or overrides (including `mgmt_port <= 0` / `> 65535`, `max_response_bytes < 1024`, `api_versions`, `api_version`, `session_expire_seconds`, `login_throttle_window`, `login_max_wait`, `domain_list_ttl`, `max_incremental_changes`, `sqlite_busy_timeout_ms`, `cpcrud_schema_path`, and `topology_confidence_weights`)
- **THEN** all fields SHALL enforce their Pydantic numeric bounds (`mgmt_port` within `1..65535`, `max_response_bytes >= 1024`) and per-server `api_versions` resolution SHALL fall back to `api_version` when a server entry is omitted

#### Scenario: SCN-CONFIG-009-2 — Pagination page and object caps bound api_query and rulebase paging

- **WHEN** `AMgmtClient.api_query()` exceeds `max_query_pages` or `max_query_objects`, OR `fetch_paged_rulebase()` exceeds `MAX_RULEBASE_OBJECTS`
- **THEN** `api_query()` SHALL return `ApiQueryResult(success=False, code="paging_limit_exceeded")` before unbounded accumulation, and rulebase paging SHALL stop cleanly at the configured object cap

### Requirement: Nested Pydantic Secret Serialization Masking

**ID**: REQ-CONFIG-010\
**Intent**: Prevent settings credentials and database passwords from leaking in plaintext when settings objects are nested inside parent Pydantic v2 models.\
**Non-goals**: Changing top-level `ArodonataSettings` or `ArodonataMCPSettings` environment variable parsing.

`ArodonataSettings` and `ArodonataMCPSettings` MUST enforce secret redaction via Pydantic field serializers so sensitive fields (`password`, `api_key`, `api_keys`, `database_url`, and `tokens`) remain masked in both direct and enclosing-model `model_dump()` and `model_dump_json()` serialization.

#### Scenario: SCN-CONFIG-010-1 — Enclosing Pydantic models serialize nested settings without exposing secrets

- **GIVEN** an `ArodonataSettings` or `ArodonataMCPSettings` instance containing credentials, API keys, bearer tokens, or a database URL password
- **WHEN** an enclosing Pydantic `BaseModel` serializes the nested settings via `model_dump()` or `model_dump_json()`
- **THEN** all sensitive fields SHALL be emitted as redacted placeholders or masked URLs in both Python dicts and JSON output
- **AND** direct `model_dump()` and `model_dump_json()` calls on the settings models SHALL continue masking those fields

### Requirement: Prefixed-Only MCP Environment Resolution

**ID**: REQ-CONFIG-011\
**Intent**: Prevent ambient OS environment variables such as PATH, HOST, PORT, or AUTH_MODE from overriding ARODONATA_MCP_* settings.\
**Non-goals**: Changing ArodonataSettings field names or enabling implicit `.env` file loading (`REQ-CONFIG-001`).

`ArodonataMCPSettings` MUST resolve environment variables strictly from the `ARODONATA_MCP_` prefix and MUST NOT match unprefixed OS environment variables such as `PATH`, `HOST`, `PORT`, `AUTH_MODE`, `TOKENS`, `ALLOW_WRITE_API`, `CPCRUD`, or `ALLOW_INSECURE_UNAUTHENTICATED`. Explicit Python keyword arguments passed to `ArodonataMCPSettings(...)` SHALL remain supported.

#### Scenario: SCN-CONFIG-011-1 — Ambient OS environment variables do not shadow ARODONATA_MCP_* settings

- **GIVEN** `os.environ` contains ambient `PATH`, `HOST=0.0.0.0`, `PORT=9999`, `AUTH_MODE=none`, `ALLOW_WRITE_API=true`, `CPCRUD=true`, and `ALLOW_INSECURE_UNAUTHENTICATED=true`
- **WHEN** `ArodonataMCPSettings()` is instantiated without explicit overrides or with `ARODONATA_MCP_*` variables set
- **THEN** `path` SHALL default to `"/mcp"` (never `os.environ["PATH"]`), `host` SHALL remain `"127.0.0.1"` (or `ARODONATA_MCP_HOST`), and `auth_mode`, `port`, `allow_write_api`, `cpcrud`, and `allow_insecure_unauthenticated` SHALL ignore all unprefixed ambient OS variables
- **AND** explicit Python constructor keyword arguments such as `ArodonataMCPSettings(path="/custom", host="127.0.0.1")` SHALL still apply

### Requirement: Read-Only Transport Retry and Cross-Worker Sync Lock Wait Configuration

**ID**: REQ-CONFIG-012\
**Intent**: Provide bounded, type-validated knobs for read-only transport recovery retries and cross-worker sync lock wait timeouts with backward-compatible defaults.\
**Non-goals**: Changing existing socket connect/read/task timeout budgets (`REQ-CONFIG-004`) or per-MDS concurrency defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `readonly_transport_retries` (`int`, default `2`, range `0..5`, env `ARODONATA_READONLY_TRANSPORT_RETRIES`) and `sync_lock_wait_timeout` (`float`, default `0.0`, range `0.0..600.0`, env `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`), resolving explicit constructor keyword arguments over `os.environ` without implicitly loading `.env` files.

#### Scenario: SCN-CONFIG-012-1 — Resilience defaults and constructor-over-env precedence

- **GIVEN** default environment vs `ARODONATA_READONLY_TRANSPORT_RETRIES="3"` and `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT="30.0"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated without overrides, from `os.environ`, or with explicit constructor keyword arguments
- **THEN** defaults SHALL resolve to `readonly_transport_retries == 2` and `sync_lock_wait_timeout == 0.0`
- **AND** explicit constructor keyword arguments SHALL override `os.environ` without reading `.env` files from disk

#### Scenario: SCN-CONFIG-012-2 — Out-of-range retry or sync lock wait values fail validation

- **WHEN** `ArodonataSettings` receives `readonly_transport_retries < 0` or `> 5`, OR `sync_lock_wait_timeout < 0.0` or `> 600.0`
- **THEN** settings initialization SHALL fail immediately with `pydantic.ValidationError`

### Requirement: Configurable Default Synchronized Object Types

**ID**: REQ-CONFIG-013\
**Intent**: Allow host applications to opt into additional Check Point object types (such as `application-site*`) or narrow default object synchronization via `.env` / `os.environ` without mutating the safe 5-type library fallback.\
**Non-goals**: Service (`DEFAULT_SERVICE_TYPES`) or asset synchronization defaults (`REQ-CACHE-007`, `REQ-CACHE-008`), or implicit `.env` file loading (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose `default_object_types` (`CsvStrList`, default `list(DEFAULT_OBJECT_TYPES)` i.e. `["host", "network", "address-range", "group", "dns-domain"]`, env alias `ARODONATA_DEFAULT_OBJECT_TYPES`), accepting CSV strings, JSON arrays, or Python sequences with `normalize_object_type()` alias normalization and deduplication while rejecting explicit empty lists or service/asset types with `ConfigurationError`.

#### Scenario: SCN-CONFIG-013-1 — Default object types resolve to core network types and accept env/constructor overrides with alias normalization

- **GIVEN** an unset or blank `ARODONATA_DEFAULT_OBJECT_TYPES` vs CSV/JSON values containing aliases (e.g., `"host, network, range, group, dns, app-site, site-category, site-group, host"`)
- **WHEN** `ArodonataSettings()` resolves defaults from `os.environ` or explicit `default_object_types=[...]` constructor keyword arguments
- **THEN** unset or blank `ARODONATA_DEFAULT_OBJECT_TYPES` SHALL resolve to `["host", "network", "address-range", "group", "dns-domain"]` (excluding `APPLICATION_SITE_OBJECT_TYPES`)
- **AND** CSV, JSON array, and keyword overrides SHALL normalize aliases (`range` -> `address-range`, `dns` -> `dns-domain`, `app-site` -> `application-site`, `site-category` -> `application-site-category`, `site-group` -> `application-site-group`) and deduplicate while preserving order, with constructor kwargs overriding `os.environ` without reading `.env` files

#### Scenario: SCN-CONFIG-013-2 — Explicit empty list or non-object types in default_object_types fail validation

- **WHEN** `ArodonataSettings` receives `default_object_types=[]`, JSON `"[]"`, comma-only `" , , "`, or non-object types such as `"service-tcp"` or `"gateway"`
- **THEN** settings initialization SHALL fail immediately with `ConfigurationError`

### Requirement: Optional At-Rest SID Cache Encryption, Non-Persistent SID Mode, and Identity Pepper

**ID**: REQ-CONFIG-014\
**Intent**: Protect cached read-only SIDs and credential digests at rest in shared PostgreSQL or SQLite deployments and allow opting out of persistent SID storage.\
**Non-goals**: Changing SQLite `0700`/`0600` file-permission hardening (`SCN-CACHE-001-4`) or transport TLS pinning (`REQ-TRANS-002`).

`ArodonataSettings` SHALL expose optional `sid_cache_encryption_key` (`SecretStr`, `ARODONATA_SID_CACHE_KEY`), optional `persist_sid_cache` (`bool = True`), and masked `repr()`/`model_dump()` handling, failing closed when encryption is enabled without `cryptography` or on decryption failure while keeping SIDs in process memory when `persist_sid_cache=False`.

#### Scenario: SCN-CONFIG-014-1 — Optional AES-256-GCM encryption protects arodonata_sid_cache at rest and fails closed on decrypt error

- **GIVEN** `ArodonataSettings(sid_cache_encryption_key=...)` with `arodonata[crypto]` installed
- **WHEN** a read-only SID is cached in `arodonata_sid_cache` and subsequently read back or tampered with
- **THEN** the persisted `sid` column SHALL store an encrypted ciphertext envelope (never plaintext `sid`), decrypt cleanly with the matching key, and raise a non-secret configuration/cache error (without returning corrupted SIDs or leaking keys) if decryption fails or `cryptography` is missing
- **AND** `repr(settings)` and `settings.model_dump()` SHALL mask `sid_cache_encryption_key`

#### Scenario: SCN-CONFIG-014-2 — Non-persistent SID mode keeps SIDs in memory only and identity_key binds optional key

- **GIVEN** `ArodonataSettings(persist_sid_cache=False)` or `ARODONATA_SID_CACHE_KEY` configured
- **WHEN** read-only sessions are cached and reused across calls on the client instance
- **THEN** `arodonata_sid_cache` database rows SHALL NOT be written when `persist_sid_cache=False` while in-process read-only SID reuse and logout remain operational
- **AND** `AuthContext.identity_key` SHALL incorporate the configured installation key when present

### Requirement: Gateway Execution Concurrency, gexec Timeout, and Optional SSH Pool Configuration

**ID**: REQ-CONFIG-015\
**Intent**: Provide validated configuration knobs for independent SSH/CPRID concurrency, pooled SSH connections, host-key policy, and `gexec` timeouts with strict secret masking.\
**Non-goals**: Implicitly loading `.env` files (`REQ-CONFIG-001`) or altering `route_collect_concurrency` defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `gateway_ssh_concurrency` (default `10`, `1..64`), `gateway_cprid_concurrency` (default `0`, `0..16`), `gateway_ssh_connect_timeout` (default `10.0`), `gateway_ssh_pool_idle_ttl` (default `300.0`), `gateway_gexec_timeout` (default `30`, `5..600`), and optional SSH credential/host-key settings with `ARODONATA_*` aliases and `SecretStr` masking.

#### Scenario: SCN-CONFIG-015-1 — Gateway execution and SSH settings resolve defaults, env overrides, and bounds validation

- **GIVEN** default environment vs. `ARODONATA_GATEWAY_SSH_CONCURRENCY="16"`, `ARODONATA_GATEWAY_CPRID_CONCURRENCY="3"`, `ARODONATA_GATEWAY_GEXEC_TIMEOUT="45"`, and `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY="strict"`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** defaults SHALL resolve to `gateway_ssh_concurrency == 10`, `gateway_cprid_concurrency == 0` (deferring to `route_collect_concurrency`), `gateway_gexec_timeout == 30`, `gateway_ssh_connect_timeout == 10.0`, `gateway_ssh_pool_idle_ttl == 300.0`, and `gateway_ssh_port == 22`
- **AND** out-of-range concurrency or timeout values SHALL fail immediately with `pydantic.ValidationError`

#### Scenario: SCN-CONFIG-015-2 — SSH password and passphrase SecretStr fields remain masked in all serialization outputs

- **GIVEN** `ArodonataSettings` configured with `gateway_ssh_password` and `gateway_ssh_passphrase`
- **WHEN** `repr(settings)`, `settings.model_dump()`, or `settings.model_dump_json()` is invoked (directly or inside a nesting model)
- **THEN** neither plaintext SSH secret SHALL appear in Python dicts, JSON strings, or `repr()` output


---

### OpenSpec Capability: `cpcrud` (`openspec/specs/cpcrud/spec.md`)

# CPCRUD Declarative Policy-as-Code Engine Specification

## Purpose

Defines the declarative, idempotent Check Point Policy-as-Code CRUD service (`CPCRUDService`, `ArodonataClient.cpcrud`) and shorthand expression helpers for offline template validation, conflict-aware planning (`Plan`), dedicated-session execution and session staging (`ApplyReport`), and compensating rollback template generation across Security Management and MDSM domains.

## Requirements

### Requirement: Offline Template Schema Validation

**ID**: REQ-CPCRUD-001\
**Intent**: Reject malformed templates on the client before opening sessions or touching cache.\
**Non-goals**: Semantic or state-level conflicts (handled during planning, not schema validation).

`CPCRUDService.validate()` SHALL validate YAML/JSON templates against `checkpoint_ops_schema.json` (or `cpcrud_schema_path`) without making network or database calls.

#### Scenario: SCN-CPCRUD-001-1 — Invalid template returns errors offline

- **GIVEN** a template violating `checkpoint_ops_schema.json`
- **WHEN** `validate(template)` is called
- **THEN** it SHALL return a non-empty list of human-readable validation error strings
- **AND** perform zero API or database calls

### Requirement: Shorthand Object, Range, Domain, and Wildcard Application Expression Parsing

**ID**: REQ-CPCRUD-002\
**Intent**: Allow concise IP, address-range, DNS-domain, service, group, and wildcard-domain expressions with configurable naming conventions.\
**Non-goals**: Resolving live Check Point object conflicts or server-side existence (handled during planning).

`arodonata.cpcrud` SHALL parse shorthand host, network, full or compressed-octet address-range, DNS-domain, service, inline group, and wildcard application expressions (`*domain` and `*.domain`) into canonical CPCRUD specifications using `NamingPrefixes` for newly created object names while preserving legacy defaults.

#### Scenario: SCN-CPCRUD-002-1 — Compressed same-subnet IPv4 address-range naming and shorthand range input

- **GIVEN** `NamingPrefixes` configured with `address_range="Range_"`, `range_separator="_"`, and `compress_range_same_subnet=True`
- **WHEN** an expression or range object specifies `10.1.1.1` through `10.1.1.9` (including shorthand `10.1.1.1-9`) or a cross-`/24` range `10.1.1.1` through `10.1.2.9`
- **THEN** range parsing SHALL resolve bounds `("10.1.1.1", "10.1.1.9")` for `10.1.1.1-9`
- **AND** `format_address_range("10.1.1.1", "10.1.1.9")` SHALL return `"Range_10.1.1.1_9"`
- **AND** `format_address_range("10.1.1.1", "10.1.2.9")` across distinct `/24` prefixes SHALL return `"Range_10.1.1.1_10.1.2.9"`

#### Scenario: SCN-CPCRUD-002-2 — Legacy default NamingPrefixes behavior remains backward compatible

- **GIVEN** `NamingPrefixes()` instantiated with default arguments
- **WHEN** default object names are formatted
- **THEN** `format_host("10.1.1.1")` SHALL return `"Host_10.1.1.1"`
- **AND** `format_network("10.1.1.0", 24)` SHALL return `"Net_10.1.1.0_24"`
- **AND** `format_address_range("10.1.1.1", "10.1.1.9")` SHALL return `"IPR_10.1.1.1-10.1.1.9"`
- **AND** `format_group("WebServers")` SHALL return `"grpWebServers"`

#### Scenario: SCN-CPCRUD-002-3 — Wildcard application expressions normalize both leading-star and star-dot syntax

- **GIVEN** `NamingPrefixes(app_site="Site_", app_site_wildcard_marker="_")`
- **WHEN** an operator supplies `*chinacloudapi.cn` or `*.chinacloudapi.cn`
- **THEN** `format_app_site("chinacloudapi.cn", is_wildcard=True)` SHALL return `"Site__chinacloudapi.cn"` containing no `*` character
- **AND** the parsed `application-site` specification SHALL emit `primary-category: "Custom_Application_Site"`, `urls-defined-as-regular-expression: true`, and `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]`

#### Scenario: SCN-CPCRUD-002-4 — Group suffix and DNS domain shorthand expressions

- **GIVEN** `NamingPrefixes(group="", group_suffix="_Grp")`
- **WHEN** `format_group("AppAccess")` formats a group name or `.abc.com` is parsed as an object expression
- **THEN** `format_group("AppAccess")` SHALL return `"AppAccess_Grp"` without duplicating the suffix if already ending in `"_Grp"`
- **AND** `.abc.com` SHALL parse as `type: "dns-domain"`, `name: ".abc.com"`, and `is_sub_domain: true`

### Requirement: Two-Axis Conflict Resolution and Idempotent Planning

**ID**: REQ-CPCRUD-003\
**Intent**: Produce deterministic, side-effect-free execution plans that resolve name and value conflicts safely and fail closed on state-read errors.\
**Non-goals**: Opening write sessions or mutating Check Point state (handled during plan execution).

`CPCRUDService.plan()` SHALL record a `sid`-redacted `DomainStamp` per domain before state lookups, inspect domain state via an isolated per-run cache-first view gated by domain head freshness while maintaining intra-plan virtual overlay coherency across creations, updates, renames, and deletions, enforce the CPCRUD `type` allowlist and unique operation `id`s, evaluate `NameConflictPolicy` and `IpConflictPolicy`, compute `FieldChange` diffs, and return a deterministic `Plan`.

#### Scenario: SCN-CPCRUD-003-1 — Re-planning an already-applied template yields UNCHANGED or REUSE

- **GIVEN** a target domain where all desired objects, services, and rules already exist with matching attributes
- **WHEN** `CPCRUDService.plan(template)` runs against that domain
- **THEN** every `PlannedAction` SHALL have `Outcome.UNCHANGED` or `Outcome.REUSE`
- **AND** executing the resulting `Plan` in `apply()` SHALL require zero API write operations

#### Scenario: SCN-CPCRUD-003-2 — Value conflict with create_new auto-names object using NamingPrefixes

- **GIVEN** `on_ip_conflict="create_new"` is active
- **WHEN** a host, network, address-range, or service operation encounters an IP, subnet, range, or port/protocol match under a different name
- **THEN** `CPCRUDService.plan()` SHALL generate a convention-compliant name using `NamingPrefixes` (`Host_`, `Net_`, `IPR_`, `TCP_`, `UDP_`, `ICMP_` by default)

#### Scenario: SCN-CPCRUD-003-3 — Failed state lookup produces ERROR action rather than false CREATE

- **GIVEN** a domain where `show-last-published-session` fails, or a cache or API lookup (`dns-domain` leading-dot retry, name/IP lookup, service listing, rulebase read, or `where-used`) fails or returns `paging_inconsistent`
- **WHEN** `CPCRUDService.plan(template)` evaluates operations in that domain
- **THEN** it SHALL NOT treat the failure as "not found"
- **AND** it SHALL plan an `Outcome.ERROR` action (`lookup failed, nothing planned (re-plan to retry): ...`) with `sid`-redacted details
- **AND** it SHALL execute zero writes for that action and mark dependent actions as `skipped_dependency`

#### Scenario: SCN-CPCRUD-003-4 — Cache-first object and service lookups gated by exact domain head stamp

- **GIVEN** a target domain whose head `DomainStamp` (`last_published_at` and `last_session_uid`) was read at the start of `CPCRUDService.plan()`
- **WHEN** `plan()` looks up a `host`, `network`, `address-range`, `dns-domain`, `group`, or service
- **THEN** it SHALL read from the cached object or service store ONLY while the domain's stored sync state for that specific `(scope, item_type)` matches `DomainStamp.last_published_at` and `DomainStamp.last_session_uid`
- **AND** it SHALL fall back to live API queries otherwise

#### Scenario: SCN-CPCRUD-003-5 — Duplicate template operation IDs or unknown object types rejected

- **GIVEN** a template containing two operations with the same `id` or an `object_type` outside the canonical CPCRUD allowlist
- **WHEN** `CPCRUDService.plan(template)` runs
- **THEN** it SHALL raise `ValidationError` (or record a validation failure) rather than silently overwriting action results or constructing arbitrary `show-<type>` / `add-<type>` commands

#### Scenario: SCN-CPCRUD-003-6 — Intra-plan virtual overlay coherency across same-template updates, renames, and deletions

- **GIVEN** a template containing multiple sequential operations targeting the same `group`, `service-group`, network object (`host`, `network`, `application-site`, `dns-domain`), or service (`service-tcp`, `service-icmp`)
- **WHEN** an earlier step updates attributes, members, or name (`new-name`) or deletes an entity, and a subsequent step in the same `plan()` run looks up, modifies, deletes, or checks value conflicts against that entity or its prior/new values
- **THEN** `Planner` and `HybridStateReader` SHALL reflect the post-update model (including `group` and `service-group` members/metadata, object/service values, and renamed names) or deletion tombstone in the virtual overlay
- **AND** same-template updates or deletions of an earlier `CREATE` SHALL emit valid wire `"name"` identifiers instead of synthetic `"planned:"` UIDs
- **AND** a `set` targeting a virtually deleted entity SHALL fail closed with `Outcome.ERROR`, while a repeat identical update SHALL yield `Outcome.UNCHANGED`

### Requirement: Targeted Cold-Cache Value Conflict Lookups via show-objects

**ID**: REQ-CPCRUD-004\
**Intent**: Avoid expensive full-domain object and service pagination when planning against empty or stale domain caches.\
**Non-goals**: Cold-cache ICMP service value lookups (`REQ-CPCRUD-005`) or background cache synchronization.

When a domain's object or service cache slice is absent or stale during `CPCRUDService.plan()`, value-conflict lookups for `host`, `network`, `address-range`, `service-tcp`, and `service-udp` operations SHALL query `show-objects` (`type`, `filter`, `ip-only`) with exact attribute verification and intra-plan overlays instead of paginating `show-hosts`, `show-networks`, `show-services-tcp`, or `show-services-udp`.

#### Scenario: SCN-CPCRUD-004-1 — Cold-cache host and TCP service conflict checks avoid full domain listing

- **GIVEN** a target domain whose object and service cache slices are empty
- **WHEN** `CPCRUDService.plan()` evaluates `add` or `present` operations for a `host` (`10.20.30.40`) and a `service-tcp` (`port: "8443"`)
- **THEN** it SHALL query `show-objects` (`type="host"`, `filter="10.20.30.40"`, `ip-only=True`) and `show-objects` (`type="service-tcp"`, `filter="8443"`)
- **AND** it SHALL filter returned candidates by exact IP/port/protocol equality while merging intra-plan virtual additions and deletions
- **AND** it SHALL execute zero full-domain `show-hosts` or `show-services-tcp` queries

#### Scenario: SCN-CPCRUD-004-2 — Substring filter candidates are verified by exact value match

- **GIVEN** `show-objects` (`type="service-tcp"`, `filter="80"`) returns both `TCP_80` (`port="80"`) and `TCP_8080` (`port="8080"`)
- **AND** `show-objects` (`type="network"`, `filter="10.10.0.0"`, `ip-only=True`) returns both `10.10.0.0/24` and `10.10.0.0/16`
- **WHEN** `CPCRUDService.plan()` evaluates a value-conflict lookup for TCP port `"80"` or subnet `10.10.0.0/24`
- **THEN** it SHALL match only the candidate with exact `(port="80", protocol)` or exact `(subnet4="10.10.0.0", mask_length4=24)` equality

#### Scenario: SCN-CPCRUD-004-3 — Graceful fallback when custom ApiPort adapter does not implement show-objects

- **GIVEN** a cold-cache value lookup during `CPCRUDService.plan()`
- **WHEN** a custom or legacy `ApiPort` adapter returns `generic_err_command_not_recognized` for `show-objects`, or returns `paging_inconsistent` or a transport/API failure
- **THEN** `generic_err_command_not_recognized` SHALL fall back to type-scoped `show-hosts` / `show-networks` / `show-address-ranges` / `show-services-*` listing
- **AND** genuine API failures or `paging_inconsistent` errors SHALL still fail closed as `Outcome.ERROR` (`StateLookupError`)

### Requirement: Single-Page Cold-Cache ICMP Service Value Lookups

**ID**: REQ-CPCRUD-005\
**Intent**: Match built-in and custom ICMP services reliably on cold cache where `show-objects` text filters miss non-numeric names such as `echo-request`.\
**Non-goals**: Host, network, address-range, TCP, or UDP cold-cache lookups via `show-objects` (`REQ-CPCRUD-004`).

When a domain's service cache slice is absent or stale during `CPCRUDService.plan()`, ICMP value-conflict lookups SHALL query single-page `show-services-icmp` and `show-services-icmp6` listings (memoized per domain) instead of numeric text filtering on `show-objects`.

#### Scenario: SCN-CPCRUD-005-1 — Cold-cache ICMP lookup matches built-in services without numeric text filter

- **GIVEN** a target domain on cold cache where built-in `echo-request` does not contain `"8"` in its name
- **WHEN** `CPCRUDService.plan()` evaluates `add` or `present` for a `service-icmp` (`icmp-type: 8`, `icmp-code: 0`)
- **THEN** it SHALL query `show-services-icmp` (memoized per domain within the `plan()` run)
- **AND** it SHALL match `echo-request` by exact `(icmp_type, icmp_code)` equality

### Requirement: Declarative Lifecycle Support for Check Point Application-Site Objects

**ID**: REQ-CPCRUD-006\
**Intent**: Manage custom Check Point `application-site` objects end-to-end across validation, planning, rule references, and rollback.\
**Non-goals**: Incremental `url-list` add/remove patching and cross-name URL-list reuse (`REQ-CPCRUD-007`).

`CPCRUDService` SHALL validate, read, diff, plan (`add-application-site`, `set-application-site`, `delete-application-site`), and generate compensating `inverse()` rollback operations for Check Point `application-site` objects declared in `objects`, `services`, or `operations` sections, including `url-list` and `urls-defined-as-regular-expression` fields.

#### Scenario: SCN-CPCRUD-006-1 — Schema and semantic validation of application-site operations

- **GIVEN** an `application-site` operation in `objects`, `services`, or `operations` with `name`, `primary-category` (or `primary_category`), `url-list` (or `url_list`), and `urls-defined-as-regular-expression` (or `urls_defined_as_regular_expression`)
- **WHEN** `CPCRUDService.validate()` or `CPCRUDService.plan()` evaluates `application-site` operations
- **THEN** static validation SHALL succeed when `url-list` or `application-signature` is present, and reject `action="add"` operations omitting both
- **AND** static validation SHALL allow `present` metadata updates through, while `CPCRUDService.plan()` SHALL reject absent `present` targets that omit both `url-list` and `application-signature`

#### Scenario: SCN-CPCRUD-006-2 — Planning creation of a new regex application-site object

- **GIVEN** an absent `application-site` (`name: "Site_baidu.com"`, `primary-category: "Custom_Application_Site"`, `url-list: ["\\/baidu\\.com", "\\.baidu\\.com"]`, `urls-defined-as-regular-expression: true`)
- **WHEN** `CPCRUDService.plan()` evaluates a `present` or `add` operation for that object
- **THEN** it SHALL produce a `PlannedAction` with `Outcome.CREATE` and command `"add-application-site"`
- **AND** the action payload SHALL contain `"name"`, `"primary-category"`, `"url-list"`, and `"urls-defined-as-regular-expression": true`
- **AND** it SHALL register the resolved name for downstream `access-rule` `service` references

#### Scenario: SCN-CPCRUD-006-3 — Existing application-site with identical URL list and regex flag is planned as UNCHANGED

- **GIVEN** an `application-site` whose target name already exists in the domain with the same `primary-category`, the same set of URLs in `url-list`, and the same `urls-defined-as-regular-expression` boolean
- **WHEN** `CPCRUDService.plan()` evaluates the operation
- **THEN** it SHALL produce `Outcome.UNCHANGED` requiring zero write calls during `apply()`

#### Scenario: SCN-CPCRUD-006-4 — Existing application-site with different URL list respects NameConflictPolicy

- **GIVEN** an `application-site` whose target name already exists in the domain with a different `url-list` or `urls-defined-as-regular-expression` value
- **WHEN** `CPCRUDService.plan()` evaluates the operation under `on_name_conflict="error"` or `on_name_conflict="update"`
- **THEN** it SHALL produce `Outcome.ERROR` reporting `differs on [url-list]` when `on_name_conflict="error"`
- **AND** it SHALL produce `Outcome.UPDATE` with command `"set-application-site"` when `on_name_conflict="update"`

#### Scenario: SCN-CPCRUD-006-5 — Inverse rollback template restores or deletes application-site objects

- **GIVEN** a `Plan` (and optional `ApplyReport`) containing `CREATE`, `UPDATE`, or `DELETE` actions on `application-site` objects
- **WHEN** `CPCRUDService.inverse()` is called
- **THEN** it SHALL generate the corresponding compensating `delete`, `set`, or `add` `application-site` operation preserving `primary-category`, `url-list`, `urls-defined-as-regular-expression`, and `description`
- **AND** it SHALL order those operations after any dependent `access-rule` rollbacks

### Requirement: Incremental URL-List Updates and Value Reuse for Application-Site Objects

**ID**: REQ-CPCRUD-007\
**Intent**: Support safe partial `url-list` updates without clobbering concurrent entries and reuse existing `application-site` objects matching by URL set.\
**Non-goals**: Full-object creation, replacement, and deletion lifecycles for `application-site` (`REQ-CPCRUD-006`).

`CPCRUDService.plan()` SHALL accept `{"add": [...], "remove": [...]}` deltas on `application-site` `url-list` fields, compute idempotent `set-application-site` diffs, reject removals that leave `url-list` empty without `application-signature` (`DiffSafetyError` / `Outcome.ERROR`), and reuse pre-existing `application-site` objects matching by normalized URL list regardless of name.

#### Scenario: SCN-CPCRUD-007-1 — Adding and removing regex entries on an existing application-site

- **GIVEN** an existing `application-site` `"Site__chinacloudapi.cn"` containing `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]`
- **WHEN** `CPCRUDService.plan()` evaluates an update with `url-list: {"add": ["\\.partner\\.cn"], "remove": ["\\/chinacloudapi\\.cn"]}`
- **THEN** it SHALL produce `Outcome.UPDATE` (`set-application-site`) carrying the merged post-delta `url-list` (`["\\.chinacloudapi\\.cn", "\\.partner\\.cn"]`)
- **AND** it SHALL record a `FieldChange` capturing the prior and updated URL lists

#### Scenario: SCN-CPCRUD-007-2 — Removing the last URL from an application-site without an application signature fails closed

- **GIVEN** an existing `application-site` that lacks `application-signature`
- **WHEN** `CPCRUDService.plan()` evaluates a `url-list: {"remove": [...]}` delta that removes every remaining URL entry
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) explaining that an `application-site` cannot have an empty `url-list` without an `application-signature`

#### Scenario: SCN-CPCRUD-007-3 — Legacy-named application-site with identical URL list is reused on value conflict

- **GIVEN** `on_ip_conflict="reuse"` is active and an existing `application-site` `"Custom_ChinaCloud"` already holds `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]` with matching regex flag
- **WHEN** `CPCRUDService.plan()` evaluates `"Site__chinacloudapi.cn"` with that identical `url-list` and regex flag
- **THEN** it SHALL produce `Outcome.REUSE` resolving `"Site__chinacloudapi.cn"` to `"Custom_ChinaCloud"` without renaming or duplicating the existing object

### Requirement: Rule Identity Matching, Cleanup-Aware Positioning, and NAT Sentinels

**ID**: REQ-CPCRUD-008\
**Intent**: Match existing policy and NAT rules idempotently and prevent `"bottom"` insertions from landing below terminal cleanup rules.\
**Non-goals**: Incremental list-cell `add`/`remove` patching and anti-`"Any"`-widening guards (`REQ-CPCRUD-009`).

`CPCRUDService.plan()` SHALL resolve access, HTTPS, threat-prevention, and NAT rules by explicit key (`uid`, `name`, `rule_number`) or by traffic tuple, support cleanup-rule-aware `"bottom"` positioning, and normalize Check Point NAT `"Original"` and `"Any"` sentinel UIDs (`NAT_ORIGINAL_OBJECT_UID`, `NAT_ANY_OBJECT_UID`).

#### Scenario: SCN-CPCRUD-008-1 — Cleanup-aware bottom rule placement

- **GIVEN** a rulebase layer or section whose last rule is an `Any / Any / Any` cleanup rule
- **WHEN** `CPCRUDService.plan()` evaluates a new rule with `position="bottom"` or `position={"bottom": "<section>"}`
- **THEN** it SHALL anchor the new rule at `{"above": "<cleanup_rule_uid>"}` instead of placing it after the cleanup rule

#### Scenario: SCN-CPCRUD-008-2 — NAT rule traffic matching with Original sentinel normalization

- **GIVEN** a live NAT rulebase where Check Point dereferences untranslated fields to the `"Original"` sentinel UID (`NAT_ORIGINAL_OBJECT_UID`)
- **WHEN** a NAT rule with empty or `"Original"` `translated-*` fields is planned against that rulebase
- **THEN** `CPCRUDService.plan()` SHALL match `NAT_ORIGINAL_OBJECT_UID` as equivalent to no translation so re-applying the template reports `Outcome.UNCHANGED` rather than creating a duplicate rule

### Requirement: Incremental List-Cell Patching and Anti-Any-Widening Guards for Policy Rules

**ID**: REQ-CPCRUD-009\
**Intent**: Enable targeted member additions and removals on policy rule cells while preventing accidental rule widening to `"Any"` or silent rule creation.\
**Non-goals**: Rule position anchoring and NAT `"Original"` sentinel normalization (`REQ-CPCRUD-008`).

`CPCRUDService` SHALL support `{"add": [...], "remove": [...]}` deltas on list-valued policy rule fields (`source`, `destination`, `service`, `protected-scope`, `site-category`, `install-on`), enforce target existence on `set`/`update` and delta operations, block unsafe `"Any"` widening or collision (`DiffSafetyError` / `Outcome.ERROR`), generate `inverse()` rollbacks, and replicate these behaviors in `FileReplayApiMock`.

#### Scenario: SCN-CPCRUD-009-1 — Adding and removing sources, destinations, and services in an existing access rule

- **GIVEN** `"Host_10.1.1.1"` is created earlier in the same template and an `access-rule` exists in the target layer
- **WHEN** `CPCRUDService.plan()` evaluates `operation: "set"` with `uid` (or `name`/`rule_number`), `source: {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}`, and `service: {"add": ["TCP_8443"]}`
- **THEN** it SHALL plan `Outcome.UPDATE` (`set-access-rule`) with `depends_on` referencing the `"Host_10.1.1.1"` create action
- **AND** the wire payload SHALL carry incremental `{"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}` on `source` and `{"add": ["TCP_8443"]}` on `service`
- **AND** `CPCRUDService.inverse()` (`build_inverse_template()`) SHALL generate a compensating `set-access-rule` restoring the dereferenced `prior_state`

#### Scenario: SCN-CPCRUD-009-2 — Removing all remaining objects from a rule traffic or install cell is rejected to prevent Any widening

- **GIVEN** an existing policy rule with members in `source`, `destination`, `service`, `protected-scope`, `site-category`, or `install-on`
- **WHEN** `CPCRUDService.plan()` evaluates an incremental `{"remove": [...]}` patch that would leave that cell empty
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) refusing to empty the cell so Check Point cannot implicitly widen the rule to `"Any"`

#### Scenario: SCN-CPCRUD-009-3 — Adding specific objects to a rule cell currently set to Any requires explicit removal of Any

- **GIVEN** an existing policy rule with `source: ["Any"]`
- **WHEN** `CPCRUDService.plan()` evaluates `source: {"add": ["Host_10.1.1.1"]}` without `"Any"` in `remove`
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) requiring `"Any"` to be removed explicitly when narrowing a rule cell
- **AND** when `"Any"` IS explicitly listed in `remove`, `FieldChange.removed_items` SHALL record `["Any"]` while stripping `"Any"` from the Check Point wire `remove` array

#### Scenario: SCN-CPCRUD-009-4 — Adding Any via an incremental rule delta is rejected

- **GIVEN** an existing policy rule
- **WHEN** `CPCRUDService.plan()` evaluates an incremental `{"add": ["Any"]}` delta on a list-valued policy rule cell
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) refusing to add `"Any"` incrementally

#### Scenario: SCN-CPCRUD-009-5 — Unmatched rule with incremental cell deltas fails closed under any verb

- **GIVEN** no existing rule matches the target selector in the domain layer
- **WHEN** `CPCRUDService.plan()` evaluates a policy rule carrying `{"add": ...}` or `{"remove": ...}` cell deltas under `operation: "present"`, omitted `operation`, or `operation: "set"`
- **THEN** it SHALL emit `Outcome.ERROR` instead of falling back to `Outcome.CREATE` with `"Any"` traffic cells

#### Scenario: SCN-CPCRUD-009-6 — Explicit set or update operation targeting a missing rule, group, object, or service fails closed

- **GIVEN** a target rule, group, service, or object that does not exist in the domain
- **WHEN** `CPCRUDService.plan()` evaluates an operation with `operation: "set"` or `operation: "update"`
- **THEN** it SHALL emit `Outcome.ERROR` reporting that the target does not exist rather than creating a new rule or object

#### Scenario: SCN-CPCRUD-009-7 — FileReplayApiMock applies incremental url-list and rule cell updates faithfully

- **GIVEN** an active work session in `FileReplayApiMock`
- **WHEN** `FileReplayApiMock` processes `set-application-site` or `set-*-rule` with `{"add": [...], "remove": [...]}` patches or list replacements
- **THEN** subsequent reads and `show-changes` inside the emulator SHALL reflect the updated URL list or dereferenced rule traffic members accurately

### Requirement: Dedicated-Session Plan Execution and Stale-Plan Safeguards

**ID**: REQ-CPCRUD-010\
**Intent**: Execute planned writes atomically per domain only while the domain head matches the planned snapshot and guarantee session cleanup on failure.\
**Non-goals**: Retaining unpublished sessions for external approval or adopting staged sessions (`REQ-CPCRUD-011`).

`CPCRUDService.apply()` and `stream_apply()` SHALL execute only allowlisted `(object_type, operation)` commands in an isolated `WriteSession` per domain (defaulting omitted session names to `arodonata-cpcrud*`), re-verify the `DomainStamp` head before each pass and pre-`publish`, shield `discard` before `logout` on any `BaseException`, and invalidate domain caches post-`publish`.

#### Scenario: SCN-CPCRUD-010-1 — Stale plan abort when domain published after planning

- **GIVEN** a `Plan` recording a `DomainStamp` for a target domain
- **WHEN** `apply(plan, force=False)` or `stream_apply(plan, force=False)` runs on the initial pass, on any `retry_remaining` pass, or pre-`publish`
- **AND** the domain's `show-last-published-session` UID or `last_published_at` differs from `DomainStamp` (including `None -> published` or unreadable head)
- **THEN** `CPCRUDService` SHALL mark all remaining actions in that domain as `Outcome.PLAN_STALE`
- **AND** it SHALL discard any uncommitted write session if staleness is detected pre-`publish`
- **AND** it SHALL publish zero writes in that domain

#### Scenario: SCN-CPCRUD-010-2 — Forged or unlisted action command rejected before execution

- **GIVEN** a `Plan` containing a `PlannedAction` whose `(object_type, operation)` is outside the canonical CPCRUD command allowlist or whose `command` field disagrees with that allowlist
- **WHEN** `apply(plan)` or `stream_apply(plan)` is called
- **THEN** `CPCRUDService` SHALL raise `ValidationError` before opening a session or sending any Web API call

#### Scenario: SCN-CPCRUD-010-3 — Unhandled exception, cancellation, or publish failure discards uncommitted session before logout

- **GIVEN** an open domain write session during `apply()` or `stream_apply()` (unless `no_publish=True` and `keep_session=True` completed cleanly or recorded the staged session prior to error)
- **WHEN** an unhandled exception, `asyncio.CancelledError`, or `publish` transport/task failure occurs
- **THEN** `CPCRUDService` SHALL shield `discard` followed by `logout_sid` in `finally` so no uncommitted changes or object locks remain orphaned on the management server
- **AND** when `keep_session=True` is active, any opened staged session SHALL be recorded as soon as the session is created

#### Scenario: SCN-CPCRUD-010-4 — Post-publish domain cache invalidation and retry_remaining folding

- **GIVEN** `apply()` publishes changes in a domain or runs additional passes when `retry_remaining > 0`
- **WHEN** a domain `publish` succeeds or retry passes execute remaining failed actions
- **THEN** `client.invalidate_domain(mgmt_name, domain_name)` SHALL be called after `publish` so subsequent reads re-synchronize the domain
- **AND** each `retry_remaining` pass SHALL re-verify domain head freshness (never forcing `force=True` automatically) and fold its `ApplyReport` into the cumulative `ApplyReport`

### Requirement: Non-Disruptive Staged Session Retention, Adoption, Publish, and Discard

**ID**: REQ-CPCRUD-011\
**Intent**: Support external review and delayed commit/rollback of staged Web API sessions without disrupting SmartConsole or foreign administrator sessions.\
**Non-goals**: Immediate single-pass `apply()` publication (`REQ-CPCRUD-010`) or compensating template generation (`REQ-CPCRUD-012`).

`CPCRUDService` and `ArodonataClient` SHALL support `no_publish=True, keep_session=True` session staging (`arodonata-cpcrud-staged`) and `publish_staged_session`, `stream_publish_staged_session`, and `discard_staged_session` adoption only after `show-session` provenance verification, defaulting to non-disruptive `take-over-session` and disconnecting active sessions only under explicit `force_disconnect=True`.

#### Scenario: SCN-CPCRUD-011-1 — Keep-session staging mode preserves unpublished session for external workflow

- **GIVEN** an executable `Plan`
- **WHEN** `apply(plan, no_publish=True, keep_session=True)` or `stream_apply(plan, no_publish=True, keep_session=True)` is called
- **THEN** `CPCRUDService` SHALL assign a default `arodonata-cpcrud-staged` session name when none was supplied
- **AND** it SHALL leave the dedicated write session open without publishing
- **AND** it SHALL record `StagedSessionInfo` (`sid`, `server_ip`, `session_uid`, `session_name`, `sid` redacted in `repr()`/logs) in `ApplyReport.staged_sessions` and the internal `Executor._staged_sessions` LRU registry (256 entries) upon creation
- **AND** `stream_apply()` SHALL emit a `StagedSessionEvent`

#### Scenario: SCN-CPCRUD-011-2 — Staged session publication adopts ownership via take-over-session and invalidates domain cache

- **GIVEN** a previously staged open Web API session identified by `session_uid`
- **WHEN** `await client.publish_staged_session(mgmt_name, domain, session_uid=session_uid, ...)` or `client.stream_publish_staged_session(...)` is called
- **THEN** the service SHALL reuse a caller-supplied `sid` directly when `show-session {}` confirms `uid == session_uid` in an open state
- **AND** otherwise it SHALL open a dedicated `arodonata-cpcrud-adopt` helper session and read `show-session {}` (`initial_uid`, `current_user`)
- **AND** it SHALL verify via `show-session {"uid": session_uid}` that the target session is open and eligible (`keep_session=True` registry, `arodonata*` name, `expected_session_name`, or same-user `WEB_API` when `allow_foreign=False`)
- **AND** when adopting via helper session, it SHALL issue `take-over-session` (`{"uid": session_uid}`) omitting `disconnect-active-session` unless `force_disconnect=True`
- **AND** it SHALL fall back to `switch-session` only after provenance verification passes, reporting both errors if both fail
- **AND** it SHALL immediately discard the detached helper session via `discard {"uid": initial_uid}` so no empty helper session remains open
- **AND** it SHALL execute `publish` while polling task progress, log out cleanly, and call `client.invalidate_domain(mgmt_name, domain)`

#### Scenario: SCN-CPCRUD-011-3 — Staged session discard adopts ownership via take-over-session before discarding

- **GIVEN** an open or orphaned staged session identified by `session_uid`
- **WHEN** `await client.discard_staged_session(mgmt_name, domain, session_uid=session_uid, ...)` is called
- **THEN** the service SHALL reuse an active matching `sid` when `show-session {}` confirms `uid == session_uid`, or verify open Web API / Arodonata provenance via an `arodonata-cpcrud-adopt` helper session
- **AND** when adopting via helper session, it SHALL issue non-disruptive `take-over-session` (`disconnect-active-session` omitted/`False` unless `force_disconnect=True`)
- **AND** it SHALL fall back to `switch-session` only after provenance verification passes, reporting both errors if both fail
- **AND** it SHALL discard the detached `arodonata-cpcrud-adopt` helper session via `discard {"uid": initial_uid}`
- **AND** it SHALL execute `discard` on the adopted session and log out cleanly

#### Scenario: SCN-CPCRUD-011-4 — Foreign, active SmartConsole, or already-finalized session UID refused during staged adoption

- **GIVEN** a `session_uid` belonging to a SmartConsole session, another user's Web API session (`allow_foreign=False`), a mismatched `expected_session_name`, an already published/discarded session, or an active session when `force_disconnect=False`
- **WHEN** `publish_staged_session`, `stream_publish_staged_session`, or `discard_staged_session` is called
- **THEN** the service SHALL refuse foreign, SmartConsole (`application` outside `""`/`"web_api"`/`"arodonata"`), or finalized sessions before issuing `take-over-session` or `switch-session`
- **AND** when `force_disconnect=False`, `take-over-session` SHALL omit `disconnect-active-session` so an active holder is never forcibly disconnected
- **AND** it SHALL log out any fresh helper session cleanly and return a failed `ApiCallResult` (or failure event)

### Requirement: Compensating Rollback Template Generation

**ID**: REQ-CPCRUD-012\
**Intent**: Build safe, schema-valid rollback templates that invert only confirmed mutations using concrete server UIDs and captured prior state.\
**Non-goals**: Executing the generated rollback template against Check Point (performed via a separate `plan()` and `apply()` run).

`CPCRUDService.inverse(plan, report)` (and `build_inverse_template()`) SHALL build a schema-valid compensating template from `Plan` and `ApplyReport`, inverting only actions that actually succeeded when `report` is supplied, targeting created objects by the concrete `uid` returned in `ApplyReport` (refusing unsafe delete-by-name for unexecuted `planned:` UIDs), and restoring all mutated fields present in `PlannedAction.prior_state`.

#### Scenario: SCN-CPCRUD-012-1 — Inverse template restores deleted and updated objects and removes created ones

- **GIVEN** a `Plan` and an `ApplyReport` from an apply pass where some actions succeeded and others failed or were skipped/stale
- **WHEN** `CPCRUDService.inverse(plan, report)` is called
- **THEN** it SHALL return a dictionary valid against `checkpoint_ops_schema.json` containing compensating operations ONLY for actions that succeeded in `report`
- **AND** it SHALL delete `CREATE` actions strictly by the concrete `uid` recorded in `report` (skipping any `CREATE` that lacks a real created UID)
- **AND** it SHALL restore all prior field values from `prior_state` for `UPDATE` actions and re-create `DELETE` actions from `prior_state`

### Requirement: Public CPCRUDService Options and Package Helper Exports

**ID**: REQ-CPCRUD-013\
**Intent**: Expose configurable conflict policies, naming overrides, schema path overrides, and pure helper primitives cleanly across `CPCRUDService` and `arodonata.cpcrud`.\
**Non-goals**: Internal multi-action plan execution semantics (`REQ-CPCRUD-010`, `REQ-CPCRUD-011`).

`CPCRUDService` SHALL support `schema_path=` on `validate()` and `on_name_conflict=`, `on_ip_conflict=`, `naming_prefixes=`, and `validate_schema=` on `plan()`, while `arodonata.cpcrud` SHALL export typed models (`Plan`, `PlannedAction`, `ApplyReport`, `ActionResult`, `StagedSessionInfo`, `NamingPrefixes`), enums (`Outcome`, conflict policies), and pure helper primitives.

#### Scenario: SCN-CPCRUD-013-1 — CPCRUDService.validate and plan accept explicit schema, policy, and naming overrides

- **WHEN** callers invoke `CPCRUDService.validate(template, schema_path=...)` and `CPCRUDService.plan(template, on_name_conflict=..., on_ip_conflict=..., naming_prefixes=..., validate_schema=False)`
- **THEN** `validate()` SHALL validate against the explicit `schema_path` offline
- **AND** `plan()` SHALL honor the per-call conflict policies, naming prefixes, and `validate_schema` toggle

### Requirement: Per-Rulebase Track Wire Encoding, Fail-Closed Defaults, and Validation Parity

**ID**: REQ-CPCRUD-014\
**Intent**: Ensure CPCRUD schema validation, planning, and rollback match Check Point Web API wire formats, fail-closed rule defaults, and anti-widening invariants across all rulebase types.\
**Non-goals**: Base shorthand expression parsing (`REQ-CPCRUD-002`) or rule list-cell patch syntax (`REQ-CPCRUD-009`).

`CPCRUDService` SHALL encode `track` as a settings object (`{"type": ...}`) for `access` rules and a plain string for `https`/`threat` rules, default omitted rule actions fail-closed (`"Drop"` for `access`, `"Inspect"` for `https`, `"Optimized"` for `threat`), reject empty list replacements (`[]`, `""`, `[""]`) and `default_any` coercion on `install-on`, and infer omitted `type` with `operation > state > action` precedence and `check_where_used` schema support during `validate()`.

#### Scenario: SCN-CPCRUD-014-1 — Access vs HTTPS/Threat track wire encoding and sub-field diffs

- **GIVEN** an existing `access`, `https`, or `threat` rule in Check Point
- **WHEN** `CPCRUDService.plan()` and `execute()` create, update, or roll back rules with `track` settings (including `accounting`, `per-session`, `per-connection`, `alert`, or `enable-firewall-session` on `access` rules)
- **THEN** `access` rule payloads SHALL encode `track` as a `TrackSettingsForRequest` object and detect sub-field diffs while `https` and `threat` payloads SHALL encode `track` as a plain string
- **AND** compensating rollback templates SHALL preserve the prior `track` object or string wire representation

#### Scenario: SCN-CPCRUD-014-2 — Fail-closed rule defaults, install-on anti-Any guard, and empty-list rejection

- **GIVEN** a CPCRUD rule operation omitting `rule_action`/`action`, omitting `install-on`, or attempting an empty list replacement (`[]`, `""`, `[""]`)
- **WHEN** `CPCRUDService.validate()` or `plan()` evaluates the rule operation
- **THEN** omitted rule actions SHALL resolve fail-closed to `"Drop"` (`access`), `"Inspect"` (`https`), or `"Optimized"` (`threat`) identically across planning and unnamed-rule traffic matching
- **AND** `install-on` SHALL NOT default to `"Any"`, empty list replacements SHALL fail with `ValidationError` / `DiffSafetyError`, and `is_cleanup_rule` SHALL require `Any`/`Any`/`Any` traffic even when `"cleanup"` appears in the rule name

#### Scenario: SCN-CPCRUD-014-3 — Offline validation parity, multi-target state continuity, and NAT/resolved-object parity

- **GIVEN** a multi-target CPCRUD template with omitted `type` on rules/groups, `check_where_used: true`, or NAT/access rules carrying `_resolved_objects`
- **WHEN** `CPCRUDService.validate()` and `plan()` execute across multiple targets referencing the same domain
- **THEN** `validate()` SHALL infer default types, apply `operation > state > action` precedence, and accept `check_where_used`
- **AND** `plan()` SHALL preserve failure propagation, name resolutions, and `depends_on` edges across targets on the same domain while passing resolved object dictionaries to NAT and traffic-tuple helpers

### Requirement: Hardened Staged Session Lifecycle, Provenance, and Placeholder-Free Rollback

**ID**: REQ-CPCRUD-015\
**Intent**: Prevent dedicated session leaks, stale staged publishes, synthetic UID leaks in rollback templates, and dead provenance checks in staged CPCRUD workflows.\
**Non-goals**: Base staged session registry persistence (`REQ-CPCRUD-011`) or compensating rollback ordering (`REQ-CPCRUD-012`).

`CPCRUDService` SHALL shield staged-session `logout_sid` cleanup under cancellation and `ServerIdentityError`, verify domain-head freshness before publishing staged sessions, align `arodonata*` session provenance checks with `REQ-CPCRUD-011`, strip synthetic `planned:` UIDs from rollback `UPDATE` operations, and restore parent-group memberships and `service-group` rollbacks accurately.

#### Scenario: SCN-CPCRUD-015-1 — Staged session cleanup shields cancellation and verifies head staleness before publish

- **GIVEN** an active or adopted staged `CPCRUDService` session (`publish_staged_session`, `discard_staged_session`, or `execute(..., keep_session=True)`)
- **WHEN** `asyncio.CancelledError` or `ServerIdentityError` interrupts registration, adoption, publish, or discard, OR the domain published head changed since staging
- **THEN** temporary/owned sessions SHALL be logged out via shielded `logout_sid` cleanup without leaking open Check Point sessions
- **AND** `publish_staged_session` SHALL reject stale domain heads when `allow_stale=False` and enforce consistent `arodonata*` provenance rules

#### Scenario: SCN-CPCRUD-015-2 — Rollback templates strip synthetic planned UIDs and invert group/service-group mutations

- **GIVEN** a CPCRUD plan that creates and subsequently updates an entity in the same run (`planned:<type>:<name>`), modifies group memberships, or modifies a `service-group`
- **WHEN** `CPCRUDService.inverse()` generates a compensating rollback template
- **THEN** rollback `UPDATE` operations SHALL omit synthetic `planned:` UIDs rather than emitting placeholder identifiers
- **AND** group and `service-group` rollbacks SHALL restore prior parent-group memberships and route `service-group` inversions to the group inverter

### Requirement: Unified CPCRUD State-Reader Lookups, Single-Pass Planning, and Split Differ/Executor/Inverse Helpers

**ID**: REQ-CPCRUD-016\
**Intent**: Eliminate behavioral drift across mirrored CPCRUD object/service lookup mixins, duplicated staged-session finalizers, repeated inverse helpers, duplicated step collection, and high-branching diff functions.\
**Non-goals**: Base CPCRUD expression evaluation (`REQ-CPCRUD-002`) or staged session registry persistence (`REQ-CPCRUD-011`).

`HybridStateReader` SHALL consolidate cache/overlay/live lookup helpers in `_HybridStateReaderBase` (with exact service-name checks), `Planner.decide` SHALL cache target steps in `_DomainPlanState`, `differ.py` SHALL delegate to per-type diff helpers, and `Executor`/`inverse.py` SHALL share staged-session and prior-field helpers.

#### Scenario: SCN-CPCRUD-016-1 — Unified state reader enforces exact service name match and shared staged/inverse helpers preserve semantics

- **GIVEN** a `HybridStateReader` service lookup where cache returns a mismatched service name, an adopted staged session interrupted by error or cancellation, or an inverse rollback over prior fields
- **WHEN** `get_service_by_name()`, `stream_publish_staged_session()`, `discard_staged_session()`, or `CPCRUDService.inverse()` executes
- **THEN** `get_service_by_name()` SHALL reject mismatched service names identically to `get_object_by_name()`
- **AND** adopted staged operations SHALL shield `logout_sid` cleanup through one shared runner, and `inverse()` SHALL copy prior fields uniformly via shared helpers

#### Scenario: SCN-CPCRUD-016-2 — Single-pass planner step collection and split object/rule differs maintain exact plan parity

- **GIVEN** a multi-target CPCRUD template modifying hosts, networks, ranges, application sites, NAT rules, and policy rules
- **WHEN** `Planner.decide()`, `compute_object_diff()`, and `compute_rule_diff()` compute actions
- **THEN** `_collect_ordered_steps` SHALL be evaluated at most once per target during `Planner.decide()` with per-domain state stored in `_DomainPlanState`
- **AND** per-type object and rule diff helpers SHALL produce identical actions and field diffs across every entity and rulebase type

### Requirement: Fail-Closed Staged Publishing, Active Where-Used Enforcement, Empty-List Inverse Rollback, and Unified Entity Planning

**ID**: REQ-CPCRUD-017\
**Intent**: Prevent stale staged publishes after LRU eviction or restart, enforce `check_where_used` across all entity deletions, restore newly added groups/tags on rollback, and honor `check_domain_head` consistently.\
**Non-goals**: Base CPCRUD shorthand parsing (`REQ-CPCRUD-002`) or HMAC MCP plan signing (`REQ-MCP-009`).

`Executor` SHALL fail closed on `publish_staged_session(..., allow_stale=False)` when no verified baseline stamp is present, honor `check_domain_head` across all passes, enforce non-empty `check_where_used` usage across objects, services, and groups via unified entity planning, and emit `groups: []` / `tags: []` in `inverse()` when newly added.

#### Scenario: SCN-CPCRUD-017-1 — Fail-closed allow_stale=False staged publishing and consistent check_domain_head dispatch

- **GIVEN** a staged session whose entry was evicted from `Executor._staged_sessions` or adopted post-restart, or an `Executor(check_domain_head=custom_cb)` instance
- **WHEN** `stream_publish_staged_session(..., allow_stale=False)` runs without an explicit baseline stamp, or `apply()` / `stream_apply()` runs retry passes
- **THEN** `stream_publish_staged_session` SHALL fail closed when no verified baseline stamp is available (while accepting explicit baseline stamps forwarded from `stored_staged`)
- **AND** `apply()` and `stream_apply()` SHALL invoke `check_domain_head` consistently across all domain-head verification paths

#### Scenario: SCN-CPCRUD-017-2 — check_where_used blocks referenced objects, services, and groups via unified entity planner

- **GIVEN** a CPCRUD `delete` step with `check_where_used: true` on an object (`host`), service (`service-tcp`), `group`, or `service-group` that has active `used-directly`/`used-indirectly` references outside deleted plan entities
- **WHEN** `CPCRUDService.plan()` executes via the consolidated entity planner
- **THEN** `plan()` SHALL emit `Outcome.ERROR` and block deletion rather than discarding `where-used` usage data

#### Scenario: SCN-CPCRUD-017-3 — inverse() restores empty groups and tags on previously ungrouped/untagged entities

- **GIVEN** an existing host, service, `group`, or `service-group` with `groups=[]` and `tags=[]` that was updated to add parent `groups` or `tags`
- **WHEN** `CPCRUDService.inverse(plan, report)` generates a compensating rollback template
- **THEN** the rollback `set-*` operations SHALL emit `groups: []` and `tags: []` whenever those fields were mutated from empty prior state

### Requirement: Strict Operation IDs, Virtual Rule Overlay Integrity, Protocol Zero Fidelity, and Concurrent/Owner-Fair Execution

**ID**: REQ-CPCRUD-018\
**Intent**: Reject blank or duplicate template IDs via unified verb normalization, prevent intra-plan virtual rule traffic collisions, preserve `ip_protocol=0` and access inline layers, restore empty description/additional-categories fields, and make concurrent executor/registry state race-free and owner-fair.\
**Non-goals**: Staged baseline verification (`REQ-CPCRUD-017`) or schema path settings (`REQ-CONFIG-009`).

CPCRUD SHALL reject blank/duplicate IDs via shared verb parsing, preserve `ip_protocol=0`, dereference `AccessRuleEntry` inline layers, isolate planned virtual rule traffic matching, restore empty `description`/`additional-categories` on rolling back `UPDATE`s, return per-call `ApplyReport`s, and evict staged sessions owner-fairly.

#### Scenario: SCN-CPCRUD-018-1 — Non-blank unique operation IDs, intra-plan virtual rule overlays, IP protocol zero, inline-layer deref, and empty-field inverse rollback

- **GIVEN** templates with blank or duplicate `id` fields, virtual rules created then chained in one plan (`explicit id` or distinct-named bottom rules), a service with `ip_protocol=0` (`HOPOPT`), an `AccessRuleEntry` with `inline-layer`, or an `UPDATE` adding `description`/`additional-categories` from empty prior state
- **WHEN** validation, planning, diffing, or `inverse()` runs
- **THEN** validator and planner SHALL reject blank/duplicate IDs via shared verb normalization, planner SHALL update virtual rule overlays without colliding differently named rules across traffic tuples, differ SHALL preserve `0` protocols and access inline layers, and inverse SHALL emit empty `""`/`[]` restoration values

#### Scenario: SCN-CPCRUD-018-2 — Race-free concurrent Executor.apply reports and owner-fair staged session registry eviction

- **GIVEN** concurrent `Executor.apply()` coroutines on one `Executor` instance, or a full 256-entry staged session registry holding single-session peers alongside a greedy multi-session owner
- **WHEN** concurrent applies execute or a new owner stages a 257th session
- **THEN** each `Executor.apply()` call SHALL return its own isolated `ApplyReport` from the completion event without shared-attribute races, and staged registry eviction SHALL discard the new or greedy multi-session owner's oldest SID while preserving single-session peers

### Requirement: Virtual Rule Cleanup Anchoring, Full Delta Overlays, and Context-Aware Staged Isolation

**ID**: REQ-CPCRUD-019\
**Intent**: Prevent intra-plan rules from landing below cleanup rules, bypassing anti-`Any`-widening guards, failing `where-used` checks, or evicting peer MCP callers' staged sessions.\
**Non-goals**: Altering CPCRUD YAML/JSON template schema syntax (`REQ-CPCRUD-001`).

Virtual rule overlays MUST preserve renamed indices, anchor created rules before trailing cleanup rules, apply incremental `{add, remove}` cell deltas and rule attributes, and fail closed on unnamed virtual rule updates/deletes. Virtual `where-used` filtering MUST recognize virtually deleted rules and active renamed entities, and `Executor` staged session tracking MUST isolate distinct `UserContext` callers without single-peer eviction.

#### Scenario: SCN-CPCRUD-019-1 — Cleanup-safe virtual rule placement, delta overlays, and where-used accuracy

- **GIVEN** a plan that renames or creates rules before adding `position="bottom"` rules, patches list cells via `{add, remove}` deltas, deletes or renames referenced entities, or targets an unnamed planned rule
- **WHEN** the CPCRUD planner resolves rule positions, updates virtual overlays, checks `where-used`, or validates intra-plan targets
- **THEN** renamed rules SHALL stay above trailing cleanup rules, virtual updates SHALL preserve `{add, remove}` deltas and rule fields for anti-`Any`-widening checks, and unnamed virtual rule mutations SHALL fail closed at plan time
- **AND** `where-used` checks SHALL ignore virtually deleted rules and keep active renamed referencing entities

#### Scenario: SCN-CPCRUD-019-2 — UserContext isolation and peer-safe eviction in Executor staged sessions

- **GIVEN** distinct authenticated `UserContext` callers sharing one `ArodonataClient` / `Executor` without separate `AuthContext` credentials at full 256-entry capacity
- **WHEN** `Executor` registers a newly staged Check Point session
- **THEN** `owner_key` SHALL incorporate `UserContext` caller identity alongside `AuthContext`
- **AND** eviction SHALL never discard a distinct single-session peer's uncommitted session

### Requirement: Enforced Staged Owner Keys and Safe Chained Virtual Rule Overlays

**ID**: REQ-CPCRUD-020\
**Intent**: Prevent cross-caller staged SID reuse and eliminate virtual-rule position leaks, broken rename chains, and anti-Any bypasses.\
**Non-goals**: Altering template JSON schema keywords (`REQ-CPCRUD-001`).

`Executor` staged-session adoption, publish, and discard MUST verify `owner_key` (`AuthContext` + `UserContext`) and refuse mismatched owners when `allow_foreign=False`. Virtual rule overlays MUST strip `'Any'` on `protected-scope`, `site-category`, and `install-on` list patches, MUST resolve rule positions without leaking `planned:` UIDs (with `depends_on` edges), and MUST preserve `resolved_name`/`target_uid` on rule renames.

#### Scenario: SCN-CPCRUD-020-1 — Staged session adoption refuses cross-caller SID reuse when owner_key differs

- **GIVEN** Caller A stages a session (`no_publish=True, keep_session=True`) in a shared `Executor`
- **WHEN** Caller B with a different `AuthContext` or `UserContext` calls `publish_staged_session` or `discard_staged_session` with `session_uid` and `allow_foreign=False`
- **THEN** the operation SHALL refuse with `foreign_session_refused` without reusing Caller A's SID or bypassing `known_creator_mismatch`

#### Scenario: SCN-CPCRUD-020-2 — Virtual list patches strip Any, positions avoid planned: UIDs, and renames chain cleanly

- **GIVEN** a CPCRUD plan chaining rule creation above a planned cleanup rule, a rule rename followed by an update, or narrowing `protected-scope`/`site-category`/`install-on` from `["Any"]`
- **WHEN** `Planner.decide()` builds the execution plan
- **THEN** resolved rule positions SHALL NOT emit `planned:` placeholder UIDs and SHALL record `depends_on` to the anchor rule
- **AND** rule renames SHALL populate `resolved_name` and preserve planned `target_uid` for `depends_on` / failure-skipping, while chained `{add, remove: ["Any"]}` patches on non-traffic cells SHALL strip `"Any"` from virtual state

### Requirement: Strict Unscoped Staged Owner Isolation and Pre-Takeover Staleness Validation

**ID**: REQ-CPCRUD-021\
**Intent**: Prevent scoped callers from adopting unscoped empty-owner_key staged sessions and prevent failed stale-plan checks from disconnecting or hijacking active Check Point sessions.\
**Non-goals**: Changing explicit `allow_foreign=True` administrative override behavior (`REQ-CPCRUD-017`).

Staged-session ownership verification MUST compare `staged_entry.owner_key == caller_owner_key` unconditionally so scoped callers cannot adopt unscoped (`""`) staged entries when `allow_foreign=False`, and direct-SID verification MUST enforce `known_creator_mismatch`. `publish_staged_session(allow_stale=False)` MUST verify baseline presence and domain-head staleness after provenance checks and BEFORE `take-over-session` or `disconnect-active-session` runs.

#### Scenario: SCN-CPCRUD-021-1 — Scoped caller cannot adopt unscoped staged session without allow_foreign=True

- **GIVEN** Caller A stages a session (`no_publish=True, keep_session=True`) without `AuthContext`/`UserContext` (`owner_key=""`)
- **WHEN** Caller B with a non-empty `AuthContext` or `UserContext` calls `publish_staged_session` or `discard_staged_session` with `allow_foreign=False`
- **THEN** `Executor` SHALL refuse with `foreign_session_refused` (or `known_creator_mismatch` on direct-SID mismatch) without reusing Caller A's live SID or baseline

#### Scenario: SCN-CPCRUD-021-2 — Stale-plan rejection executes before take-over-session and force_disconnect

- **GIVEN** a staged session whose baseline is missing or whose domain head drifted since staging
- **WHEN** `publish_staged_session(..., allow_stale=False, force_disconnect=True)` is invoked
- **THEN** `Executor` SHALL verify provenance first, reject with `stale_plan` before invoking `take-over-session` or disconnecting an active holder, and leave any direct SID intact

### Requirement: Rule Namespace Isolation, Section-Scoped Virtual Rules, Parent-Group Dependencies, and Exact ICMP Matching

**ID**: REQ-CPCRUD-022\
**Intent**: Eliminate cross-namespace rule/object pollution, intra-plan virtual rule section/layer collisions, missing parent-group dependencies on CREATE, and lossy ICMP code matching.\
**Non-goals**: Changing Check Point template JSON schema keywords (`REQ-CPCRUD-001`).

CPCRUD MUST isolate rule renames and failures from object/service `name_resolutions` and failed object-name sets. Virtual rules MUST carry `target_key`-scoped UIDs, `section_name`/`section_uid` (with `'top'` anchor support), and scoped `DELETE` keys. CREATE steps MUST resolve `groups` via `name_resolutions` with `depends_on` tracking, and `find_icmp_service()` MUST require exact `(icmp_type, icmp_code)` equality when `icmp_code` is `None`.

#### Scenario: SCN-CPCRUD-022-1 — Rule renames and failures stay isolated from objects and across policy layers

- **GIVEN** a plan with same-named rules across `LayerA` and `LayerB` alongside a network object sharing that name
- **WHEN** a rule in `LayerB` is renamed or fails while `LayerA` rules and object-referencing rules/groups are planned
- **THEN** `LayerB`'s rule rename or failure SHALL NOT rewrite or skip object references or cross-layer rule actions, while within-layer `DELETE -> CREATE` retains `depends_on`

#### Scenario: SCN-CPCRUD-022-2 — Section-scoped virtual rules anchor cleanup ordering and CREATE resolves parent groups

- **GIVEN** a plan creating a section cleanup rule and allow rule at `{"bottom": "DMZ"}` (plus `{"top": "DMZ"}`), and a host with `groups=["OldParent"]` after renaming `"OldParent"`
- **WHEN** `Planner.decide()` generates the execution plan
- **THEN** the allow rule SHALL anchor `{"above": "<cleanup_rule>"}` and `'top'` virtual rules SHALL stay at the top of `"DMZ"`
- **AND** CREATE `groups` payloads SHALL resolve `"OldParent"` to its new name and emit `depends_on` / failure propagation for parent groups

#### Scenario: SCN-CPCRUD-022-3 — All-codes ICMP service lookup does not match code-specific ICMP services

- **GIVEN** a domain containing a code-specific ICMP service (e.g., type `3`, code `1`) and no all-codes type `3` service (`icmp_code=None`)
- **WHEN** a plan declares all-codes `icmp/3` under `on_ip_conflict="reuse"`
- **THEN** `CPCRUD` SHALL NOT reuse the code-specific service and SHALL plan creation of the all-codes ICMP service

### Requirement: Fail-Closed Staged UID Recovery, Real-Rule Traffic-Tuple Isolation, and Per-Domain Plan Resolutions

**ID**: REQ-CPCRUD-023\
**Intent**: Prevent untrackable orphaned staged sessions, prevent named `present` rule specs from hijacking differently-named published rules via traffic-tuple fallback, and prevent cross-domain name-resolution collisions in multi-domain plans.\
**Non-goals**: Staged session owner isolation (`REQ-CPCRUD-021`) or virtual rule overlay namespacing (`REQ-CPCRUD-022`).

CPCRUD staging SHALL fail closed by discarding and logging out any staged session whose `session_uid` cannot be recovered, and SHALL emit `StagedSessionEvent` before propagating mid-batch aborts on registered staged sessions. Traffic-tuple rule matching for explicitly-named `present` specs SHALL skip existing real rules carrying a different non-empty name. Multi-domain `Plan` instances SHALL retain per-domain name resolutions and apply canonical domain-key normalization consistently.

#### Scenario: SCN-CPCRUD-023-1 — Unrecoverable staged session_uid fails closed and mid-batch abort surfaces StagedSessionEvent

- **GIVEN** a staged CPCRUD execution (`no_publish=True, keep_session=True`) where `ws.session_uid` is absent and `show-session` fails or omits `"uid"`, OR where a mid-batch `BaseException` unwinds after staged registration succeeded
- **WHEN** the domain execution pass handles registration or unwinds
- **THEN** an unrecoverable `session_uid` SHALL trigger shielded discard and logout and report an explicit failure instead of returning an untrackable `session_uid=None` entry
- **AND** a mid-batch abort after registration SHALL still emit `StagedSessionEvent` carrying the registered `session_uid` before re-raising

#### Scenario: SCN-CPCRUD-023-2 — Named present rule spec does not hijack a differently-named published real rule via traffic tuple

- **GIVEN** a published real access or NAT rule named `"Legacy Allow"` matching a traffic tuple and a `present` rule spec named `"New App Allow"` with the same traffic tuple
- **WHEN** `CPCRUDService.plan()` matches rules in the layer
- **THEN** traffic-tuple fallback SHALL skip `"Legacy Allow"` because it carries a different non-empty name and plan a new rule instead of emitting `set-*` with `new-name`
- **AND** unnamed real rules (`name == ""`) SHALL still match by traffic tuple to preserve `SCN-CPCRUD-003-1` idempotency

#### Scenario: SCN-CPCRUD-023-3 — Multi-domain plans isolate per-domain name resolutions and canonicalize domain keys

- **GIVEN** a multi-domain CPCRUD plan where the same `requested_name` resolves to different existing objects across two domains under conflict policy `"reuse"`
- **WHEN** `CPCRUDService.plan()` builds the `Plan` and `build_change_report_from_plan()` renders per-domain dry-run sections
- **THEN** each domain section SHALL display only its own domain's resolved name mapping without last-writer-wins cross-domain overwrite
- **AND** planner domain bucketing and domain stamps SHALL normalize blank/`None` domains consistently via `normalize_domain_key()` without aliasing `"Top"` to `""`

### Requirement: Null-Safe DNS-Domain Diffing and Non-Destructive Name Reuse

**ID**: REQ-CPCRUD-024\
**Intent**: Prevent spurious `is-sub-domain` conflicts on standard-level cached `dns-domain` rows and enable safe non-destructive reuse of existing objects during `present` planning.\
**Non-goals**: Changing existing `on_name_conflict="update"` or `on_name_conflict="error"` semantics (`REQ-CPCRUD-003`, `REQ-CPCRUD-006`) or `IpConflictPolicy` value-conflict matching.

`CPCRUDService` SHALL treat an unknown (`None`) cached `is_sub_domain` value on an existing `dns-domain` as non-differing rather than `False`, and SHALL support `NameConflictPolicy` value `"reuse"` across schema validation (`validate_template`) and planning (`CPCRUDService.plan()`) so `present` operations reuse differing existing entities as `Outcome.REUSE` without overwriting attributes while explicit `set` operations proceed normally.

#### Scenario: SCN-CPCRUD-024-1 — Unknown cached is_sub_domain produces no spurious dns-domain diff

- **GIVEN** an existing `dns-domain` object (such as `.baidu.com`) cached with `is_sub_domain=None`
- **WHEN** `compute_object_diff()` or `CPCRUDService.plan()` evaluates a `present` operation specifying `is_sub_domain: true` under `on_name_conflict="error"` or `"update"`
- **THEN** no `is-sub-domain` field diff SHALL be emitted
- **AND** planning SHALL yield `Outcome.UNCHANGED` without cascading `Outcome.SKIPPED_DEPENDENCY` to dependent `set-group` or rule steps

#### Scenario: SCN-CPCRUD-024-2 — on_name_conflict="reuse" reuses differing existing entities on present while explicit set proceeds

- **GIVEN** an existing `dns-domain` `.baidu.com` with `is_sub_domain=False` and an existing network group `"AllowedDomains"`
- **WHEN** `CPCRUDService.plan()` evaluates a template under `on_name_conflict="reuse"` with a `present` step for `.baidu.com` (`is_sub_domain: true`) followed by an explicit `set` step adding `.baidu.com` to `"AllowedDomains"`
- **THEN** the `dns-domain` step SHALL produce `Outcome.REUSE` with zero write payload and without mutating existing attributes
- **AND** the dependent `set` group step SHALL proceed as `Outcome.UPDATE` (`set-group`) adding `.baidu.com`

#### Scenario: SCN-CPCRUD-024-3 — Schema validation accepts on_name_conflict="reuse" at root, target, and operation levels

- **GIVEN** CPCRUD templates setting `on_name_conflict: "reuse"` at root level (or inside `conflict_policy`), target level, and individual object, service, group, or rule operation levels
- **WHEN** `validate_template()` (`CPCRUDService.validate()`) validates each template offline
- **THEN** schema validation SHALL return zero errors while continuing to reject invalid policy strings

### Requirement: Inherited Global Entity Lookup and Read-Only Local-Domain Protection

**ID**: REQ-CPCRUD-025\
**Intent**: Ensure MDSM local-domain planning recognizes inherited `Global` entities under fresh local caches and never emits illegal duplicate creations or local `set-*` mutations against read-only `Global` objects.\
**Non-goals**: Modifying objects directly inside the `"Global"` domain (`domain_name == "Global"`) or altering single-domain SMS (`domain_name == ""`) lookups.

When planning against a local MDSM domain (`domain_name` non-empty and not `"Global"`), `CPCRUDService.plan()` SHALL resolve inherited `Global` entities even when the local domain cache slice is fresh (via fresh `Global` cache or live lookup fallback) and SHALL prohibit mutating read-only inherited `Global` entities from local domains, reusing them cleanly under `on_name_conflict="reuse"` and failing closed under `"update"` or explicit `set`.

#### Scenario: SCN-CPCRUD-025-1 — Fresh local domain cache falls back to fresh Global cache or live lookup for inherited Global entities

- **GIVEN** a local MDSM domain `"Corp"` whose cache slice is fresh and omits an inherited `Global` `dns-domain` `.baidu.com`
- **WHEN** `HybridStateReader.get_object_by_name()` or `CPCRUDService.plan()` resolves `.baidu.com` in `"Corp"`
- **THEN** the reader SHALL check local `"Corp"` first and fall back to the `"Global"` cache when the `"Global"` slice is fresh (or fall back to live lookup in `"Corp"` when `"Global"` cache is absent or stale)
- **AND** the planner SHALL recognize the inherited `Global` object instead of planning a duplicate `add-dns-domain`

#### Scenario: SCN-CPCRUD-025-2 — Inherited Global entities cannot be mutated from local domains and reuse cleanly under reuse policy

- **GIVEN** an existing inherited `Global` object (`original_domain == "Global"`) resolved during planning for local domain `"Corp"` with differing desired attributes
- **WHEN** `CPCRUDService.plan()` evaluates `operation: "present"` under `on_name_conflict="reuse"` versus `on_name_conflict="update"` or explicit `operation: "set"`
- **THEN** `operation: "present"` under `on_name_conflict="reuse"` SHALL emit `Outcome.REUSE` with zero writes so dependent group or rule steps proceed
- **AND** `on_name_conflict="update"` or explicit `operation: "set"` SHALL emit `Outcome.ERROR` explaining that the inherited `Global` entity is read-only in the local domain and SHALL NOT emit `set-<type>`

### Requirement: Explicit Custom-Name Shorthand Expressions

**ID**: REQ-CPCRUD-026\
**Intent**: Allow operators and downstream tools to assign explicit Check Point object and service names inline using `<CustomName>:<Value>` shorthand without breaking IPv6, protocol shorthand, or existing reference names.\
**Non-goals**: Changing auto-naming `NamingPrefixes` defaults (`REQ-CPCRUD-002`) or renaming `dns-domain` objects whose Check Point names must begin with a dot.

`arodonata.cpcrud` shorthand parsers (`parse_object_expression`, `parse_service_expression`, `expand_group_expression`, and `parse_group_expression`) SHALL support `<CustomName>:<Value>` syntax to assign explicit object or service names while enforcing strict collision guards for IPv6 literals, protocol shorthands, URLs, existing colon-containing names, and invalid custom names.

#### Scenario: SCN-CPCRUD-026-1 — Custom-named shorthand parses hosts, networks, address ranges, wildcard application-sites, and services

- **GIVEN** `<CustomName>:<Value>` expressions including `MyHost:10.1.1.1`, `MyRange:192.168.1.1-3`, `MyRange:192.168.1.1-192.168.1.3`, `MyNet:10.1.1.0/24`, `MySite:*example.com`, `MySite:*.example.com`, `MyHTTPS:tcp/8443`, `MyHTTPS:tcp_8443`, `MyDNS:udp/53`, `MyPing:icmp/8`, and `MyPing:icmp/8/0`
- **WHEN** `parse_object_expression()` or `parse_service_expression()` parses each expression
- **THEN** each parser SHALL return the corresponding canonical schema-valid CPCRUD specification carrying `"name": "<CustomName>"` instead of a `NamingPrefixes` auto-generated name

#### Scenario: SCN-CPCRUD-026-2 — Inline group expressions combine custom-named shorthand, standard shorthand, and existing references

- **GIVEN** an inline group expression `AppGrp(MyRange:192.168.1.1-3, Existing_Host, 10.1.1.1)`
- **WHEN** `expand_group_expression()` and `parse_group_expression()` parse the expression
- **THEN** `expand_group_expression()` SHALL emit member object specs for `MyRange` (`address-range` `192.168.1.1`..`192.168.1.3`) and `Host_10.1.1.1` (`host` `10.1.1.1`) without creating a spec for `Existing_Host`
- **AND** the group spec SHALL list `members: ["MyRange", "Existing_Host", "Host_10.1.1.1"]`

#### Scenario: SCN-CPCRUD-026-3 — Collision guards preserve IPv6, protocol shorthand, and colon-containing references while rejecting invalid custom names

- **GIVEN** IPv6 literals (`2001:db8::1`, `::1`, `fe80::1`), protocol shorthands (`tcp:443`, `udp:53`, `icmp:8`, `icmp:8:0`), URLs (`https://example.com`), colon-containing existing references (`Legacy:Obj`), and invalid custom names (empty, whitespace, leading `.`, `/`, `*`, `(`, `)`, or reserved keywords `tcp`, `udp`, `icmp`)
- **WHEN** `parse_object_expression()`, `parse_service_expression()`, and `expand_group_expression()` evaluate them
- **THEN** IPv6 literals SHALL remain auto-named IPv6 `host` objects and `tcp:443` / `udp:53` / `icmp:8` / `icmp:8:0` SHALL remain standard auto-named services
- **AND** invalid custom names and URLs SHALL raise `ValidationError` in direct parsers while colon-containing non-shorthand tokens inside `expand_group_expression()` SHALL fall back cleanly as existing member references

### Requirement: IPv6 and Dual-Stack Object Lifecycle and Conflict Upgrade

**ID**: REQ-CPCRUD-027\
**Intent**: Support declarative IPv6 and dual-stack object CRUD, RFC-5952 diffing, dual-stack upgrades on value conflicts, and IPv6/NAT64 policy rule references.\
**Non-goals**: Changing existing IPv4-only conflict semantics (`REQ-CPCRUD-003`) or IPv6 gateway topology prediction (`REQ-TOPO-*`).

`CPCRUDService` SHALL validate, plan, diff, overlay, and invert IPv6 and dual-stack `host`, `network`, and `address-range` objects (routing generic `ip-address`/`subnet` by IP version and comparing IPv6 via RFC-5952) and Access/NAT rules (including `nat64`/`nat46`) referencing them or `service-icmp6`. Under `on_ip_conflict="reuse"`, a dual-stack spec matching an existing object with an empty complementary IP family SHALL plan `UPDATE` rather than dropping the new IP family.

#### Scenario: SCN-CPCRUD-027-1 — Offline validation, planning, virtual overlay, and inverse rollback of IPv6 and dual-stack objects

- **GIVEN** templates declaring IPv6 and dual-stack `host`, `network` (`subnet6`, `mask-length6`), and `address-range` (`ipv6-address-first`, `ipv6-address-last`) objects, including generic `ip-address` and `subnet` fields
- **WHEN** `validate()`, `plan()`, intra-plan same-template updates, and `inverse()` run
- **THEN** offline validation SHALL accept IPv6 and dual-stack fields and reject invalid prefix lengths (`> 128`)
- **AND** `plan()` SHALL route generic `ip-address`/`subnet` to IPv4 or IPv6 wire fields by IP version, maintain IPv6 fields across the intra-plan virtual overlay, and `inverse()` SHALL preserve IPv6 fields on rollback

#### Scenario: SCN-CPCRUD-027-2 — RFC-5952 canonicalization prevents false IPv6 diffs and matches expanded/compressed addresses in value lookups

- **GIVEN** an existing IPv6 `host`, `network`, or `address-range` stored in RFC-5952 compressed form (`2001:db8::1`, `2001:db8::/32`) and a desired spec using expanded notation (`2001:0db8:0000:0000:0000:0000:0000:0001`)
- **WHEN** `CPCRUDService.plan()` compares attributes by name or performs cold/warm value-conflict lookup
- **THEN** name-matched planning SHALL produce `Outcome.UNCHANGED` without spurious field diffs
- **AND** value-conflict lookups SHALL match regardless of expanded vs. compressed notation

#### Scenario: SCN-CPCRUD-027-3 — Dual-stack value match upgrades empty complementary IP family via UPDATE and fails closed on conflicting AF

- **GIVEN** `on_ip_conflict="reuse"` and a dual-stack `host`, `network`, or `address-range` spec matching an existing local object on one IP family (`IPv4` or `IPv6`)
- **WHEN** the existing object has an empty complementary IP family (`IPv6` or `IPv4`), OR already holds a conflicting non-empty complementary value, OR matches two distinct objects across families
- **THEN** an empty complementary IP family SHALL plan `Outcome.UPDATE` (`set-<type>`) adding the missing family and any other supplied metadata (`comments`, `color`, `new-name`) while respecting `NameConflictPolicy` and Global read-only protection
- **AND** a conflicting non-empty complementary IP value or split match across two objects SHALL fail closed with `Outcome.ERROR`

#### Scenario: SCN-CPCRUD-027-4 — Access and NAT rules (including nat64 and nat46) reference IPv6/dual-stack objects and service-icmp6 end-to-end

- **GIVEN** a template creating or reusing IPv6/dual-stack objects and `service-icmp6` followed by `access-rule` and `nat-rule` (`method="nat64"` / `"nat46"`) operations referencing them
- **WHEN** `CPCRUDService.plan()`, `apply()` against `FileReplayApiMock`, and `inverse()` execute
- **THEN** rule actions SHALL depend on and resolve object/service names properly and succeed cleanly in `FileReplayApiMock`
- **AND** `inverse()` SHALL emit schema-valid compensating rule and object rollback operations in reverse dependency order

### Requirement: IPv6 Network, Address-Range, and ICMPv6 Shorthand Expressions and Naming

**ID**: REQ-CPCRUD-028\
**Intent**: Parse concise IPv6 CIDR, IPv6 range, and ICMPv6 shorthand strings into schema-valid CPCRUD objects and services without breaking custom-name syntax.\
**Non-goals**: Changing default IPv4 `Host_`, `Net_`, `IPR_` prefixes (`REQ-CPCRUD-002`) or introducing separate IPv6-only object prefixes.

`arodonata.cpcrud` shorthand parsers (`parse_object_expression`, `parse_range_token`, `parse_service_expression`, `expand_group_expression`) SHALL parse IPv6 CIDRs, IPv6 ranges, `<CustomName>:<Value>` IPv6 variants, and `icmp6`/`icmpv6` service shorthands into canonical specs while preserving collision guards. `NamingPrefixes` SHALL sanitize `:` to `_` in `format_address_range()` (keeping `Host_`/`Net_`/`IPR_` defaults) and provide `icmp6` (default `"ICMP6_"`) and `format_icmp6()`.

#### Scenario: SCN-CPCRUD-028-1 — Shorthand parser handles IPv6 CIDRs, IPv6 ranges, custom-named IPv6 expressions, and inline groups without custom-name collisions

- **GIVEN** shorthand expressions `2001:db8::/32`, `2001:db8::1-2001:db8::ff`, `MyNet6:2001:db8::/32`, `MyRange6:2001:db8::1-2001:db8::ff`, and `Grp6(2001:db8::/32, MyHost6:2001:db8::1)`
- **WHEN** `parse_object_expression()`, `parse_range_token()`, and `expand_group_expression()` parse each input
- **THEN** bare `2001:db8::/32` and `2001:db8::1-2001:db8::ff` SHALL NOT trigger `<CustomName>:<Value>` splitting and SHALL emit `network` (`subnet6`, `mask-length6`) and `address-range` (`ipv6-address-first`, `ipv6-address-last`) specs
- **AND** `MyNet6:...`, `MyRange6:...`, and `Grp6(...)` SHALL assign the explicit custom names and populate group member specs accurately

#### Scenario: SCN-CPCRUD-028-2 — NamingPrefixes sanitizes IPv6 colons in ranges and auto-names service-icmp6 with ICMP6_

- **GIVEN** default `NamingPrefixes()` and a `service-icmp6` conflict with `on_ip_conflict="create_new"`
- **WHEN** `format_host("2001:db8::1")`, `format_network("2001:db8::", 32)`, `format_address_range("2001:db8::1", "2001:db8::ff")`, and `format_icmp6(128, 0)` are evaluated
- **THEN** `format_address_range` SHALL replace `:` with `_` (producing `"IPR_2001_db8__1-2001_db8__ff"`) alongside `"Host_2001_db8__1"` and `"Net_2001_db8___32"`
- **AND** `NamingPrefixes.icmp6` (default `"ICMP6_"`) and `format_icmp6(128, 0)` SHALL produce `"ICMP6_128_0"` so `service-icmp6` auto-naming never collides with `ICMP_128_0`

#### Scenario: SCN-CPCRUD-028-3 — Service shorthand parses icmp6/icmpv6 expressions and reserves icmp6/icmpv6 custom-name keywords

- **GIVEN** service expressions `icmp6/128`, `icmp6/128/0`, `icmp6:128`, `icmp6:128:0`, `icmpv6/128/0`, `ICMP6_128_0`, `MyPing6:icmp6/128/0`, and invalid `icmp6:tcp/443` / `icmpv6:tcp/443`
- **WHEN** `parse_service_expression()` evaluates each input
- **THEN** valid ICMPv6 expressions SHALL return canonical `service-icmp6` dicts with `icmp-type`, optional `icmp-code`, and `ICMP6_...` or custom names
- **AND** `icmp6` and `icmpv6` SHALL be rejected as reserved `<CustomName>` prefixes (`ValidationError`)

### Requirement: Inherited Global Value-Conflict Parity, Integer Rule Anchors, Staged Safety, and Prefixed Service Shorthands

**ID**: REQ-CPCRUD-029\
**Intent**: Ensure MDSM Global inheritance parity in CPCRUD lookups, accurate integer rule placement, fail-safe staged cleanup, and prefixed custom service parsing.\
**Non-goals**: Changing `on_ip_conflict` defaults or introducing new CPCRUD operation verbs.

Local MDSM CPCRUD value-conflict and single lookups SHALL honor inherited `Global` entities and `Global` virtual overlays, integer rule positions SHALL anchor virtual rules at the requested 1-based slot, staged provenance checks and shielded discards SHALL preserve cancellation, TLS errors, and SID redaction, and `parse_service_expression()` SHALL accept `<PrefixedCustomName>:<Value>` shorthands.

#### Scenario: SCN-CPCRUD-029-1 — Local MDSM value-conflict lookups and single lookups honor inherited Global entities and Global virtual overlays

- **GIVEN** an MDSM local domain with fresh cache alongside a fresh or stale `Global` slice (or planned `Global` virtual objects/services)
- **WHEN** `CPCRUDService.plan()` performs a value-conflict lookup or cold-cache single lookup in the local domain
- **THEN** fresh local + fresh `Global` slices SHALL detect inherited `Global` value conflicts (`Outcome.REUSE`/`Outcome.ERROR`) and stale/cold `Global` slices SHALL fall back to live queries
- **AND** cold-cache local lookups SHALL still resolve planned `Global` virtual entities

#### Scenario: SCN-CPCRUD-029-2 — Integer rule position anchors place virtual rules at the requested 1-based slot

- **GIVEN** a rulebase layer where Step 1 plans a rule with an integer `position: 1`
- **WHEN** Step 2 plans a subsequent rule with `position: "bottom"` in the same plan
- **THEN** the Step 1 virtual rule SHALL occupy 1-based index `0` (`position=1`) in the virtual rulebase so `"bottom"` anchors below existing rules rather than above Step 1

#### Scenario: SCN-CPCRUD-029-3 — Staged provenance inspection and shielded discard preserve cancellation, TLS errors, and SID redaction, and prefixed custom service shorthands parse cleanly

- **GIVEN** a transport failure during staged `show-session {}`, a cancellation or `ServerIdentityError` during `discard`, or a custom service expression prefixed with `TCP_`/`UDP_`/`ICMP_`/`ICMP6_`
- **WHEN** `adopt_staged_session()`, `apply(no_publish=True)`, or `parse_service_expression()` executes
- **THEN** staged `show-session {}` failures SHALL return a SID-redacted `ApiCallResult(success=False)` while propagating `ServerIdentityError`, and `discard` SHALL propagate `CancelledError` and `ServerIdentityError`
- **AND** `parse_service_expression("TCP_App_HTTPS:tcp/8443")` and sibling prefixed custom names SHALL parse as custom-named services while rejecting bare invalid `TCP_70000`

### Requirement: Layer-Isolated Where-Used Overlays, Exclusive Template Buckets, No-Publish Retry Safety, and Discard Visibility

**ID**: REQ-CPCRUD-030\
**Intent**: Prevent cross-layer rule-deletion overlay false positives, silent drops of mixed CPCRUD template buckets, fragmented `no_publish` retry sessions, reverse-rename oscillation, empty-section anchor drift, and silent discard failures.\
**Non-goals**: Changing single-bucket template semantics (`REQ-CPCRUD-006`) or publish-mode retry loops (`REQ-CPCRUD-010`).

CPCRUD `check_where_used` SHALL isolate rule-deletion overlays by UID and `(rulebase_type, layer)`, template validation/planning SHALL reject mixed buckets while `build_inverse_template()` emits only `operations`, `compute_rule_diff()` SHALL remain idempotent on applied renames, `retry_remaining > 0` with `no_publish=True` SHALL be rejected, and failed discards SHALL stay visible.

#### Scenario: SCN-CPCRUD-030-1 — check_where_used isolates deleted rule names by UID and layer while matching empty-section virtual anchors

- **GIVEN** a rule `"Allow-Web"` deleted or renamed in `LayerB` while an untouched rule `"Allow-Web"` (`uid="r-A"`) in `LayerA` references host `H`, OR a rule created with `{"bottom": "EmptySection"}`
- **WHEN** `plan()` checks `check_where_used: true` on `H` or resolves intra-plan virtual rule ordering
- **THEN** `check_where_used` SHALL NOT treat `r-A` (or a same-named typed object) as deleted and SHALL emit `ERROR`
- **AND** intra-plan virtual rule placement SHALL consult `sections` metadata so `{"bottom": "EmptySection"}` matches `resolve_rule_position()`

#### Scenario: SCN-CPCRUD-030-2 — Mixed CPCRUD template buckets are rejected, inverse emits operations only, and rule renames are idempotent

- **GIVEN** a template mixing `operations` with typed buckets, mixing root buckets with `targets`/`domains`, or specifying both `targets` and `domains`, OR an already-applied UID-keyed rule rename `{uid, name: "Old", new_name: "New"}`
- **WHEN** schema validation, `validate_template()`, `plan()`, `build_inverse_template()`, or `compute_rule_diff()` runs
- **THEN** mixed templates SHALL raise `ValidationError` rather than silently dropping buckets
- **AND** `build_inverse_template()` SHALL emit `operations` without duplicate typed buckets, and `compute_rule_diff()` SHALL NOT emit a reverse rename when `new_name == existing.name`

#### Scenario: SCN-CPCRUD-030-3 — retry_remaining with no_publish is rejected and failed session discards do not mark discarded=True

- **GIVEN** `Executor.stream_apply(..., no_publish=True, retry_remaining=1)` OR an unpublished session whose `discard` returns `ApiCallResult(success=False)` or fails
- **WHEN** execution validates inputs or runs shielded discard cleanup
- **THEN** `retry_remaining > 0` with `no_publish=True` SHALL fail fast with `ValidationError`
- **AND** failed `discard` calls SHALL NOT set `ws.discarded = True` and SHALL emit a SID-redacted warning in results/events before logout

### Requirement: Strict Rule and Entity Identity, Accurate Where-Used Classification, Single-Discard Reporting, and Schema Consolidation

**ID**: REQ-CPCRUD-031\
**Intent**: Prevent named rule deletes and UID-addressed entity deletes/rollbacks from mutating unrelated rules/objects, classify HTTPS/Threat `where-used` references accurately, surface discard failures cleanly without double-discarding, and eliminate validator/schema bucket drift.\
**Non-goals**: Prohibiting intentional unnamed rule deletion when explicit traffic tuples are supplied (`REQ-CPCRUD-008`, `REQ-CPCRUD-023`).

CPCRUD SHALL enforce `strict_name` and explicit traffic fields on rule matching without deleting unnamed cleanup rules, enforce authoritative entity `uid` and `entity_type` checks, classify `https`/`threat` `where-used` accurately, emit single-discard failure warnings, and unify validator/schema bucket exclusivity.

#### Scenario: SCN-CPCRUD-031-1 — Named rule delete and action-only specs never delete unnamed cleanup or NAT rules

- **GIVEN** an access or NAT layer containing an unnamed `Any/Any/Any` cleanup rule alongside a named rule
- **WHEN** CPCRUD plans `delete` by `name` for a missing rule, or plans a verb-only `delete`/`set` without explicit `source`/`destination`/`service` or explicit rule `action`
- **THEN** `match_rule()` SHALL enforce `strict_name` on named `set`/`delete` operations and require explicit traffic fields before running traffic-tuple fallback
- **AND** unrelated unnamed cleanup or NAT rules SHALL NOT be matched or deleted

#### Scenario: SCN-CPCRUD-031-2 — Explicit entity UID lookups and virtual overlay reads enforce UID authority and entity_type parity

- **GIVEN** an object, service, or group step or inverse rollback specifying an explicit `uid`, or an active virtual overlay entry with `type="host"`
- **WHEN** `plan_object_step` / `plan_service_step` / `plan_group_step` or `_HybridStateReaderBase._get_entity_by_uid(entity_type="network", ...)` runs
- **THEN** entity planners SHALL NOT fall back to `get_*_by_name()` when the explicit `uid` is absent in state
- **AND** `_get_entity_by_uid()` SHALL return `None` when a local virtual overlay entry has a mismatched `entity_type`

#### Scenario: SCN-CPCRUD-031-3 — check_where_used classifies HTTPS/Threat references accurately and executor reports single discard failures

- **GIVEN** an object referenced in `https-rules` or `threat-prevention-rules` alongside a pending `WriteSession` virtual delete, or an executor session whose `discard` returns `success=False`
- **WHEN** `check_where_used` evaluates active references or `_execute_domain_batch()` cleans up
- **THEN** `_find_active_where_used_refs()` SHALL classify `https` and `threat` references under their real rulebase types rather than `"access"`
- **AND** `_execute_domain_batch()` SHALL attempt `discard` at most once per non-staged session, emit a SID-redacted warning `CPCRUDEvent` and `ApplyReport` warning on discard failure, and pass `known_sids` to `shielded_best_effort()`

#### Scenario: SCN-CPCRUD-031-4 — Validator, planner, and JSON schema share bucket exclusivity and GroupOperation parity

- **GIVEN** a template combining `targets`/`domains` with root buckets or `GroupOperation` using `ignore_warnings`/`set_if_exists`
- **WHEN** `TemplateValidator`, `compute_plan()`, or `checkpoint_ops_schema.json` validates the template
- **THEN** bucket exclusivity SHALL run uniformly before target expansion and `checkpoint_ops_schema.json` SHALL share `#/definitions/RuleListCell` and accept valid `GroupOperation` flags

### Requirement: Write-Session Lifecycle Invariants Under Arbitrary Operation Sequences

**ID**: REQ-CPCRUD-032\
**Intent**: Guarantee that lock release and discard reporting hold for every interleaving of mutations, publishes, discards, and API failures, not only for the sequences covered by example tests.\
**Non-goals**: Changing publish/discard semantics (`REQ-CPCRUD-031`) or concurrent multi-session behavior.

For any sequence of CPCRUD add, set, delete, publish, and discard steps with API failures injected at any step, a finished `CPCRUDService` run SHALL leave no object lock held by its session, SHALL report `discarded=True` only when the server session was discarded, and SHALL report `published=True` only when the server session was published.

#### Scenario: SCN-CPCRUD-032-1 — No lock outlives a finished run

- **GIVEN** an arbitrary sequence of CPCRUD steps executed against a stateful Check Point test double
- **WHEN** each run finishes by publish, discard, or failure
- **THEN** the server SHALL hold no object lock owned by that run's session

#### Scenario: SCN-CPCRUD-032-2 — Reported discard and publish flags match server state

- **GIVEN** an arbitrary sequence of CPCRUD steps with a `discard` or `publish` call made to fail at an arbitrary point
- **WHEN** the run finishes
- **THEN** `discarded` SHALL be `True` only if the server session state is discarded
- **AND** `published` SHALL be `True` only if the server session state is published

#### Scenario: SCN-CPCRUD-032-3 — Failed discard is reported once and visibly

- **GIVEN** a run whose only `discard` attempt fails
- **WHEN** the run finishes
- **THEN** exactly one `discard` call SHALL have been sent for that session
- **AND** the run result SHALL contain a discard-failure warning free of session identifiers

### Requirement: Closed CPCRUD Algebraic Enums and Domain-Target Classification

**ID**: REQ-CPCRUD-033\
**Intent**: Enforce closed algebraic enums and `ADR-003` domain classification while preserving `Literal` aliases.\
**Non-goals**: Changing `ConflictPolicy` defaults or breaking `typing.get_args()`.

`arodonata.cpcrud.models` SHALL define closed `StrEnum` types `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` while keeping flat `Literal` aliases `NameConflictPolicy` and `IpConflictPolicy`. CPCRUD SHALL classify domains via `classify_domain_key()` and normalize staged `dom_label` and `head_check` domain keys.

#### Scenario: SCN-CPCRUD-033-1 — Closed StrEnums preserve Literal aliases and typing.get_args

- **GIVEN** callers importing `NameConflictPolicy`, `IpConflictPolicy`, `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` from `arodonata.cpcrud.models`
- **WHEN** `typing.get_args(NameConflictPolicy)` and `typing.get_args(IpConflictPolicy)` are inspected or `ConflictPolicy` accepts enum values
- **THEN** `typing.get_args()` SHALL return `("update", "reuse", "error")` and `("reuse", "create_new", "error")`
- **AND** `StrEnum` members SHALL serialize and compare equal to their canonical lowercase strings

#### Scenario: SCN-CPCRUD-033-2 — Domain classification and staged head checks use normalized domain keys

- **GIVEN** an MDSM domain target, an inherited `Global` entity, or a staged publish targeting `domain=None` (`System Data`) or a named domain
- **WHEN** CPCRUD classifies local vs. `Global` scope or invokes `check_domain_head` during staged publishing
- **THEN** scope checks SHALL delegate to `classify_domain_key()` (`ADR-003`) instead of raw `"Global"` or `SYSTEM_DOMAIN_KEY` comparisons
- **AND** `head_check` SHALL receive normalized `(mgmt_name, dom_key)` and emit `f"{mgmt_name}:{dom_key}"` labels while matching legacy `domain_name=""` entries in `Plan.domain_stamps`

### Requirement: Strict Fail-Closed CPCRUD Input, Position, Schema, and Diff Validation

**ID**: REQ-CPCRUD-034\
**Intent**: Reject `bool`-as-`int`, non-`bool` flags, invalid rule positions, invalid `Executor` args, blank `members`, and `{add, remove}` conflicts.\
**Non-goals**: Altering valid schema-conforming CPCRUD templates or disjoint incremental deltas.

CPCRUD SHALL fail closed with `ValidationError` or `DiffSafetyError` before executing API mutations on invalid integers (`bool`, out-of-range `icmp-type`/`icmp-code`/`session-timeout`/`retry_remaining`), non-finite/non-positive `timeout`, blank/NUL `mgmt_name`/`session_uid`, non-`bool` flags, invalid `resolve_rule_position()` inputs, blank `members`, or `{add, remove}` intersections.

#### Scenario: SCN-CPCRUD-034-1 — Bool-as-int, numeric bounds, non-bool flags, and position validation fail closed

- **GIVEN** a CPCRUD spec, inverse template, or rule position supplying `True`/`False` for integer fields, out-of-range `icmp-type`/`icmp-code` (`0..255`) or `session-timeout` (`< 0`), non-`bool` values such as `"false"` for boolean flags (`enabled`, `*_negate`, `is-sub-domain`, `urls-defined-as-regular-expression`, `ignore-warnings`, `set-if-exists`, `match-for-any`), or invalid positions (`0`, `-1`, `"²"`, `"custom-anchor"`, `["unexpected"]`, unknown dict keys, empty anchors)
- **WHEN** `resolve_rule_position()`, `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `compute_rule_diff()`, `Planner.decide()`, or `build_inverse_template()` runs
- **THEN** the engine SHALL raise `ValidationError` before issuing any API mutation
- **AND** valid `"top"`, `"bottom"`, ASCII positive ints/strings (`>= 1`), and single-key `{top|bottom|above|below: non-blank str}` anchors SHALL succeed

#### Scenario: SCN-CPCRUD-034-2 — Executor rejects invalid retry_remaining, timeout, mgmt_name, and session_uid

- **GIVEN** calls to `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, or `discard_staged_session()` with `retry_remaining=True`/`-1`/`1.5`, `timeout=True`/`0`/`-5`/`nan`/`inf`, or blank/NUL `mgmt_name` or `session_uid`
- **WHEN** `CPCRUDService` or `Executor` validates arguments
- **THEN** it SHALL raise `ValidationError` immediately without opening a session or calling `ApiPort`

#### Scenario: SCN-CPCRUD-034-3 — Blank members and contradictory add/remove deltas fail closed

- **GIVEN** a template or diff containing `members` with empty/whitespace-only items (including `add`/`remove`) or an incremental `{add: [X], remove: [X]}` overlap on `members` or a rule list cell
- **WHEN** `validate_template()`, `compute_object_diff()`, or `compute_rule_diff()` evaluates the input
- **THEN** `checkpoint_ops_schema.json` (`minLength: 1`, `pattern: "\\S"`) and `validate_template()` SHALL reject blank/whitespace `members`
- **AND** diff computation SHALL raise `DiffSafetyError` when `{add, remove}` items overlap on the same normalized target

### Requirement: Executor Staged Concurrency, ADR-001 Indeterminate Publish Safety, and Close Lifecycle

**ID**: REQ-CPCRUD-035\
**Intent**: Prevent double discard/logout, concurrent staged races, dead-SID retention, `ADR-001` publish-indeterminacy bugs, and missing `close()` cleanup.\
**Non-goals**: Discarding remote `keep_session=True` staged sessions during local `CPCRUDService.close()`.

`Executor` SHALL clean up failed staged registrations once, serialize staged publish/discard/eviction, notify SID logout on adopted cleanup, obey `ADR-001` on indeterminate `publish` (no discard race, invalidate cache, exclude whole domain from `retry_remaining`), avoid `assert self._last_*`, log redacted errors without suppressing `ServerIdentityError`, and provide idempotent `CPCRUDService.close()`.

#### Scenario: SCN-CPCRUD-035-1 — Failed staged registration cleans up once and concurrent staged finalization serializes

- **GIVEN** staged registration failure (missing `session_uid` or full registry) or concurrent `publish_staged_session()` / `discard_staged_session()` calls targeting the same `(mgmt_name, domain_key, session_uid)`
- **WHEN** `apply(no_publish=True, keep_session=True)` or concurrent staged calls execute
- **THEN** failed registration SHALL perform at most one `discard` and one `logout_sid` call, and capacity eviction SHALL skip `in_flight` keys while discarding/logging out evicted entries
- **AND** concurrent finalization for the same staged key SHALL fail closed without double-publishing or corrupting `_staged_sessions`, while failed adopted calls SHALL clear dead SIDs via `notify_sid_logged_out()`

#### Scenario: SCN-CPCRUD-035-2 — Indeterminate publish obeys ADR-001 and invalidates domain cache

- **GIVEN** a `publish` call failing with `CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, or HTTP `502`/`503`/`504`
- **WHEN** `Executor` finalizes the domain batch (with or without `retry_remaining > 0`) via the shared `classify_publish_outcome()` helper
- **THEN** `Executor` SHALL NOT invoke `_shielded_discard`, SHALL call `invalidate_domain()` for the affected domain, and SHALL exclude the entire indeterminate `(mgmt_name, dom_key)` from subsequent `retry_remaining` passes
- **AND** `apply()` and `publish_staged_session()` SHALL return the per-call result without relying on `assert self._last_*`

#### Scenario: SCN-CPCRUD-035-3 — CPCRUDService.close() is idempotent and preserves remote staged sessions

- **GIVEN** an `ArodonataClient` or `CPCRUDService` holding local `_staged_sessions` entries created with `keep_session=True`
- **WHEN** `await client.close()` or `await client.cpcrud.close()` executes under the staged registry lock
- **THEN** `CPCRUDService.close()` SHALL set `_closed = True` under lock before `_api.close()`, clear local SID tracking without issuing `discard` against intentionally kept remote staged sessions, prevent in-flight re-insertion, and be idempotent
- **AND** subsequent `plan()`, `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, and `discard_staged_session()` calls on the closed service SHALL fail closed

### Requirement: Complete CPCRUD SID Redaction and Secret Canary Verification

**ID**: REQ-CPCRUD-036\
**Intent**: Prevent raw SIDs from leaking via `ApplyReport`, `PlannedAction`, executor errors, or secret-carrier models.\
**Non-goals**: Altering non-secret diagnostic structure or changing `REDACTED_PLACEHOLDER`.

`ApplyReport` and `PlannedAction` SHALL scrub SIDs in `warnings`, `message`, and `error`, and executor failures SHALL pass `known_sids` to `redact_sid()`. `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession` SHALL pass Secret Canary checks (`INV-CPCRUD-005`).

#### Scenario: SCN-CPCRUD-036-1 — Model post-init and executor errors scrub SIDs across known_sids

- **GIVEN** an active or newly allocated SID embedded in `ApplyReport.warnings`, `PlannedAction.message`/`error`, or domain-head/session-open failure text
- **WHEN** models are constructed or executor batch execution records the failure
- **THEN** the resulting strings SHALL replace every SID with `REDACTED_PLACEHOLDER` and SHALL NOT contain the raw SID

#### Scenario: SCN-CPCRUD-036-2 — Secret Canary verifies CPCRUD models and WriteSession

- **GIVEN** canary secrets injected into `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession`
- **WHEN** `tests/property/test_secret_canary.py` inspects `repr()`, `str()`, logs, and tracebacks
- **THEN** no canary string SHALL appear in any output and `(CPCRUDCompletedEvent, "report")` SHALL carry an accurate exemption rationale

### Requirement: CPCRUDService v2 Contract, Wave-5 Module Bounds, and Property Invariants

**ID**: REQ-CPCRUD-037\
**Intent**: Upgrade `CPCRUDService` to contract schema v2, keep Wave-5 modules `<= 700` LOC, and enforce invariants via Hypothesis.\
**Non-goals**: Breaking any `MMP_v2`, `FPCR_v2`, or `MMP` public signature or legacy `CPCRUDService` constructor attribute.

`openspec/contracts/CPCRUDService.yaml` SHALL conform to schema v2 (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`). Wave-5 `cpcrud` modules SHALL stay `<= 700` LOC with unchanged `@traced` identities and re-exports, backed by Hypothesis property suites.

#### Scenario: SCN-CPCRUD-037-1 — Contract v2, Wave-5 LOC, @traced, and downstream seams pass

- **GIVEN** the updated `CPCRUDService.yaml` v2 contract and refactored `cpcrud` private helper modules (`_validation.py`, `_executor_lifecycle.py`)
- **WHEN** `scripts/check_contracts.py`, `test_wave5_domain_engines.py`, and `test_architecture_boundaries.py` run
- **THEN** every `cpcrud` Wave-5 module SHALL be `<= 700` LOC, all `@traced` qualnames/modules and public re-exports SHALL match identically, and all v2 contract invariants SHALL be covered by matching tests

#### Scenario: SCN-CPCRUD-037-2 — Hypothesis suites verify CPCRUD state machine and fail-closed validation

- **GIVEN** randomized staged-session sequences, publish/discard races, indeterminate publish faults, and invalid validation inputs
- **WHEN** `tests/property/test_cpcrud_state_machine.py` and `tests/property/test_cpcrud_validation_invariants.py` execute
- **THEN** `INV-CPCRUD-001` through `INV-CPCRUD-004` SHALL hold across all generated sequences with zero leaked locks, zero `ADR-001` retries, and zero API mutations on invalid inputs


---

### OpenSpec Capability: `gateway-execution` (`openspec/specs/gateway-execution/spec.md`)

# gateway-execution Specification

## Purpose

Provide a unified, transport-pluggable gateway CLI and script execution engine supporting zero-argument declarative bundles, Scalable Platform multi-SGM execution, pooled SSH, and Read-Only CPRID fallback.

## Requirements

### Requirement: Declarative Command Bundle Specification and Zero-Argument Script Compilation

**ID**: REQ-GWEXEC-001\
**Intent**: Allow downstream applications to declare gateway CLI commands once and compile them into safe, deterministic, zero-argument scripts.\
**Non-goals**: Parsing vendor-specific output semantics such as routing tables or PQC certificates (`REQ-TOPO-031`).

`compile_gateway_command_bundle()` SHALL compile `GatewayCommandBundle` definitions into deterministic, zero-argument bash scripts that source `CP.sh` and `vsenv.sh`, switch L3 VS contexts outside pipeline subshells (restoring `vsenv 0` on `EXIT` and skipping `VSID 500`), pass `</dev/null` to `clish`/`gclish`, emit delimited section markers, and raise `ValidationError` on blank or unsafe names/keys.

#### Scenario: SCN-GWEXEC-001-1 — Zero-argument deterministic bundle compilation across VSX and VSNext

- **GIVEN** a `GatewayCommandBundle` containing `bash`, `clish`, `gclish`, and `gexec` commands with `vs_scope="all"`
- **WHEN** `compile_gateway_command_bundle()` compiles the bundle twice
- **THEN** both outputs SHALL be byte-identical zero-argument bash scripts (`$# == 0`, no `eval "$1"`), sourcing `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh`
- **AND** the script SHALL iterate L3 VSs outside pipeline subshells, skip `VSID 500` / Virtual Switches, verify `CTX%05d` in `$FWDIR`, restore `vsenv 0` via `EXIT` trap, and pass `</dev/null` to `clish`/`gclish`

#### Scenario: SCN-GWEXEC-001-2 — Invalid bundle names, command keys, or empty command sets fail validation

- **GIVEN** a `GatewayCommandBundle` with an empty `commands` mapping, a blank or shell-unsafe `name`, or a command key containing whitespace or control characters
- **WHEN** `GatewayCommandBundle` or `compile_gateway_command_bundle()` validates the definition
- **THEN** validation SHALL fail immediately with `ValidationError`

### Requirement: Scalable Platform Multi-SGM Fan-Out and Default Down-Member Inclusion

**ID**: REQ-GWEXEC-002\
**Intent**: Collect consistent per-SGM and global Security Group views on Maestro and ElasticXL without quoting or lock races, while reaching PNOTE-down SGMs with live OS/Sync.\
**Non-goals**: Modifying `arodonata-collect-routes-v1` repository script markers (`REQ-TOPO-030`).

When executing commands with `sgm_scope="all_sgms"` or `shell="gexec"` on Scalable Platforms, the compiled script SHALL execute via `gexec [-a] -x <timeout> -c "echo <b64> | base64 -d | bash" </dev/null` with remote `vsenv` switching and `[<sgm_id>]` line-prefix parsing, defaulting `include_down_sgms=True` (`-a`) and falling back to `"local"` on non-scalable hosts, while `sgm_scope="global"` SHALL run via `gclish` under `sgm_id="global"`.

#### Scenario: SCN-GWEXEC-002-1 — Multi-SGM Base64 gexec fan-out includes PNOTE-down SGMs by default

- **GIVEN** an ElasticXL or Maestro cluster with `include_down_sgms=True` (default) where member `1_01` is `Inactive` (`DOWN`) with reachable OS/Sync and `1_02` and `2_01` are `Active`
- **WHEN** a bundle with `sgm_scope="all_sgms"` compiles and executes across VS contexts
- **THEN** the script SHALL invoke `gexec -a -x <timeout>` with a Base64-encoded inner script switching `vsenv` remotely inside each SGM
- **AND** the parser SHALL demultiplex `[1_01]`, `[1_02]`, and `[2_01]` line prefixes cleanly into separate SGM entries

#### Scenario: SCN-GWEXEC-002-2 — Opting out of down SGMs omits -a and non-scalable hosts fall back to local

- **GIVEN** `include_down_sgms=False` on a Scalable Platform OR a standalone Gaia gateway lacking `gexec`
- **WHEN** a command with `sgm_scope="all_sgms"` compiles and executes
- **THEN** `include_down_sgms=False` SHALL omit `-a` (`gexec -x <timeout>`) so only UP SGMs run
- **AND** non-scalable hosts lacking `gexec` SHALL execute locally and record output under `sgm_id="local"`

#### Scenario: SCN-GWEXEC-002-3 — Mixed global and per-SGM scopes in one bundle

- **GIVEN** a bundle containing one command with `sgm_scope="global"` (`shell="clish"`) and another with `sgm_scope="all_sgms"` (`shell="clish"`)
- **WHEN** the bundle runs on a Scalable Platform
- **THEN** the `global` command SHALL execute via `gclish -c ... </dev/null` under `sgm_id="global"` while the `all_sgms` command records per-blade results under each `<sgm_id>`

### Requirement: Hierarchical Execution Outcome, Optional SGM Deduplication, and Secret Redaction

**ID**: REQ-GWEXEC-003\
**Intent**: Return raw, structured, secret-free command outputs so downstream applications can parse and store inventory independently without losing per-SGM drift visibility.\
**Non-goals**: Persisting raw command outputs in Arodonata SQL cache tables.

Gateway command execution SHALL return a hierarchical `GatewayExecutionOutcome` organized by `node -> sgm_id -> vs -> command_key`, preserve all per-SGM records by default (`dedupe_sgms=False`), optionally collapse identical SGM outputs with `matching_sgm_ids` when `dedupe_sgms=True`, and scrub all active, cached, and SSH credentials across every text field via `redact_sid()`.

#### Scenario: SCN-GWEXEC-003-1 — Per-SGM drift preserved verbatim by default

- **GIVEN** a 3-SGM ElasticXL cluster where `1_01` and `1_02` have identical output and `2_01` has drifted parameters
- **WHEN** `collect_gateway_commands()` completes with default `dedupe_sgms=False`
- **THEN** the node result SHALL retain three distinct SGM entries (`1_01`, `1_02`, `2_01`) with per-VS and per-command `stdout`, `stderr`, `exit_code`, and `success`

#### Scenario: SCN-GWEXEC-003-2 — Optional dedupe_sgms=True collapses identical SGM slices while keeping drift distinct

- **GIVEN** per-SGM results where `1_01` and `1_02` have identical command outputs (ignoring host/export header lines when configured) and `2_01` differs
- **WHEN** `dedupe_sgms=True` is requested
- **THEN** `1_01` and `1_02` SHALL collapse into one entry listing `matching_sgm_ids=["1_01", "1_02"]` while `2_01` remains separate

#### Scenario: SCN-GWEXEC-003-3 — Active SIDs, cached SIDs, and SSH secrets are scrubbed across all outcome fields

- **GIVEN** active `WriteSession` SIDs, cached read-only SIDs, or SSH password/passphrase secrets present in command stdout, stderr, or transport error messages
- **WHEN** `GatewayExecutionOutcome` or `GatewayCliResult` is assembled
- **THEN** all text fields (`stdout`, `stderr`, `error_message`, `raw_stdout`) SHALL redact every sensitive token before returning or logging

### Requirement: Unified Target Resolution, VSX/SMO Coalescing, and Non-SIC Host Guard

**ID**: REQ-GWEXEC-004\
**Intent**: Resolve Check Point policy, cluster, VSX, VSNext SMO, and non-SIC management/MHO hosts uniformly while preventing wasted connections or invalid CPRID calls.\
**Non-goals**: Discovering unmanaged third-party network devices outside Check Point inventory or explicit targets.

Unified target resolution SHALL map gateways, cluster members, cross-domain VSX parents, VSNext SMO chassis, and non-SIC hosts (excluding `virtual_switch`) into execution targets, coalesce multiple VS/VGW targets on one VSX/SMO chassis into a single execution across both SSH and CPRID repository transports, and disable CPRID fallback on non-SIC targets with `non_sic_requires_ssh` diagnostics.

#### Scenario: SCN-GWEXEC-004-1 — VSX and VSNext targets coalesce into one execution per SMO chassis over both SSH and CPRID

- **GIVEN** multiple Virtual Systems or VSNext Virtual Gateways (`vgw-app-exl`, `vgw-core-exl`) resolving to the same parent SMO chassis (`sgsin-vsn8220-78`)
- **WHEN** `collect_gateway_commands()` executes over SSH or CPRID repository mode
- **THEN** the orchestrator SHALL execute a single leader flight against the SMO chassis and slice per-VS results for all targeted Virtual Systems

#### Scenario: SCN-GWEXEC-004-2 — Non-SIC hosts skip CPRID fallback and virtual switches are excluded

- **GIVEN** a target set containing a `management_server`, `mds`, `log_server`, `maestro_orchestrator` (`mho`), an explicit raw SSH host, and a `virtual_switch` (`VSID 500`)
- **WHEN** targets are resolved and executed without SSH connectivity
- **THEN** `virtual_switch` SHALL be excluded, non-SIC targets SHALL NOT invoke `run-script` over CPRID, and failed non-SIC targets SHALL report `error_code="non_sic_requires_ssh"`

### Requirement: Pluggable Transport Chain, Split Concurrency, and One-Time Script Execution

**ID**: REQ-GWEXEC-005\
**Intent**: Maximize SSH throughput without saturating MDS CPRID queues, keep transport ordering extensible for future Gaia API adapters, and support ad-hoc scripts cleanly.\
**Non-goals**: Implementing a built-in HTTP Gaia API adapter in this change.

Gateway execution SHALL support an ordered pluggable transport chain (default `["ssh", "cprid"]`, extensible via `GatewayTransportPort`) with independent SSH (`gateway_ssh_concurrency`) and CPRID (`gateway_cprid_concurrency`) semaphores, zero-arg CPRID `repository`/`inline`/`auto` fallback, and `run_gateway_script()` one-time execution with optional `wrap_vs_context=True`.

#### Scenario: SCN-GWEXEC-005-1 — Independent SSH and CPRID semaphores avoid MDS API starvation

- **GIVEN** `gateway_ssh_concurrency=10` and `gateway_cprid_concurrency=2` with targets falling back partially from SSH to CPRID
- **WHEN** `collect_gateway_commands()` runs concurrently across all targets
- **THEN** up to 10 SSH flights SHALL run concurrently without blocking on CPRID slots, while concurrent CPRID tasks per MDS stay capped at `2`

#### Scenario: SCN-GWEXEC-005-2 — Pluggable GatewayTransportPort chain falls back cleanly across registered transports

- **GIVEN** a custom `GatewayTransportPort` adapter registered in the transport chain alongside `"ssh"` and `"cprid"`
- **WHEN** the primary transport fails or is unavailable and `fallback=True`
- **THEN** the orchestrator SHALL fall back sequentially along the configured transport order and record `executor` on each target outcome

#### Scenario: SCN-GWEXEC-005-3 — One-time run_gateway_script executes ad-hoc bash with optional VS wrapping

- **GIVEN** an ad-hoc shell script passed to `run_gateway_script(..., wrap_vs_context=True)`
- **WHEN** executed over SSH or `cprid` inline mode
- **THEN** the script SHALL execute wrapped in `CP.sh`/`vsenv.sh` VS context switching without writing any entry to Check Point Script Repository

### Requirement: Fixed Bundle Repository Script Lifecycle and Offline `mgmt_cli` Bootstrap

**ID**: REQ-GWEXEC-006\
**Intent**: Let RW administrators or offline tooling provision fixed zero-arg bundle scripts once so RO API key jobs can invoke CPRID fallback safely with zero arguments.\
**Non-goals**: Prompting interactive UI sessions or persisting credentials to disk.

`check_command_bundle_script()`, `ensure_command_bundle_script()`, and `delete_command_bundle_script()` SHALL inspect read-only, idempotently publish under RW credentials, and delete fixed `GatewayCommandBundle` repository scripts without implicit writes during collection, while `build_mgmt_cli_bootstrap_script()` and `build_mgmt_cli_cleanup_script()` SHALL generate safe Base64 `mgmt_cli -r true` shell scripts.

#### Scenario: SCN-GWEXEC-006-1 — Strict read-only check/execution vs. idempotent RW ensure

- **GIVEN** a `GatewayCommandBundle` named `"pqc-audit-v1"` that is missing or outdated in domain `"DomA"`
- **WHEN** `check_command_bundle_script()` or `collect_gateway_commands(..., cprid_script_mode="repository")` runs with a Read-Only API key
- **THEN** no WriteSession, `add-repository-script`, `set-repository-script`, or `publish` call SHALL occur
- **AND** calling `ensure_command_bundle_script()` with RW credentials SHALL idempotently create/update and publish `"pqc-audit-v1"` (skipping writes when already matching)

#### Scenario: SCN-GWEXEC-006-2 — Offline mgmt_cli bootstrap and cleanup scripts escape identifiers safely

- **GIVEN** domain statuses for a `GatewayCommandBundle` (`missing`, `outdated`, `ok`)
- **WHEN** `build_mgmt_cli_bootstrap_script()` and `build_mgmt_cli_cleanup_script()` generate `mgmt_cli -r true` shell scripts
- **THEN** bootstrap scripts SHALL encode the compiled zero-arg body via `script-body-base64` only for `missing`/`outdated` domains with `shlex.quote` escaping
- **AND** domain or management names containing control characters or newlines SHALL raise `ValidationError`

### Requirement: Optional Pooled Async SSH Gateway CLI Adapter

**ID**: REQ-GWEXEC-007\
**Intent**: Provide fast, zero-MDS-load multiplexed SSH execution out of the box behind `arodonata[ssh]` with strict host-key verification and safe failover resilience.\
**Non-goals**: Supporting interactive `/etc/cli.sh` PTY login shells lacking `/bin/bash`.

`AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) SHALL pool `asyncssh` connections per `(host, port, username)` over `/bin/bash -s` with idle TTL cleanup and deterministic `close()`, enforce `SshHostKeyVerifier` (`known_hosts`/`tofu`/`strict`) failing closed on mismatches, and permit stale mid-stream retry by default only for declarative bundles (`bundle is not None`) and pre-exec `ChannelOpenError`, never re-executing ad-hoc scripts after command dispatch.

#### Scenario: SCN-GWEXEC-007-1 — Connection pool reuses multiplexed SSH connections and disposes cleanly on close

- **GIVEN** `AsyncSshGatewayCliAdapter` executing multiple commands against the same `(host, port, username)`
- **WHEN** commands run sequentially or concurrently and `await adapter.close()` is later called
- **THEN** the adapter SHALL establish a single underlying SSH connection reused across channels until idle TTL expiry
- **AND** `close()` SHALL close all pooled connections deterministically

#### Scenario: SCN-GWEXEC-007-2 — Host-key verification fails closed on mismatch or untrusted strict host

- **GIVEN** a target presenting an altered host key under `tofu`/`known_hosts` or an unknown key under `strict`
- **WHEN** `AsyncSshGatewayCliAdapter` probes or connects to the host
- **THEN** connection SHALL fail closed with `ServerIdentityError` without executing remote commands or proceeding to CPRID fallback

#### Scenario: SCN-GWEXEC-007-3 — Broken pooled connection triggers eviction and single fresh reconnect on SMO failover

- **GIVEN** an active pooled SSH connection to an ElasticXL SMO VIP whose underlying peer fails over on reuse
- **WHEN** `AsyncSshGatewayCliAdapter` executes a declarative bundle (`bundle is not None`) or hits pre-exec `ChannelOpenError` vs. an ad-hoc script (`bundle is None` / `allow_stale_retry=False`) encountering post-dispatch `BrokenPipeError`
- **THEN** declarative bundles and pre-exec `ChannelOpenError` SHALL evict the dead connection and retry once on a fresh connection, whereas ad-hoc scripts SHALL evict without re-executing

### Requirement: Gateway Execution Shell Safety, Fail-Closed Outcomes, Transport Isolation, and SSH Hardening

**ID**: REQ-GWEXEC-008\
**Intent**: Prevent remote shell command injection, fail-open execution telemetry, custom transport TaskGroup aborts, and SSH pool/host-key/trust-store security regressions.\
**Non-goals**: Changing `GatewayCommandBundle` public field defaults or adding interactive SSH shells (`REQ-GWEXEC-001`, `REQ-GWEXEC-007`).

Gateway VS compilation SHALL safely quote all `vs_name` and `vs_scope` values (`_emit_explicit_vs_list_block`, `compile_adhoc_vs_wrapped_script`), fail closed on failed `gexec`/bundle/VS-wrapped ad-hoc outcomes and single-VS slicing, isolate custom `GatewayTransportPort` exceptions per target, serialize SSH pool `close()`/retries while translating `HostKeyNotVerifiable` into `ServerIdentityError`, and enforce POSIX trust-store/lock-file checks.

#### Scenario: SCN-GWEXEC-008-1 — Explicit VS scope and ad-hoc VS wrapper reject and quote unsafe VS names

- **GIVEN** a target Virtual System name or explicit `vs_scope` item containing shell metacharacters (such as `VS_$(id)` or quotes/newlines)
- **WHEN** `compile_adhoc_vs_wrapped_script()`, `run_gateway_script(wrap_vs_context=True)`, or `GatewayCommandBundle` compilation runs
- **THEN** `_emit_explicit_vs_list_block()` SHALL reference shell-quoted `$_target_vs` rather than raw `{clean_name}` interpolation inside double-quoted `echo` commands
- **AND** `compile_adhoc_vs_wrapped_script()` and `run_gateway_script()` SHALL reject unsafe `vs_name` / `vs_scope` tokens with `ValidationError` before emitting or executing bash scripts

#### Scenario: SCN-GWEXEC-008-2 — Failed gexec, empty/malformed bundle output, VS-wrapped ad-hoc failure, and single-VS targets fail closed

- **GIVEN** a bundled or ad-hoc VS-wrapped gateway command where `gexec` exits non-zero, stdout lacks valid SGM/bundle markers, an inner command exits non-zero, or a single VS target (`vsid > 0` or `vs_name` set) receives multi-VS bundle output
- **WHEN** `GatewayExecutionService.collect_gateway_commands()` or `run_gateway_script()` builds `NodeExecutionResult`
- **THEN** `NodeExecutionResult.success` SHALL be `False` with a non-zero `exit_code` and explicit error code (`bundle_output_malformed` on marker-less/empty bundle output, triggering fallback when enabled)
- **AND** single-VS targets on multi-VS bundles SHALL enforce `slice_sgms_for_vs()` regardless of whether other domains were coalesced on that chassis

#### Scenario: SCN-GWEXEC-008-3 — Custom GatewayTransportPort non-identity exceptions isolate per target and fall back cleanly

- **GIVEN** a pluggable `GatewayTransportPort` raising an unexpected exception (other than `ServerIdentityError`) for one gateway while a secondary transport is configured
- **WHEN** `GatewayExecutionService` executes across a multi-gateway fleet
- **THEN** `_execute_over_chain()` SHALL catch non-identity exceptions as failed `GatewayCliResult` entries so secondary transport fallback runs and sibling fleet targets are never aborted by `TaskGroup`
- **AND** `ServerIdentityError` SHALL continue propagating fail-closed immediately without fallback

#### Scenario: SCN-GWEXEC-008-4 — AsyncSshGatewayCliAdapter enforces pool close/retry safety, HostKeyNotVerifiable fail-closed, and POSIX trust-store hygiene

- **GIVEN** `AsyncSshGatewayCliAdapter` operating concurrently with `close()`, stale connection retries, `asyncssh.HostKeyNotVerifiable`, or filesystem `known_hosts` / TOFU lock files
- **WHEN** SSH connections open, verify host keys, retry, or close concurrently
- **THEN** `close()` SHALL synchronize with connect locks via `_closed`, failed retry entries SHALL be evicted from the pool, and `asyncssh.HostKeyNotVerifiable` or key-extraction errors SHALL raise `ServerIdentityError` or `TrustStoreError` fail-closed
- **AND** `known_hosts` and TOFU lock paths SHALL reject symlinks (`O_NOFOLLOW`), unsafe ownership, and group/world-writable permissions (`0o700` dirs / `0o600` lock files)

### Requirement: Allow-List Validation of Virtual System Names and Scope Tokens

**ID**: REQ-GWEXEC-009\
**Intent**: Make shell safety of Virtual System names a positive guarantee that holds for every possible input rather than a list of known-bad characters.\
**Non-goals**: Changing quoting of validated values in generated scripts (`REQ-GWEXEC-008`) or the handling of numeric VSIDs.

`vs_name` and string `vs_scope` items passed to `collect_gateway_commands()`, `run_gateway_script()`, and gateway topology collection SHALL be accepted only when they consist of ASCII letters, digits, `_`, `.`, and `-`, are 1–64 characters long, and do not start with `-`. Any other value SHALL raise `ValidationError` before a script is compiled or a transport is contacted.

#### Scenario: SCN-GWEXEC-009-1 — Names outside the allow-list are rejected before execution

- **GIVEN** a `vs_name` or `vs_scope` item containing `#`, `%`, `=`, a non-ASCII character, or a leading `-`
- **WHEN** a gateway command bundle or ad-hoc script is requested
- **THEN** `ValidationError` SHALL be raised naming the offending value
- **AND** no SSH or CPRID transport call SHALL be made

#### Scenario: SCN-GWEXEC-009-2 — Every accepted name appears in the script only as inert data

- **GIVEN** any string accepted by Virtual System name validation
- **WHEN** a gateway script is compiled with it
- **THEN** the compiled script SHALL parse without syntax errors under `bash -n`
- **AND** shell tokenization of the script SHALL yield the name only as a complete word or inside a quoted string

#### Scenario: SCN-GWEXEC-009-3 — Conventional Virtual System names remain accepted

- **GIVEN** names such as `VS_1`, `vs-edge-01`, `DMZ.vsx`, and `VS0`
- **WHEN** they are validated
- **THEN** each SHALL be accepted unchanged apart from surrounding whitespace removal

### Requirement: Deterministic Bundle Framing, Sentinel Separation, and N-Squared Fan-Out Guard

**ID**: REQ-GWEXEC-010\
**Intent**: Ensure non-`gexec` `all_sgms` fallbacks, non-newline outputs, duplicate/unresolvable VS markers, `gexec` partial failures, ad-hoc outputs, and nested global wrappers behave deterministically and fail closed.\
**Non-goals**: Introducing randomized runtime nonces that break deterministic compilation (`REQ-GWEXEC-001`) or altering `arodonata-collect-routes-v1` markers (`REQ-TOPO-030`).

`compile_gateway_command_bundle()` SHALL run non-`gexec` fallback `bash` without `</dev/null`, emit `\n` before static end markers, use `vsid=-1` (`unresolved:<name>`) for unresolvable VSs, order sections `global` then `local` then `all_sgms`, and reject static global wrappers inside `all_sgms`/`gexec` with `ValidationError`. `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` SHALL keep errors, bypass `global`-only slicing, and skip unwrapped parsing.

#### Scenario: SCN-GWEXEC-010-1 — Non-gexec fallback executes piped bash and preserves non-newline command output

- **GIVEN** a bundle with `sgm_scope="all_sgms"` and a command lacking a trailing newline (`printf "ok"`) executed in an environment without `gexec`
- **WHEN** the compiled script executes its `else`-branch directly under `bash` and stdout is passed to `parse_bundle_stdout()`
- **THEN** the piped Base64 inner script SHALL execute in full without `</dev/null` truncation and emit `===ARODONATA_CMD_END ... rc=0===` on its own line
- **AND** `parse_bundle_stdout()` SHALL return `success=True`, `exit_code=0`, and `stdout="ok"` while preserving byte-identical compilation across repeated calls

#### Scenario: SCN-GWEXEC-010-2 — Unresolvable VS sentinel, duplicate VS error preservation, and partial-SGM gexec failures

- **GIVEN** an unresolvable VS name in explicit `vs_scope`, duplicate `vs_key` slices where the first failed, or `gexec` emitting partial `[1_01]` lines followed by `===ARODONATA_GEXEC_ERROR rc=7===`
- **WHEN** `compile_gateway_command_bundle()` and `parse_bundle_stdout()` process the script and stdout
- **THEN** unresolvable VS names SHALL emit `vsid=-1` (`unresolved:<name>`) without colliding with `VS0`, duplicate VS merges SHALL retain prior `error`, `raw_stdout`, and `success=False`, and `gexec_errors` SHALL fail closed even when `gexec_saw_sgm=True`

#### Scenario: SCN-GWEXEC-010-3 — Strict gexec line regex, fail-closed VS slicing, global-only bypass, and ad-hoc parsing

- **GIVEN** `[FW1]`/`[CPUpdates]`/`[ERROR]` lines in stdout, a multi-SGM bundle where one SGM failed or lacks the requested VS, a `global`-only bundle on a VS target, or `run_gateway_script()` with `wrap_vs_context=False` vs. `True`
- **WHEN** `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` execute
- **THEN** `_GEXEC_LINE_RE` SHALL NOT misclassify `[FW1]`/`[CPUpdates]`/`[ERROR]` as SGM IDs, `slice_sgms_for_vs()` SHALL fail closed (`overall_ok=False`) on failed or missing SGMs while `global`-only bundles bypass VS slicing, `wrap_vs_context=False` SHALL skip `parse_bundle_stdout()`, and `wrap_vs_context=True` SHALL collect `VsExecutionResult.error`

#### Scenario: SCN-GWEXEC-010-4 — Deterministic global-local-all_sgms ordering and static N-squared misuse guard

- **GIVEN** a bundle combining `global`, `local`, and `all_sgms` commands, plus a command invoking `g_cppcap`, `g_fw`, `g_tcpdump`, `g_all`, `gexec`, or `gclish` directly at command position or inside `bash -c`/`sh -c`/`eval`/`$(...)`/backticks/`xargs` within `sgm_scope="all_sgms"` or `shell="gexec"` vs. harmless text arguments (`echo g_all`, `command -v gexec`)
- **WHEN** `GatewayCommand` / `compile_gateway_command_bundle()` validates and compiles the bundle
- **THEN** valid mixed bundles SHALL emit sections strictly in `global` then `local` then `all_sgms` order, statically detected global wrappers inside `all_sgms`/`gexec` SHALL raise `ValidationError`, and non-command mentions (`echo`, `grep`, `command -v`, file paths) SHALL remain accepted

### Requirement: SSH Adapter SSRF Pinning, Signal/Timeout Semantics, Bounded Output, and Trust-Store Hygiene

**ID**: REQ-GWEXEC-011\
**Intent**: Eliminate SSH silent signal-exit success, SSRF/DNS-rebinding exposure, `known_hosts` injection/TOCTOU/symlink/event-loop-blocking hazards, unbounded output OOM, and cancellation leaks.\
**Non-goals**: Changing `SshHostKeyVerifier.verify()` from synchronous to async or adding interactive SSH PTY support (`REQ-GWEXEC-007`).

`AsyncSshGatewayCliAdapter` SHALL map `exit_status=None` to `ssh_signal_terminated`, `TimeoutError` to `ssh_timeout`, enforce optional `PeerAddressPolicy` pinning (`PeerAddressBlockedError` without CPRID fallback), optional `max_output_bytes`, `allow_stale_retry`, and cancellation-safe `close()`. Host/`key_type` checks and `known_hosts` verifiers SHALL reject newline/control injection, refuse symlinks (`TrustStoreError`), use `O_NOFOLLOW` + `fstat`, and serialize per-host TOFU connects.

#### Scenario: SCN-GWEXEC-011-1 — Signal-terminated and timed-out SSH commands fail closed with explicit error codes

- **GIVEN** an SSH process completing with `exit_status=None` (`exit_signal="TERM"`) or exceeding `timeout` (`TimeoutError`)
- **WHEN** `AsyncSshGatewayCliAdapter.execute()` processes the completion or timeout
- **THEN** signal termination SHALL return `success=False`, non-zero `exit_code`, and `error_code="ssh_signal_terminated"`, and timeout SHALL return `success=False`, `error_code="ssh_timeout"`, and non-empty `stderr`/`error_message`

#### Scenario: SCN-GWEXEC-011-2 — PeerAddressPolicy pins resolved SSH IP and fails closed without CPRID fallback

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., peer_address_policy=policy)` targeting a hostname or IP blocked by `policy` or unpinned when `require_pinned_hostnames=True`
- **WHEN** `execute()` or `GatewayExecutionService.collect_gateway_commands(..., fallback=True)` connects
- **THEN** allowed hostnames SHALL connect to the policy-pinned IP literal while verifying host keys against logical `(host, port)`, and blocked peers SHALL raise `PeerAddressBlockedError` before TCP connect without falling back to CPRID

#### Scenario: SCN-GWEXEC-011-3 — Host/key-type injection guard, symlink/TOCTOU refusal, and loop-scoped per-host TOFU serialization

- **GIVEN** a host or `key_type` containing whitespace/newlines/control/NUL bytes, a symlinked `known_hosts` under `StrictSshHostKeyVerifier`, an unwritable lock file, or concurrent in-process TOFU connections across same and distinct hosts
- **WHEN** `RawSshTarget`, `host_key_verifiers`, or `AsyncSshGatewayCliAdapter._open_connection()` validate or persist keys
- **THEN** unsafe host/`key_type` tokens SHALL raise `ValidationError`/`TrustStoreError`, `StrictSshHostKeyVerifier` symlink/FIFO targets and lock-file `OSError` SHALL raise `TrustStoreError`, reads/appends SHALL use `O_RDONLY | O_NOFOLLOW` + `os.fstat(fd)`, and concurrent unknown-host TOFU connects SHALL serialize per `(known_hosts_path, host, port)` on loop-scoped locks while distinct hosts overlap concurrently

#### Scenario: SCN-GWEXEC-011-4 — Bounded SSH output cap and cancellation-safe pool close

- **GIVEN** an `AsyncSshGatewayCliAdapter(..., max_output_bytes=N)` receiving output exceeding `N` bytes or `adapter.close()` cancelled mid-cleanup across pooled connections
- **WHEN** `execute()` or `close()` runs
- **THEN** oversized output SHALL be bounded fail-closed without unbounded memory growth, and `close()` SHALL finish closing every pooled connection before re-raising `CancelledError`

### Requirement: Lifecycle, Coalescer Slot Reclamation, Unified Semaphores, and Fail-Closed CPRID/Bootstrap

**ID**: REQ-GWEXEC-012\
**Intent**: Ensure closed orchestrators, cancelled coalescer flights, callable transports, shared concurrency pools, CPRID/script task decoders, and offline bootstrap generation fail closed without leaks or race bypasses.\
**Non-goals**: Altering `GatewayTransportPort` or `GatewayCliPort` method signatures (`REQ-GWEXEC-005`).

`GatewayExecutionService` SHALL reject post-`close()` calls fail-closed, close transports before raising `CancelledError`, bound callables by `timeout`, and enforce shared SSH/CPRID semaphores. Multi-VS coalescing SHALL reclaim cancelled/failed slots without unretrieved-future warnings. CPRID/script decoding SHALL fail closed on empty `tasks`, missing `status`, or failed outer `task_status`, and `build_mgmt_cli_bootstrap_script()` SHALL raise `ValidationError` on errored statuses.

#### Scenario: SCN-GWEXEC-012-1 — Closed GatewayExecutionService, cancellation-safe close, callable timeout, and unified semaphores

- **GIVEN** a `GatewayExecutionService` after `await svc.close()`, a cancellation during `close()`, a `GatewayCliCallable` hanging past `timeout`, or concurrent calls passing differing `ssh_concurrency`/`cprid_concurrency` values
- **WHEN** methods execute or `close()` is invoked
- **THEN** post-`close()` executions SHALL fail closed, `close()` SHALL finish closing all transports before propagating `CancelledError`, `CliPortGatewayTransport` SHALL enforce `timeout` on callables, and per-call concurrency overrides SHALL never exceed the service's shared SSH or per-management CPRID semaphore ceiling

#### Scenario: SCN-GWEXEC-012-2 — VsxNodeCoalescer handles cancelled futures and reclaims failed SSH/CPRID slots cleanly

- **GIVEN** a `VsxNodeCoalescer` flight where the leader is cancelled or fails with 0 or N followers
- **WHEN** another caller subsequently targets the same SSH or domain CPRID key
- **THEN** checking existing futures SHALL NOT raise `CancelledError` on `.exception()`, failed/cancelled slots SHALL be reclaimed cleanly across both `run_ssh_flight` and `run_domain_cprid_flight`, and no `"Future exception was never retrieved"` warning SHALL be emitted

#### Scenario: SCN-GWEXEC-012-3 — CPRID and ScriptRepositoryService task decoders fail closed on empty or contradictory statuses

- **GIVEN** a `run-script` response with `{"tasks": []}`, a task entry lacking `"status"`, or an outer `task["status"] == "failed"` paired with `detail["statusCode"] == "succeeded"`
- **WHEN** `decode_cprid_task_output()` or `_decode_run_script_tasks()` decodes the response
- **THEN** decoding SHALL return `success=False` (`cprid_empty_payload` / `task_failed`) and never allow an inner `"succeeded"` detail to override a failed outer `task_status`

#### Scenario: SCN-GWEXEC-012-4 — Offline mgmt_cli bootstrap fails closed on errored RepositoryScriptStatus

- **GIVEN** a `RepositoryScriptStatus` sequence containing `exists=False` with `error_code="repository_script_permission_denied"` or `"repository_script_unsupported"`
- **WHEN** `build_mgmt_cli_bootstrap_script()` evaluates the statuses
- **THEN** it SHALL raise `ValidationError` instead of skipping the errored domain or emitting `"# All target domains already match."`

### Requirement: Strict Numeric/String Input Validation and Unconditional Secret/SID Hygiene

**ID**: REQ-GWEXEC-013\
**Intent**: Block `bool`-to-`int` coercion, `NaN`/`inf`, non-positive limits, NUL bytes, port-blind target deduplication, and silent SID/SSH credential leaks even when `known_sids` is empty.\
**Non-goals**: Rejecting outer whitespace in `SCN-GWEXEC-009-3` or altering `AsyncSshGatewayCliAdapter._password` / `_passphrase` test attributes.

Numeric, boolean, and string inputs across gateway execution, `ScriptRepositoryService`, and `AsyncSshGatewayCliAdapter` SHALL reject `bool`, `NaN`/`inf`, non-positive bounds/ports, and NUL bytes with `ValidationError` (preserving `SCN-GWEXEC-009-3`), keep `ssh_port` in `RawSshTarget` dedupe, apply regex `redact_sid()` even when `known_sids` is empty, collect SSH secrets, scrub `vs_name`/`sgm_id`/`args`/exceptions, and mask secrets in `AsyncSshGatewayCliAdapter` `repr`/`str`.

#### Scenario: SCN-GWEXEC-013-1 — Bool coercion, invalid bounds, NUL bytes, and port-distinct RawSshTarget deduplication

- **GIVEN** `bool` (`True`/`False`), `<= 0`, `NaN`/`inf`, or NUL byte inputs to `RawSshTarget`, `GatewayCommand`, `GatewayCommandBundle`, `validate_vs_token`, `compile_adhoc_vs_wrapped_script`, `compile_gateway_command_bundle`, `GatewayExecutionService`, `ScriptRepositoryService`, `AsyncSshGatewayCliAdapter`, or two `RawSshTarget` entries sharing a host with different ports
- **WHEN** validation or target resolution executes
- **THEN** invalid inputs SHALL raise `ValidationError` while `SCN-GWEXEC-009-3` trimmed strings remain valid, and distinct `(host, port)` `RawSshTarget` entries SHALL NOT collapse into one target

#### Scenario: SCN-GWEXEC-013-2 — Unconditional regex SID redaction, adapter secret collection, and safe repr/str

- **GIVEN** regex-patterned SIDs when `known_sids` is `None`/empty, SSH secrets on an `AsyncSshGatewayCliAdapter` instance, sensitive tokens in `vs_name`/`sgm_id`/`RepositoryScriptExecutionOutcome.args`/`TaskGroup` errors, or `repr(adapter)` / `str(adapter)`
- **WHEN** scrubbers, orchestrator error propagation, or `test_secret_canary.py` run
- **THEN** regex `redact_sid()` SHALL redact patterned SIDs unconditionally, `_collect_known_secrets()` SHALL include adapter secrets, `vs_name`/`sgm_id`/`args`/`TaskGroup` exceptions SHALL be scrubbed, and `AsyncSshGatewayCliAdapter` SHALL pass `test_secret_canary.py` leak checks

### Requirement: Modular Decomposition Under 700 LOC and v2 Class Contracts with Property Oracles

**ID**: REQ-GWEXEC-014\
**Intent**: Keep all `gateway_exec`, `scripts`, and `adapters/ssh` modules maintainable under 700 LOC without breaking `MMP_v2`/`FPCR_v2` imports, and enforce architectural boundaries and invariants via v2 contracts and Hypothesis oracles.\
**Non-goals**: Breaking top-level `arodonata` exports or PyInstaller paths `arodonata.adapters.ssh` and `arodonata.core.services.gateway_exec`.

The gateway-execution, script-repository, and SSH adapter packages SHALL remain modular at `<= 700` LOC per file while preserving all public `arodonata` exports, `arodonata.adapters.ssh` and `arodonata.core.services.gateway_exec` package paths, `@traced` span metadata, and logger names. `GatewayExecutionService`, `ScriptRepositoryService`, and `AsyncSshGatewayCliAdapter` SHALL enforce v2 class contracts backed by `ADR-010`, external assumptions, and Hypothesis property invariants.

#### Scenario: SCN-GWEXEC-014-1 — Module decomposition stays <= 700 LOC with full MMP_v2 and FPCR_v2 import compatibility

- **GIVEN** decomposed modules under `arodonata.core.services.gateway_exec`, `arodonata.core.services.scripts`, and `arodonata.adapters.ssh`
- **WHEN** `test_wave5_domain_engines.py` checks LOC ceilings and downstream imports (`arodonata.*`, `arodonata.adapters.ssh.*`, `arodonata.core.services.gateway_exec.*`)
- **THEN** every module SHALL be `<= 700` LOC and all public/test re-exports, `@traced` metadata, and logger names SHALL remain identical

#### Scenario: SCN-GWEXEC-014-2 — v2 class contracts and Hypothesis property oracles validate boundaries and invariants

- **GIVEN** `GatewayExecutionService.yaml`, `ScriptRepositoryService.yaml`, `AsyncSshGatewayCliAdapter.yaml`, `docs/adr/ADR-010-gateway-exec-hardening-and-ssh-contracts.md`, and property suites in `tests/property/`
- **WHEN** `scripts/check_contracts.py`, `scripts/check_external_assumptions.py`, `scripts/check_spec_traceability.py`, and `pytest` execute
- **THEN** all `INV-GWEXEC-*`, `INV-SCRIPT-*`, and `INV-SSH-*` invariants SHALL be verified by property/unit tests and all contract, ADR, assumption, and traceability gates SHALL pass


---

### OpenSpec Capability: `gateway-topology` (`openspec/specs/gateway-topology/spec.md`)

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
**Intent**: Collect live gateway routing tables safely via injected SSH or `cprid` fallback with VSX context checks and route-scale protection.\
**Non-goals**: CPRID script mode selection (`REQ-TOPO-008`) or targeted gateway filtering (`REQ-TOPO-009`).

`TopologyService.collect_gateway_routes()` SHALL collect live IPv4 routing tables (`connected_route`, `gaia_static_route`, `clish_route`, `bgp_route`, `ospf_route`, and `0.0.0.0/0` default routes) via an injected `GatewayCliPort` (or async SSH bash callback) first, falling back to Management API `run-script` (`cprid` with `show-task` polling) when absent or failing under `fallback_to_cprid=True`.

#### Scenario: SCN-TOPO-007-1 — Cluster and VSX Virtual System route collection via SSH DI and vsenv context switching

- **WHEN** `collect_gateway_routes()` runs for a `CpmiGatewayCluster` (two `cluster-member` nodes) and a VSX `CpmiVsNetobj` (`vsid=3` on `VSX-GW-01`)
- **THEN** it SHALL resolve the cluster to its `cluster-member` targets and the Virtual System to `VSX-GW-01` (`vsid=3`)
- **AND** the executed script SHALL switch context via `vsenv "$vsid" >/dev/null 2>&1 </dev/null`, verify `$FWDIR` contains `CTX00003`, and run `ip -4 route show </dev/null`
- **AND** parsed route intervals SHALL be persisted in `arodonata_gateway_topology`

#### Scenario: SCN-TOPO-007-2 — Automatic fallback from SSH callback to Management API run-script

- **GIVEN** an injected SSH `gateway_cli` callback that raises a connection error for a remote gateway while `fallback_to_cprid=True`
- **WHEN** `collect_gateway_routes()` runs
- **THEN** `TopologyService` SHALL run the route collection script via Management API `run-script`, poll `show-task`, Base64-decode `task-details[].responseMessage`, and parse the routes

#### Scenario: SCN-TOPO-007-3 — Per-physical-node VSX serialization, MDS concurrency cap, and single-flight route collection

- **WHEN** `collect_gateway_routes()` runs across multiple Virtual Systems sharing `VS0` alongside independent gateways, or when identical calls overlap concurrently
- **THEN** CLI/`cprid` execution SHALL be serialized per physical `node_uid` on `VS0` without blocking independent gateways up to `route_collect_concurrency`
- **AND** identical concurrent calls SHALL coalesce into a single in-flight collection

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

`TopologyService` SHALL compute endpoint and flow confidence in `[0.0, 1.0]` by summing configurable signed evidence deltas (`TopologyConfidenceWeights` for positive route, static topology, annotation, and policy/VPN/bridge hooks, minus conflict penalties) and attaching `confidence`, `is_standby_path`, and `confidence_factors` (`list[ConfidenceDelta]`) to each `TrafficFlowMatch` and `AffectedGatewayCandidate`.

#### Scenario: SCN-TOPO-013-1 — Delta confidence reflects route agreement, detect-only anti-spoofing, conflicts, and standby annotations

- **WHEN** `find_affected_gateways()` evaluates (a) matching live route + `Prevent` topology, (b) live route on `eth1` conflicting with static topology on `eth2`, and (c) static topology annotated as `standby_dynamic`
- **THEN** case (a) SHALL clamp to `confidence=1.0`
- **AND** case (b) SHALL yield a high penalized confidence that increases when static topology has `trust_static_topology=False`
- **AND** case (c) SHALL set `is_standby_path=True` with `admin_standby_dynamic` recorded in `confidence_factors`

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
**Intent**: Guarantee backward-compatible shim re-exports and logger method hooking for the modular `arodonata.core.services.topology` package, enforce SID redaction at model and service boundaries, and fail fast on `ServerIdentityError` across live route collection and targeted refresh.\
**Non-goals**: Internal submodule file naming beyond public `topology` / shim compatibility (`REQ-CLIENT-018`).

`arodonata.core.services.topology_service` and `arodonata.core.services.route_collector` SHALL serve as backward-compatible re-export shims for `arodonata.core.services.topology` with shared `logger` identity while omitting internal `collect_gateway_routes` from `topology.__all__`; model boundaries, `ScriptRepositoryService`, live route collection, and targeted refresh SHALL redact SIDs; and `ServerIdentityError` SHALL propagate fail-fast while preserving `None` SSH fallback error parity.

#### Scenario: SCN-TOPO-020-1 — Shims preserve exact re-export identity and logger method interception while omitting internal orchestration exports

- **WHEN** callers import `TopologyService`, shared helpers, normalizers, or route-collection utilities from `arodonata.core.services.topology_service` or `arodonata.core.services.route_collector` and monkeypatch `topology_service.logger.warning`
- **THEN** imported symbols SHALL reference the exact canonical objects in `arodonata.core.services.topology`, warnings emitted by topology submodules SHALL be intercepted by the patched `logger.warning`, and `arodonata.core.services.topology.__all__` SHALL omit internal `collect_gateway_routes`

#### Scenario: SCN-TOPO-020-2 — Boundary models, ScriptRepositoryService, route collection, and targeted refresh scrub patterned and dedicated SIDs

- **GIVEN** exceptions, API error payloads, task outputs, or `gateway_cli` return values containing `X-chkp-sid`, JSON `"sid"`, `Authorization: Bearer`, or bare dedicated `arodonata-route-collect` / `arodonata-run-repo-script` SID tokens across direct SSH (`fallback_to_cprid=False`), `_vs_error=` stdout, repository mode without `cprid_session_getter`, `collect_gateway_routes`, or targeted `stream_refresh_topology(gateways=...)`
- **THEN** all resulting `GatewayCliResult`, `GatewayRouteCollectionStatus`, `DomainSyncState`, `DomainSyncFailedEvent`, `SyncCompletedEvent`, `RefreshOutcome`, `ScriptTargetExecutionResult`, `RepositoryScriptExecutionOutcome`, and `WARNING` log messages SHALL scrub every SID token with `***REDACTED***`

#### Scenario: SCN-TOPO-020-3 — Fatal ServerIdentityError propagates fail-fast across route collection and targeted refresh with SSH None fallback parity

- **GIVEN** a `ServerIdentityError` raised during SSH execution, inline or repository `cprid`, `AutoScriptModeResolver` probing, multi-gateway `collect_gateway_routes`, or multi-domain targeted `stream_refresh_topology(gateways=...)` / `refresh_topology(gateways=...)`
- **THEN** `ServerIdentityError` SHALL propagate immediately, cancel sibling route-collection tasks, preserve domain `routes` sync states (no `"failed"` downgrade), skip unvisited domains in targeted refresh without emitting `DomainSyncFailedEvent`, log out any opened dedicated sessions, and omit spurious SSH error prefixes when `gateway_cli` returns `None` during `cprid` fallback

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

Filter-based `delete_topology_network_exclusions()` with gateway filters SHALL preserve global and wildcard exclusions (and incompatible schema recreation SHALL reseed defaults), gateway-wide `ignore` annotations SHALL suppress `policy_inferred` matching while honoring specific overrides, and gateway CLI execution SHALL scrub active and cached SIDs uniformly while keeping failed VSX bundles failed.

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
- **WHEN** `execute_gateway_cli()` or `collect_gateway_routes()` returns or coalesces VSX bundle results
- **THEN** `stdout`, `stderr`, `error_message`, and `bundle_stdout` SHALL redact both active and cached SIDs uniformly
- **AND** failed VSX bundle slices SHALL resolve `error_code` to `vsx_bundle_run_failed` (never `vs_context_error`) so coalesced followers remain `success=False`

### Requirement: Targeted Route Failure Surfacing, Fail-Closed Malformed CLI Parsing, Safe Unfiltered Delete Guards, and Default Parity

**ID**: REQ-TOPO-029\
**Intent**: Prevent failed targeted route refreshes and marker-less empty CLI output from reporting success or wiping cached live routes, block accidental all-row exclusion/annotation wipes, and eliminate `include_global` default drift during reconciliation.\
**Non-goals**: Changing LPM/ECMP scoring (`REQ-TOPO-004`) or VSX route script formatting (`REQ-TOPO-007`).

Targeted `refresh_topology(collect_routes=True)` SHALL record domains with `failed_gateways > 0` in `failed_domains` with redacted logs, empty/marker-less non-VSX CLI output and empty CPRID payloads SHALL fail closed without deleting cached live routes, unfiltered deletes SHALL require explicit confirmation, and `reconcile_gateway_topology()` SHALL forward `include_global`.

#### Scenario: SCN-TOPO-029-1 — Targeted refresh_topology(collect_routes=True) surfaces route collection failures

- **GIVEN** a targeted `refresh_topology(domain="DomA", collect_routes=True)` run where gateway route collection fails (`failed_gateways > 0`)
- **WHEN** the targeted refresh completes
- **THEN** the refresh SHALL emit a SID-redacted `WARNING` log, record `"DomA"` in `RefreshOutcome.failed_domains`, and omit `"DomA"` from `refreshed_domains`

#### Scenario: SCN-TOPO-029-2 — Empty or marker-less non-VSX CLI output fails closed without wiping cached live routes

- **GIVEN** a gateway with previously cached live routes where `cprid` returns an unexpected payload lacking task/message keys or non-VSX CLI stdout lacks `===ARODONATA_IP_ROUTE_START===`
- **WHEN** `decode_cprid_task_output()` and route collection process the output
- **THEN** collection SHALL treat the node result as failed (`route_output_malformed`) and preserve existing cached live routes rather than calling `replace_domain_topology(..., [])`

#### Scenario: SCN-TOPO-029-3 — Unfiltered exclusion/annotation deletes require confirmation and reconcile forwards include_global

- **GIVEN** a library call to `delete_topology_network_exclusions()` or `delete_topology_annotations()` with `ids=None` and all filter/scope parameters `None`, OR `reconcile_gateway_topology(domain=None, collect_routes=True)`
- **WHEN** deletion or reconciliation runs
- **THEN** unfiltered all-`None` deletion SHALL raise `ValidationError` unless `all=True` or `scope="global"` is explicitly passed, preserving the non-reseeded global default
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

### Requirement: Cross-Domain VSX Target Resolution, VSNext VGW Resilience, and Virtual Switch Exclusion

**ID**: REQ-TOPO-033\
**Intent**: Ensure CLI route collection reaches cross-domain VSX systems and VSNext Virtual Gateways cleanly while ignoring L2-only Virtual Switches.\
**Non-goals**: Reclassifying `Asset` models in cache storage (`REQ-CACHE-029`).

`TopologyService` route target resolution and collection SHALL resolve cross-domain Legacy VSX Virtual Systems to their parent VSX chassis members across domains, support VSNext Virtual Gateways whose SSH port 22 refuses connections via configured or discovered SMO chassis execution and `cprid` `run-script` fallback with clear diagnostics, and exclude `virtual_switch` assets from topology indexing and route collection.

#### Scenario: SCN-TOPO-033-1 — Cross-Domain Legacy VSX CLI Target Resolution

- **GIVEN** a Legacy VSX Virtual System managed in one domain (such as `Dom-App`) whose parent VSX chassis and members reside in another domain (such as `Dom-Core`)
- **WHEN** `resolve_gateway_cli_targets()` or `TopologyService.collect_gateway_routes()` targets the cross-domain Virtual System
- **THEN** CLI targets SHALL resolve to the physical VSX cluster members across domains rather than falling back to the unroutable Virtual System object

#### Scenario: SCN-TOPO-033-2 — VSNext Virtual Gateway SSH Refusal Handling and Fallback

- **GIVEN** a VSNext Virtual Gateway whose management IP refuses direct SSH port 22 connections because `sshd` runs only on its parent SMO chassis (`VS 0`)
- **WHEN** `TopologyService.collect_gateway_routes()` collects routes for the Virtual Gateway
- **THEN** collection SHALL execute via a configured or discovered parent SMO chassis context when available, or attempt `cprid` `run-script` fallback when `fallback_to_cprid=True`
- **AND** when neither SMO mapping nor `cprid` succeeds, failure diagnostics SHALL surface an actionable VSNext SMO requirement error without leaking secrets

#### Scenario: SCN-TOPO-033-3 — Virtual Switch Exclusion from Topology and Route Collection

- **GIVEN** a Legacy VSX or VSNext `virtual_switch` asset (such as `vsw207`) in a domain inventory
- **WHEN** `TopologyService.refresh_gateway_topology()` or `collect_gateway_routes()` runs for that domain
- **THEN** the `virtual_switch` asset SHALL be excluded from policy-gateway topology extraction and live route collection targets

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

`TopologyService` SHALL isolate domain-scoped CPRID fallback execution per `(mgmt_name, domain_name, node_key)` whenever cross-domain SSH coalescing falls back to CPRID, fail closed without replacing cached routes when repository `run-script` returns `{}` or VSX CLI output is empty/marker-less, and normalize `ipv6-nexthop`/`ipv6_nexthop` static routes and inline IPv6 objects.

#### Scenario: SCN-TOPO-035-1 — Cross-domain SSH failure falls back to domain-scoped CPRID per follower domain

- **GIVEN** Domain A and Domain B Virtual Gateways on the same VSX/SMO chassis coalesced for primary SSH route collection, where SSH fails with a non-identity error
- **WHEN** route collection falls back to CPRID
- **THEN** Domain A's CPRID execution result or failure SHALL NOT be fanned out to Domain B followers
- **AND** Domain B followers SHALL execute CPRID strictly within Domain B's own `(mgmt_name, domain_name, node_key)` coalescing scope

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


---

### OpenSpec Capability: `integration-testing-and-examples` (`openspec/specs/integration-testing-and-examples/spec.md`)

# Integration Testing and Examples Specification

## Purpose

Defines the live Check Point integration testing harness (`tests/integration/b1..b8`), the `./pytest.sh` runner separating the mandatory zero-network unit test gate (`tests/unit/`) from bucketed live-environment integration suites, the lab safety net (exclusive run lock, unauthenticated API readiness gate, and automatic revision baseline snapshot/restore), the deterministic enterprise raw dataset and stateful API/CLI replay emulator (`FileReplayApiMock`, `FileReplayCliMock`, `CheckPointReplayHttpServer`), and the runnable SDK usage examples (`examples/`).

## Requirements

### Requirement: Unit and Integration Test Separation and Runner

**ID**: REQ-ITEST-001\
**Intent**: Keep default unit testing fast and network-free while organizing live lab tests into rate-limit-safe buckets.\
**Non-goals**: Automatic pytest directory marker attachment (`REQ-ITEST-002`).

The repository SHALL separate fast, zero-network unit tests (`tests/unit/`) from live Check Point integration tests (`tests/integration/b1..b8`) and provide an executable `./pytest.sh` runner at the repository root supporting bucket targets (`int-1`..`int-8`, `int-full`) and read-only targets (`int-inventory`, `int-ro`).

#### Scenario: SCN-ITEST-001-1 — Default test invocation executes only fast unit tests

- **WHEN** `./pytest.sh`, `./pytest.sh unit`, or bare `uv run pytest` is executed
- **THEN** pytest SHALL run only unit tests (`-m "not integration"`) with verbose names (`-v`) and zero network access, excluding `tests/integration/`

#### Scenario: SCN-ITEST-001-2 — Single integration bucket runs in an isolated session with short tracebacks

- **WHEN** `./pytest.sh int-<N>` (`N` in `1..8`) is executed
- **THEN** it SHALL invoke `pytest` on `tests/integration/b<N>` with `-v`, live CLI info logging (`-o log_cli=true --log-cli-level=INFO`), `--durations=15`, and `--tb=short` so frame-local secrets never print on failure

#### Scenario: SCN-ITEST-001-3 — Full integration suite runs all buckets sequentially with throttle pauses

- **WHEN** `./pytest.sh int-full` is executed
- **THEN** it SHALL run buckets `b1` through `b7` sequentially in separate `pytest` sessions, pausing `BUCKET_PAUSE_SECONDS` (default `90s`) between buckets
- **AND** it SHALL continue past failed buckets and exit non-zero if any bucket failed

#### Scenario: SCN-ITEST-001-4 — Unknown integration target is rejected before pytest collection

- **WHEN** `./pytest.sh int-unknown` is executed with an invalid `int-*` target
- **THEN** `./pytest.sh` SHALL exit with code `2` and print valid bucket targets (`int-1`..`int-8`, `int-full`, `int-inventory`, `int-ro`) without invoking `pytest`

#### Scenario: SCN-ITEST-001-5 — Read-only runner targets execute bucket 8 inventory and read-only suites

- **WHEN** `./pytest.sh int-inventory` or `./pytest.sh int-ro` is executed
- **THEN** `int-inventory` SHALL run `pytest` on `tests/integration/b8` filtered to `-m "bucket_8 and inventory"`
- **AND** `int-ro` SHALL run `pytest` on `tests/integration/b8` filtered to `-m "bucket_8 and read_only"`

### Requirement: Automatic Directory-Based Integration Markers

**ID**: REQ-ITEST-002\
**Intent**: Ensure every integration test receives its bucket and integration markers automatically based on file location.\
**Non-goals**: Test runner invocation options (`REQ-ITEST-001`).

Integration tests under `tests/integration/` SHALL automatically receive `integration` and `bucket_<N>` pytest markers from their directory path during collection without manual per-test marker declarations.

#### Scenario: SCN-ITEST-002-1 — Collection hook applies integration and bucket markers

- **WHEN** `pytest` collects test items located under `tests/integration/b<N>/`
- **THEN** the collection hook SHALL attach `pytest.mark.integration` and `pytest.mark.bucket_<N>` to each item and sort collected items by bucket number

### Requirement: Multi-Profile Lab Environment Loader

**ID**: REQ-ITEST-003\
**Intent**: Allow live integration suites and lab diagnostic scripts to switch target labs cleanly via env profiles.\
**Non-goals**: Library `ArodonataSettings` explicit env resolution (`REQ-CONFIG-001`).

The integration harness and diagnostic scripts SHALL load lab configuration deterministically from `.env.test`, `.env.secrets`, and an optional `.env.lab.<ARODONATA_LAB>` profile override.

#### Scenario: SCN-ITEST-003-1 — Default lab environment loads when ARODONATA_LAB is unset

- **WHEN** `load_lab_env()` is called without `ARODONATA_LAB` set
- **THEN** it SHALL load `.env.test` with `override=False` (preserving caller env vars), followed by `.env.secrets` with `override=True`, and return `None`

#### Scenario: SCN-ITEST-003-2 — Named lab profile layers overrides and expands secret references

- **GIVEN** `ARODONATA_LAB=<profile>` where `.env.lab.<profile>` exists
- **WHEN** `load_lab_env()` runs
- **THEN** it SHALL load `.env.lab.<profile>` after `.env.test` and `.env.secrets`, expanding `${VAR}` secret references and returning `<profile>`

#### Scenario: SCN-ITEST-003-3 — Missing selected lab profile fails fast

- **GIVEN** `ARODONATA_LAB=<profile>` where `.env.lab.<profile>` does not exist
- **WHEN** `load_lab_env()` runs
- **THEN** it SHALL raise `LabProfileMissing` rather than silently falling back to `.env.test`

### Requirement: Exclusive Integration Run Lock and Lab Readiness Gate

**ID**: REQ-ITEST-004\
**Intent**: Prevent parallel integration runs from colliding on a live lab and verify API readiness without wasting login rate-limit slots.\
**Non-goals**: Domain revision baseline capture and restore (`REQ-ITEST-005`).

Each integration session SHALL acquire a non-blocking exclusive OS file lock (`_tmp/integration.<lab>.lock` for named `ARODONATA_LAB` profiles, or `_tmp/integration.lock` when unset) and verify that the target Check Point API server is responsive before touching the SQLite cache database or logging in.

#### Scenario: SCN-ITEST-004-1 — Concurrent integration run fails fast on lock contention

- **GIVEN** another process holding `_tmp/integration.lock`
- **WHEN** a new integration session starts
- **THEN** `IntegrationRunLock.acquire()` SHALL raise `IntegrationRunLocked` naming the holding PID and start timestamp, exiting with return code `3`

#### Scenario: SCN-ITEST-004-2 — Readiness gate probes API server without spending login allowance

- **WHEN** the `lab_ready` fixture probes `API_MGMT` via `show-api-versions` (`sid=None`) up to `ARODONATA_TEST_READY_WAIT` seconds
- **THEN** `generic_err_missing_required_header` or `success=True` SHALL count as ready without consuming a login rate-limit slot
- **AND** expiring the readiness budget SHALL abort with return code `4`

#### Scenario: SCN-ITEST-004-3 — Named lab profiles isolate lock files per lab

- **GIVEN** two integration sessions targeting distinct `ARODONATA_LAB` profiles (e.g., `home` and `ipv6`)
- **WHEN** lock paths are resolved for each session
- **THEN** each session SHALL acquire `_tmp/integration.<sanitized_lab>.lock` independently without blocking runs against a different lab

### Requirement: Automatic Revision Baseline Snapshot and Teardown Revert

**ID**: REQ-ITEST-005\
**Intent**: Protect live lab domains by reverting any published mutations automatically on test session teardown.\
**Non-goals**: In-memory replay mock state snapshots (`REQ-ITEST-015`).

Read-write integration sessions SHALL snapshot the last published revision via `show-sessions` (`view-published-sessions=True`) for configured sandbox domains (`TEST_DOMAIN_A`, optional `TEST_DOMAIN_B`) before running tests and revert drifted domains on teardown when `cp_mutates` tests ran, whereas `ARODONATA_LAB_READ_ONLY=true` SHALL bypass snapshot capture and revert.

#### Scenario: SCN-ITEST-005-1 — Baseline snapshot persisted before tests and restored after mutations

- **GIVEN** `TEST_DOMAIN_A` or `TEST_DOMAIN_B` configured and at least one `@pytest.mark.cp_mutates` test executed
- **WHEN** the integration session starts and tears down
- **THEN** it SHALL write `_tmp/cp_baseline/baseline-<UTC>.json` before the first test
- **AND** on teardown it SHALL discard open sessions holding locks/changes and run `revert-to-revision` (`timeout=900s`) for any domain whose head UID drifted from baseline

#### Scenario: SCN-ITEST-005-2 — Baseline snapshot failure aborts the session before running tests

- **WHEN** capturing the initial baseline snapshot of `TEST_DOMAIN_A` or `TEST_DOMAIN_B` fails
- **THEN** the session fixture SHALL abort immediately with return code `5` rather than executing mutating tests without recovery

#### Scenario: SCN-ITEST-005-3 — Read-only lab mode skips baseline snapshot and never reverts

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true` configured in the active lab environment
- **WHEN** an integration session starts and tears down
- **THEN** the session SHALL skip `cp_baseline_snapshot` capture, auto-recovery, and teardown `revert-to-revision` calls completely

### Requirement: Deterministic Enterprise Raw Dataset and Generator

**ID**: REQ-ITEST-006\
**Intent**: Supply a reproducible, multi-domain Check Point enterprise dataset for offline scale, topology, and replay verification.\
**Non-goals**: Replay mock runtime query execution (`REQ-ITEST-007`).

The testing harness SHALL provide a deterministic (fixed-seed) generator (`ensure_enterprise_raw_dataset()`) and raw fixture dataset (`tests/fixtures/enterprise_raw_dataset/`) containing Check Point Management API JSON payloads and gateway CLI routing outputs for an enterprise MDSM topology.

#### Scenario: SCN-ITEST-006-1 — Raw dataset covers multi-domain API payloads and gateway CLI outputs

- **WHEN** the enterprise raw dataset is generated or loaded from `tests/fixtures/enterprise_raw_dataset/`
- **THEN** it SHALL provide domain/session JSON fixtures (`show-domains`, `show-global-assignments`, `show-sessions`, `show-last-published-session`, `show-session`)
- **AND** it SHALL provide gateway JSON fixtures (`show-gateways-and-servers`, `show-simple-gateway`, `show-simple-cluster`, `show-generic-object`, `show-generic-objects`)
- **AND** it SHALL provide object/service JSON fixtures (`show-hosts`, `show-networks`, `show-address-ranges`, `show-groups` nested 6–7 levels deep, `show-services-*`)
- **AND** it SHALL provide rulebase JSON fixtures (`show-packages`, `show-access-layers`, `show-access-rulebase`, `show-nat-rulebase`)
- **AND** it SHALL provide raw CLI stdout fixtures (`vsx stat -l`, `ip -4 route show`, `clish -c "show route"`, Base64 `run-script`/`show-task`) across `9` user MDSM domains plus `Global`

#### Scenario: SCN-ITEST-006-2 — Raw dataset includes deterministic Global object and group usage in local domain rules without breaking scale invariants

- **WHEN** `ensure_enterprise_raw_dataset()` materializes `tests/fixtures/enterprise_raw_dataset/`
- **THEN** local domains SHALL reference `Global` entities (`H_Global_DNS_001`, `G_Global_Branch_Supernet`, `G_Global_DC_Supernet`, `TCP_53`, `UDP_53`) in rule #104 (`uid-arule-<domain>-0104`) and provide `mds/show-global-assignments.json`
- **AND** the dataset SHALL preserve `10` domains, `341` cached assets, `315` gateways (with `simple-gateway`, HA cluster, and `CpmiVsNetobj` Virtual Systems per user domain plus `>= 15` cross-domain Virtual Systems), and `325` CLI routing targets
- **AND** it SHALL preserve unique per-domain gateway/interface IPs and Virtual System internal `/24` subnets plus complete `CpmiVsxSlotObj` / `CpmiVsSlotObj` entries
- **AND** it SHALL preserve `105` access rules in `3` sections per domain, `12` NAT rules per domain, `< 250` topology-cached objects, and unmodified rule #1 fixtures

### Requirement: File-Backed Check Point API and Gateway CLI Replay Doubles

**ID**: REQ-ITEST-007\
**Intent**: Emulate Check Point `ApiPort` pagination/queries and `GatewayCliPort` VSX context checks deterministically offline.\
**Non-goals**: Standalone HTTPS HTTP server wrapper (`REQ-ITEST-008`) or write overlays (`REQ-ITEST-009`).

The testing package SHALL provide `FileReplayApiMock` (`ApiPort`) and `FileReplayCliMock` (`GatewayCliPort`) backed by the disk raw dataset, validating commands against `^[a-z0-9]+(-[a-z0-9]+)*$` (optional `/web_api/` or `web_api/` prefix) and emulating pagination, `details-level`, filters, `use-object-dictionary=False` inlining, `where-used`, `run-script` + `show-task`, VSX CLI checks, per-`sid` writes, and redacted call logs.

#### Scenario: SCN-ITEST-007-1 — Paginated API queries and VSX CLI context validation execute against raw fixture files

- **WHEN** `ArodonataClient` queries `FileReplayApiMock` (`limit`/`offset`, `uid`/`name`/`class-name`, `where-used`, `show-*-rulebase` with `use-object-dictionary=True | False`) and invokes `FileReplayCliMock` (or `run-script` + `show-task`)
- **THEN** `FileReplayApiMock` SHALL return continuity-valid slices (`from`, `to`, `total`), resolve direct/indirect `where-used`, and inline `objects-dictionary` when `use-object-dictionary=False`
- **AND** `FileReplayApiMock` SHALL return Base64 `show-task` payloads and record per-command call counters
- **AND** `FileReplayCliMock` SHALL verify `vsenv` / `vsx stat -l` and `CTX%05d` `$FWDIR` guards before returning the raw CLI stdout for the target node and VSID

#### Scenario: SCN-ITEST-007-2 — Stateless read calls without SID continue reading published domain state

- **WHEN** read-only `FileReplayApiMock.api_call(...)` or `api_query(...)` is called with `sid=None`
- **THEN** `FileReplayApiMock` SHALL serve responses from the domain's published snapshot without failing authentication

#### Scenario: SCN-ITEST-007-3 — Replay mock enforces strict command-name validation parity with AMgmtClient

- **WHEN** `FileReplayApiMock.api_call(...)` or `api_query(...)` receives a malformed command (e.g., `"/show-hosts"`, `" show-hosts "`, `"SHOW-HOSTS"`, `"show-hosts/../publish"`, `"show-hosts?x=1"`) vs valid `"web_api/show-access-rulebase"` or `"/web_api/login"`
- **THEN** malformed commands SHALL raise `ValidationError` before mutating state or recording a valid command call, matching `AMgmtClient` validation
- **AND** valid `"web_api/"` / `"/web_api/"` prefixed commands SHALL normalize cleanly to the canonical lowercase hyphenated command name

### Requirement: Standalone Check Point Web API HTTPS Mock Server for Downstream Applications

**ID**: REQ-ITEST-008\
**Intent**: Allow downstream services and tests to run full real-HTTPS Check Point read/write workflows locally without a live lab.\
**Non-goals**: In-memory replay state isolation semantics (`REQ-ITEST-009`..`REQ-ITEST-014`).

The testing package SHALL provide an embeddable and CLI-runnable HTTPS server (`python -m arodonata.testing.mock_server`) sharing unified session, async task, and mutation state with `FileReplayApiMock`, serving `/web_api/{cmd}` with host-rewritten `show-domains`, `X-chkp-sid` session enforcement, and fast state reset controls so downstream applications can run full read and write workflows against `localhost:<port>`.

#### Scenario: SCN-ITEST-008-1 — Downstream application connects over HTTPS to localhost and syncs multi-domain dataset

- **GIVEN** `CheckPointReplayHttpServer` listening on `localhost:<port>`
- **WHEN** a client connects via real `AMgmtClient` TLS transport and logs in via `/web_api/login`
- **THEN** `/web_api/login` SHALL issue domain-bound `X-chkp-sid` tokens and `/web_api/show-domains` SHALL rewrite server `ipv4-address` fields to the bound host
- **AND** `/web_api/{cmd}` endpoints (`show-gateways-and-servers`, `show-hosts`, `show-groups`, `show-packages`, `show-access-rulebase`, `run-script`, `show-task`) SHALL return paginated raw domain datasets without rate-limit delays

#### Scenario: SCN-ITEST-008-2 — Downstream application executes stateful write workflows and resets state via CheckPointReplayHttpServer

- **WHEN** an HTTPS client logs in, runs mutating `/web_api/{cmd}` calls, and polls `/web_api/show-task` for async tasks (`publish`, `show-changes`, `verify-policy`, `install-policy`, `assign-global-assignment`, `assign-global-policy`, `run-script`)
- **AND** the client subsequently resets server state between test scenarios
- **THEN** `/web_api/{cmd}` SHALL enforce HTTP `401` (`generic_err_missing_required_header` or `generic_err_invalid_session_id`) on missing or invalid `X-chkp-sid`
- **AND** committed writes SHALL appear immediately across subsequent requests, and `snapshot_state()`, `restore_state()`, `reset()`, or opt-in `/__testing__/*` endpoints SHALL restore clean state

### Requirement: Per-Session Staging Overlay and Read-Your-Own-Writes Isolation

**ID**: REQ-ITEST-009\
**Intent**: Emulate Check Point's copy-on-write work-session isolation, read-only guards, and cross-session object locks faithfully.\
**Non-goals**: Publish, discard, and adoption lifecycle transitions (`REQ-ITEST-010`).

`FileReplayApiMock` and `CheckPointReplayHttpServer` MUST isolate uncommitted write operations inside a copy-on-write per-`sid` staging overlay (`login`, `create_dedicated_session`, `/web_api/login`) until `publish`, while enforcing Check Point `"read-only": true` restrictions and cross-session object locks.

#### Scenario: SCN-ITEST-009-1 — Uncommitted mutations are visible to the mutating SID and isolated from other sessions

- **GIVEN** Session A (`sid_a`) mutating objects, groups, or rules without calling `publish`
- **WHEN** Session A (`sid_a`) and Session B (`sid_b`, a read-only session, or `sid=None`) read from that domain
- **THEN** reads with `sid_a` SHALL reflect all uncommitted mutations, while reads with `sid_b`, `"read-only": true`, or `sid=None` SHALL see only the last published domain state

#### Scenario: SCN-ITEST-009-2 — Read-only sessions and object locks reject conflicting write commands

- **WHEN** a `"read-only": true` session sends a write command, OR Session B edits or deletes a UID currently modified or deleted in uncommitted Session A
- **THEN** the emulator SHALL reject the read-only write with HTTP `400` (`err_validation_failed`)
- **AND** it SHALL reject Session B's conflicting edit with HTTP `400` (`generic_err_object_locked`)

### Requirement: Session Lifecycle, Adoption, Discard, and Change History Emulation

**ID**: REQ-ITEST-010\
**Intent**: Emulate Check Point session commit, discard, takeover, rotation, and `show-changes` history for end-to-end testing.\
**Non-goals**: Per-session staging overlay isolation (`REQ-ITEST-009`).

The emulator SHALL support `login`, `logout` / `logout_sid`, `set-session`, `take-over-session`, `switch-session`, `publish`, `discard`, `show-session`, `show-sessions`, `show-last-published-session`, and `show-changes` with atomic publish commits, post-publish work-session rotation, rollback on discard or logout without publish, and structured change deltas.

#### Scenario: SCN-ITEST-010-1 — Publish commits overlay atomically, rotates active work session, and records change history

- **WHEN** a write session calls `publish` (`{}` or `{"uid": <session_uid>}`)
- **THEN** the emulator SHALL apply the overlay atomically, update `show-last-published-session`, prepend the revision (`published-changes`, `number-of-published-changes`) to `show-sessions`, and record `show-changes` deltas
- **AND** it SHALL return a completed `tasks` response (`wait_for_task=True`) or pollable `task-id` (`wait_for_task=False`) and rotate `sid` to a fresh `"open"` session (`changes=0`, `locks=0`, `number-of-published-changes=0`, no `publish-time`)

#### Scenario: SCN-ITEST-010-2 — Discard, logout without publish, set-session, take-over-session, and switch-session manage uncommitted state

- **WHEN** a client executes `set-session`, `take-over-session` (`uid`, optional `disconnect-active-session`), `switch-session` (`uid`), `discard` (`{}` or `{"uid": <target_session_uid>}`), or `logout`/`logout_sid` before `publish`
- **THEN** `set-session` SHALL persist `name` and `description` in `show-session`, and session adoption SHALL transfer the overlay (invalidating disconnected active SIDs with HTTP `401` `generic_err_invalid_session_id`)
- **AND** `discard` (or clean `logout`) SHALL roll back uncommitted changes and release locks immediately, whereas `logout` on a dirty uncommitted session SHALL transition the session to `"disconnected"` while preserving object locks for Check Point parity

#### Scenario: SCN-ITEST-010-3 — Querying show-changes returns structured deltas for staged and published sessions

- **WHEN** `show-changes` queries a published session (`to-session`, optional `from-session`, `from-date`, `to-date`) or an uncommitted staged session
- **THEN** the emulator SHALL return `changes[]` items carrying `added-objects`, `modified-objects`, `deleted-objects`, `added-rules`, `modified-rules`, and `deleted-rules` directly (without an `.operations` wrapper)
- **AND** each bucket entry SHALL carry `old-object`, `new-object`, `field-changes`, `layer`, `package`, `rule-number`, and `old-rule-number` metadata
- **AND** it SHALL return a completed task (`wait_for_task=True`) or pollable `task-id` (`wait_for_task=False`)

### Requirement: Stateful Object, Service, and Group CRUD Operations

**ID**: REQ-ITEST-011\
**Intent**: Emulate Check Point CRUD semantics, validation errors, and unused-object cleanup across objects, services, and groups.\
**Non-goals**: Deletion blocking when references remain (`REQ-ITEST-012`) or rulebase CRUD (`REQ-ITEST-013`).

The emulator SHALL support `add-*`, `set-*`, `delete-*`, and singular `show-*` commands for `host`, `network`, `address-range`, `dns-domain`, `application-site`, `group`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, `service-other`, and `service-group`, plus `show-unused-objects` and `delete-unused-objects`.

#### Scenario: SCN-ITEST-011-1 — CRUD lifecycle for network objects, services, and groups

- **WHEN** a write session creates, renames (`new-name`), updates (`set-*`, `members` full or `add`/`remove`, `groups`, `set-if-exists`), and deletes supported objects, services, or groups
- **THEN** the emulator SHALL enforce name uniqueness (`ignore-warnings` for value warnings), keep bidirectional group memberships consistent, and return `generic_err_object_not_found` for unknown UIDs or names

#### Scenario: SCN-ITEST-011-2 — Unused object discovery and cleanup via show-unused-objects and delete-unused-objects

- **WHEN** `show-unused-objects` or `delete-unused-objects` runs (with optional object or group filters)
- **THEN** `show-unused-objects` SHALL return domain objects with zero references in groups, Access/NAT rules, or gateway interfaces
- **AND** `delete-unused-objects` SHALL delete only unreferenced local objects into the active staging overlay while leaving referenced and `Global` objects intact

### Requirement: Referential Integrity Enforcement on Object and Service Deletion

**ID**: REQ-ITEST-012\
**Intent**: Reproduce Check Point server-side deletion rejections accurately for decommission and rollback testing.\
**Non-goals**: Non-referenced object CRUD (`REQ-ITEST-011`).

The emulator MUST reject `delete-*` on any object, service, or group that is still referenced within the effective domain by any group, Access rule (enabled or disabled), NAT rule, or gateway interface topology.

#### Scenario: SCN-ITEST-012-1 — Deleting a referenced object, service, or group fails with Check Point validation error

- **WHEN** a write session calls `delete-host`, `delete-network`, `delete-address-range`, `delete-dns-domain`, `delete-application-site`, `delete-group`, or `delete-service-*`
- **AND** the target entity is still referenced by a group, Access rule, NAT rule, or gateway topology
- **THEN** the emulator SHALL reject the deletion with HTTP `400` and `generic_err_object_cannot_be_deleted` (with `blocking-errors` identifying referencers, compatible with `err_validation_failed`)
- **AND** the target entity SHALL remain intact

#### Scenario: SCN-ITEST-012-2 — Deleting an object succeeds after removing all group and rule references

- **WHEN** a workflow removes the target object from referencing groups (`set-group` with `members.remove`), removes it from multi-member rule cells or disables/deletes sole-member rules, and then calls `delete-*`
- **THEN** `delete-*` SHALL succeed once zero staged references remain in the session overlay

### Requirement: Access, HTTPS, Threat, and NAT Rulebase CRUD and Consistency

**ID**: REQ-ITEST-013\
**Intent**: Keep rule numbers, section bounds, `objects-dictionary`, `where-used`, and `show-objects` consistent across staged rulebase edits.\
**Non-goals**: MDSM `Global` domain write protection (`REQ-ITEST-014`).

The emulator SHALL support Access, HTTPS, Threat-prevention, and NAT rulebase, rule, and section CRUD, read-only `show-{access,https,threat}-layer(s)` with `inline-layer` references, and `verify-policy`/`install-policy` task simulation, automatically recomputing sequential rule numbers, section ranges, live `objects-dictionary`, `show-objects`, `show-object`, and `where-used`.

#### Scenario: SCN-ITEST-013-1 — Access rule, section, and read-only inline-layer reads maintain rule-numbers, section bounds, and objects-dictionary

- **WHEN** a write session executes Access rule/section CRUD or `show-{access,https,threat}-layer(s)` (including `inline-layer` references), toggles `enabled`, or patches rule cells via list replacement or `{"add": ..., "remove": ...}`
- **AND** rules are positioned via `position` / `new-position` (`"top"`, `"bottom"`, 1-based `rule-number`, `{"top": section}`, `{"bottom": section}`, `{"above": ref}`, `{"below": ref}`)
- **THEN** the emulator SHALL strip `"Any"` (`97aeb369-9aea-11d5-bd16-0090272ccb30`) on member addition, revert emptied cells to `"Any"`, and recompute sequential 1-based `rule-number`, section `from`/`to`, and layer `total`
- **AND** `show-access-rule`, `show-access-rulebase`, and `show-{access,https,threat}-layer(s)` SHALL reflect live `objects-dictionary` entries (or inline dicts for `use-object-dictionary=False`) and layer metadata, resolving built-in sentinels consistently with `arodonata.core.models.sentinels` (`6c488338-8eec-4103-ad21-cd461ac2c476` as `Policy Targets` / `Global` and `6c488338-8eec-4103-ad21-cd461ac2c473` as `Drop`)

#### Scenario: SCN-ITEST-013-2 — HTTPS, Threat-prevention, and NAT rulebase CRUD and policy verification/install tasks

- **WHEN** a write session runs `show-https-rulebase`, `show-threat-rulebase`, `https-rule`/`threat-rule` CRUD, or `verify-policy`/`install-policy`
- **AND** NAT rules/sections run with `"Original"`, `"Any"`, sentinel UIDs (`85c0f50f-6d8a-4528-88ab-5fb11d8fe16c` / `97aeb369-9aea-11d5-bd16-0090272ccb30`), names, or UIDs
- **THEN** the emulator SHALL store normalized sentinel/object UIDs, recompute rule numbers, section `from`/`to` bounds, and `objects-dictionary`
- **AND** it SHALL return updated `show-nat-rule` / `show-*-rulebase` data and Check Point task responses for `verify-policy` and `install-policy`

#### Scenario: SCN-ITEST-013-3 — Post-mutation reads stay consistent across where-used, show-objects, show-object, and inline rulebases

- **WHEN** any group membership or Access/NAT rule cell is mutated in a session overlay or published into domain state
- **THEN** subsequent `where-used` (direct and indirect), `show-objects`, `show-object`, singular `show-*`, and `show-*-rulebase` (`use-object-dictionary=True | False`) calls SHALL immediately reflect the updated references

### Requirement: MDSM Global Domain Visibility, Write Protection, and Policy Assignment

**ID**: REQ-ITEST-014\
**Intent**: Emulate MDSM `Global` object read visibility from local domains, local write refusal, and global policy assignments.\
**Non-goals**: Standalone single-domain object CRUD (`REQ-ITEST-011`).

In MDSM mode, `Global` domain entities SHALL be readable from local domain sessions and visible in rule references, whereas attempts to modify or delete `Global` objects or rules from a local domain session MUST fail with a realistic Check Point read-only / domain-ownership error, and `assign-global-assignment` / `assign-global-policy` SHALL be supported.

#### Scenario: SCN-ITEST-014-1 — Local domain queries resolve Global objects while bulk domain syncs remain domain-scoped

- **WHEN** a local domain (`Branch`, `Perimeter`) queries `show-object`, `show-objects`, singular `show-*`, `where-used`, or `show-*-rulebase` referencing `Global` entities
- **THEN** lookups and `objects-dictionary` SHALL resolve `Global` entities tagged with `"domain": {"uid": "uid-dom-global", "name": "Global", "domain-type": "global domain"}`
- **AND** bulk sync endpoints (`show-hosts`, `show-networks`, `show-groups`, `show-services-*`) SHALL remain scoped strictly to the queried local domain

#### Scenario: SCN-ITEST-014-2 — Local domain sessions cannot modify or delete Global objects or Global rules

- **WHEN** a write session opened on a local domain invokes `set-*` or `delete-*` on a `Global` object, service, group, or Global rule/layer
- **THEN** the emulator SHALL reject the mutation with HTTP `400` (`generic_err_object_read_only` / `err_validation_failed`) without modifying `Global` state
- **AND** a write session opened directly on `"Global"` MAY mutate unreferenced `Global` objects while still enforcing cross-domain referential integrity on deletion

#### Scenario: SCN-ITEST-014-3 — Global policy assignment emulates Check Point task execution and assignment metadata

- **WHEN** a client executes `assign-global-assignment` (or `assign-global-policy`) and `show-global-assignment` / `show-global-assignments`
- **THEN** the emulator SHALL update global assignment metadata for the specified `global-domains` and `dependent-domains`
- **AND** it SHALL return `{"tasks": [...]}` (`wait_for_task=True`) or pollable `task-id` metadata (`wait_for_task=False`)

### Requirement: Fast In-Memory State Snapshot, Restore, and Reset

**ID**: REQ-ITEST-015\
**Intent**: Reset emulator state between test cases in milliseconds without touching disk fixtures.\
**Non-goals**: Live lab revision revert (`REQ-ITEST-005`).

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL provide fast in-memory state snapshot, restore, and reset primitives so test suites roll back all domain mutations, active sessions, tasks, and attached CLI overrides between scenarios without re-reading or regenerating disk fixtures.

#### Scenario: SCN-ITEST-015-1 — Snapshot, restore, and reset roll back emulator and CLI state in milliseconds

- **WHEN** a test captures `snap = api_mock.snapshot_state()` (or `/__testing__/snapshot`), mutates domain state or `FileReplayCliMock` overrides, and calls `restore_state(snap)` or `reset()` (or `/__testing__/restore` / `/__testing__/reset`)
- **THEN** all published domain data, MDSM assignments, session bindings, work sessions, `show-changes` history, dynamic tasks, and CLI overrides SHALL revert cleanly in memory with zero disk I/O

### Requirement: SID-Redacted Call Auditing and OpenTelemetry Span Hygiene

**ID**: REQ-ITEST-016\
**Intent**: Give tests structured SID-redacted call logs, scan/global-safety assertions, and end-to-end OTel hygiene verification.\
**Non-goals**: Core telemetry attribute decorator implementation (`REQ-CLIENT-015`).

The emulator SHALL record `sid`-redacted call audit entries (`call_log`), expose test assertion helpers, and propagate provider-agnostic OpenTelemetry spans (`@traced`) without owning a global `TracerProvider` or leaking credentials or raw session IDs.

#### Scenario: SCN-ITEST-016-1 — Enriched call_log and assertion helpers verify domain safety and query efficiency

- **WHEN** tests run workflows against `FileReplayApiMock` or `CheckPointReplayHttpServer` and inspect `call_log` or `get_calls(...)`
- **AND** tests invoke `assert_no_global_mutations()`, `assert_no_full_object_scans()`, `assert_command_called(...)`, or `assert_command_not_called(...)`
- **THEN** every `call_log` entry SHALL record `mgmt_name`, `domain`, `command`, `is_mutating`, `sid_ref` (`"sid#..."`), `session_uid`, `read_only_session`, sanitized `payload`, `payload_summary`, `status_code`, `success`, and `error_code`
- **AND** `call_log` entries SHALL contain zero raw `sid`, `api-key`, or `password` values
- **AND** assertion helpers SHALL raise descriptive failures on any unexpected `Global` mutation or any full-table `show-hosts`, `show-networks`, `show-address-ranges`, or `show-groups` call regardless of pagination flags

#### Scenario: SCN-ITEST-016-2 — OpenTelemetry spans propagate over FileReplayApiMock and CheckPointReplayHttpServer without SID leakage

- **GIVEN** an external host test attaching `InMemorySpanExporter` to its own `TracerProvider`
- **WHEN** `ArodonataClient` runs E2E write, publish, and diff workflows over both `FileReplayApiMock` and `CheckPointReplayHttpServer`
- **THEN** `@traced` spans SHALL record expected span names, `arodonata.*` attributes, and statuses without configuring any global `TracerProvider`
- **AND** zero occurrences of raw `sid`, `X-chkp-sid`, `api-key`, or `password` strings SHALL appear across all span names, attributes, events, and status descriptions

### Requirement: Progressive Runnable SDK Examples Catalog

**ID**: REQ-ITEST-017\
**Intent**: Document every major SDK capability with executable, lab-safe examples including authenticated ASGI MCP embedding.\
**Non-goals**: Core library runtime features covered in feature specs.

The repository SHALL provide a runnable `examples/` catalog demonstrating Arodonata v2 capabilities from basic cached queries to advanced multi-tenant contexts, CPCRUD, change reports, OpenTelemetry tracing, and ASGI MCP embedding, ensuring that embedded MCP examples enforce host or bearer authentication when write tools (`cpcrud=True` or `allow_write_api=True`) are enabled.

#### Scenario: SCN-ITEST-017-1 — Examples cover core and advanced v2 workflows with crash-safe lab guard

- **WHEN** a developer inspects or executes scripts in `examples/`
- **THEN** scripts `01`–`07` SHALL cover basic queries (`01`), search/query (`02`), gateway/VSX relationships (`03`), streaming sync (`04`), rulebases/numbering (`05`), session lifecycle (`06`), and contexts/`SessionOverlay` (`07`)
- **AND** scripts `08`–`14` SHALL cover CPCRUD apply (`08`) and inverse (`09`), change reports (`10`), OTel tracing (`11`), authenticated FastAPI MCP embedding (`12`), gateway topology/candidate matching (`13`), and IPv6 and dual-stack automation (`14`)
- **AND** all mutating examples SHALL wrap execution in `guarded_session` so target lab domains restore automatically on exit

### Requirement: Emulator Repository-Script CRUD and Permission Toggles

**ID**: REQ-ITEST-018\
**Intent**: Emulate Check Point repository-script lifecycle CRUD and session/permission enforcement offline cleanly alongside gateway route-collection scenarios.\
**Non-goals**: Gateway CPRID route-collection execution covered in `REQ-TOPO-018`.

`FileReplayApiMock` and `CheckPointReplayHttpServer` SHALL implement per-domain `add-repository-script`, `show-repository-script`, `show-repository-scripts`, `set-repository-script`, and `delete-repository-script` inside uncommitted staging overlays until `publish`, honoring `allow_one_time_script`, `allow_repository_script`, and `manage_repository_scripts` permission flags.

#### Scenario: SCN-ITEST-018-1 — Emulator enforces repository-script CRUD isolation and permission toggles

- **WHEN** callers run `add/set/delete/show-repository-script(s)` or configure `allow_one_time_script`, `allow_repository_script`, or `manage_repository_scripts` on `FileReplayApiMock`
- **THEN** uncommitted script edits SHALL remain isolated to the writing session until `publish`
- **AND** disabling `manage_repository_scripts` or `allow_repository_script` SHALL reject restricted operations with Check Point permission errors

### Requirement: Replay Emulator Mutation Atomicity, Read-Only Session Guards, and Zero-Disk Reset

**ID**: REQ-ITEST-019\
**Intent**: Ensure the replay mock enforces Check Point `track` wire formats, rolls back failed entity/section mutations, blocks read-only `switch-session` aliasing, and resets strictly in memory.\
**Non-goals**: Base replay CRUD (`REQ-ITEST-011`, `REQ-ITEST-013`) or initial dataset generation (`REQ-ITEST-006`).

`FileReplayApiMock` SHALL enforce per-rulebase `track` wire types (`access` object vs `https`/`threat` string), roll back in-memory overlay mutations on failed entity/section `add`/`set` calls, reject `switch-session`/`set-session`/`discard`/writes on `read_only` bindings while rotating aliased SIDs, and capture clean domain baselines in memory before first mutation so `restore_state()` and `reset()` perform zero disk I/O.

#### Scenario: SCN-ITEST-019-1 — Replay emulator validates track wire types, rolls back failed mutations, and blocks read-only switch-session

- **GIVEN** a `FileReplayApiMock` instance with clean disk fixtures and active read-only and read-write sessions
- **WHEN** a caller sends invalid `track` wire types, triggers a validation error in entity/section `add`/`set`, invokes `switch-session` on a read-only session, or calls `restore_state()`/`reset()` after domain mutations
- **THEN** invalid `track` wire types and read-only `switch-session` calls SHALL be rejected with `err_validation_failed` (rotating any aliased SIDs on valid switches)
- **AND** failed entity/section mutations SHALL leave overlay state unchanged, and `restore_state()`/`reset()` SHALL execute zero disk fixture reads

### Requirement: Single-Pass Reference Collection for Unused Emulator Objects

**ID**: REQ-ITEST-020\
**Intent**: Eliminate quadratic per-object full rulebase and gateway scans in `find_unused_objects` and `delete_unused_objects` while preserving exact cascading fixed-point deletion semantics.\
**Non-goals**: Single-entity `collect_blocking_references` error detail formatting for direct `delete-*` calls (`REQ-ITEST-011`).

`FileReplayApiMock` unused-object inspection and cleanup (`find_unused_objects` and `delete_unused_objects`) SHALL compute referenced UIDs in a single pass per iteration via `collect_referenced_uids()` using O(1) membership lookups instead of scanning all rulebases and gateways for each candidate object.

#### Scenario: SCN-ITEST-020-1 — Unused object lookup and cascading deletion use single-pass reference sets cleanly

- **GIVEN** a mock domain containing referenced objects, nested group chains (`GroupA -> GroupB -> HostX`), rule/gateway references, and unreferenced objects
- **WHEN** `show-unused-objects` (`find_unused_objects`) and `delete-unused-objects` (`delete_unused_objects`) execute
- **THEN** `find_unused_objects()` SHALL scan rulebases and groups once via `collect_referenced_uids()` and return every truly unreferenced local object
- **AND** `delete_unused_objects()` SHALL preserve multi-pass cascading cleanup (removing parent groups first, then newly unreferenced child objects) using one single-pass reference scan per fixed-point iteration

### Requirement: Atomic Emulator Rollback, Aliased SID Rotation, Read-Only Disconnect Guard, and Zero-Disk Mutation Baselines

**ID**: REQ-ITEST-021\
**Intent**: Ensure failed section/group CRUD calls leave overlays clean, `switch-session` isolates aliased SIDs and read-only sessions cannot disconnect peers, and direct-mutation helpers keep `reset()`/`restore_state()` free of disk reads.\
**Non-goals**: Base replay fixture loading (`REQ-ITEST-008`) or rule CRUD semantics (`REQ-ITEST-012`).

`FileReplayApiMock` SHALL roll back failed section `set` and group `add`/`set` mutations atomically (including sibling reverse `groups` links), rotate aliased SIDs on valid `switch-session`, reject read-only `disconnect` calls targeting other sessions, and capture clean baselines before direct domain mutations.

#### Scenario: SCN-ITEST-021-1 — Atomic rollback on failed section set and cross-field group add/set mutations

- **GIVEN** a `FileReplayApiMock` write session executing `set-*-section` with an invalid `new-position` or `add-group`/`set-group` with valid `members` and invalid `groups`
- **WHEN** the command fails validation
- **THEN** original section order/name and all sibling entity `groups` lists in the overlay SHALL remain completely unchanged

#### Scenario: SCN-ITEST-021-2 — Switch-session SID rotation, read-only disconnect rejection, and zero-disk direct-mutation baseline capture

- **GIVEN** two active SIDs aliased onto the same work session, a read-only session invoking `disconnect` on another session UID, or direct `assign-global-assignment` / `update_gateway_interfaces` / `bump_published_session` mutations
- **WHEN** `switch-session`, read-only `disconnect`, or `reset()` / `restore_state()` runs
- **THEN** `switch-session` SHALL rotate other active SIDs onto fresh work sessions, read-only `disconnect` on foreign sessions SHALL fail with HTTP 400, and `reset()` / `restore_state()` SHALL perform zero disk fixture reads

### Requirement: Replay Emulator RBAC Parity, Group Locks, Protocol Guards, and Reference Consistency

**ID**: REQ-ITEST-022\
**Intent**: Align `FileReplayApiMock` and `CheckPointReplayHttpServer` strictly with Check Point session, RBAC, group, and command-validation semantics.\
**Non-goals**: Simulating Check Point SmartConsole GUI interactions or hardware blade licensing.

`FileReplayApiMock` MUST validate `manage_repository_scripts` (`"write"`, `"read"`, `"none"`), restore constructor RBAC flags on `reset()`, enforce group non-self-containment and cross-session parent locks, use `DROP_UID` for default access-rule tracking, and share rulebase reference-column constants. `CheckPointReplayHttpServer` MUST return JSON HTTP 400 on malformed command names, and policy verification/installation MUST enforce session and domain guards.

#### Scenario: SCN-ITEST-022-1 — Constructor RBAC preservation, group lock/cycle checks, DROP_UID track, and shared ref columns

- **GIVEN** `FileReplayApiMock` configured with custom RBAC flags or `reset()`, group `add`/`set` self-containment or cross-session parent edits, a Drop access rule, or `where-used` on an Access `content` column
- **WHEN** `reset()`, group CRUD, access-rule creation, or `where-used` runs
- **THEN** `manage_repository_scripts` SHALL validate `"write"`/`"read"`/`"none"` and `reset()` SHALL restore constructor flags
- **AND** self-referential groups SHALL fail, cross-session parent locks SHALL block concurrent updates, Drop rules SHALL default to `None` track via `DROP_UID`, and `where-used` SHALL use shared projection reference columns

#### Scenario: SCN-ITEST-022-2 — JSON 400 on malformed commands and session/domain guards on verify/install-policy

- **GIVEN** a malformed command sent to `CheckPointReplayHttpServer` or a `verify-policy`/`install-policy` call on a locked, dirty, cross-domain, or read-only `FileReplayApiMock` session
- **WHEN** the HTTP server dispatches the command or `handle_verify_or_install_policy()` evaluates the session
- **THEN** malformed command names SHALL return Check Point JSON HTTP 400 instead of unhandled HTTP 500
- **AND** `verify-policy` and `install-policy` SHALL enforce open-session, same-domain, zero-uncommitted-changes, and write-session guards consistently

### Requirement: Clean-Install Testing Imports, Change-Delta Inline-Layer Parity, and Example Guard Fix

**ID**: REQ-ITEST-023\
**Intent**: Keep arodonata.testing usable without undeclared platformdirs, align emulator show-changes inline-layer resolution, and fix example teardown error handling.\
**Non-goals**: Adding platformdirs as a mandatory runtime dependency unless fallback is insufficient (`REQ-ITEST-006`).

Importing `arodonata.testing` and running `mock_server` MUST succeed in clean wheel installs without `platformdirs` installed by falling back to standard library XDG/home cache paths. Emulator `show-changes` delta computation MUST share `_emulator_projection` constants and resolve `inline-layer` references cleanly, and `examples/_session_guard.py` MUST read `ApiCallResult.error_code` on revert failures.

#### Scenario: SCN-ITEST-023-1 — arodonata.testing imports cleanly without platformdirs installed

- **GIVEN** a non-editable environment where `platformdirs` is unavailable
- **WHEN** a test imports `arodonata.testing` (`FileReplayApiMock`) or resolves the dataset cache directory
- **THEN** import and default cache directory resolution SHALL succeed using standard-library cache paths without `ModuleNotFoundError`

#### Scenario: SCN-ITEST-023-2 — Emulator show-changes resolves inline-layer and session guard handles revert failure

- **GIVEN** an access or HTTPS rule `inline-layer` update queried via `show-changes` in `FileReplayApiMock`, or a failed `revert-to-revision` `ApiCallResult` in `examples/_session_guard.py`
- **WHEN** `compute_session_delta()` or `_restore_to_baseline()` executes
- **THEN** `show-changes` deltas SHALL emit resolved `{uid, name, type}` summaries for `inline-layer`
- **AND** `_restore_to_baseline()` SHALL inspect `result.error_code` without raising `AttributeError`

### Requirement: Fork-Baseline Staged Change Diffing Under Concurrent Publishes

**ID**: REQ-ITEST-024\
**Intent**: Ensure the stateful replay emulator's `show-changes` delta for uncommitted staged sessions reflects only that session's own mutations relative to its fork baseline rather than concurrent published changes.\
**Non-goals**: Altering `handle_publish` rebase semantics (`REQ-ITEST-010`).

When computing `show-changes(to-session=<uid>)` for an uncommitted staged write session in `FileReplayApiMock`, the emulator MUST diff the session's overlay against its captured fork `base_snapshot` (when present) rather than live published `_domain_data`.

#### Scenario: SCN-ITEST-024-1 — Concurrent publish does not fabricate bogus deletions in another staged session's show-changes

- **GIVEN** Session A stages a new host in domain `"Branch"` (capturing `base_snapshot`) and Session B concurrently adds and publishes a different host in `"Branch"`
- **WHEN** `show-changes(to-session=<session_a_uid>)` is invoked against `FileReplayApiMock`
- **THEN** the returned delta SHALL report only Session A's added host and SHALL NOT report Session B's concurrently published host as deleted

### Requirement: Mandatory CI Quality Gates and Scope-Checked Lab Guard Recovery

**ID**: REQ-ITEST-025\
**Intent**: Ensure pull requests and pushes to `master_v2` execute all mandatory code, coverage, and doc-sync quality gates and that crash-recovery lab guards never revert an unintended management server or domain scope.\
**Non-goals**: Local integration lock serialization (`REQ-ITEST-004`) or baseline revision error-code parsing (`REQ-ITEST-023`).

Continuous integration on `master_v2` pushes and pull requests SHALL run ruff lint/format checks, strict mypy, unit tests, coverage gates (90% combined and 85% pure-branch floors), and NotebookLM/plugin reference determinism checks alongside OpenSpec validation. `guarded_session()` SHALL persist its `(mgmt_name, domains)` scope inside the crash-recovery state file and reject mismatched or untagged recovery records rather than reverting a foreign scope.

#### Scenario: SCN-ITEST-025-1 — CI workflow executes lint, typecheck, unit, coverage, and doc-sync determinism gates

- **GIVEN** the repository GitHub Actions workflow targeting `master_v2` pushes and pull requests
- **WHEN** the workflow definition is validated
- **THEN** it SHALL run `ruff check`, `ruff format --check`, `mypy src`, `./pytest.sh`, `./pytest.sh cov`, and a `build_notebooklm_docs.py` determinism diff check in addition to markdownlint and OpenSpec validation
- **AND** `pytest.sh` bucket dispatch SHALL delegate `int-1..int-7` through a single `run_bucket()` helper with local variable scoping

#### Scenario: SCN-ITEST-025-2 — Lab guard recovery fails closed on mismatched management server or domain scope

- **GIVEN** an existing `guarded_session()` baseline recovery file recorded for `(mgmt_a, ["DomainA"])` or missing scope metadata
- **WHEN** `guarded_session()` or its CLI entry point starts for `(mgmt_b, ["DomainB"])` or `(mgmt_a, ["DomainC"])`
- **THEN** recovery SHALL refuse with an error naming the recorded scope instead of reverting foreign domains against the wrong management server
- **AND** when the recorded scope matches the requested `(mgmt_name, domains)`, recovery SHALL restore the baseline and keep protecting the requested domains through exit

### Requirement: Replay Application-Site Group Parity and Documentation-to-Code Synchronization

**ID**: REQ-ITEST-026\
**Intent**: Ensure the replay emulator mirrors Check Point application-site group/category semantics and prevent governance/capability doc drift.\
**Non-goals**: Rewriting historical archived proposals or introducing new MkDocs theme plugins.

`FileReplayApiMock` SHALL enforce name conflicts, `where-used`, deletion referential integrity, unused-object detection, and parent `groups` membership for `application-site-group` and `application-site-category`, and repository documentation SHALL remain synchronized with the shipped database table count, MCP tool count, and security middleware names.

#### Scenario: SCN-ITEST-026-1 — Replay emulator enforces name conflicts, where-used, deletion references, unused cleanup, and parent group membership for application-site groups and categories

- **GIVEN** a `FileReplayApiMock` containing an `application-site`, `application-site-category`, and `application-site-group`
- **WHEN** `add-application-site-group(set-if-exists=True)`, `add-application-site(groups=[...])`, `where-used`, `delete-application-site`, or `delete-unused-objects` is invoked
- **THEN** duplicate names and `set-if-exists` conflicts SHALL be detected across `application-site-group` and `application-site-category`
- **AND** `where-used`, deletion blocking, unused filtering, and parent `groups` resolution SHALL recognize `application-site-group` memberships

#### Scenario: SCN-ITEST-026-2 — Documentation table counts, MCP tool counts, and security docstrings stay synchronized with shipped code

- **GIVEN** the repository's 18 `arodonata_*` tables, 20 MCP tools (`15` core + `5` CPCRUD), and `MCPBearerAuthMiddleware` implementation
- **WHEN** documentation, governance files, and doc-parity tests are evaluated
- **THEN** `docs/CAPABILITIES.md`, `docs/architecture/database-schema.md`, `README.md`, `AGENTS.md`, and generated `docs-notebooklm/*` bundles SHALL match the shipped table count, tool count, CI gates, and middleware symbols with zero drift

### Requirement: Hardened Embedded MCP Example, Atomic Lab Guard Locking, Replay Parity, and CI Supply-Chain Controls

**ID**: REQ-ITEST-027\
**Intent**: Eliminate hardcoded credentials and header-spoofed principals in `examples/12_mcp_embedded.py`, prevent concurrent clobbering of `examples/_session_guard.py`, enforce domain isolation and test-control token strictness in testing doubles, and harden CI workflows.\
**Non-goals**: Changing live lab integration test topology (`REQ-ITEST-011`..`REQ-ITEST-016`).

`examples/12_mcp_embedded.py` SHALL require an explicit `ACME_HOST_API_KEY` with constant-time verification and credential-bound principals (`cpcrud=False` default), `examples/_session_guard.py` SHALL use atomic `0600`/`0700` symlink-safe writes and run locking, replay `show-session`/`show-changes` SHALL enforce domain binding, and GitHub workflows SHALL use least-privilege job permissions, SHA-pinned actions, and `uv sync --locked`.

#### Scenario: SCN-ITEST-027-1 — Embedded MCP example fails fast without ACME_HOST_API_KEY and lab guard writes atomically under lock

- **GIVEN** `examples/12_mcp_embedded.py` invoked without `ACME_HOST_API_KEY` (or with valid credential mapping) and `examples/_session_guard.py` writing state under concurrent runs
- **WHEN** the example authenticates or `_write_state_file()` / `guarded_session()` executes
- **THEN** `examples/12_mcp_embedded.py` SHALL fail fast without a hardcoded default token, compare bearer tokens with `hmac.compare_digest`, derive principal from the credential rather than `X-Client-ID`, and default `cpcrud=False`
- **AND** `examples/_session_guard.py` SHALL write state atomically (`0700` dir, `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` temp file + `os.replace`), guard concurrent runs with an advisory lock/PID check, and handle `JSONDecodeError` fail-closed

#### Scenario: SCN-ITEST-027-2 — Replay emulator show-session/show-changes enforce domain binding and mock_server honors --test-control-token

- **GIVEN** a SID bound to domain `"Branch"` calling `show-session` or `show-changes` for a staged session in `"Corp"`, OR `mock_server` started with `--enable-test-control --test-control-token <tok>`
- **WHEN** the replay endpoint or `/__testing__/*` authorization executes
- **THEN** `resolve_session_by_uid()` and `handle_show_changes()` SHALL reject cross-domain bindings with `generic_err_object_not_found`
- **AND** `_authorize_testing_request()` SHALL require `X-Arodonata-Test-Token` without falling back to `X-chkp-sid` whenever `--test-control-token` is configured (and warn on non-loopback `--enable-test-control` binds)

#### Scenario: SCN-ITEST-027-3 — GitHub Actions workflows enforce least-privilege job permissions, SHA pinning, and locked uv sync

- **GIVEN** `.github/workflows/docs.yml` and `.github/workflows/specs.yml`
- **WHEN** CI workflow permissions, action references, and dependency installation commands are inspected
- **THEN** `docs.yml` SHALL restrict workflow-level permissions to `contents: read` and grant `pages: write` / `id-token: write` only on `deploy`
- **AND** both workflows SHALL pin `uses:` references to full 40-char commit SHAs and pass `--locked` to `uv sync`

### Requirement: Live-Lab API and CLI Replay Fidelity and Example Domain Normalization

**ID**: REQ-ITEST-028\
**Intent**: Keep offline replay fixtures and SDK examples faithful to real R81.20–R82.20 Check Point platforms and environment variable conventions.\
**Non-goals**: Requiring live Check Point lab connectivity for unit test suites (`REQ-ITEST-006`).

The `arodonata.testing` dataset and `FileReplayApiMock` SHALL emulate live R81.20–R82.20 shapes (ElasticXL `simple-gateway`, unlinked VSNext VGWs, `vs_slot_obj`, Virtual Switch, `*_dls`, `CPVersion` dicts, member-only Sync, `show-global-domain` selector validation, and `proto 7`/R81.20/R82+/IPv6/`VSID 500`/kernel-noise CLI fixtures), and `examples/03_gateway_relationships.py` SHALL normalize `EXAMPLE_DOMAIN=""` to `None`.

#### Scenario: SCN-ITEST-028-1 — Live-Lab Platform API Shapes in Replay Dataset

- **GIVEN** the deterministic dataset generated by `arodonata.testing`
- **WHEN** dataset fixtures are loaded or served via `FileReplayApiMock`
- **THEN** the dataset SHALL include ElasticXL (`hardware="ElasticXL"`), unlinked VSNext VGWs, cross-domain `vs_slot_obj` records, a `Virtual Switch`, Domain Log Server (`*_dls`), `show-mdss` `CPVersion` dicts, and ClusterXL member-only Sync interfaces

#### Scenario: SCN-ITEST-028-2 — Realistic CLI Outputs and `show-global-domain` Selector Validation

- **GIVEN** `FileReplayApiMock` handling Management API and gateway CLI replay requests
- **WHEN** `show-global-domain` is invoked with `{}` OR CLI route collection queries R81.20, R82+, VSX, ElasticXL, and VSNext targets
- **THEN** `FileReplayApiMock` SHALL reject empty `show-global-domain` payloads matching Check Point MDS behavior
- **AND** CLI fixtures SHALL emit realistic `proto 7`, R81.20 `via 0.0.0.0`, R82+ `cost None`, IPv6 routes, wrapped IPv6 BGP peers, `VSID 500`, and VSX kernel-only internal subnet lines

#### Scenario: SCN-ITEST-028-3 — Empty `EXAMPLE_DOMAIN` Normalization in Example 03

- **GIVEN** `EXAMPLE_DOMAIN=""` set in the environment or `.env.lib`
- **WHEN** `examples/03_gateway_relationships.py` resolves `target_domain`
- **THEN** an empty string SHALL normalize to `None` so `get_gateways(domain=None)` queries all cached domains instead of filtering by `domain=""`

### Requirement: Read-Only Lab Mode and Command Allowlist Guard

**ID**: REQ-ITEST-029\
**Intent**: Enforce zero-mutation safety on shared or evolving live Check Point labs while preserving read-only single-domain compatibility.\
**Non-goals**: Offline emulator read-only session checks (`REQ-ITEST-019`).

When `ARODONATA_LAB_READ_ONLY=true` is configured, the integration harness SHALL skip all `cp_mutates` tests, bypass baseline snapshots, wrap Check Point transport calls with an explicit command allowlist permitting only `show-*`, `login`, `logout`, `keepalive`, `where-used`, and gated `run-script`, and tolerate unset `TEST_DOMAIN_B`, unset `USER_*` credentials, and IPv6-only hosts.

#### Scenario: SCN-ITEST-029-1 — Read-only lab mode skips cp_mutates tests and blocks mutating API commands

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true`
- **WHEN** pytest collects integration tests or an integration fixture issues a Check Point API call
- **THEN** every test marked `cp_mutates` SHALL be skipped during collection or setup
- **AND** any transport call outside the read-only allowlist (including `add-*`, `set-*`, `delete-*`, `publish`, `discard`, `revert-to-revision`, `install-policy`, `verify-policy`, `assign-global-*`, `take-over-session`, and `switch-session`) SHALL fail immediately before network send

#### Scenario: SCN-ITEST-029-2 — Read-only transport guard gates run-script on ARODONATA_LAB_ALLOW_RO_CPRID while blocking repository-script writes

- **GIVEN** `ARODONATA_LAB_READ_ONLY=true`
- **WHEN** `run-script` or repository-script CRUD commands (`add-repository-script`, `set-repository-script`, `delete-repository-script`) are invoked
- **THEN** repository-script write commands SHALL always be rejected before network send
- **AND** `run-script` SHALL be rejected unless `ARODONATA_LAB_ALLOW_RO_CPRID=true` is explicitly enabled

#### Scenario: SCN-ITEST-029-3 — Read-only fixtures tolerate unset TEST_DOMAIN_B, unset USER credentials, and IPv6-only hosts

- **GIVEN** a read-only lab profile with `TEST_DOMAIN_B=""`, no `USER_*` passwords, and domains containing IPv6-only hosts
- **WHEN** `sandbox_domains` and read-only bucket 1/bucket 8 fixtures run
- **THEN** `sandbox_domains` SHALL contain only non-empty configured domains and read-only host lookups SHALL accept `ipv4_address` or `ipv6_address` without failing

### Requirement: Read-Only Live Gateway Inventory and Policy-Tolerant Smoke Verification

**ID**: REQ-ITEST-030\
**Intent**: Verify asset classification, ClusterXL/VSX/VSNext relationships, and cache refreshes on a live lab without relying on fixed policy rule counts.\
**Non-goals**: Live gateway CLI route collection or SSH/CPRID command execution (`REQ-ITEST-031`).

Bucket 8 (`tests/integration/b8/`) SHALL provide read-only live integration tests verifying gateway asset inventory classification, ClusterXL/VSX/VSNext parent-child linking, optional per-lab gateway expectations without policy-count assumptions, and policy-tolerant object, service, and rulebase cache refreshes across configured lab domains.

#### Scenario: SCN-ITEST-030-1 — Live asset inventory validates roles, platforms, target flags, and ClusterXL/VSX relationships

- **GIVEN** a live lab queried with `refresh_assets(mode="force")`
- **WHEN** cached gateway assets are inspected via `get_gateways()` and `query_objects(group_by=["role", "platform"])`
- **THEN** `RefreshOutcome.failed_domains` SHALL be empty and every asset SHALL expose valid `asset_role`, `platform_family`, `is_policy_target`, and `is_execution_target` flags
- **AND** `virtual_switch` and `log_server` (`*_dls`) assets SHALL have `is_policy_target=False`, cluster members SHALL resolve `parent_uid` with inherited hardware/OS metadata, and Virtual Systems SHALL resolve `parent_uid` and parent `virtual_system_uids`

#### Scenario: SCN-ITEST-030-2 — Optional per-lab gateway manifest validates stable gateway expectations without policy rule assertions

- **GIVEN** an optional `ARODONATA_LAB_INVENTORY_EXPECTATIONS` JSON file listing expected stable gateways (`name`, `asset_role`, `platform_family`, `is_policy_target`, `is_execution_target`)
- **WHEN** the inventory expectation test executes (or skips when no manifest is configured)
- **THEN** every declared gateway SHALL exist in cached assets with matching classification attributes without asserting policy rule counts or mutable policy objects

#### Scenario: SCN-ITEST-030-3 — Policy-tolerant cache smoke verifies object, service, and rulebase refresh without brittle count assumptions

- **GIVEN** a live lab whose policies and objects may change between runs
- **WHEN** `refresh_objects(mode="force")`, `refresh_services(mode="force")`, and `refresh_rulebases(mode="force")` execute
- **THEN** all three refreshes SHALL complete with empty `failed_domains` and support IPv6/ICMPv6 cache queries without requiring fixed object or rule counts

### Requirement: Read-Only Live Dual-Stack Topology and Dual-Transport Gateway Execution Verification

**ID**: REQ-ITEST-031\
**Intent**: Verify live dual-stack IPv4/IPv6 topology discovery and read-only gateway execution across both pooled SSH and Check Point CPRID transports.\
**Non-goals**: Writing or deleting repository scripts on a read-only management server (`REQ-ITEST-029`).

Bucket 8 (`tests/integration/b8/`) SHALL provide read-only live integration tests verifying dual-stack IPv4/IPv6 topology interface extraction, dynamic `find_affected_gateways()` matching, and non-mutating route collection and gateway command bundle execution across both pooled SSH (`arodonata[ssh]`) and CPRID (`run-script`) transports.

#### Scenario: SCN-ITEST-031-1 — Dual-stack topology extraction and dynamic find_affected_gateways match live IPv4 and IPv6 interfaces

- **GIVEN** live gateway assets refreshed in the local cache
- **WHEN** `refresh_topology(collect_routes=False, mode="force")` executes and live interface IPs are sampled from cached topology entries
- **THEN** extracted entries SHALL exclude `fe80::/64`, loopback, `Sync`, `cpfifo_*`, `br500`, `wrpj*`, and `virtual_switch` targets while populating `ip_version` and sortable hex bounds
- **AND** `find_affected_gateways()` queried with sampled IPv4 and IPv6 addresses SHALL match their owning gateway assets without hardcoding lab policy objects

#### Scenario: SCN-ITEST-031-2 — Read-only route collection and gateway command bundles succeed over pooled SSH and CPRID one-time run-script

- **GIVEN** SSH credentials configured via `ARODONATA_GATEWAY_SSH_*` and/or `ARODONATA_LAB_ALLOW_RO_CPRID=true` over optional `ARODONATA_TEST_GATEWAYS` targets
- **WHEN** `collect_gateway_routes()` and `collect_gateway_commands()` run a non-mutating `GatewayCommandBundle` over `transports=["ssh"]` and `transports=["cprid"]` (`cprid_script_mode="one_time"`, `fallback=False`)
- **THEN** each enabled transport SHALL succeed against reachable execution targets and demultiplex multi-SGM/VSX outputs cleanly without executing mutating shell or `clish` configuration commands

#### Scenario: SCN-ITEST-031-3 — Pre-provisioned repository script execution runs read-only when present and skips cleanly when absent

- **GIVEN** `ARODONATA_LAB_RO_REPO_SCRIPT` naming an already-provisioned repository script (or unset / absent on the read-only MDS)
- **WHEN** the test probes existence via `check_repository_script()` and runs `run_repository_script()` / `collect_gateway_commands(cprid_script_mode="repository")`
- **THEN** it SHALL execute cleanly using zero management DB writes when the script is present and matching, or skip with actionable bootstrap guidance when absent

### Requirement: Manual Lab Selection, Help Output, and Fast Read-Write Smoke Runner

**ID**: REQ-ITEST-032\
**Intent**: Give operators self-documenting CLI lab selection, rich help on invalid inputs, and a fast read-write smoke regression target.\
**Non-goals**: Read-only bucket 8 runner targets (`REQ-ITEST-001`) or profile precedence internals (`REQ-ITEST-003`).

The `./pytest.sh` runner SHALL accept `--lab <profile>` (or `--lab=<profile>`) to set `ARODONATA_LAB`, print complete usage including valid targets and available `.env.lab.*` profiles on `--help`/`-h`/`help` or invalid arguments, and provide `./pytest.sh int-smoke-rw` for fast read-write core regression checks.

#### Scenario: SCN-ITEST-032-1 — Manual --lab option selects target lab profile for integration runs

- **WHEN** `./pytest.sh --lab <profile> <mode>` (or `./pytest.sh <mode> --lab=<profile>`) is invoked
- **THEN** the runner SHALL export `ARODONATA_LAB=<profile>` before launching pytest
- **AND** invoking `--lab` without a profile value SHALL print usage help to `stderr` and exit with code `2`

#### Scenario: SCN-ITEST-032-2 — Help flag and invalid parameters print full usage with valid modes and available lab profiles

- **WHEN** `./pytest.sh --help`, `./pytest.sh -h`, `./pytest.sh help`, or `./pytest.sh <invalid-arg>` is executed
- **THEN** `--help`/`-h`/`help` SHALL exit with code `0` and print all valid modes (`unit`, `cov`, `int-1`..`int-8`, `int-full`, `int-inventory`, `int-ro`, `int-smoke-rw`) and discovered `.env.lab.*` profiles
- **AND** any invalid mode or flag SHALL exit with code `2` and print both the `Valid:` summary and full usage help to `stderr`

#### Scenario: SCN-ITEST-032-3 — Fast int-smoke-rw target runs core auth, session, CPCRUD, publish/revert, and throttle-retry tests

- **WHEN** `./pytest.sh int-smoke-rw` is executed against a read-write lab profile
- **THEN** it SHALL run `b1/test_auth.py`, `b1/test_session_lifecycle.py`, `b2/test_cpcrud_live.py`, `b3/test_publish_revert.py`, and `b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal` in one session

### Requirement: Live Negative Auth, TLS Pinning, and Invalid-Domain Login Regression Tests

**ID**: REQ-ITEST-033\
**Intent**: Verify live authentication, TLS trust pinning, and domain-login error handling fail fast without poisoning cached sessions.\
**Non-goals**: Read-only API-key-only lab profiles lacking user credentials (`REQ-ITEST-029`).

Bucket 1 (`tests/integration/b1/test_auth.py`) SHALL verify against a live Check Point MDSM that invalid API keys raise `InvalidCredentialsError` without throttle backoff, mismatched pinned TLS fingerprints raise `ServerIdentityError`, and logins targeting a non-existent domain fail cleanly without corrupting `sid_cache`.

#### Scenario: SCN-ITEST-033-1 — Invalid API key fails fast with InvalidCredentialsError without login-throttle backoff

- **GIVEN** an `ArodonataClient` configured with a malformed or revoked `api_key`
- **WHEN** `create_dedicated_session()` or `api_call()` executes against the live MDSM
- **THEN** it SHALL raise `InvalidCredentialsError` in under `30s` without sleeping for the login throttle window

#### Scenario: SCN-ITEST-033-2 — Mismatched pinned TLS fingerprint fails fast with ServerIdentityError

- **GIVEN** an `ArodonataClient` configured with `tls_trust="pinned"` and a non-matching SHA-256 certificate fingerprint
- **WHEN** a live API call executes
- **THEN** it SHALL fail immediately with `ServerIdentityError`

#### Scenario: SCN-ITEST-033-3 — Login targeting a non-existent domain fails cleanly without poisoning sid_cache

- **GIVEN** a valid `api_key` and a non-existent domain name
- **WHEN** `create_dedicated_session()` or `api_call()` targets that domain
- **THEN** the call SHALL fail cleanly without persisting an invalid entry in `sid_cache` for valid domains

### Requirement: Live IPv6/Dual-Stack CPCRUD, DNS-Domain Reuse, and HA Multi-MDS Deduplication Tests

**ID**: REQ-ITEST-034\
**Intent**: Cover live read-write IPv6/dual-stack CPCRUD, dns-domain shorthand reuse, application-site opt-in, and HA Multi-MDS deduplication.\
**Non-goals**: Read-only inventory and topology checks (`REQ-ITEST-030`, `REQ-ITEST-031`).

Live read-write suites (`b2` and `b4`) SHALL verify IPv6 and dual-stack CPCRUD (`service-icmp6`, RFC-5952 reuse, dual-stack upgrade, `inverse()` rollback), `dns-domain` reuse with `CustomName:Value` shorthand and `application-site` opt-in, and HA Multi-MDS peer domain deduplication across `API_MGMT` and `API_MGMT_STANDBY`.

#### Scenario: SCN-ITEST-034-1 — Live CPCRUD creates, reuses via RFC-5952, upgrades to dual-stack, and inversely rolls back IPv6 objects and service-icmp6

- **GIVEN** a read-write sandbox domain on the live MDSM
- **WHEN** `cpcrud.apply()` runs IPv6 `host`, `network`, `address-range`, `service-icmp6`, RFC-5952 alias reuse, IPv4-to-dual-stack host upgrade, and `cpcrud.inverse()` rollback
- **THEN** all operations SHALL succeed and leave the domain restored via inverse rollback and baseline revert

#### Scenario: SCN-ITEST-034-2 — Live CPCRUD verifies dns-domain reuse, CustomName:Value shorthand, and application-site opt-in object types

- **GIVEN** a read-write sandbox domain and `ARODONATA_DEFAULT_OBJECT_TYPES` configuration
- **WHEN** `cpcrud.plan()`/`apply()` creates and reuses `dns-domain` objects (including `CustomName:Value` shorthand) and refreshes `application-site` objects with opt-in defaults
- **THEN** `dns-domain` reuse and `CustomName:Value` resolution SHALL succeed and `application-site` refresh SHALL honor opt-in configuration

#### Scenario: SCN-ITEST-034-3 — Live HA Multi-MDS client deduplicates peer domains across primary and standby MDS servers

- **GIVEN** `.env.lab.home` configuring both `API_MGMT` and `API_MGMT_STANDBY`
- **WHEN** an `ArodonataClient` initialized with both servers calls `get_domains(include_global=True)` with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be returned once without peer duplicates and `show-global-domain` with `{"name": "Global"}` SHALL succeed

### Requirement: Replay Inline Bundle Run-Script Parity, Override State Isolation, Show-Changes Range Domain Binding, and Bucket 8 Doc Parity

**ID**: REQ-ITEST-035\
**Intent**: Fix `FileReplayApiMock` failures and state leaks on inline `GatewayCommandBundle` `run-script` and `show-changes` range queries, and align integration testing documentation with Bucket 8 and runner targets.\
**Non-goals**: Adding new integration buckets beyond `b1..b8` (`REQ-ITEST-001`, `REQ-ITEST-029`).

`FileReplayApiMock` SHALL execute inline `===ARODONATA_EXEC_BUNDLE_START===` `run-script` payloads without `UnboundLocalError`, include `_bundle_overrides` and `_sgm_command_overrides` in `snapshot_state()` / `restore_state()` / `reset()`, enforce domain binding on `handle_show_changes()` range queries, and align specification/README/testing documentation with `tests/integration/b1..b8` and `int-8` / `int-inventory` / `int-ro` / `int-smoke-rw`.

#### Scenario: SCN-ITEST-035-1 — FileReplayApiMock handles inline bundle run-script and snapshots/resets CLI overrides cleanly

- **GIVEN** a replay harness exercising `collect_gateway_commands(..., transports=["cprid"], cprid_script_mode="inline")` and mutating `_bundle_overrides` / `_sgm_command_overrides` between `snapshot_state()` and `restore_state()` or `reset()`
- **WHEN** `handle_run_script()` executes and `FileReplayApiMock` restores or resets state
- **THEN** `handle_run_script()` SHALL resolve inline bundle output cleanly without raising `UnboundLocalError` for `m_vsid`
- **AND** `snapshot_state()`, `restore_state()`, and `reset()` SHALL restore/clear `_bundle_overrides` and `_sgm_command_overrides` without cross-test leaks

#### Scenario: SCN-ITEST-035-2 — handle_show_changes enforces domain binding on range queries and docs reflect Bucket 8

- **GIVEN** a `FileReplayApiMock` session bound to Domain A calling `show-changes` with a range (`from-date`/`from-session`, without `to-session`) on Domain B
- **WHEN** `handle_show_changes()` processes the request
- **THEN** it SHALL return `generic_err_object_not_found` (HTTP `404`), matching `to-session` domain-binding guards
- **AND** `openspec/specs/integration-testing-and-examples/spec.md`, `README.md`, and `docs/development/testing.md` SHALL reflect `b1..b8`, `int-8`, `int-inventory`, `int-ro`, and `int-smoke-rw`

### Requirement: Schema-Gated Replay Mock Requests

**ID**: REQ-ITEST-036\
**Intent**: Make `FileReplayApiMock` reject the same malformed requests a real Check Point Management API server rejects, so request-contract drift fails in the zero-network unit gate.\
**Non-goals**: Validating response shapes or server-mode behavior such as standalone SMS (owned by the separate server-profiles change).

`FileReplayApiMock` SHALL validate every request against the bundled versioned Check Point API schema for its configured API version before dispatch and SHALL return a failed `ApiCallResult` without mutating state when the request is schema-invalid. Commands outside the schema SHALL be served only when listed in the published mock-extension registry. `show-api-versions` SHALL report the configured API version.

#### Scenario: SCN-ITEST-036-1 — Unknown request parameter is rejected like a live server

- **GIVEN** a `FileReplayApiMock` with default settings and an authenticated session
- **WHEN** `show-sessions` is called with a `from` parameter
- **THEN** the result SHALL have `success=False`, HTTP status `400`, and a message containing `Unrecognized parameter [from]`
- **AND** the mock's session and domain state SHALL be unchanged

#### Scenario: SCN-ITEST-036-2 — Missing required selector or credential is rejected

- **GIVEN** a `FileReplayApiMock` with default settings
- **WHEN** `login` is called without `password` or `api-key`, or `show-global-domain` is called without `uid` or `name`
- **THEN** each call SHALL return `success=False` with HTTP status `400`
- **AND** no session identifier SHALL be issued for the rejected `login`

#### Scenario: SCN-ITEST-036-3 — Commands outside the schema require a registry entry

- **GIVEN** a command name that is absent from the Check Point API schema
- **WHEN** it is sent to `FileReplayApiMock`
- **THEN** it SHALL be served only if the mock-extension registry lists it with a justification
- **AND** an unlisted command SHALL return `generic_err_command_not_recognized`

#### Scenario: SCN-ITEST-036-4 — Reported API version matches the validated version

- **GIVEN** a `FileReplayApiMock` constructed with `api_version="v1.9"`
- **WHEN** `show-api-versions` is called and a `v2.2`-only field is sent on a later request
- **THEN** `current-version` SHALL be `1.9`
- **AND** the later request SHALL be rejected as unsupported in that version

#### Scenario: SCN-ITEST-036-5 — Lenient mode preserves legacy behavior for one release

- **GIVEN** a `FileReplayApiMock` constructed with `enforce_api_contract=False`
- **WHEN** a schema-invalid request is sent
- **THEN** the mock SHALL dispatch it as before this change
- **AND** construction SHALL emit a `DeprecationWarning` naming the removal release

### Requirement: Contract-Checking Wrapper for Custom ApiPort Test Doubles

**ID**: REQ-ITEST-037\
**Intent**: Extend request-contract validation to hand-written `ApiPort` doubles, which carry most SDK-to-API traffic in the unit suite, and stop new unchecked doubles from appearing.\
**Non-goals**: Rewriting every existing double in one change; grandfathered doubles are tracked by the baseline.

`arodonata.testing` SHALL provide a wrapper that validates every `api_call` and `api_query` request passed to any wrapped `ApiPort` against the versioned schema, records each violation, and fails the owning test at teardown when violations exist. A repository gate SHALL fail when a test module defines an unwrapped `ApiPort` double that is not in the shrink-only baseline, or when the baseline lists a module that no longer needs it.

#### Scenario: SCN-ITEST-037-1 — Violation fails the test even when the SDK swallows the error

- **GIVEN** a hand-written `ApiPort` double wrapped by the contract-checking wrapper
- **WHEN** SDK code under test sends a schema-invalid request and catches the resulting error
- **THEN** the violation SHALL be recorded with command, field, issue code, and API version
- **AND** the test SHALL fail at teardown listing every recorded violation

#### Scenario: SCN-ITEST-037-2 — Valid traffic passes through unchanged

- **GIVEN** a wrapped `ApiPort` double returning canned results
- **WHEN** the SDK sends only schema-valid requests
- **THEN** each call SHALL reach the double with identical arguments and return its result unchanged
- **AND** no violation SHALL be recorded

#### Scenario: SCN-ITEST-037-3 — New unwrapped double fails the repository gate

- **GIVEN** a new test module defining a class with an `api_call` coroutine that is not wrapped and not in the baseline
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero naming the module

#### Scenario: SCN-ITEST-037-4 — Baseline can only shrink

- **GIVEN** a baseline entry for a module whose doubles are now wrapped or removed
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero until the stale entry is deleted from the baseline

### Requirement: Session-Identifier Leak Guard for the Unit Suite

**ID**: REQ-ITEST-038\
**Intent**: Turn the rule that session identifiers never appear in logs, errors, or reports into a check applied to every unit test instead of to selected call sites.\
**Non-goals**: Scanning live integration runs, whose identifiers are not known in advance.

The unit test gate SHALL fail any test during which a session identifier issued by `FileReplayApiMock` appears in captured log output. A test SHALL be exempt only through an explicit marker carrying a reason. `redact_sid()` SHALL remove every supplied known identifier from arbitrary text, and SDK results and errors produced under `persist_sid_cache=True` and `False` SHALL be equally free of identifiers.

#### Scenario: SCN-ITEST-038-1 — Logged mock session identifier fails the test

- **GIVEN** a unit test that causes SDK code to log a session identifier issued by `FileReplayApiMock`
- **WHEN** the test finishes
- **THEN** the test SHALL be reported as failed with the offending log record identified

#### Scenario: SCN-ITEST-038-2 — Exemption requires an explicit reason

- **GIVEN** a test that must handle raw identifiers and carries the exemption marker
- **WHEN** the marker has no reason text
- **THEN** test collection SHALL fail

#### Scenario: SCN-ITEST-038-3 — Redaction removes every known identifier from arbitrary text

- **GIVEN** arbitrary text with any number of known session identifiers embedded at arbitrary positions
- **WHEN** `redact_sid(text, known_sids)` is applied
- **THEN** no known identifier SHALL remain as a substring of the result

#### Scenario: SCN-ITEST-038-4 — Persisted and in-memory SID modes behave identically

- **GIVEN** the same sequence of read, failed-credential, and cleanup operations run with `persist_sid_cache=True` and with `persist_sid_cache=False`
- **WHEN** results, raised error types, and rendered error messages are compared
- **THEN** they SHALL be equal between the two modes
- **AND** neither mode SHALL expose a session identifier

### Requirement: Deterministic and Reproducible Property-Based Tests

**ID**: REQ-ITEST-039\
**Intent**: Keep generated-input tests compatible with a mandatory zero-network gate that must not flake.\
**Non-goals**: Long randomized soak runs, which stay opt-in.

Property-based tests SHALL run as part of the default unit gate with a fixed derivation of inputs in CI, SHALL require no network, and SHALL print on failure the minimal failing input together with a way to replay it. A separate opt-in profile SHALL run a larger number of randomized inputs.

#### Scenario: SCN-ITEST-039-1 — CI runs are deterministic

- **GIVEN** the unit gate running in CI on an unchanged commit
- **WHEN** it is executed twice
- **THEN** the property-based tests SHALL generate the same inputs and produce the same outcome

#### Scenario: SCN-ITEST-039-2 — Failure output is replayable

- **GIVEN** a property-based test that fails
- **WHEN** the failure is reported
- **THEN** the report SHALL contain the minimal failing input and a replay instruction

#### Scenario: SCN-ITEST-039-3 — Thorough profile is opt-in

- **GIVEN** the documented thorough profile selected through its environment variable
- **WHEN** the property-based tests run
- **THEN** they SHALL execute at least ten times the default number of inputs per property

### Requirement: Replay Mock Server-Kind Profiles Including Standalone SMS

**ID**: REQ-ITEST-040\
**Intent**: Let the zero-network gate exercise the SDK against a standalone Security Management Server, whose behavior differs from an MDSM in ways that have caused live-only defects.\
**Non-goals**: Emulating SmartCenter high availability or Smart-1 Cloud.

`FileReplayApiMock` SHALL accept a server profile selecting a multi-domain or standalone server kind, with the multi-domain kind as default and unchanged in behavior. Under the standalone kind the mock SHALL expose one local policy database, SHALL reject `login` carrying `domain`, SHALL answer `show-domains` as configured (empty list or command-not-found), and SHALL NOT recognize `show-global-domain` or `show-mdss`.

#### Scenario: SCN-ITEST-040-1 — Standalone profile rejects domain on login

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `login` is sent with a `domain` field and again without one
- **THEN** the first call SHALL fail without issuing a session identifier
- **AND** the second call SHALL succeed

#### Scenario: SCN-ITEST-040-2 — Standalone profile has no multi-domain commands

- **GIVEN** a `FileReplayApiMock` with the standalone SMS profile
- **WHEN** `show-global-domain` or `show-mdss` is sent
- **THEN** `show-global-domain` SHALL return `generic_err_object_not_found` (HTTP `404`) and `show-mdss` SHALL return `generic_err_command_not_found` (HTTP `404`)

#### Scenario: SCN-ITEST-040-3 — SDK cold start succeeds against a standalone server

- **GIVEN** an `ArodonataClient` with an empty cache connected to the standalone SMS profile, for both configured `show-domains` behaviors
- **WHEN** domains are discovered and an object is read
- **THEN** discovery SHALL return the single synthesized `SMC User` domain
- **AND** the mock's call log SHALL contain no `show-global-domain` call and no `login` carrying `domain`

#### Scenario: SCN-ITEST-040-4 — Default profile preserves existing behavior

- **GIVEN** a `FileReplayApiMock` constructed without a profile
- **WHEN** the existing replay test suite runs
- **THEN** every test SHALL pass without modification

### Requirement: Replay Mock API-Version and Quirk Profiles with a Journey Matrix

**ID**: REQ-ITEST-041\
**Intent**: Turn documented version-specific and release-specific server behaviors into selectable mock behavior so each is exercised by tests rather than described in prose.\
**Non-goals**: Emulating every Check Point release; only quirks recorded in the external-assumption registry are modeled.

A server profile SHALL carry the Management API version and a set of named quirks, each changing one documented server behavior. `arodonata.testing` SHALL ship named profiles for a server without universal `show-objects` and for R82-style `show-changes` payloads. The core SDK journeys SHALL pass against every shipped profile.

#### Scenario: SCN-ITEST-041-1 — Server without universal show-objects triggers type-scoped fallback

- **GIVEN** a profile whose quirks disable universal `show-objects`
- **WHEN** a CPCRUD cold-cache lookup resolves a host and a service
- **THEN** `show-objects` SHALL return a command-not-recognized error
- **AND** the lookup SHALL succeed through type-scoped commands

#### Scenario: SCN-ITEST-041-2 — R82-style wrapped show-changes is parsed

- **GIVEN** a profile whose quirks wrap changed objects in `new-object` / `old-object` without an `operations` level
- **WHEN** a change report is collected over a published session
- **THEN** the report SHALL list the same added, modified, and deleted objects as under the default profile

#### Scenario: SCN-ITEST-041-3 — Journey matrix covers every shipped profile

- **GIVEN** the set of named profiles shipped by `arodonata.testing`
- **WHEN** the profile-matrix suite runs
- **THEN** cold start, object read, CPCRUD write with publish, and change-report journeys SHALL each run once per profile
- **AND** a profile added without matrix coverage SHALL fail the suite

### Requirement: External-Assumption Registry and Repository Gate

**ID**: REQ-ITEST-042\
**Intent**: Make every belief about live Check Point behavior that a change relies on explicit, classified by how it was verified, and checkable by tooling.\
**Non-goals**: Proving assumptions automatically; the gate checks that evidence exists and resolves, not that the server behaves as stated.

The repository SHALL keep a registry of external assumptions, each with a unique ID, a statement, a status of `schema-verified`, `live-verified`, `docs-verified`, `policy`, or `unverified`, and evidence. A repository gate SHALL fail when evidence does not resolve, when an active change relies on an `unverified` assumption without a task naming it, when a change design lacks the assumptions section, or when a mock profile quirk cites no registry entry.

#### Scenario: SCN-ITEST-042-1 — Schema evidence must resolve against the bundled API schema

- **GIVEN** a registry entry with status `schema-verified` citing a command and field
- **WHEN** the gate runs and the bundled schema does not support the cited claim for the cited versions
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-2 — Live evidence must name an existing integration test

- **GIVEN** a registry entry with status `live-verified`
- **WHEN** its evidence names a test that does not exist under `tests/integration/`
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-3 — Unverified assumption in an active change needs a verifying task

- **GIVEN** an active change whose design lists an assumption with status `unverified`
- **WHEN** no task in that change names the assumption ID
- **THEN** the gate SHALL exit non-zero naming the change and the assumption

#### Scenario: SCN-ITEST-042-4 — Design without the assumptions section is rejected

- **GIVEN** an active change containing a design document without an `External Assumptions` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero
- **AND** a section stating that the change relies on no external behavior SHALL be accepted

#### Scenario: SCN-ITEST-042-5 — Every mock quirk cites a registry entry

- **GIVEN** the named quirks available to server profiles
- **WHEN** a quirk exists that no registry entry references
- **THEN** the gate SHALL exit non-zero naming the quirk

#### Scenario: SCN-ITEST-042-6 — Docs evidence must cite official URLs

- **GIVEN** a registry entry with status `docs-verified`
- **WHEN** its `evidence.docs` is missing, empty, or contains a value that is not an `http(s)://` URL
- **THEN** the gate SHALL exit non-zero naming the entry

#### Scenario: SCN-ITEST-042-7 — Policy evidence must resolve ADR or spec references

- **GIVEN** a registry entry with status `policy`
- **WHEN** it lacks a non-empty `evidence.note` or lacks resolvable `evidence.adr` / `evidence.spec` references
- **THEN** the gate SHALL exit non-zero naming the entry

### Requirement: Adversarial Design Checklist and ADR Trigger Gate

**ID**: REQ-ITEST-043\
**Intent**: Force every change design to state how it fails closed, guards secrets and trust boundaries, stays safe under concurrency, proves its seams against real contracts, and whether it needs an architecture decision record.\
**Non-goals**: Judging the quality of checklist answers; the gate checks presence and resolvable references only (see REQ-ITEST-042 for external assumptions).

The repository gate SHALL fail when an active change design lacks an `Adversarial Checklist` section, when the section omits any of the five axes (Fail-Closed, Trust / Secret / Auth Boundary, Concurrency / Cleanup / Idempotency, Real Seam Verification, ADR Trigger), or when the ADR Trigger answer is neither `Not required` nor a list of existing ADR identifiers. Archived changes SHALL NOT be checked.

#### Scenario: SCN-ITEST-043-1 — Design without the checklist section is rejected

- **GIVEN** an active change whose design has no `Adversarial Checklist` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change

#### Scenario: SCN-ITEST-043-2 — Missing checklist axis is rejected

- **GIVEN** an active change whose checklist omits one of the five axes
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the change and the missing axis

#### Scenario: SCN-ITEST-043-3 — ADR trigger must resolve to an existing record

- **GIVEN** an active change whose ADR Trigger row cites one or more ADR identifiers
- **WHEN** any cited identifier has no matching record in the ADR registry
- **THEN** the gate SHALL exit non-zero naming the change and the identifier
- **AND** an answer of `Not required`, or one listing only existing identifiers with free-text notes, SHALL be accepted

#### Scenario: SCN-ITEST-043-4 — Archived changes are not checked

- **GIVEN** an archived change whose design predates the checklist
- **WHEN** the gate runs
- **THEN** the gate SHALL NOT report the archived change

### Requirement: Architecture Decision Registry and Accepted-Only Knowledge Bundles

**ID**: REQ-ITEST-044\
**Intent**: Keep durable architecture decisions, including the simpler alternatives that were rejected, in one validated registry and expose only ratified decisions to downstream knowledge tools.\
**Non-goals**: Recording routine implementation choices or replacing OpenSpec requirements as the source of truth for behavior.

The repository SHALL keep architecture decision records with a unique number, a status of `Proposed`, `Accepted`, or `Superseded by ADR-NNN`, a date, related references, and a `Rejected Alternatives` section; a repository gate SHALL reject records violating this. Generated knowledge bundles SHALL include only `Accepted` records plus the class contracts and external-assumption registry, and SHALL exclude other records and archived changes.

#### Scenario: SCN-ITEST-044-1 — Malformed decision record is rejected

- **GIVEN** a decision record with an unknown status, a duplicate number, or no `Rejected Alternatives` section
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the record

#### Scenario: SCN-ITEST-044-2 — Superseded record must name an existing successor

- **GIVEN** a decision record with status `Superseded by ADR-NNN`
- **WHEN** no record numbered `ADR-NNN` exists
- **THEN** the gate SHALL exit non-zero naming both identifiers

#### Scenario: SCN-ITEST-044-3 — Knowledge bundle contains only ratified decisions

- **GIVEN** the registry holds `Accepted`, `Proposed`, and `Superseded` records
- **WHEN** the knowledge bundles are regenerated
- **THEN** the OpenSpec bundle SHALL contain every `Accepted` record, every class contract, and the external-assumption registry
- **AND** it SHALL contain no `Proposed` or `Superseded` record and no archived change content

### Requirement: Class Contracts and Repository Gate

**ID**: REQ-ITEST-045\
**Intent**: Turn the boundaries, lifecycle, and invariants of core services into machine-checked contracts so that drift between documentation, code, and tests fails CI.\
**Non-goals**: Proving invariants hold at runtime; the gate checks that each invariant has a dedicated test, not that the test is sufficient.

The repository SHALL keep class contracts naming a component symbol, its public methods, forbidden imports, invariants, external assumptions, and decision records. A repository gate SHALL fail when a symbol or listed method is missing, when the component module imports a forbidden module, when an invariant has no test marked with its ID or a marker cites an unknown invariant, or when a cited assumption or decision record does not exist.

#### Scenario: SCN-ITEST-045-1 — Missing symbol or public method is rejected

- **GIVEN** a contract whose symbol or one of whose listed public methods does not exist in the library source
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the contract and the missing name

#### Scenario: SCN-ITEST-045-2 — Forbidden import is rejected

- **GIVEN** a contract forbidding a module prefix
- **WHEN** the component module imports that module at any scope
- **THEN** the gate SHALL exit non-zero naming the contract and the import

#### Scenario: SCN-ITEST-045-3 — Every invariant is traced to a marked test

- **GIVEN** a contract invariant with no test carrying an invariant marker for its ID
- **WHEN** the gate runs
- **THEN** the gate SHALL exit non-zero naming the invariant
- **AND** an invariant marker citing an ID that no contract declares SHALL also fail the gate

#### Scenario: SCN-ITEST-045-4 — Assumption and decision references must resolve

- **GIVEN** a contract citing an external-assumption ID or decision-record ID
- **WHEN** the ID is absent from the assumption registry or the decision registry
- **THEN** the gate SHALL exit non-zero naming the contract and the ID

### Requirement: Secret Canary Registry

**ID**: REQ-ITEST-046\
**Intent**: Detect secret leakage through string rendering and logging for every library model that carries credentials or session identifiers, including models whose authors forgot to mark the field as secret.\
**Non-goals**: Detecting leaks through serialization to external storage, telemetry exporters, or network payloads.

Every library model that carries a secret, identified by secret field markers or by secret-like field names, SHALL be either registered as a secret carrier or exempted with a written reason. A registered carrier holding a canary secret SHALL NOT reveal it through `repr()`, `str()`, or captured log output, including exception tracebacks.

#### Scenario: SCN-ITEST-046-1 — Registered carriers do not render the canary

- **GIVEN** each registered secret carrier built with a canary value in every secret field
- **WHEN** the carrier is rendered with `repr()` and `str()`
- **THEN** neither rendering SHALL contain the canary value

#### Scenario: SCN-ITEST-046-2 — Logging a carrier does not leak the canary

- **GIVEN** each registered secret carrier built with a canary value
- **WHEN** the carrier is logged through `%s` formatting and inside an exception logged with traceback
- **THEN** no captured log output SHALL contain the canary value

#### Scenario: SCN-ITEST-046-3 — Unregistered secret-bearing model fails discovery

- **GIVEN** a library model with a field flagged by a secret marker or a secret-like field name such as `password`, `token`, or `sid`
- **WHEN** the model is neither registered as a carrier nor exempted with a reason
- **THEN** the discovery check SHALL fail naming the model and the field

### Requirement: Consumer Testing Kit with Replay Client Factory and FileReplayApiMock Extension Hooks

**ID**: REQ-ITEST-047\
**Intent**: Give downstream consumers a three-line factory to instantiate a real `ArodonataClient` over `FileReplayApiMock` and in-memory SQLite with public command-override and object-seeding hooks, eliminating ad-hoc `ArodonataClientLike` fakes and private `_domain_data` mutation in mock subclasses.\
**Non-goals**: Removing or breaking legacy `FileReplayApiMock` subclasses (such as `CustomDatasetReplayApiMock` that skip `super().__init__()`) or replacing `CheckPointReplayHttpServer` for full HTTPS wire tests.

`arodonata.testing` SHALL export `make_replay_client`, async context manager `replay_client`, and `ReplayCallContext`. `FileReplayApiMock` SHALL provide `register_command_override`, `clear_command_overrides`, and `seed_domain_object` with an immutable `None` class-level default for override storage and clean isolation across `reset()`, `snapshot_state()`, and `restore_state()`.

#### Scenario: SCN-ITEST-047-1 — make_replay_client and replay_client wire a real ArodonataClient over FileReplayApiMock with contract enforcement

- **GIVEN** a selected `ServerProfile` (such as `MDSM_DEFAULT`, `STANDALONE_SMS`, or `MDSM_R82_CHANGES`) and optional `command_overrides`
- **WHEN** a downstream test opens `async with replay_client(profile=...) as client:` or constructs `make_replay_client(profile=...)`
- **THEN** the returned object SHALL be a real `ArodonataClient` backed by `FileReplayApiMock` (with `enforce_api_contract=True` by default) and in-memory SQLite
- **AND** exiting `replay_client(...)` SHALL cleanly close the client and dispose its owned SQLite engine even when an exception occurs inside the block
- **AND** passing both an explicit `mock` and conflicting `profile` or `enforce_api_contract` arguments SHALL raise `ValueError` fail-closed

#### Scenario: SCN-ITEST-047-2 — register_command_override intercepts dispatch after contract validation and supports fallthrough

- **GIVEN** a `FileReplayApiMock` with `enforce_api_contract=True` and a handler registered via `register_command_override(command, handler)`
- **WHEN** `api_call()` executes that command with a valid vs. contract-violating payload
- **THEN** contract-violating payloads SHALL still be rejected by `ApiContractChecker` before the override runs
- **AND** valid payloads SHALL invoke `handler(ReplayCallContext(...))`, returning `ApiCallResult` directly, wrapping `Mapping` return values in `cp_ok(...)`, or falling through to built-in emulator dispatch when the handler returns `None`

#### Scenario: SCN-ITEST-047-3 — command_overrides and seeded domain objects isolate cleanly across reset, snapshot_state, and restore_state

- **GIVEN** a `FileReplayApiMock` where tests register command overrides via `register_command_override()` and add objects via `seed_domain_object()`
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, `clear_command_overrides()`, or `reset()` is invoked
- **THEN** `snapshot_state()` and `restore_state()` SHALL capture and restore active command overrides and seeded domain objects accurately
- **AND** `reset()` SHALL clear runtime command overrides and revert seeded domain objects back to the clean dataset baseline so state never leaks across tests

#### Scenario: SCN-ITEST-047-4 — Legacy FileReplayApiMock subclasses skipping `super().__init__()` remain fully compatible

- **GIVEN** a subclass of `FileReplayApiMock` (like `FPCR_v2`'s `CustomDatasetReplayApiMock`) that skips `super().__init__()` and initializes legacy private attributes manually
- **WHEN** `api_call()` executes or `register_command_override()` is called on that subclass instance
- **THEN** class-level defaults (`_command_overrides = None`) SHALL prevent `AttributeError` and avoid sharing mutable override dictionaries across instances

### Requirement: Provider-Supplied Port Conformance Suite for GatewayTransportPort and SshHostKeyVerifier

**ID**: REQ-ITEST-048\
**Intent**: Provide reusable conformance assertion helpers in `arodonata.testing` so third-party implementations of `GatewayTransportPort` and `SshHostKeyVerifier` verify exact runtime compatibility with `GatewayExecutionService` and fail-closed security contracts.\
**Non-goals**: Testing proprietary downstream business logic outside the hexagonal port contracts.

`arodonata.testing.conformance` (re-exported from `arodonata.testing`) SHALL provide `assert_gateway_transport_port_conformance(...)`, `assert_ssh_host_key_verifier_conformance(...)`, and `SshHostKeyConformanceScenario` to validate third-party `GatewayTransportPort` and `SshHostKeyVerifier` implementations.

#### Scenario: SCN-ITEST-048-1 — assert_gateway_transport_port_conformance verifies protocol, fail-closed errors, cancellation, identity errors, and GatewayExecutionService integration

- **GIVEN** a `GatewayTransportPort` implementation (built-in `CliPortGatewayTransport`, `CpridGatewayTransport`, or a downstream consumer adapter)
- **WHEN** `await assert_gateway_transport_port_conformance(factory, ...)` runs
- **THEN** it SHALL verify `isinstance(..., GatewayTransportPort)`, non-empty `name`, `supports_target()`, valid `GatewayCliResult` fields, fail-closed error handling, unmodified propagation of `asyncio.CancelledError` and `ServerIdentityError`, idempotent `await close()`, and end-to-end execution through `GatewayExecutionService`
- **AND** defective implementations (such as one that swallows `CancelledError` or returns `success=True` on failure) SHALL fail the conformance check with `AssertionError`

#### Scenario: SCN-ITEST-048-2 — assert_ssh_host_key_verifier_conformance verifies strict and TOFU fail-closed host-key contracts

- **GIVEN** an `SshHostKeyVerifier` implementation (`StrictSshHostKeyVerifier`, `KnownHostsSshVerifier`, `TofuSshHostKeyVerifier`, or a downstream verifier)
- **WHEN** `assert_ssh_host_key_verifier_conformance(factory, mode="strict" | "tofu")` runs
- **THEN** it SHALL verify `isinstance(..., SshHostKeyVerifier)`, acceptance of trusted keys (`verify(...) is None`), and fail-closed `ServerIdentityError` rejection on mismatched keys, mismatched key types, and unknown hosts (in `strict` mode) or host-key drift after first contact (in `tofu` mode)
- **AND** permissive verifiers that silently accept unknown or mismatched keys SHALL fail the conformance check with `AssertionError`

### Requirement: Contract Schema v2 Guarantees, Enforces, Concurrency, and Check-Kind Placement Gate

**ID**: REQ-ITEST-049\
**Intent**: Ensure class contracts can bind public methods to specific invariants (`enforces`/`guarantees`), document async concurrency cleanup models, and enforce that `property` and `canary` invariants live in property/canary test suites.\
**Non-goals**: Breaking backward compatibility with existing Wave 1/2A contract YAMLs that omit optional v2 fields (`REQ-ITEST-045`).

`scripts/check_contracts.py` SHALL support optional `public_contracts[].guarantees`, `public_contracts[].enforces` (verifying every referenced `INV-*` ID is declared in that contract's `invariants`), and optional `concurrency` metadata (`model`, `cancel_cleanup`), and SHALL enforce `check_kind: property` markers in `tests/property/` and `check_kind: canary` markers in `tests/property/test_secret_canary.py`, with 100% backward compatibility.

#### Scenario: SCN-ITEST-049-1 — Contract validator checks optional guarantees, enforces, and concurrency while keeping legacy contracts valid

- **GIVEN** class contracts omitting v2 fields alongside contracts declaring `public_contracts[].guarantees`, `public_contracts[].enforces`, and `concurrency: {model: ..., cancel_cleanup: ...}` (such as `ChangeReportService.yaml`, `LoginCoordinator.yaml`, and `ApiTransport.yaml`)
- **WHEN** `scripts/check_contracts.py` validates `openspec/contracts/*.yaml`
- **THEN** legacy contracts omitting optional v2 keys SHALL pass unchanged
- **AND** contracts referencing an undeclared `INV-*` ID inside `enforces` or specifying malformed `guarantees`/`concurrency` schemas SHALL fail the gate naming the contract and offending key

#### Scenario: SCN-ITEST-049-2 — Contract validator enforces property and canary invariant marker placement

- **GIVEN** a contract invariant declaring `check_kind: property` or `check_kind: canary`
- **WHEN** `scripts/check_contracts.py` scans `@pytest.mark.invariant(...)` markers across `tests/`
- **THEN** `check_kind: property` invariants SHALL have at least one marker inside `tests/property/`, and `check_kind: canary` invariants SHALL have at least one marker inside `tests/property/test_secret_canary.py`
- **AND** invariants whose `check_kind` only appears under `tests/unit/` SHALL fail the gate naming the invariant and required test location


---

### OpenSpec Capability: `mcp-server` (`openspec/specs/mcp-server/spec.md`)

# Model Context Protocol (MCP) Server Specification

## Purpose

Defines the Streamable-HTTP Model Context Protocol server (`arodonata-mcp` CLI and `arodonata.mcp` embeddable ASGI application under `arodonata[mcp]`), authentication and security guards, tool surface (native, cached, structured query/aggregation, rulebase, change report, API reference, and opt-in CPCRUD tools), and prompt templates.

## Requirements

### Requirement: Standalone CLI and Embeddable ASGI Server Modes

**ID**: REQ-MCP-001\
**Intent**: Expose Arodonata securely over Streamable-HTTP MCP in both standalone and embedded ASGI deployments with unified fail-closed security policy, IPv6 support, and Host/Origin checks.\
**Non-goals**: Tool-level domain validation, per-client tool rate limiting (`REQ-MCP-012`), and write-API allowlisting (`REQ-MCP-010`).

The `arodonata.mcp` package SHALL provide `arodonata-mcp`, `create_mcp_server`, and `create_asgi_app`, enforcing unified fail-closed `validate_security_policy()` across all entry points (rejecting wildcards under DNS rebinding protection and unsafe `auth_mode="none"` unless opted in), IPv6 `issuer_url` bracketing, constant-time SHA-256 bearer auth, and `create_asgi_app(mcp_server=...)` parity.

#### Scenario: SCN-MCP-001-1 — Standalone startup validates TLS trust store and auth mode

- **WHEN** `arodonata-mcp` starts up
- **THEN** it SHALL verify the TLS trust store configuration before serving traffic
- **AND** it SHALL exit with code `2` and a clear error if `ARODONATA_MCP_AUTH_MODE=host` or `jwt` (without a verifier) or an invalid ASGI configuration is encountered
- **AND** it SHALL fail closed with exit code `2` when `auth_mode="none"` is paired with non-loopback `--host` (`0.0.0.0`), disabled DNS rebinding protection, non-loopback `allowed_hosts`/`allowed_origins`, or `ALLOWED_HOSTS=*` unless `allow_insecure_unauthenticated=True` (emitting `SECURITY WARNING` once and closing the owned client cleanly)

#### Scenario: SCN-MCP-001-2 — Static bearer token authentication maps token variable name to client_id

- **GIVEN** `ARODONATA_MCP_AUTH_MODE=static` with `ARODONATA_MCP_TOKEN_VARS="TEAM_A_TOKEN,TEAM_B_TOKEN"` or `ARODONATA_MCP_TOKENS` (`c2Vj...=` or `team_a=c2Vj...==`)
- **WHEN** static tokens are parsed and verified
- **THEN** the parser SHALL split on the first `=` or `:` ONLY when the prefix matches `^[A-Za-z_][A-Za-z0-9_-]*$` and the secret is `>= 32` chars (keeping unprefixed base64 whole under a non-secret `client_id` like `token_1`)
- **AND** any secret shorter than 32 characters SHALL raise `ConfigurationError`
- **AND** token comparison SHALL use constant-time SHA-256 digest matching without exposing any secret prefix in `client_id` or `repr()`

#### Scenario: SCN-MCP-001-3 — Embedded JWT mode without token_verifier fails closed on startup

- **WHEN** `create_mcp_server` or `create_asgi_app` is called with `auth_mode="jwt"` and `token_verifier=None`
- **THEN** initialization SHALL raise `ConfigurationError` immediately rather than falling back to unauthenticated access

#### Scenario: SCN-MCP-001-4 — Host authentication mode in embedded ASGI applications

- **WHEN** `create_mcp_server` is called with `auth_mode="host"` for embedding inside an authenticating ASGI host
- **THEN** Arodonata SHALL disable its internal token verifier and rely on the enclosing ASGI host middleware for request authentication

#### Scenario: SCN-MCP-001-5 — DNS rebinding and Origin header protection

- **WHEN** a request arrives with a `Host` header not in `allowed_hosts` (including malformed ports on `host:*` like `localhost:abc`) or a browser `Origin` header not in `allowed_origins`
- **THEN** the server SHALL reject an unlisted or malformed-port `Host` with HTTP `421` and an unlisted `Origin` with HTTP `403`

#### Scenario: SCN-MCP-001-6 — Unified fail-closed security policy rejects unsafe unauthenticated and wildcard configurations across all entry points

- **WHEN** `run_cli`, `create_mcp_server`, or `create_asgi_app` evaluates `validate_security_policy()` on wildcard entries in `allowed_hosts`/`allowed_origins` with `enable_dns_rebinding_protection=True` OR on `auth_mode="none"` paired with non-loopback `host`, disabled DNS rebinding protection, wildcard or non-loopback `allowed_hosts`/`allowed_origins`, `allow_write_api=True`, or `cpcrud=True`
- **THEN** all three entry points SHALL fail closed with `ConfigurationError` (or exit code `2` in CLI) unless `allow_insecure_unauthenticated=True` is explicitly configured for unsafe `auth_mode="none"` (while always permitting loopback read-only `auth_mode="none"` with DNS rebinding protection)

#### Scenario: SCN-MCP-001-7 — IPv6 issuer URL bracketing and create_asgi_app parity prevent split-brain drift

- **WHEN** `create_mcp_server` is constructed with an IPv6 `host` (`"::1"`, `"::"`, `"fe80::1"`) under `auth_mode="static"` or `"jwt"`, OR `create_asgi_app(mcp_server=srv, ...)` is called with an injected server
- **THEN** `AuthSettings.issuer_url` SHALL bracket IPv6 literals cleanly without `ValidationError`
- **AND** `create_asgi_app(mcp_server=srv, ...)` SHALL enforce `validate_security_policy()` on the effective settings and raise `ConfigurationError` whenever runtime overrides (`allow_write_api`, `cpcrud`, `auth_mode`, `client`, conflicting `settings`, `trust_policy`, `token_verifier`, `quota_manager`) conflict with `srv` (while accepting identical `settings`)

### Requirement: Cache-Aligned Tool Surface, Envelopes, and Single-Entity Lookup

**ID**: REQ-MCP-002\
**Intent**: Provide uniform paginated JSON envelopes with cold-cache upgrades and predictable exact/ambiguous/wildcard/substring `show_object` resolution.\
**Non-goals**: Structured SQL-backed aggregation (`REQ-MCP-004`) or cross-domain `get_group_members` (`REQ-MCP-003`).

The MCP server SHALL expose a cache-aligned tool surface (`list_domains`, `list_objects`, `list_services`, `list_assets`, `show_object`, `show_rulebase`, `locate_rules`, `search_objects`, `get_group_members`, `query_objects`, `cache_control`, `locate_gateways`, `api_reference`, `change_report`, `api_call`, and opt-in CPCRUD tools) returning consistent cache-backed JSON envelopes and multi-domain `show_object` resolution.

#### Scenario: SCN-MCP-002-1 — List and search tool response envelope includes source, accurate cache age, and cold-cache auto-upgrade

- **WHEN** `list_domains`, `list_objects`, `list_services`, `list_assets`, `search_objects`, or `query_objects` executes
- **THEN** the JSON text response SHALL return `from`, `to`, `total`, `source` (`"cache"` or `"live"`), `cache_age_seconds` (`null` when no `synced_at` timestamp exists rather than `0.0`), and sliced `objects`
- **AND** when `cache_mode="cache"` runs on an uninitialized scope (`0` sync states for that scope, or `0` cached domain rows for `domains`), it SHALL auto-upgrade to `"smart"`
- **AND** when `mgmt_name` is omitted in `search_objects`, the search SHALL span all configured `mgmt_names` rather than only `mgmt_names[0]`

#### Scenario: SCN-MCP-002-2 — Single-entity show_object resolves across objects, services, assets, and layers with wildcard and substring fallback

- **WHEN** `show_object(uid_or_name=..., mgmt_name=..., domain=..., limit=20, offset=0)` runs across `arodonata_objects`, `arodonata_services`, `arodonata_assets`, and cached rulebase layers (`cache_mode="cache"`, including `"Global"` when `domain` is omitted)
- **THEN** an exact non-wildcard match in one domain SHALL return that entity with `match_type="exact"` and full details
- **AND** an exact non-wildcard match across multiple domains when `domain` is omitted SHALL return `match_type="ambiguous"` with `object=None` and candidate `objects`
- **AND** an explicit `*` or `?` wildcard query SHALL evaluate `fnmatchcase` (`match_type="wildcard"`), returning the full object when `total == 1` or a paginated slice when `total > 1`
- **AND** a non-wildcard query with no exact match SHALL return up to `limit` compact case-insensitive substring candidates (`match_type="substring_candidates"`)

### Requirement: Cache-Only Cross-Domain Group Lookup and Ambiguity Reporting in MCP

**ID**: REQ-MCP-003\
**Intent**: Avoid expensive multi-domain logins when MCP clients inspect a group name without specifying a domain.\
**Non-goals**: Underlying `SearchService` group ambiguity rules (`REQ-CACHE-014`).

When `get_group_members` is called without `domain` (and `group_name_or_uid` is not a `mgmt:domain:name` composite ID), the MCP server SHALL resolve the target group across cached domains including `"Global"` using `cache_mode="cache"` without triggering whole-MDS logins, and SHALL return a structured `match_type="ambiguous"` candidate response when matching groups exist in more than one domain.

#### Scenario: SCN-MCP-003-1 — Cross-domain MCP get_group_members reports ambiguity without whole-MDS sync

- **GIVEN** a cache where `"SharedAdmins"` exists in multiple cached domains
- **WHEN** `get_group_members(group_name_or_uid="SharedAdmins")` is invoked without `domain`
- **THEN** the tool SHALL perform zero remote domain refreshes
- **AND** it SHALL return `match_type="ambiguous"` with candidate domain and composite-ID entries for caller disambiguation

### Requirement: Structured Object Querying, Aggregation, and Type/Field Alias Normalization

**ID**: REQ-MCP-004\
**Intent**: Give MCP agents fast parameterized filtering, counting, and schema discovery with consistent field and `Cpmi*` asset aliases.\
**Non-goals**: Single-entity text search (`REQ-MCP-002`).

`query_objects` (`aggregate="list" | "count" | "describe"`) SHALL support parameterized filtering, grouping, and counting across `arodonata_objects`, `arodonata_services`, and `arodonata_assets` without raw SQL, normalizing `group_by` field aliases and expanding short asset type aliases to Check Point `Cpmi*` classes case-insensitively across `list_assets`, `search_objects`, and `query_objects`.

#### Scenario: SCN-MCP-004-1 — Aggregate object counts across domains in a single tool call

- **WHEN** `query_objects(types=["host", "network"], group_by=["domain_name", "type"], aggregate="count")` (or with `group_by=["domain", "type"]` and `types=["cluster", "vsx", "vs"]`) is called
- **THEN** the tool SHALL run a parameterized cached query distinguishing domain-owned vs `Global` objects via `original_domain`
- **AND** it SHALL return grouped counts in one response, populating both requested alias keys and canonical keys when an alias is used

#### Scenario: SCN-MCP-004-2 — Progressive-disclosure schema description via query_objects

- **WHEN** `query_objects(mgmt_name=..., domain=..., aggregate="describe")` is called (defaulting to `cache_mode="smart"`)
- **THEN** if the target `scope="objects"` has `0` sync states (even if partial topology objects exist) and `cache_mode != "cache"`, it SHALL warm `arodonata_objects` first
- **AND** it SHALL return available domains, management servers, per-type object/service/asset counts, and filterable/groupable field lists

#### Scenario: SCN-MCP-004-3 — Field and asset type aliases normalize consistently across query and search tools

- **WHEN** callers supply `group_by` aliases (`domain` -> `domain_name`, `mgmt`/`server`/`management` -> `mgmt_name`, `object_type`/`asset_type`/`service_type` -> `type`, `orig_domain` -> `original_domain`)
- **AND** callers pass short asset types (`gateway`, `cluster`, `member`, `vsx`, `vs`, `server`) to `list_assets`, `search_objects`, or `query_objects`
- **THEN** the server SHALL normalize field names case-insensitively across `list_assets`, `search_objects`, and `query_objects`
- **AND** it SHALL expand short types to Check Point `Cpmi*` classes (`CpmiGatewayPlain`, `CpmiGatewayCluster`, `CpmiClusterMember`, `CpmiVsxClusterMember`, `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`, `CpmiVsNetobj`, `CpmiVsClusterNetobj`, `CpmiHostCkp`)

### Requirement: Unified Cache Status and Scoped Refresh Control Tool

**ID**: REQ-MCP-005\
**Intent**: Give MCP agents visibility into cache freshness and controlled refresh execution across all scopes.\
**Non-goals**: Background warm-up coalescing in Python client code (`REQ-CLIENT-002`).

The `arodonata[mcp]` server SHALL expose `cache_control` (`action="status" | "refresh"`) reporting per-domain and per-`item_type` freshness (`last_published_at`, `last_session_uid`, `synced_at`, `cache_age_seconds`) from `arodonata_domain_sync_state` and triggering scoped synchronization across `"domains"`, `"objects"`, `"services"`, `"assets"`, `"rulebase"`, and `"topology"` (with `gateways` and `collect_routes`).

#### Scenario: SCN-MCP-005-1 — Cache status inspection and refresh across core and topology scopes

- **WHEN** `cache_control(mgmt_name=..., action="status")` or `cache_control(mgmt_name=..., domain=..., action="refresh", scope="objects" | "topology", gateways=..., collect_routes=...)` is called
- **THEN** `action="status"` SHALL return per-domain and per-`item_type` status, `last_published_at`, `last_session_uid`, `synced_at`, and `cache_age_seconds` across all six scopes
- **AND** `action="refresh"` SHALL synchronize the requested scope (forwarding `gateways` and `collect_routes` for `"topology"`), returning `RefreshOutcome` (or `{"scope": "domains", "mgmt_name": ..., "refreshed_count": ..., "domains": [...]}` for `scope="domains"`)

### Requirement: Rulebase Inspection and Local Filtering Tool

**ID**: REQ-MCP-006\
**Intent**: Allow MCP agents to inspect package catalogs and filter SmartConsole rulebases offline while falling back to live API for live-only flags.\
**Non-goals**: Underlying hierarchical rule numbering (`REQ-RULE-004`).

`show_rulebase` SHALL inspect cached rulebase catalogs (`arodonata_rulebase_package_layer`, `arodonata_rulebase_layer`) and evaluate local filters against fresh snapshots (`markdown`, `model_friendly`, `raw`, or `cpcrud` format), switching to live Management API queries when `cache_mode="live"` or live-only parameters are requested.

#### Scenario: SCN-MCP-006-1 — Rulebase tool switches between cached SmartConsole view and live query

- **WHEN** `show_rulebase(mgmt_name=..., domain=..., rulebase_type="access" | "nat" | "https" | "threat", ...)` is called
- **THEN** when `package` and `layer` are omitted (or the requested target is not in cache), it SHALL return the domain's cached `packages` and `layers` (including inline layers, parent links, and `implicit_cleanup_action`)
- **AND** when a valid `package` or `layer` has a fresh snapshot without live-only flags, it SHALL filter locally in `markdown`, `model_friendly`, `raw`, or `cpcrud` format
- **AND** `cache_mode="live"` or live-only flags (`show_hits`, `order`, `show_as_ranges`, `show_expiration_settings`, `filter_settings`, `hits_settings`, `dereference_group_members`, `show_membership`) SHALL query the live rulebase API
- **AND** live queries SHALL call `show-access-rulebase`, `show-nat-rulebase`, `show-https-rulebase`, or `show-threat-rulebase`

### Requirement: Affected Gateway Discovery Tool

**ID**: REQ-MCP-007\
**Intent**: Expose Check Point affected-gateway and policy-package flow matching directly as an MCP tool.\
**Non-goals**: Internal LPM and evidence-delta confidence math (`REQ-TOPO-011`..`REQ-TOPO-014`).

The `arodonata[mcp]` server SHALL expose `locate_gateways(sources, destinations, mgmt_name=..., domain=..., min_confidence=..., include_standby=..., include_policy_inferred=..., cache_mode="smart")` returning affected Check Point gateways, domains, policy packages, matched interfaces, delta-based `confidence` scores, `confidence_factors`, `is_standby_path` flags, and `topology_warnings`.

#### Scenario: SCN-MCP-007-1 — MCP client locates candidate gateways and policy packages for a traffic flow

- **WHEN** an MCP client invokes `locate_gateways(sources=["10.10.1.5"], destinations=["172.16.20.10"], mgmt_name="mds1", include_policy_inferred=True)`
- **THEN** the tool SHALL return affected gateways (both cross-interface L3 matches and `policy_inferred` matches when enabled)
- **AND** each candidate SHALL include `domain_name`, `installed_access_policy`, `policy_packages`, `access_layers`, `confidence`, `is_standby_path`, and `confidence_factors`
- **AND** each candidate SHALL include per-flow `(src_interface -> dst_interface)` matches, `include_policy_inferred`, and `topology_warnings`

### Requirement: Unified Progressive-Disclosure MCP API Reference Tool

**ID**: REQ-MCP-008\
**Intent**: Keep LLM agent context lean by consolidating Check Point API command search, schema inspection, and payload validation into one tool.\
**Non-goals**: Direct Web API execution (`REQ-MCP-010`).

The `arodonata[mcp]` server SHALL expose a consolidated `api_reference` tool (`action="search" | "describe" | "validate"`, inferring `version` from `mgmt_name` when omitted) so clients can search commands, inspect version-filtered parameters, nested objects, and examples, and validate payloads offline before calling `api_call`.

#### Scenario: SCN-MCP-008-1 — Two-step MCP discovery and payload validation via api_reference tool

- **WHEN** an MCP client calls `api_reference` for `action="search"` (`query="host"`, `crud_type="add"`), `action="describe"` (`command="add-host"`, `version="v2.2"`), and `action="validate"` (`"add-host"`, `{"name": "web-01", "ip-address": "192.0.2.10"}`)
- **THEN** `action="search"` SHALL return compact matching summaries, `action="describe"` SHALL return the `v2.2` field schema, `field_alternatives`, `nested_objects`, and example, and `action="validate"` SHALL return `valid=True` with `errors=[]`

### Requirement: Tamper-Proof MCP CPCRUD Plan Execution and Staged Session Lifecycle Tools

**ID**: REQ-MCP-009\
**Intent**: Prevent LLM-tampered plans or cross-caller/foreign session takeovers when write-capable CPCRUD tools are enabled on the MCP server.\
**Non-goals**: Direct Python SDK staged-session adoption options (`REQ-CPCRUD-011`).

When `ARODONATA_MCP_CPCRUD=true`, the MCP server SHALL verify caller-bound HMAC plans in `cpcrud_apply`/`cpcrud_inverse`, omit `force`/`validate_schema`/`server_ip`, cap `retry_remaining` (`<= 3`), isolate `plan_store`, `last_report`, and `staged_session_store` by resolved caller identity (`client_id[:user_id]`), and discard+logout evicted staged sessions on capacity overflow.

#### Scenario: SCN-MCP-009-1 — Model-forged or modified plan rejected by cpcrud_apply

- **WHEN** `cpcrud_apply` receives an unknown `plan_id` or a `plan` whose signature fails or whose `command` / `object_type` / `payload` was altered after `cpcrud_plan`
- **THEN** `cpcrud_apply` SHALL reject the request before opening a Check Point session or executing any API call

#### Scenario: SCN-MCP-009-2 — Staged CPCRUD session published or discarded via dedicated MCP tools

- **GIVEN** a session staged by `cpcrud_apply(..., no_publish=True, keep_session=True)` and registered under `(mgmt_name, domain_key, session_uid)` in this server process
- **WHEN** `cpcrud_staged_session(session_uid=..., action="publish" | "discard", mgmt_name=..., domain=...)` is called
- **THEN** the tool SHALL verify `session_uid` is in this server's staged registry and adopt it non-disruptively without exposing `server_ip` or `force_disconnect`
- **AND** it SHALL publish (invalidating the domain cache) or discard uncommitted changes, remove the registry entry, and log out cleanly

#### Scenario: SCN-MCP-009-3 — Unregistered or foreign session UID rejected by cpcrud_staged_session

- **WHEN** `cpcrud_staged_session` is called with a `session_uid` not created by `cpcrud_apply(..., no_publish=True, keep_session=True)` in this MCP server instance (such as a human administrator's SmartConsole UID)
- **THEN** `cpcrud_staged_session` SHALL raise `ToolFailure` immediately without opening a Check Point session or calling `take-over-session`, `switch-session`, `publish`, or `discard`

#### Scenario: SCN-MCP-009-4 — CPCRUD plans, ApplyReports, and staged sessions isolate per caller and discard cleanly on eviction

- **GIVEN** two authenticated MCP callers (`TEAM_A` and `TEAM_B`) sharing one server instance
- **WHEN** `TEAM_A` creates a CPCRUD `plan`, `ApplyReport`, or staged session, and `TEAM_B` attempts to reference `TEAM_A`'s `plan_id`, replay `TEAM_A`'s signed `plan`, read `TEAM_A`'s `last_report` in `cpcrud_inverse`, or publish/discard `TEAM_A`'s `session_uid`, OR when `staged_session_store` exceeds `MAX_STORED_PLANS`
- **THEN** all cross-caller plan and staged-session accesses SHALL fail before executing Check Point API calls
- **AND** capacity eviction of an oldest staged session SHALL discard uncommitted changes, log out its session cleanly, and emit a SID-redacted `WARNING` audit log

### Requirement: Domain Pre-Validation, Write API Guardrails, and SID-Redacted Tool Failures

**ID**: REQ-MCP-010\
**Intent**: Give callers actionable domain-validation errors, block unauthorized `api_call` writes, and keep `sid`s out of all MCP failures.\
**Non-goals**: Transport-level command-name validation (`REQ-TRANS-001`) or ASGI auth (`REQ-MCP-001`).

MCP tools SHALL pre-validate explicit `domain` arguments against `arodonata_domains`, return actionable `ToolFailure` responses on unknown domains or `InvalidCredentialsError`, restrict `api_call` to read-only `show-*` commands plus `where-used` and `keepalive` unless `ARODONATA_MCP_ALLOW_WRITE_API=true` (running allowed writes in isolated dedicated sessions), and redact active `sid` values and secrets from all error messages.

#### Scenario: SCN-MCP-010-1 — Unknown domain or rejected login returns actionable ToolFailure

- **WHEN** a tool is called with a `domain` absent from `arodonata_domains` (after one domain-list refresh) or login raises `InvalidCredentialsError`
- **THEN** the server SHALL log the `ToolFailure` at `WARNING` without arguments or secrets
- **AND** it SHALL return an actionable error listing known domains on that management server rather than `"internal error: InvalidCredentialsError"`

#### Scenario: SCN-MCP-010-2 — Write API protection and SID masking on error

- **WHEN** `api_call` is invoked with `ARODONATA_MCP_ALLOW_WRITE_API=false`, or with a write command while `ARODONATA_MCP_ALLOW_WRITE_API=true`, or when an error contains an active or just-closed dedicated session SID (including `LoginCoordinator.active_dedicated_sids`)
- **THEN** with `ALLOW_WRITE_API=false`, `api_call` SHALL permit ONLY `show-*` commands plus `where-used` and `keepalive` (rejecting traversal, writes, `publish`, `discard`, `logout`, `verify-policy`, and unlisted commands)
- **AND** with `ALLOW_WRITE_API=true`, mutating `api_call` calls SHALL run in an isolated dedicated session (never shared `arodonata_sid_cache`) with bounded `timeout`
- **AND** any active or dedicated `sid` collected via `ArodonataClient.get_active_dedicated_sids()` or tracked by `api_call` SHALL be redacted before logging or returning to the MCP client

### Requirement: Built-In MCP Domain Prompt Templates

**ID**: REQ-MCP-011\
**Intent**: Provide reusable workflow prompts guiding LLM clients to combine Arodonata read, topology, change-report, and API-reference tools effectively.\
**Non-goals**: Underlying MCP tool execution (`REQ-MCP-002`..`REQ-MCP-010`).

The `arodonata[mcp]` server (`arodonata.mcp.prompts`) SHALL register four reusable MCP prompt templates (`audit_access_rulebase`, `investigate_ip_exposure`, `summarize_recent_changes`, `lookup_api_command`) returning structured user-role guidance tailored to optional domain, package, IP, and command arguments.

#### Scenario: SCN-MCP-011-1 — MCP server registers all four domain workflow prompts with argument substitution

- **WHEN** `register_prompts(mcp)` registers prompt templates on a server (via `create_mcp_server`)
- **THEN** `audit_access_rulebase`, `investigate_ip_exposure`, `summarize_recent_changes`, and `lookup_api_command` SHALL be registered and callable
- **AND** invoking each prompt with domain, package, IP, or command arguments SHALL interpolate those parameters into workflow instructions without touching the network or database

### Requirement: Per-Client MCP Tool Rate Limiting and Quota Isolation

**ID**: REQ-MCP-012\
**Intent**: Protect management servers and cache databases from abusive tool bursts with independent per-caller sliding-window throttling.\
**Non-goals**: HTTP transport DNS rebinding protection (`REQ-MCP-001`).

The `arodonata.mcp` server SHALL enforce per-caller (`client_id[:user_id]` or `"anonymous"`) sliding-window quotas via `MCPToolQuotaManager` inside `mcp_tool_guard` and deferred live-sync checks (charging both explicit live calls and cold/stale `smart` syncs against `live` quota while keeping warm cache hits on `general` quota), returning protected `rate_limit_exceeded` JSON `ToolFailure` responses without secret leakage.

#### Scenario: SCN-MCP-012-1 — Independent per-client tool throttling emits audit warning, span attrs, and structured rejection without secret leakage

- **WHEN** a caller (`client_id` from `UserContext` or `"anonymous"`) invokes MCP tools exceeding `tool_rate_limit_per_minute` or `live_tool_rate_limit_per_minute`
- **THEN** `mcp_tool_guard` SHALL reject only the exhausted caller (leaving other clients unaffected) with `is_error=True` and JSON `error_code="rate_limit_exceeded"` + positive `retry_after_seconds`
- **AND** live-bucket rejections SHALL NOT consume general quota, quotas SHALL recover cleanly after sliding-window expiry, `0` SHALL disable enforcement, and `arlogi` `WARNING` logs + `arodonata.mcp_rate_limited` span attributes SHALL never expose bearer tokens or SIDs

#### Scenario: SCN-MCP-012-2 — Composite caller identity isolation and deferred smart-sync live quota enforcement

- **WHEN** distinct `user_id` principals share one OAuth `client_id`, OR read tools execute in `cache_mode="smart"` across cold/stale syncs vs warm cached hits, OR domain pre-validation / `show_object` triggers a live fallback call
- **THEN** quota accounting SHALL isolate `client_id:user_id` pairs independently, charge cold/stale syncs, domain-miss refreshes, and `show_object` live fallbacks to `live` quota once per invocation, and keep warm `smart`/`cache` hits strictly on the `general` quota

### Requirement: Cache-Only Domain Pre-Validation Without Live Refresh or Quota Charge

**ID**: REQ-MCP-013\
**Intent**: Keep MCP tool calls using `cache_mode="cache"` (or `mode="cache"`) free of forced live domain discovery calls and live quota charges during domain pre-validation.\
**Non-goals**: Smart-mode domain-miss refresh fallback (`REQ-MCP-010`) or rate-limit bucket accounting (`REQ-MCP-012`).

When an MCP tool is invoked with `cache_mode="cache"` or `cache_control(action="refresh", mode="cache")` (with or without explicit `mgmt_name`), domain pre-validation and refresh routing SHALL inspect cached `arodonata_domains` rows only without invoking live `show-domains` refreshes or consuming `live` quota slots.

#### Scenario: SCN-MCP-013-1 — Cache-only multi-server and single-server domain pre-validation performs zero live calls or quota charges

- **GIVEN** single- or multi-management MCP configuration where one or more servers have an empty `arodonata_domains` cache while another server has cached domains and initialized objects
- **WHEN** `locate_gateways(..., cache_mode="cache")`, `cache_control(action="refresh", mode="cache", ...)`, or `query_objects(..., cache_mode="cache", domains=[...])` runs domain pre-validation and tool execution (with or without `mgmt_name`)
- **THEN** the invocation SHALL execute zero live `get_domains(cache_mode="force")` or `show-domains` API calls and charge zero `live` quota slots
- **AND** when cached domains are present for the evaluated server(s) and do not contain the requested domain, pre-validation SHALL fail with `ToolFailure` listing the cached known domains

### Requirement: Bounded Multi-Domain Fan-Out Quota Charging and Slot Rollback

**ID**: REQ-MCP-014\
**Intent**: Allow a single full-MDS `cache_control` refresh per idle window at default rate limits while rejecting oversize explicit fan-out calls cleanly without leaking quota slots.\
**Non-goals**: Base per-caller sliding-window rate-limit enforcement (`REQ-MCP-012`) or offline domain pre-validation (`REQ-MCP-013`).

When `live_tool_rate_limit_per_minute > 0`, implicit all-domain `cache_control(action="refresh")` (`domain=None`, `domains=None`) SHALL cap single-call live cost at `live_tool_rate_limit_per_minute` on an empty live bucket, while explicit `cache_control(domains=...)` or `change_report(scopes=...)` requests exceeding `live_tool_rate_limit_per_minute` SHALL fail upfront with `error_code="rate_limit_exceeded"`, zero consumed quota slots, and batching guidance.

#### Scenario: SCN-MCP-014-1 — Implicit all-domain cache_control refresh succeeds once per idle window when domain count exceeds live_tool_rate_limit_per_minute

- **GIVEN** a management server with more cached domains (e.g., `40`) than `live_tool_rate_limit_per_minute` (e.g., `30`) and an empty caller `live` quota bucket
- **WHEN** the caller invokes `cache_control(action="refresh", scope="objects")` with `domain=None` and `domains=None`
- **THEN** single-call live quota consumption SHALL cap at `live_tool_rate_limit_per_minute` so the refresh executes once on the idle bucket
- **AND** any second live tool call within the same 60-second window SHALL be rejected with `error_code="rate_limit_exceeded"`

#### Scenario: SCN-MCP-014-2 — Explicit multi-domain or multi-scope fan-out exceeding per-minute live limit rejects upfront without leaking general or live slots

- **GIVEN** `live_tool_rate_limit_per_minute` set to `L > 0`
- **WHEN** a caller invokes `cache_control(action="refresh", domains=[...])` or `change_report(scopes=[...])` with explicit fan-out count `C > L` (or a multi-unit fan-out exceeding remaining live slots)
- **THEN** the server SHALL reject the call with `is_error=True`, `error_code="rate_limit_exceeded"`, and actionable guidance to pass batches of `<= L` items when `C > L` (with `retry_after_seconds=0.0` rather than a misleading retry timer)
- **AND** neither `general` nor `live` quota slots SHALL remain consumed by the rejected invocation

### Requirement: Stalest-Scope Cache Age Reporting Across Multi-Scope Queries

**ID**: REQ-MCP-015\
**Intent**: Prevent multi-scope MCP queries from understating data staleness when combined scopes were synchronized at different times.\
**Non-goals**: Single-scope `list_*` envelope pagination (`REQ-MCP-002`).

When `query_objects` or `search_objects` evaluates cached entities across multiple cache scopes (`objects`, `services`, `assets`), the returned `cache_age_seconds` envelope field SHALL report the maximum (`max`) age across all touched scopes that have a persisted `synced_at` timestamp (or `null` when none are synchronized).

#### Scenario: SCN-MCP-015-1 — Multi-scope query_objects and search_objects report maximum cache_age_seconds across touched scopes

- **GIVEN** `objects` synchronized `7200` seconds ago and `services` (or `assets`) synchronized `120` seconds ago on the same domain
- **WHEN** `query_objects(types=["host", "service-tcp"], cache_mode="cache")` or `search_objects(query="gw", types=["host", "gateway"], cache_mode="cache")` executes
- **THEN** the response envelope `cache_age_seconds` SHALL reflect the stalest touched scope (`>= 7200` seconds) rather than only the first or last scope evaluated

### Requirement: Pre-Validation Fan-Out Quota Ordering, Unified Multi-MDS Scoping, Stalest Cache Age, and Guardrail Hardening

**ID**: REQ-MCP-016\
**Intent**: Enforce explicit fan-out quota before live domain discovery, unify multi-MDS scope resolution, report true stalest cache ages, harden error guards and staged SID/plan isolation, and fix typed `show_object` and `show_rulebase` bounds.\
**Non-goals**: `REQ-MCP-004` `group_by` asset routing in `query_objects` (tracked separately).

MCP tools SHALL charge explicit fan-out quotas before live domain pre-validation, unify multi-MDS scope validation across `search_objects` and siblings, report `min(synced_at)` stalest ages, guard error-handler cache lookups, protect staged SIDs and `plan_store`, handle typed UUID/`Cpmi*` `show_object` calls, and clamp cached `show_rulebase` paging.

#### Scenario: SCN-MCP-016-1 — Upfront fan-out quota rejection, unified multi-MDS scoping, and stalest cache_age_seconds

- **GIVEN** an oversize `cache_control(domains=...)` / `change_report(scopes=...)` fan-out, a multi-MDS `search_objects(mgmt_name=None, domain=...)` call, or multi-type/multi-domain caches with differing `synced_at` ages
- **WHEN** the MCP tool validates quota, resolves management scope, or computes `cache_age_seconds`
- **THEN** oversize fan-out SHALL fail quota checks BEFORE executing live `show-domains` pre-validation (probing failing servers at most once per call)
- **AND** `search_objects` SHALL span all configured servers when `mgmt_name` is omitted, and `cache_age_seconds` SHALL report the stalest (`min(synced_at)`) age across touched scopes, domains, and item types

#### Scenario: SCN-MCP-016-2 — Defensive error-guard lookups, staged SID redaction, and owner-fair plan_store eviction

- **GIVEN** an uninitialized cache DB during offline `api_reference` `ValidationError`, an exception during `cpcrud_staged_session`, or >256 `cpcrud_plan` calls by a second caller
- **WHEN** `mcp_tool_guard` handles the error or `cpcrud` tools manage staged SIDs and stored plans
- **THEN** `mcp_tool_guard` SHALL never leak unhandled `OperationalError` (and offline `api_reference` errors SHALL skip domain cache queries)
- **AND** `cpcrud_staged_session` SHALL register `stored_staged.sid` before execution, and `plan_store` SHALL evict same-owner entries first before cross-caller entries

#### Scenario: SCN-MCP-016-3 — Typed UUID live show_object lookups, Cpmi*/underscore type normalization, and clamped cached show_rulebase

- **GIVEN** a typed UUID `show_object(uid_or_name=<uuid>, obj_type='host')`, `obj_type='CpmiGatewayCluster'` / `'simple_gateway'`, or cached `show_rulebase(offset=-2, limit=100000)`
- **WHEN** `show_object` or `show_rulebase` executes
- **THEN** `live_show_object` SHALL send `uid` rather than `name` for UUIDs and `validate_show_object_type` SHALL normalize `Cpmi*`/underscore aliases safely
- **AND** cached `show_rulebase` SHALL clamp `offset >= 0` and `1 <= limit <= 500`

### Requirement: Accurate Tool Naming Hints, Multi-Domain Cold Upgrade, Asset Classification MCP Filters, and Peer-Safe Staged Registry

**ID**: REQ-MCP-017\
**Intent**: Keep MCP error hints accurate to consolidated tool names, evaluate multi-domain `domains` cold-cache upgrades reliably, expose asset role/platform filtering on MCP tools alongside shared list helpers, and prevent third-caller staged session exhaustion of peer callers.\
**Non-goals**: Initial MCP quota enforcement (`REQ-MCP-016`) or HMAC plan verification (`REQ-MCP-009`).

MCP error hints SHALL reference `list_domains` rather than `show_domains`, `_upgrade_uninitialized_cache_mode()` SHALL evaluate multi-domain `domains` scopes, `list_assets`/`query_objects` SHALL expose role/platform classification filters alongside shared typed-list execution, and `staged_session_store` SHALL protect single-session peers.

#### Scenario: SCN-MCP-017-1 — Accurate list_domains guidance, multi-domain cold-cache upgrade, asset role/platform MCP filters, and owner-fair staged session capacity

- **GIVEN** empty cached domain errors, a multi-domain `domains` list containing an uncached domain under `cache_mode="cache"`, `list_objects`/`list_services`/`list_assets`/`query_objects` classification queries, or a saturated `staged_session_store`
- **WHEN** `format_invalid_credentials_failure()`, `_upgrade_uninitialized_cache_mode()`, object/asset tools, or `_store_staged_session()` executes
- **THEN** credential errors SHALL instruct callers to run `list_domains`, `_upgrade_uninitialized_cache_mode()` SHALL upgrade when any requested domain is cold, `list_assets` and `query_objects` SHALL filter by `roles`/`platforms` (and target flags on `query_objects`), and `_store_staged_session()` SHALL evict greedy multi-slot owners first or discard and fail cleanly rather than evicting single-session peers

### Requirement: Bounded MCP Report Scopes, Atomic Multi-Domain Staging, and Live Asset Filtering

**ID**: REQ-MCP-018\
**Intent**: Close MCP quota-amplification, caller-supplied session injection, multi-domain staged session leaks, and silent filter drops on live asset queries.\
**Non-goals**: Changing MCP bearer authentication middleware or HMAC plan token signing (`REQ-MCP-009`).

MCP `change_report` MUST cap total `session_uids`, charge live quota proportionally, and strip caller-supplied `owned_sessions` entries. Multi-domain `cpcrud_apply` staging MUST verify or roll back capacity atomically without self-evicting sibling domains or leaking unstored sessions, and `list_assets(..., cache_mode="live")` MUST honor `types`, `roles`, `platforms`, `parent`, and `filter`.

#### Scenario: SCN-MCP-018-1 — Bounded session_uids quota and sanitized change_report scopes

- **GIVEN** an MCP `change_report` request specifying many `session_uids` or caller-supplied `owned_sessions` entries in `scopes`
- **WHEN** MCP validates arguments, charges live quota, and builds `SessionScope` inputs
- **THEN** `change_report` SHALL reject requests exceeding the `session_uids` cap and charge live quota proportionally to requested session/scope fan-out
- **AND** untrusted caller-supplied `owned_sessions` (`sid`/`server_ip`) SHALL be stripped before `collect_change_report()` runs

#### Scenario: SCN-MCP-018-2 — Atomic multi-domain cpcrud_apply staging and live list_assets filtering

- **GIVEN** a multi-domain `cpcrud_apply(no_publish=True, keep_session=True)` hitting `staged_session_store` capacity limits, or a `list_assets(..., cache_mode="live")` call with `types`, `roles`, `platforms`, `parent`, or `filter`
- **WHEN** MCP registers staged sessions or executes `list_assets` in `live` mode
- **THEN** `cpcrud_apply` SHALL pre-check or atomically roll back all staged sessions in the batch using shielded eviction without self-evicting sibling domains
- **AND** `list_assets(..., cache_mode="live")` SHALL filter live hydrated assets locally by all supplied filter arguments

### Requirement: Scope-Deduplicated Quota Accounting, Full Live Filtering, and Serialized Staged Store

**ID**: REQ-MCP-019\
**Intent**: Close cross-scope quota amplification, silent live-filter drops, premature probe suppression, and async staged-store TOCTOU races.\
**Non-goals**: Changing MCP bearer auth verification (`REQ-MCP-002`).

`change_report` MUST deduplicate sessions by `(mgmt, domain, session_uid)` and validate `scopes` before fan-out quota charges, rolling back pre-charged slots on upfront cap errors. `list_objects`/`list_services` MUST deduplicate/cap `types`, charge proportional live quota, and honor `names`/`uids` in `live` mode; `list_assets(..., cache_mode="live")` MUST query `details_level="full"`. Probe tracking MUST mark servers only on live refresh, and staged-store operations MUST be lock-serialized.

#### Scenario: SCN-MCP-019-1 — change_report and list_objects/list_services prevent quota amplification and slot leaks

- **GIVEN** an MCP `change_report` request reusing 30 `session_uids` across 20 scopes or exceeding `len(scopes) > 20`, or a `list_objects` live request with repeated or many `types`
- **WHEN** MCP validates arguments and charges live quota
- **THEN** `change_report` SHALL count unique `(mgmt, domain, session_uid)` targets, reject `len(scopes) > 20` before charging fan-out quota, and roll back pre-charged slots on upfront cap errors
- **AND** `list_objects`/`list_services` SHALL deduplicate/cap `types` and charge live quota proportional to live backend types queried

#### Scenario: SCN-MCP-019-2 — Live filters honor names/uids/full-details and probe tracking refreshes on miss

- **GIVEN** a multi-domain request where the first domain hits cache and the second misses, or live calls to `list_assets`, `list_objects`, and `list_services` with filter parameters
- **WHEN** MCP executes domain pre-validation or live collection tools
- **THEN** the first cache hit SHALL NOT suppress the one-time `show-domains` refresh on the subsequent cache miss
- **AND** live `list_assets` SHALL fetch `details_level="full"` before local projection, and live `list_objects`/`list_services` SHALL filter by `names` and `uids`

#### Scenario: SCN-MCP-019-3 — Async staged_session_store eviction and cpcrud_staged_session are serialized

- **GIVEN** concurrent `cpcrud_apply(..., no_publish=True, keep_session=True)` calls at capacity or concurrent `cpcrud_staged_session` calls on the same key
- **WHEN** MCP updates `staged_session_store` and `plan_store`
- **THEN** capacity checks, eviction selection, and slot reservation SHALL execute atomically without `MAX_STORED_PLANS` overflow or `KeyError`
- **AND** `plan_store` / `last_report_by_caller` SHALL only be written after staging succeeds, and concurrent operations on an in-flight staged key SHALL be rejected

### Requirement: Pre-Validation Quota Enforcement, Global Smart Quota Accounting, Dynamic Rulebase Discovery, and Paginated Live Collections

**ID**: REQ-MCP-020\
**Intent**: Close MCP live quota bypasses before domain validation and on include_global=True smart calls, enable domain-omitted show_rulebase discovery/sync, and paginate live object/service lookups.\
**Non-goals**: Changing configured `general_tool_rate_limit_per_minute` or `live_tool_rate_limit_per_minute` defaults (`REQ-MCP-012`).

MCP `list_objects` and `list_services` MUST enforce type caps (`<= 20`) and live fan-out quotas before live domain refresh, and `cache_control` MUST deduplicate domains and roll back quota on `> 50` domains. Smart quota checks MUST include `'Global'` when `include_global=True`. `show_rulebase` MUST resolve domains dynamically when `domain` is omitted, and live `list_objects` / `list_services` MUST paginate via `api_query()` for `names`/`uids` or multi-type queries.

#### Scenario: SCN-MCP-020-1 — Upfront caps precede live domain refresh and include_global=True smart calls charge exhausted live quota

- **GIVEN** a cold DB or a cache where local domains are warm while `'Global'` is cold and `live` quota is exhausted
- **WHEN** a caller invokes `list_objects` with `> 20` types / `live` quota overflow, `cache_control` with `> 50` domains, or `list_objects(..., include_global=True, cache_mode="smart")`
- **THEN** `list_objects` SHALL reject before executing live `show-domains`, `cache_control` SHALL roll back pre-charged quota, and `include_global=True` smart calls SHALL enforce `live` quota for cold `'Global'`

#### Scenario: SCN-MCP-020-2 — Domain-omitted show_rulebase resolves real domains and live collections paginate cleanly

- **GIVEN** cached or cold domains on an MDSM or single-domain SmartCenter and a domain with `> 500` objects
- **WHEN** `show_rulebase()` is called with `domain=None` (catalog or package/layer mode) or `list_objects(..., cache_mode="live")` queries `names`/`uids` or multiple types
- **THEN** `show_rulebase()` SHALL discover real domains or resolve the target package/layer domain without querying nonexistent `"default"`
- **AND** live `list_objects` / `list_services` SHALL paginate via `api_query()` so objects past index 500 and multi-type offset pages are returned accurately

### Requirement: Host-Mode Principal Binding, Catalog Quota Parity, Logout Cleanup, and Single-Process Contract

**ID**: REQ-MCP-021\
**Intent**: Prevent cross-tenant principal misattribution in `auth_mode="host"` ASGI apps, eliminate silent live-flag drops and uncharged/overcharged quota edges, stop dedicated session leaks on failed `logout` calls, and formalize single-process state boundaries.\
**Non-goals**: Base MCP bearer authentication (`REQ-MCP-001`) or per-client quota bucket limits (`REQ-MCP-012`).

In `auth_mode="host"`, `create_asgi_app()` SHALL default to `stateless_http=True`, reject `stateless_http=False` unless `allow_stateful_host_auth=True`, and reject unbound HTTP `UserContext` requests with `401`. `show_rulebase` catalog mode SHALL report ignored live-only flags and roll back unused live quota; `get_known_domain_names(refresh_if_empty=True)` SHALL charge live quota internally; failed `api_call("logout")` SHALL still run `logout_sid()`.

#### Scenario: SCN-MCP-021-1 — Host-mode ASGI defaults to stateless_http=True and preserves per-request principal attribution

- **GIVEN** an ASGI application created via `create_asgi_app(auth_mode="host")` behind host authentication middleware binding different `UserContext` principals per HTTP request
- **WHEN** two distinct principals invoke MCP tools over the endpoint, OR a caller explicitly passes `stateless_http=False` without `allow_stateful_host_auth=True`
- **THEN** default `auth_mode="host"` SHALL run with `stateless_http=True` so each request attributes quotas and CPCRUD ownership to its own `UserContext` principal rather than an initialize-time principal
- **AND** explicit `stateless_http=False` with `auth_mode="host"` SHALL raise `ConfigurationError` unless `allow_stateful_host_auth=True` is configured

#### Scenario: SCN-MCP-021-2 — show_rulebase catalog mode emits live-flag hint with warm-cache quota rollback and domain-miss helper charges live quota

- **GIVEN** a warm rulebase cache where `show_rulebase` is invoked without `package` or `layer` alongside live-only flags (e.g., `show_hits=True`), OR `get_known_domain_names(..., refresh_if_empty=True)` triggers a cold force domain refresh inside an active tool guard
- **WHEN** the tool and helper execute
- **THEN** `show_rulebase` SHALL return the cached catalog with an explicit `hint_message` explaining that live-only flags were ignored and SHALL roll back the unused live-quota slot when no live sync occurred
- **AND** `get_known_domain_names(refresh_if_empty=True)` SHALL invoke `consume_live_quota_if_needed()` internally before triggering `client.get_domains(cache_mode="force")`

#### Scenario: SCN-MCP-021-3 — Failed mutating api_call logout still cleans up its dedicated session and cross-worker plan rejection clarifies process-local scope

- **GIVEN** a write-enabled MCP server executing `api_call("logout")` where the command returns `success=False` or raises an exception, OR `_resolve_verified_plan()` rejecting a plan signed by another process/restart
- **WHEN** the handler unwinds or rejects the plan
- **THEN** `api_call("logout")` SHALL still execute shielded `logout_sid()` on failure or exception rather than leaking the dedicated session
- **AND** `_resolve_verified_plan()` rejection text and MCP documentation SHALL state clearly that CPCRUD plan HMAC keys, staged registries, and tool quotas are process-local (single-worker deployment contract)

### Requirement: Force-Mode Fan-Out Quotas, Warm Global Isolation, Staged Cancellation Safety, and Quota-Preserving Eviction

**ID**: REQ-MCP-022\
**Intent**: Close MCP force-mode quota/cap bypasses, false Global staleness charges, pre-ownership live domain leaks, staged key leaks, and quota eviction resets.\
**Non-goals**: Changing MCP tool signatures or introducing distributed cross-process MCP quota storage.

Force-mode MCP collection and search tools SHALL enforce proportional multi-server, multi-domain, and multi-type live quota and list caps, warm `include_global=False` calls SHALL ignore stale `Global` sync states, staged-session validation SHALL reject foreign UIDs without live API calls, and MCP quota/staged cleanup SHALL preserve in-window rate limits and clear in-flight keys on cancellation.

#### Scenario: SCN-MCP-022-1 — Force-mode MCP collection and search tools enforce proportional multi-server, multi-domain, and multi-type live quota and list caps

- **GIVEN** an authenticated MCP caller invoking `list_objects`, `list_services`, `list_assets`, `search_objects`, `query_objects`, or `locate_gateways` with `cache_mode="force"` (or `"live"` mapped to force-refresh)
- **WHEN** multiple servers, domains, or types are targeted or explicit lists exceed `domains <= 50` / `types <= 20`
- **THEN** excessive explicit lists SHALL fail closed with `ToolFailure` before consuming quota and proportional fan-out live quota SHALL be charged across servers, domains, and types

#### Scenario: SCN-MCP-022-2 — Warm include_global=False MCP calls ignore stale Global sync state and staged session validation rejects foreign UIDs without live API calls

- **GIVEN** fresh local domains alongside a stale `Global` slice during warm `include_global=False` queries, or an unregistered/cross-caller `session_uid` passed to `cpcrud_staged_session`
- **WHEN** `list_objects(cache_mode="smart")` or `cpcrud_staged_session()` executes
- **THEN** warm `include_global=False` hits SHALL NOT consume live quota or report `Global` staleness in `cache_age_seconds`
- **AND** `cpcrud_staged_session()` SHALL reject unregistered or cross-caller `session_uid` values before performing any live `show-domains` API call

#### Scenario: SCN-MCP-022-3 — Staged-session cancellation clears in-flight keys, live show_object avoids name-as-uid payloads, and quota eviction preserves active in-window rate limits

- **GIVEN** cancellation during `cpcrud_staged_session`, a non-UUID name passed to live `show_object`, or client-ID churn beyond `max_tracked_clients` within one rate-limit window
- **WHEN** cleanup runs, `show_object` resolves the live lookup, or the quota tracker reaches capacity
- **THEN** `in_flight_staged_keys` SHALL be cleared even if cancellation occurs before lock re-acquisition
- **AND** `show_object` SHALL route name lookups through name-capable commands or fail closed before charging live quota, while quota capacity eviction SHALL evict only idle buckets and reject unknown clients with `rate_limit_exceeded` once all tracked buckets hold active consumption

### Requirement: Staged-Session Registration Cancellation Safety, Host-Mode Unbound Rejection, and Registry Modularity

**ID**: REQ-MCP-023\
**Intent**: Prevent orphaned server sessions when `cpcrud_apply` cancels during staged registration or eviction, enforce fail-closed ASGI principal binding in `auth_mode="host"`, and centralize CPCRUD registry and SID-redaction helpers.\
**Non-goals**: Changing direct in-process `create_mcp_server` `"anonymous"` fallback (`REQ-MCP-012`) or cross-process distributed state (`REQ-MCP-021`).

`cpcrud_apply(no_publish=True, keep_session=True)` SHALL shield new-batch rollback and every popped eviction/capacity discard against `CancelledError` and `ServerIdentityError`, `create_asgi_app(auth_mode="host")` SHALL return HTTP `401` when `UserContext` has neither `client_id` nor `user_id`, and docs SHALL omit `verify-policy` from read-only examples.

#### Scenario: SCN-MCP-023-1 — Cancellation or ServerIdentityError during staged registration or eviction discards all affected server sessions

- **GIVEN** `staged_session_store` at `MAX_STORED_PLANS` or contended `staged_store_lock` when `cpcrud_apply(no_publish=True, keep_session=True)` completes `apply()`
- **WHEN** the caller is cancelled or hits `ServerIdentityError` while waiting on the lock or mid-way through popped eviction/cap-error discards
- **THEN** every newly created or popped staged session SHALL be discarded via shielded cleanup rather than remaining open and unregistered on the management server

#### Scenario: SCN-MCP-023-2 — Host-mode ASGI app fails closed with 401 when UserContext is unbound while direct in-process calls retain fallback

- **GIVEN** `create_asgi_app(auth_mode="host")` receiving an HTTP request where enclosing middleware failed to bind `UserContext` (`client_id=None, user_id=None`)
- **WHEN** the ASGI app processes the MCP endpoint request
- **THEN** it SHALL return HTTP `401` before executing any MCP tool rather than merging callers under `"anonymous"`
- **AND** direct in-process `create_mcp_server` / `mcp_tool_guard` callers without HTTP transport SHALL continue defaulting to `"anonymous"`, while `docs/mcp/index.md` omits `verify-policy` from read-only `api_call` examples

### Requirement: MCP Cache Refresh Type Quota, Rulebase Quota Retention, and Non-UUID Generic-Object Lookup

**ID**: REQ-MCP-024\
**Intent**: Prevent unbounded `types` fan-out in `cache_control(action="refresh")`, prevent `show_rulebase` from refunding quota after executing live `show-domains` or DB queries, and fix non-UUID `generic-object` live lookups.\
**Non-goals**: Changing `cache_control` default implicit-type `type_count=1` batching when `types=None` (`REQ-MCP-014`).

`cache_control(action="refresh")` SHALL normalize/deduplicate explicit `types`, enforce `types` fan-out caps before execution, and charge `type_count=len(normalized_types)` proportional live quota; `show_rulebase` SHALL retain `general` quota on DB reads and `live` quota whenever `live_domain_refresh` executed; and `live_show_object()` SHALL route non-UUID `obj_type="generic-object"` queries through `show-generic-objects(name=...)`.

#### Scenario: SCN-MCP-024-1 — cache_control(action="refresh") enforces explicit types caps and type_count live quota

- **GIVEN** an MCP caller invoking `cache_control(action="refresh", scope="objects", types=[...])` with more than 20 explicit types or multiple normalized object types
- **WHEN** `cache_control` validates inputs and accounts live quota
- **THEN** exceeding the explicit `types` cap SHALL be rejected upfront before remote API calls
- **AND** valid explicit `types` lists SHALL be charged proportionally by `type_count=len(normalized_types)` (while `types=None` preserves `type_count=1`)

#### Scenario: SCN-MCP-024-2 — show_rulebase preserves live quota on live domain refresh and general quota on DB queries

- **GIVEN** an MCP caller invoking `show_rulebase` where `live_domain_refresh` runs `show-domains` or local DB rulebase queries execute
- **WHEN** `show_rulebase` reaches its quota accounting exit paths
- **THEN** `show_rulebase` SHALL NOT call full `rollback_active_quota_if_needed()` and SHALL only refund `live_only=True` when `not live_domain_refresh`

#### Scenario: SCN-MCP-024-3 — live_show_object routes non-UUID generic-object lookups via show-generic-objects

- **GIVEN** an MCP caller invoking `show_object(name="my_generic_obj", obj_type="generic-object")` (or `live_show_object` with non-UUID identifier and `obj_type="generic-object"`)
- **WHEN** `live_show_object()` queries Check Point Management API
- **THEN** it SHALL call `show-generic-objects` with `filter`/`name` lookup instead of `show-generic-object(name=...)` while keeping `show-generic-object(uid=...)` for UUID queries


---

### OpenSpec Capability: `rulebase-and-numbering` (`openspec/specs/rulebase-and-numbering/spec.md`)

# Rulebase Introspection, Caching, and Numbering Specification

## Purpose

Defines multi-domain rulebase snapshot caching (`RulebaseRefreshService`, `DomainSyncCoordinator`), continuity-verified rulebase pagination (`fetch_paged_rulebase`), SmartConsole-accurate hierarchical rule numbering (`CachedRulebaseSource`, `number_package_rulebase`, `number_layer_rulebase`), and package/layer introspection APIs (`get_policy_packages`, `get_package_rulebase`, `get_layer_rulebase`, `locate_rules`, `filter_rulebase`).

## Requirements

### Requirement: Session-Aware Atomic Rulebase Snapshot Refresh

**ID**: REQ-RULE-001\
**Intent**: Keep cached domain rulebases internally consistent and protected against dirty-session reads or partial writes.\
**Non-goals**: Lightweight package-only or single-package synchronization slices (`REQ-RULE-002`, `REQ-RULE-003`).

`RulebaseRefreshService` (`refresh_rulebases`, `stream_refresh_rulebases`) SHALL refresh a domain's `arodonata_rulebase_*` snapshot and `arodonata_domain_sync_state` (`scope="rulebase"`) in one atomic transaction under a per-domain distributed lock with heartbeat renewal, tracking freshness via the last published session UID and preserving `last_published_at=None` for never-published domains.

#### Scenario: SCN-RULE-001-1 — Refusal to refresh when shared session is dirty

- **GIVEN** a domain whose shared API session holds unpublished changes or locks (`number-of-published-changes` / `locks` non-zero) or where `show-session` fails
- **WHEN** `refresh_rulebases` runs for that domain
- **THEN** the refresh SHALL refuse to proceed (failing closed on `show-session` error) and preserve any existing cached rulebase snapshot
- **AND** `arodonata_domain_sync_state.status` (`scope="rulebase"`) SHALL be recorded as `"failed"` with `sid`-redacted `last_error`

#### Scenario: SCN-RULE-001-2 — Complete traversal of packages, ordered layers, inline layers, and global placeholders

- **GIVEN** a clean domain session under a renewed per-domain distributed lock
- **WHEN** `refresh_rulebases` fetches the domain's rulebases
- **THEN** it SHALL fetch `show-packages`, the NAT rulebase of every package with `nat-policy`, and every access, HTTPS, and threat layer reachable from packages, layer listings, or inline-layer references
- **AND** for any global layer containing a domain `place-holder`, it SHALL query the global layer with `package` context to resolve the parent rule and nested domain layer
- **AND** it SHALL replace the domain's rows across `arodonata_rulebase_*` and update `arodonata_domain_sync_state` in a single atomic transaction

#### Scenario: SCN-RULE-001-3 — Rulebase pager merges split sections across page boundaries

- **GIVEN** Check Point `show-*-rulebase` pagination in chunks of up to 100 rules where a `rulebase-section` header repeats across consecutive pages
- **WHEN** `fetch_paged_rulebase()` fetches the rulebase
- **THEN** it SHALL merge the split section into a single section entry containing all of its rules in order
- **AND** it SHALL recover empty trailing sections

### Requirement: Lightweight Policy Package Catalog Synchronization

**ID**: REQ-RULE-002\
**Intent**: Allow fast listing of policy packages without downloading full domain rulebases.\
**Non-goals**: Synchronizing rulebase layers or rules (`REQ-RULE-001`, `REQ-RULE-003`).

The rulebase service SHALL synchronize and return policy package metadata (`get_policy_packages`, `refresh_policy_packages`) using a package-only synchronization slice (`scope="rulebase"`, `item_type="packages"`) when the full domain rulebase snapshot (`item_type="*"`) is not yet fresh, querying `show-packages` without downloading NAT, HTTPS, threat-prevention, or access rulebases.

#### Scenario: SCN-RULE-002-1 — Cold-cache get_policy_packages queries show-packages without fetching rulebases

- **GIVEN** a domain whose `scope="rulebase"` cache has neither a fresh `"*"` snapshot nor a fresh `"packages"` slice
- **WHEN** `get_policy_packages(mgmt_name, domain_name, cache_mode="smart")` runs
- **THEN** the system SHALL verify the shared session is clean under the domain lock and fetch `show-packages`
- **AND** it SHALL atomically replace package-catalog metadata and update `item_type="packages"` sync state without stamping `item_type="*"`
- **AND** it SHALL execute zero `show-access-rulebase`, `show-nat-rulebase`, `show-https-rulebase`, or `show-threat-rulebase` calls

#### Scenario: SCN-RULE-002-2 — Fresh full rulebase snapshot satisfies get_policy_packages from cache

- **GIVEN** a domain whose full `scope="rulebase"`, `item_type="*"` snapshot already matches the domain's published session head
- **WHEN** `get_policy_packages(mgmt_name, domain_name, cache_mode="smart")` runs
- **THEN** the system SHALL return the cached `PolicyPackageInfo` list without issuing `show-packages` again

### Requirement: Targeted Single-Package Rulebase Synchronization

**ID**: REQ-RULE-003\
**Intent**: Avoid downloading unrelated policy packages and rulebases when inspecting one target package.\
**Non-goals**: Cross-package full-domain `locate_rules` indexing (`REQ-RULE-001`, `REQ-RULE-004`).

When `get_package_rulebase` or `refresh_package_rulebase` runs with `cache_mode != "cache"` without a fresh `item_type="*"` snapshot, it SHALL evaluate slice-scoped invalidation (`scope="rulebase"`, `item_type="package:<rulebase_type>:<package_uid>"`, `synced_at`), honor `cache_ttl` once synced, and sync only the target package catalog and reachable layers.

#### Scenario: SCN-RULE-003-1 — Cold-cache access rulebase read for one package skips NAT, HTTPS, Threat, and sibling packages

- **GIVEN** a domain containing multiple policy packages, NAT policies, HTTPS layers, threat layers, and standalone layers
- **WHEN** `get_package_rulebase(mgmt_name, domain_name, package="Branch_Pkg", rulebase_type="access", cache_mode="smart")` runs
- **THEN** the system SHALL fetch only package metadata, the ordered access layers of `"Branch_Pkg"`, any Global placeholder expansion in `"Branch_Pkg"` context, and referenced inline access sub-layers
- **AND** it SHALL persist those layers and record `item_type="package:access:<package_uid>"` without stamping `item_type="*"`
- **AND** it SHALL return SmartConsole-numbered sections and rules identical to a full domain snapshot

#### Scenario: SCN-RULE-003-2 — Locate rules still requires or triggers full domain rulebase snapshot

- **GIVEN** a domain where only a targeted `item_type="package:access:<package_uid>"` slice is cached
- **WHEN** `locate_rules(mgmt_name, domain_name, ...)` or `refresh_rulebases(...)` runs
- **THEN** the system SHALL treat `item_type="*"` as unsynced until a full domain rulebase snapshot completes so cross-package rule location never omits sibling packages

#### Scenario: SCN-RULE-003-3 — Single-package rulebase refresh honors cache_ttl once domain invalidation is satisfied

- **GIVEN** a domain previously marked invalidated via `invalidate_domain(mgmt_name, domain)` followed by a completed `refresh_package_rulebase(..., package="Branch_Pkg", rulebase_type="access")`
- **WHEN** a subsequent `refresh_package_rulebase` runs within `cache_ttl` in `"smart"` or `"smart-fast"` mode for that same package slice
- **THEN** invalidation checking SHALL compare the target `(scope="rulebase", item_type="package:access:<package_uid>")` `synced_at` timestamp instead of treating domain invalidation as permanent
- **AND** the refresh SHALL honor `cache_ttl` and skip remote rulebase probes until `cache_ttl` expires or a newer invalidation occurs

### Requirement: SmartConsole-Identical Hierarchical Rule Numbering

**ID**: REQ-RULE-004\
**Intent**: Produce SmartConsole-exact rule numbers and cross-package positions from cached snapshots.\
**Non-goals**: Fetching rulebases from Check Point (`REQ-RULE-001`..`REQ-RULE-003`) or filtering rules (`REQ-RULE-005`).

`arodonata.rulebase` (`CachedRulebaseSource`, `number_package_rulebase`, `number_layer_rulebase`) SHALL compute hierarchical rule and section numbers (`1`, `2`, `2.1`, `2.2.1`, section ranges `2.1-2.2`, or `No Rules`) dynamically from the domain's cached rulebase snapshot so that numbers match SmartConsole display both in package context (`get_package_rulebase`) and standalone layer context (`get_layer_rulebase`).

#### Scenario: SCN-RULE-004-1 — Package rulebase numbering expands global placeholders and inline layers

- **GIVEN** a policy package whose rulebase includes a Global layer with a `place-holder` and rules calling inline layers
- **WHEN** `get_package_rulebase(mgmt_name, domain_name, package, rulebase_type="access")` is called
- **THEN** the returned `PackageRulebase` SHALL number top-level rules sequentially (`1`, `2`, ...)
- **AND** it SHALL expand the domain layer under the global placeholder's parent rule with dotted numbers (`2.1`, `2.2`, ...)
- **AND** it SHALL expand inline layers beneath their calling rule (`2.2.1`, ...)

#### Scenario: SCN-RULE-004-2 — Locate rules across all packages and layers of a domain

- **WHEN** `locate_rules(mgmt_name, domain_name, rule_uids=[...], layer_uids=[...])` is called
- **THEN** it SHALL return `RuleLocations` mapping each rule UID to all of its SmartConsole positions across packages and layers
- **AND** it SHALL map each layer UID to its numbering prefixes (`""`, `"2."`, `"2.2."`) along with `snapshot_session_uid`, `snapshot_published_at`, and sync status

#### Scenario: SCN-RULE-004-3 — Automatic domain resolution and ambiguity error for domainless calls

- **WHEN** `get_package_rulebase` or `get_layer_rulebase` is called with `domain_name=None` or `""`
- **THEN** the client SHALL resolve the unique cached domain containing that package or layer (or the sole cached domain on an SMS)
- **AND** if multiple cached domains contain a matching name or UID, it SHALL raise `AmbiguousLayerName` listing all `(domain, uid)` candidates

### Requirement: Local Rulebase Filtering and CPCRUD Rule Export

**ID**: REQ-RULE-005\
**Intent**: Search cached rulebases offline with transitive group expansion and export matched rules directly into CPCRUD templates.\
**Non-goals**: Planning or applying CPCRUD rule mutations against Check Point (`REQ-CPCRUD-008`, `REQ-CPCRUD-009`).

`filter_rulebase()` and `rule_to_cpcrud_operation()` SHALL evaluate search/filter queries locally against cached rulebases (`PackageRulebase` or `NumberedLayerRulebase`) with transitive object/service group expansion and convert matched access, NAT, HTTPS, and threat-prevention rules into schema-valid `cpcrud` operation dictionaries (`output_format="cpcrud"`).

#### Scenario: SCN-RULE-005-1 — Convert matched access and NAT rules into valid CPCRUD operations

- **WHEN** `rule_to_cpcrud_operation(rule)` or `filter_rulebase(..., output_format="cpcrud")` is called on a cached `AccessRuleEntry`, `NatRuleEntry`, `HttpsRuleEntry`, or `ThreatRuleEntry`
- **THEN** it SHALL return a flat operation dictionary (`operation`, `type`, `layer` or `package`, `uid`, `name`, `source`/`destination`/`service` or NAT `original-*`/`translated-*` keys) compatible with `CPCRUDService.validate({"operations": [...]})`
- **AND** it SHALL normalize Check Point NAT `"Original"` and `"Any"` sentinel UIDs

### Requirement: Public Rulebase Numbering and Formatting Helper Exports

**ID**: REQ-RULE-006\
**Intent**: Export pure rulebase filtering, SmartConsole formatting, policy-package extraction, and standalone snapshot helpers cleanly under `arodonata.rulebase`.\
**Non-goals**: Coordinator-synchronized database persistence (`REQ-RULE-002`, `REQ-RULE-003`).

`arodonata.rulebase` SHALL export `filter_numbered_rulebase`, `format_rules_markdown`, `format_rules_model_friendly`, `extract_policy_packages`, and `collect_domain_rulebase_snapshot` alongside model and numbering primitives so downstream tools and custom adapters can format and inspect snapshots offline.

#### Scenario: SCN-RULE-006-1 — Public rulebase formatting and package extraction helpers work standalone on snapshot objects

- **WHEN** callers invoke `extract_policy_packages()`, `filter_numbered_rulebase()`, `format_rules_markdown()`, `format_rules_model_friendly()`, or `collect_domain_rulebase_snapshot()` from `arodonata.rulebase`
- **THEN** `extract_policy_packages` SHALL extract `PolicyPackageInfo` entries from a domain snapshot
- **AND** `filter_numbered_rulebase`, `format_rules_markdown`, and `format_rules_model_friendly` SHALL render filtered rules deterministically offline

### Requirement: Complete Layer Pagination, Advancing Zero-Rule Pages, and Prefix Continuity

**ID**: REQ-RULE-007\
**Intent**: Prevent silent rulebase snapshot truncation from unpaginated layer listings, zero-rule advancing pages, or missing post-fetch completeness checks.\
**Non-goals**: Base SmartConsole hierarchical numbering (`REQ-RULE-004`) or local filtering (`REQ-RULE-005`).

Rulebase synchronization SHALL paginate `show-access-layers`, `show-https-layers`, and `show-threat-layers` via `api_query`, continue rulebase paging across zero-rule advancing pages (`to > offset`), fail closed if collected rule count is less than `total_reported` before committing `status="ok"`, unify synthetic fallback UIDs, and record layer prefixes for empty or name-keyed layers.

#### Scenario: SCN-RULE-007-1 — Paginated layer discovery and zero-rule advancing pages never truncate snapshots

- **GIVEN** a domain with more than 50 standalone layers OR a rulebase page where `data["to"] > offset` returns zero rules (e.g., empty sections) before `total_reported`
- **WHEN** `refresh_rulebases()` or `fetch_paged_rulebase()` executes
- **THEN** layer discovery SHALL paginate all layers via `api_query` and rulebase paging SHALL continue across zero-rule advancing pages without the `' blade'` typo or diverging fallback UIDs
- **AND** if upstream pagination stops short of `total_reported`, rulebase refresh SHALL raise an error and record `status="failed"` rather than committing a truncated snapshot as `"ok"`

#### Scenario: SCN-RULE-007-2 — Empty inline/placeholder layers and layer-name lookups preserve prefix locations

- **GIVEN** an inline layer or Global-placeholder-embedded domain layer with zero child rules, OR a `show-changes` entry keyed by layer name instead of UID
- **WHEN** SmartConsole rulebase numbering and placement resolve layer prefixes
- **THEN** `LayerPrefixLocation` entries SHALL still be recorded for empty inline/placeholder layers and indexed under requested layer-name keys

### Requirement: Precomputed Group and Pattern Index for Rulebase Filtering

**ID**: REQ-RULE-008\
**Intent**: Eliminate quadratic `O(R * T * (|O| + |S|))` group-graph rebuilding and IP/CIDR re-parsing on the event loop during local rulebase filtering.\
**Non-goals**: Remote Check Point server-side rulebase search or SmartConsole rule numbering rules (`REQ-RULE-004`).

`filter_numbered_rulebase` SHALL precompute query IP/CIDR tokens, object and service `reverse_parents` membership graphs, and per-token matching identifier sets once per invocation and reuse them across all evaluated rules while preserving identical match results for both `filter_numbered_rulebase` and direct `rule_matches_filter` callers.

#### Scenario: SCN-RULE-008-1 — Precomputed rulebase filter index preserves exact match parity in linear group-graph time

- **GIVEN** a numbered rulebase with nested object/service groups and IP/CIDR or name filter tokens
- **WHEN** `filter_numbered_rulebase()` evaluates all rules alongside direct `rule_matches_filter()` calls on individual rules
- **THEN** `filter_numbered_rulebase()` SHALL build the object and service membership graphs at most once rather than per rule
- **AND** matched rule UIDs and ordering SHALL match direct `rule_matches_filter()` evaluation identically across nested group, IP, CIDR, range, and wildcard tokens

### Requirement: Fail-Closed Rulebase Snapshot Collection, Bounded Drift-Safe Paging, and Empty Embedded Layer Prefix Continuity

**ID**: REQ-RULE-009\
**Intent**: Prevent rulebase collection from committing truncated 50-item fallbacks as `"ok"`, bound pagination against infinite loops and `total` drift, unify fallback UIDs, and preserve package prefixes for empty embedded layers.\
**Non-goals**: Hierarchical SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase snapshot collection SHALL fail closed on `paging_inconsistent` and non-RBAC errors without 50-item unpaginated fallbacks (recording RBAC-denied listing commands visibly while treating RBAC-denied listings as authoritative empty slices for the read identity), bound `fetch_paged_rulebase` against infinite loops and `total` drift, emit consistent synthetic fallback UIDs, and preserve package prefixes for empty embedded layers.

#### Scenario: SCN-RULE-009-1 — Fail-closed paging_inconsistent handling, bounded pagination, and total drift detection

- **GIVEN** a domain with >50 packages/layers encountering `paging_inconsistent` or API errors, or a layer page stream with omitted `total`, repeated UIDs, or mid-fetch `total` growth
- **WHEN** `collect_domain_rulebase_snapshot()` or `fetch_paged_rulebase()` executes
- **THEN** `collect_domain_rulebase_snapshot()` SHALL raise rather than committing truncated/empty 50-item fallback caches as `status="ok"`
- **AND** `fetch_paged_rulebase()` SHALL enforce `max_pages` and zero-new-rule bounds and fail or restart on mid-fetch `total` discontinuities

#### Scenario: SCN-RULE-009-2 — Unified synthetic fallback rule UIDs and empty Global-placeholder / inline layer prefixes

- **GIVEN** a section mixing real-UID and missing-UID rules or a package referencing an empty Global-placeholder domain layer or unnamed empty inline layer
- **WHEN** `fetch_paged_rulebase()` parses rules/sections or `locate_rules_in_snapshot()` indexes layer prefixes
- **THEN** `sec.rule_uids` SHALL match parsed rule UIDs identically across rulebase types, and `locate_rules_in_snapshot()` SHALL emit the package prefix (`"2."`) without duplicate standalone `prefix=""` entries

### Requirement: Case-Consistent Rulebase Lookup, Placeholder Precedence, and Decomposed Pagination

**ID**: REQ-RULE-010\
**Intent**: Eliminate empty rulebase loads caused by case mismatches, misattributed empty Global-placeholder layers, and monolithic pagination state bugs.\
**Non-goals**: Altering Check Point SmartConsole hierarchical numbering syntax or rulebase cache table schemas.

Rulebase loading and numbering MUST apply exact-match-first with case-insensitive fallback consistently across package and layer names. Global-placeholder domain layer attribution MUST take precedence over inline layer attribution on placeholder rules, and `fetch_paged_rulebase()` MUST isolate page accumulation and rule materialization into cohesive helpers.

#### Scenario: SCN-RULE-010-1 — Case-insensitive package/layer fallback, placeholder precedence, and pagination helpers

- **GIVEN** a mixed-case package or layer query matching cached rulebase data, a multi-package domain with an empty Global-placeholder domain layer, or a multi-page rulebase fetch experiencing mid-fetch `total` drift
- **WHEN** `get_package_rulebase()`, `get_layer_rulebase()`, prefix tracking, or `fetch_paged_rulebase()` executes
- **THEN** package and layer lookups SHALL resolve case-insensitively when exact case does not match, and empty Global-placeholder domain layers SHALL resolve via `placeholder_domain_layer_uid` before `inline_layer_uid`
- **AND** `fetch_paged_rulebase()` SHALL manage accumulator resets and typed rule materialization through dedicated internal helpers

### Requirement: UID-Guarded Layer/Package Matching, Paged Tracing, and Canonical IP Filtering

**ID**: REQ-RULE-011\
**Intent**: Prevent cross-layer contamination on empty/colliding names, restore top-level rulebase paging telemetry, and align IP/CIDR filtering.\
**Non-goals**: Changing SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase and section matching MUST fall back to name comparisons ONLY when the target name is non-empty and no conflicting UID exists (isolating Global vs. Local `'Network'` and unnamed layers). Top-level rulebase pagination MUST emit its own sanitized tracing span, and rulebase IP/CIDR filtering MUST honor `subnet_mask` and reversed range bounds identically to core IPv4 bounds.

#### Scenario: SCN-RULE-011-1 — Empty and colliding layer/package names do not contaminate numbered rulebases

- **GIVEN** two layers with colliding names (Global vs. Local `"Network"`) or empty names (`""`) and distinct UIDs
- **WHEN** `number_layer_rulebase()` or `number_package_rulebase()` numbers one layer or package
- **THEN** rules and sections from the sibling layer or package with a conflicting UID SHALL NOT be included
- **AND** package lookup resolution SHALL behave uniformly with exact-first then case-insensitive fallback across numbering, source loading, and refresh

#### Scenario: SCN-RULE-011-2 — Paged rulebase fetch emits sanitized span and filters subnet_mask/reversed ranges

- **GIVEN** a paged rulebase fetch or a rulebase IP filter query against cached network (`subnet_mask` with `mask_length4=None`) or reversed address-range objects
- **WHEN** `fetch_paged_rulebase()` or `RulebaseSource.filter_rulebase()` runs
- **THEN** `fetch_paged_rulebase()` SHALL create its own traced span with exception SID sanitization rather than mutating parent spans per page
- **AND** IP/CIDR filtering SHALL match objects using canonical `subnet_mask` and normalized range bounds

### Requirement: UID-Strict Single-Package Layer Resolution and Explicit Global Layer Classification

**ID**: REQ-RULE-012\
**Intent**: Prevent Global/Local layer name collisions and `Global*`-prefixed local layer names from corrupting single-package rulebase sync and SmartConsole numbering.\
**Non-goals**: Altering placeholder expansion offsets (`REQ-RULE-003`) or rule pagination limits (`REQ-RULE-005`).

Single-package rulebase collection MUST match embedded package layer metadata by exact UID precedence before falling back to layer name when UIDs do not conflict. Global-layer classification MUST honor explicit `is-global` booleans and explicit non-Global `domain` metadata before applying the `"global*"` name-prefix heuristic.

#### Scenario: SCN-RULE-012-1 — Single-package sync distinguishes Local and Global layers sharing the same name

- **GIVEN** a policy package containing both a Global layer and a Local layer named `"Network"` with distinct UIDs
- **WHEN** `get_package_rulebase(..., cache_mode="smart")` triggers single-package slice collection
- **THEN** resolving the Local `"Network"` layer SHALL match its own UID metadata rather than the Global `"Network"` dict
- **AND** `number_package_rulebase()` SHALL preserve the Local `"Network"` layer as a candidate local domain layer for placeholder expansion

#### Scenario: SCN-RULE-012-2 — Explicit local domain or is-global=False overrides name-prefix heuristic

- **GIVEN** a local layer named `"Global_Internet"` carrying `domain={"name": "Corp", "domain-type": "domain"}` or `is-global=False`
- **WHEN** rulebase collection classifies the layer
- **THEN** the layer SHALL be classified as local (`is_global=False`) and included in local package rulebase numbering

### Requirement: Indexed Rulebase Location, Total-Less Advancing Paging, and Missing-Package Handling

**ID**: REQ-RULE-013\
**Intent**: Eliminate quadratic/cubic snapshot rescans during rulebase location, prevent silent truncation on total-less zero-rule advancing pages, and prevent nonexistent package refreshes from stamping `status="ok"` rows keyed by raw user input.\
**Non-goals**: Base SmartConsole hierarchical numbering rules (`REQ-RULE-004`) or rulebase filtering index (`REQ-RULE-008`).

`locate_rules_in_snapshot()` SHALL build a single-pass per-call snapshot index and number only relevant packages/layers while preserving SmartConsole numbering parity. Rulebase paging SHALL continue across zero-rule advancing pages (`to > offset`) even when `total` is omitted, bounded by empty-page and page caps. `refresh_package_rulebase()` SHALL NOT stamp `status="ok"` rows keyed by raw user strings when the target package does not exist.

#### Scenario: SCN-RULE-013-1 — Indexed rulebase location preserves SmartConsole numbering without nested full-snapshot rescans

- **GIVEN** a multi-package domain rulebase snapshot containing access, HTTPS, threat, NAT, inline, and placeholder-embedded layers
- **WHEN** `locate_rules_in_snapshot()` resolves target rule UIDs
- **THEN** it SHALL pre-index layers, placeholder references, and per-layer rule lists in a single pass and return identical hierarchical `RuleLocation` results as full package numbering

#### Scenario: SCN-RULE-013-2 — Total-less rulebase pagination continues across zero-rule advancing pages within bounds

- **GIVEN** a Check Point rulebase API response sequence that omits `"total"` and returns a zero-rule page with integer `"to" > offset` followed by populated rules
- **WHEN** `fetch_paged_rulebase()` collects the layer
- **THEN** it SHALL advance to `next_offset = to` and collect subsequent rules instead of stopping early on `rules_seen_in_page < page_limit`
- **AND** consecutive empty advancing pages SHALL still terminate cleanly at `MAX_CONSECUTIVE_EMPTY_RULE_PAGES`

#### Scenario: SCN-RULE-013-3 — Nonexistent package refresh does not stamp status=ok raw-input sync state

- **GIVEN** a caller requesting `refresh_package_rulebase()` for a package name or UID absent from the domain's policy packages
- **WHEN** package resolution yields no matching `PolicyPackageInfo`
- **THEN** refresh SHALL NOT upsert a `status="ok"` row keyed by the raw user string into `arodonata_domain_sync_state`
- **AND** it SHALL report the missing package outcome clearly without masking typos as a fresh empty slice

### Requirement: IPv6 and ICMPv6 Local Rulebase Filtering

**ID**: REQ-RULE-014\
**Intent**: Allow operators to filter cached access, NAT, HTTPS, and threat rulebases locally by IPv6 addresses, IPv6 CIDRs, and ICMP/ICMPv6 protocols and types.\
**Non-goals**: Remote Check Point server-side rulebase search or SmartConsole rule numbering syntax (`REQ-RULE-004`).

Local rulebase filtering (`filter_rulebase`, `filter_numbered_rulebase`, `rule_matches_filter`) SHALL parse IPv6 addresses and IPv6 CIDRs (both unqualified and with `src:`/`source:`/`dst:`/`destination:` qualifiers), match IPv6 and dual-stack `CPObject` entries and transitive parent groups strictly within the same address family via RFC-5952 normalization, and match `service-icmp` and `service-icmp6` rules by protocol (`icmp`, `icmp6`, `icmpv6`) and type (`icmp/<type>`, `icmp6/<type>`).

#### Scenario: SCN-RULE-014-1 — Local rulebase filter matches IPv6 hosts, subnets, ranges, and dual-stack parent groups with strict AF isolation

- **GIVEN** cached access and NAT rules referencing IPv6 and dual-stack hosts, networks, address-ranges, and transitive groups alongside IPv4 rules
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` evaluates `src:2001:db8::1`, `dst:2001:db8::/32`, expanded `2001:0db8:0000::1`, or unqualified `2001:db8::5`
- **THEN** matching IPv6, dual-stack, and ancestor-group rules (including NAT `original-*`/`translated-*` cells) SHALL be returned in SmartConsole order
- **AND** IPv4 queries (such as `10.0.0.1`) SHALL NEVER match IPv6 `::/96` objects and IPv6 queries SHALL NEVER match IPv4 objects

#### Scenario: SCN-RULE-014-2 — Local rulebase filter matches service-icmp and service-icmp6 rules by protocol and ICMP type tokens

- **GIVEN** cached rules using `service-icmp` (`icmp-type=8`), `service-icmp6` (`icmp-type=128`), and `service-group` wrappers
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` evaluates `svc:icmp6`, `svc:icmpv6`, `svc:icmp6/128`, and `svc:icmp/8`
- **THEN** each filter SHALL match the corresponding direct and `service-group`-wrapped rules accurately without cross-matching `service-icmp` vs. `service-icmp6`

### Requirement: Same-Name Multi-Layer Indexing Parity and Pager SID Redaction

**ID**: REQ-RULE-015\
**Intent**: Prevent silent rule loss across same-named distinct-UID layers and eliminate bare-SID leaks from rulebase paging exceptions.\
**Non-goals**: Altering SmartConsole numbering rules or changing Check Point rulebase API payloads.

Rulebase snapshot indexing and pruning SHALL preserve every distinct-UID layer sharing a name across `layer_uids` lookups and synthetic layer registration, and rulebase paging helpers SHALL redact owned session SIDs from API error messages before raising `RuntimeError`.

#### Scenario: SCN-RULE-015-1 — Layer-name pruning and synthetic layer registration preserve all distinct-UID layers sharing a name

- **GIVEN** a rulebase snapshot with two distinct-UID layers sharing the same name (e.g., Global and Local `Network`, or two inline layers)
- **WHEN** `locate_rules_in_snapshot(layer_uids=["Network"])` or synthetic layer registration runs
- **THEN** every distinct-UID layer matching that name SHALL be indexed and retained in numbering and location outputs

#### Scenario: SCN-RULE-015-2 — Rulebase pager and collection fallback redact owned session SIDs before raising RuntimeError

- **GIVEN** a Check Point API error message echoing a bare session SID without a `sid=` prefix during `fetch_paged_rulebase()` or `list_collection_with_fallback()`
- **WHEN** the paging call raises `RuntimeError`
- **THEN** the error message SHALL have the owned session SID redacted prior to exception propagation and OpenTelemetry span recording

### Requirement: Strict Paginated Collection Without Unpaginated Fallback, Observable RBAC Denials, and Strict CPCRUD Rule Export

**ID**: REQ-RULE-016\
**Intent**: Eliminate the forbidden unpaginated `api_call` fallback in `list_collection_with_fallback()`, surface RBAC-denied rulebase listings in sync state, and prevent unsafe `"Standard"` or `access-rule` defaults during rule-to-CPCRUD export.\
**Non-goals**: Changing SmartConsole hierarchical numbering (`REQ-RULE-004`) or rulebase filter matching (`REQ-RULE-008`).

`list_collection_with_fallback()` SHALL NOT fall back to unpaginated total-unchecked `api_call` results, RBAC-denied package/layer listings SHALL record observable degraded metadata in rulebase sync state, `rule_to_cpcrud_operation()` SHALL reject/omit unknown NAT packages and `place-holder` rules, and numbering SHALL share placeholder/inline helpers.

#### Scenario: SCN-RULE-016-1 — Unpaginated api_call fallback removed and RBAC-denied listings surfaced in sync state

- **GIVEN** `api_query()` failing with `"not supported"` / `"unknown command"` during `list_collection_with_fallback()`, OR `show-https-layers` returning an RBAC permission denial during rulebase sync
- **WHEN** `list_collection_with_fallback()` or rulebase coordinator sync executes
- **THEN** `list_collection_with_fallback()` SHALL fail closed rather than returning an unpaginated first-page `api_call` slice without `total` verification
- **AND** RBAC-denied listings under `strict=False` SHALL treat the denied collection as an authoritative empty slice while recording the denied listing command in sync-state metadata

#### Scenario: SCN-RULE-016-2 — rule_to_cpcrud_operation avoids 'Standard' NAT fallback and placeholder collapse with shared numbering helpers

- **GIVEN** a NAT rule lacking package metadata or a `place-holder` access rule passed to `rule_to_cpcrud_operation()`, alongside package/layer placeholder numbering
- **WHEN** `rule_to_cpcrud_operation()` exports the rule or `numbering.py` resolves placeholder/inline layers
- **THEN** `rule_to_cpcrud_operation()` SHALL raise `ValidationError` (or omit `"package"` when absent rather than defaulting to `"Standard"`) and SHALL reject `place-holder` rules explicitly rather than emitting plain `"access-rule"`
- **AND** package and layer numbering SHALL share one placeholder domain-layer resolution helper and one inline-layer recursion helper with consistent results

### Requirement: Placeholder Expansion Opt-Out Fidelity, Non-NAT Layer Validation, and NAT UID Reference Filtering

**ID**: REQ-RULE-017\
**Intent**: Ensure `expand_placeholders=False` is never bypassed by `inline_layer_uid`, fail closed instead of guessing `"Network"` for missing non-NAT layers, and support UID-based filtering across NAT `original-*`/`translated-*` references.\
**Non-goals**: Altering default `expand_placeholders=True` numbering behavior (`REQ-RULE-003`) or requiring an external object catalog for NAT UID matching (`REQ-RULE-014`).

`number_layer_rulebase()` SHALL preserve Global `place-holder` rules unexpanded whenever `expand_placeholders=False` regardless of `inline_layer_uid`; `rule_to_cpcrud_operation()` SHALL raise `ValidationError` when a non-NAT rule lacks non-empty layer metadata; and `_rule_ref_values()` SHALL inspect `original-*` and `translated-*` NAT raw keys for UID filtering.

#### Scenario: SCN-RULE-017-1 — number_layer_rulebase respects expand_placeholders=False even with inline_layer_uid

- **GIVEN** a domain rulebase with a Global `place-holder` rule carrying `inline_layer_uid`
- **WHEN** `number_layer_rulebase(..., expand_placeholders=False)` executes
- **THEN** the `place-holder` row SHALL remain unexpanded instead of recursively expanding domain inline-layer rules

#### Scenario: SCN-RULE-017-2 — rule_to_cpcrud_operation fails closed on blank non-NAT layer metadata

- **GIVEN** an access, HTTPS, or threat rule with blank or missing `layer` / `layer_name` / `layer_uid` metadata
- **WHEN** `rule_to_cpcrud_operation()` exports the rule
- **THEN** it SHALL raise `ValidationError` rather than defaulting to `"Network"`

#### Scenario: SCN-RULE-017-3 — _rule_ref_values extracts NAT original and translated UIDs without a catalog

- **GIVEN** a NAT rule whose `raw_data` stores object UIDs or `{uid, name}` dicts under `original-source`, `original-destination`, `original-service`, `translated-source`, `translated-destination`, or `translated-service`
- **WHEN** `filter_rulebase()` filters by object/service UID without an object catalog
- **THEN** `_rule_ref_values()` SHALL match the NAT rule against the target UID across both original and translated fields

### Requirement: Algebraic Rulebase Enums, IP Filter Query Union, and Clean Context Typing

**ID**: REQ-RULE-018\
**Intent**: Eliminate unconstrained rulebase string literals, `# type: ignore` context overrides, and tuple-based IP filter dispatch while keeping full `str` / `Literal` compatibility.\
**Non-goals**: Changing Check Point API wire payloads or SmartConsole hierarchical numbering syntax (`REQ-RULE-004`).

Rulebase kinds (`RulebaseKind`), output formats (`RuleFormatKind`), location contexts (`LocationContext`), and IP filter queries (`IpFilterQuery`) SHALL be modeled as closed `StrEnum`s or algebraic unions dispatched via exhaustive `match` + `assert_never`, preserving 100% `str` / `Literal` backward compatibility and eliminating `type: ignore` context overrides.

#### Scenario: SCN-RULE-018-1 — RulebaseKind, RuleFormatKind, and LocationContext preserve str/Literal compatibility without type-ignore overrides

- **GIVEN** `RulebaseKind`, `RuleFormatKind`, and `LocationContext` exported alongside `RulebaseType` and `RuleFormat`
- **WHEN** SDK callers or Pydantic models accept either enum members or legacy string literals (`"access"`, `"model_friendly"`, `"package"`, `"layer"`)
- **THEN** enum members SHALL compare equal to their string values, serialize identically to JSON, and type-check cleanly in `locate_rules_in_snapshot()` without `# type: ignore[arg-type]` overrides
- **AND** invalid format or kind strings SHALL fail Pydantic / enum validation rather than silently passing through

#### Scenario: SCN-RULE-018-2 — Closed IpFilterQuery union parses IPv4/IPv6 addresses, bracketed IPv6 CIDRs, and ranges with strict AF isolation

- **GIVEN** IP filter query terms including IPv4/IPv6 addresses, unbracketed or bracketed IPv6 CIDRs (`[2001:db8::]/32`, `[2001:db8::/32]`), and `first-last` IPv4/IPv6 ranges (including reversed bounds or mixed-AF inputs)
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` parses and evaluates IP queries via `IpFilterQuery` (`IpAddressQuery | IpCidrQuery | IpRangeQuery`)
- **THEN** single addresses, CIDRs (including bracketed IPv6 forms), and same-family ranges (normalizing reversed bounds) SHALL match overlapping `CPObject` intervals via exhaustive `match` + `assert_never`
- **AND** mixed-family ranges (`10.0.0.1-2001:db8::1`) SHALL fail to parse as `IpFilterQuery`, and IPv4 queries SHALL never cross-match IPv6 objects or vice versa

### Requirement: Fail-Closed Rulebase Paging, Strict Metadata Normalization, and Precise Local Filter Semantics

**ID**: REQ-RULE-019\
**Intent**: Close confirmed bug classes across pagination, collector metadata parsing, synthetic Global-layer attribution, and local rulebase filtering.\
**Non-goals**: Changing `RulebaseRefreshService` dirty-session abort semantics (`REQ-RULE-001`) or `rule_to_cpcrud_operation()` validation rules (`REQ-RULE-016`, `REQ-RULE-017`).

`fetch_paged_rulebase()`, rulebase metadata parsers, and local rulebase filtering SHALL fail closed on boolean pagination limits, non-`dict` HTTP `2xx` responses, and cross-section `rule_uid` drift, merge split sections (by `uid` or positive contiguous split signals) and `objects-dictionary` non-destructively, normalize `nat-policy` / `position` / `is-global`, and eliminate IP substring false positives while normalizing `Any` and rendering negated model-friendly fields.

#### Scenario: SCN-RULE-019-1 — Pager rejects bool limits, non-dict 2xx payloads, and cross-section rule drift while preserving trailing empty sections, split sections, and richer dictionary entries

- **GIVEN** `fetch_paged_rulebase()` invoked with `limit=True`/`False`, a `2xx` response whose `res.data` is not a `dict`, a trailing-probe page (`offset >= total`) returning empty sections with `total: 0`, a duplicate `rule_uid` appearing under a second distinct section, split sections (including unnamed sections carrying `uid` or positive contiguous `from`/`to` split spans) crossing page boundaries, or sparse `objects-dictionary` stubs arriving after richer entries
- **WHEN** `fetch_paged_rulebase()` accumulates and materializes pages
- **THEN** `bool` `limit` values SHALL raise `ValidationError`, non-`dict` `2xx` `res.data` and cross-section `rule_uid` drift SHALL raise a SID-redacted `RuntimeError`, and `bool` `from` / `to` / `to_index` values SHALL be ignored
- **AND** trailing-probe pages at `offset >= total` with empty section nodes and `total: 0` SHALL preserve those trailing section headers without false `total` drift, split sections matching by `uid` or positive split signals SHALL merge into one section without merging distinct adjacent unnamed sections, and sparse `objects-dictionary` stubs SHALL NOT erase richer cached attributes

#### Scenario: SCN-RULE-019-2 — Collector and numbering normalize nat-policy, layer positions, and global-layer metadata consistently across package and synthetic layers

- **GIVEN** raw `show-packages` entries with `nat-policy` set to `"false"` or `{"enabled": false}`, non-numeric or `bool` `position` fields, or `RulebasePackageLayerEntry` rows carrying `is-global` / `domain` metadata inside `raw_data` (or `"Global*"` names)
- **WHEN** collector helpers extract package/layer entries or `_SnapshotNumberingIndex` / `number_package_rulebase()` indexes synthetic package layers
- **THEN** `_has_nat_policy()` SHALL return `False` for `"false"` and `{"enabled": false}`, and layer `position` parsing SHALL ignore `bool` / non-numeric strings without raising `ValueError`
- **AND** `_is_global_layer()` SHALL classify explicit `is-global` / `domain` metadata consistently across collector extraction, synthetic snapshot layers, and package numbering while preserving `"global*"` name-prefix fallback when metadata is absent

#### Scenario: SCN-RULE-019-3 — Local rulebase filtering eliminates IP substring false positives, normalizes explicit Any queries, preserves SmartConsole reference semantics, and renders negated model-friendly output

- **GIVEN** cached rules referencing `Host_10.0.0.10`, `10.0.0.10`, rules with `name="Allow 10.0.0.10"`, rules with empty `source=[]` or `ANY_UID`, and rules with `source_negate`/`destination_negate`/`service_negate=True`
- **WHEN** `filter_numbered_rulebase()`, `rule_matches_filter()`, or `format_rules_model_friendly()` runs for `10.0.0.1`, `src:10.0.0.1`, `src:Any`, or negated rules
- **THEN** IP queries (`10.0.0.1`, `src:10.0.0.1`, `dst:10.0.0.1`) SHALL NOT false-match `Host_10.0.0.10`, `10.0.0.10`, or rule name/comment substrings
- **AND** explicit `Any` / `ANY_UID` queries SHALL match empty `[]` / `ANY_UID` traffic cells without matching `Any` rules on arbitrary IP queries or inverting `*_negate` reference matches, and `format_rules_model_friendly()` SHALL render `NOT (...)` for negated fields

### Requirement: Fail-Closed CachedRulebaseSource Error Policy, Class Contracts, and Property Oracles

**ID**: REQ-RULE-020\
**Intent**: Prevent silent empty/stale rulebases when refresh fails under `force` or cold-cache `smart` modes, and lock down `rulebase` module boundaries and correctness with class contracts and Hypothesis oracles.\
**Non-goals**: Changing `ObjectService` / `ServiceCacheService` refresh error handling (`REQ-CACHE-005`, `REQ-CACHE-007`).

`CachedRulebaseSource` SHALL fail closed with a SID-redacted `RuntimeError` when `cache_mode="force"` or a cold cache receives `RefreshOutcome.failed_domains` and mark warm-cache fallbacks with `sync_status="failed"`, while `CachedRulebaseSource` and `RulebaseRefreshService` SHALL enforce hexagonal class contracts (`INV-RULE-001..003`, `INV-RREF-001..003`), Wave-5 LOC bounds (`<= 700 LOC`), and Hypothesis oracle suites.

#### Scenario: SCN-RULE-020-1 — CachedRulebaseSource fails closed on force and cold-cache smart refresh errors while marking warm-cache fallback as failed

- **GIVEN** `CachedRulebaseSource` invoking `RulebaseRefreshService` where `RefreshOutcome.failed_domains` is non-empty (e.g., dirty session, missing package, HTTP 500, or incomplete pagination) across `cache_mode="force"` or `cache_mode="smart"` / `"smart-fast"` on cold vs. warm caches
- **WHEN** `get_policy_packages()`, `get_package_rulebase()`, `get_layer_rulebase()`, `locate_rules()`, `filter_rulebase()`, or `ensure_and_load_snapshot()` completes
- **THEN** `cache_mode="force"` and cold-cache `"smart"` / `"smart-fast"` calls SHALL raise a SID-redacted `RuntimeError` rather than returning an empty or stale rulebase
- **AND** warm-cache `"smart"` / `"smart-fast"` calls SHALL fall back to the previously synced local cache while surfacing `sync_status="failed"`

#### Scenario: SCN-RULE-020-2 — CachedRulebaseSource and RulebaseRefreshService satisfy hexagonal class contracts, Wave-5 LOC limits, and Hypothesis oracle suites

- **GIVEN** `openspec/contracts/CachedRulebaseSource.yaml`, `openspec/contracts/RulebaseRefreshService.yaml`, `src/arodonata/rulebase/collector.py`, `src/arodonata/rulebase/refresh.py`, and Hypothesis property oracle suites for `pager`, `numbering`, and `filter`
- **WHEN** `scripts/check_contracts.py`, Wave-5 LOC assertions, and the Hypothesis oracle suites execute
- **THEN** `CachedRulebaseSource` (`INV-RULE-001..003`) and `RulebaseRefreshService` (`INV-RREF-001..003`) SHALL satisfy all forbidden-import boundaries and invariant tests, and `collector.py` / `refresh.py` SHALL remain `<= 700 LOC`
- **AND** randomized `page_size` pagination, hierarchical numbering / `locate_rules_in_snapshot` parity, and `filter_numbered_rulebase` / `rule_matches_filter` / IPv4-vs-IPv6 isolation properties SHALL hold across generated snapshots and object graphs


---

### OpenSpec Capability: `sessions-and-mdm` (`openspec/specs/sessions-and-mdm/spec.md`)

# Sessions, Multi-Domain Resolution, and Concurrency Specification

## Purpose

Defines the lifecycle of Check Point API sessions (`AMgmtClient`, `SIDCacheEntry`, `arodonata_sid_cache`), hybrid and dynamic authentication with `contextvars`-bound `WriteSession` overlays (`SessionOverlay`, `AuthContext`, `AuthProvider`), per-MDS-member login serialization and request concurrency limiting, and Multi-Domain Security Management (MDSM) domain/server discovery (`DomainService`).

## Requirements

### Requirement: Multi-Domain Discovery, Failover IP Resolution, and Global Domain Visibility

**ID**: REQ-SESS-001\
**Intent**: Discover and cache MDS domains reliably with RBAC fallback, failover server tracking, and opt-in `Global` visibility.\
**Non-goals**: Validating explicit caller-supplied IP addresses (`REQ-SESS-008`) or read-only SID caching (`REQ-SESS-003`).

`DomainService` and `AMgmtClient` SHALL discover and cache MDS domains (`show-domains`, `show-mdss`, `show-global-domain`), track each domain's `active_ip`, `active_mds_ip`, `standby_ips`, and `servers`, support opt-in `include_global`, periodically refresh cached domains when their 1-hour TTL expires, and log `DEBUG` discovery and `WARNING` failure messages.

#### Scenario: SCN-SESS-001-1 — Opt-in Global domain visibility

- **WHEN** `get_domains(include_global=False)` (default) vs `get_domains(include_global=True)` is called
- **THEN** the `Global` domain row SHALL be excluded when `include_global=False` and included when `include_global=True`

#### Scenario: SCN-SESS-001-2 — Periodic TTL-based domain list refresh

- **WHEN** `get_domains` or smart cache refresh runs while `arodonata_domains` is empty, the 1-hour domain-list TTL expired, or `mode="force"` is set
- **THEN** `show-domains` SHALL refresh domains, retrying with `details-level="standard"` if `details-level="full"` is denied by RBAC while preserving cached `active_ip`, `active_mds_ip`, `standby_ips`, and `servers`
- **AND** discovery start and completion SHALL log `DEBUG` messages, and discovery failure SHALL log `WARNING` with the server error code and message

#### Scenario: SCN-SESS-001-3 — Cold-cache CMA IP resolution and active domain server failover re-resolution

- **WHEN** a customer or `Global` domain login runs before `arodonata_domains` is cached or when a domain's cached `active_ip` fails with a failover/unreachable error code
- **THEN** the client SHALL query the MDS system domain (`show-domains`, `show-mdss`, `show-global-domain`), cache `active_ip` and `active_mds_ip` in `arodonata_domains`, and log a `DEBUG` message before authenticating

### Requirement: Hybrid and Dynamic Authentication with Context-Bound WriteSession Overlay

**ID**: REQ-SESS-002\
**Intent**: Support per-request dynamic credentials and isolated `contextvars` write overlays without exposing secrets or dirtying shared caches.\
**Non-goals**: Shared read-only SID caching (`REQ-SESS-003`).

The system SHALL support hybrid authentication (shared read-only credentials with per-admin write credentials) and dynamic authentication via `contextvars` (`AuthContext` / `AuthProvider`), and SHALL bind isolated `WriteSession` instances in `contextvars` with an in-memory `SessionOverlay` so read operations within that session reflect uncommitted creations, updates, and deletions.

#### Scenario: SCN-SESS-002-1 — WriteSession opens under administrator credentials and isolates uncommitted state

- **WHEN** `async with client.write_session(mgmt_name, domain, auth=admin_creds):` executes `add_host`, `set_host`, or `delete_host` followed by `get_hosts()`
- **THEN** the session SHALL authenticate under `admin_creds` and record mutations in `SessionOverlay` via `contextvars`
- **AND** `get_hosts()` SHALL return created/updated hosts and exclude deleted hosts without mutating shared database cache rows until `publish`

#### Scenario: SCN-SESS-002-2 — Dynamic authentication resolves credentials from AuthContext and evicts stale admin password

- **GIVEN** `"dynamic"` mode without static startup credentials where credentials come from `client.auth_context(...)` or `AuthProvider`
- **WHEN** a subsequent login using those credentials fails with `InvalidCredentialsError` (e.g., after a password change)
- **THEN** the client SHALL immediately evict those credentials and notify `AuthProvider` without retrying

### Requirement: Identity-Scoped Read-Only SID Caching and Dedicated Write Sessions

**ID**: REQ-SESS-003\
**Intent**: Prevent cross-principal SID reuse and ensure mutating commands never execute on shared read-only sessions.\
**Non-goals**: Startup cleanup of abandoned Arodonata sessions (`REQ-SESS-004`).

The system SHALL authenticate shared `arodonata_sid_cache` sessions with `"read-only": true`, key rows by `f"{mgmt_name}:{domain_key}:{auth_identity}"` (excluding `SIDCacheEntry.sid` from model dumps and defaulting `SIDCacheEntry.id` to include `auth_identity`), evict only the affected `auth_identity` row on expiry, failover, keepalive failure, or logout failure, and refuse mutating commands on `arodonata_sid_cache`.

#### Scenario: SCN-SESS-003-1 — Reuse of unexpired cached session scoped by authentication identity

- **WHEN** a read-only API call targets `(mgmt_name, domain)` under resolved credentials (`auth_identity`)
- **THEN** new `arodonata_sid_cache` sessions SHALL authenticate with `"read-only": true` and reuse only an unexpired row matching exact `f"{mgmt_name}:{domain_key}:{auth_identity}"`
- **AND** `SIDCacheEntry.model_dump()` / `model_dump_json()` SHALL omit raw `sid`, and another principal's cached SID SHALL NEVER be matched or overwritten

#### Scenario: SCN-SESS-003-2 — Transparent re-login on session expiration error

- **WHEN** a read-only call using a cached SID hits session expiration/CMA failover, a keepalive returns `success=False`, or `logout_all` fails to log out a cached SID
- **THEN** only that specific `(mgmt_name, domain_key, auth_identity)` row SHALL be evicted from `arodonata_sid_cache` (preserving other principals' SIDs)
- **AND** active read-only API calls SHALL acquire a fresh session and retry once

#### Scenario: SCN-SESS-003-3 — Dedicated write sessions bypass global SID cache

- **WHEN** `create_dedicated_session` or `write_session` is called
- **THEN** `AMgmtClient` SHALL authenticate a fresh read-write session (`"read-only"` omitted/`False`) with retry/backoff resilience and return `(sid, server_ip)` without storing it in `arodonata_sid_cache`
- **AND** the session SHALL remain tracked for cleanup until `logout_sid()` succeeds, shielding `discard` and `logout_sid()` against any `BaseException` (including `asyncio.CancelledError`)

#### Scenario: SCN-SESS-003-4 — Mutating commands refused on shared cached SID path

- **WHEN** `AMgmtClient.api_call` receives a mutating command (`add-*`, `set-*`, `delete-*`, `publish`, `discard`, `install-policy`, `run-script`, etc.) without an explicit `sid` or active `WriteSession` in `contextvars`
- **THEN** `AMgmtClient` SHALL refuse to run it on the shared `arodonata_sid_cache` session by raising `SessionStateError`

### Requirement: Stale Session Cleanup Without Read-Write Cache Seeding

**ID**: REQ-SESS-004\
**Intent**: Reclaim abandoned Arodonata API sessions fail-closed without ever touching human/dirty sessions or placing read-write SIDs into shared read-only caches.\
**Non-goals**: Read-only SID cache scoping (`REQ-SESS-003`).

The session manager SHALL clean up stale or abandoned Arodonata-owned sessions on startup (when static credentials exist) and on max-sessions refusal, restricting `discard` to Arodonata sessions (`application == "arodonata"` or `arodonata` prefix) with `changes == 0` and `locks == 0`, and SHALL log out its read-write cleanup session without seeding `arodonata_sid_cache`.

#### Scenario: SCN-SESS-004-1 — Startup cleanup logs out read-write probe session without seeding shared read-only SID cache

- **GIVEN** static credentials on client entry
- **WHEN** startup session cleanup runs `show-sessions` and discards stale Arodonata sessions using its temporary read-write cleanup session
- **THEN** `SessionCleaner` SHALL close that temporary read-write session via `logout_sid` on completion or error
- **AND** it SHALL NEVER insert a read-write SID into `arodonata_sid_cache` (so subsequent read-only calls acquire fresh `"read-only": true` sessions under `REQ-SESS-003`)

#### Scenario: SCN-SESS-004-2 — Foreign administrator sessions and sessions with unpublished changes are never discarded

- **WHEN** stale-session cleanup inspects `show-sessions` and sees sessions belonging to human administrators, other tools, or sessions with non-zero `changes` or `locks`
- **THEN** cleanup SHALL skip those sessions and NEVER issue `discard` or `take-over-session` against them

#### Scenario: SCN-SESS-004-3 — Cold startup in dynamic auth mode skips network cleanup

- **WHEN** `ArodonataClient` enters its context manager in `"dynamic"` auth mode before any administrator credentials are supplied
- **THEN** startup session cleanup SHALL be skipped without raising an authentication error

### Requirement: Per-MDS-Member Login Serialization and Deadlock-Free Failover

**ID**: REQ-SESS-005\
**Intent**: Serialize login bursts per MDS member to respect Check Point login pacing while avoiding self-deadlock on nested CMA failover lookups.\
**Non-goals**: Login throttle cooldown windows and fast credential rejection (`REQ-SESS-006`).

The client SHALL serialize logins per hosting MDS member (`active_mds_ip`, falling back to configured server IP) with minimum inter-login spacing and `wait_timeout`-bounded `asyncio.Lock` acquisition, while executing CMA failover IP refreshes and retry sleeps outside the gate so nested system-domain logins never deadlock.

#### Scenario: SCN-SESS-005-1 — Cold-cache CMA failover during login does not deadlock login serialization

- **GIVEN** a customer-domain login on `mds_ip` encountering a transport/failover error while the system-domain SID is not yet cached
- **WHEN** failover recovery triggers a nested system-domain login to refresh the domain's active IP on `mds_ip`
- **THEN** `AMgmtClient` SHALL release the per-`mds_ip` login serialization lock before refreshing the domain IP so the nested system-domain login completes without self-deadlock

### Requirement: Login Throttle Cooldown and Fast Credential Rejection

**ID**: REQ-SESS-006\
**Intent**: Coordinate login throttle cooldowns across in-process queued callers while failing fast on wrong credentials, locked accounts, or post-send read timeouts.\
**Non-goals**: Per-MDS login lock release during CMA failover (`REQ-SESS-005`).

The client SHALL enforce a process-local per-MDS throttle cooldown inside the login gate with a `WARNING` log on login throttling or read-phase timeout, retry HTTP 429 throttling within `login_max_wait`, fail closed without re-transmitting credentials on post-send read-phase timeouts, and raise `InvalidCredentialsError` immediately without retrying when credentials are rejected or an administrator account is locked.

#### Scenario: SCN-SESS-006-1 — Throttled login waits out Check Point throttle window

- **WHEN** a login attempt is rejected for Check Point login throttling or times out during the read phase
- **THEN** the per-MDS login gate SHALL record the cooldown (`login_throttle_window`, default `70s`, or `2.0s` read-timeout backoff) and log a `WARNING` with server IP, non-secret administrator principal (resolved from credentials or Check Point login response `'user-name'`, falling back to `'api_key'`), and cooldown duration
- **AND** HTTP 429 throttled callers SHALL release the gate before sleeping and retrying within `login_max_wait` (default `900s`), whereas read-phase login timeouts SHALL fail closed with `AuthenticationError` without automatic credential re-transmission while queued or subsequent in-process callers wait out the recorded cooldown

#### Scenario: SCN-SESS-006-2 — Credential rejection or locked account fails fast with InvalidCredentialsError

- **WHEN** Check Point rejects login (`Authentication to server failed` or `Administrator account is locked`) rather than reporting a transient lock (`Database revision is in progress`)
- **THEN** login SHALL raise `InvalidCredentialsError` (subclass of `AuthenticationError`) immediately without exhausting transient retry loops

### Requirement: Per-MDS-Member Concurrency Semaphore

**ID**: REQ-SESS-007\
**Intent**: Bound concurrent API requests per MDS safely using FIFO fairness, shielded cleanup, and coalesced keepalive sweeps.\
**Non-goals**: Login serialization and throttle windows (`REQ-SESS-005`, `REQ-SESS-006`).

The client SHALL cap in-flight API requests per MDS member to `concurrent_limit` (default 4, max 20) using database-backed slot locks (with TTL `>= max(api_timeout, login_timeout) + 60s`) and FIFO in-process waiter queues, suppressing database `Exception` errors during shielded DB lock release while always releasing the local FIFO slot and propagating `asyncio.CancelledError`.

#### Scenario: SCN-SESS-007-1 — Fair waiter wakeup on slot release

- **GIVEN** all `concurrent_limit` slots for an MDS member are occupied and multiple coroutines are queued in arrival order
- **WHEN** an active slot holder exits (including when DB lock release raises an `Exception` or `asyncio.CancelledError` occurs)
- **THEN** DB lock cleanup SHALL be shielded (`suppress(Exception)`), the local FIFO slot SHALL ALWAYS release in `finally` to wake the longest-waiting coroutine, and `asyncio.CancelledError` SHALL propagate

#### Scenario: SCN-SESS-007-2 — Coalesced background keepalive sweeps

- **WHEN** background session keepalive sweeps are triggered during API activity (including if an awaiting caller is cancelled)
- **THEN** overlapping keepalive sweeps SHALL coalesce under `asyncio.shield` so at most one sweep runs at a time without starving active caller slots or aborting sibling waiters

### Requirement: Untrusted Explicit Server IP Rejection

**ID**: REQ-SESS-008\
**Intent**: Prevent SSRF or credential/SID exfiltration to arbitrary IP addresses passed via `explicit_server_ip`.\
**Non-goals**: Pre-request TLS certificate fingerprint verification (`REQ-TRANS-002`).

`AMgmtClient` (across `api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, and `logout_sid`) SHALL validate any caller-supplied `explicit_server_ip` against `mgmt_name`'s configured endpoint hosts and cached/discovered MDS and domain server addresses, rejecting untrusted IPs with `ValidationError` before connecting.

#### Scenario: SCN-SESS-008-1 — Untrusted explicit_server_ip rejected before connection or SID transmission

- **WHEN** `api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, or `logout_sid` receives an `explicit_server_ip` absent from `mgmt_name`'s configured endpoints and cached/discovered MDS or domain server IPs
- **THEN** the client SHALL raise `ValidationError` before opening a TLS connection, learning a TOFU certificate, or transmitting `X-chkp-sid`

### Requirement: Contextual User Attribution Propagation

**ID**: REQ-SESS-009\
**Intent**: Attribute dedicated Web API work sessions to downstream application users and metadata via `contextvars` without mixing identity across concurrent tasks.\
**Non-goals**: Authentication credentials passed via `AuthContext` (`REQ-CONFIG-003`).

`arodonata.core.context` (`UserContext`) and `ArodonataClient.user_context()` SHALL bind caller attribution metadata (`session_name`, `session_description`, `user_id`, `username`) to `contextvars`, applying `session_name` and `session_description` automatically to dedicated write sessions while preserving clean outer context on exit.

#### Scenario: SCN-SESS-009-1 — UserContext attributes dedicated sessions safely via contextvars

- **WHEN** `create_dedicated_session` or `write_session` runs inside `async with` / `with client.user_context(session_name="change-42", session_description="ticket", username="alice"):` without explicit session metadata overrides
- **THEN** the opened session SHALL receive `session_name` and `session_description` from the active `UserContext` (`login` / `set-session`)
- **AND** exiting the `user_context` block SHALL restore the previous `UserContext` without mutating concurrent tasks

### Requirement: Fail-Closed DNS Pinning for Unresolvable Explicit Hostnames

**ID**: REQ-SESS-010\
**Intent**: Prevent unpinned hostname forwarding to transport when DNS resolution returns no answers during explicit server validation.\
**Non-goals**: Subset validation when DNS resolves or explicit IP literals (`REQ-SESS-008`).

When `AMgmtClient` validates an explicit non-IP hostname `server_ip` whose DNS lookup yields zero A/AAAA answers, validation SHALL fail closed with `ValidationError` before any connection attempt rather than forwarding an unresolved hostname to transport.

#### Scenario: SCN-SESS-010-1 — Unresolvable explicit hostname raises ValidationError before transport connect

- **GIVEN** a management endpoint configured with a hostname (`mgmt.example.com`) whose DNS resolution returns zero A/AAAA records during validation
- **WHEN** `AMgmtClient` (`api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, or `logout_sid`) receives `explicit_server_ip="mgmt.example.com"`
- **THEN** validation SHALL raise `ValidationError` before opening a TLS connection or transmitting `X-chkp-sid`
- **AND** callers SHALL never receive an unpinned raw hostname for transport connect-time re-resolution

### Requirement: Unconditional Startup Stale-Session Inspection

**ID**: REQ-SESS-011\
**Intent**: Guarantee startup stale-session cleanup always inspects and discards abandoned Arodonata sessions even when a previous run left an unexpired read-only System Data SID in cache.\
**Non-goals**: Read-only SID cache reuse (`REQ-SESS-003`) or RW cleanup logout/filtering rules (`REQ-SESS-004`).

On startup cleanup when static credentials exist, `AMgmtClient` and `SessionCleaner` SHALL open a temporary read-write session, inspect `show-sessions`, discard eligible abandoned Arodonata-owned sessions, and log out via `logout_sid` without short-circuiting on cached read-only System Data SIDs.

#### Scenario: SCN-SESS-011-1 — Startup cleanup inspects and discards abandoned sessions despite cached read-only System Data SID

- **GIVEN** static credentials and an unexpired read-only System Data `SIDCacheEntry` persisted in `arodonata_sid_cache` alongside an abandoned Arodonata-owned session (`changes == 0`, `locks == 0`) on the server
- **WHEN** startup session cleanup runs (`run_startup_cleanup()` or `schedule_startup_cleanup()`)
- **THEN** cleanup SHALL NOT return early on the cached read-only SID and SHALL query `show-sessions`, discard eligible abandoned sessions, and close its temporary read-write session via `logout_sid`
- **AND** the pre-existing fresh cached read-only System Data SID SHALL remain preserved in `arodonata_sid_cache`

### Requirement: Hostname-Bound TLS Fingerprint Enforcement Across Canonical IP Pinning

**ID**: REQ-SESS-012\
**Intent**: Prevent TOFU first-contact bypass or cross-host pin substitution when an explicit hostname is resolved and connected via its pinned canonical IP literal.\
**Non-goals**: Unresolvable hostname rejection (`REQ-SESS-010`) or DNS-rebinding subset validation (`REQ-SESS-008`).

When an explicit `server_ip` hostname is resolved and pinned to a canonical trusted IP literal before connecting, TLS certificate fingerprint verification (`TrustPolicy` in `"pinned"`, `"tofu"`, and `"lab-memory"` modes) SHALL also enforce any certificate fingerprint pinned or previously persisted under that hostname (`<hostname>:<port>`), rejecting mismatched peer certificates with `CertificateMismatchError` before transmitting any HTTP request or `X-chkp-sid`.

#### Scenario: SCN-SESS-012-1 — Hostname-pinned and TOFU-learned TLS fingerprints remain enforced when connecting to a resolved canonical IP

- **GIVEN** a management endpoint with a certificate fingerprint pinned in `ARODONATA_TLS_FINGERPRINTS` or previously persisted in `tls_known_hosts.json` under `mgmt.example.com:443` while `mgmt.example.com` resolves to trusted IP `10.0.0.50`
- **WHEN** `AMgmtClient` executes an API call, read-only login, keepalive, or logout with `server_ip="mgmt.example.com"` and `10.0.0.50:443` presents either the expected fingerprint or a different certificate (including another server's pinned fingerprint or an unknown MITM certificate in `"tofu"` mode)
- **THEN** the connection SHALL dial `10.0.0.50:443` directly without connect-time DNS re-resolution and succeed when `10.0.0.50:443` presents `mgmt.example.com:443`'s fingerprint
- **AND** any certificate mismatch against `mgmt.example.com:443`'s pinned or TOFU-stored fingerprint SHALL raise `CertificateMismatchError` before sending HTTP headers or `X-chkp-sid`

### Requirement: Canonical Domain Discovery, Shared WriteSession Lifecycle, and Decomposed Session Execution

**ID**: REQ-SESS-013\
**Intent**: Eliminate diverged domain parsers, missing RBAC fallback in MDS discovery, duplicated `WriteSession` teardown logic, and monolithic session/route execution paths.\
**Non-goals**: Login throttle backoff semantics (`REQ-SESS-006`) or base VSX repository bundle parsing (`REQ-TOPO-008`).

`arodonata` SHALL use one canonical domain parser for `parse_domain_entry` and `parse_domain_dict`, support `details-level="standard"` RBAC fallback in `fetch_domain_topology_from_mds`, share a `WriteSession` teardown helper, and decompose `run_repository_script` and `_collect_gateway_routes_impl` into focused helpers.

#### Scenario: SCN-SESS-013-1 — Canonical domain parser identity, MDS standard RBAC fallback, and shared WriteSession lifecycle

- **GIVEN** raw MDS domain payloads parsed via `parse_domain_entry` or `parse_domain_dict`, an MDS returning permission denial on `details-level="full"`, or `WriteSession` exits (clean vs exception) across `open_api_write_session` and `AMgmtClient.write_session`
- **WHEN** domains are discovered or write sessions are opened and closed
- **THEN** `sessions.parse_domain_entry` and `response_classifiers.parse_domain_entry` SHALL preserve object identity and parse identically to `parse_domain_dict`
- **AND** `fetch_domain_topology_from_mds` SHALL fall back to `details-level="standard"` preserving cached CMA IPs, and both `WriteSession` entrypoints SHALL enforce identical publish/discard/logout semantics

#### Scenario: SCN-SESS-013-2 — Decomposed run_repository_script and route collection preserve SID redaction and coalescing

- **GIVEN** `ScriptRepositoryService.run_repository_script()` across session modes or `collect_gateway_routes()` across VSX coalesced nodes
- **WHEN** repository scripts run (with normal completion, validation failure, or session errors) or multi-gateway route collection executes
- **THEN** every session exception branch and task output SHALL scrub SIDs uniformly and close dedicated sessions cleanly
- **AND** coalescing execution, per-gateway persistence, and post-TaskGroup domain sync-state finalization SHALL run via isolated composable helpers

### Requirement: Lifecycle TLS Identity Binding, Discovery Retry Integrity, and Session Secret Hardening

**ID**: REQ-SESS-014\
**Intent**: Preserve hostname-bound TLS pins across the full session lifecycle, prevent failed domain discovery from suppressing retries, enforce target-MDS throttling and typed lock-timeout errors, and mask secrets on model serialization.\
**Non-goals**: Base rate-limit sizing (`REQ-SESS-007`) or initial TOFU enrollment policy (`REQ-TRANS-002`).

`ArodonataClient` SHALL preserve hostname TLS pin binding across cached/dedicated sessions and expired-SID retries, gate `domain_list_ttl` on `status == "ok"`, translate distributed login-gate lock timeouts to `AuthenticationError`, throttle stale-session cleanup on the target MDS member, and mask secrets in `AuthContext` and `ServerEndpointConfig` `model_dump()` outputs.

#### Scenario: SCN-SESS-014-1 — Hostname-bound TLS pinning persists across first-contact TOFU, keepalive/logout sweeps, and expired-SID retries

- **GIVEN** a hostname endpoint (`mgmt.example.com`) verified via `TrustPolicy` in `tofu` or `pinned` mode
- **WHEN** first-contact TOFU records fingerprints, cached or dedicated sessions run `keepalive` / `logout` / non-system `api_call()`, or an expired read-only SID retries
- **THEN** `TrustPolicy` SHALL bind both `(resolved_ip, port)` and `(hostname, port)`, and session operations SHALL preserve `tls_identity_host` and target IP pinning end-to-end

#### Scenario: SCN-SESS-014-2 — Failed domain discovery does not suppress subsequent smart refreshes for domain_list_ttl

- **GIVEN** a management server whose cached domain list exceeded `domain_list_ttl` and whose `show-domains` call fails transiently (`status="failed"`)
- **WHEN** a caller (including a restarted process or sibling worker) invokes `get_domains(cache_mode="smart")` shortly thereafter
- **THEN** `DomainService` SHALL treat `status != "ok"` sync state as stale and re-attempt live domain discovery instead of suppressing retries for `domain_list_ttl`

#### Scenario: SCN-SESS-014-3 — Distributed LoginGate timeout raises AuthenticationError and SessionCleaner throttles target MDS member

- **GIVEN** a contended distributed `login_gate:<mds_ip>` lock or a multi-MDS domain hosted on a secondary MDS member
- **WHEN** `LoginGate.acquire()` times out on `LockPort` or `SessionCleaner` runs `show-sessions` / `discard` for that domain
- **THEN** `LoginGate.acquire()` SHALL raise `AuthenticationError` rather than `LockAcquisitionError`
- **AND** `SessionCleaner` SHALL acquire `RateLimiter` slots against the target domain's resolved `mds_ip` (while expired-SID retries in `api_call` also refresh `mds_ip`)

#### Scenario: SCN-SESS-014-4 — AuthContext and ServerEndpointConfig mask password and api_key on model_dump and clean obsolete login residue

- **GIVEN** `AuthContext` or `ServerEndpointConfig` instances populated with `password` or `api_key`
- **WHEN** `.model_dump()` or `.model_dump_json()` is called directly or through an enclosing Pydantic model
- **THEN** `password` and `api_key` SHALL be emitted as `REDACTED_PLACEHOLDER` (never plaintext), while `LoginCoordinator` omits dead startup-seeding methods and racy `_inflight_logins` state

### Requirement: SessionCleaner Identity Fail-Fast, Keepalive Isolation, and Single-Resolution Read-Only Target Lookup

**ID**: REQ-SESS-015\
**Intent**: Prevent silent swallowing of TLS identity errors in background session cleanup, isolate dedicated SIDs from `auth_identity=None` keepalive sweeps, and eliminate redundant DNS resolution.\
**Non-goals**: Base rate-limiting rules (`REQ-SESS-007`) or startup cleanup SID exclusion (`REQ-SESS-004`).

`SessionCleaner` SHALL propagate `ServerIdentityError` immediately, `LoginCoordinator.keepalive_sid()` SHALL avoid `auth_identity=None` fallbacks and route dedicated SIDs safely, `target_resolver` SHALL guard `evict_sid` when `expired_identity is None`, and `get_readonly_session()` SHALL pass prevalidated host targets without repeating DNS resolution.

#### Scenario: SCN-SESS-015-1 — SessionCleaner identity propagation, dedicated keepalive isolation, and single-DNS read-only login

- **GIVEN** a TLS `ServerIdentityError` inside `SessionCleaner`, a `keepalive_sid()` sweep across explicit dedicated SIDs or credential errors, or an explicit hostname target in `get_readonly_session()`
- **WHEN** cleanup, keepalive maintenance, or read-only session acquisition runs
- **THEN** `SessionCleaner` SHALL re-raise `ServerIdentityError`, `keepalive_sid()` SHALL return `False` on credential failure without evicting unrelated `auth_identity=None` caches, and `get_readonly_session()` SHALL resolve explicit hostnames once per call

### Requirement: Pinned Session Cleanup, Recursive Overlay Redaction, and Accurate Script Stage Attribution

**ID**: REQ-SESS-016\
**Intent**: Close DNS-rebinding windows in startup/recovery session cleanup, strip nested secrets from session overlays, and report accurate operation names on script errors.\
**Non-goals**: Changing Check Point session expiry thresholds or RBAC permissions.

`SessionCleaner` MUST preserve DNS-pinned IP and `tls_identity_host` when calling `show-sessions` and `discard`. Session overlay tracking MUST recursively strip sensitive keys at every nesting depth, and `ScriptRepositoryService` MUST attribute `RepositoryScriptPermissionError.operation` to the exact failing stage.

#### Scenario: SCN-SESS-016-1 — Pinned SessionCleaner TLS calls, recursive overlay stripping, and stage-accurate script errors

- **GIVEN** a DNS hostname management server during `SessionCleaner` cleanup, a `WriteSession` command containing nested sensitive keys, or a `ScriptRepositoryService` login/mutation/publish permission failure
- **WHEN** cleanup RPCs execute, overlay command history updates, or script repository methods raise `RepositoryScriptPermissionError`
- **THEN** `SessionCleaner` SHALL pass the DNS-pinned IP and `tls_identity_host` to `show-sessions` and `discard`
- **AND** `SessionOverlay` SHALL strip sensitive keys recursively and `ScriptRepositoryService` SHALL report the true failing phase in `operation`

### Requirement: DNS-Pinned Login/Logout/Failover Paths and Resilient Session Cleanup

**ID**: REQ-SESS-017\
**Intent**: Prevent hostname-configured management servers from bypassing IP-bound TLS pins and prevent transient cleanup errors from aborting recovery.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID caching rules (`REQ-SESS-001`).

All login, logout, domain failover, and stale-session cleanup requests for hostname-configured management servers MUST resolve and dial a canonical pinned IP with `tls_identity_host` preserved, failing closed when DNS resolution fails. During stale-session cleanup, transient `show-sessions` or per-session `discard` transport/timeout errors MUST log warnings without aborting remaining sessions or sibling servers.

#### Scenario: SCN-SESS-017-1 — Hostname login, logout, cleanup, and failover preserve pinned IP and tls_identity_host

- **GIVEN** a management server configured by DNS hostname `"mgmt.example.com"` resolving to `"10.0.0.50"` and pinned at `"10.0.0.50:443"`
- **WHEN** `api_call()`, `logout_sid()`, `SessionCleaner` cleanup, or domain failover executes with `server_ip=None`
- **THEN** transport requests SHALL connect to pinned `"10.0.0.50"` with `tls_identity_host="mgmt.example.com"` (never unpinned `"mgmt.example.com"` with `tls_identity_host=None`)
- **AND** first-contact TOFU SHALL record both `"10.0.0.50:443"` and `"mgmt.example.com:443"`, and unresolvable hostnames SHALL fail closed with `ValidationError`

#### Scenario: SCN-SESS-017-2 — Transient show-sessions or discard errors do not abort multi-server session cleanup

- **GIVEN** `SessionCleaner` runs startup cleanup across two servers (`"mds1"`, `"mds2"`) or max-sessions recovery
- **WHEN** `"mds1"` encounters `TransportError` or `ApiTimeoutError` on `show-sessions` or one stale `discard` call
- **THEN** `SessionCleaner` SHALL log a scrubbed warning, continue discarding remaining stale sessions on `"mds1"` if `show-sessions` succeeded, and proceed to clean `"mds2"`
- **AND** `ServerIdentityError` SHALL still propagate immediately without suppression

### Requirement: Pinned HTTP Failover, Explicit-SID Identity Preservation, and Fail-Visible Session Cleanup

**ID**: REQ-SESS-018\
**Intent**: Close remaining hostname TLS identity bypasses during HTTP-response login failover and explicit-SID API calls, and surface unsuccessful cleanup responses accurately.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID pool capacities (`REQ-SESS-001`).

HTTP-response domain failover during login MUST resolve switched targets through pinned IP resolution with `tls_identity_host` preserved, and cold-cache hostname detection MUST compare canonicalized hosts. Explicit-SID `api_call(..., server_ip=None)` MUST preserve `tls_identity_host` from the configured or cached target host. `SessionCleaner` MUST log a scrubbed warning and return `False` when `show-sessions` returns `success=False`.

#### Scenario: SCN-SESS-018-1 — HTTP login failover and explicit-SID api_call preserve pinned IP and tls_identity_host

- **GIVEN** a hostname-configured MDS `"mgmt.example.com"` with a hostname-bound TLS pin and an external or failover session SID
- **WHEN** domain login encounters HTTP `err_domain_not_active` failover to a hostname or `api_call(..., sid=external_sid, server_ip=None)` executes
- **THEN** the client SHALL resolve and connect to the pinned IP with `tls_identity_host` preserved for TLS verification
- **AND** cold-cache non-failover login rejections on hostname/IPv6 servers SHALL trigger CMA IP discovery properly

#### Scenario: SCN-SESS-018-2 — Failed show-sessions response returns False with scrubbed warning during cleanup

- **GIVEN** `SessionCleaner.cleanup_server_sessions()` runs against a server returning `ApiCallResult(success=False)` for `show-sessions`
- **WHEN** startup cleanup or max-sessions recovery evaluates the result
- **THEN** `cleanup_server_sessions()` SHALL log a SID-scrubbed warning and return `False` instead of silently returning `True`
- **AND** `LoginCoordinator` max-sessions recovery SHALL NOT issue a futile retry login based on a false `True` cleanup result

### Requirement: LoginGate Cooldown-Aware Lock TTL and Row-Scoped SID Eviction

**ID**: REQ-SESS-019\
**Intent**: Prevent distributed `LoginGate` locks from expiring mid-throttle cooldown and prevent legacy NULL-identity cache rows from wildcard-wiping other administrators' shared read-only SIDs.\
**Non-goals**: Login throttle backoff semantics (`REQ-SESS-006`) or concurrency slot FIFO queues (`REQ-SESS-007`).

`LoginGate` distributed lock TTL SHALL cover `login_throttle_window` alongside connection and login timeouts, releasing the distributed lock during post-acquire process-local cooldown sleeps while serializing logins across workers. `evict_sid()` SHALL NEVER wildcard-delete across identities when `auth_identity=None` (deleting only `auth_identity IS NULL` rows), and session cleanup paths SHALL evict matched rows by primary key.

#### Scenario: SCN-SESS-019-1 — LoginGate lock TTL covers login_throttle_window and avoids expiring mid-cooldown

- **GIVEN** a client configured with an elevated `login_throttle_window` (e.g., `180s`) and a distributed `LockPort`
- **WHEN** `LoginGate` is constructed and a queued login encounters a post-acquire process-local throttle cooldown
- **THEN** the `LoginGate` distributed lock TTL SHALL include `login_throttle_window` (distinct from request slot locks)
- **AND** any post-acquire cooldown wait SHALL release the distributed lock before sleeping and re-acquire within the remaining wait budget so concurrent workers cannot reclaim an expired gate lock mid-login

#### Scenario: SCN-SESS-019-2 — Evicting with auth_identity=None or a legacy NULL-identity row preserves sibling principals' cached SIDs

- **GIVEN** a domain's `sid_cache` containing both a legacy `auth_identity=None` row and identity-scoped rows for administrators `alice` and `bob`
- **WHEN** `evict_sid(mgmt_name, domain_name, auth_identity=None)` is called directly OR logout, keepalive failure, or cleanup failure evicts the legacy row's SID
- **THEN** eviction SHALL delete only the legacy `auth_identity IS NULL` / matched primary-key row rather than executing a domain-wide cross-identity wildcard delete
- **AND** `alice` and `bob`'s identity-scoped cached SIDs for the same domain SHALL remain intact

### Requirement: Hardened Active MDS IP Resolution and Concurrency Grouping Fallback

**ID**: REQ-SESS-020\
**Intent**: Prevent missing or non-standard `show-domains` `multi-domain-server` fields from falling back to per-CMA `active_ip` and collapsing per-MDS concurrency protection across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`.\
**Non-goals**: Changing per-MDS `concurrent_limit` or `domain_sync_concurrency` defaults (`REQ-SESS-007`, `REQ-CONFIG-001`) or single-domain SmartCenter synthesis (`REQ-SESS-001`).

`DomainService` and `AMgmtClient` SHALL resolve `active_mds_ip` across Check Point R80.40–R82 `show-domains` and `show-mdss` response shapes (dict with or without IP, string name/UID/IP literal, `ip-address`, `multi-domain-server-ip`, and `show-mdss` `domains` mappings with RBAC `standard` fallback), and SHALL group per-MDS sync semaphores, `RateLimiter`, and `LoginGate` by `active_mds_ip` falling back to configured `endpoint.host` rather than per-CMA `active_ip`.

#### Scenario: SCN-SESS-020-1 — show-domains and show-mdss resolve active_mds_ip across R80.40–R82 payload shapes

- **GIVEN** Check Point `show-domains` responses where `servers[]` carries `multi-domain-server` as a dict with `ipv4-address`/`ip-address`, a dict with only `name` or `uid`, a string MDS name or UID, a string IP literal, a `multi-domain-server-ip` field, dict-shaped `servers`, log-server alongside management-server entries, or omitted `multi-domain-server` paired with `show-mdss` (`full` or RBAC-fallback `standard`)
- **WHEN** `DomainService` or `AMgmtClient` discovers and parses MDS domains
- **THEN** discovery SHALL invoke `show-mdss` whenever a multi-domain response or a server declaring `multi-domain-server` lacks an inline MDS IP (skipping unnecessary `show-mdss` calls for single-object responses without `multi-domain-server`, and falling back to `details-level="standard"` if `full` is RBAC-rejected), match by name (exact/case-insensitive), UID, or `show-mdss` `domains` membership, and prefer management servers over log servers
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

### Requirement: Post-Send Login Fail-Closed Behavior, Partial Discovery Safety, and Paginated Session Cleanup

**ID**: REQ-SESS-021\
**Intent**: Eliminate post-send credential re-transmission, silent multi-page domain truncation, keepalive misrouting, and 100-session cleanup truncation.\
**Non-goals**: Changing pre-send connect-phase login failover or adding new Check Point API login parameters.

Post-send login failures SHALL fail closed without CMA failover or credential re-transmission, incomplete multi-page `show-domains` discovery SHALL record a failed discovery state without suppressing smart retries, explicit customer-domain `keepalive` calls SHALL route via cached domain active IPs, and automated session cleanup SHALL paginate beyond 100 sessions.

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

### Requirement: Hardened Auth Identity Derivation, Domain Pruning, and Safe Keepalive and Cleanup Handling

**ID**: REQ-SESS-022\
**Intent**: Prevent offline password guessing from cached `auth_identity` keys, prune deleted MDS domains on complete discovery, preserve healthy SIDs during local congestion, and surface cleanup failures.\
**Non-goals**: Optional SID column encryption (`REQ-CONFIG-014`).

`AuthContext.identity_key` SHALL derive username/password keys via a slow KDF (`pbkdf2_hmac`) without exposing `identity_key` in `InvalidCredentialsError` messages, complete domain discovery SHALL atomically prune deleted domains, `keepalive_sid()` SHALL preserve cached SIDs on local congestion errors, and cleanup failures SHALL log redacted warnings.

#### Scenario: SCN-SESS-022-1 — AuthContext.identity_key uses slow KDF for passwords and stays omitted from InvalidCredentialsError

- **GIVEN** username/password `AuthContext` credentials resolved during authentication or evicted after rejection
- **WHEN** `identity_key` is computed and `InvalidCredentialsError` is raised for evicted credentials
- **THEN** `identity_key` SHALL derive via memoized `pbkdf2_hmac` (distinct per password and user, without relying on fast unsalted SHA-256)
- **AND** `InvalidCredentialsError` messages SHALL identify the management server and non-secret username/principal without interpolating raw `identity_key` digests

#### Scenario: SCN-SESS-022-2 — Complete domain discovery atomically prunes deleted domains while partial discovery stays upsert-only

- **GIVEN** `arodonata_domains` containing cached domain `DeletedDom` alongside active domains for `"mds1"`
- **WHEN** complete (`is_partial=False`) domain discovery returns only active domains, vs partial (`is_partial=True`) discovery failing mid-pagination
- **THEN** complete discovery SHALL atomically delete `DeletedDom` for `"mds1"` and upsert discovered rows in one transaction
- **AND** partial discovery SHALL remain upsert-only and keep existing domain rows intact

#### Scenario: SCN-SESS-022-3 — Local congestion does not evict keepalive SIDs and cleanup logs failures with safe field coercion

- **GIVEN** `keepalive_sid()` encountering `RateLimitTimeoutError` or `TransportError(request_sent=False)`, or `SessionCleaner` / `WriteSession` encountering failed `discard`/`logout` or non-numeric `changes`/`locks`
- **WHEN** keepalive or cleanup executes
- **THEN** `keepalive_sid()` SHALL return `False` without evicting the cached SID row on local slot timeout or unsent transport errors
- **AND** failed `shielded_best_effort`, `logout_sid`, or `SessionCleaner` `discard` calls SHALL log SID-redacted `WARNING` messages (skipping cleaner eviction on failed discard), while non-numeric `changes`/`locks` rows SHALL be treated safely as non-discardable rather than aborting cleanup

### Requirement: HA Multi-MDS Peer Deduplication and Explicit `show-global-domain` Payload Contract

**ID**: REQ-SESS-023\
**Intent**: Prevent duplicate cached domain trees and 70-second Check Point login rate-limit bursts when both HA MDS peers are configured, while upholding the R82.20 `show-global-domain` parameter requirement.\
**Non-goals**: Disabling explicit single-server queries (`mgmt_name=<peer>`) or modifying failover peer probing (`REQ-SESS-001`).

When multiple configured management servers belong to the same MDS HA cluster (sharing `show-mdss` member IPs or identical domain UIDs and `active_ip`), unscoped multi-server operations (`mgmt_name=None`) SHALL deduplicate active domain ownership to each domain's active MDS owner when `ArodonataSettings.deduplicate_ha_mds_domains=True`, log a `WARNING`, and every `show-global-domain` request SHALL include an explicit `name` or `uid` selector rather than `{}`.

#### Scenario: SCN-SESS-023-1 — HA MDS Peer Domain Deduplication Under Unscoped Multi-Server Sync

- **GIVEN** two configured management servers (`mds6a`, `mds6b`) forming one MDS HA cluster whose domains share identical domain UIDs and `active_ip` values
- **WHEN** domain discovery or unscoped multi-server sync (`mgmt_name=None`) runs with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be assigned once to the server matching its `active_mds_ip` (or deterministic primary fallback) without triggering redundant peer logins for the same domain
- **AND** a `WARNING` message SHALL inform the operator about the deduplicated HA MDS configuration

#### Scenario: SCN-SESS-023-2 — Independent MDS Isolation and Explicit `mgmt_name` Preservation

- **GIVEN** two independent non-HA MDS servers OR an explicit call specifying `mgmt_name="mds6b"`
- **WHEN** discovery or domain-scoped operations execute
- **THEN** independent MDS servers SHALL remain isolated and explicit `mgmt_name` calls SHALL query the requested server directly

#### Scenario: SCN-SESS-023-3 — Non-Empty Selector on `show-global-domain`

- **GIVEN** global domain discovery executing against an MDS or R82.20 server that rejects empty `{}` `show-global-domain` payloads
- **WHEN** `show-global-domain` is dispatched
- **THEN** the payload SHALL always contain an explicit `name` or `uid` selector (such as `{"name": "Global", "details-level": "full"}`)

### Requirement: In-Memory SID Parity under persist_sid_cache=False, Two-Phase SessionCleaner Pagination, and Complete Cleanup SID Redaction

**ID**: REQ-SESS-024\
**Intent**: Ensure `persist_sid_cache=False` preserves eviction, trusted-host resolution, and SID redaction; prevent `SessionCleaner` from skipping stale sessions across page boundaries; and guarantee `known_sids` scrubbing and discard-failure reporting across all cleanup paths.\
**Non-goals**: Writing rows to `arodonata_sid_cache` when `persist_sid_cache=False` (`REQ-CONFIG-014`).

When `persist_sid_cache=False`, invalid-credential eviction, MDS topology SID lookup, trusted-host collection, and `collect_known_sids()` SHALL include active in-memory read-only SIDs; `SessionCleaner.cleanup_server_sessions()` SHALL finish `show-sessions` pagination before issuing live `discard` calls; and `run_write_session_lifecycle()` plus all `shielded_best_effort()` cleanup sites SHALL pass `known_sids` and inspect `discard` results.

#### Scenario: SCN-SESS-024-1 — persist_sid_cache=False supports eviction, trusted-host checks, and known_sids redaction via in-memory SIDs

- **GIVEN** a client configured with `persist_sid_cache=False` holding an active in-memory read-only SID
- **WHEN** invalid credentials trigger eviction, `collect_trusted_hosts()` checks trusted session IPs, or `collect_known_sids()` gathers SIDs for MCP/CPCRUD/sync error redaction
- **THEN** zero rows SHALL be written to `arodonata_sid_cache` while eviction, trusted-host resolution, and `known_sids` redaction SHALL observe and scrub the in-memory SID

#### Scenario: SCN-SESS-024-2 — SessionCleaner collects all discardable UIDs across pages before mutating live sessions

- **GIVEN** an MDS/SmartCenter with stale sessions spanning multiple `show-sessions` pages (`limit < total`)
- **WHEN** `SessionCleaner.cleanup_server_sessions()` runs
- **THEN** it SHALL paginate through all `show-sessions` pages with UID deduplication first, then run `_discard_and_evict()` over the collected targets so live discards cannot shift page offsets and skip stale sessions

#### Scenario: SCN-SESS-024-3 — Write-session lifecycle and shielded cleanup callers inspect discard success and pass known_sids

- **GIVEN** a write session failing `discard` during `run_write_session_lifecycle()` cleanup or any `shielded_best_effort()` `logout_sid`/`discard` path encountering an error containing the session ID
- **WHEN** cleanup executes and logs failures
- **THEN** `run_write_session_lifecycle()` SHALL set `ws.discarded = True` only when `discard` returns `success=True` and log a SID-redacted `WARNING` on failure
- **AND** every `shielded_best_effort()` `logout_sid` / `discard` caller SHALL pass `known_sids` and a descriptive `label` so bare SIDs are scrubbed before logging

### Requirement: Standalone SmartCenter (SMS) Domain Synthesis and Domainless Login

**ID**: REQ-SESS-025\
**Intent**: Ensure standalone Check Point Security Management Servers (SMS) synthesize the canonical `"SMC User"` domain without invoking MDS-only `show-global-domain` and authenticate without sending an unsupported `"domain"` payload field.\
**Non-goals**: Altering multi-domain MDS `"domain"` login routing (`REQ-SESS-001`) or MDS `Global` domain synthesis (`REQ-SESS-023`).

When `show-domains` returns an empty object list or an unsupported-command error on a standalone SmartCenter (SMS), `DomainService` SHALL synthesize a single `DomainInfo` row named `SMC_USER_DOMAIN` (`"SMC User"`) with `uid=f"smc:{mgmt_name}"` and skip `show-global-domain`; `login` payloads SHALL omit `"domain"` for `SYSTEM_DOMAIN_KEY`, for that synthesized domain (including legacy cached `uid` `"smc:"` rows), and for `SMC_USER_DOMAIN` when the server has no cached domains.

#### Scenario: SCN-SESS-025-1 — Standalone SMS synthesizes SMC User domain and skips show-global-domain

- **GIVEN** a standalone SmartCenter server whose `show-domains` returns an empty `objects` list or `generic_err_command_not_found`
- **WHEN** `DomainService.get_domains(mgmt_name, include_global=True)` discovers domains
- **THEN** discovery SHALL synthesize one `DomainInfo` row with `name="SMC User"`, `id=f"{mgmt_name}:SMC User"`, `uid=f"smc:{mgmt_name}"`, and `is_global=False`
- **AND** `show-global-domain` SHALL NOT be called

#### Scenario: SCN-SESS-025-2 — Standalone SMS login omits domain for SMC User and legacy smc: cached rows

- **GIVEN** a standalone SmartCenter login targeting `SMC_USER_DOMAIN` (`"SMC User"`) or a legacy cached `DomainInfo` with `uid="smc:<mgmt>"`, compared against a regular MDS customer domain (e.g., `"Corp"`)
- **WHEN** `build_login_payload()` and `LoginCoordinator` execute Web API `login`
- **THEN** the `login` payload SHALL omit `"domain"` for `"SMC User"` and legacy `smc:` rows while preserving `"domain": "Corp"` for regular MDS domains

### Requirement: Domain-Target Classification by Server Kind

**ID**: REQ-SESS-026\
**Intent**: Make routing decisions depend on what a domain is on the server it belongs to, not on its name alone, so a customer domain whose name equals a reserved label is still handled as a customer domain.\
**Non-goals**: Changing public `domain` parameters, `DomainInfo` fields, cache keys, or Global-domain routing (`REQ-SESS-001`, `REQ-SESS-023`).

Every session and routing decision SHALL treat a domain as exactly one of: system context, Global domain, customer domain, or standalone local database. A domain SHALL be the standalone local database only when the server's cached domains contain the synthesized standalone row, or when no domains are cached and the name is `SMC_USER_DOMAIN`. On a server with discovered customer domains, a domain named `SMC User` SHALL be a customer domain.

#### Scenario: SCN-SESS-026-1 — Customer domain named SMC User on an MDS logs in with its domain

- **GIVEN** a multi-domain server whose discovered domains include a customer domain named `SMC User` with a server-issued `uid`
- **WHEN** a session is opened for that domain
- **THEN** the `login` payload SHALL contain `"domain": "SMC User"`

#### Scenario: SCN-SESS-026-2 — Cold cache keeps the standalone default for SMC User

- **GIVEN** a server with no cached domains
- **WHEN** a session is opened for `SMC_USER_DOMAIN`
- **THEN** the `login` payload SHALL omit `"domain"`

#### Scenario: SCN-SESS-026-3 — Discovery and login agree on server kind

- **GIVEN** a server whose discovery synthesized the standalone domain
- **WHEN** domains are listed and sessions are opened for `None`, `"System Data"`, and `"SMC User"`
- **THEN** no `login` SHALL carry `"domain"`
- **AND** no `show-global-domain` call SHALL be made

#### Scenario: SCN-SESS-026-4 — Global and system targets are unchanged on an MDS

- **GIVEN** a multi-domain server with a discovered Global domain
- **WHEN** sessions are opened for `"Global"`, `"System Data"`, and a regular customer domain
- **THEN** `login` SHALL carry `"domain": "Global"` routed to the server reported by `show-global-domain`, no `domain` for the system context, and the customer domain name respectively

### Requirement: Defensive Explicit Server IP and Normalized IP-Literal Checks in Target Resolution

**ID**: REQ-SESS-027\
**Intent**: Ensure empty explicit server overrides fail immediately with `ValidationError` before inventory refreshes and normalized IPv4/IPv6 endpoint literals never trigger unnecessary DNS lookups.\
**Non-goals**: Redesigning `target_resolver.py` architecture or altering `PinnedTarget` fields (`REQ-SESS-024`, `REQ-TRANS-016`).

`validate_explicit_server_ip()` in `arodonata.adapters.checkpoint.target_resolver` SHALL reject blank or whitespace-only `explicit_server_ip` with `ValidationError` before invoking `collect_hosts_fn` or `refresh_domain_fn`, and SHALL recognize `endpoint.host` as an IP literal using `_is_ip_literal(endpoint.host) or is_normalized_ip_literal(endpoint.host)` so bracketed, scoped, or IPv4-mapped IP literals bypass DNS resolution.

#### Scenario: SCN-SESS-027-1 — Blank explicit_server_ip fails fast and normalized IP literals skip DNS resolution

- **GIVEN** a call to `validate_explicit_server_ip()` with `explicit_server_ip="   "` or with `endpoint.host` formatted as a normalized IPv6/IPv4-mapped literal (such as `"[::ffff:10.0.0.1]"` or `"fe80::1%eth0"`)
- **WHEN** `validate_explicit_server_ip()` validates inputs and resolves endpoint addresses
- **THEN** blank `explicit_server_ip` SHALL raise `ValidationError` before `collect_hosts_fn` or `refresh_domain_fn` is called
- **AND** normalized IP literals on `endpoint.host` SHALL be treated as IP literals without invoking `_resolve_hostname_ips()`

### Requirement: WriteSession Algebraic Lifecycle, Dirty Lock-Leak Guard, Failover Pinning, and Cancel-Safe Cleanup

**ID**: REQ-SESS-028\
**Intent**: Prevent object lock leaks (`EA-003`), stale cache reads after indeterminate publish, IP-hopping, and dropped logouts.\
**Non-goals**: Changing synchronous `ArodonataClient.write_session(...)` return type or discarding zero-write `publish_on_exit=False` blocks.

`WriteSession` SHALL enforce `WriteSessionState(StrEnum)`, `is_closed`, `has_uncommitted_writes`, and idempotent `.published`/`.discarded` properties. Active `WriteSession` SHALL block non-cached failover IP-hopping, sync in-block `publish`/self-`discard` checkpoints, auto-discard dirty `publish_on_exit=False` exits unless `discard_on_exit=False`, invalidate cache without discard on indeterminate `publish`, run cancel-safe cleanup, and meet `WriteSession.yaml` v2.

#### Scenario: SCN-SESS-028-1 — WriteSessionState transitions, idempotent flags, and in-block manual publish/self-discard checkpoints

- **GIVEN** an active `WriteSession` whose caller runs `api_call("publish")`, self-`discard` (`uid` absent or matching `ws.session_uid` case-insensitively), or foreign/unknown-UID `discard {"uid": ...}`, or assigns `.published` / `.discarded` directly
- **WHEN** the command completes or the block exits
- **THEN** in-block manual `publish` and self-`discard` SHALL record a checkpoint keeping `ws.state == ACTIVE` (so subsequent calls in the same block remain bound to `ws`) while clearing `ws.overlay` and `has_uncommitted_writes`, and foreign/unknown-UID `discard` SHALL leave `ws` unchanged
- **AND** clean exit without further writes SHALL finalize `PUBLISHED`/`DISCARDED` without duplicate API calls, `clear_sid()` SHALL transition `active -> closed` and set `is_closed = True`, `get_write_session()` SHALL return `None` when `state != ACTIVE` or `is_closed`, and forbidden transitions (`published <-> discarded`, `publish_indeterminate -> discarded`, `closed -> published|discarded`) SHALL raise `SessionStateError`

#### Scenario: SCN-SESS-028-2 — Dirty publish_on_exit=False auto-discards by default and indeterminate publish invalidates cache

- **GIVEN** a `write_session(..., publish_on_exit=False)` block with `discard_on_exit=True` vs. `discard_on_exit=False` that dispatches mutating writes vs. non-mutating commands (`show-*`, `verify-policy`, `install-policy`, `run-script`, `revert-to-revision`, `take-over-session`), or a `publish` failing with `CancelledError` / `TransportError(request_sent=True)` / `ApiTimeoutError` / `TaskTimeoutError` / `TaskPollError` / `task_partially_succeeded` / `task_partial_failure_indeterminate` / `task_unknown` / `invalid_json_response` / `502..504`
- **WHEN** the `write_session()` block exits
- **THEN** dirty `publish_on_exit=False` exits with `discard_on_exit=True` SHALL run shielded `discard` before `logout` (`EA-003`) while zero-write or `discard_on_exit=False` blocks SHALL exit without `discard`
- **AND** indeterminate `publish` (via shared `classify_publish_outcome()`) SHALL transition `ws` to `publish_indeterminate`, skip `discard`, and invoke `on_domain_invalidated()`

#### Scenario: SCN-SESS-028-3 — Non-cached sessions disable failover IP-hopping, _mutate_object gates discard, and nested cancellation completes logout

- **GIVEN** an active `WriteSession` or explicit dedicated `sid` (`not ctx.using_cached_sid`) hitting a read-only connect/failover condition inside `AMgmtClient.api_call()`, a failing `ClientInventoryMixin._mutate_object()` discard, or a second `asyncio.CancelledError` arriving during `discard`
- **WHEN** `api_call()`, `_mutate_object()`, or `run_write_session_lifecycle()` executes cleanup
- **THEN** `AMgmtClient.api_call()` SHALL trigger failover only when `ctx.active_ws is None and ctx.using_cached_sid`, `_mutate_object()` SHALL set `ws.discarded = True` only on confirmed `discard_res.success`, and `logout_sid` SHALL still run deterministically before re-raising `CancelledError`

### Requirement: SessionOverlay Partial-Update Merge and Synthetic Rename Fidelity

**ID**: REQ-SESS-029\
**Intent**: Ensure `SessionOverlay` preserves previously known object/service fields across partial `set-*` responses and eliminates duplicate synthetic `overlay:<type>:<old_name>` entries on rename.\
**Non-goals**: Modeling server-side validation rules inside `SessionOverlay` or persisting overlay entries across `publish` / `discard`.

`SessionOverlay` updates via `update_overlay_from_command()` SHALL merge partial `set-*` payloads/responses onto any existing overlay entry without erasing previously recorded attributes (such as `ipv4_address`) and SHALL remove stale synthetic `overlay:<type>:<old_name>` entries on rename (`new-name`) without leaving duplicates.

#### Scenario: SCN-SESS-029-1 — Partial set-* preserves prior fields and rename removes stale synthetic key

- **GIVEN** a `SessionOverlay` containing a newly added or updated object/service with `ipv4_address` (under a real or synthetic `overlay:<type>:<old_name>` UID)
- **WHEN** a partial `set-*` updates only `comments` or renames the entity via `new-name` with a minimal API response
- **THEN** the merged overlay entry SHALL retain `ipv4_address` alongside the updated fields
- **AND** renaming SHALL delete the stale `overlay:<type>:<old_name>` entry so no duplicate entity appears in `apply_to_objects()` / `apply_to_services()`

#### Scenario: SCN-SESS-029-2 — Stateful property oracle verifies SessionOverlay against reference model

- **GIVEN** arbitrary sequences of `add`, partial `set`, `rename`, `delete`, and `clear` operations generated by a Hypothesis `RuleBasedStateMachine`
- **WHEN** `tests/property/test_write_session_invariants.py` (`INV-WS-001..003`) runs against `SessionOverlay` and `WriteSession`
- **THEN** `SessionOverlay` lookup and merge views SHALL match the reference model on every step with zero stale synthetic duplicates


---

### OpenSpec Capability: `transport-and-tls` (`openspec/specs/transport-and-tls/spec.md`)

# Transport, TLS Identity Verification, and Task Polling Specification

## Purpose

Defines the native `asyncio` Check Point Management API HTTPS transport (`AMgmtClient`), pre-request SHA-256 certificate fingerprint identity verification and TOFU persistence, verified keep-alive connection pooling, socket-level connect and read timeout handling without unsafe retries, asynchronous `show-task` polling, and continuity-verified pagination (`api_query`).

## Requirements

### Requirement: Strict Web API Command Name Validation

**ID**: REQ-TRANS-001\
**Intent**: Block path traversal, query injection, and malformed API commands on the client before opening connections, logging in, or touching pools.\
**Non-goals**: Payload schema validation against Check Point API reference (`REQ-APIREF-004`).

`AMgmtClient` transport and `api_call` execution SHALL strip at most one leading `/web_api/` or `web_api/` prefix and validate the resulting Check Point Web API command string against `^[a-z0-9]+(-[a-z0-9]+)*$` before `is_readonly_command()` classification, login, or request URL construction, rejecting whitespace, remaining slashes, traversal, percent-encoding, and uppercase characters.

#### Scenario: SCN-TRANS-001-1 — Path traversal or malformed command rejected before network I/O

- **WHEN** `AMgmtClient.api_call` or transport execution receives a command violating `^[a-z0-9]+(-[a-z0-9]+)*$` after single leading `/web_api/` or `web_api/` normalization (such as `"show-hosts/../publish"`, `"show-x/%2e%2e/publish"`, `"../../gaia_api/v1.7/run-script"`, `"show-hosts?x=1"`, `" show-hosts "`, or `"SHOW-HOSTS"`)
- **THEN** the client SHALL raise `ValidationError` immediately before `is_readonly_command()` classification, session login, connection acquisition, or sending any network bytes
- **AND** a single leading `"/web_api/publish"` or `"web_api/show-hosts"` prefix SHALL normalize cleanly to `"publish"` or `"show-hosts"` before classification

### Requirement: Pre-Request TLS Certificate Fingerprint Verification

**ID**: REQ-TRANS-002\
**Intent**: Pin and verify management server TLS identities after handshake and prior to sending any secrets, headers, or payloads.\
**Non-goals**: TOFU known-hosts file locking and IPv6 key syntax (`REQ-TRANS-003`).

The transport SHALL verify the server certificate SHA-256 fingerprint at `host:port` immediately after the TLS handshake and BEFORE sending HTTP headers, credentials, API keys, or payloads across `"pinned"`, `"tofu"`, and `ARODONATA_LAB`-gated `"lab-memory"` modes, bind `SSLContext` creation to `TrustPolicy`, log TOFU first-contact warnings and `arodonata.tls_decision` spans, forbid proxies (`trust_env=False`), and never retry `ServerIdentityError`.

#### Scenario: SCN-TRANS-002-1 — Untrusted certificate refused in pinned mode

- **GIVEN** `tls_trust="pinned"` where the server at `host:port` presents a certificate whose SHA-256 fingerprint is absent from both the trust store and `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** a connection is established
- **THEN** the connection SHALL close before any request bytes are sent
- **AND** `UnknownServerCertificateError` (or `CertificateMismatchError` if another fingerprint was pinned) SHALL be raised with `"No request was sent."` in the message

#### Scenario: SCN-TRANS-002-2 — Known MDS member fingerprint accepted on a new domain IP

- **GIVEN** a domain server IP presenting a certificate whose SHA-256 fingerprint is already trusted for another address in the trust store or `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** the transport connects to that domain IP
- **THEN** the certificate SHALL be accepted (and recorded as `known-identity` in `"tofu"` mode)

#### Scenario: SCN-TRANS-002-3 — Lab-memory mode restricted to lab environment

- **WHEN** `tls_trust="lab-memory"` is configured without `ARODONATA_LAB` set in the environment
- **THEN** trust configuration initialization SHALL raise `ConfigurationError`

#### Scenario: SCN-TRANS-002-4 — Proxy connections and unverified sender seams rejected

- **WHEN** proxy environment variables (`HTTPS_PROXY`, `ALL_PROXY`) are present, a proxy connection is attempted, or a custom sender seam lacks peer certificate verification outside explicit unit test fixtures
- **THEN** the transport SHALL ignore ambient proxy variables (`trust_env=False`), refuse proxy connections before sending request bytes, and never bypass pre-request certificate verification

#### Scenario: SCN-TRANS-002-5 — Identity errors are never retried

- **WHEN** a connection raises `ServerIdentityError` (`CertificateMismatchError`, `UnknownServerCertificateError`, or `TrustStoreError`)
- **THEN** login, keepalive, and task-wait loops SHALL propagate the error immediately without retrying

#### Scenario: SCN-TRANS-002-6 — First-contact TOFU and lab-memory trust emit audit warning, record tls_decision span attribute, and bind SSLContext to TrustPolicy

- **WHEN** `TrustPolicy.verify_der()` / `verify_fingerprint()` trusts a server on first contact (`"tofu"` or `"lab-memory"`), matches a stored or pinned certificate, or rejects an untrusted/mismatched/missing certificate, OR when `TrustPolicy.create_ssl_context()` / `create_verified_ssl_context()` creates a client `SSLContext`
- **THEN** first-contact `"tofu"` and `"lab-memory"` acceptance SHALL emit a structured `WARNING` audit log (`event="tls_tofu_first_contact"`, `host`, `port`, `fingerprint`, `mode`) without secrets or SIDs
- **AND** OpenTelemetry spans SHALL record `arodonata.tls_decision` (`"pinned_match"`, `"tofu_match"`, `"stored_match"`, `"tofu_first_contact"`, `"lab_memory_first_contact"`, `"known_identity_match"`, `"lab_memory_match"`, `"mismatch"`, `"unpinned_rejected"`, or `"missing_cert"`)
- **AND** `TrustPolicy.create_ssl_context()` / `create_verified_ssl_context(policy)` SHALL return a `PolicyBoundSSLContext` enforcing TLS 1.2+, `OP_NO_COMPRESSION`, and HTTP/1.1 ALPN bound to the validated `TrustPolicy`, while `FingerprintTCPConnector` SHALL reject invalid `TrustPolicy` objects with `ConfigurationError`

### Requirement: Atomic Cross-Process Known-Hosts Persistence and IPv6 Key Normalization

**ID**: REQ-TRANS-003\
**Intent**: Prevent multi-worker TOFU known-hosts file corruption, enforce owner-only directory/file security, and support IPv6 literal endpoints reliably.\
**Non-goals**: TLS trust mode policy enforcement (`REQ-TRANS-002`).

TLS trust-store persistence SHALL create parent directories with `0700`, reject symlinked trust stores (`S_ISLNK`) and non-sticky group/world-writable parent directories before network I/O, write `tls_known_hosts.json` (`0600`) under cross-process locking atomically, and normalize RFC-compliant IPv6 `[host]:port` keys.

#### Scenario: SCN-TRANS-003-1 — First contact learned in TOFU mode

- **GIVEN** `tls_trust="tofu"` and `host:port` absent from `tls_known_hosts.json`
- **WHEN** the first TLS handshake completes
- **THEN** the SHA-256 fingerprint SHALL be persisted atomically to `tls_known_hosts.json` (mode `0600`) under an exclusive OS lock after re-reading and merging on-disk entries
- **AND** a subsequent connection to `host:port` presenting a different fingerprint SHALL raise `CertificateMismatchError`

#### Scenario: SCN-TRANS-003-2 — IPv6 host and port keys parsed without ambiguity

- **WHEN** a management server or domain endpoint uses an IPv6 literal (`[2001:db8::1]:443` or `2001:db8::1`)
- **THEN** both `tls_known_hosts.json` and `ARODONATA_TLS_FINGERPRINTS` SHALL normalize and match `[ipv6]:port` without splitting on internal colons

#### Scenario: SCN-TRANS-003-3 — Symlinked trust store or unsafe parent directory permissions rejected before network I/O

- **WHEN** `tls_known_hosts.json` or its lock target is a symlink, its parent directory has unsafe group/world write bits without a sticky bit, OR an owner-managed `euid` store in `"tofu"` mode has group/world read bits (`S_IRGRP | S_IROTH`) vs a `uid=0` read-only mounted `ConfigMap` (`0444`/`0644`)
- **THEN** `TrustStore` SHALL raise `TrustStoreError` for symlinks and unsafe writable dirs before API requests, create new parent dirs with mode `0700`, emit a `WARNING` for over-readable `euid` `tofu` stores, and preserve compatibility with `uid=0` read-only mounts

### Requirement: Verified Connection Pooling for Read-Only and Session-Scoped Commands

**ID**: REQ-TRANS-004\
**Intent**: Reduce TLS handshake overhead across sequential read-only and dedicated-session commands without leaking SIDs or missing host-key eviction.\
**Non-goals**: Socket timeout classification (`REQ-TRANS-007`) or task polling (`REQ-TRANS-005`).

The HTTPS transport SHALL pool fingerprint-verified keep-alive connections keyed by canonicalized `(host, port)` (lowercase DNS, uncompressed-agnostic RFC-5952 IPv6) for up to 10s idle and `< 95` requests, closing matching canonical idle sockets on `close_host`/`close_scope` and non-pooled commands without exposing raw `sid`s.

#### Scenario: SCN-TRANS-004-1 — Consecutive show commands reuse verified keep-alive connection

- **WHEN** two `show-*` API calls target the same `(server_ip, port)` within 10 seconds and below 95 requests on that socket
- **THEN** the second call SHALL reuse the pooled verified connection without repeating the TCP/TLS handshake

#### Scenario: SCN-TRANS-004-2 — Mutating commands and idle connections bypass reuse

- **WHEN** a session-boundary command (`login`, `logout`, `keepalive`, `publish`, `discard`, `continue-session`, `switch-session`, `take-over-session`, `disconnect`), an un-scoped non-`show-*` command, `close_host`/`close_scope` with mixed-case hostname or equivalent IPv6 spelling (`"2001:0db8::1"` / `"[2001:db8::1]"`), or a call after `> 10s` idle runs
- **THEN** the transport SHALL canonicalize the host key, close all matching idle pooled sockets before connecting, send `Connection: close`, and open a fresh TLS-verified connection

#### Scenario: SCN-TRANS-004-3 — Sequential commands within a dedicated session reuse session-scoped keep-alive connection

- **WHEN** non-boundary commands (`show-session`, `add-*`, `set-*`, `delete-*`, `show-task`) run with a dedicated `session_scope` on the same `(server_ip, port)` within 10s and `< 95` requests
- **THEN** they SHALL reuse the pooled connection isolated to that `session_scope` without setting `Connection: close`, while keeping shared read-only calls and distinct `session_scope`s isolated

#### Scenario: SCN-TRANS-004-4 — Pooled socket rotates cleanly before server max-keepalive request limit

- **WHEN** a pooled socket reaches 95 HTTP requests or signals closure (`should_close`)
- **THEN** the transport SHALL close that socket on release instead of re-pooling it so the next request opens a fresh verified connection before the server's 100-request keep-alive limit

### Requirement: Self-Managed Asynchronous Task Polling

**ID**: REQ-TRANS-005\
**Intent**: Handle long-running Check Point async operations reliably without blocking event loops or misclassifying partial task failures as success.\
**Non-goals**: Paging over task-based query results (`REQ-TRANS-006`).

`AMgmtClient` SHALL execute Check Point Web API commands asynchronously without blocking worker threads and poll any returned `task-id` / `tasks` entries via `show-task` using exponential backoff (`2s` up to `10s`) under the separate `task_timeout` budget.

#### Scenario: SCN-TRANS-005-1 — Successful task completion returns final show-task response

- **WHEN** an API command (`publish`, `install-policy`, `revert-to-revision`, `assign-global-assignment`, etc.) returns a task identifier
- **THEN** `AMgmtClient` SHALL poll `show-task` until all tasks reach terminal state and return `success=True` only when every task's status is in the explicit success allowlist (`succeeded`)

#### Scenario: SCN-TRANS-005-2 — Failed or partially succeeded task returns success=False without raising

- **WHEN** a polled server task finishes with `failed` or `partially succeeded`
- **THEN** `api_call` SHALL return `ApiCallResult(success=False, ...)` with the raw `show-task` payload and error message rather than raising an exception

#### Scenario: SCN-TRANS-005-3 — Tolerance of transient poll failures

- **WHEN** individual `show-task` polls fail or time out transiently fewer than 5 consecutive times within `task_timeout`
- **THEN** polling SHALL continue until completion, or raise `TaskPollError` on 5 consecutive poll failures or `TaskTimeoutError` (`TimeoutError` subclass) if `task_timeout` expires

### Requirement: Continuity-Verified Object Listing Pagination

**ID**: REQ-TRANS-006\
**Intent**: Guarantee gap-free and duplicate-free multi-page Check Point object listings even under concurrent SmartConsole mutations.\
**Non-goals**: Rulebase section-merge pagination (`REQ-RULE-001`).

`AMgmtClient.api_query()` SHALL page object listings in chunks (default 300, max 500), acquiring and releasing a per-MDS concurrency slot per page so short API calls can interleave between pages, and verifying `from`, `to`, `total`, and object UID uniqueness across pages.

#### Scenario: SCN-TRANS-006-1 — Boundary swap duplicate UID recovery

- **WHEN** Check Point reorders two equal-name objects across a page boundary, producing a duplicate UID on the new page
- **THEN** `api_query` SHALL drop the duplicate and re-read a small boundary window (up to 10 objects on each side) in one request to recover the displaced object without restarting the full listing

#### Scenario: SCN-TRANS-006-2 — Total count change or continuity break triggers single restart

- **WHEN** `total` changes mid-listing, `from`/`to` continuity breaks, or the distinct UID count disagrees with `total`
- **THEN** `api_query` SHALL restart once from the initial offset, and if the second pass also fails continuity checks, return a failed `ApiQueryResult` with `code="paging_inconsistent"` instead of silent gaps or duplicates

#### Scenario: SCN-TRANS-006-3 — Task-based query commands paged through show-task polling

- **WHEN** `api_query` executes a task-based query command (such as `show-changes` or `show-logs`)
- **THEN** each page SHALL run via `api_call` (`show-task` polling unpacking `tasks[].task-details[]`) until `to >= total`, failing the entire query if any page fails or stops advancing

#### Scenario: SCN-TRANS-006-4 — Optional early-stop predicate halts descending pagination safely

- **WHEN** `paginate_objects(..., stop_when=...)` (or `api_query(..., stop_when=...)`) completes boundary-swap recovery on a page and `stop_when(items)` returns `True`
- **THEN** pagination SHALL stop cleanly without fetching remaining older pages and SHALL return `success=True` with the collected pages and server `total` without triggering a final-count `paging_inconsistent` error

### Requirement: Socket-Level Connect and Read Timeouts Without Automatic Resend

**ID**: REQ-TRANS-007\
**Intent**: Enforce unambiguous failure semantics and never double-execute non-idempotent Check Point commands after bytes leave the socket.\
**Non-goals**: Timeout budget settings resolution (`REQ-CONFIG-004`) or bounded client-layer retries for read-only `show-*` commands (`REQ-TRANS-012`).

`AMgmtClient` HTTPS transport SHALL enforce connect/read timeouts and `max_response_bytes` limits, disable redirects (`allow_redirects=False`), classify `TransportError` (`phase="connect"` / `request_sent=False` before send, including `RateLimitTimeoutError`, vs `"read"` / `"post-send"` with `request_sent=True` and `retryable_readonly_read`), and never resend at the transport layer or via CMA failover after `request_sent=True`.

#### Scenario: SCN-TRANS-007-1 — Socket connect or handshake timeout

- **WHEN** TCP connect or TLS handshake exceeds `connect_timeout`, OR local MDS concurrency slot acquisition raises `RateLimitTimeoutError` before any network I/O
- **THEN** TCP/TLS timeouts SHALL raise `ApiTimeoutError` (`TimeoutError` subclass) with `phase="connect"`, `request_sent=False`, and target `host`/`port`, and `RateLimitTimeoutError` SHALL set `request_sent=False` so callers know no bytes were transmitted

#### Scenario: SCN-TRANS-007-2 — Socket read timeout

- **WHEN** waiting for the server's HTTP response exceeds the call's read timeout
- **THEN** the transport SHALL raise `ApiTimeoutError` with `phase="read"`, `request_sent=True`, `retryable_readonly_read=False`, naming the server and command and warning that the command may still have executed

#### Scenario: SCN-TRANS-007-3 — Connection reset or broken pipe after request transmission never resends

- **WHEN** the peer resets or closes the connection (`ConnectionResetError`, `BrokenPipeError`, `ServerDisconnectedError`, or post-connect `ClientOSError`) after request bytes were written
- **THEN** the transport SHALL close pooled sockets for `(host, port)` and raise `TransportError` with `phase="post-send"` and `request_sent=True`, never resending at the transport layer
- **AND** mutating, session-lifecycle, and non-`show-*` commands, `BrokenPipeError`, and CMA failover recovery SHALL NEVER resend or switch servers after `request_sent=True`

#### Scenario: SCN-TRANS-007-4 — HTTP redirects are never followed

- **WHEN** the server responds with any `3xx` redirect status (`301`, `302`, `303`, `307`, `308`)
- **THEN** the transport SHALL NOT follow the redirect (`allow_redirects=False`), SHALL NOT transmit `X-chkp-sid` or request bodies to `Location`, and SHALL fail the call immediately with `retryable_readonly_read=False`

#### Scenario: SCN-TRANS-007-5 — Oversized HTTP response body rejected before unbounded memory buffering

- **WHEN** a server sends a response whose `Content-Length` header or streamed byte count exceeds `ArodonataSettings.max_response_bytes`
- **THEN** `ApiTransport` SHALL abort reading at `max_response_bytes + 1` bytes, close the socket without pooling, raise `TransportError` with `phase="read"`, `request_sent=True`, `retryable_readonly_read=False`, and never automatically resend the request

### Requirement: Atomic Multi-Key TOFU Binding and Cooldown-Safe Login Locking

**ID**: REQ-TRANS-008\
**Intent**: Eliminate TOFU trust-store poisoning, asymmetric hostname/IP binding gaps, premature read-SID eviction, and distributed login-lock TTL exhaustion under load.\
**Non-goals**: Replacing SHA-256 fingerprint pinning or altering Check Point server-side throttle limits.

TLS trust verification MUST bind both `(hostname, port)` and `(resolved_ip, port)` atomically before writing TOFU entries to disk. Read timeouts and non-failover connect errors MUST NOT evict healthy cached read-only SIDs, and login rate-limit cooldown waits MUST complete before acquiring the distributed login DB lock.

#### Scenario: SCN-TRANS-008-1 — Atomic multi-key TOFU persistence and symmetric hostname pin binding

- **GIVEN** a `tofu` or `lab-memory` trust store where `(resolved_ip, port)` is already pinned or two workers race on concurrent dual-key TOFU writes
- **WHEN** a hostname connection verifies a matching or conflicting certificate fingerprint
- **THEN** a matching fingerprint SHALL bind `(hostname, port)` symmetrically when `identity_host` is present and not yet recorded
- **AND** conflicting multi-key writes SHALL check all target keys atomically under the trust-store lock so a rejected certificate is never persisted

#### Scenario: SCN-TRANS-008-2 — Read-SID preservation on read timeout and pre-lock cooldown waiting

- **GIVEN** a cached read-only SID experiencing an `ApiTimeoutError` or non-failover `TransportError`, or a queued login facing an active rate-limit cooldown
- **WHEN** `api_call()` handles the read timeout/connect failure or `LoginGate` acquires a login slot
- **THEN** healthy cached read-only SIDs SHALL remain cached without premature eviction or orphaned sessions
- **AND** `LoginGate` SHALL wait out any active in-process cooldown before acquiring the distributed database lock

### Requirement: Canonical Host Keys and Cumulative Read-Phase Timeouts

**ID**: REQ-TRANS-009\
**Intent**: Eliminate mixed-case TLS pin bypasses, fragmented host/IP rate-limit keys, and unbounded slow-trickle response reads.\
**Non-goals**: Changing default timeout numbers (`REQ-CONFIG-004`) or TOFU/pinned trust modes (`REQ-TRANS-002`).

All TLS pin lookups, known-host persistence, connection pooling, target resolution, and per-server rate-limiter/login-gate keying MUST canonicalize hosts uniformly (lowercase DNS hostnames and compressed IPv6). Every HTTPS Management API call MUST also enforce a cumulative response read-phase deadline bounded by the effective `read_timeout` across headers and body streaming.

#### Scenario: SCN-TRANS-009-1 — Case-insensitive DNS hostnames and canonical IPv6 keys across TLS and rate limiting

- **GIVEN** `ARODONATA_TLS_FINGERPRINTS` pins `"mgmt.example.com:443=<LEGIT_FP>"` or a rate-limiter/login-gate slot tracks `"2001:db8::1"`
- **WHEN** a caller connects with mixed-case `"MGMT.EXAMPLE.COM"` or uncanonicalized `"2001:0db8::1"`
- **THEN** TLS pin lookup and trust-store persistence SHALL normalize `"MGMT.EXAMPLE.COM"` to `"mgmt.example.com:443"` and reject rogue or cross-host certificates with `CertificateMismatchError`
- **AND** rate-limiter slots and login cooldown gates SHALL map `"2001:0db8::1"` and `"2001:db8::1"` to the identical canonical key

#### Scenario: SCN-TRANS-009-2 — Slow-trickle responses fail closed at cumulative read_timeout

- **GIVEN** a Management API endpoint sends response headers or 1-byte body chunks every few seconds below idle `sock_read`
- **WHEN** cumulative response reading exceeds the effective `read_timeout` budget
- **THEN** the transport SHALL abort reading and raise `ApiTimeoutError(phase="read", request_sent=True)` without automatic resend
- **AND** the host connection pool entry SHALL be evicted so the slow-trickle stream cannot outlive distributed lock TTLs

### Requirement: Port-Aware TLS Pin Binding, Canonical Discovery Rate Limits, and Bounded Recovery Paging

**ID**: REQ-TRANS-010\
**Intent**: Ensure non-default management ports honor port-less TLS pins, discovery traffic shares canonical per-IP rate limits, and boundary recovery paging obeys configured ceilings.\
**Non-goals**: Changing explicit `host:port=fingerprint` parsing precedence (`REQ-TRANS-002`) or default pagination page sizes (`REQ-CONFIG-009`).

Port-less entries in `ARODONATA_TLS_FINGERPRINTS` MUST bind to `settings.mgmt_port` rather than hardcoded port `443`. MDS topology discovery MUST acquire rate-limiter slots on the resolved canonical server IP rather than raw hostnames. Boundary-swap duplicate recovery in `api_query()` MUST enforce `max_query_pages` and `max_query_objects` ceilings.

#### Scenario: SCN-TRANS-010-1 — Port-less TLS pin matches non-default mgmt_port and discovery uses resolved IP rate slot

- **GIVEN** a server configured with `mgmt_port=8443`, hostname `"mgmt.example.com"` resolving to `"10.0.0.50"`, and port-less pin `"10.0.0.50=<LEGIT_FP>"`
- **WHEN** the client connects to `"10.0.0.50:8443"` and executes MDS domain discovery
- **THEN** `TrustPolicy` SHALL bind the pin to `"10.0.0.50:8443"` and reject mismatched certificates instead of falling back to TOFU or cross-host pins
- **AND** MDS discovery SHALL acquire its `RateLimiter` slot under canonical `"10.0.0.50"` rather than `"mgmt.example.com"`

#### Scenario: SCN-TRANS-010-2 — Boundary-swap pagination recovery enforces max_query_pages and max_query_objects

- **GIVEN** `max_query_pages=2` and `max_query_objects=5` during `api_query()` pagination across concurrent modifications
- **WHEN** page 2 returns a boundary-swap duplicate UID and triggers a boundary recovery window request
- **THEN** `api_query()` SHALL count the recovery request against `max_query_pages` and check recovered items against `max_query_objects`
- **AND** exceeding either limit SHALL return `ApiQueryResult(success=False, code="paging_limit_exceeded")`

### Requirement: Bare TLS Fingerprint Global Anchor Semantics

**ID**: REQ-TRANS-011\
**Intent**: Document and verify the trust boundary when operators configure host-less bare SHA-256 fingerprints or keyed pins in `ARODONATA_TLS_FINGERPRINTS`.\
**Non-goals**: Direct per-host `host:port=FINGERPRINT` matching (`REQ-TRANS-002`) or known-hosts file persistence (`REQ-TRANS-003`).

Host-less (bare) SHA-256 entries configured in `ARODONATA_TLS_FINGERPRINTS` SHALL register as global `*:<idx>` trust anchors across `"tofu"`, `"pinned"`, and `"lab-memory"` modes, while keyed `host:port=FINGERPRINT` entries SHALL reject mismatches strictly on their specified `host:port` and serve as known-identity anchors (`SCN-TRANS-002-2`) for otherwise unpinned addresses.

#### Scenario: SCN-TRANS-011-1 — Bare fingerprint acts as global cluster anchor in pinned mode while keyed pin stays host-bound

- **GIVEN** `tls_trust="pinned"` with a bare SHA-256 fingerprint configured in `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** `TrustPolicy` verifies a certificate matching that bare fingerprint on any managed `host:port`
- **THEN** verification SHALL accept the certificate as a globally trusted cluster anchor without failing for missing per-host pin keys
- **AND** an unknown certificate fingerprint on that host SHALL still be rejected with `ServerIdentityError`

### Requirement: Bounded Fresh-Socket Retry for Read-Only Show Commands on Truncated Response Reads

**ID**: REQ-TRANS-012\
**Intent**: Prevent a single mid-stream HTTP payload truncation or peer disconnect during long `show-*` pagination from aborting an entire multi-thousand-object domain sync while preserving the C8 non-resend invariant for all non-read-only commands.\
**Non-goals**: Retrying mutating or session-lifecycle commands, retrying socket read timeouts (`REQ-TRANS-007`), or changing keep-alive pool limits (`REQ-TRANS-004`).

`AMgmtClient` SHALL allow bounded same-target fresh-socket retries (`settings.readonly_transport_retries`, default `2`, `0` disables) exclusively for strictly idempotent read-only `show-*` commands on `TransportError(retryable_readonly_read=True)` (`ClientPayloadError`/`TransferEncodingError`, `ServerDisconnectedError`, or `ConnectionResetError`), evicting pooled sockets, sending `Connection: close`, backing off outside `RateLimiter` slots, and preserving cached SIDs.

#### Scenario: SCN-TRANS-012-1 — Truncated show-hosts page recovers transparently on a fresh non-pooled socket without restarting pagination

- **GIVEN** `AMgmtClient.api_query("mds1", "show-hosts", ...)` paginating across multiple pages with `readonly_transport_retries=2`
- **WHEN** a mid-listing page fails with `aiohttp.ClientPayloadError` (`TransferEncodingError`), `aiohttp.ServerDisconnectedError`, or `ConnectionResetError` during response read
- **THEN** `ApiTransport` SHALL evict pooled sockets for `(host, port)` and raise `TransportError(request_sent=True, retryable_readonly_read=True)`
- **AND** `AMgmtClient` SHALL release its `RateLimiter` slot, sleep a short jittered backoff, retry that exact page against the same target with a fresh non-pooled connection (`Connection: close`, never re-pooled) while preserving the cached read-only SID, and complete pagination without restarting from offset `0`

#### Scenario: SCN-TRANS-012-2 — Mutating, session-lifecycle, and non-retryable commands never retry after request_sent=True

- **GIVEN** `AMgmtClient.api_call()` with `readonly_transport_retries=2`
- **WHEN** any mutating or non-`show-*` command (`add-host`, `set-host`, `delete-host`, `publish`, `discard`, `run-script`, `login`, `logout`, `keepalive`, `where-used`) encounters `ClientPayloadError`, `ServerDisconnectedError`, or `ConnectionResetError`, OR any `show-*` command encounters `ApiTimeoutError(phase="read")`, `BrokenPipeError`, `3xx` redirect, `max_response_bytes`, or `ServerIdentityError`
- **THEN** `AMgmtClient` SHALL execute at most 1 attempt and propagate the error immediately without retrying or triggering CMA failover

#### Scenario: SCN-TRANS-012-3 — Retry ceiling and disable switch bound show-* recovery attempts deterministically

- **GIVEN** a `show-hosts` endpoint that fails persistently with `ClientPayloadError` (`TransferEncodingError`)
- **WHEN** `AMgmtClient.api_call()` executes with `readonly_transport_retries=2` vs `readonly_transport_retries=0`
- **THEN** `readonly_transport_retries=2` SHALL execute 3 total attempts (1 initial plus 2 fresh-socket retries) and raise `TransportError` with SIDs redacted in any retry warning logs
- **AND** `readonly_transport_retries=0` SHALL execute exactly 1 attempt without retrying

### Requirement: Symmetric TLS Pin Dual-Key Binding, Ancestor Validation, and Read-Only Failover Retries

**ID**: REQ-TRANS-013\
**Intent**: Prevent TOFU dual-key MITM gaps, unsafe parent directory creation, and lost read-only retry protection on failover.\
**Non-goals**: Modifying pinned-mode read-only constraints or allowing retries on mutating commands.

Explicit `ARODONATA_TLS_FINGERPRINTS` pins SHALL check unpinned counterpart keys for conflicts and symmetrically bind them in `tofu` or `lab-memory` mode, storage directory creation SHALL validate the nearest existing ancestor before creating missing parents, and read-only retry protection SHALL remain active across domain failover and expired-SID retries without unbounded fallback reads.

#### Scenario: SCN-TRANS-013-1 — Explicit TLS pin validates and symmetrically binds unpinned counterpart in TOFU and lab-memory modes

- **GIVEN** default `tofu` (or `lab-memory`) trust mode with an explicit pin for either the hostname or resolved IP
- **WHEN** an initial TLS handshake succeeds against that explicit pin
- **THEN** any conflicting entry for the unpinned counterpart SHALL raise `ServerIdentityError`
- **AND** the unpinned counterpart key SHALL be bound symmetrically (persisted in `tofu` mode, in-memory in `lab-memory` mode, and skipped in `pinned` mode)

#### Scenario: SCN-TRANS-013-2 — Nearest existing ancestor directory is validated before TrustStore or SQLite directory creation

- **GIVEN** a `tls_known_hosts.json` or SQLite cache path whose immediate parent directories do not yet exist
- **WHEN** Arodonata prepares to create the missing parent directory hierarchy
- **THEN** Arodonata SHALL walk missing parents without following symlinks and validate security of the nearest existing ancestor before calling directory creation

#### Scenario: SCN-TRANS-013-3 — Read-only retry protection is preserved across domain failover and expired-SID retries without unbounded fallback reads

- **GIVEN** an idempotent `show-*` command experiencing domain failover or an expired read-only SID
- **WHEN** the command is retried on the replacement session or target
- **THEN** bounded fresh-socket retry protection SHALL apply identically to the initial call while mutating commands remain single-attempt
- **AND** transport response reading SHALL enforce streaming byte caps with no unbounded buffered fallback path

### Requirement: Separate Task Polling Budget, Ordered DNS Selection, and Non-Blocking Trust Store I/O

**ID**: REQ-TRANS-014\
**Intent**: Prevent HTTP per-call timeouts from truncating long-running `show-task` waits, avoid arbitrary IPv6 string bias on dual-stack hosts, and prevent synchronous trust-store disk locks from stalling the asyncio event loop.\
**Non-goals**: Changing `task_timeout` default (`900s`) or relaxing pre-request TLS fingerprint checks (`REQ-TRANS-002`).

`AMgmtClient.api_call()` SHALL poll asynchronous tasks under `settings.task_timeout` (or an explicit `task_timeout` override) rather than the HTTP `timeout` budget, DNS pinning SHALL preserve `getaddrinfo()` candidate order instead of lexicographical string sorting, and TLS verification SHALL offload trust-store file I/O off the event loop with bounded non-blocking locking and unified transport error mapping.

#### Scenario: SCN-TRANS-014-1 — Per-call HTTP timeout does not truncate show-task polling under task_timeout

- **GIVEN** `AMgmtClient` configured with `task_timeout=60.0` and a command returning a `task-id`
- **WHEN** `api_call(..., timeout=1.0, wait_for_task=True)` executes and `show-task` finishes after `3s`
- **THEN** HTTP request execution SHALL enforce the `1.0s` `timeout` while `show-task` polling SHALL continue under the separate `task_timeout` budget (`60.0s`) until completion
- **AND** explicit `task_timeout` overrides (when supplied) SHALL govern polling independently of HTTP `timeout`

#### Scenario: SCN-TRANS-014-2 — Dual-stack DNS pinning preserves resolution candidate order over lexicographical IPv6 bias

- **GIVEN** a management hostname whose `getaddrinfo()` resolution returns IPv4 `203.0.113.5` before IPv6 `2001:db8::5`
- **WHEN** target resolution selects the pinned IP literal for connection
- **THEN** candidate selection SHALL preserve resolution order and select `203.0.113.5` rather than choosing `"2001:db8::5"` by string sort order

#### Scenario: SCN-TRANS-014-3 — Trust-store disk I/O runs off the event loop with bounded lock retries and unified transport error mapping

- **GIVEN** a TLS handshake or pooled connection check interacting with `TrustStore` on disk alongside custom/aiohttp transport error mapping
- **WHEN** `TrustStore` acquires its file lock, checks mtime/size on cache misses, or persists TOFU entries
- **THEN** blocking file I/O SHALL run outside the asyncio event loop via `asyncio.to_thread` using bounded non-blocking `LOCK_NB` retries (raising `TrustStoreError` on lock timeout) and mtime/size-gated miss checks
- **AND** `ApiTransport` custom-sender and `aiohttp` paths SHALL share one transport exception mapper so `ECONNRESET` and 3xx classifications match

### Requirement: Thread-Safe TrustStore Concurrency, Show-Tasks Bypass, Short-Timeout Polling, Pre-Body 3xx Rejection, and Fast-Path Internal Targets

**ID**: REQ-TRANS-015\
**Intent**: Prevent concurrent `TrustStore` data races and `ConfigurationError` leaks, stop treating `show-tasks` as an async task handle, guarantee a poll for short positive `task_timeout` values, reject HTTP redirects before reading response bodies, and avoid redundant per-call DB/DNS validation on internal session targets.\
**Non-goals**: Bypassing `REQ-SESS-008` validation for caller-supplied `explicit_server_ip` values or changing default `task_timeout` (`900s`).

`TrustStore` SHALL serialize operations with `RLock` and wrap malformed keys into `TrustStoreError`; `show-tasks` SHALL skip task polling and detail unpacking; `TaskWaiter` SHALL poll at least once when `task_timeout > 0`; `ApiTransport` SHALL reject `3xx` before reading bodies; and internal sessions (`server_ip=None`) SHALL reuse `PinnedTarget` without per-call DB/DNS checks.

#### Scenario: SCN-TRANS-015-1 — Concurrent TrustStore worker threads serialize safely and wrap malformed keys as TrustStoreError

- **GIVEN** multiple `asyncio.to_thread` TLS verification tasks reading, reloading, and persisting entries on the same `TrustStore`, or a malformed host-port key in the trust store file
- **WHEN** `TrustStore.get()`, `has_fingerprint_anywhere()`, `record_many()`, or `_read_entries_from_disk()` execute
- **THEN** all `TrustStore` map mutations, iterations, and stat-gated reloads SHALL be serialized by `TrustStore`'s `RLock` without `RuntimeError` or lost updates
- **AND** malformed keys SHALL raise `TrustStoreError` (never raw `ConfigurationError`) preserving `"No request was sent."`

#### Scenario: SCN-TRANS-015-2 — show-tasks skips TaskWaiter/unpacking and positive short task_timeout executes at least one poll

- **GIVEN** an `api_call(..., "show-tasks")` or `api_query(..., "show-tasks")` invocation returning historical `tasks`, or `TaskWaiter.wait_for_tasks()` called with `0 < task_timeout <= 2.0`
- **WHEN** `AMgmtClient` processes `show-tasks` or `TaskWaiter` waits on an active `task-id`
- **THEN** `show-tasks` SHALL skip `_poll_task_if_needed()` and `_unpack_task_details_page()` and return its paginated `'tasks'` collection cleanly
- **AND** `TaskWaiter.wait_for_tasks()` SHALL execute at least one `show-task` poll before raising `TaskTimeoutError` whenever `task_timeout > 0`

#### Scenario: SCN-TRANS-015-3 — 3xx redirects fail before reading body bytes and internal session calls avoid redundant DB/DNS work

- **GIVEN** an HTTPS endpoint responding with HTTP `302` and a multi-megabyte or truncated body, or a 500-page `api_query()` running over an already-pinned internal session (`server_ip=None`)
- **WHEN** `ApiTransport._execute_with_aiohttp()` receives the `3xx` headers or `AMgmtClient.api_call()` resolves the internal session target
- **THEN** `ApiTransport` SHALL close the response/socket and raise `TransportError(phase="post-send", retryable_readonly_read=False)` immediately before reading any body bytes
- **AND** internal session calls (`server_ip=None`) SHALL reuse retained `PinnedTarget` / single-domain lookup metadata without calling `list_sids()` decryption or `getaddrinfo()` per page

### Requirement: Public Peer-Address SSRF Policy, IP Pinning, and Hostname SNI Preservation

**ID**: REQ-TRANS-016\
**Intent**: Provide a supported, fail-closed peer-IP validation and hostname-to-IP pinning seam directly inside `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` so downstream consumers never wrap private transport internals or bypass TLS pinning, `3xx` rejection, keep-alive pooling, or `ADR-001` no-resend invariants.\
**Non-goals**: Replacing SHA-256 certificate fingerprint verification (`REQ-TRANS-002`) or permitting HTTP proxy connections (`REQ-TRANS-009`).

`arodonata` SHALL expose frozen `PeerAddressPolicy` and `PeerAddressBlockedError(ServerIdentityError)` accepted by `TrustPolicy`, `ApiTransport`, `AMgmtClient`, and `ArodonataClient`. When configured, the policy SHALL validate `pinned_ips` at construction, resolve pinned hostnames without DNS, preserve hostname SNI (`server_hostname`), enforce `peer_ip_validator` pre-connect, on pooled reuse, and post-connect (`peername`), and fail closed with `PeerAddressBlockedError` without retry or failover.

#### Scenario: SCN-TRANS-016-1 — PeerAddressPolicy validates pinned_ips at construction and enforces fail-closed pre-connect peer validation

- **GIVEN** a `PeerAddressPolicy` configured with `pinned_ips` and/or `peer_ip_validator`
- **WHEN** `PeerAddressPolicy` is constructed with malformed IP literals, string values instead of sequences, empty IP lists, or blank host keys, OR when `ApiTransport` / `FingerprintTCPConnector` resolves a host to a disallowed IP (including IPv4-mapped IPv6 `::ffff:127.0.0.1` or scoped IPv6 `fe80::1%eth0`)
- **THEN** invalid `pinned_ips` inputs SHALL raise `ConfigurationError` at construction time and valid policies SHALL normalize IPv4-mapped IPv6 / `%scope` forms and remain deeply immutable and hashable
- **AND** any disallowed peer IP (whether `peer_ip_validator` returns `False` or raises an `Exception`) SHALL raise `PeerAddressBlockedError` (a `ServerIdentityError` subclass) before any TCP socket is opened or any HTTP bytes are transmitted, while `asyncio.CancelledError` SHALL propagate unmodified

#### Scenario: SCN-TRANS-016-2 — Pinned hostnames connect to pinned IPs without DNS lookup while preserving hostname SNI and TrustPolicy verification

- **GIVEN** a `PeerAddressPolicy(pinned_ips={"mds.corp.local": ["10.20.30.40"]}, require_pinned_hostnames=True)` wired into `ArodonataClient`, `AMgmtClient`, or `ApiTransport`
- **WHEN** a request targets `"mds.corp.local"` (with or without system DNS availability), or two distinct pinned hostnames share the same IP
- **THEN** target resolution and `FingerprintTCPConnector` SHALL connect strictly to `"10.20.30.40"` without calling system DNS (`getaddrinfo`), pass `server_hostname="mds.corp.local"` for TLS SNI, isolate `VerifiedConnectionPool` reuse per SNI hostname, verify the peer certificate against `TrustPolicy` with `identity_host="mds.corp.local"`, and preserve `3xx` redirect rejection
- **AND** targeting an unpinned non-IP hostname while `require_pinned_hostnames=True` (or any unpinned IP literal while `require_pinned_ips=True`) SHALL raise `PeerAddressBlockedError` before any DNS lookup or socket connection

#### Scenario: SCN-TRANS-016-3 — Dynamic CMA or failover IP returned by show-domains is blocked fail-closed with zero retries

- **GIVEN** an `AMgmtClient` configured with a `PeerAddressPolicy` whose `peer_ip_validator` rejects loopback and link-local metadata ranges (`127.0.0.1`, `169.254.169.254`)
- **WHEN** MDS `show-domains` discovery or domain failover returns a CMA `active_ip` of `169.254.169.254` or `127.0.0.1`
- **THEN** `LoginCoordinator` and `ApiTransport` SHALL reject the target with `PeerAddressBlockedError` before opening a TCP socket and SHALL NOT retry or trigger failover recovery

#### Scenario: SCN-TRANS-016-4 — Post-connect peername check and pooled-socket reuse check enforce defense-in-depth

- **GIVEN** an `ApiTransport` / `FingerprintTCPConnector` with an active `PeerAddressPolicy`
- **WHEN** a newly established transport reports a `peername` rejected by `peer_ip_validator` (or missing `peername`), OR a previously pooled socket in `VerifiedConnectionPool` is subsequently rejected by a dynamic `peer_ip_validator`
- **THEN** the connector SHALL close the transport or pooled socket immediately before sending any HTTP request bytes and raise `PeerAddressBlockedError`

#### Scenario: SCN-TRANS-016-5 — Conflicting peer_address_policy configuration fails closed with ConfigurationError

- **GIVEN** a `TrustPolicy` constructed with one `PeerAddressPolicy` instance
- **WHEN** a caller constructs `ApiTransport`, `AMgmtClient`, or `ArodonataClient` with a different `peer_address_policy` instance (or passes both `transport` and a differing `peer_address_policy`)
- **THEN** construction SHALL raise `ConfigurationError` fail-closed rather than silently discarding either security policy

### Requirement: Algebraic Transport Failure, Task Status, Pool Key, and TLS Decision Types

**ID**: REQ-TRANS-017\
**Intent**: Eliminate unrepresentable state combinations across transport errors, task status polling, connection pool keying, and TLS trust decisions while keeping public attribute compatibility.\
**Non-goals**: Changing Check Point retry rules (`REQ-TRANS-007`, `REQ-TRANS-012`) or trust-store file locking (`REQ-TRANS-003`).

Transport errors, task polling classifications, connection pool keys, and TLS trust-store decisions SHALL be governed by closed algebraic types and strict enums rather than unconstrained boolean flags or raw strings, rejecting contradictory transport error flags at construction while preserving existing public attributes and legacy trust-store compatibility.

#### Scenario: SCN-TRANS-017-1 — Algebraic transport failure variants derive phase and retry flags and reject contradictory flags

- **GIVEN** a `TransportError` or `ApiTimeoutError` constructed from a closed `TransportFailure` variant or legacy `phase` / `request_sent` / `retryable_readonly_read` arguments
- **WHEN** the variant is mapped or contradictory legacy flags (such as `phase="connect"` with `request_sent=True`, `phase="read"` with `request_sent=False`, or `retryable_readonly_read=True` with `request_sent=False`) are passed
- **THEN** valid variants SHALL deterministically populate `phase`, `request_sent`, and `retryable_readonly_read` alongside `failure` across `TransportError`, `ApiTimeoutError`, and `RateLimitTimeoutError` even when no legacy keyword arguments are passed
- **AND** contradictory flag combinations (or mismatched `failure` and explicit legacy keyword arguments) SHALL raise `ValueError` immediately at construction

#### Scenario: SCN-TRANS-017-2 — Task status classifier handles known states, non-bool progress fallback, and fail-closed unknown terminal states

- **GIVEN** a `show-task` entry carrying `status` and optional `progress-percentage`
- **WHEN** `TaskWaiter` classifies the entry via `TaskStatusKind`
- **THEN** known status strings SHALL map deterministically to `SUCCEEDED`, `FAILED`, or `IN_PROGRESS`, and an unknown or blank status with a non-boolean numeric `0 <= progress-percentage < 100` SHALL classify as `IN_PROGRESS`
- **AND** unknown or blank statuses with missing, boolean, negative, or `>= 100` progress SHALL classify as `UNKNOWN` and fail closed as `ApiCallResult(success=False)`

#### Scenario: SCN-TRANS-017-3 — Typed pool keys isolate connections by SNI and TLS enums normalize legacy known-host sources

- **GIVEN** `VerifiedConnectionPool` storing keep-alive connections and `TrustPolicy` / `TrustStore` recording `KnownHostEntry` (on disk or constructed in memory) and `arodonata.tls_decision` span values
- **WHEN** pooled sockets are keyed or a `KnownHostEntry` carries an unrecognized `source` value
- **THEN** pooled connections SHALL be keyed by typed `PoolKey(host, port, scope, tls_sni_host)` isolating distinct SNI hostnames and scopes
- **AND** unrecognized `source` values SHALL normalize safely to `KnownHostSource.STORED` on both disk load and in-memory construction, while TLS verification emits closed `TlsDecision` enum values and fails closed with `TrustStoreError` on any unreachable fallback

### Requirement: Fail-Closed Non-JSON 2xx Handling, Cancellation Socket Hygiene, and Custom-Sender Peer Policy

**ID**: REQ-TRANS-018\
**Intent**: Prevent silent success on proxy/firewall HTML error pages, prevent socket leaks on task cancellation, and close residual `PeerAddressPolicy` bypasses.\
**Non-goals**: Changing `4xx`/`5xx` non-JSON `raw_text` error wrapping (`REQ-TRANS-007`) or loosening `PeerIpValidator` `None`-as-allow compatibility (`REQ-TRANS-016`).

HTTPS transport SHALL fail closed on non-empty non-JSON 2xx responses without resending, close sockets and pooled entries deterministically on `asyncio.CancelledError` or server identity rejection, close unreadable response streams before raising configuration errors, and enforce `PeerAddressPolicy` fail-closed across missing pooled peernames and unpinned custom-sender hostnames.

#### Scenario: SCN-TRANS-018-1 — Non-empty non-JSON 2xx body returns redacted failure without resend while empty 2xx succeeds

- **GIVEN** a Check Point Management API endpoint returning HTTP `200` with a non-empty HTML or malformed JSON body containing a known SID, or an empty/whitespace body
- **WHEN** `ApiTransport.execute()` parses the response
- **THEN** a non-empty non-JSON `2xx` body SHALL return `ApiCallResult(success=False, error_code="invalid_json_response")` with `known_sids` redacted in both `error_message` and `data["raw_text"]` without automatic resend
- **AND** an empty or whitespace-only `2xx` body SHALL continue returning `ApiCallResult(success=True, data={})`

#### Scenario: SCN-TRANS-018-2 — Cancellation during TLS verification or request send closes sockets with zero leaks and closes broken streams

- **GIVEN** an active TLS handshake verification, pooled fingerprint check, or custom-sender execution interrupted by `asyncio.CancelledError` or `ServerIdentityError`, OR a response lacking a streaming content reader
- **WHEN** cancellation propagates or `ServerIdentityError` / `ConfigurationError` is raised
- **THEN** the transport and connector SHALL close the underlying socket or pooled entry in `except BaseException:` handlers, evict host pool entries on `ServerIdentityError`, close the response stream before raising `ConfigurationError`, and propagate `CancelledError` unmodified

#### Scenario: SCN-TRANS-018-3 — Missing pooled peername and unpinned custom-sender hostnames fail closed under PeerAddressPolicy

- **GIVEN** an active `PeerAddressPolicy` (with `peer_ip_validator` or `require_pinned_ips=True`) alongside a pooled socket missing `peername`, a duck-typed `TrustPolicy` without `peer_address_policy`, or a custom sender targeting an unpinned non-IP hostname
- **WHEN** `ApiTransport` or `FingerprintTCPConnector` prepares the connection or reuses the pooled socket
- **THEN** a pooled socket missing `peername` and an unpinned custom-sender hostname under `peer_ip_validator` or `require_pinned_ips=True` SHALL fail closed with `PeerAddressBlockedError` and close the pooled socket
- **AND** a duck-typed `TrustPolicy` lacking `peer_address_policy` SHALL fall back cleanly without `AttributeError`

### Requirement: TaskWaiter Fast-Fail Not-Found, Partial Multi-Task Failure, Redaction, and Class Contracts

**ID**: REQ-TRANS-019\
**Intent**: Stop wasting poll budgets on permanent 404 errors or stalled partial multi-task failures, prevent SID leaks in task summaries, and lock down transport/task contracts with Hypothesis tests.\
**Non-goals**: Changing Check Point `show-task` backoff parameters (`REQ-TRANS-005`).

`TaskWaiter` SHALL fail fast with `TaskPollError` on the first `404` or object-not-found `show-task` response, return failure immediately on partial multi-task failure when peer tasks are absent while waiting on in-progress peers, redact known SIDs in task error summaries, and satisfy formal `ApiTransport` and `TaskWaiter` class contracts verified by Hypothesis property suites.

#### Scenario: SCN-TRANS-019-1 — TaskWaiter raises TaskPollError on first 404 or object-not-found poll without retrying

- **GIVEN** `TaskWaiter.wait_for_tasks()` polling `show-task` for one or more task IDs
- **WHEN** `show-task` returns HTTP `404` or `generic_err_object_not_found` (`is_not_found_error` true)
- **THEN** `TaskWaiter` SHALL raise `TaskPollError` immediately on the first poll attempt without consuming `max_consecutive_errors` retries

#### Scenario: SCN-TRANS-019-2 — Multi-task polling returns failure immediately when a task fails and peers are absent, while waiting on in-progress peers

- **GIVEN** `TaskWaiter.wait_for_tasks(["t-1", "t-2"], ...)` polling multiple task IDs
- **WHEN** `show-task` returns `t-1` with `failed` and `t-2` is absent from `tasks`, OR `t-1` is `failed` while `t-2` is still `in progress`
- **THEN** missing-peer partial failure SHALL return `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` immediately with `data["pending_task_ids"]` listing absent/incomplete IDs so callers do not resend mutations, without waiting until `task_timeout`
- **AND** when `t-2` is present and `in progress`, `TaskWaiter` SHALL continue polling until `t-2` completes before returning the combined failure result

#### Scenario: SCN-TRANS-019-3 — TaskWaiter redacts known SIDs, handles stall overshoot and malformed payloads, and transport/task contracts hold under property fuzzing

- **GIVEN** `TaskWaiter` receiving `known_sids`, `asyncio.CancelledError`, `stall_overshoot`, or malformed `tasks` payloads, AND `ApiTransport` / `TaskWaiter` / `persist_sid_cache` parity property suites
- **WHEN** fault-injection sequences run under Hypothesis
- **THEN** `TaskWaiter` error summaries and `TaskPollError` messages SHALL redact all `known_sids`, propagate `CancelledError`, enforce `stall_overshoot` / malformed-payload limits, and satisfy `ApiTransport.yaml` (`INV-TRANS-001..004`) and `TaskWaiter.yaml` (`INV-TASK-001..002`)
- **AND** `test_persist_sid_cache_parity.py` SHALL execute deterministically across arbitrary seeds via `logout_all(include_cached_readonly=True)` with startup cleanup race avoided


---

## Part 5: Accepted Architecture Decision Records (`docs/adr/`)


---

### `ADR-001-no-resend-after-request-sent.md`

# ADR-001: No Resend After request_sent=True and the LoginCoordinator Exception

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** EA-002, REQ-TRANS-007, REQ-SESS-006

## Context

Check Point Management API commands (`add-*`, `set-*`, `delete-*`, `publish`, `install-policy`) are non-idempotent mutations with server-side session locks. When an HTTP connection drops or times out *after* request bytes have left the client socket, the server may already be executing or committing the mutation. Conversely, `login` calls hit per-source throttling (~60s+ window) and transient failover during MDS member switches, where callers expect automatic recovery rather than immediate failure.

## Decision

`ApiTransport` tracks whether request bytes were written (`request_sent: bool`) on every transport/timeout exception and **never** auto-resends any non-login `/web_api/<command>` call once `request_sent=True`. Retrying is permitted strictly before socket send (`request_sent=False`). The sole exception is `login` inside `LoginCoordinator`, which allows bounded retries paired with `LoginGate` serialization and cooldown backoff outside the gate lock.

## Rejected Alternatives

- **Retry all transient/timeout errors uniformly in `ApiTransport`**: simpler and familiar from generic HTTP clients, but risks duplicate object creation, partial policy mutations, or lock contention on ambiguous post-send failures.
- **Retry "read-only" `show-*` commands automatically after `request_sent=True`**: fragile allow-list maintenance and still unsafe if a proxy or server stalls while holding session concurrency slots; keeping the transport rule binary (`request_sent=False` only) eliminates classification bugs.
- **Forbid retries on `login` too**: pushes MDS throttling and failover handling onto every downstream script, causing thundering-herd lockouts against Management servers.

## Consequences

- Transport code stays simple and fail-closed for all Management API mutations.
- `LoginCoordinator` owns the single bounded-retry and cooldown exception, guarded by `openspec/contracts/LoginCoordinator.yaml` (`INV-LOGIN-001`, `INV-LOGIN-003`).
- Callers that want application-level retry on read-only queries must opt in explicitly above the transport layer.


---

### `ADR-002-replay-schema-contract-gate.md`

# ADR-002: FileReplayApiMock Schema Contract Gate and ApiPort Double Ratchet

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-ITEST-036, REQ-ITEST-037, EA-A1, EA-A3

## Context

Escaped defects (`d0c7d18`, `b1e2819`) occurred when SDK code sent request fields that the Check Point Management API rejects (such as `from`/`to` on `show-sessions`), while unit tests passed because hand-written `api_call` doubles and `FileReplayApiMock` silently accepted any dictionary payload. At the same time, over 100 legacy test files contain hand-written `ApiPort` doubles that cannot all be rewritten in one change.

## Decision

Introduce a single memoized `ApiContractChecker` backed by the bundled `ApiReferenceEngine` schema (`v1.9`–`v2.2`), enforced in two modes:

1. **In `FileReplayApiMock`**: enabled by default; violations return a failed `ApiCallResult` (HTTP 400) before dispatch, matching live server behavior so negative-path tests stay realistic.
2. **In `ContractCheckingApiPort`**: wraps hand-written `ApiPort` doubles, raises `ApiContractViolationError`, and fails test teardown if any violation was recorded.
3. **Double ratchet (`scripts/check_api_contract_doubles.py`)**: fails CI if any new test module defines `api_call` without importing the wrapper, while locking existing unwrapped modules in `scripts/api_contract_baseline.json` so the baseline can only shrink.

Deviations from the bundled schema must be listed with written justification in `MOCK_EXTENSION_COMMANDS` or `CONTRACT_WAIVERS`.

## Rejected Alternatives

- **Raise exceptions directly inside `FileReplayApiMock`**: breaks negative-path SDK tests and changes control flow that a real Check Point server never produces.
- **Validate at `AMgmtClient` in production**: test doubles bypass `AMgmtClient`, and running schema validation on the production hot path adds latency and risk of blocking valid live calls on schema-index drift.
- **Rewrite all 116 hand-written doubles in one PR**: high churn and merge-conflict risk; the baseline ratchet stops new drift immediately while letting teams migrate incrementally.

## Consequences

- Every new replay or double-based test automatically validates request commands and fields against the bundled Check Point schema.
- Downstream callers upgrading to strict mock validation have a one-release `enforce_api_contract=False` escape hatch emitting `DeprecationWarning`.


---

### `ADR-003-server-kind-separate-from-domain-target.md`

# ADR-003: Separating ServerKind from DomainTarget ADT

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-SESS-026, EA-S1, EA-D1

## Context

Check Point login and routing previously inferred server topology from magic domain strings (`"System Data"`, `"SMC User"`, `"Global"`) and synthetic UID prefixes (`"smc:"`) scattered across `LoginCoordinator`, `session_credentials`, `target_resolver`, and `client`. That conflated *what kind of server we are talking to* (MDSM vs. standalone SMS) with *which domain context we are targeting*, causing a real collision: a customer CMA domain on an MDS named `"SMC User"` was misclassified as a standalone SMS and logged in without a `domain` field.

## Decision

Split the two concepts into explicit types in `arodonata.core.domain_target`:

- `ServerKind` (`StrEnum`: `MDS`, `SMS`) represents the server topology, inferred from cached domain rows (`server_kind()`).
- `DomainTarget` (`SystemData | GlobalDomain | Cma | SmsLocal` frozen dataclasses) represents the domain context, produced by one classifier (`classify_domain_info` / `classify_domain_key`).

Public and port signatures keep `str` and existing cache keys stay byte-identical; classification happens once at session/routing entry points and branches use exhaustive `match` with `assert_never`. An AST guard in `tests/unit/test_architecture_boundaries.py` forbids reintroducing raw string or `smc:` prefix comparisons in migrated modules.

## Rejected Alternatives

- **Single `DomainTarget` union without `ServerKind`**: still leaves `"SMC User"` ambiguous between a standalone SMS and an MDS customer domain of the same name.
- **`Literal` strings or a flat `Enum` with an optional name field**: loses type-checked payload association (`Cma.name`) and weakens `mypy --strict` exhaustiveness checking.
- **Persist a new `server_kind` column in SQLite/PostgreSQL**: triggers a schema migration and cache invalidation for zero behavioral gain over classifying existing domain rows once at entry.

## Consequences

- Adding a new domain target variant produces immediate `mypy --strict` errors at every `match` site.
- Cold-start before domain discovery remains the single explicit fallback where `"SMC User"` maps to `SmsLocal` (`SCN-SESS-026-2`).


---

### `ADR-004-cache-query-isolation.md`

# ADR-004: Cache Query Isolation via ObjectQuery, ServiceQuery, and RawFilter

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-CACHE-001, REQ-CACHE-032, REQ-CACHE-033, REQ-CACHE-034, ObjectCachePort, ServiceCachePort

## Context

`ObjectCachePort.get_objects()` and `ServiceCachePort.get_services()` previously accepted a growing list of flat optional keyword arguments (`mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `limit`). As downstream search, rulebase, and MCP consumers requested richer predicates (tags, name patterns, pagination offsets, custom ordering, and unindexed Check Point `raw_data` JSON attributes), continuing to add ad-hoc kwargs bloated the port protocols, risked leaking dialect-specific SQLAlchemy expressions out of `adapters/storage`, and made query parity between SQLite and PostgreSQL hard to test.

## Decision

Encapsulate cache read predicates behind frozen Pydantic value objects in `arodonata.core.models.query` (re-exported from `arodonata`):

- **`RawFilter(path, op, value=None)`**: enforces a strict dot-separated Check Point JSON path allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and fail-closed `ValidationError` across nine operators: `eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, and `any_icontains`.
- **`ObjectQuery` and `ServiceQuery` (`CacheQueryBase`)**: own typed scope (`mgmt_name`, `domain_name`, `domains`, `exclude_global`), entity filters (`types`, `names`, `uids`, `tags` with case-insensitive `ANY` semantics, `name_pattern` with escaped `LIKE` / `*`/`?` globs), `raw_filters`, pagination (`limit`, `offset`), and allow-listed `order_by` (plus `port` and `protocol` on `ServiceQuery`), rejecting conflicting scope fields fail-closed.
- **Backward-compatible ports and facade**: `ObjectCachePort.get_objects`, `ServiceCachePort.get_services`, `ObjectService.get_objects`, `ServiceCacheService.get_services`, and `ArodonataClient.{get_objects, get_services}` accept keyword-only `query` (and `raw_filters` on service/client/search read methods) alongside existing flat kwargs, raising `ValidationError` when `query` is combined with conflicting flat filter arguments.
- **Dialect isolation inside `adapters/storage/cache/query_compiler.py`**: SQLite compiles `RawFilter` via JSON1 (`json_type` + `json_extract` + `instr` / escaped `LIKE`) with strict `bool`/`int`/`str` type discrimination; PostgreSQL compiles via parameterized `CAST(raw_data AS JSONB)` / `jsonb_extract_path` / `jsonb_extract_path_text` without altering table DDL or `arodonata_schema_version`. `tags`, `any_*`, non-ASCII case-insensitive SQLite predicates, and active `WriteSession` overlays defer `offset`/`limit` until after Python post-filtering (`DA-021`).

## Rejected Alternatives

- **Expose SQLAlchemy `ColumnElement` / `Select` hooks on `ObjectCachePort`**: simplest way to support arbitrary queries, but breaks hexagonal isolation by coupling `core` services and downstream callers directly to SQLAlchemy and table schemas.
- **Keep adding optional kwargs to `get_objects()` / `get_services()`**: avoids new models today, but creates combinatorial parameter drift across `ObjectCachePort`, `ServiceCachePort`, and test doubles, with no single place to validate conflicting filters.
- **Filter everything in Python after fetching all rows for a domain**: avoids SQL translation, but fails memory and latency budgets on large MDSM domains with tens of thousands of objects.
- **Migrate `raw_data` columns from `JSON` to `JSONB` immediately**: changes `arodonata_schema_version` hash and forces table rebuilds on existing PostgreSQL caches; runtime `CAST(raw_data AS JSONB)` achieves strict JSONB typing with zero DDL migration.

## Consequences

- `core` and downstream consumers express complex cache queries without importing SQLAlchemy or storage tables.
- SQLite parity, security fuzzing, and `WriteSession` overlay pagination are formally verified by Hypothesis differential oracle tests (`INV-CACHE-001..003` in `openspec/contracts/InventoryCacheMixin.yaml`) alongside PostgreSQL dialect compilation unit tests.
- Rulebase cache queries remain intentionally out of scope for this ADR and will be addressed in a separate change.


---

### `ADR-005-public-downstream-seams-and-testing-kit.md`

# ADR-005: Public Downstream Seams and Consumer Testing Kit

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-TRANS-016, REQ-CLIENT-026, REQ-TOPO-036, REQ-ITEST-047, REQ-ITEST-048, REQ-CACHE-035, ADR-001, ADR-002

## Context

Downstream Check Point automation consumers (`MMP`, `MMP_v2`, and `FPCR_v2`) repeatedly coupled to private `arodonata` internals and hand-rolled test doubles: wrapping internal `ApiTransport` with ad-hoc `httpx` / `open_connection` shims for SSRF IP pinning (losing `VerifiedConnectionPool` reuse, `3xx` redirect rejection, and `ADR-001` no-resend protection), importing operational primitives from `arodonata.adapters.*`, shallow-copying `client._topology_service` to filter broad internal supernets, and authoring `ArodonataClientLike` fakes or `FileReplayApiMock` subclasses that mutate private `_domain_data`.

## Decision

Provide narrow, strictly additive public seams and an official Consumer Testing Kit so downstream consumers never import or patch private `arodonata` internals:

- **Native SSRF / Peer-IP Guard (`PeerAddressPolicy`, `PeerAddressBlockedError(ServerIdentityError)`)**: wired directly into `TrustPolicy`, `ArodonataClient`, `AMgmtClient`, `ApiTransport`, `FingerprintTCPConnector`, `VerifiedConnectionPool` (keyed per SNI host), and `LoginCoordinator` / `target_resolver`. Normalizes IPv4-mapped IPv6 and `%scope` suffixes, resolves `pinned_ips` with zero DNS lookup, preserves hostname SNI (`server_hostname`), enforces pre-connect (`_resolve_host`), pooled-reuse, and post-connect (`peername`) checks, and blocks poisoned dynamic CMA/failover IPs fail-closed with zero retries.
- **Top-Level Downstream Re-Exports & Topology Supernet Filter**: officially export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` from `arodonata`; add span-based `min_internal_prefix_len: int | None = None` to `find_affected_gateways()`.
- **Consumer Testing Kit & Port Conformance Suite (`arodonata.testing`)**: export `make_replay_client()`, `replay_client()`, `ReplayCallContext`, `FileReplayApiMock.{register_command_override, clear_command_overrides, seed_domain_object}` (preserving `None` class-level defaults for legacy subclasses and clean isolation across `reset()` / `snapshot_state()` / `restore_state()`), and `arodonata.testing.conformance.{assert_gateway_transport_port_conformance, assert_ssh_host_key_verifier_conformance}`.
- **Shared-DB Coexistence Verification**: formally lock in external SQLite WAL `AsyncEngine` coexistence (`ARODONATA_TABLE_NAMES` parity, untouched foreign `app_*` tables, zero leaked SQLAlchemy `connect` listeners on `close()`).

## Rejected Alternatives

- **Letting downstream consumers wrap private `ApiTransport` with custom `request_sender` / `httpx` shims**: duplicates TLS probing and connection management in every consumer, silently bypasses `VerifiedConnectionPool`, `max_response_bytes` streaming caps, `3xx` redirect rejection, and `ADR-001` no-resend invariants, and breaks whenever internal transport signatures evolve.
- **Accepting hand-rolled `ArodonataClientLike` fakes and `_domain_data`-mutating mock subclasses in downstream test suites**: hides schema drift (`ADR-002`), session-isolation bugs, and `ServerProfile` quirks until live lab deployment, while creating brittle coupling to private emulator internals.
- **Adding a `static_only` boolean shortcut alongside `source_types` / `include_annotations` / `include_policy_inferred`**: introduces overlapping flag combinations and conflict surface when `min_internal_prefix_len` alone closes the sole gap in `find_affected_gateways()`.

## Consequences

- Downstream consumers (starting with `MMP_v2`) can delete custom transport wrappers and `ArodonataClientLike` fakes while staying 100% on public `arodonata` APIs.
- Existing editable consumers (`MMP`, `FPCR_v2`) remain unaffected because all additions are strictly backward-compatible and `FileReplayApiMock` keeps immutable class-level defaults.
- Any third-party `GatewayTransportPort` or `SshHostKeyVerifier` adapter can now validate compatibility against `arodonata`'s own conformance suite in CI.


---

### `ADR-006-algebraic-transport-errors-and-strict-2xx-json.md`

# ADR-006: Algebraic Transport Errors, Strict 2xx JSON Parsing, and Fast-Fail Task Polling

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-TRANS-017, REQ-TRANS-018, REQ-TRANS-019, EA-002, EA-T2, EA-T3, ADR-001, ADR-005

## Context

`TransportError` previously accepted orthogonal `phase`, `request_sent`, and `retryable_readonly_read` arguments without enforcing consistency, allowing impossible error states (`phase="connect", request_sent=True`). Separately, non-empty non-JSON HTTP `2xx` responses (such as proxy or firewall HTML pages) returned `ApiCallResult(success=True, data={"raw_text": ...})`, and `TaskWaiter` retried `404` / `generic_err_object_not_found` polls five times or waited until `task_timeout` on partial multi-task failures when a sibling task ID was omitted.

## Decision

Enforce fail-closed public contracts across transport errors, `2xx` response parsing, and `TaskWaiter`:

- **Algebraic `TransportFailure` and strict constructor validation**: `TransportError.__init__`, `ApiTimeoutError.__init__`, and `RateLimitTimeoutError.__init__` accept `failure: TransportFailure | None = None` alongside legacy `phase`, `request_sent`, and `retryable_readonly_read` defaulted to a private `_UNSET` sentinel, deriving flags via exhaustive `match` + `assert_never` and raising `ValueError` on contradictory flags or `failure`/legacy mismatches.
- **Fail-closed `2xx` non-JSON parsing**: Non-empty non-JSON HTTP `2xx` bodies return `ApiCallResult(success=False, status_code=status_code, data={"raw_text": redacted_text}, error_code="invalid_json_response", error_message=...)` with `known_sids` redacted, while empty/whitespace `2xx` bodies keep `ApiCallResult(success=True, data={})`.
- **Fast-fail `TaskWaiter` `404` and partial multi-task metadata**: `TaskWaiter` raises `TaskPollError` on the first `404` / `is_not_found_error` response, and returns `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` with `data["pending_task_ids"]` when a task fails while sibling task IDs are absent.

## Rejected Alternatives

- **Permissive legacy `TransportError.__init__`**: Checking invariants only when `failure=` is supplied would leave legacy constructor callers able to emit contradictory `request_sent`/`phase` metadata that misleads `ADR-001` retry gates.
- **Raising `TransportError` on non-JSON `2xx` responses**: Losing `status_code` and redacted `raw_text` diagnostics inside `ApiCallResult` would break parity with `4xx`/`5xx` HTML handling (`tests/integration/lab_ready.py`) and mask proxy diagnostics.
- **Returning `success=False` without `pending_task_ids` on partial multi-task failure**: Hides absent sibling tasks that may still be executing server-side mutations, risking unsafe caller retries.

## Consequences

- Downstream consumers and test doubles constructing `TransportError` / `ApiTimeoutError` with contradictory flags fail fast with `ValueError` instead of silently violating `ADR-001`.
- Enforced by `openspec/contracts/ApiTransport.yaml`, `openspec/contracts/TaskWaiter.yaml`, and Hypothesis fault-injection suites, with `EA-T2` and `EA-T3` tracked in `openspec/external-assumptions.yaml`.


---

### `ADR-007-rulebase-hardening-and-cache-fail-closed.md`

# ADR-007: Rulebase Algebraic Types, Fail-Closed Paging/Cache Policy, and Reference Filter Semantics

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-RULE-018, REQ-RULE-019, REQ-RULE-020, EA-008, EA-015, EA-019, EA-022, EA-R1, ADR-005

## Context

Audit of `src/arodonata/rulebase/` uncovered unconstrained literal strings and `# type: ignore` overrides (`RulebaseType`, `RuleFormat`, `LocationContext`), ad-hoc `(is_cidr, parsed)` IP query tuples, `bool`-as-`int` and non-`dict` HTTP `2xx` gaps in `pager.py`, false IP substring matches in `filter.py`, silent swallowing of `RefreshOutcome.failed_domains` in `CachedRulebaseSource`, and a 2-line margin below the Wave-5 `<= 700 LOC` cap in `collector.py` (698 LOC).

## Decision

Enforce closed algebraic rulebase types, fail-closed pagination and cache refresh semantics, SmartConsole reference-matching filter semantics, and Wave-5 module bounds:

- **Closed `StrEnum`s and `IpFilterQuery` ADT**: Define `RulebaseKind(StrEnum)`, `RuleFormatKind(StrEnum)`, and `LocationContext(StrEnum)` alongside backward-compatible `Literal` union aliases (`RulebaseType`, `RuleFormat`), eliminating `# type: ignore[arg-type]` in `numbering.py`. Model IP filter queries as `IpFilterQuery = IpAddressQuery | IpCidrQuery | IpRangeQuery` dispatched via exhaustive `match` + `assert_never`.
- **Fail-closed rulebase paging**: Reject `bool` `limit` with `ValidationError`, ignore `bool` pagination bounds, fail closed with SID-redacted `RuntimeError` on non-`dict` `2xx` responses, allow trailing-probe `total: 0` empty-section pages only when `offset >= total_reported` (still ingesting trailing headers), fail closed on cross-section `rule_uid` drift, stitch unnamed split sections strictly on server `uid` or positive contiguous `from`/`to` split signals, and preserve richer `objects-dictionary` records.
- **`CachedRulebaseSource` Variant A failure policy**: Capture cache warmth (`pre_state.synced_at is not None`) before invoking refresh. Under `cache_mode="force"`, non-empty `RefreshOutcome.failed_domains` (or post-refresh `status == "failed"`) raises a SID-redacted `RuntimeError`. Under `cache_mode="smart"` or `"smart-fast"`, cold caches (including concurrent single-flight followers) fail closed with `RuntimeError`, while warm caches fall back to stale local data with `sync_status="failed"`.
- **SmartConsole reference semantics & Wave-5 helper split**: Preserve reference search semantics in `rule_matches_filter` (`Any` does not match arbitrary IPs; `*_negate` does not invert reference search), normalize `[]` / `ANY_UID` for explicit `Any` queries, render `NOT (...)` in `format_rules_model_friendly`, eliminate all IP substring fallbacks when an IP query parses, and extract collector parsing helpers into `rulebase/_helpers.py` (`<= 700 LOC` in `collector.py` and `refresh.py`).

## Rejected Alternatives

- **Always raising in `smart`/`smart-fast` on warm caches**: Breaks graceful offline degradation parity with `ObjectService` when cached rulebases already exist.
- **Switching `rule_matches_filter` to packet-evaluation semantics (`Any` matches all IPs; `*_negate` inverts matches)**: Floods every IP search with cleanup/`Any` rules and breaks SmartConsole parity (`SCN-RULE-014-1` and `test_rulebase_branch_coverage.py`).
- **Keeping `CachedRulebaseSource` silent on `failed_domains` or expanding `collector.py` in place**: Either masks `force`/cold-cache failures as empty `idle` rulebases or violates the Wave-5 `<= 700 LOC` gate.

## Consequences

- Downstream consumers retain 100% `str` / `Literal` compatibility while gaining closed enum validation and precise IPv4/IPv6 CIDR and range filtering.
- Enforced by `openspec/contracts/CachedRulebaseSource.yaml`, `openspec/contracts/RulebaseRefreshService.yaml`, `scripts/check_contracts.py`, Wave-5 LOC assertions, and three Hypothesis property oracle suites (`pager`, `numbering`, `filter`).


---

### `ADR-008-reports-hardening-and-contract-schema-v2.md`

# ADR-008: Change Reports Hardening, Algebraic Types, `known_sids` Hygiene, and Contract Schema v2

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-REPORT-015, REQ-REPORT-016, REQ-REPORT-017, REQ-ITEST-049, EA-009, EA-010, EA-025, EA-S5, ADR-005

## Context

Audit of `src/arodonata/reports/` uncovered unconstrained literal strings (`ChangeOperation`, `ReportFormat`, `WarningCode`, `numbering_source`) and implicit state unions in `placement.py` and `collector.py`, post-escape ReportLab XML transliteration corrupting markup (`_renderer_pdf.py`), unbounded `KeepTogether` wrapping (`LayoutError` on large single diffs), unstripped newlines in PDF footers, Markdown inline-code `|`/`&` escaping mismatches and unescaped `[`/`]` in object summaries, `"nat" in low` substring misclassification (e.g. `"destination"`) in both `_collector_diffs.py` and `plan_report.py`, non-monotone `RangeScope` early-stop pagination checks, silent empty returns on inverted session/date bounds, unsafe `bool("false")` coercion and unguarded `int(locks)` parsing, uncontextualized `placement.py` rule location selection, incomplete `known_sids` propagation across scope sessions and renderers, and tight Wave-5 `<= 700 LOC` headroom in `collector.py` (678 LOC). Additionally, `scripts/check_contracts.py` lacked v2 verification fields (`guarantees`, `enforces`, `concurrency`, and `check_kind` test-directory matching).

## Decision

Adopt closed algebraic report types, end-to-end `known_sids` hygiene, a thin `ChangeReportService` contract facade, and backward-compatible v2 class-contract validation:

- **Closed `StrEnum`s and union ADTs with 100% downstream compatibility**: Define `ChangeOp(StrEnum)`, `ReportFormatKind(StrEnum)`, `NumberingSource(StrEnum)`, and `ReportWarningCode(StrEnum)` (including a 13th code `range_bounds_inverted`) in `arodonata.reports.models`. Keep `WarningCode = Literal[...]` as a flat `Literal` alias (with `"range_bounds_inverted"` added) so `typing.get_args(WarningCode)` and downstream `MMP`/`MMP_v2`/`FPCR_v2` monkey-patches (`OwnedSession.__init__`, `SessionScope.__init__`, `OwnedSession.sid`) remain 100% compatible. Introduce closed dataclass unions `PlacementDecision` and `RangeBounds` dispatched via exhaustive `match` + `typing.assert_never`.
- **`ChangeReportService` facade & Wave-5 helper split**: Expose a thin `ChangeReportService` facade in `src/arodonata/reports/service.py` (re-exported in `arodonata.reports` and `arodonata`) as the contract anchor for `openspec/contracts/ChangeReportService.yaml` while preserving all module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`), `@traced` `__module__`/`__qualname__`, and `ArodonataClient` delegation unchanged. Extract range-bounds / safe-parsing helpers into a private `reports/_collector_range.py` module so `collector.py` stays well below `<= 700 LOC`, while keeping `_renderer_pdf.py` (outside the Wave-5 gate) as a single file.
- **End-to-end `known_sids` & renderer/collector hardening**: Accept optional keyword-only `known_sids: Sequence[str] | None = None` across collection, placement, `ChangeReportService`, and all 4 renderers (including JSON output sanitization). Transliterate PDF text strictly before XML escaping, drop unsafe `KeepTogether` on multi-item/oversized `FieldDiff` blocks, strip `\r`/`\n` from PDF footers, split Markdown inline tokens before newline flattening using `escape_markdown_code` inside single-line backticks and `\[`/`\]` for Markdown summary lists, and close all collector/diff/placement bugs.
- **Backward-compatible Contract Schema v2 (`scripts/check_contracts.py`)**: Support optional `public_contracts[].guarantees`, `public_contracts[].enforces` (validating every `INV-*` ID against the contract's `invariants`), optional top-level `concurrency` (`model`, `cancel_cleanup`), and `check_kind` test-location enforcement (`property` in `tests/property/`, `canary` strictly in `tests/property/test_secret_canary.py`), demonstrated in `ChangeReportService.yaml`, `LoginCoordinator.yaml`, and `ApiTransport.yaml`.

## Rejected Alternatives

- **Replacing `WarningCode` with `ReportWarningCode | Literal[...]`**: Breaks `typing.get_args(WarningCode)` assertions in existing tests (`test_change_reports.py:2947`) and downstream consumers inspecting `WarningCode`.
- **Rewriting `ArodonataClient` or replacing module-level report functions with `ChangeReportService` only**: Risks breaking `test_wave5_domain_engines.py` `@traced` span identity checks and downstream `MMP` monkey-patches on `ChangeReport` / `OwnedSession` / module functions.
- **Making `guarantees`, `enforces`, and `concurrency` mandatory across all existing contracts**: Causes churn across 8 existing Wave 1/2A contracts; optional fields with exemplar adoption preserve 100% backward compatibility while tightening validation incrementally.
- **Splitting `_renderer_pdf.py` during Wave 2B**: `_renderer_pdf.py` is excluded from the Wave-5 `<= 700 LOC` gate, and splitting it would inflate diff surface without safety benefit.

## Consequences

- Downstream consumers (`MMP`, `MMP_v2`, `FPCR_v2`) retain full signature, `str`-subclass `OwnedSession.sid`, and `get_args(WarningCode)` compatibility while gaining algebraic safety, complete `known_sids` redaction, and clean PDF/Markdown/range behavior.
- Enforced by `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`), updated `scripts/check_contracts.py`, `tests/unit/test_check_contracts.py`, `tests/property/test_reports_renderer_invariants.py`, and `tests/property/test_reports_range_oracle.py`.


---

### `ADR-009-topology-ipv6-invariants-and-interval-algebra.md`

# ADR-009: Topology IPv6 Invariants, Interval Algebra, and `TopologyService` Contract

**Status:** Accepted · **Date:** 2026-12-14 · **Related:** REQ-TOPO-037, REQ-TOPO-038, REQ-TOPO-039, REQ-TOPO-040, EA-016, EA-P1, EA-026, EA-027, ADR-005

## Context

Auditing `src/arodonata/core/services/topology/` and `src/arodonata/core/models/topology.py` after Waves 1–2B revealed IPv6 and interval-algebra bug classes: `GatewayTopologyEntry.prefix_len` defaulting to `32` for IPv6 entries and unvalidated interval bounds; Python 3.13 `%scope` leakage (e.g. `fe80::1%eth0`) into `.compressed` / `str(net)` and uncanonicalized IPv6 annotations/exclusions; cross-address-family one-arm rule matching and string-based ECMP self-match checks failing on CIDR vs range ties; missing IPv6 interface metadata propagation and IPv4 leakage in `routes_to_topology_entries`, bare `"::"` parsing as `/128` instead of `::/0`, and shared `max_routes` starvation of IPv6 routes; asymmetric static ECMP tie collapsing and non-deterministic single-interface external fallback; missing per-AF live-vs-static reconciliation; and missing `failed_domains` propagation when full `refresh_topology(..., collect_routes=True)` experiences gateway route failures. Downstream consumers (`FPCR_v2`, `MMP_v2`) depend on existing `find_affected_gateways(..., min_internal_prefix_len=...)`, `STATIC_TOPOLOGY_SOURCES`, `is_policy_enforcing_gateway`, `arodonata.core.services.topology_service` shim, JSON schemas, and `SCN-TOPO-027-1` (`len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1`).

## Decision

Adopt strict interval algebra, backward-compatible closed enums, extraction-stage unroutable IPv6 filtering, symmetric ECMP/external resolution, per-AF route quotas and reconciliation, and a v2 class contract for `TopologyService`:

- **Canonical `AddressSpan` & Backward-Compatible Closed Enums**: Define `AddressSpan(ip_version, lo, hi, prefix_len)` as a frozen, slotted dataclass in `src/arodonata/core/primitives.py` rejecting `bool`, inverted bounds, out-of-range integers, and invalid prefix lengths, exposing `.contains()`, `.overlaps()`, `.span_len()`, and `.is_default_route()`, with `IPInterval = AddressSpan` as an alias. Define `AddressFamily(IntEnum)` and eight `StrEnum`s (`TopologySourceKind`, `TopologyZoneKind`, `AntiSpoofingKind`, `FlowMatchKind`, `AnnotationDispositionKind`, `ExclusionScopeKind`, `DiagnosticCodeKind`, `DiscrepancyKind`) in `src/arodonata/core/models/topology.py` while keeping flat `Literal` type aliases, `sorted(STATIC_TOPOLOGY_SOURCES)`, and JSON schemas unchanged.
- **Strict `GatewayTopologyEntry`, IPv6 Canonicalization & Zero-Migration Legacy Resilience**: Add `@field_validator(..., mode="before")` on numeric fields of `GatewayTopologyEntry` to reject `bool` prior to Pydantic lax coercion, auto-derive `GatewayTopologyEntry.prefix_len` via `effective_range_prefix_len(..., bits=128 if ip_version == 6 else 32)` when omitted, reject inverted/out-of-range bounds and AF mismatches, strip `%scope` and canonicalize IPv6 CIDRs/ranges in annotations, exclusions, and lookups, and filter unroutable IPv6 (`fe80::/10`, `ff00::/8`, `::1/128`, `::/128`, preserving `::/0`) at extraction/parsing so `DEFAULT_TOPOLOGY_EXCLUDED_CIDRS` retains exactly one default row (`SCN-TOPO-027-1`). Preserve `arodonata_schema_version` without a startup migration by re-deriving legacy `ip_version=6` `prefix_len=32` rows (when span != `/32`) and skipping corrupted legacy rows with warnings on read, while deduplicating legacy non-canonical IDs by logical key + canonical CIDR on annotation/exclusion upsert.
- **Symmetric ECMP, Dual-Stack Isolation, Per-AF Quotas & Reconciliation**: Enforce `dst_ep.ip_version == src_ep.ip_version` in one-arm policy inference and interval-based `(ip_version, lo, hi)` ECMP self-match suppression; add `min_internal_ipv6_prefix_len` (`0..128`, rejecting `bool`) and reject `bool` for `min_confidence` and `cache_ttl`; return all tied ECMP candidates across all sources and all tied external fallback interfaces deterministically; budget `max_routes` independently per address family in `parse_combined_cli_routes_with_status` with a bounded line-scan ceiling; reconcile static vs live routes per `ip_version` gated on `any(r.ip_version == v for r in route_entries)` (an intentional zero-schema-change tradeoff preventing false `stale_in_topology` on IPv4-only captures); and surface `failed_gateways > 0` in full `refresh_topology(..., collect_routes=True)` outcomes.
- **`TopologyService.yaml` v2 Contract & Exact Point-Set Oracle**: Enforce module boundaries and `INV-TOPO-001..005` (`check_kind: property`) backed by Hypothesis tests including a 64-address exact point-set oracle on `10.0.0.0/26` and `2001:db8::/122` in `tests/property/test_topology_invariants.py`.

## Rejected Alternatives

- **Appending `fe80::/10`, `ff00::/8`, `::1/128` to `DEFAULT_TOPOLOGY_EXCLUDED_CIDRS`**: Breaks `SCN-TOPO-027-1` (`len(exclusions) == 1` on initial DB creation) and changes seeded database state for existing deployments.
- **Replacing flat `Literal` aliases or removing `IPInterval`**: Breaks `typing.get_args(...)` introspection, `IPInterval` imports, and `FPCR_v2` / `MMP_v2` compatibility.
- **Splitting `max_routes` 50/50 between IPv4 and IPv6**: Breaks existing IPv4 capacity expectations (`len == 100` for `max_routes=100`) and diverges from independent `ip -4` / `ip -6` limits in `route_scripts.py`.

## Consequences

- Downstream consumers retain 100% compatibility with existing signatures, shims, `STATIC_TOPOLOGY_SOURCES`, and JSON schemas while gaining strict IPv6/interval invariants and dual-stack accuracy.
- Canonicalizing bare host tokens (e.g. `"10.1.1.1"` -> `"10.1.1.1/32"`) in `TopologyAnnotation` updates composite IDs on newly persisted rows while deduplicating legacy rows by `(mgmt_name, domain_name, gateway_uid, interface_name)` and canonical CIDR during upsert.
- Enforced by `openspec/contracts/TopologyService.yaml` (`INV-TOPO-001..005`), `tests/property/test_topology_invariants.py`, and `scripts/check_contracts.py`.


---

### `ADR-010-gateway-exec-hardening-and-ssh-contracts.md`

# ADR-010: Gateway Execution Hardening, Safe SSH Retry/TOFU Boundaries, and v2 Contracts

**Status:** Accepted · **Date:** 2026-12-14 · **Related:** REQ-GWEXEC-007, REQ-GWEXEC-010, REQ-GWEXEC-011, REQ-GWEXEC-012, REQ-GWEXEC-013, REQ-GWEXEC-014, REQ-SESS-027, EA-016, EA-P1, EA-028, EA-029, EA-030, EA-031, ADR-005

## Context

Auditing `src/arodonata/core/services/gateway_exec/`, `src/arodonata/adapters/ssh/asyncssh_adapter.py`, `src/arodonata/core/services/scripts/`, `src/arodonata/core/models/gateway_exec.py`, and `src/arodonata/adapters/checkpoint/target_resolver.py` alongside live lab observations (`10.192.11.74`, `.76`, `.78` on `2026-12-14`) uncovered multiple correctness, security, concurrency, and size-ceiling issues: non-scalable `all_sgms` fallback redirecting stdin from `/dev/null` on the `bash` pipe consumer; missing newline separators before command end markers; colliding `vsid=0` error markers for unresolvable VS names and duplicate VS overwriting; permissive `_GEXEC_LINE_RE`, partial-SGM `gexec_errors` suppression, and silent SGM drops in `slice_sgms_for_vs()`; `N²` cluster fan-out risk from global wrappers inside `all_sgms`; `AsyncSshGatewayCliAdapter` treating `exit_status is None` as `exit_code=0`, lacking `PeerAddressPolicy` SSRF pinning and `max_output_bytes`, permitting `known_hosts` newline injection and `StrictSshHostKeyVerifier` symlink traversal via `.is_file()`, blindly retrying non-idempotent ad-hoc scripts on mid-stream disconnect, and polling `fcntl.flock` on the event loop; `VsxNodeCoalescer` calling `.exception()` on cancelled futures; `GatewayExecutionService` lacking real `_closed` enforcement and unified semaphore ceilings; CPRID/scripts decoding treating `{"tasks": []}`, missing `task["status"]`, and failing outer `task_status` with `"statusCode": "succeeded"` as success; `build_mgmt_cli_bootstrap_script` emitting `"# All target domains already match."` when errored statuses are skipped; `bool` coercion and empty-`known_sids` redaction gaps; and modules exceeding 700 LOC (`orchestrator.py` at 1,206 LOC, `asyncssh_adapter.py` at 743 LOC).

## Decision

Adopt a unified hardening, boundary-isolation, and contract-v2 architecture preserving 100% downstream compatibility for `MMP_v2` and `FPCR_v2`:

- **Deterministic Static Framing, Sentinel Separation, and Static `N²` Misuse Guard:** Prefix command end markers with `\n` (`printf '\n%s\n'`) using static markers so `compile_gateway_command_bundle()` stays byte-deterministic (`REQ-GWEXEC-001`) and compatible with pre-provisioned Script Repository entries. Emit `vsid=-1` (`unresolved:<name>`) for unresolvable VS names so they never collide with `VS0` (using `"unresolved:<name>"` string keys in `SgmExecutionResult.vs_results`; verified no callers cast `vs_results` keys to `int`), preserve accumulated errors/stdout across duplicate `vs_key` slices, enforce strict `_GEXEC_LINE_RE` (`^\[\d+_\d+\]` or explicit `global`/`local`), preserve `gexec_errors` even when partial SGMs output lines, fail closed on failed/missing SGMs in `slice_sgms_for_vs()` (bypassing VS slicing for `global`-only bundles), and lock `global -> local -> all_sgms` section ordering while rejecting statically detectable global wrapper invocations (`g_cppcap`, `g_fw`, `g_tcpdump`, `g_all`, `gexec`, `gclish` at command position or inside `bash -c` / `sh -c` / `eval` / `$(...)` / backticks / `xargs`) inside `all_sgms` / `gexec` with `ValidationError`.
- **Scoped SSH Retry (`allow_stale_retry`), SSRF Pinning, and Sync-KEX / Loop-Scoped TOFU Serialization:** Add optional `peer_address_policy: PeerAddressPolicy | None = None` to `AsyncSshGatewayCliAdapter` (pre-connect DNS/IP pinning raising `PeerAddressBlockedError` without CPRID fallback, binding logical `(host, port)` into `_VerifyingSshClient.validate_host_public_key`) and `allow_stale_retry: bool | None = None` strictly on `AsyncSshGatewayCliAdapter.execute()` (`None` enables mid-stream retry for declarative bundles `bundle is not None` and pre-exec `ChannelOpenError` for all calls, while `bundle is None` ad-hoc scripts – including `GatewayExecutionService.run_gateway_script()`, without changing frozen `GatewayTransportPort.execute` signatures – never re-execute after `conn.run` starts). Handle `exit_status is None` fail-closed (`ssh_signal_terminated`, normalizing `exit_signal[0]` with `SIG` prefix when needed), classify `TimeoutError` as `ssh_timeout`, enforce optional `max_output_bytes`, make `close()` cancellation-safe, keep `_password`/`_passphrase` attributes with safe `__repr__`/`__str__`, and enforce host/key-type character guards, `lstat`/non-symlink checks in `StrictSshHostKeyVerifier`, `O_RDONLY | O_NOFOLLOW` + `os.fstat(fd)`, and loop-scoped `WeakKeyDictionary` `asyncio.Lock` keyed by `(known_hosts_path, host, port)` (taken only when pre-check finds no entry for `(host, port)`) plus loop-scoped `_connect_locks` while keeping `SshHostKeyVerifier.verify()` synchronous for `asyncssh` KEX.
- **Fail-Closed Orchestration, Unified Semaphores, Strict Validation, and Unconditional SID Scrubbing:** Enforce `_closed` state and unified shared SSH/CPRID semaphores (creating at most one per-call narrowing semaphore acquired first/outer before the shared ceiling second/inner) in `GatewayExecutionService`, timeout-bounded `GatewayCliCallable`, cancelled-future-safe `VsxNodeCoalescer` slot reclamation, fail-closed CPRID/script decoding (`{"tasks": []}`, missing `task["status"]`, outer `task_status`), fail-closed `ValidationError` in `build_mgmt_cli_bootstrap_script` for errored `RepositoryScriptStatus` (since `add-repository-script` vs. `set-repository-script` cannot be guessed without RO read access; callers needing blind offline provisioning pass explicit `Mapping[str, str]`), `bool`/bounds/`\x00` guards across models/services without mutating `SCN-GWEXEC-009-3` strings, unconditional regex `redact_sid()` when `known_sids` is empty, and `<= 700 LOC` decomposition (`orchestrator.py` + `_transports.py` + `_hydration.py`; `asyncssh_adapter.py` + `host_key_verifiers.py`; `scripts/service.py` + helper module) with full `MMP_v2`/`FPCR_v2` re-export parity.
- **v2 Contracts (`GatewayExecutionService.yaml`, `ScriptRepositoryService.yaml`, `AsyncSshGatewayCliAdapter.yaml`):** Upgrade `GatewayExecutionService.yaml` to schema v2 and add v2 contracts for `ScriptRepositoryService` and `AsyncSshGatewayCliAdapter` backed by Hypothesis property suites and real `bash` execution of the non-`gexec` `all_sgms` branch.

## Rejected Alternatives

- **Random per-compilation framing nonces:** Breaks byte-for-byte determinism (`REQ-GWEXEC-001`) and invalidates pre-provisioned Script Repository checksums on every run.
- **Deferring SSH host-key verification post-connect or holding OS `flock` across TCP+KEX:** Post-connect verification leaks passwords/keys before KEX verification completes; holding OS file locks across network I/O stalls concurrent SSH handshakes.
- **Retrying arbitrary `bundle=None` scripts on mid-stream `BrokenPipeError`:** Risks double-executing mutating ad-hoc gateway scripts after remote execution has already started.
- **Silently skipping errored domains in `build_mgmt_cli_bootstrap_script()` or adding an opt-in bypass for `N²` global wrappers:** Emitting `"# All target domains already match."` on permission/API errors masks broken deployments; permitting nested global wrappers inside `all_sgms` risks `N²` SGM overload on production Scalable Platforms.

## Consequences

- `SCN-GWEXEC-007-3` (`test_asyncssh_adapter.py`) and `SCN-GWEXEC-008-1` (`test_gateway_exec_models_and_compiler.py`) update to match scoped ad-hoc retry (`bundle=...` / `ChannelOpenError`) and `vsid=-1` unresolved sentinel markers, while `MMP_v2` and `FPCR_v2` public seams remain 100% compatible.
- All modules under `gateway_exec/`, `scripts/`, and `adapters/ssh/` remain `<= 700 LOC` and are enforced by `test_wave5_domain_engines.py`, `scripts/check_contracts.py`, `scripts/check_external_assumptions.py`, and `scripts/check_spec_traceability.py`.


---

### `ADR-011-cpcrud-write-session-hardening-and-contracts.md`

# ADR-011: CPCRUD and WriteSession Hardening, Algebraic Lifecycle, and v2 Contracts

**Status:** Accepted · **Date:** 2026-12-14 · **Related:** REQ-CPCRUD-033, REQ-CPCRUD-034, REQ-CPCRUD-035, REQ-CPCRUD-036, REQ-CPCRUD-037, REQ-SESS-028, REQ-SESS-029, EA-002, EA-003, EA-004, EA-005, EA-006, EA-015, EA-018, EA-019, EA-021, EA-032, EA-033, ADR-001, ADR-002, ADR-003, ADR-005, ADR-008

## Context

Auditing `core/context.py`, `adapters/checkpoint/client.py`, `client/lifecycle.py`, `client/inventory.py`, and `src/arodonata/cpcrud/` uncovered concrete safety, concurrency, validation, and contract gaps: untyped `WriteSession` boolean flags with object-lock leaks on dirty `publish_on_exit=False` exits (`EA-003`), `SessionOverlay` partial-`set-*` field clobbering and synthetic rename duplicates, read-failover IP-hopping for non-cached/write SIDs, sequential `shielded_best_effort` cleanup vulnerable to repeated cancellation, `cleaned_up_ref.append(True)` causing double `discard`+`logout_sid`, unserialized `Executor._staged_sessions` and dead-SID retention after failed adopted calls, `ADR-001` violations where `CancelledError` or indeterminate `publish` outcomes race `_shielded_discard`, omit `invalidate_domain()`, or replay via `retry_remaining`, `assert self._last_*` fallbacks disappearing under `-O`, missing `CPCRUDService.close()`, permissive `bool`-as-`int` / `bool("false")` / `position_helper` / whitespace `members` / `{add: [X], remove: [X]}` handling, raw `"Global"` / `SYSTEM_DOMAIN_KEY` checks (`ADR-003`) and `dom_label` mismatches, incomplete Secret Canary / SID redaction coverage, and tight Wave-5 `<= 700 LOC` headroom.

## Decision

Adopt algebraic lifecycle state, fail-closed validation, serialized staged-session concurrency, `ADR-001`-compliant publish indeterminacy handling, and v2 contracts while keeping `MMP_v2`, `FPCR_v2`, and `MMP` public seams compatible:

- **Closed `StrEnum`s and `WriteSession` state machine (`ADR-008` pattern):** Define `WriteSessionState(StrEnum)` (`active`, `published`, `discarded`, `publish_indeterminate`, `closed`), `PublishOutcomeKind(StrEnum)` (`published`, `discarded`, `failed`, `indeterminate`, `partial_failure`), and a single shared `classify_publish_outcome()` in `core/context.py` (re-exported in `cpcrud/models.py` alongside `NameConflictPolicyKind`, `IpConflictPolicyKind`, and `OperationVerb` with flat `Literal` aliases intact for `typing.get_args()`). Keep `ws.state == ACTIVE` across in-block manual `publish` / self-`discard` checkpoints (case-insensitive `uid`, treating unknown `ws.session_uid` as foreign), transitioning to terminal `PUBLISHED` / `DISCARDED` on exit when no new dirty writes occurred, and `active -> closed` on `clear_sid()` / logout alongside orthogonal `is_closed: bool`. Add keyword-only `discard_on_exit: bool = True` to `write_session(...)` so dirty `publish_on_exit=False` blocks auto-discard by default (`EA-003`) with explicit opt-out. Replace raw `"Global"` / `SYSTEM_DOMAIN_KEY` checks in `_state_reader_constants.py` and `_planner_diff.py` with `classify_domain_key` (`ADR-003`), and unify `dom_label = f"{mgmt_name}:{dom_key}"` and `head_check(mgmt_name, dom_key)` in `executor.py` (preserving legacy `domain_name=""` stamp lookup).
- **Strict fail-closed validation (`cpcrud/_validation.py`, `<= 700 LOC`):** Reject `bool` as `int` and out-of-range values (`0..255` ICMP, `>= 0` `session-timeout`); make `resolve_rule_position` fail closed (`ValidationError` on `bool`, `<= 0`, non-ASCII digits, unknown strings/keys, empty anchors, or non-scalar/dict inputs); raise `ValidationError` on any non-`bool`, non-`None` flag (`enabled`, `*_negate`, `is-sub-domain`, `urls-defined-as-regular-expression`, `ignore-warnings`, `set-if-exists`, `match-for-any`); strictly validate `Executor` parameters (`retry_remaining`, `timeout`, `mgmt_name`, `session_uid`); reject whitespace/empty `members` (`minLength: 1` + `pattern: "\\S"` in schema + differ/planner) and contradictory `{add: [X], remove: [X]}` deltas via `DiffSafetyError`.
- **`SessionOverlay`, `WriteSession`, and `Executor` concurrency / `ADR-001` hardening (`cpcrud/_executor_lifecycle.py`):** Merge partial `set-*` updates over existing overlay entries and prune stale `overlay:<type>:<old_name>` keys on rename; call `mark_dirty()` prior to dispatching non-excluded mutating commands (restoring only on pre-send `TransportError(request_sent=False)`); gate read-failover on `ctx.active_ws is None and ctx.using_cached_sid`; gate `ClientInventoryMixin._mutate_object` discard flag on `discard_res.success`; use cancel-resilient cleanup; fix `cleaned_up_ref[0] = True`; serialize `Executor._staged_sessions` with loop-scoped `asyncio.Lock` + `in_flight` keys (including `close()` and capacity eviction skipping `in_flight` keys); call `notify_sid_logged_out` in `_run_on_adopted_staged_session` `finally:`; treat `CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, and `502`/`503`/`504` during `publish` as indeterminate (skip `discard`, call `invalidate_domain()`, exclude whole indeterminate `(mgmt_name, dom_key)` from `retry_remaining`); remove `assert self._last_*`; add idempotent `CPCRUDService.close()` preserving remote `keep_session=True` sessions; log redacted errors instead of silent `except Exception: pass` and never suppress `ServerIdentityError`.
- **v2 Contracts, Secret Canary, and Property Oracles:** Upgrade `CPCRUDService.yaml` to v2 (`INV-CPCRUD-001..005`), add `WriteSession.yaml` v2 (`INV-WS-001..003`), scrub SIDs across `ApplyReport`/`PlannedAction`/`_executor_pass.py`, expand Secret Canary coverage, and add/expand Hypothesis property and stateful suites.

## Rejected Alternatives

- **Transitioning `ws.state` to terminal `PUBLISHED`/`DISCARDED` on in-block manual `publish`/self-`discard`:** Breaks sessions that perform multiple publish checkpoints or subsequent mutations inside one `write_session(...)` block.
- **Silently preserving dirty sessions on `publish_on_exit=False` without opt-in:** Leaks dangling Check Point object locks (`EA-003`); defaulting `discard_on_exit=True` prevents silent lock leaks while giving explicit callers `discard_on_exit=False`.
- **Discarding on `CancelledError` or indeterminate 502/503/504/task errors during `publish`:** Violates `ADR-001` by racing an in-flight server commit.
- **Keeping `resolve_rule_position` permissive for `"custom-anchor"` / `["unexpected"]`:** Contradicts `checkpoint_ops_schema.json` `RulePosition` and silently falls back to `"bottom"`.

## Consequences

- `test_cpcrud_position_and_service.py:94-95` is updated to assert fail-closed `ValidationError`, and dirty `publish_on_exit=False` callers desiring disconnected retention pass `discard_on_exit=False` explicitly.
- All Wave-5 `cpcrud/` modules (including `_validation.py` and `_executor_lifecycle.py`) stay `<= 700 LOC`, enforced alongside `CPCRUDService.yaml` and `WriteSession.yaml` by `test_wave5_domain_engines.py`, `scripts/check_contracts.py`, `scripts/check_external_assumptions.py`, and `scripts/check_spec_traceability.py`.


---

## Part 6: Class Contracts (`openspec/contracts/`)


---

### `ApiTransport.yaml`

```yaml
component: ApiTransport
symbol: arodonata.adapters.checkpoint.transport.ApiTransport
intent: Execute Check Point Management Web API HTTPS requests with pre-request TLS pinning, SNI-isolated keep-alive pooling, SSRF IP policy enforcement, and strict ADR-001 no-resend guarantees.
adr: [ADR-001, ADR-005, ADR-006]
boundaries:
  forbidden_imports:
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - arodonata.adapters.storage
    - sqlalchemy
lifecycle:
  states: [initialized, open, closed]
  forbidden_transitions: []
concurrency:
  model: keep-alive pooling isolated by PoolKey(host, port, scope, tls_sni_host)
  cancel_cleanup: closes leased socket on CancelledError and closes all pooled entries on close()
invariants:
  - id: INV-TRANS-001
    statement: Non-login requests are never resent by ApiTransport or AMgmtClient mutating callers after bytes leave the socket (including 5xx, read timeouts, connection resets, oversized bodies, 3xx redirects, and non-JSON 2xx responses).
    check_kind: property
  - id: INV-TRANS-002
    statement: Every HTTP 3xx redirect (301/302/303/307/308) fails closed with RedirectRejected (retryable_readonly_read=False) without following Location or leaking X-chkp-sid.
    check_kind: property
  - id: INV-TRANS-003
    statement: Active PeerAddressPolicy enforces pre-connect, pooled-reuse, and custom-sender peer checks, while VerifiedConnectionPool isolates keep-alive entries strictly by PoolKey(host, port, scope, tls_sni_host).
    check_kind: property
  - id: INV-TRANS-004
    statement: asyncio.CancelledError, ServerIdentityError, malformed streams, and error/raw_text formatting leak zero sockets and zero known SIDs.
    check_kind: property
public_contracts:
  - method: execute
    forbids: [resending after request_sent=True, following 3xx redirects, silent success on non-empty non-JSON 2xx, leaking SIDs in errors or raw_text]
    guarantees: [at-most-once wire send after request_sent=True, fail-closed 3xx/PeerAddressPolicy, zero SID leakage]
    enforces: [INV-TRANS-001, INV-TRANS-002, INV-TRANS-003, INV-TRANS-004]
    fail_mode: raise
  - method: close
    forbids: [leaving pooled sockets open after transport close]
    guarantees: [releases and closes all pooled sockets idempotently]
    enforces: [INV-TRANS-004]
    fail_mode: best_effort
assumptions: [EA-002, EA-T1, EA-T3]
```

---

### `AsyncSshGatewayCliAdapter.yaml`

```yaml
component: AsyncSshGatewayCliAdapter
symbol: arodonata.adapters.ssh.asyncssh_adapter.AsyncSshGatewayCliAdapter
intent: Pooled, multiplexed SSH gateway CLI transport with PeerAddressPolicy SSRF pinning, symlink/TOCTOU-safe host-key verification, loop-scoped TOFU serialization, bounded output capture, and safe retry boundaries.
adr: [ADR-005, ADR-010]
boundaries:
  forbidden_imports:
    - aiohttp
    - sqlalchemy
    - sqlmodel
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - arodonata.client
concurrency:
  model: per-adapter loop-scoped connection pool (_PooledSshEntry) with per-(host, port, username) asyncio.Lock connect serialization and per-(known_hosts_path, host, port) asyncio.Lock TOFU serialization acquired only on known_hosts cache miss, backed by cross-process non-blocking fcntl.flock with locked re-read
  cancel_cleanup: close() marks adapter closed and awaits shielded closure of every pooled SSH connection even across multiple CancelledError signals before re-raising first CancelledError
lifecycle:
  states: [ready, closed]
  forbidden_transitions:
    - closed -> ready              # closed adapter rejects all new execute/execute_command acquires fail-closed
invariants:
  - id: INV-SSH-001
    statement: Pre-connect PeerAddressPolicy validates literal targets and DNS/pinned addresses fail-closed raising PeerAddressBlockedError without CPRID fallback while binding logical (host, port) in _VerifyingSshClient.validate_host_public_key.
    check_kind: property
  - id: INV-SSH-002
    statement: Host tokens, key types, and Strict/KnownHosts/Tofu trust stores reject whitespace/newline/control/NUL injection, symlinks via lstat and O_NOFOLLOW + fstat(fd), unsafe directory/file permissions, and lock-open OSErrors with TrustStoreError.
    check_kind: property
  - id: INV-SSH-003
    statement: Signal-terminated processes (exit_status is None) return success=False with ssh_signal_terminated and non-zero exit code; TimeoutError maps to ssh_timeout; max_output_bytes truncates boundedly fail-closed; post-dispatch stale retries happen only for declarative bundles or allow_stale_retry=True (never ad-hoc bundle=None unless pre-exec ChannelOpenError).
    check_kind: property
  - id: INV-SSH-004
    statement: Safe __repr__/__str__ never expose _password/_passphrase while preserving credentials attributes for compatibility; close() closes all pooled connections deterministically across cancellation and rejects subsequent calls fail-closed.
    check_kind: property
public_contracts:
  - method: execute
    forbids: [retaining exit_code=0 when exit_status is None, blindly retrying ad-hoc post-dispatch BrokenPipeError, following known_hosts symlinks, leaking SSH password/passphrase in errors or repr]
    guarantees: [PeerAddressPolicy IP pinning before connect, fail-closed TrustStoreError/ServerIdentityError propagation, ssh_signal_terminated/ssh_timeout classification, bounded stream capture]
    enforces: [INV-SSH-001, INV-SSH-002, INV-SSH-003, INV-SSH-004]
    fail_mode: raise
  - method: execute_command
    forbids: [bypassing execute() trust-store, SSRF, or validation checks]
    guarantees: [GatewayCliPort compliance delegating cleanly to execute()]
    enforces: [INV-SSH-001, INV-SSH-002, INV-SSH-003, INV-SSH-004]
    fail_mode: raise
  - method: close
    forbids: [leaving open pooled sockets on CancelledError or partial close failure]
    guarantees: [idempotent closed transition and complete pool drain before re-raising first CancelledError]
    enforces: [INV-SSH-004]
    fail_mode: best_effort
assumptions: [EA-016, EA-031]
```

---

### `CPCRUDService.yaml`

```yaml
component: CPCRUDService
symbol: arodonata.cpcrud.service.CPCRUDService
intent: Declarative validate, plan, apply, inverse, publish, and discard facade over Check Point Management objects and rules.
adr: [ADR-001, ADR-002, ADR-005, ADR-011]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # core/cpcrud must only see ApiPort / CachePort
    - aiohttp
    - sqlalchemy
    - sqlmodel
concurrency:
  model: per-Executor loop-scoped StagedRegistryGuard (asyncio.Lock + in_flight_keys + closed guard) serializing publish_staged_session, discard_staged_session, capacity eviction (>256 entries), and close() without dropping remote keep_session=True staged sessions
  cancel_cleanup: Executor write sessions and adopted staged sessions execute discard/logout steps via run_cancel_resilient_cleanup, notifying notify_sid_logged_out even on cleanup failure and preserving remote staged sessions across CPCRUDService.close()
lifecycle:
  states: [idle, planned, staged, published, discarded, publish_indeterminate, closed]
  forbidden_transitions:
    - published -> discarded             # committed session cannot be reverted by discard
    - discarded -> published             # discarded staged session cannot be published
    - publish_indeterminate -> discarded # indeterminate post-send publish MUST invalidate cache without issuing discard
    - closed -> planned                  # closed service rejects plan/validate/apply fail-closed
    - closed -> staged                   # closed service rejects staged publish/discard fail-closed
invariants:
  - id: INV-CPCRUD-001
    statement: Re-planning or applying an unchanged desired template produces only UNCHANGED or REUSE actions (idempotence).
    check_kind: property
  - id: INV-CPCRUD-002
    statement: Every executor apply run either publishes cleanly, stages with keep_session=True, discards cleanly, or classifies post-send indeterminate publish failure without discard-racing while mandating domain cache invalidation and excluding the indeterminate domain from retry_remaining replays.
    check_kind: property
  - id: INV-CPCRUD-003
    statement: Staged publish/discard operations serialize concurrent in-flight keys fail-closed, single-clean up on registration failure, respect session ownership and pre-takeover baselines, clear dead SIDs on logout notification, and close() detaches local SID references without discarding remote keep_session=True sessions.
    check_kind: property
  - id: INV-CPCRUD-004
    statement: Invalid bool-as-int positions/ICMP/timeouts, non-bool policy/rule flags, blank or whitespace members, contradictory {add, remove} deltas, invalid retry_remaining/timeout, and blank/NUL identifiers fail closed with ValidationError or DiffSafetyError before dispatching API writes.
    check_kind: property
  - id: INV-CPCRUD-005
    statement: StagedSessionInfo, ApplyReport, PlannedAction, DomainStamp, and executor/planner SID redaction never leak raw SIDs or canary secrets in repr, str, dumps, warnings, or exceptions.
    check_kind: canary
public_contracts:
  - method: validate
    forbids: [mutating management server state, invoking ApiPort]
    guarantees: [rejects malformed templates and schema violations fail-closed]
    enforces: [INV-CPCRUD-004]
    fail_mode: raise
  - method: plan
    forbids: [executing write commands on Check Point management API, reading outside CachePort/ApiPort read methods, running after close()]
    guarantees: [captures DomainStamp per target domain before diffing, produces deterministic ordered Plan with no secret leaks]
    enforces: [INV-CPCRUD-001, INV-CPCRUD-004]
    fail_mode: raise
  - method: apply
    forbids: [silently auto-retaking foreign staged sessions without allow_foreign=True, running after close()]
    guarantees: [executes Plan inside isolated per-domain WriteSessions, enforces stamp staleness checks unless force=True, honors ADR-001 on indeterminate publish and retry exclusions, returns single cumulative ApplyReport]
    enforces: [INV-CPCRUD-001, INV-CPCRUD-002, INV-CPCRUD-003, INV-CPCRUD-004, INV-CPCRUD-005]
    fail_mode: typed_error
  - method: stream_apply
    forbids: [yielding events after failing pre-flight retry_remaining validation, running after close()]
    guarantees: [streams structured CPCRUDEvent lifecycle events, honors ADR-001 indeterminate publish invariants, records staged sessions on keep_session=True]
    enforces: [INV-CPCRUD-002, INV-CPCRUD-003, INV-CPCRUD-004, INV-CPCRUD-005]
    fail_mode: typed_error
  - method: inverse
    forbids: [mutating management server state, accepting bool rule positions]
    guarantees: [builds rollback template preserving prior values and rejecting invalid inverse positions]
    enforces: [INV-CPCRUD-004]
    fail_mode: raise
  - method: publish_staged_session
    forbids: [publishing drifted domain without allow_stale=True, concurrent publish/discard on same session_uid, running after close()]
    guarantees: [verifies session ownership and domain head baseline, logs out adopted SID via cancel-safe cleanup, invalidates cache on success or indeterminate outcome]
    enforces: [INV-CPCRUD-002, INV-CPCRUD-003, INV-CPCRUD-004, INV-CPCRUD-005]
    fail_mode: typed_error
  - method: stream_publish_staged_session
    forbids: [concurrent publish/discard on same session_uid, running after close()]
    guarantees: [streams staged publish progress events and returns final outcome via per-call local result capture without cross-coroutine state races]
    enforces: [INV-CPCRUD-002, INV-CPCRUD-003, INV-CPCRUD-004, INV-CPCRUD-005]
    fail_mode: typed_error
  - method: discard_staged_session
    forbids: [adopting another user session without allow_foreign=True, concurrent discard/publish on same session_uid, running after close()]
    guarantees: [discards staged session cleanly, logs out SIDs under cancel-resilient cleanup, and clears tracked dead SIDs]
    enforces: [INV-CPCRUD-003, INV-CPCRUD-004, INV-CPCRUD-005]
    fail_mode: typed_error
  - method: notify_sid_logged_out
    forbids: [leaving revoked SID references active in _staged_sessions]
    guarantees: [clears _sid on all matching StagedSessionInfo entries]
    enforces: [INV-CPCRUD-003]
    fail_mode: best_effort
  - method: close
    forbids: [discarding remote keep_session=True staged sessions on Check Point server]
    guarantees: [idempotently marks service and Executor closed and clears local SID references]
    enforces: [INV-CPCRUD-003]
    fail_mode: best_effort
assumptions: [EA-002, EA-003, EA-004, EA-005, EA-006, EA-015, EA-018, EA-019, EA-021, EA-032]
```

---

### `CachedRulebaseSource.yaml`

```yaml
component: CachedRulebaseSource
symbol: arodonata.rulebase.source.CachedRulebaseSource
intent: Cached rulebase introspection, SmartConsole hierarchical numbering, rule location, and local rulebase filtering facade over domain rulebase snapshots.
adr: [ADR-005, ADR-007]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # Cache I/O strictly through CachePort sub-protocols
    - arodonata.client             # High-level client orchestrates source, never the reverse
    - arodonata.cpcrud             # CPCRUD consumes rulebase exports, never imported by source
    - arodonata.reports            # Change reporting layer sits downstream
    - arodonata.mcp                # MCP transport adapters sit outside core/rulebase
    - sqlalchemy                   # No direct ORM/SQL coupling in rulebase engine
    - aiohttp                      # No direct HTTP client coupling in rulebase engine
invariants:
  - id: INV-RULE-001
    statement: Variant A fail-closed error policy raises SID-redacted RuntimeError for cache_mode="force" or cold-cache "smart"/"smart-fast" on relevant refresh failures (including pre-refresh cold partial writes, concurrent single-flight followers, and System Data/__system__ discovery keys) while allowing warm-cache fallback with sync_status="failed".
    check_kind: property
  - id: INV-RULE-002
    statement: SmartConsole numbering (number_layer_rulebase, number_package_rulebase, locate_rules_in_snapshot) and local filtering (filter_numbered_rulebase, rule_matches_filter) maintain cycle-safe inline traversal, EA-022 Global/Local parity, filter parity, strict AF isolation, and zero IP substring/name-spoofing false positives.
    check_kind: property
  - id: INV-RULE-003
    statement: Error messages surfaced by CachedRulebaseSource never expose Check Point session identifiers (sid).
    check_kind: property
public_contracts:
  - method: get_policy_packages
    forbids: [silently returning an empty package list on force or cold-cache refresh failure]
    fail_mode: raise
  - method: get_package_rulebase
    forbids: [returning stale/empty cold snapshot when refresh fails, mutating cached snapshots]
    fail_mode: raise
  - method: get_layer_rulebase
    forbids: [ignoring failed_domains on cold cache or force mode, crashing on cyclic inline layers]
    fail_mode: raise
  - method: locate_rules
    forbids: [returning ok status on warm fallback failure, diverging from full package numbering]
    fail_mode: raise
  - method: filter_rulebase
    forbids: [matching IPv4/IPv6 queries via substring containment or unvalidated name matches]
    fail_mode: raise
  - method: ensure_and_load_snapshot
    forbids: [treating a prior failed partial write with synced_at=None as a warm cache]
    fail_mode: raise
  - method: resolve_domain_for_target
    forbids: [silently picking an arbitrary domain when multiple cached domains match a layer or package]
    fail_mode: raise
assumptions: [EA-015, EA-019, EA-022]
```

---

### `ChangeReportService.yaml`

```yaml
component: ChangeReportService
symbol: arodonata.reports.service.ChangeReportService
intent: Read-only Check Point session change evidence collection, SmartConsole hierarchical rule placement, dry-run Plan conversion, and multi-format offline rendering facade.
adr: [ADR-005, ADR-008]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # API and cache I/O strictly through ApiPort and CachePort sub-protocols
    - arodonata.client             # High-level client sits above reports
    - arodonata.mcp                # MCP transport adapters sit outside reports domain layer
    - sqlalchemy                   # No direct ORM/SQL coupling in change reports
    - aiohttp                      # No direct HTTP client coupling in change reports
concurrency:
  model: stateless async facade delegating strictly read-only without CachePort writes
  cancel_cleanup: no persistent locks, sessions, or sockets held across awaits
invariants:
  - id: INV-REP-001
    statement: HTML, Markdown, JSON, and Landscape A4 PDF renderers escape hostile markup/table delimiters, keep PDF free of XML/KeepTogether LayoutError and multiline footers, and preserve idempotent JSON round-trips without mutating caller ChangeReport instances.
    check_kind: property
  - id: INV-REP-002
    statement: Under EA-025 cross-page descending order, RangeScope early-stop pagination matches a full-scan oracle; non-monotone, equal, and missing-timestamp pages continue full pagination; and inverted range bounds emit range_bounds_inverted rather than silent empty lists.
    check_kind: property
  - id: INV-REP-003
    statement: Exact/token rulebase classification, snapshot diff synthesis, safe bool/int parsing, and truthiness-filtered contextual placement preserve SmartConsole semantics without substring misclassification.
    check_kind: property
  - id: INV-REP-004
    statement: Known and pattern-matched Check Point session identifiers (known_sids) never leak into ChangeReport models, ReportWarning, RawResponse, HTML, Markdown, JSON, PDF, or logs.
    check_kind: property
public_contracts:
  - method: collect
    forbids: [mutating CachePort rulebase tables, dropping valid sessions on non-monotone pages, misclassifying destination as nat, leaking known_sids]
    guarantees: [read-only collection, explicit range_bounds_inverted warnings on inverted bounds, end-to-end SID redaction]
    enforces: [INV-REP-002, INV-REP-003, INV-REP-004]
    fail_mode: raise
  - method: render
    forbids: [network I/O during rendering, unescaped script/link injection, PDF XML corruption or KeepTogether LayoutError, mutating input ChangeReport]
    guarantees: [offline deterministic HTML/Markdown/JSON/PDF output with escaped delimiters and redacted known_sids]
    enforces: [INV-REP-001, INV-REP-004]
    fail_mode: raise
  - method: build
    forbids: [performing API calls for unsupported formats, leaking scope or caller known_sids across formats]
    guarantees: [pre-validates formats and propagates merged known_sids across collect and render]
    enforces: [INV-REP-001, INV-REP-002, INV-REP-003, INV-REP-004]
    fail_mode: raise
  - method: from_plan
    forbids: [opening Check Point sessions during dry-run conversion, misclassifying rulebase types via substrings]
    guarantees: [offline Plan-to-ChangeReport synthesis with safe bool parsing and SID redaction]
    enforces: [INV-REP-003, INV-REP-004]
    fail_mode: raise
  - method: apply_placement
    forbids: [mutating CachePort rulebases, ignoring package/layer context on duplicate UIDs, leaking owned SIDs]
    guarantees: [closed PlacementDecision numbering with truthiness-filtered locations and SID redaction]
    enforces: [INV-REP-003, INV-REP-004]
    fail_mode: best_effort
assumptions: [EA-009, EA-010, EA-025, EA-S5]
```

---

### `GatewayExecutionService.yaml`

```yaml
component: GatewayExecutionService
symbol: arodonata.core.services.gateway_exec.orchestrator.GatewayExecutionService
intent: Orchestrate read-only and ad-hoc command execution across Check Point gateways via SSH and CPRID ports with deterministic static framing, fail-closed parsing, split concurrency ceilings, and SID scrubbing.
adr: [ADR-005, ADR-010]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # transport and CLI only via GatewayCliPort / GatewayTransportPort
    - arodonata.cpcrud
    - arodonata.mcp
    - asyncssh
    - aiohttp
    - sqlalchemy
    - sqlmodel
concurrency:
  model: per-instance loop-scoped single-flight VsxNodeCoalescer (cross-domain SSH vs domain-scoped CPRID fallback) with shared SSH and per-management CPRID ceiling semaphores and optional per-call outer-first narrowing semaphores plus per-node asyncio.Lock serialization
  cancel_cleanup: close() marks service closed before shielded cleanup of all transports/CLI handles and re-raises first CancelledError; failed or cancelled coalescer leader futures reclaim their slot without unretrieved-exception warnings
lifecycle:
  states: [unconfigured, ready, closed]
  forbidden_transitions:
    - closed -> ready              # close() releases owned transports deterministically and rejects subsequent calls fail-closed
invariants:
  - id: INV-GWEXEC-001
    statement: Invalid VS tokens, static N^2 global wrappers inside all_sgms/gexec, bool/bounds/NUL parameters, and unsafe script names raise ValidationError before any transport call.
    check_kind: property
  - id: INV-GWEXEC-002
    statement: VSX and VSNext node coalescing handles cancelled/failed leader futures without crashing on .exception() or emitting unretrieved-exception warnings, and reclaims in-flight slots cleanly across SSH and CPRID flights.
    check_kind: property
  - id: INV-GWEXEC-003
    statement: Non-gexec bash pipe fallback, static trailing newline end-marker separation, unresolvable VS sentinel (-1 / unresolved:<name>), duplicate vs_key error preservation, strict _GEXEC_LINE_RE, partial-SGM gexec_errors, slice_sgms_for_vs() SGM failure preservation, and global -> local -> all_sgms section ordering fail closed without false success.
    check_kind: property
  - id: INV-GWEXEC-004
    statement: Known management SIDs, adapter passwords/passphrases, and regex SID patterns are scrubbed unconditionally across CLI results, TaskGroup exceptions, and NodeExecutionResult fields even when known_sids is empty.
    check_kind: property
  - id: INV-GWEXEC-005
    statement: Closed GatewayExecutionService instances reject collect_gateway_commands, run_gateway_script, set_gateway_cli, and set_gateway_transport fail-closed; shared SSH/CPRID ceilings cannot be exceeded by larger per-call concurrency overrides.
    check_kind: property
public_contracts:
  - method: collect_gateway_commands
    forbids: [mutating gateway config on read-only collection, leaking raw SIDs or SSH secrets, exceeding shared SSH/CPRID concurrency ceilings, slicing global-only bundles per VS, executing after close()]
    guarantees: [byte-deterministic zero-arg compilation, global -> local -> all_sgms ordering, fail-closed gexec/bundle/SGM aggregation, scrubbed outcomes and exceptions]
    enforces: [INV-GWEXEC-001, INV-GWEXEC-002, INV-GWEXEC-003, INV-GWEXEC-004, INV-GWEXEC-005]
    fail_mode: raise
  - method: run_gateway_script
    forbids: [writing ad-hoc scripts to ScriptRepositoryService, retrying post-dispatch stale SSH failures, parsing raw wrap_vs_context=False stdout as bundle output, executing after close()]
    guarantees: [strict VS token and script validation, allow_stale_retry=False propagation where supported, full SgmExecutionResult + VsExecutionResult error surfacing when wrapped]
    enforces: [INV-GWEXEC-001, INV-GWEXEC-004, INV-GWEXEC-005]
    fail_mode: raise
  - method: set_gateway_cli
    forbids: [mutating default CLI adapter after close()]
    guarantees: [fail-closed RuntimeError when service is closed]
    enforces: [INV-GWEXEC-005]
    fail_mode: raise
  - method: set_gateway_transport
    forbids: [registering or removing transports after close(), accepting blank transport names]
    guarantees: [fail-closed RuntimeError when closed and ValidationError on blank names]
    enforces: [INV-GWEXEC-001, INV-GWEXEC-005]
    fail_mode: raise
  - method: close
    forbids: [swallowing CancelledError while closing owned transports]
    guarantees: [transitions state to closed immediately and closes every registered transport and gateway_cli before re-raising first CancelledError]
    enforces: [INV-GWEXEC-005]
    fail_mode: best_effort
assumptions: [EA-016, EA-P1, EA-028, EA-029, EA-030, EA-031]
```

---

### `InventoryCacheMixin.yaml`

```yaml
component: InventoryCacheMixin
symbol: arodonata.adapters.storage.cache.inventory.InventoryCacheMixin
intent: Dialect-isolated SQLite and PostgreSQL cache query compilation and execution for cached network objects and services.
adr: [ADR-004]
boundaries:
  forbidden_imports:
    - aiohttp
    - arodonata.mcp
    - arodonata.cpcrud
invariants:
  - id: INV-CACHE-001
    statement: SQLite execution of ObjectQuery, ServiceQuery, and RawFilter matches an independent pure-Python reference oracle 1-to-1 including strict JSON type discrimination, escaped LIKE patterns, ordering, and pagination.
    check_kind: property
  - id: INV-CACHE-002
    statement: RawFilter path allow-list validation fails closed with ValidationError on disallowed input and never permits SQL errors or SQL injection via bound parameters.
    check_kind: property
  - id: INV-CACHE-003
    statement: Active WriteSession overlays merge pending writes before query predicate filtering, ordering, and offset/limit truncation (DA-021).
    check_kind: property
public_contracts:
  - method: get_objects
    forbids: [mixing ObjectQuery with conflicting flat filter arguments, interpolating user values into SQL]
    fail_mode: raise
  - method: get_services
    forbids: [mixing ServiceQuery with conflicting flat filter arguments, interpolating user values into SQL]
    fail_mode: raise
```

---

### `LoginCoordinator.yaml`

```yaml
component: LoginCoordinator
symbol: arodonata.adapters.checkpoint.sessions.LoginCoordinator
intent: Single owner of Check Point login, SID cache reuse, keepalive, and logout per management server.
adr: [ADR-001, ADR-003]
boundaries:
  forbidden_imports:
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - arodonata.adapters.storage   # SID persistence only via SidCachePort
    - sqlalchemy
    - aiohttp                      # wire I/O only via ApiTransport
lifecycle:
  states: [absent, cached_fresh, active_dedicated, logged_out]
  forbidden_transitions:
    - logged_out -> active_dedicated   # never resurrect an evicted SID
concurrency:
  model: per-server LoginGate asyncio.Lock without holding lock across backoff sleeps
  cancel_cleanup: mid-flight login cancellation leaves no half-registered SID in cache or dedicated map
invariants:
  - id: INV-LOGIN-001
    statement: Logins against one MDS member are serialized through LoginGate; backoff sleeps never hold the gate.
    check_kind: unit
  - id: INV-LOGIN-002
    statement: SIDs never appear in logs, repr(), spans, or raised error messages.
    check_kind: canary
  - id: INV-LOGIN-003
    statement: Login retries are bounded and cooldown-gated; no non-login command is resent after request_sent=True.
    check_kind: unit
  - id: INV-LOGIN-004
    statement: A login cancelled mid-flight leaves no half-registered SID in cache or the dedicated-session map.
    check_kind: unit
public_contracts:
  - method: get_readonly_session
    forbids: [stale SID past freshness window, silent fallback to an unpinned server_ip]
    guarantees: [serializes login per MDS member and redacts all SIDs from logs and errors]
    enforces: [INV-LOGIN-001, INV-LOGIN-002, INV-LOGIN-003, INV-LOGIN-004]
    fail_mode: raise
  - method: create_dedicated_session
    forbids: [sharing a dedicated SID across principals, caching write SIDs as read-only]
    guarantees: [returns an isolated dedicated SID or cleans up cleanly on cancellation]
    enforces: [INV-LOGIN-002, INV-LOGIN-003, INV-LOGIN-004]
    fail_mode: raise
  - method: logout_sid
    forbids: [implicit discard of uncommitted changes]
    fail_mode: best_effort
  - method: logout_all
    forbids: [aborting on first failure]
    fail_mode: best_effort
assumptions: [EA-001, EA-002, EA-003, EA-020, EA-S1, EA-D1]
```

---

### `RulebaseRefreshService.yaml`

```yaml
component: RulebaseRefreshService
symbol: arodonata.rulebase.refresh.RulebaseRefreshService
intent: Single-flight dirty-session-guarded Check Point policy package and rulebase collection and pagination service into domain snapshot caches.
adr: [ADR-005, ADR-007]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # Persistence and API transport strictly via ports and coordinator
    - arodonata.client             # High-level client invokes refresh service, never imported downward
    - arodonata.cpcrud             # Write planner consumes rulebase output, not refresh internals
    - arodonata.reports            # Change reports sit downstream
    - arodonata.mcp                # MCP adapters sit outside rulebase domain layer
    - sqlalchemy                   # No direct ORM/SQL coupling
    - aiohttp                      # No direct HTTP client coupling
invariants:
  - id: INV-RREF-001
    statement: Paged rulebase ingestion via fetch_paged_rulebase produces outputs invariant across all page_size values in 1..100 against an unpaginated oracle across arbitrary section trees, split sections, placeholder entries, and fragmented objects-dictionary payloads.
    check_kind: property
  - id: INV-RREF-002
    statement: Dirty read sessions (changes != 0 or locks != 0), incomplete pagination totals, non-dict 2xx payloads, cross-section rule_uid drift, and bool pagination limits fail closed without overwriting cached domain rulebases.
    check_kind: property
  - id: INV-RREF-003
    statement: Errors raised by RulebaseRefreshService/pager and persisted last_error fields redact all known and pattern-matched Check Point session identifiers (sid).
    check_kind: property
public_contracts:
  - method: refresh_rulebases
    forbids: [overwriting cached snapshots when show-session reports uncommitted changes or locks, leaking sid tokens in failed_domains]
    fail_mode: typed_error
  - method: stream_refresh_rulebases
    forbids: [omitting failed domains from completion outcome or emitting sid secrets in error events]
    fail_mode: typed_error
  - method: refresh_policy_packages
    forbids: [corrupting full rulebase snapshot metadata on package catalog failure]
    fail_mode: typed_error
  - method: stream_refresh_policy_packages
    forbids: [dropping failed domain records from stream outcome]
    fail_mode: typed_error
  - method: refresh_package_rulebase
    forbids: [raising unhandled exceptions instead of recording per-domain failures in RefreshOutcome.failed_domains]
    fail_mode: typed_error
assumptions: [EA-008, EA-R1]
```

---

### `ScriptRepositoryService.yaml`

```yaml
component: ScriptRepositoryService
symbol: arodonata.core.services.scripts.service.ScriptRepositoryService
intent: Idempotent Check Point Script Repository CRUD, status classification, and fail-closed run-script execution with strict RO/RW WriteSession isolation and SID/args redaction.
adr: [ADR-005, ADR-010]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # API transport only via ApiPort
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - asyncssh
    - aiohttp
    - sqlalchemy
    - sqlmodel
concurrency:
  model: stateless async operations with isolated auto-published WriteSession for mutations and non-publishing dedicated or active-session routing for read-only and run-script calls
  cancel_cleanup: auto-opened WriteSession discards/logs out cleanly on exception or cancellation and forwards domain cache invalidation hook
invariants:
  - id: INV-SCRIPT-001
    statement: Read-only repository script queries (get_repository_script, list_repository_scripts, check_repository_script) never open mutating publish transactions, and run_repository_script omits empty args to preserve RO execution privileges.
    check_kind: property
  - id: INV-SCRIPT-002
    statement: ensure_repository_script and delete_repository_script isolate writes inside active or dedicated WriteSessions without mutating shared overlays on permission/unsupported failures, and validate all script names, bodies, limits, and timeouts strictly rejecting bool/<=0/NaN/NUL.
    check_kind: property
  - id: INV-SCRIPT-003
    statement: 'CPRID and repository run-script task decoders fail closed on empty {"tasks": []}, missing/blank task["status"], or failed outer task_status even when detail["statusCode"] == "succeeded", and scrub regex/explicit SIDs unconditionally across stdout, stderr, args, and errors.'
    check_kind: property
public_contracts:
  - method: get_repository_script
    forbids: [accepting blank or NUL script refs, publishing or discarding sessions]
    guarantees: [typed RepositoryScript mapping with redacted diagnostics]
    enforces: [INV-SCRIPT-001, INV-SCRIPT-002]
    fail_mode: raise
  - method: list_repository_scripts
    forbids: [bool or <=0 pagination limits]
    guarantees: [strict integer validation on limit and normalized RepositoryScript list]
    enforces: [INV-SCRIPT-001, INV-SCRIPT-002]
    fail_mode: raise
  - method: check_repository_script
    forbids: [treating permission denied or unsupported commands as absent without setting explicit error_code]
    guarantees: [read-only existence and normalized script_body comparison with explicit error_code taxonomy]
    enforces: [INV-SCRIPT-001, INV-SCRIPT-002]
    fail_mode: raise
  - method: ensure_repository_script
    forbids: [publishing when script body and metadata already match, proceeding with NUL or blank script_body, ignoring permission/unsupported pre-check status]
    guarantees: [idempotent no-op vs add/set mutation isolated inside WriteSession]
    enforces: [INV-SCRIPT-002]
    fail_mode: raise
  - method: delete_repository_script
    forbids: [accepting blank or NUL script refs]
    guarantees: [WriteSession-isolated deletion returning boolean status]
    enforces: [INV-SCRIPT-002]
    fail_mode: raise
  - method: run_repository_script
    forbids: [coercing bool timeout/script_timeout, passing empty args in run-script payload, marking failed outer task_status or empty tasks as succeeded, leaking SIDs in outcome.args]
    guarantees: [fail-closed task decoding, strict bounds validation, unconditional SID redaction across outcome fields]
    enforces: [INV-SCRIPT-001, INV-SCRIPT-002, INV-SCRIPT-003]
    fail_mode: raise
assumptions: [EA-016, EA-030]
```

---

### `TaskWaiter.yaml`

```yaml
component: TaskWaiter
symbol: arodonata.adapters.checkpoint.task_waiter.TaskWaiter
intent: Poll Check Point show-task endpoints asynchronously with bounded transient error tolerance, fast-fail 404 handling, closed TaskStatusKind classification, and SID redaction.
adr: [ADR-006]
boundaries:
  forbidden_imports:
    - aiohttp
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - arodonata.adapters.storage
    - sqlalchemy
lifecycle:
  states: [ready]
  forbidden_transitions: []
invariants:
  - id: INV-TASK-001
    statement: ServerIdentityError and 404 / is_not_found_error responses fail fast on attempt 1 without retries; transient poll errors are strictly bounded by max_consecutive_errors; multi-task partial failures with absent peer IDs return task_partial_failure_indeterminate immediately without hanging until task_timeout.
    check_kind: property
  - id: INV-TASK-002
    statement: asyncio.CancelledError propagates unmodified, unknown terminal task statuses never yield success=True, and known SIDs never appear in ApiCallResult.error_message or TaskPollError.
    check_kind: property
public_contracts:
  - method: wait_for_tasks
    forbids: [retrying ServerIdentityError or 404, returning success=True on non-succeeded or unknown tasks, leaking known SIDs in error summaries]
    fail_mode: raise
assumptions: [EA-011, EA-T2]
```

---

### `TopologyService.yaml`

```yaml
component: TopologyService
symbol: arodonata.core.services.topology.service.TopologyService
intent: Dual-stack IPv4/IPv6 gateway topology extraction, OS/clish route collection, static-vs-live reconciliation, persistent annotations/exclusions, and LPM/policy candidate matching facade.
adr: [ADR-005, ADR-009]
boundaries:
  forbidden_imports:
    - arodonata.adapters           # Persistence and CLI execution strictly via CachePort and GatewayCliPort
    - arodonata.client             # High-level client sits above topology core service
    - arodonata.cpcrud             # Declarative policy mutation sits outside topology domain
    - arodonata.reports            # Change reporting sits outside topology domain
    - arodonata.mcp                # MCP transport adapters sit outside topology domain
    - sqlalchemy                   # No direct ORM/SQL coupling in topology domain
    - sqlmodel                     # No direct SQLModel table coupling in topology domain
    - aiohttp                      # No direct HTTP client coupling in topology domain
concurrency:
  model: per-engine loop-scoped single-flight coalescing (_run_single_flight) for refresh_topology and collect_gateway_routes with bounded per-management/SSH semaphores and per-node asyncio.Lock serialization
  cancel_cleanup: CancelledError propagates cleanly without setting exceptions on unowned shared futures; single-flight slot pops on owner exit and partial failures (failed_domains) are never marked reusable
invariants:
  - id: INV-TOPO-001
    statement: AddressSpan, one-arm policy inference, and L3 flow matching strictly isolate IPv4 and IPv6 address families with zero cross-AF matches, zero same-interface flows, zero external-to-external flows, zero CIDR-vs-range ECMP self-matches, symmetric ECMP/external ties, and fail-closed bool/bounds checks on min_internal_prefix_len and min_internal_ipv6_prefix_len.
    check_kind: property
  - id: INV-TOPO-002
    statement: Interval union coverage (_is_range_covered_by_intervals), interval subtraction (_subtract_int_intervals), group-with-exclusion expansion, CIDR-vs-range equivalence, and _locate_intervals_on_gateway match an exact brute-force point-set oracle on 64-address IPv4 (/26) and IPv6 (/122) spaces.
    check_kind: property
  - id: INV-TOPO-003
    statement: 128-bit IPv6 intervals (including ::/0, ::1/128, fe80::*, values > 2^63 - 1 up to ffff:...:ffff/128) round-trip losslessly via SqlCacheAdapter with ip_first_int IS NULL for IPv6, IPv6/scope canonicalization on annotations and exclusions, and zero-migration legacy read/upsert resilience.
    check_kind: property
  - id: INV-TOPO-004
    statement: Gaia/Linux/gclish route parsers (parse_ip_route_show, parse_clish_show_route, parse_combined_cli_routes_with_status, parse_vsx_bundle_output) handle malformed, %scope, bare ::, default dev, and oversized stdout without unhandled exceptions, preserve IPv6 under independent per-AF max_routes quotas, and populate interface_ipv6 cleanly in routes_to_topology_entries.
    check_kind: property
  - id: INV-TOPO-005
    statement: GatewayCliResult, GatewayRouteCollectionStatus, and refresh_topology(collect_routes=True) failures scrub known SIDs, reject bool/out-of-range filter bounds fail-closed, and reject unfiltered delete_topology_annotations/delete_topology_network_exclusions without explicit filter or all=True.
    check_kind: property
public_contracts:
  - method: refresh_topology
    forbids: [mutating shared SQL tables during cache mode, leaking WriteSession overlays into shared topology, ignoring collect_routes failed_gateways]
    guarantees: [single-flight coalescing without caching failed_domains, redacted route failure propagation into RefreshOutcome.failed_domains]
    enforces: [INV-TOPO-003, INV-TOPO-004, INV-TOPO-005]
    fail_mode: raise
  - method: stream_refresh_topology
    forbids: [dropping failed_gateways errors in streamed SyncCompletedEvent, leaking SIDs in progress events]
    guarantees: [emits DomainSyncFailedEvent and updates SyncCompletedEvent.details failed_domains on route failures]
    enforces: [INV-TOPO-004, INV-TOPO-005]
    fail_mode: raise
  - method: collect_gateway_routes
    forbids: [overwriting cached live routes on empty or malformed CLI output, leaking SIDs in GatewayCliResult or GatewayRouteCollectionStatus]
    guarantees: [independent per-AF route parsing and clean interface_ipv6 metadata with redacted diagnostics]
    enforces: [INV-TOPO-004, INV-TOPO-005]
    fail_mode: raise
  - method: find_affected_gateways
    forbids: [cross-AF matches, src_interface == dst_interface flows, external-to-external flows, CIDR-vs-range self-matches, silent bool coercion on filter bounds]
    guarantees: [strict AF isolation, exact LPM/ECMP and symmetric multi-external resolution, fail-closed ValidationError on bool or out-of-range bounds]
    enforces: [INV-TOPO-001, INV-TOPO-002, INV-TOPO-005]
    fail_mode: raise
  - method: reconcile_gateway_topology
    forbids: [flagging static IPv6 entries stale_in_topology when only IPv4 live routes were collected]
    guarantees: [per-address-family static-vs-live reconciliation with canonical IPv6 annotation matching]
    enforces: [INV-TOPO-001, INV-TOPO-003]
    fail_mode: raise
  - method: export_topology_prefixes
    forbids: [returning stale non-canonical IPv6 annotations or excluded intervals when include_excluded=False]
    guarantees: [canonicalized IPv4/IPv6 IPAM export enriched with confidence factors and dispositions]
    enforces: [INV-TOPO-002, INV-TOPO-003]
    fail_mode: raise
  - method: upsert_topology_annotations
    forbids: [leaving duplicate non-canonical legacy ID rows on IPv6 canonicalization]
    guarantees: [canonicalized CIDR/range keys and clean deduplicated persistence]
    enforces: [INV-TOPO-003]
    fail_mode: raise
  - method: delete_topology_annotations
    forbids: [unfiltered deletion of all topology annotations without annotation_ids, filter, or all=True]
    guarantees: [fail-closed ValidationError on unfiltered delete calls]
    enforces: [INV-TOPO-005]
    fail_mode: raise
  - method: upsert_topology_network_exclusions
    forbids: [excluding 0.0.0.0/0 or ::/0, leaving duplicate non-canonical legacy ID rows]
    guarantees: [validated canonical IPv4/IPv6 exclusion intervals without altering DEFAULT_TOPOLOGY_EXCLUDED_CIDRS]
    enforces: [INV-TOPO-003]
    fail_mode: raise
  - method: delete_topology_network_exclusions
    forbids: [unfiltered deletion of all exclusions including defaults without exclusion_ids, scope, filter, or all=True]
    guarantees: [fail-closed ValidationError on unfiltered delete calls]
    enforces: [INV-TOPO-005]
    fail_mode: raise
assumptions: [EA-016, EA-P1, EA-026, EA-027]
```

---

### `WriteSession.yaml`

```yaml
component: WriteSession
symbol: arodonata.core.context.WriteSession
intent: Explicit transactional state machine, overlay coherence guard, and cancel-safe lifecycle owner for Check Point write sessions.
adr: [ADR-001, ADR-003, ADR-011]
boundaries:
  forbidden_imports:
    - arodonata.adapters
    - arodonata.cpcrud
    - arodonata.mcp
    - aiohttp
    - sqlalchemy
    - sqlmodel
concurrency:
  model: asyncio-task scoped WriteSession bound via contextvar (active_ws) disabling cached-SID read-failover IP hopping while an active write session is bound
  cancel_cleanup: run_write_session_lifecycle classifies CancelledError during publish as publish_indeterminate without discard while mandating domain invalidation; exit discard/logout runs via run_cancel_resilient_cleanup so nested cancellation completes logout and clear_sid()
lifecycle:
  states: [active, published, discarded, publish_indeterminate, closed]
  forbidden_transitions:
    - published -> discarded             # committed session cannot transition to discarded
    - discarded -> published             # discarded session cannot transition to published
    - publish_indeterminate -> discarded # ADR-001 forbids discard race after indeterminate publish
    - publish_indeterminate -> published # ambiguous publish cannot be retroactively confirmed without verification
    - closed -> published                # closed session cannot commit
    - closed -> discarded                # closed session cannot discard
invariants:
  - id: INV-WS-001
    statement: WriteSession enforces valid WriteSessionState transitions with idempotent repeat assignment of published/discarded, tracks uncommitted mutations strictly before dispatch, handles in-block publish/self-discard checkpoints while ignoring foreign discard payloads, and never clears SID before cleanup starts.
    check_kind: property
  - id: INV-WS-002
    statement: run_write_session_lifecycle prevents EA-003 session lock leaks by auto-discarding dirty publish_on_exit=False sessions (marked via ArodonataClient/AMgmtClient wrappers or explicit mark_dirty()) unless discard_on_exit=False, invalidates domain caches on indeterminate publish (including CancelledError and non-Exception interrupts) without discarding, suppresses failover IP-hopping while WriteSession is active, and guarantees bounded cancel-resilient logout + clear_sid() across nested CancelledError.
    check_kind: property
  - id: INV-WS-003
    statement: SessionOverlay preserves field integrity across partial set-* merges and eliminates stale synthetic overlay:<type>:<old_name> entries across renames identically to a reference state dictionary.
    check_kind: property
public_contracts:
  - method: mark_dirty
    forbids: [mutating a session already closed or in non-active terminal state]
    guarantees: [marks has_uncommitted_writes=True and clears any prior in-block checkpoint]
    enforces: [INV-WS-001]
    fail_mode: raise
  - method: mark_published
    forbids: [transitioning from discarded, publish_indeterminate, or closed]
    guarantees: [sets state to published idempotently, clears overlay and dirty flag]
    enforces: [INV-WS-001]
    fail_mode: raise
  - method: mark_discarded
    forbids: [transitioning from published, publish_indeterminate, or closed]
    guarantees: [sets state to discarded idempotently, clears overlay and dirty flag]
    enforces: [INV-WS-001]
    fail_mode: raise
  - method: mark_publish_indeterminate
    forbids: [transitioning from discarded or closed]
    guarantees: [sets state to publish_indeterminate, clears dirty flag, preserves no-discard invariant]
    enforces: [INV-WS-001, INV-WS-002]
    fail_mode: raise
  - method: record_checkpoint_publish
    forbids: [recording checkpoint outside active state]
    guarantees: [keeps state active while resetting has_uncommitted_writes, clearing overlay, and recording published checkpoint]
    enforces: [INV-WS-001]
    fail_mode: raise
  - method: record_checkpoint_discard
    forbids: [recording checkpoint outside active state or on foreign session uid]
    guarantees: [keeps state active while resetting has_uncommitted_writes, clearing overlay, and recording discarded checkpoint]
    enforces: [INV-WS-001]
    fail_mode: raise
  - method: suppress_exit_auto_actions
    forbids: [overwriting explicit failure cleanup decisions with a second exit discard]
    guarantees: [sets exit_auto_actions_suppressed=True so run_write_session_lifecycle skips redundant exit publish/discard]
    enforces: [INV-WS-002]
    fail_mode: best_effort
  - method: clear_sid
    forbids: [retaining raw SID material after session close]
    guarantees: [redacts in-memory SID, sets is_closed=True, and transitions active state to closed]
    enforces: [INV-WS-001, INV-WS-002]
    fail_mode: best_effort
  - method: matches_scope
    forbids: [none]
    guarantees: [returns True only when active, unclosed, and matching normalized management and domain scope]
    enforces: [INV-WS-001]
    fail_mode: best_effort
assumptions: [EA-001, EA-002, EA-003, EA-021, EA-032, EA-033]
```

---

## Part 7: External Assumption Registry (`openspec/external-assumptions.yaml`)

```yaml
# Registry of external Check Point server assumptions relied on by Arodonata specs and replay profiles.
# Checked in CI by `scripts/check_external_assumptions.py` (REQ-ITEST-042).

- id: EA-001
  statement: Check Point Management servers enforce per-source login throttling (~60s+ window) returning rate-limit errors retried with cooldown backoff.
  status: unverified
  evidence:
    none: true
    note: Heuristic 70s cooldown window inferred from live R81.20/R82 throttling; tests/integration/b3/test_throttling.py exercises throttle retry recovery rather than exact wall-clock window duration.
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-SESS-006]

- id: EA-002
  statement: Non-login /web_api/<command> calls must never auto-resend after request bytes leave the socket, while login inside LoginCoordinator allows bounded retry alongside cooldown backoff.
  status: policy
  evidence:
    adr: [ADR-001]
    note: "Internal transport idempotency invariant preserving non-idempotent Management API mutations after socket write (ADR-001, REQ-TRANS-007)."
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-TRANS-007]

- id: EA-003
  statement: Calling logout on a Check Point session with uncommitted changes preserves object locks and transitions the session to disconnected rather than discarding work.
  status: unverified
  evidence:
    none: true
    note: Observed Check Point session lifecycle semantics; live integration tests explicitly avoid leaving dangling object locks on shared labs.
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-SESS-003, SCN-ITEST-010-2]

- id: EA-004
  statement: take-over-session accepts an optional disconnect-active-session flag, and Check Point exposes no pre-flight indicator of an actively executing request; show-session may report empty application strings alongside web_api and arodonata.
  status: unverified
  evidence:
    none: true
    note: Schema confirms take-over-session defines disconnect-active-session as optional across v1.9..v2.2, while empty application strings and mid-request concurrency are runtime observations.
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [SCN-CPCRUD-011-4]

- id: EA-005
  statement: show-session, take-over-session, and discard each accept uid to inspect, adopt, and discard one specific session without affecting unrelated administrator sessions.
  status: schema-verified
  evidence:
    schema:
      command: take-over-session
      present_fields: [uid]
      versions: [v1.9, v2, v2.1, v2.2]
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-SESS-003]

- id: EA-006
  statement: verify-policy and install-policy require a non-read-only write session with zero uncommitted changes and return asynchronous task-id values polled via show-task.
  status: unverified
  evidence:
    none: true
    note: Bundled schema confirms asynchronous policy-package parameters on verify-policy and install-policy, whereas server-side changes == 0 enforcement is observed at runtime.
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-CPCRUD-011]

- id: EA-007
  statement: show-api-versions with sid=None responds either with success=True or generic_err_missing_required_header without consuming login rate-limit slots.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_007_show_api_versions_unauthenticated
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): unauthenticated show-api-versions (sid=None) returns HTTP 400 generic_err_missing_required_header without consuming login rate-limit slots; schema confirms no required payload fields across v1.9..v2.2."
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [SCN-ITEST-004-2]

- id: EA-008
  statement: show-session exposes uncommitted change count in changes so DomainSyncCoordinator can fail closed when a read session is dirty.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_008_show_session_exposes_changes_count
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): show-session returns integer changes=0 on clean read sessions; fail-closed rejection when changes > 0 is enforced offline without leaving dirty sessions on shared labs."
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-CACHE-005, REQ-RULE-001]

- id: EA-009
  statement: show-sessions accepts only filter, limit, offset, order, view-published-sessions, and details-level and rejects from or to parameters.
  status: schema-verified
  evidence:
    schema:
      command: show-sessions
      present_fields: [filter, limit, offset, order, view-published-sessions, details-level]
      absent_fields: [from, to]
      versions: [v1.9, v2, v2.1, v2.2]
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-ITEST-036, REQ-REPORT-001, REQ-TRANS-006]

- id: EA-010
  statement: show-changes date fallback requires Z-suffixed UTC ISO-8601 strings, and bare deleted or modified object UIDs may require snapshot or objects-dictionary backfill.
  status: unverified
  evidence:
    none: true
    note: Observed across R81.x/R82.x show-changes tasks; tests/integration/b1/test_change_report_reads.py exercises published SessionScope and RangeScope collection against live MDSM.
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-REPORT-002]

- id: EA-011
  statement: Task-based query commands such as show-changes, show-logs, and show-gateways-and-servers-task return a task-id that must be polled via show-task across offsets.
  status: schema-verified
  evidence:
    schema:
      command: show-task
      present_fields: [task-id, details-level]
      versions: [v1.9, v2, v2.1, v2.2]
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-TRANS-006]

- id: EA-012
  statement: Paginated Check Point object listings with equal sort keys can swap duplicate UIDs across adjacent page boundaries.
  status: unverified
  evidence:
    none: true
    note: Observed under live paginated queries when objects share sort keys; non-deterministic server ordering is simulated offline in unit tests.
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-TRANS-006]

- id: EA-013
  statement: Older or RBAC-restricted Management API versions may return generic_err_command_not_recognized for universal show-objects, requiring type-scoped fallback queries.
  status: unverified
  evidence:
    none: true
    note: Bundled schema v1.9..v2.2 includes show-objects; type-scoped fallback protects older/restricted environments (same underlying assumption as EA-S4).
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CPCRUD-004]

- id: EA-014
  statement: Built-in ICMP services such as echo-request do not resolve by numeric filter queries on show-objects and must be loaded from show-services-icmp and show-services-icmp6.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_014_icmp_services_vs_show_objects_numeric_filter
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): show-services-icmp returns 13 services including echo-request (icmp-type=8) and show-services-icmp6 returns 24 services, whereas show-objects(filter='8') and show-objects(type='service-icmp', filter='8') fail with HTTP 400 generic_server_error ('Management server failed to execute command')."
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CPCRUD-005]

- id: EA-015
  statement: Access rules initialize empty source/destination/service cells at sentinel Any (97aeb369-9aea-11d5-bd16-0090272ccb30) and NAT rules additionally normalize Original (85c0f50f-6d8a-4528-88ab-5fb11d8fe16c).
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_015_sentinel_any_and_original_uuids
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): show-object resolves 97aeb369-9aea-11d5-bd16-0090272ccb30 to Any (type CpmiAnyObject) and 85c0f50f-6d8a-4528-88ab-5fb11d8fe16c to Original (type Global)."
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CPCRUD-008, REQ-RULE-005]

- id: EA-016
  statement: Gateway interfaces with /32 host masks or unmasked points and VSX CpmiVsxSlotObj / CpmiVsSlotObj cross-domain bindings require querying show-generic-objects.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_016_show_generic_objects_gateways_and_vsx
    note: "Observed on R82+ MDSMs (10.192.11.200: CpmiGatewayCluster=1, CpmiClusterMember=2, by_name=2; 192.168.5.140: by_name=9): show-generic-objects requires full Java package class names (com.checkpoint.objects.classes.dummy.* / vsx_classes.dummy.*) or object name filtering."
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CACHE-010, REQ-TOPO-001]

- id: EA-017
  statement: show-networks filter performs substring text matching rather than CIDR prefix-length filtering, so callers must post-filter exact subnet and mask-length fields.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_017_show_networks_substring_filter
    note: "Observed on 192.168.5.140 (Domain4): show-networks with filter='10.' returned both 172.16.10.0/24 and 10.238.0.0/19 (masks [19, 24]), confirming substring matching without CIDR prefix-length filtering."
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CACHE-010]

- id: EA-018
  statement: Check Point dns-domain object names require a leading dot (for example .example.com) on creation and lookup.
  status: unverified
  evidence:
    none: true
    note: Leading-dot dns-domain creation and reuse pass in tests/integration/b2/test_cpcrud_live.py::test_cpcrud_dns_domain_reuse_custom_name_and_app_site_opt_in; negative dotless rejection is not tested on shared lab.
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [SCN-ITEST-034-2]

- id: EA-019
  statement: show-nat-rulebase and add-nat-rule are scoped by policy package (required package parameter) and accept no layer parameter.
  status: schema-verified
  evidence:
    schema:
      command: add-nat-rule
      required_fields: [package]
      absent_fields: [layer]
      versions: [v1.9, v2, v2.1, v2.2]
  quirks_doc: "3. Object Listings, Services & Sentinels"
  refs: [REQ-CPCRUD-008, REQ-RULE-005]

- id: EA-020
  statement: Sessions targeting the MDS Global domain route to the active server reported by show-global-domain rather than a regular CMA endpoint.
  status: live-verified
  evidence:
    live: tests/integration/b4/test_multi_domain.py::test_global_domain_resolves_active_mds_and_creates_dedicated_session
  quirks_doc: "4. MDSM Global Domain & Failover Semantics"
  refs: [SCN-SESS-001-3]

- id: EA-021
  statement: Local CMA rulebases reference Global entities (domain-type global domain in objects-dictionary) read-only while local CMA writes to Global objects fail with generic_err_object_read_only.
  status: unverified
  evidence:
    none: true
    note: Observed live on MDSM with Global policies assigned; negative Global write from CMA session is not executed against shared integration lab.
  quirks_doc: "4. MDSM Global Domain & Failover Semantics"
  refs: [REQ-ITEST-014]

- id: EA-022
  statement: Domains with an assigned Global Policy expose both local and Global access layers named Network, requiring UID or domain-type disambiguation.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_022_global_and_local_network_layer_collision
    note: "Observed on R82+ MDSMs (10.192.11.200:General, 192.168.5.140:Domain4): show-access-layers exposes two layers named Network with distinct UIDs and domain.domain-type values (domain and global domain)."
  quirks_doc: "4. MDSM Global Domain & Failover Semantics"
  refs: [REQ-RULE-001]

- id: EA-023
  statement: show-global-assignments may return status never_assigned or mixed-case/hyphenated status strings and assignment tasks can take up to 900s on large MDSMs.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_023_show_global_assignments
    note: "Observed on R82+ MDSMs (10.192.11.200 count=1, 192.168.5.140 count=3): show-global-assignments returned space-separated lowercase assignment-status 'not up to date', confirming defensive case/whitespace/hyphen normalization alongside never_assigned handling."
  quirks_doc: "4. MDSM Global Domain & Failover Semantics"
  refs: [REQ-CLIENT-006]

- id: EA-024
  statement: Unqualified domain=None lookups on multi-domain MDS servers stay local-cache-only to avoid triggering whole-MDS login storms.
  status: policy
  evidence:
    spec: [REQ-CLIENT-006, REQ-CACHE-014]
    note: Internal architectural cache-locality policy matching MDS login throttle constraints (EA-001).
  quirks_doc: "4. MDSM Global Domain & Failover Semantics"
  refs: [REQ-CLIENT-006, REQ-CACHE-014]

- id: EA-A1
  statement: Check Point Management API answers an unknown request field with generic_err_invalid_parameter_name and message Unrecognized parameter [<field>].
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_a1_unknown_field_error_code
    note: "Observed on live R82+ MDSMs (10.192.11.200, 192.168.5.140): show-sessions with unknown parameter 'from' returned HTTP 400 error_code='generic_err_invalid_parameter_name' and message='Unrecognized parameter [from]', matching FileReplayApiMock ApiContractChecker."
  refs: [REQ-ITEST-036]

- id: EA-A2
  statement: Server error codes for missing required fields, type mismatches, and invalid enum values map to generic_err_missing_required_parameters and generic_err_invalid_parameter.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_a2_invalid_enum_missing_required_and_type_mismatch
    note: "Observed on live R82+ MDSMs (10.192.11.200, 192.168.5.140): missing required field (show-task {}) returned HTTP 400 generic_err_missing_required_parameters ('Missing parameter: [task-id]'); invalid enum (show-sessions details-level) and type mismatch (show-sessions limit='not_an_integer') both returned HTTP 400 generic_err_invalid_parameter."
  refs: [REQ-ITEST-036]

- id: EA-A3
  statement: The bundled schema index accurately describes command parameter sets across Management API v1.9, v2, v2.1, and v2.2 (with CONTRACT_WAIVERS for documented exceptions).
  status: schema-verified
  evidence:
    schema:
      command: show-sessions
      present_fields: [filter, limit, offset, order, view-published-sessions, details-level]
      absent_fields: [from, to]
      versions: [v1.9, v2, v2.1, v2.2]
  refs: [REQ-ITEST-036, REQ-ITEST-037]

- id: EA-P1
  statement: Virtual System names on real VSX/VSNext gateways contain only ASCII letters, digits, underscore, period, and hyphen (matching ^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$).
  status: docs-verified
  evidence:
    docs:
      - https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_VSX_AdminGuide/index.htm
      - https://support.checkpoint.com/results/sk/sk40179
      - https://support.checkpoint.com/results/sk/sk131473
    note: Official Check Point VSX documentation (R82 VSX Admin Guide, sk40179, sk131473) forbids spaces in Virtual System names and all 57 VS/VSX names in tests/fixtures/enterprise_raw_dataset/ match ^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$; live probe test_ea_p1_live_vs_names_match_allowlist_regex skipped on 10.192.11.200 and 192.168.5.140 because those labs carry 0 VS/VSX gateways.
  refs: [REQ-GWEXEC-009]

- id: EA-P2
  statement: FileReplayApiMock session and lock-state bookkeeping matches the Check Point server closely enough for property-based CPCRUD state-machine invariants.
  status: live-verified
  evidence:
    live: tests/integration/b3/test_publish_revert.py::test_write_session_overlay_discard_on_exception
  refs: [REQ-CPCRUD-032]

- id: EA-S1
  statement: A standalone SMS rejects login payloads carrying a domain field.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_s1_standalone_sms_rejects_login_with_domain
    note: "Observed on live Standalone SMS (10.192.11.138): login carrying domain='Global' failed with HTTP 400 generic_server_error ('Unable to connect to server. Please make sure that all processes of the server are up and running.') and issued no sid, whereas domainless login succeeded."
  refs: [REQ-ITEST-040, REQ-SESS-025]

- id: EA-S2
  statement: A standalone SMS answers show-domains with either an empty objects list or a command-not-found error.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_s2_standalone_sms_show_domains
    note: "Observed on live Standalone SMS (10.192.11.138): show-domains returned HTTP 200 with objects=[] (SMS_SHOW_DOMAINS_NOT_FOUND quirk retained for releases returning generic_err_command_not_found)."
  quirks: [SMS_SHOW_DOMAINS_NOT_FOUND]
  refs: [REQ-ITEST-040, REQ-SESS-025]

- id: EA-S3
  statement: A standalone SMS does not serve MDS-only show-global-domain or show-mdss commands.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_s3_standalone_sms_rejects_mds_commands
    note: "Observed on live Standalone SMS (10.192.11.138): show-global-domain returned HTTP 404 generic_err_object_not_found ('Requested object [Global] not found') and show-mdss returned HTTP 404 generic_err_command_not_found ('This command can work only on environments of type: MDS. Cannot execute it in the current environment.')."
  refs: [REQ-ITEST-040]

- id: EA-S4
  statement: Some Check Point Management API versions or RBAC profiles lack universal show-objects and return generic_err_command_not_recognized.
  status: unverified
  evidence:
    none: true
    note: Checked ApiReferenceEngine.default() across all bundled versions (v1.9, v2, v2.1, v2.2) and show-objects is present in all four; kept unverified for older pre-v1.9 or RBAC-restricted deployments.
  quirks: [NO_UNIVERSAL_SHOW_OBJECTS]
  refs: [REQ-ITEST-041, REQ-CPCRUD-004]

- id: EA-S5
  statement: R82+ show-changes tasks may wrap changed entries inside new-object and old-object (observed under changes[i].operations.modified-objects on API v2.2, alongside direct objects in added-objects or direct buckets without operations).
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_s5_show_changes_r82_wrapper_shape
    note: "Observed on live R82+ API v2.2 MDSMs (192.168.5.140:Domain4 and 10.192.11.200:General): changes[0] carries ['operations', 'session'] where operations.modified-objects items wrap ['new-object', 'old-object'] while operations.added-objects can emit unwrapped object dicts directly; ChangeReportCollector parses both operations-nested and flat buckets plus wrapped and unwrapped items."
  quirks: [WRAPPED_SHOW_CHANGES]
  refs: [REQ-ITEST-041, REQ-REPORT-002]

- id: EA-D1
  statement: An MDS accepts a customer domain named SMC User, and logging in to it requires the domain field like any other customer domain.
  status: unverified
  evidence:
    none: true
    note: Offline pass without MDS domain creation test; if MDS rejects SMC User at creation, SCN-SESS-026-1 remains safe defensive behavior.
  refs: [REQ-SESS-026]

- id: EA-T1
  statement: When PeerAddressPolicy is active, Check Point Management API HTTPS servers and front-end proxies accept hostname TLS SNI (server_hostname) on pinned-IP connections and serve the certificate expected by TrustPolicy.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_t1_peer_address_policy_sni_live_tls
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): PeerAddressPolicy pinned-IP HTTPS connection sending hostname SNI cp-sni-probe.arodonata.local completed TLS verification under TrustPolicy and reached the Check Point Web API daemon (HTTP 400 generic_err_missing_required_header)."
  refs: [REQ-TRANS-016]

- id: EA-T2
  statement: Check Point show-task HTTP 404 / generic_err_object_not_found responses for a task-id returned by the same server and domain are permanent rather than transient replication delays.
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_t2_show_task_nonexistent_uuid_404
    note: "Observed on R82+ MDSMs (10.192.11.200, 192.168.5.140): show-task for a nonexistent UUID returns HTTP 404 generic_err_object_not_found and TaskWaiter fails fast on attempt 1 with TaskPollError."
  refs: [REQ-TRANS-019]

- id: EA-T3
  statement: Check Point Management Web API (/web_api/<command>) HTTP 2xx responses carry either a valid JSON body or an empty body, never legitimate non-JSON text or HTML.
  status: docs-verified
  evidence:
    docs:
      - https://sc1.checkpoint.com/documents/latest/APIs/index.html
    note: Official Check Point Management API v1.9..v2.2 reference specifies JSON payloads for /web_api/<command> responses; non-empty non-JSON 2xx bodies indicate an intervening proxy, firewall, or captive-portal page and fail closed with error_code='invalid_json_response' (ADR-006, REQ-TRANS-018).
  refs: [REQ-TRANS-018]

- id: EA-R1
  statement: Check Point show-*-rulebase pagination can return trailing-probe pages at offset==total carrying empty section headers with total==0, split section headers (including unnamed sections carrying server uid or contiguous from/to split spans) across consecutive pages, sparse objects-dictionary stubs on later pages, and non-dict error wrappers only when upstream proxies interfere.
  status: unverified
  evidence:
    none: true
    note: Trailing empty sections, split section headers (keyed by uid or contiguous from/to split signals), and fragmented objects-dictionary payloads are designed against Check Point R81.x/R82.x rulebase pagination behavior and verified offline by tests/property/test_rulebase_pager_oracle.py; live malformed 2xx non-dict payloads are not injected against shared labs.
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-RULE-001, REQ-RULE-019]

- id: EA-025
  statement: Check Point show-sessions returns published sessions sorted in descending publish-time order across paginated offsets by default (the order parameter only accepts name).
  status: live-verified
  evidence:
    live: tests/integration/b1/test_external_assumptions_probe.py::test_ea_025_show_sessions_descending_publish_time_across_pages
    note: "Observed on R82+ MDSMs (10.192.11.200:General total=19, 192.168.5.140:Domain4 total=21): show-sessions with details-level='full' returns published sessions in strictly descending publish-time.posix order across paginated offsets (details-level='standard' omits publish-time)."
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-REPORT-001, REQ-REPORT-014, REQ-REPORT-016, REQ-REPORT-017]

- id: EA-026
  statement: Check Point Management API and show-generic-object gateway interface or inline specific-network payloads may encode IPv6 prefix lengths via ipv6-mask-length, mask-length6, prefix-length6, or ipv6-prefix-length, include CIDR suffixes in ipv6-address, or expose snake_case member keys alongside dual-stack IPv4 and IPv6 attributes.
  status: unverified
  evidence:
    none: true
    note: Defensive normalization against observed Check Point Web API / CPMI show-generic-object variations (ipv6-mask-length is present in enterprise_raw_dataset; prefix-length6, ipv6-prefix-length, snake_case inline members, and CIDR-suffixed ipv6-address are verified against offline fixture/unit profiles pending live dual-stack lab probe).
  refs: [REQ-TOPO-039]

- id: EA-027
  statement: Gaia OS ip -6 route show and clish show ipv6 route outputs may encode IPv6 default routes as ::/0, bare ::, or default dev <if> (without colon tokens) and may attach %<zone> scope suffixes on link-local addresses.
  status: unverified
  evidence:
    none: true
    note: "Verified offline against Gaia CLI/gclish route parser fixtures and Hypothesis fuzzing; live Gaia IPv6 default-route capture on bare '::' or 'default dev <if>' is pending a dedicated IPv6-enabled live gateway probe."
  refs: [REQ-TOPO-039]

- id: EA-028
  statement: 'On Maestro, ElasticXL, and VSNext Scalable Platforms, gexec [-a] [-x <sec>] -c "echo <b64> | base64 -d | bash" prefixes per-blade stdout with [<chassis>_<sgm>] (e.g. [1_01], [2_01]) and may exit non-zero even after one or more SGMs emit partial lines; invoking global cluster wrappers (g_cppcap, g_fw, g_tcpdump, g_all, gexec, gclish) inside sgm_scope="all_sgms" triggers N-squared fan-out, whereas g_cppcap MUST run once on the SMO (sgm_scope="local"), lacks some newer cppcap flags (e.g. -l KERN -d out), duplicates -I lo packets 2–8x across DPDK/KERN, leaves 0-byte (< 24 byte) .pcap files on idle SGMs, and supports -s <sec> only on R82.10+ (use timeout -s INT <sec> cross-version).'
  status: unverified
  evidence:
    none: true
    note: "Manually observed on live ElasticXL/VSNext/VSX lab (10.192.11.74, 10.192.11.76, 10.192.11.78) on 2026-12-14; offline compiler/parser/property tests and b8 read-only smoke tests cover core gexec behavior pending an automated multi-SGM g_cppcap integration probe."
  refs: [REQ-GWEXEC-010]

- id: EA-029
  statement: "On VSX and VSNext gateways, sshd runs on the parent SMO chassis (VS 0) rather than individual Virtual Gateway IPs, vsenv <vsid> does not propagate across remote SGMs, every active SGM in an ElasticXL/Maestro security group hosts every configured Virtual System, and L2 Virtual Switches can carry any VSID (not only VSID 500, e.g. VSID 1 vsw207 on VSX) so Virtual Switches must always be filtered by 'Type: Virtual Switch' (vsx stat -l) / AssetRole.VIRTUAL_SWITCH."
  status: unverified
  evidence:
    none: true
    note: "Manually observed on live VSX/ElasticXL/VSNext lab (10.192.11.74 VSID 1 vsw207, 10.192.11.76, 10.192.11.78) on 2026-12-14; offline compiler, resolver, and property tests enforce Type: Virtual Switch and AssetRole.VIRTUAL_SWITCH filtering pending an automated VSX/VSNext integration probe."
  refs: [REQ-GWEXEC-004, REQ-GWEXEC-010]

- id: EA-030
  statement: 'Check Point Management API run-script and R82+ show-repository-script encode task outputs and script bodies in Base64 (responseMessage / script-body), permit read-only execution of pre-provisioned zero-argument repository scripts only when "args" is omitted (never args=""), and expose both outer tasks[].status and per-detail task-details[].statusCode, both of which must succeed for a valid execution.'
  status: live-verified
  evidence:
    live: tests/integration/b3/test_repository_scripts_live.py::test_repository_script_lifecycle_and_revert_to_baseline
    note: "Verified in live B3 repository-script lifecycle and B8 read-only repository-script tests (tests/integration/b8/test_gateway_exec_readonly.py::test_preprovisioned_repository_script_readonly)."
  refs: [REQ-GWEXEC-006, REQ-GWEXEC-012]

- id: EA-031
  statement: Standard Gaia OS (R81.x / R82+) runs non-interactive scripts via /bin/bash -s over stdin (so redirecting </dev/null on the bash consumer of a pipe truncates piped stdin to 0 bytes), and asyncssh sets SSHCompletedProcess.exit_status = None (populating exit_signal) when a remote process terminates via signal or abrupt channel drop.
  status: docs-verified
  evidence:
    docs:
      - https://asyncssh.readthedocs.io/en/latest/api.html#asyncssh.SSHCompletedProcess
      - https://www.gnu.org/software/bash/manual/html_node/Redirections.html
    note: "Official AsyncSSH SSHCompletedProcess documentation specifies exit_status=None on signal termination (exit_signal set), GNU Bash redirection semantics confirm stdin pipe override by </dev/null, and live Gaia /bin/bash -s execution is exercised in tests/integration/b8/test_gateway_exec_readonly.py::test_gateway_command_bundle_over_ssh."
  refs: [REQ-GWEXEC-010, REQ-GWEXEC-011]

- id: EA-032
  statement: In Check Point Management Web API, publish executes asynchronously so post-send transport errors, task timeouts/poll failures, task_unknown/invalid_json_response, or partially succeeded tasks leave remote commit state indeterminate; Arodonata prohibits discard races or mutation replay and mandates domain cache invalidation in those outcomes.
  status: policy
  evidence:
    adr: [ADR-001, ADR-011]
    note: "Safety invariant policy extending ADR-001 to publish and write-session exit paths."
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-CPCRUD-035, REQ-SESS-028]

- id: EA-033
  statement: Check Point Management write session SIDs are pinned to the server IP where login occurred; cross-MDS failover IP-hopping during an active WriteSession invalidates or mismatches session state.
  status: unverified
  evidence:
    none: true
    note: "Guarded offline by C8 failover pinning tests (ctx.active_ws is None and ctx.using_cached_sid); pending a dedicated live multi-MDS active write-session failover probe."
  quirks_doc: "1. Session Lifecycle & Login Throttling"
  refs: [REQ-SESS-028]
```