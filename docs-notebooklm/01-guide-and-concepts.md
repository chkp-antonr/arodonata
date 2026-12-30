# Arodonata v2 — Concepts, Architecture & User Guide

This document is the consolidated narrative guide to **Arodonata v2 (`2.12.3`)**: hexagonal architecture, the 22 `arodonata_*` SQLModel cache tables, incremental sync, isolated write sessions with `SessionOverlay`, the declarative `CPCRUD` engine, auditable change reports, mock/replay testing, Check Point API & operational quirks, and the consolidated Model Context Protocol (MCP) server.


---

## Overview & Quickstart

*(source: `docs/index.md`)*

# Arodonata v2

**Arodonata v2 (`2.8.0`)** is an async-first Python 3.13+ library, declarative Policy-as-Code (`CPCRUD`) engine, auditable change report generator, and Streamable-HTTP Model Context Protocol (MCP) server for Check Point Security Management and Multi-Domain Security Management (MDSM).

> **Looking for Arodonata v1 (`1.16.0`)?**
> Legacy v1 remains frozen in this repository on branch [`master_v1`](https://github.com/chkp-antonr/arodonata/tree/master_v1) and tag [`v1.16.0`](https://github.com/chkp-antonr/arodonata/releases/tag/v1.16.0). All new projects and downstream integrations should target **Arodonata v2**.

## Quickstart

```python
import asyncio
from arodonata import ArodonataClient


async def main() -> None:
    # Reads ARODONATA_* / MGMT_* environment variables and initializes SQLite/PostgreSQL cache
    async with ArodonataClient() as client:
        domains = await client.get_domains()
        print(f"Discovered {len(domains)} domains: {[d.name for d in domains]}")

        # Smart cache-first read across hosts in Domain4
        hosts = await client.get_hosts(domain="Domain4", cache_mode="smart")
        print(f"Domain4 has {len(hosts)} cached hosts")

        # Multi-term search with recursive parent group resolution
        search = await client.search_objects("10.1.10.50, *.internal.corp", max_depth=2)
        for obj in search.objects:
            print(f"Matched {obj.type} {obj.name} ({obj.uid}) in {obj.domain_name}")


asyncio.run(main())
```

## Core Capability Matrix

| Capability | Primary Entry Point | Description |
| --- | --- | --- |
| **Unified Async Facade** | `ArodonataClient` | Single composition root wiring transport, SQL cache, distributed locks, rulebase numbering, CPCRUD, and change reports |
| **Database-Backed Cache** | `DatabaseManager`, `SqlCacheAdapter` | 22 `arodonata_*`-prefixed SQLModel tables on PostgreSQL (`asyncpg`) or SQLite (`aiosqlite`) with SHA-256 auto-migration, cross-CMA object/service deduplication, and cross-process locks |
| **Smart & Incremental Sync** | `refresh_objects`, `stream_refresh_*` | Four cache modes (`cache`, `smart`, `smart-fast`, `force`) with `show-changes` incremental diffs and parallel per-MDS-member execution |
| **Search & Aggregation** | `search_objects`, `query_objects` | IP/CIDR/range/wildcard/exact search with recursive group membership traversal and SQL-free cross-domain aggregation (`list`, `count`, `describe`) |
| **Rulebase Introspection** | `get_package_rulebase`, `filter_rulebase` | Normalized 7-table rulebase cache with exact SmartConsole hierarchical numbering (`1`, `2.1`, `3`), reverse UID lookup (`locate_rules`), and local filtering |
| **Session Isolation & Overlay** | `client.write_session(...)` | Shared read-only `arodonata_sid_cache` sessions vs isolated `WriteSession` with `contextvars`-scoped `SessionOverlay` (read-your-own-writes before publish) |
| **Declarative CPCRUD** | `client.cpcrud` (`CPCRUDService`) | Offline JSON Schema validation, `HybridStateReader`, two-axis conflict policies (`on_name_conflict` × `on_ip_conflict`), staleness guard (`DomainStamp`), and rollback (`inverse`) |
| **Auditable Change Reports** | `build_change_report` | Collects object and rule diffs across sessions or date ranges (`SessionScope`, `RangeScope`) and renders self-contained HTML, Markdown, and JSON |
| **Consolidated MCP Server** | `arodonata-mcp`, `create_mcp_server` | Streamable-HTTP MCP server exposing 15 cache-aligned core tools + 5 tamper-proof HMAC-signed CPCRUD tools for AI agents and FastAPI host apps |
| **Observability & Security** | `@traced`, `redact_sid`, `TrustPolicy` | Provider-agnostic OpenTelemetry spans (`arlogi[otel]`), TOFU/pinned TLS fingerprint verification, and automatic `sid`/secret redaction everywhere |

## Documentation Map

- **Getting Started**: [Installation & Overview](getting-started/index.md), [Your First Script](getting-started/first-script.md), and [CPCRUD Quickstart](getting-started/cpcrud.md).
- **Downstream Integration Contract**: [Capabilities & Integration Guide (`CAPABILITIES.md`)](CAPABILITIES.md) — mandatory reading for host applications (e.g., FPCR v2).
- **Architecture Deep Dives**:
  - [Architecture Overview](architecture/index.md) & [Hexagonal Ports & Adapters](architecture/ports-and-adapters.md)
  - [Database Schema Reference (22 `arodonata_*` Tables)](architecture/database-schema.md)
  - [Caching, Incremental Sync & Search](architecture/caching-and-sync.md)
  - [Sessions, MDSM & `SessionOverlay`](architecture/sessions-and-mdm.md)
  - [CPCRUD Engine Internals](architecture/cpcrud.md)
- **User Guides & MCP**:
  - [Declarative CPCRUD Operations](user-guide/cpcrud.md)
  - [Auditable Change Reports](user-guide/change-report.md)
  - [Enterprise Replay Mock Server](guides/enterprise-replay-mock-server.md)
  - [Mock Testing Scenarios & Rule Creation Guide](guides/mock-testing-scenarios.md)
  - [Model Context Protocol (MCP) Server & Consolidated Tool Surface](mcp/index.md)
- **Configuration**: [Environment Variables & Settings](configuration/index.md), [Multi-Server Topology](configuration/multi-server.md), and [TLS Verification (`pinned` / `tofu` / `lab-memory`)](configuration/tls-verification.md).
- **Examples (`01`..`14`)**: [Runnable Examples Catalog](examples/index.md).
- **Development**: [Testing & Quality Gates (`./pytest.sh`)](development/testing.md) and [Changelog](CHANGELOG.md).


---

## Getting Started — Installation & Setup

*(source: `docs/getting-started/index.md`)*

# Getting Started

Arodonata v2 requires **Python 3.13+** and uses asynchronous I/O (`asyncio`, `aiohttp`, `SQLAlchemy 2.0+` async engine) across all operations.

## Installation

Install `arodonata` using `uv` (recommended) or `pip`:

```bash
# Core SDK (includes SQLite cache via aiosqlite, CPCRUD, rulebase, and change reports)
uv add arodonata

# Recommended: install with all optional extras (PostgreSQL asyncpg, MCP server, OpenTelemetry, crypto, SSH)
uv add "arodonata[all]"
```

### Optional Extras

You can install individual extras depending on your deployment environment:

| Extra | Command | Installed Packages | Purpose |
| --- | --- | --- | --- |
| `postgres` | `uv add "arodonata[postgres]"` | `asyncpg>=0.30.0` | PostgreSQL database cache & distributed locks |
| `mcp` | `uv add "arodonata[mcp]"` | `mcp>=1.2.0`, `starlette`, `uvicorn` | Standalone `arodonata-mcp` CLI and embeddable ASGI MCP server |
| `otel` | `uv add "arodonata[otel]"` | `arlogi[otel]>=0.1.0` | OpenTelemetry span export and structured trace correlation |
| `crypto` | `uv add "arodonata[crypto]"` | `cryptography>=44.0.0` | TLS / SSH fingerprint parsing and SID encryption helpers |
| `ssh` | `uv add "arodonata[ssh]"` | `asyncssh>=2.17.0` | Asynchronous SSH gateway CLI transport (`AsyncSshGatewayCliAdapter`) |
| `all` | `uv add "arodonata[all]"` | All of the above | Full production feature set |

## Minimal Environment Configuration

Arodonata never loads `.env` files implicitly on import; your application (or CLI) loads environment variables explicitly (for example via `python-dotenv` or container orchestration) or passes typed arguments to `ArodonataSettings`.

Create a `.env` file for a single management server or MDSM server:

```ini
# Management server topology
ARODONATA_MGMT_NAMES=mdsm-prod
ARODONATA_MGMT_SERVERS=192.0.2.10:443
ARODONATA_API_KEYS=your-checkpoint-api-key

# Persistent cache (SQLite file or PostgreSQL URL)
ARODONATA_DATABASE_URL=sqlite+aiosqlite:///./arodonata_cache.db
# Or PostgreSQL:
# ARODONATA_DATABASE_URL=postgresql+asyncpg://user:pass@localhost:5432/arodonata

# TLS certificate verification mode: pinned | tofu | lab-memory
ARODONATA_TLS_TRUST=tofu
```

## Next Steps

1. **[Your First Script](first-script.md)** — Initialize `ArodonataClient`, query cached domains/objects/gateways, and use `WriteSession` with `SessionOverlay`.
2. **[CPCRUD Quickstart](cpcrud.md)** — Validate, plan, apply, and roll back declarative YAML/JSON policy templates.
3. **[MCP Server Guide](../mcp/index.md)** — Run `arodonata-mcp` or mount the consolidated MCP tool surface inside FastAPI.


---

## Getting Started — Your First Script

*(source: `docs/getting-started/first-script.md`)*

# Your First Script

Every interaction in Arodonata v2 goes through [`ArodonataClient`](../architecture/ports-and-adapters.md). It manages the database schema, connection pools, session lifecycle, rate limiting, and domain cache synchronization.

## 1. Read-Only Queries & Smart Caching

When you enter `async with ArodonataClient() as client:`, Arodonata automatically:

1. Verifies and migrates the 22 `arodonata_*` tables in your SQLite or PostgreSQL database (`DatabaseManager.initialize()`).
2. Schedules non-blocking cleanup of any orphaned idle Arodonata read sessions (`changes == 0` and `locks == 0`).
3. Disposes owned connections cleanly on exit (preserving persistent `arodonata_sid_cache` rows across CLI runs when using a file-backed SQLite or PostgreSQL database).

```python
import asyncio
from dotenv import load_dotenv
from arodonata import ArodonataClient


async def main() -> None:
    load_dotenv(".env")

    async with ArodonataClient() as client:
        # 1. Discover domains on all configured management servers
        domains = await client.get_domains(include_global=True)
        for dom in domains:
            print(f"{dom.mgmt_name} / {dom.name} (active IP: {dom.active_ip}, global: {dom.is_global})")

        # 2. Fetch hosts, networks, and services using smart cache synchronization
        hosts = await client.get_hosts(domain="Domain4", cache_mode="smart")
        networks = await client.get_networks(domain="Domain4", cache_mode="smart")
        services = await client.get_services(domain="Domain4", types=["tcp", "udp"], cache_mode="smart")

        print(f"Loaded {len(hosts)} hosts, {len(networks)} networks, {len(services)} services")

        # 3. Inspect gateways, clusters, and VSX topology (with human-readable asset_id & parent_asset_id)
        gateways = await client.get_gateways(domain="Domain4", cache_mode="smart")
        for gw in gateways:
            print(
                f"Asset: {gw.asset_id} ({gw.type}) IP={gw.ipv4_address} "
                f"parent={gw.parent_asset_id} members={gw.member_asset_ids}"
            )


if __name__ == "__main__":
    asyncio.run(main())
```

## 2. Understanding `cache_mode`

All read and refresh methods accept a `CacheMode`:

- `"cache"`: Read strictly from the local SQL database (`0` network calls).
- `"smart"` (default): Probes `show-last-published-session` when the domain TTL (`cache_ttl`, default `300s`) expires; reloads from the API only if a newer publish occurred.
- `"smart-fast"`: Like `"smart"`, but fetches only incremental deltas via `show-changes` (preferring `from-session` over UTC `from-date`), falling back to a full type reload if changes exceed `max_incremental_changes` (`500`).
- `"force"`: Unconditionally reloads the requested scope from the Check Point API and atomically updates the SQL cache.

## 3. Isolated Writes & Read-Your-Own-Writes (`SessionOverlay`)

Never mutate objects on the shared read-only session. Instead, open an isolated `client.write_session(mgmt_name, domain)` or call high-level mutation helpers (`add_object`, `set_object`, `delete_object`):

```python
async with ArodonataClient() as client:
    mgmt = client.settings.mgmt_names[0]

    # Opens a dedicated Check Point session outside arodonata_sid_cache
    async with client.write_session(mgmt, "Domain4", publish_on_exit=False) as ws:
        await client.add_object(
            mgmt,
            "host",
            {"name": "h-temp-app", "ipv4-address": "198.51.100.42"},
            domain="Domain4",
        )

        # SessionOverlay automatically merges uncommitted creates/updates/deletes into cache reads!
        found = await client.find_object(mgmt, "Domain4", "h-temp-app")
        assert found is not None and found.ipv4_address == "198.51.100.42"

        # Explicitly discard so nothing is published to Domain4
        await client.api_call(mgmt, "discard", {}, domain="Domain4", sid=ws.sid, server_ip=ws.server_ip)
        ws.discarded = True
```


---

## Getting Started — CPCRUD Quickstart

*(source: `docs/getting-started/cpcrud.md`)*

# CPCRUD Quickstart

`client.cpcrud` (`CPCRUDService`) is Arodonata's declarative Policy-as-Code engine. It takes a YAML or JSON template describing desired objects, services, groups, sections, and rules, computes an idempotent execution plan against cached + live state, applies changes in an isolated session per domain, and can generate a compensating rollback template (`inverse`).

## 1. Define a Declarative Template

```yaml
version: 1
mgmt_name: "mdsm-prod"
domain: "Domain4"
on_name_conflict: "update"
on_ip_conflict: "reuse"

objects:
  - type: "host"
    name: "web-srv-01"
    ipv4-address: "198.51.100.10"
    comments: "Managed by Arodonata CPCRUD"
    color: "dark green"

services:
  - type: "service-tcp"
    name: "tcp-8443"
    port: "8443"

groups:
  - type: "group"
    name: "grp-web-servers"
    members:
      - "web-srv-01"

rules:
  - type: "access-rule"
    layer: "Standard Network"
    position: "bottom"
    name: "allow-web-8443"
    source: ["Any"]
    destination: ["grp-web-servers"]
    service: ["tcp-8443"]
    rule_action: "Accept"
    track: "Log"
```

## 2. Validate, Plan, Apply, and Roll Back

```python
import asyncio
from pathlib import Path
from arodonata import ArodonataClient


async def main() -> None:
    template_text = Path("examples/crud_example.yaml").read_text(encoding="utf-8")

    async with ArodonataClient() as client:
        # Step 1: Offline JSON Schema validation (zero network or DB calls)
        errors = client.cpcrud.validate(template_text)
        if errors:
            raise ValueError(f"Invalid template: {errors}")

        # Step 2: Plan (captures DomainStamp and resolves diffs via HybridStateReader)
        plan = await client.cpcrud.plan(template_text)
        for action in plan.actions:
            print(f"[{action.outcome}] {action.object_type} {action.name} -> {action.command}")

        # Step 3: Apply (verifies DomainStamp hasn't drifted, executes in isolated WriteSession, publishes)
        report = await client.cpcrud.apply(plan)
        print(f"Applied: success={report.success}, published={report.published}")

        # Step 4: Generate a compensating rollback template from (plan, report)
        rollback_template = client.cpcrud.inverse(plan, report)
        rollback_plan = await client.cpcrud.plan(rollback_template)
        rollback_report = await client.cpcrud.apply(rollback_plan)
        print(f"Rolled back: success={rollback_report.success}")


if __name__ == "__main__":
    asyncio.run(main())
```

## 3. Staged Sessions (Human-in-the-Loop Approval)

When integrating into approval workflows (or MCP agent workflows), pass `no_publish=True, keep_session=True` to `apply()`. This leaves the Check Point session open and returns `StagedSessionInfo` (`session_uid`) in `report.staged_sessions`.

Later, once approved or rejected, finalize the session by its `session_uid`:

```python
# Approve and publish (adopts via take-over-session, publishes, logs out, and invalidates domain cache)
await client.publish_staged_session("mdsm-prod", "Domain4", session_uid=staged.session_uid)

# Or reject and discard cleanly
await client.discard_staged_session("mdsm-prod", "Domain4", session_uid=staged.session_uid)
```


---

## Capabilities & Downstream Integration Guide

*(source: `docs/CAPABILITIES.md`)*

# Arodonata v2: Capabilities & Downstream Integration Guide

**Version:** 2.12.3 · **Status:** Canonical Architecture Specification · **Date:** December 2026

## 1. Executive Summary & Architectural Role

**Arodonata v2** is an async-first Python 3.13+ platform library, hexagonal SDK, Policy-as-Code (`CPCRUD`) engine, auditable change report generator, and Streamable-HTTP MCP server for Check Point Security Management and Multi-Domain Security Management (MDSM).

In the enterprise automation ecosystem (such as **FPCR v2**, web portals, CLIs, and AI agent platforms), **Arodonata acts as the single authoritative engine for all Check Point interactions**:

- Native `aiohttp` transport, post-handshake SHA-256 certificate verification (`pinned`, `tofu`, `lab-memory`), per-MDS-member rate limiting, and `70s` login throttle recovery (`LoginGate`).
- Database-backed caching across **22 `arodonata_*`-prefixed SQLModel tables** (PostgreSQL `asyncpg` and SQLite `aiosqlite`) with cross-CMA object/service deduplication (`ADR-013`), SHA-256 schema hash auto-migration, naive UTC timestamp uniformity (`tzinfo=None`), and distributed locks (`arodonata_distributed_locks`).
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
- **Strict Table Namespace Isolation (`arodonata_*`)**: All 22 Arodonata tables are prefixed with `arodonata_` (`ARODONATA_TABLE_NAMES`). `DatabaseManager.initialize()` inspects and migrates only `arodonata_*` tables, completely ignoring any host application tables registered in `SQLModel.metadata` (even if the host app has tables named `assets`, `domains`, or `distributed_locks`).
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
- **Static Supernet Filtering & Hybrid Routing-Defined Prediction**: Pass `min_internal_prefix_len=16` to `client.find_affected_gateways(...)` alongside `source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False, include_policy_inferred=False` to exclude broad internal IPv4 CIDRs and ranges while keeping external `0.0.0.0/0` intact; add `include_routing_defined_live_routes=True` to selectively include cached live routes strictly on non-external routing-defined interfaces without false static penalties or live-tier shadowing. Use `TopologyReconciliationReport.actionable_discrepancies` and `active_discrepancies_count` to filter non-actionable (`resolved_by_routing` / suppressed `info`) items without altering serialized schemas.
- **Consumer Testing Kit & Port Conformance (`arodonata.testing`)**: Use `make_replay_client(profile=...)` / `async with replay_client(profile=...) as client:` with `mock.register_command_override(...)` and `mock.seed_domain_object(...)` instead of hand-rolled `ArodonataClientLike` fakes, and validate custom `GatewayTransportPort` / `SshHostKeyVerifier` adapters via `assert_gateway_transport_port_conformance(...)` and `assert_ssh_host_key_verifier_conformance(...)`.

### 3.6 Unified Gateway Command Execution & Async SSH

`GatewayExecutionService` (`client.collect_gateway_commands`, `client.run_gateway_script`, `client.compile_gateway_command_bundle`) compiles multi-command `GatewayCommandBundle` specs into zero-argument self-detecting bash scripts (`vsenv.sh` + `gexec -x <timeout>` + Base64 inner payloads) and cascades transports cleanly (`ssh` via optional `arodonata[ssh]` `AsyncSshGatewayCliAdapter`, custom `GatewayTransportPort` via `client.set_gateway_transport()`, or Management API `cprid`), with independent SSH/CPRID concurrency semaphores, cross-domain VSX/SMO coalescing, SGM deduplication (`dedupe_sgms=True`), non-SIC/raw SSH target support, and offline `mgmt_cli` bootstrap generation (`build_mgmt_cli_bootstrap_script`, `build_mgmt_cli_cleanup_script`).


---

## Architecture — Overview

*(source: `docs/architecture/index.md`)*

# Architecture Overview

Arodonata v2 is built on a strict **Hexagonal (Ports & Adapters)** architecture designed for high-concurrency asynchronous execution, multi-worker database safety, and zero-leak security hygiene.

## System Context & Component Diagram

```mermaid
flowchart TB
    subgraph Consumers["Downstream Consumers & AI Agents"]
        SDK["Python Applications & FPCR v2"]
        CLI["arodonata-mcp CLI / FastAPI Host"]
        LLM["LLM / MCP Clients"]
    end

    subgraph Facade["Composition Root & Facades"]
        Client["ArodonataClient"]
        MCP["arodonata.mcp Server & Tools"]
    end

    subgraph Core["Hexagonal Core (core, rulebase, cpcrud, reports, api_reference)"]
        Services["Domain, Object, Service, Asset & Search Services"]
        Coord["DomainSyncCoordinator"]
        Topology["TopologyService & ScriptRepositoryService"]
        Rulebase["CachedRulebaseSource & RulebaseRefreshService"]
        CPCRUD["CPCRUDService (Expressions, Validator, Planner, Differ, Executor, Inverse)"]
        Reports["ChangeReport Collector & Renderer"]
        ApiRef["ApiReferenceEngine (Bundled Offline Index)"]
        Ports["Protocols: ApiPort | CachePort | LockPort | AuthProvider | GatewayCliPort | GatewayTransportPort | SshHostKeyVerifier | RulebaseRefreshPort"]
    end

    subgraph Adapters["Infrastructure Adapters (adapters & testing)"]
        CP["AMgmtClient (ApiTransport, TrustPolicy, RateLimiter, LoginCoordinator, SessionCleaner, TaskWaiter)"]
        DB["SqlCacheAdapter & SqlLockAdapter (DatabaseManager)"]
        GWCLI["GatewayCliPort SSH Adapter / FileReplayApiMock & FileReplayCliMock"]
        SSE["SSE Boundary Adapter (SSEEvent)"]
    end

    subgraph External["External Systems"]
        MDSM["Check Point SMS / MDSM Clusters (HTTPS Web API)"]
        Gateways["Check Point Gateways / VSX (SSH / cprid run-script)"]
        SQL[("PostgreSQL (asyncpg) / SQLite (aiosqlite)\n22 arodonata_* Tables")]
    end

    SDK --> Client
    LLM --> MCP
    CLI --> MCP
    MCP --> Client
    Client --> Services
    Client --> Coord
    Client --> Topology
    Client --> Rulebase
    Client --> CPCRUD
    Client --> Reports
    Client --> ApiRef
    Services --> Ports
    Coord --> Ports
    Topology --> Ports
    Rulebase --> Ports
    CPCRUD --> Ports
    Reports --> Ports
    Ports -.-> CP
    Ports -.-> DB
    Ports -.-> GWCLI
    Client -.-> SSE
    CP --> MDSM
    CP --> Gateways
    GWCLI --> Gateways
    DB --> SQL
```

## Key Architectural Invariants

1. **Pure Core Domain (`arodonata.core`, `arodonata.rulebase`, `arodonata.cpcrud`, `arodonata.reports`, `arodonata.api_reference`)**:
   - Business logic depends exclusively on typed Python `Protocol` interfaces (`ApiPort`, `CachePort` and its eight ISP sub-protocols, `LockPort`, `AuthProvider`, `GatewayCliPort`, `GatewayTransportPort`, `SshHostKeyVerifier`, `RulebaseRefreshPort`).
   - Core modules never import `aiohttp`, `asyncpg`, `aiosqlite`, or HTTP transport primitives directly.
2. **Database-First Synchronization & Multi-Worker Coordination**:
   - All cached state lives in **22 `arodonata_*` SQLModel tables** ([Database Schema Reference](database-schema.md)).
   - Schema initialization is serialized across worker processes (`pg_advisory_xact_lock` on PostgreSQL, `BEGIN IMMEDIATE` on SQLite) and tracked by SHA-256 metadata digest in `arodonata_schema_version`.
   - `arodonata_distributed_locks` coordinates cross-process critical sections with automatic background heartbeat renewal across domain syncs, domain list discovery, `LoginGate` serialization, and distributed `RateLimiter` slots.
3. **Strict Read vs Write Session Separation**:
   - Read operations share a persistent, credential-bound read-only session in `arodonata_sid_cache` (system domain keyed as `"System Data"`). Mutating commands (`add-*`, `set-*`, `delete-*`, `publish`, `discard`, `run-script`) are rejected on the shared session.
   - Write operations open an isolated `WriteSession` (`create_dedicated_session`) with an in-memory `SessionOverlay` bound via `contextvars` so callers immediately read their own uncommitted object/service writes before `publish`. CPCRUD also supports staged sessions (`no_publish=True, keep_session=True`, finalized via `publish_staged_session` / `discard_staged_session`), while `ScriptRepositoryService.run_repository_script()` executes scripts inside dedicated non-read-only sessions without `publish`/`discard` (whereas `ensure_script()`/`delete_script()` mutate via `WriteSession(publish_on_exit=True)`).
4. **Defense-in-Depth Security Hygiene**:
   - Session tokens (`sid`), API keys, and passwords are redacted (`"***REDACTED***"`) in all `repr()`, logs, OpenTelemetry span attributes, exception messages, and MCP tool outputs (`redact_sid(..., known_sids=...)`).
   - TLS certificates are verified post-handshake and pre-request against SHA-256 DER fingerprints (`pinned`, `tofu`, or `lab-memory`).
5. **Provider-Agnostic Observability**:
   - Functions decorated with `@traced` (`arodonata.core.telemetry.traced`, wrapping `arlogi.otel.traced`) emit OpenTelemetry spans via `opentelemetry-api` without ever owning or overriding the host application's global `TracerProvider`.

## Subsystems & Package Map

| Package | Responsibility |
| --- | --- |
| `arodonata.client` & `arodonata.core` | Composition root (`ArodonataClient`), typed settings/contexts, error hierarchy, core port protocols, domain/object/service/asset/search/topology/script services, and background warm-up |
| `arodonata.rulebase` | Normalized policy package, inline layer, section, SmartConsole numbering, local filtering (`RulebaseRefreshService`, `CachedRulebaseSource`), and CPCRUD export |
| `arodonata.cpcrud` | Declarative Policy-as-Code engine: shorthand expression parser, draft-07 schema validator, `HybridStateReader`, differ, cleanup-aware planner, executor (retries + staged sessions), and inverse rollback builder |
| `arodonata.reports` | Auditable `ChangeReport` collector (session/range scopes + offline `build_change_report_from_plan`), live rule placement numbering, and self-contained HTML/Markdown/JSON/PDF renderer |
| `arodonata.api_reference` | Offline bundled `cp_api_index.json.gz` engine (`ApiReferenceEngine`) supporting version-filtered command search, payload schema description, and offline validation |
| `arodonata.mcp` | Streamable-HTTP MCP server (`arodonata-mcp` CLI + `ArodonataASGIApp`), static bearer / JWT / host auth, DNS-rebinding & Origin guards, HMAC-signed CPCRUD plans, and read/topology/API tools |
| `arodonata.testing` | Enterprise replay dataset generator, stateful in-process emulator (`FileReplayApiMock`, `FileReplayCliMock`), and standalone HTTPS mock server (`CheckPointReplayHttpServer`) |


---

## Architecture — Hexagonal Ports & Adapters

*(source: `docs/architecture/ports-and-adapters.md`)*

# Hexagonal Ports & Adapters

Arodonata v2 isolates all Check Point Management API, gateway CLI execution, and SQL database details behind eight core `Protocol` interfaces defined in `src/arodonata/core/ports/__init__.py`.

## Core Protocols (`arodonata.core.ports`)

### 1. `ApiPort`

Defines the asynchronous contract for communicating with Check Point Management and MDSM servers:

- `api_call(mgmt_name, command, payload=None, *, domain=None, sid=None, server_ip=None, wait_for_task=True, timeout=None, task_timeout=None) -> ApiCallResult`
- `api_query(mgmt_name, command, *, domain=None, details_level="standard", payload=None, sid=None, server_ip=None, limit=300, stop_when=None) -> ApiQueryResult`
- `create_dedicated_session(mgmt_name, domain=None, *, auth=None, session_name=None, session_description=None) -> tuple[str, str]`
- `logout_sid(mgmt_name, sid, *, server_ip=None) -> Awaitable[bool]`
- `close(*, logout=None) -> None` (when `logout=None`, auto-logs out active sessions only if the client owns an auto-created ephemeral `:memory:` SQLite engine)

**Default Adapter**: `AMgmtClient` (`src/arodonata/adapters/checkpoint/client.py`), backed by:

- `ApiTransport` (`transport.py`): Native `aiohttp` client with `allow_redirects=False`, `trust_env=False`, post-handshake and pre-request SHA-256 certificate verification (`TrustPolicy` / `TrustStore` in `tls.py`), and phase-tagged `TransportError` (`phase="connect" | "post-send"`) / `ApiTimeoutError` (`phase="connect" | "read"`) carrying `request_sent: bool` so mutating calls are never re-sent after bytes leave the socket.
- `VerifiedConnectionPool`: Reuses verified keep-alive connections (`<= 10s` idle, `< 95` requests) for idempotent `show-*` commands under shared scope AND for non-boundary commands within scoped dedicated sessions (`s:<sha256_prefix>`), while `NON_POOLABLE_SESSION_COMMANDS` (`login`, `logout`, `keepalive`, `publish`, `discard`, `continue-session`, `switch-session`, `take-over-session`, `disconnect`) bypass pooling.
- `LoginCoordinator` & `SessionCleaner` (`sessions.py`): Credential-bound read-only session cache lookup, isolated `WriteSession` management, coalesced keepalive sweeps, and startup cleanup of orphaned Arodonata sessions.
- `RateLimiter` & `LoginGate` (`rate_limiter.py`): Enforces `concurrent_limit` per MDS member IP and a `70.0s` cooldown window on login throttling (`err_too_many_requests`).
- `paginate_objects` (`pager.py`) & `TaskWaiter` (`task_waiter.py`): Continuity-verified pagination (`limit=300`, clamped to `500`, `±10` boundary overlap recovery and single restart on `total` shift) plus exponential-backoff `show-task` polling (`2s..10s` up to `task_timeout`).

### 2. `CachePort`

Defines the contract for reading and persisting cached Check Point topology, sessions, objects, services, assets, gateway topology intervals, annotations, rulebases, and sync states:

- **Domain topology**: `get_domains()`, `get_domain()`, `upsert_domains()`
- **Shared sessions**: `get_sid()`, `upsert_sid()`, `evict_sid()`, `list_sids()`
- **Sync state**: `get_sync_state()`, `list_sync_states()`, `upsert_sync_state()`
- **Objects & Services**: `get_objects()`, `get_object_by_uid()`, `replace_domain_objects()`, `upsert_objects()`, `delete_objects_by_uids()`, `get_services()`, `get_service_by_uid()`, `replace_domain_services()`, `upsert_services()`, `delete_services_by_uids()`
- **Assets**: `get_assets()`, `replace_domain_assets()`, `upsert_assets()`
- **Gateway topology & annotations**: `get_gateway_topology()`, `replace_domain_topology()`, `upsert_gateway_topology()`, `get_topology_annotations()`, `upsert_topology_annotations()`, `delete_topology_annotations()`
- **Rulebase snapshots & slices**: `replace_domain_rulebase()`, `replace_domain_package_catalog()`, `upsert_domain_rulebase_layers()`, `get_domain_rulebase()`, `get_domain_rulebase_packages()`

*(Note: Cross-domain filtering and aggregation methods `describe_objects()` and `query_objects()` live in `SearchService` and `ArodonataClient`, built on top of `CachePort`.)*

**Default Adapter**: `SqlCacheAdapter` (`src/arodonata/adapters/storage/cache_adapter.py`), which executes atomic transactions, deduplicates primary keys before batched writes (`_BATCH_ROWS = 500`), and runs dialect-specific `ON CONFLICT DO UPDATE` upserts on PostgreSQL and SQLite.

### 3. `LockPort`

Coordinates distributed cross-process critical sections (per-domain cache refreshes, `LoginGate` serialization, and cross-worker `RateLimiter` slots):

- `acquire(lock_key, *, ttl_seconds=60.0, owner_id=None, wait_timeout=None, poll_interval=0.05) -> bool`
- `renew(lock_key, *, ttl_seconds=60.0, owner_id=None) -> bool`
- `release(lock_key, *, owner_id=None) -> bool`
- `lock(lock_key, *, ttl_seconds=60.0, owner_id=None, wait_timeout=None, poll_interval=0.05) -> AbstractAsyncContextManager[str]` (yields `owner_id`; raises `LockAcquisitionError` on contention/timeout)

**Default Adapter**: `SqlLockAdapter` (aliased as `DatabaseLockManager`, `src/arodonata/adapters/storage/lock_adapter.py`) backed by `arodonata_distributed_locks`, evaluating expiration against the database server's UTC clock.

### 4. `AuthProvider`

Optional pluggable protocol for resolving runtime credentials dynamically per `(mgmt_name, domain)` and receiving failure notifications when `auth_mode="dynamic"` is used without an explicit `auth_context`:

- `get_credentials(mgmt_name, domain=None, *, user=None) -> AuthContext`
- `on_auth_failed(mgmt_name, auth, exc) -> None`

### 5. `GatewayCliPort` (& `GatewayCliCallable`)

Optional protocol for executing shell/clish diagnostics on Check Point gateways and VSX Virtual Systems (e.g., via SSH):

- `execute_command(target: GatewayCliTarget, command: str, *, timeout: float = 30.0) -> GatewayCliResult | str`
- `GatewayCliCallable = Callable[[GatewayCliTarget, str], Awaitable[GatewayCliResult | str]]`

Injected via `ArodonataClient(..., gateway_cli=...)` or `client.set_gateway_cli(...)` for `TopologyService.collect_gateway_routes()`. When unavailable or failing, route collection falls back to Check Point `cprid` via `AMgmtClient` (`run-script` one-time or repository scripts managed by `ScriptRepositoryService`).

## Boundary, Storage & Testing Adapters

- **`DatabaseManager`** (`src/arodonata/adapters/storage/database.py`): Manages async SQLAlchemy engines (`asyncpg` / `aiosqlite`), cross-worker schema locks, and SHA-256 schema hash auto-migration restricted to `ARODONATA_TABLE_NAMES`.
- **`SSEAdapter`** (`src/arodonata/adapters/sse/__init__.py`): Converts core `DomainEvent` streams (`SyncProgressEvent`, `CPCRUDEvent`) into SID-redacted `SSEEvent` frames via `to_sse_event()` and `stream_as_sse()`.
- **Replay & Test Doubles (`arodonata.testing`)**: `FileReplayApiMock`, `FileReplayCliMock`, and `CheckPointReplayHttpServer` implement `ApiPort` and `GatewayCliPort` against realistic MDSM/VSX fixture datasets with stateful session overlays and call auditing.

## Dependency Injection in Tests & Custom Hosts

Because `ArodonataClient` accepts custom `api: ApiPort`, `cache: CachePort`, `lock_port: LockPort`, `auth_provider: AuthProvider`, and `gateway_cli: GatewayCliPort | GatewayCliCallable` instances in its constructor, unit tests and downstream applications can inject in-memory fakes or custom adapters without monkeypatching internal classes:

```python
client = ArodonataClient(
    settings,
    api=custom_api_port,
    cache=custom_cache_port,
    lock_port=custom_lock_port,
    auth_provider=custom_auth_provider,
    gateway_cli=custom_gateway_cli,
)
```


---

## Architecture — Database Schema (22 Tables)

*(source: `docs/architecture/database-schema.md`)*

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


---

## Architecture — Caching, Incremental Sync & Search

*(source: `docs/architecture/caching-and-sync.md`)*

# Caching, Incremental Synchronization & Search

Arodonata v2 coordinates multi-domain synchronization through `DomainSyncCoordinator` (`src/arodonata/core/services/sync/coordinator.py`; re-exported for backward compatibility by `src/arodonata/core/services/sync_coordinator.py`) and exposes four cache freshness modes (`CacheMode`).

## 1. The Four `CacheMode` Policies

| Mode | Staleness Probe (`show-last-published-session`) | Data Fetch Strategy | Typical Use Case |
| --- | --- | --- | --- |
| `"cache"` | Never | Local SQLite/PostgreSQL query only (`0` API calls) | High-speed rulebase filtering, offline analysis, MCP `query_objects` |
| `"smart"` (default) | Only when `synced_at` is older than `cache_ttl` (or after `invalidate_domain`) | Full atomic type-slice reload if `(last_published_at, last_session_uid)` changed | Default SDK reads (`get_hosts`, `get_services`, `get_gateways`) |
| `"smart-fast"` | Same as `"smart"` | Queries `show-changes` (`from-session` or UTC `from-date`), deletes removed UIDs, re-fetches added/modified UIDs via `show-object`, and applies dialect `ON CONFLICT` upserts; falls back to full reload if changes `> max_incremental_changes` (`500`) | Rapid refresh after small publishes across large domains |
| `"force"` | Always probes current publish head | Unconditional atomic reload of all requested types | Initial cache build or forced recovery |

## 2. Synchronization Pipeline & Safeguards

```mermaid
sequenceDiagram
    participant Caller as Caller / ArodonataClient
    participant Coord as DomainSyncCoordinator
    participant Lock as SqlLockAdapter (arodonata_distributed_locks)
    participant API as AMgmtClient (Check Point API)
    participant Cache as SqlCacheAdapter (PostgreSQL / SQLite)

    Caller->>Coord: ensure(scope="objects", mode="smart-fast")
    Coord->>Cache: list_sync_states(mgmt, domain, scope)
    alt Within cache_ttl and not invalidated
        Coord-->>Caller: Return cached data immediately (0 API calls)
    else In-process single-flight already active
        Coord-->>Caller: Coalesce and await shared result
    else Expired TTL or invalidated
        Coord->>Lock: acquire("sync:mgmt:domain:objects") + start heartbeat task
        Coord->>API: show-session (verify changes == 0, locks == 0, published == 0)
        Coord->>API: show-last-published-session
        alt (last_published_at, last_session_uid) unchanged
            Coord->>Cache: Update synced_at timestamp
        else Published head advanced
            alt mode == "smart-fast" and baseline exists
                Coord->>API: show-changes(from-session=last_session_uid) + show-object per changed UID
                Coord->>Cache: Atomic transaction: delete_objects_by_uids + upsert_objects + upsert_sync_state
            else mode == "smart" or "force" or >500 changes
                Coord->>API: Continuity-verified paginated show-hosts / show-networks / ...
                Coord->>Cache: Atomic transaction: replace_domain_objects + upsert_sync_state
            end
        end
        Coord->>Lock: Cancel heartbeat + release lock
        Coord-->>Caller: RefreshOutcome
    end
```

### Critical Invariants

- **Dirty Shared Session Refusal (`DirtySessionError`)**: Before syncing any domain into the shared cache, `DomainSyncCoordinator` verifies via `show-session` that `locks == 0`, `changes == 0`, and `number-of-published-changes == 0` (failing closed if `show-session` fails). Uncommitted changes are never written into shared SQL tables.
- **Process-Wide Concurrency & Single-Flight Coalescing (`_ProcessSyncRegistry`)**: Coordinators sharing a database engine share event-loop-bound per-MDS-member semaphores and an `_InFlightDomainSync` registry so concurrent coroutines syncing the same domain coalesce without duplicate API probes or lock contention. Default `domain_sync_concurrency` is `min(2, max(1, concurrent_limit - 1))` unless overridden via `ARODONATA_DOMAIN_SYNC_CONCURRENCY`, and re-entrant nested `ensure` calls reuse `_HELD_MDS_PERMITS` without deadlocking.
- **Lock Contention vs Genuine Failure**: If another worker holds the per-domain lock (`LockAcquisitionError`), the coordinator skips redundant work without marking `arodonata_domain_sync_state.status = "failed"`. Genuine API or credential errors record a sanitized (`redact_sid`) error in `last_error` while preserving previously cached rows.

## 3. Search, Structured Queries & Recursive Group Membership (`SearchService`)

`await client.search_objects(query, ..., exact_match=False, max_depth=2)` classifies each comma-separated term via `classify_search_term()` into `"ipv4"`, `"ipv6"`, `"cidr"`, `"range"`, `"wildcard"`, `"uid"`, or `"name"` (canonicalizing IPv6 terms per RFC 5952 and enforcing strict address-family isolation between IPv4 and IPv6) and searches across `arodonata_objects` (plus `arodonata_assets` including interface IPv4/IPv6 addresses when asset types are specified, and any active `WriteSession` overlay):

1. **IPv4 / IPv6 Address (`10.1.10.50`, `2001:db8::10`)**: Matches hosts (including dual-stack hosts) with that IP address, networks whose CIDR subnet contains the IP in the same address family, and address ranges whose `[first..last]` bounds include the IP.
2. **CIDR Subnet (`10.1.10.0/24`, `2001:db8::/64`)**: Matches networks with that subnet/mask and hosts/subnets contained within it (with containment excluded when `exact_match=True`).
3. **IPv4 / IPv6 Range (`10.1.10.1-10.1.10.20`, `2001:db8::1-2001:db8::20`)**: Matches overlapping `address-range` objects and contained hosts in the same address family.
4. **Wildcard Pattern (`*.corp.example`, `web-*`, `2001:db8:*`)**: Evaluates case-insensitive anchored `fnmatchcase` across `name`, `uid`, `object_id`, `id`, `fqdn`, `ipv4_address`, `ipv6_address`, `subnet4`, `subnet6`, and `comments`.
5. **UUID Identifier (`<uid>`)**: Matches `CPObject.uid` or composite `id` directly.
6. **Exact or Substring Name (`exact_match=True` vs `False`)**:
   - When `exact_match=False` (default), matches case-insensitive substrings in `name`, `fqdn`, `object_id`, `id`, and `comments`.
   - When `exact_match=True`, matches only exact case-insensitive `name`, `fqdn`, `object_id`, `id`, or `uid` (e.g., searching `".example.com"` with `exact_match=True` matches `.example.com` without matching `sub.example.com`).
7. **Recursive Group Resolution (`max_depth`)**: Traverses `group.members` upward up to `max_depth` levels, returning `SearchResult(query=..., matches=[...], memberships=...)` where each `GroupMembershipNode` carries `id`, `object_id`, `uid`, `name`, `mgmt_name`, `domain_name`, `depth`, `parent_uids`, and `parent_object_ids`.

`SearchService` also provides:

- `describe_objects()` for progressive-disclosure schema and summary counts across cached objects, services, and assets (scoped via `mgmt_name`, `domain_name`, `domains`, and `include_global`).
- `query_objects()` for cross-domain SQL-backed filtering (`scope_origin="local"|"global"|"all"`, `ip_subnet` supporting both IPv4 and IPv6 CIDRs, `port`, `protocol`, `tags`, and `raw_filters` for raw attribute predicates such as `subnet4`/`subnet6`), `group_by` aggregation with CPMI type aliases, and `aggregate="count" | "list" | "describe"`.
- `get_cache_status()` inspecting `arodonata_domain_sync_state` per `(mgmt_name, domain_name, scope, item_type)`.
- `get_group_members()` / `resolve_group_with_members()` resolving recursive group, service-group, cluster, and cross-domain VSX members while raising `AmbiguousObjectError` if an unqualified name matches multiple cached domains.

## 4. Cross-Domain Asset Topology & Composite Identifiers

During `refresh_assets` / `stream_refresh_assets`, `AssetRefreshService` runs `ClusterRelationshipManager` and `VSXRelationshipManager` across cached domain assets:

- **Intra-Domain Cluster Members**: Links each cluster (`CpmiGatewayCluster`, `vsx-cluster-netobj`) and its members (`CpmiClusterMember`, `vsx-cluster-member`) with both UID references (`parent_uid`, `member_uids`) and composite identifiers (`parent_id`, `parent_asset_id`, `member_asset_ids`).
- **Cross-Domain VSX Virtual Systems**: Reconciles VSX relationships across all domains on the same `mgmt_name` (including `CpmiVsxSlotObj` / `CpmiVsSlotObj` interface and route inheritance), populating `parent_id` (`"mds:VSX:<vsx-uid>"`), `parent_asset_id` (`"mds:VSX:<vsx-name>"`), `virtual_system_uids`, and `virtual_system_asset_ids` (`["mds:Domain4:<vs-name>"]`).

## 5. Explicit Background Cache Warm-Up

`client.start_object_cache_warmup(...)` starts non-blocking background cache warming coalesced across callers via `_WarmupFlightKey` (`(mgmt_name, domains, types, include_global, include_services, mode == "force")`). `get_domains()` never triggers implicit warm-up, while `client.get_warmup_status()` reports SID-redacted per-server progress (`WarmupStatusEntry`). On `client.close()`, active warm-up tasks are cancelled cleanly.

## 6. Gateway Topology & Live Route Sync (`TopologyService`)

`TopologyService` combines Check Point static interface/VPN/VS-route extraction with live CLI routing diagnostics:

- **Targeted On-Demand Extraction**: Expands interface specific-network groups on demand via targeted `show-object` / `show-group` lookups rather than downloading every host/network object in a domain.
- **Live Route Collection**: Executes route collection scripts bounded by `route_collect_concurrency` (default `min(4, max(1, concurrent_limit // 2))`) and serialized per VSX physical chassis node, trying `GatewayCliPort` (SSH) first and falling back to Check Point `cprid` `run-script` (via `ScriptRepositoryService` in `"auto"` or `"repository"` mode, or inline bash).
- **Reconciliation, Confidence & Matching**: Persists dual-stack IPv4/IPv6 intervals (`GatewayTopologyEntry.ip_version`, sortable 128-bit `ip_first_hex`/`ip_last_hex` bounds, nullable 64-bit `ip_first_int`/`ip_last_int`) into `arodonata_gateway_topology`, honors persistent `arodonata_topology_annotations` (`ignore`, `standby_dynamic`, `trust_static_topology`), computes `ConfidenceDelta` scores using `TopologyConfidenceWeights` and policy rule evidence, and exposes `reconcile_gateway_topology()` (with `actionable_discrepancies` / `active_discrepancies_count` helpers), `get_topology_diagnostics()`, `find_affected_gateways(..., include_routing_defined_live_routes=...)`, and `export_topology_prefixes()`.

## 7. Rulebase Snapshots & Selective Package Refresh

`RulebaseRefreshService` and `CachedRulebaseSource` maintain normalized SmartConsole-compatible rulebase caches across the 7 `arodonata_rulebase_*` tables:

- `refresh_policy_packages()` populates the lightweight `arodonata_rulebase_package_layer` catalog without downloading all rule rows.
- `refresh_package_rulebase()` atomically updates only the target package's layers, inline layers, sections, and NAT package rows (`upsert_domain_rulebase_layers`) without overwriting other packages in the domain.
- `RulebasePager` stitches sections split across 100-rule pagination boundaries and probes trailing empty sections; `CachedRulebaseSource` supports offline hierarchical numbering (`1`, `2.1`, `3`), `locate_rules()`, and `filter_rulebase()` (`output_format="objects" | "markdown" | "model_friendly" | "cpcrud"`).


---

## Architecture — Sessions, MDSM & SessionOverlay

*(source: `docs/architecture/sessions-and-mdm.md`)*

# Sessions, MDSM & `SessionOverlay`

Check Point Management servers tie every uncommitted change and object lock to a session identifier (`sid`). Sharing a single `sid` across concurrent tasks or mutating on a read session leads to accidental publishes of another user's changes or deadlocked objects.

Arodonata v2 enforces a strict architectural separation between **shared read-only sessions** and **isolated write sessions**.

## 1. Shared Read-Only Sessions (`arodonata_sid_cache`)

- **Credential-Bound Pooling (`C4`)**: All read commands (`show-*`, `where-used`, `verify-policy`) use a pooled session stored in `arodonata_sid_cache` keyed by `"{mgmt_name}:{domain_name}:{auth_identity}"`, where `domain_name` normalizes `None` to `SYSTEM_DOMAIN_KEY` (`"System Data"`) and `auth_identity` is the `AuthContext.identity_key` (`"{principal}:{digest}"`, derived via memoized `PBKDF2-HMAC-SHA256` for username/password credentials and `HMAC-SHA256` for API keys, optionally keyed with `ARODONATA_SID_CACHE_KEY`). Treat password-derived `auth_identity` rows and `arodonata_sid_cache` as sensitive cache metadata. Distinct users or API keys in multi-tenant hosts never collide or share a `sid`.
- **Hard Read-Only Guard**: `AMgmtClient` checks `is_readonly_command(command)` before using a cached `sid`. Attempting to run `add-*`, `set-*`, `delete-*`, `publish`, `discard`, or `run-script` on the shared session raises `SessionStateError` immediately.
- **Persistent Reuse Across Invocations**: When configured with PostgreSQL or file-backed SQLite, `await client.close()` leaves valid `arodonata_sid_cache` sessions alive so subsequent worker invocations reuse existing logins without triggering Check Point's login rate limiter (auto-logout on close runs only when `logout=True` or on an owned ephemeral `:memory:` SQLite DB).
- **Startup & Max-Sessions `SessionCleaner`**: `SessionCleaner` (`src/arodonata/adapters/checkpoint/session_cleaner.py`; re-exported by `src/arodonata/adapters/checkpoint/sessions.py`) inspects open Web API sessions where `application == "arodonata"` or `session-name` starts with `"arodonata"` with `changes == 0` and `locks == 0`. It discards orphaned sessions via **`discard {"uid": target_uid}`** (never `logout`, which cannot close foreign UIDs) while leaving `SmartConsole`, third-party, and dirty sessions untouched. Startup cleanup is also invoked on max-sessions errors and skips cleanly in cold `"dynamic"` mode with no active auth.

## 2. Isolated `WriteSession` & `SessionOverlay`

Whenever you open `async with client.write_session(mgmt_name, domain) as ws:`, Arodonata:

1. Calls `create_dedicated_session()` to open a fresh Check Point session outside `arodonata_sid_cache` (applying `session_name` / `session_description` from `UserContext` if set).
2. Binds the `WriteSession` and its `SessionOverlay` to Python's `contextvars` for the current async task tree.
3. Intercepts every `add-<type>`, `set-<type>`, and `delete-<type>` call for cacheable objects and services and records them via `ws.overlay.record_object_upsert()`, `record_object_delete()`, `record_service_upsert()`, and `record_service_delete()`. Non-object/non-service commands (`NON_OVERLAY_MUTATION_TARGETS` such as rules, sections, layers, packages, domains, and repository scripts) bypass `SessionOverlay`.
4. Automatically merges `ws.overlay` (`apply_to_objects()`, `apply_to_services()`) into cached read helpers (`get_hosts`, `get_objects`, `get_services`, `find_object`, `search_objects`, `get_group_members`) called within the same async context.
5. On normal block exit (`publish_on_exit=True`), executes `publish`, waits for the task to complete, clears the overlay, invalidates the domain cache so the next read fetches the new published revision, and logs out the dedicated `sid`.
6. On any `BaseException` (including `asyncio.CancelledError`), shields `discard` and `logout_sid()` via `asyncio.shield` so no locks remain orphaned on Check Point.

```mermaid
sequenceDiagram
    participant App as Application Task
    participant Client as ArodonataClient
    participant Overlay as SessionOverlay (contextvars)
    participant CP as Check Point API
    participant SQL as SQL Cache (arodonata_objects)

    App->>Client: async with client.write_session(mgmt, "Domain4") as ws:
    Client->>CP: login (dedicated session) -> sid_write
    App->>Client: add_object(mgmt, "host", {"name": "h1", "ipv4-address": "10.0.0.1"}, domain="Domain4")
    Client->>CP: add-host (sid=sid_write)
    Client->>Overlay: record_object_upsert(CPObject("h1"))
    App->>Client: get_hosts(mgmt, "Domain4")
    Client->>SQL: SELECT * FROM arodonata_objects (committed state)
    Client->>Overlay: apply_to_objects(committed_hosts) -> includes uncommitted "h1"
    Client-->>App: [..., CPObject("h1")]
    App->>Client: exit write_session block
    Client->>CP: publish (sid=sid_write) + wait_for_task
    Client->>Overlay: clear() + invalidate_domain(mgmt, "Domain4")
    Client->>CP: logout (sid=sid_write)
```

## 3. Authentication Modes & Context Propagation

`ArodonataSettings` resolves credentials across three mutually validated modes (`api_key`, `credential`, and `dynamic`):

- **`client.auth_context(AuthContext(...))`**: Scopes per-request credentials (`api_key` or `username`/`password` + optional `user_id`) via `contextvars` for multi-tenant APIs/MCP hosts.
- **`AuthProvider`**: Optional dynamic credential callback queried when no static or context-bound credential is present; notifies `on_auth_failed()` and fast-fails evicted identities across retries.
- **`client.user_context(UserContext(...))`**: Propagates operator `user_id`, `username`, `session_name`, `session_description`, and `client_id` metadata onto dedicated Check Point write sessions.

## 4. MDSM Discovery, Failover & Login Throttling Recovery

- **Typed Target Classification (`core/domain_target.py`)**: `DomainService`, `_domain_discovery`, `LoginCoordinator`, `session_credentials`, `target_resolver`, and `AMgmtClient` share a single algebraic classifier (`DomainTarget = SystemData | GlobalDomain | Cma | SmsLocal` plus `ServerKind`) rather than comparing domain strings against reserved literals inline. `classify_domain_info()` and `classify_domain_key()` classify each login/routing boundary once using discovered `DomainInfo` rows (`uid="smc:<mgmt>"` -> `SmsLocal`, server-issued `"SMC User"` on MDS -> `Cma("SMC User")`, cold cache `"SMC User"` -> `SmsLocal`), while SQLite/PostgreSQL SID-cache, login-lock, and sync-state storage keys remain normalized string keys (`normalize_domain_key`) for zero-migration backward compatibility.
- **Domain & Active CMA Failover**: `DomainService` caches `show-domains` (falling back to `details-level="standard"` if RBAC rejects `full` while preserving cached CMA IPs) with a `1h` TTL (`domain_list_ttl`). If a read-only call hits a stale standby CMA IP, `LoginCoordinator` clears cached SIDs and re-resolves active CMA IPs via `DomainService` / `show-global-domain`. Coalesced background keepalive sweeps (`RateLimiter.run_coalesced_keepalive`) keep long-lived sessions valid and evict expired SIDs immediately (`"object not found"` / revision reverts).
- **Login Throttling Recovery (`LoginGate`)**: Check Point R81.20 / R82 Management servers enforce a strict login rate limit returning HTTP `400` / `429` (`err_too_many_requests` / `"Too many login attempts"`). `LoginGate` (`src/arodonata/adapters/checkpoint/rate_limiter.py`) serializes login attempts per MDS member IP with inter-login spacing and opens a shared `login_throttle_window` (`70.0s` default) cooldown gate up to `login_max_wait` (`900.0s`), while genuine auth failures (`InvalidCredentialsError`, e.g. `"Authentication to server failed."`) fail fast with zero retries.

## 5. Staged CPCRUD Sessions & Repository Script Execution

- **CPCRUD Staged Sessions**: `cpcrud.apply(plan, no_publish=True, keep_session=True)` retains the uncommitted write session cleanly and records `StagedSessionInfo` (`sid` redacted). Later calls to `publish_staged_session()` or `discard_staged_session()` validate session provenance and adopt the session via `take-over-session` (with `switch-session` fallback).
- **`ScriptRepositoryService` Execution**: `run_repository_script()` runs `run-script` inside a dedicated non-read-only session (not `arodonata_sid_cache`) and closes cleanly without calling `publish` or `discard`.


---

## Architecture — CPCRUD Engine Internals

*(source: `docs/architecture/cpcrud.md`)*

# CPCRUD Engine Architecture

`arodonata.cpcrud` (`src/arodonata/cpcrud/`) implements a deterministic, two-phase (`plan` → `apply`) Policy-as-Code engine for Check Point Security Management and MDSM.

## Architecture & Data Flow

```mermaid
flowchart LR
    Expr["Shorthand Expressions\n(expressions.py)"] -.-> Tpl["YAML / JSON Template"]
    Tpl --> Val["Validator & Semantic Checks\n(checkpoint_ops_schema.json)"]
    Val --> Plan["Planner & Differ"]
    Stamp["show-last-published-session\n(DomainStamp)"] --> Plan
    Reader["HybridStateReader\n(SQL Cache + show-objects / API Fallback\n+ Virtual Intra-Plan Overlay)"] --> Plan
    Plan --> SignedPlan["Plan\n(PlannedActions + DomainStamps\n+ Name Resolutions)"]
    SignedPlan --> DryReport["build_change_report_from_plan\n(Offline Dry-Run Report)"]
    SignedPlan --> Exec["Executor\n(Pre-Apply Stamp Check + WriteSession\n+ Retry Folding + Publish or Stage)"]
    Exec --> Report["ApplyReport\n(ActionResults + StagedSessionInfo)"]
    Exec -.-> Staged["publish_staged_session /\ndiscard_staged_session"]
    SignedPlan & Report --> Inv["Inverse Builder\n(build_inverse_template)"]
```

## Core Components

### 1. Offline Schema & Semantic Validator (`validator.py`)

`CPCRUDService.validate()` validates YAML strings or Python dictionaries against `src/arodonata/cpcrud/checkpoint_ops_schema.json` (or `cpcrud_schema_path`, JSON Schema Draft-07) with zero network or database calls. Beyond JSON Schema, semantic checks enforce strict `(object_type, operation)` command allowlisting, reject `add` operations on `application-site` missing both `url-list` and `application-signature`, and validate incremental `{add, remove}` delta mappings.

### 2. `DomainStamp` & `HybridStateReader` (`state_reader.py`)

Before inspecting any objects or rules, `Planner` queries `show-last-published-session` for each target domain and records a `DomainStamp(mgmt_name, domain, last_session_uid, last_published_at)`.

`HybridStateReader` serves object, service, and rule lookups using a tiered strategy:

- **Cache Hit (Fast Path) & Inherited `Global` Fallback**: If `arodonata_domain_sync_state` for `(mgmt_name, domain, scope, item_type)` matches the planner's `DomainStamp` (`last_published_at` and `last_session_uid`), lookups (`host`, `network`, `address-range`, `group`, `dns-domain`, `application-site`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, etc.) resolve directly from `arodonata_objects` and `arodonata_services` in local SQL. For local MDSM domains (`domain` non-empty and not `"Global"` / `"System Data"`), a fresh local cache miss automatically falls back to inherited `"Global"` entities (via fresh `"Global"` cache or live local-domain lookup) so inherited objects are recognized instead of duplicated.
- **Targeted Cold-Cache API Lookup**: When local cache is cold or stale, `HybridStateReader` first issues targeted `show-objects` queries (`filter` + `ip-only=True`)—with `application-site` value-matching using normalized `url-list` keys (`normalize_app_site_url_key`)—before falling back to full paginated `api_query` (`show-hosts`, `show-services-tcp`, etc.) only when necessary (e.g., `generic_err_command_not_recognized` or ICMP type/code lookups).
- **Intra-Plan Virtual State Overlay**: Each `plan()` call instantiates a fresh `HybridStateReader` whose virtual overlay tracks objects, services, and groups planned earlier in the same template so downstream groups and rules see newly planned members immediately.
- **Fail-Closed Lookup Errors**: Transport or API errors during state lookup raise `StateLookupError` and produce `Outcome.ERROR` (plus `Outcome.SKIPPED_DEPENDENCY` on dependent groups/rules) rather than falsely assuming an object is missing and planning a duplicate `CREATE`.

### 3. Two-Axis Conflict Resolution (`differ.py` & `planner.py`)

When planning an object or service:

- **`on_name_conflict: "update" | "reuse" | "error"`**:
  - If an object with the same `name` exists with identical desired fields (or a `dns-domain` has unknown cached `is_sub_domain=None`) → `Outcome.UNCHANGED` (`no-op`).
  - If fields differ on `operation: "present"` and `on_name_conflict="reuse"` → `Outcome.REUSE` with zero writes, preserving existing attributes (including read-only inherited `Global` objects) while explicit `operation: "set"` steps proceed normally.
  - If fields differ and `on_name_conflict="update"` → `Outcome.UPDATE` with field-level `FieldChange` diffs (unless the target is a read-only inherited `Global` object in a local domain, which fails closed with `Outcome.ERROR`).
  - If fields differ and `on_name_conflict="error"` → `Outcome.ERROR`.
- **`on_ip_conflict: "reuse" | "create_new" | "error"`**:
  - Evaluated when no object has the requested `name`, but an existing object in the domain already owns the same IPv4/IPv6 address (or complementary-AF dual-stack upgrade under `on_ip_conflict="reuse"`), CIDR subnet (`subnet4`/`subnet6`), IP range, port/ICMP/ICMPv6 tuple, DNS FQDN, or `application-site` URL set (conflicting-AF or split-object matches fail closed):
  - `"reuse"` (default): Plans `Outcome.REUSE` (or `Outcome.UPDATE` when adding a complementary IPv4/IPv6 address/subnet/range onto an existing single-stack object without conflicting fields) and records `requested_name -> existing_name` in `Plan.name_resolutions`, automatically rewriting references in subsequent groups and rules.
  - `"create_new"`: Generates a convention name via `NamingPrefixes` (`Host_<ip>`, `Net_<subnet>_<mask>`, `IPR_<first>-<last>` or compressed same-`/24`, colon-sanitized `_` for IPv6 addresses, `TCP_<port>`, `UDP_<port>`, `ICMP_<type>[_<code>]`, `ICMP6_<type>[_<code>]`, `grp<name><suffix>`, `Site_[marker]<domain>`) and plans `Outcome.CREATE` (or reuses if that canonical name already exists).
  - `"error"`: Plans `Outcome.ERROR` and skips dependent actions.

### 4. Rule Identity & Cleanup-Aware Positioning (`rule_identity.py` & `position_helper.py`)

- **Access, HTTPS, and Threat Rules**: Matched by `uid`, `name`, or traffic tuple (`source`, `destination`, `service`, `action`).
- **NAT Rules**: Matched by `uid`, `name`, or original/translated traffic tuple, normalizing Check Point's built-in `"Original"` (`NAT_ORIGINAL_OBJECT_UID`) and `"Any"` (`NAT_ANY_OBJECT_UID`) sentinel UIDs so re-planning an applied NAT rule is idempotent (`Outcome.UNCHANGED`).
- **Cleanup Rule Anchoring**: `is_cleanup_rule()` identifies any `Any / Any / Any` access, HTTPS, or threat rule (or a NAT rule named with `"cleanup"` whose original traffic is `Any / Any / Any`) regardless of position, while `resolve_rule_position()` checks only the trailing rule in the layer or section. When `position: "bottom"` or `{"bottom": "<section>"}` is requested alongside a trailing cleanup rule, `position_helper` automatically anchors the new rule `{"above": "<cleanup_rule_uid>"}` so traffic rules are never placed below the cleanup drop rule.

### 5. Dedicated-Session `Executor` & Compensating Rollback (`executor.py`, `inverse.py`)

When `await client.cpcrud.apply(plan, force=False)` runs:

1. **Pre-Session Staleness Check**: Re-queries `show-last-published-session` and compares against `plan.domain_stamps`. If another admin published changes after `plan()` was created and `force=False`, execution aborts with `Outcome.PLAN_STALE` before opening a write session.
2. **Pre-Publish Drift Re-Verification**: Before calling `publish`, `Executor` re-checks `show-last-published-session`; if concurrent changes published during execution (`force=False`), it discards the session cleanly and reports `Outcome.PLAN_STALE`.
3. **Bounded Retries (`retry_remaining`)**: `Executor.stream_apply` can re-run failed actions up to `retry_remaining` times, advancing `DomainStamp` only for domains published by the executor and folding retry results into a cumulative `ApplyReport`.
4. **Compensating Rollback (`inverse.py`)**: `client.cpcrud.inverse(plan, report=None)` supports both post-apply rollback (`Outcome.CREATE`, `Outcome.UPDATE`, `Outcome.DELETE` using `prior_state`, requiring a concrete `target_uid` on `CREATE`) and pre-apply dry-run inversion, emitting a schema-valid reverse template in reverse dependency order (rules → sections → groups → services/objects).

### 6. Shorthand Expression Parser (`expressions.py`)

`arodonata.cpcrud.expressions` parses concise operator strings into normalized Check Point IPv4/IPv6 object/service dictionaries using `NamingPrefixes` or explicit `<CustomName>:<Value>` overrides (e.g., `MyHost:10.1.1.1`, `MyV6Host:2001:db8::1`, `MyRange:192.168.1.1-3`, `MyNet:10.1.1.0/24`, `MyV6Net:2001:db8::/64`, `MySite:*example.com`, `MyHTTPS:tcp/8443`, `MyPing:icmp/8/0`, `MyPing6:icmp6/128/0`, with collision guards preserving bare IPv6 literals/CIDRs/ranges, `tcp:443`/`udp:53`/`icmp:8:0`/`icmp6:128:0`/`icmpv6:128`, URLs, and colon-containing existing references): `parse_object_expression()`, `parse_service_expression()`, `parse_group_expression()`, `expand_group_expression()`, `parse_app_site_expression()`, `parse_range_token()`, `normalize_wildcard_domain()`, and `wildcard_domain_to_cp_regex_urls()` (covering IPv4/IPv6 hosts, CIDRs, ranges like `10.1.1.1-9` and `2001:db8::1-2001:db8::ff`, `tcp/udp/icmp/icmp6` tokens, DNS sub-domains, wildcard `application-site` regex URLs, and nested group trees).

### 7. Incremental Group & Rule Cell Deltas (`DiffSafetyError`)

`differ.py` supports incremental `{add, remove}` dictionaries on `group.members`, `service-group.members`, `application-site.url-list`, and rule cells (`source`, `destination`, `service`, `install-on`, `protected-scope`, `site-category`), raising `DiffSafetyError` to prevent unsafe mutations (adding `'Any'`, narrowing an existing `'Any'` cell without explicitly removing `'Any'`, or emptying a rule cell or `url-list` without `application-signature`). Missing named targets under `"set"` or incremental delta updates fail closed as `Outcome.ERROR`.

### 8. Staged Sessions & Offline Dry-Run `ChangeReport`

- **Staged Sessions**: Calling `apply(plan, no_publish=True, keep_session=True)` leaves the dedicated write session uncommitted for external inspection (`ApplyReport.staged_sessions` with `StagedSessionInfo`, `sid` redacted), emits `StagedSessionEvent`, and supports later provenance-verified adoption (`take-over-session` / `switch-session`) via `publish_staged_session()` and `discard_staged_session()`.
- **Offline Plan Reports**: `build_change_report_from_plan(plan)` (`arodonata.reports.plan_report`) converts any `Plan` directly into a `ChangeReport` renderable via `render_change_report()` (`html`, `markdown`, `json`) without live API calls.


---

## MCP Server & Consolidated Tool Surface

*(source: `docs/mcp/index.md`)*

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
| **Structured Analytics** | `query_objects` | Executes cross-domain filtering (`name_pattern`, `ip_subnet`, `port`, `protocol`, `tags`, `scope_origin="all"\|"local"\|"global"`, `roles`, `platforms`, `is_policy_target`, `is_execution_target`, `parent_id`, `parent_asset_id`), `group_by`, and aggregation (`aggregate="list"\|"count"\|"describe"`) over cached SQL tables in a single tool call |
| **Cache Management** | `cache_control` | Unified cache inspection (`action="status"`, returning per-domain/per-type freshness from `arodonata_domain_sync_state`) and scoped refresh (`action="refresh"`, `scope="domains"\|"objects"\|"services"\|"assets"\|"rulebase"\|"topology"`) |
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
mcp_asgi = create_asgi_app(client, mcp_server=mcp_server, mcp_settings=mcp_settings)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with client, mcp_asgi.router.lifespan_context(mcp_asgi.starlette_app):
        yield


app = FastAPI(lifespan=lifespan)
app.mount("/", mcp_asgi)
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
| `ARODONATA_MCP_ALLOWED_HOSTS` | `list[str]` (CSV) | `127.0.0.1:*,localhost:*,[::1]:*,127.0.0.1,localhost,[::1]` | Permitted `Host` headers (validates numeric ports on wildcard `:port` patterns) |
| `ARODONATA_MCP_ALLOWED_ORIGINS` | `list[str]` (CSV) | `http(s)://127.0.0.1:*`, `http(s)://localhost:*`, `http(s)://[::1]:*` | Permitted browser `Origin` headers |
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

## User Guide — Declarative CPCRUD Operations

*(source: `docs/user-guide/cpcrud.md`)*

# CPCRUD — Declarative Policy-as-Code Engine (`client.cpcrud`)

`client.cpcrud` (`CPCRUDService`) provides a deterministic, two-phase (`plan` -> `apply`) Policy-as-Code CRUD engine for Check Point Security Management and MDSM servers with offline JSON Schema validation, two-axis conflict resolution, staleness guards, and compensating rollback templates (`inverse`).

## Quick Start

```bash
ARODONATA_LAB=home uv run examples/08_cpcrud_operations.py
ARODONATA_LAB=home uv run examples/09_cpcrud_inverse.py
```

- `08_cpcrud_operations.py` validates `examples/crud_example.yaml` offline, plans and applies it twice in `Domain4`, and verifies that Run 2 produces `unchanged` outcomes with zero `create` actions.
- `09_cpcrud_inverse.py` plans and applies a template, generates a compensating rollback template via `client.cpcrud.inverse(plan, report)`, and applies the rollback.

## Template Structure

Templates are validated offline against `src/arodonata/cpcrud/checkpoint_ops_schema.json` using `client.cpcrud.validate(template)` (zero network or database calls):

```yaml
version: 1
mgmt_name: "10.192.15.140"
domain: "Domain4"
on_name_conflict: "update"
on_ip_conflict: "reuse"

objects:
  - type: "host"
    name: "cpcrud-example-host-1"
    ipv4-address: "198.51.100.10"
    comments: "CPCRUD example host"
    color: "dark green"

  - type: "network"
    name: "cpcrud-example-net-1"
    subnet4: "198.51.100.0"
    mask-length4: 24

services:
  - type: "service-tcp"
    name: "cpcrud-example-tcp-8443"
    port: "8443"

groups:
  - type: "group"
    name: "cpcrud-example-group"
    members:
      - "cpcrud-example-host-1"
      - "cpcrud-example-net-1"

rules:
  - type: "access-rule"
    layer: "FPCR_UAT_Active Network"
    position: "bottom"
    name: "cpcrud-example-access-rule"
    source: ["cpcrud-example-host-1"]
    destination: ["Any"]
    service: ["cpcrud-example-tcp-8443"]
    rule_action: "Drop"
```

Multi-domain templates can also group operations under `targets:` (or `domains:`), where each item specifies its own `mgmt_name`, `domain`, and `objects` / `services` / `groups` / `rules` / `operations`.

## Two-Axis Conflict Policies

### `on_name_conflict`

Controls what happens when an object with the requested `name` already exists with different attributes:

| Value | Behavior |
| --- | --- |
| `update` (default) | Plans `Outcome.UPDATE` (`set-<type>`) with a field-level diff |
| `reuse` | Plans `Outcome.REUSE` on the existing object without modifying it (including inherited `Global` objects referenced from a local domain) |
| `error` | Plans `Outcome.ERROR` and skips dependent groups/rules (`Outcome.SKIPPED_DEPENDENCY`) |

### `on_ip_conflict`

Controls what happens when no object has the requested `name`, but another object already owns the same IPv4/IPv6 address, subnet (`subnet4`/`subnet6`), range, or service port/ICMP tuple (including dual-stack complementary-AF upgrades under `reuse`):

| Value | Behavior |
| --- | --- |
| `reuse` (default) | Plans `Outcome.REUSE` (or complementary-AF `Outcome.UPDATE` on single-stack objects) and maps `requested_name -> resolved_name` in `Plan.name_resolutions` so downstream groups and rules reference the existing object |
| `create_new` | Plans `Outcome.CREATE` using convention-compliant `NamingPrefixes` (`Host_<ip>`, `Net_<subnet>_<mask>`, `IPR_<first>-<last>`, `TCP_<port>`, `UDP_<port>`, `ICMP_<type>[_<code>]`, `ICMP6_<type>[_<code>]`, with `:` normalized to `_` for IPv6) |
| `error` | Plans `Outcome.ERROR` and skips dependent actions |

## Shorthand Expressions (`arodonata.cpcrud.expressions`)

`arodonata.cpcrud.expressions` converts concise operator strings into normalized CPCRUD object, service, and group dictionaries using `NamingPrefixes` or explicit `<CustomName>:<Value>` overrides:

| Expression | Resolved Type | Resulting Name | Notes |
| --- | --- | --- | --- |
| `10.1.1.1` / `2001:db8::1` | `host` | Generated from `NamingPrefixes` | Auto-named IPv4 or RFC-5952 IPv6 host (`Host_2001_db8__1`) |
| `10.1.1.0/24` / `2001:db8::/64` | `network` | Generated from `NamingPrefixes` | Auto-named IPv4 or IPv6 CIDR network (`Net_2001_db8___64`) |
| `10.1.1.1-9` / `2001:db8::1-2001:db8::ff` | `address-range` | Generated from `NamingPrefixes` | Auto-named IPv4 or IPv6 address range |
| `MyHost:10.1.1.1` / `MyV6Host:2001:db8::1` | `host` | `MyHost` / `MyV6Host` | Explicit custom-named host (`<CustomName>:<Value>`) |
| `MyNet:10.1.1.0/24` / `MyV6Net:2001:db8::/64` | `network` | `MyNet` / `MyV6Net` | Explicit custom-named network |
| `MyRange:192.168.1.1-3` / `MyV6Rng:2001:db8::1-2001:db8::10` | `address-range` | `MyRange` / `MyV6Rng` | Explicit custom-named IPv4 or IPv6 range |
| `MySite:*example.com` | `application-site` | `MySite` | Explicit custom-named regex Application/Site |
| `MyHTTPS:tcp/8443` / `MyPing:icmp/8/0` / `MyPing6:icmp6/128/0` | `service-tcp` / `service-icmp` / `service-icmp6` | `MyHTTPS` / `MyPing` / `MyPing6` | Explicit custom-named service (`tcp_8443`, `icmpv6:128` also supported) |
| `AppGrp(MyRange:192.168.1.1-3, Existing_Host, .baidu.com)` | `group` | `AppGrp` | `expand_group_expression()` expands inline custom-named/shorthand dependencies and preserves existing object references |

- **Collision guards**: Bare IPv6 literals (`2001:db8::1`), IPv6 CIDRs/ranges, protocol tokens (`tcp:443`, `udp:53`, `icmp:8`, `icmp:8:0`, `icmp6:128`, `icmpv6:128:0`), URLs (`https://...`), and colon-containing existing object references (whose right-hand side is not a valid IP/CIDR/range/wildcard/service expression) are never misparsed as `<CustomName>:<Value>`.
- **Value-first reuse**: Custom-named expressions still honor `on_ip_conflict="reuse"` during planning — if another object already owns the exact IP, subnet, range, port, or URL list, the planner reuses that existing object.

## Staleness Protection & Execution Options

1. **Pre-Lookup `DomainStamp`**: `client.cpcrud.plan(template)` captures `show-last-published-session` (`last_session_uid`, `last_published_at`) for every target domain BEFORE reading state.
2. **Staleness Guard on `apply()`**: `await client.cpcrud.apply(plan, force=False)` re-verifies each domain's published head before opening a write session. If another administrator published changes since `plan()`, `apply(force=False)` aborts that domain with `Outcome.PLAN_STALE`. Pass `force=True` to override.
3. **Staged Sessions (`no_publish=True, keep_session=True`)**: Leaves the dedicated write session open on the server and returns `StagedSessionInfo` in `ApplyReport.staged_sessions` (with `.sid` redacted in `repr()` and logs).
4. **Automatic Retries (`retry_remaining=N`)**: Retries failed or locked actions up to `N` additional passes.

## Compensating Rollback (`inverse`)

Always pass the original `Plan` (captured before `apply`) and the resulting `ApplyReport` to `client.cpcrud.inverse(plan, report)`:

```python
plan = await client.cpcrud.plan(template)
report = await client.cpcrud.apply(plan)

inverse_template = client.cpcrud.inverse(plan, report)
inv_plan = await client.cpcrud.plan(inverse_template)
inv_report = await client.cpcrud.apply(inv_plan)
```

---

## User Guide — Auditable Change Reports

*(source: `docs/user-guide/change-report.md`)*

# Auditable Change Reports (`arodonata.reports`)

Arodonata v2 provides a read-only change evidence collector and offline multi-format renderer (`HTML`, `Markdown`, `JSON`, `PDF`) in `src/arodonata/reports/` and on `ArodonataClient`.

It is designed for change-management tickets, compliance audits, and human-in-the-loop review of both **unpublished staged sessions** and **historical published sessions**.

## 1. Scopes: `SessionScope` vs `RangeScope`

You can collect change reports across one or more management servers and domains in a single call by passing `SessionScope` or `RangeScope` items:

```python
from datetime import datetime, UTC
from arodonata import ArodonataClient, RangeScope, RenderOptions, SessionScope

async with ArodonataClient() as client:
    # Option A: Inspect specific session UIDs (published or currently open)
    scope_sessions = SessionScope(
        mgmt_name="mdsm-prod",
        domain="Domain4",
        session_uids=["4a8b9c10-..."],
        # Optional: pass owned_sessions=[OwnedSession(...)] for live unpublished numbering
    )

    # Option B: Inspect all published sessions within a UTC time window or session range
    scope_range = RangeScope(
        mgmt_name="mdsm-prod",
        domain="Domain4",
        from_date=datetime(2026, 10, 25, 0, 0, tzinfo=UTC),
        to_date=datetime(2026, 10, 26, 0, 0, tzinfo=UTC),
    )

    bundle = await client.build_change_report(
        [scope_sessions, scope_range],
        formats=["html", "markdown", "json", "pdf"],
        options=RenderOptions(
            title="Firewall Change Evidence — Ticket CHG-10492",
            include_object_changes=True,
            include_field_diffs=True,
            include_warnings=True,
        ),
    )

    # Save rendered outputs
    Path("report.html").write_bytes(bundle.html)
    Path("report.md").write_text(bundle.markdown, encoding="utf-8")
    Path("report.json").write_text(bundle.json_text, encoding="utf-8")
    Path("report.pdf").write_bytes(bundle.pdf)
```

> **Note:** `formats` defaults to `("html", "markdown", "json")` so callers who do not request `"pdf"` incur zero extra rendering overhead. When `"pdf"` is requested, Arodonata renders a self-contained **Landscape A4** PDF offline (via ReportLab), starting each subsequent session/domain on a new page and repeating table headers across page breaks.

## 2. Unpublished Live Numbering vs Published Cached Numbering

A key capability in Arodonata v2 is accurate SmartConsole rule numbering (`1`, `2.1`, `3`) even for **uncommitted rules inside an open `WriteSession` or staged CPCRUD session**:

1. **Live Unpublished Session (`OwnedSession`)**:
   - When you pass `owned_sessions=[OwnedSession(mgmt_name=..., domain=..., session_uid=..., sid=ws.sid, server_ip=ws.server_ip)]` in `SessionScope` (supported only on `SessionScope`, not `RangeScope`), the collector reads the rulebase directly through that unpublished `sid` (strictly read-only `show-*` calls) so newly added or moved rules receive their exact post-change SmartConsole rule numbers before `publish`!
   - The `OwnedSession.sid` is never stored in `ChangeReport` and is redacted in `__repr__` and all rendered outputs.
2. **Published Session Fallback**:
   - For already-published sessions (or when no `OwnedSession` is provided), the collector resolves rule numbers and layer locations from the cached rulebase snapshot (`arodonata_rulebase_*`), complemented by bounded (`MAX_UID_LOOKUPS = 200`) live `show-object` UID resolution for referenced objects.


---

## User Guide — Unified Gateway Execution & Async SSH

*(source: `docs/user-guide/gateway-execution.md`)*

# Unified Gateway Execution & Async SSH

**Version:** 2.8.1 · **Capability:** `gateway-execution` · **Status:** Stable

Arodonata v2 provides a unified, transport-agnostic engine (`GatewayExecutionService`) to compile declarative read-only CLI bundles and execute them across Check Point gateways, cluster members, VSX virtual systems, ElasticXL/Maestro Single Management Objects (SMOs), non-SIC appliances (e.g., Gaia Log/Event Servers or Management HA peers), and ad-hoc SSH targets.

## 1. Declarative Command Bundles

Use `GatewayCommand` and `GatewayCommandBundle` to define named commands with explicit shell, SGM, and Virtual System scopes:

```python
from arodonata import ArodonataClient, ArodonataSettings, GatewayCommand, GatewayCommandBundle

bundle = GatewayCommandBundle(
    name="health-and-cert-audit",
    description="Collect Gaia version, CPHA state, and certificate status across SGMs",
    commands={
        "fw_ver": GatewayCommand(command="fw ver", vs_scope="vs0"),
        "cpha": GatewayCommand(command="cphaprob state", sgm_scope="all_sgms", vs_scope="vs0"),
        "routes": GatewayCommand(command="ip route show", vs_scope="all"),
    },
)

compiled_bash = client.compile_gateway_command_bundle(bundle, gexec_timeout=30)
```

### Zero-Arg Compiler & Marker Protocol

`compile_gateway_command_bundle(bundle, gexec_timeout=...)` compiles the bundle into a deterministic, zero-argument bash script guarded by strict validation:

- **Zero-Argument Portability:** Works identically over direct SSH (`bash -s`) and Check Point Script Repository (`cprid` `run-script` with `script-type="repository"` and empty `args`), avoiding `eval "$1"` RBAC issues.
- **Virtual System Name Allow-List (`REQ-GWEXEC-009`):** `vs_name` and string `vs_scope` entries are trimmed of surrounding whitespace and validated before script compilation or transport execution against `^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$` (1–64 ASCII letters, digits, `_`, `.`, `-`, and never starting with `-`). Any other input raises `ValidationError`.
- **Self-Detecting Environment:** Sources `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when available, enumerates active IPv4/IPv6/L3 Virtual Systems safely via `vsx stat -l` / `ip netns` (`vsenv <vsid>` or `ip netns exec CTX<vsid>` fallback), and never hardcodes platform assumptions.
- **Scalable Platform (`gexec`) Fan-Out:** Commands with `sgm_scope="all_sgms"` (or `shell="gexec"`) base64-encode an inner bash payload into `gexec [-a] -x <timeout> -c "echo <b64> | base64 -d | bash"` (bounded by `MAX_GEXEC_INNER_BYTES`), falling back cleanly to `local` execution on non-Scalable Platforms, while `sgm_scope="global"` commands emit inline in the global SGM section.
- **Structured Markers:** Emits `===ARODONATA_EXEC_BUNDLE_START===`, `===ARODONATA_SGM_START id=...===`, `===ARODONATA_VS_START vsid=... name=...===`, and `===ARODONATA_CMD_START <key>===` / `===ARODONATA_CMD_END <key> rc=<code>===` markers parsed into typed `GatewayExecutionOutcome -> NodeExecutionResult -> SgmExecutionResult -> VsExecutionResult -> CommandExecutionResult` models.

## 2. Executing Bundles & Ad-Hoc Scripts

```python
outcome = await client.collect_gateway_commands(
    bundle,
    mgmt_name="mds",
    domains=["Branch"],
    dedupe_sgms=True,
)

for node in outcome.nodes:
    for sgm_id, sgm in node.sgms.items():
        print(node.node_name, sgm_id, sgm.matching_sgm_ids, sgm.vs_results.keys())
```

Key capabilities on `ArodonataClient`:

- **Transport Cascade & Custom Transports:** Orders transports automatically (`["ssh", ...custom..., "cprid"]` when SSH or custom transports are registered; override per call via `transports=[...]`, `fallback=False`). Register pluggable `GatewayTransportPort` implementations with `client.set_gateway_transport(name, transport)`.
- **Independent Concurrency Limits:** `gateway_ssh_concurrency` (default `10`) and `gateway_cprid_concurrency` (default `0`, inheriting `concurrent_limit` for Management API `run-script`) run on independent semaphores so fast SSH execution never starves slower Management API `cprid` calls.
- **VSX/SMO Cross-Domain Coalescing:** Concurrent VS targets sharing a chassis or SMO execute one compiled bundle and slice per-VS results cleanly.
- **SGM Deduplication (`dedupe_sgms=True`):** Collapses identical SGM command outputs into representative SGM entries while preserving `matching_sgm_ids` (`["1_01", "1_02", ...]`) without re-serializing duplicate payloads.
- **Non-SIC & Raw SSH Targets:** Pass `include_non_sic=True` to target discovered non-SIC appliances over SSH (CPRID is skipped for non-SIC targets), or supply `raw_targets=[RawSshTarget(host="10.0.0.50", name="log-srv-01")]` without Management API login.
- **Ad-Hoc Scripts:** Run arbitrary bash scripts with `await client.run_gateway_script(script, wrap_vs_context=True, vs_scope="all")`.
- **SID & Secret Hygiene:** Every error, stderr, and raw output string is scrubbed against active Management SIDs, `gateway_ssh_password`, and `gateway_ssh_passphrase` via `redact_sid()`.

## 3. Built-In Async SSH Adapter (`arodonata[ssh]`)

Install the optional SSH extra (`asyncssh>=2.17.0`, dual-licensed `EPL-2.0 OR GPL-2.0-or-later`, used under `EPL-2.0`) to enable the built-in `AsyncSshGatewayCliAdapter`:

```bash
pip install "arodonata[ssh]"
```

When SSH credentials (`gateway_ssh_username` with `gateway_ssh_password` or `gateway_ssh_key_path`) are configured in `ArodonataSettings`, `ArodonataClient` wires `AsyncSshGatewayCliAdapter` automatically (using idle connection pooling and persistent `0600` host-key pinning).

Supported host-key verification policies (`SshHostKeyPolicy` / `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY`):

- `"known_hosts"` (default): Fail-closed match against pre-seeded entries in `gateway_ssh_known_hosts_path` (`~/.config/arodonata/ssh_known_hosts`), raising `UnknownServerCertificateError` or `CertificateMismatchError` (subclasses of `ServerIdentityError`) when a host is unknown or its key changes (`TrustStoreError` is raised for trust-store file I/O or permission/symlink errors).
- `"tofu"`: Trust on First Use persisted atomically (`0600`) to `gateway_ssh_known_hosts_path`, raising `CertificateMismatchError` (`ServerIdentityError`) on key mismatch and `TrustStoreError` on trust-store file errors.
- `"strict"`: Strict SHA-256 fingerprint match against pre-seeded `gateway_ssh_known_hosts_path` entries (or programmatic `StrictSshHostKeyVerifier(..., pinned_fingerprints=...)`), raising `UnknownServerCertificateError` / `CertificateMismatchError` (`ServerIdentityError`) on unknown or mismatched keys.

Custom verifiers can implement the `SshHostKeyVerifier` protocol and be passed directly to `AsyncSshGatewayCliAdapter(..., host_key_verifier=...)`.

## 4. Script Repository Lifecycle & Offline Bootstrap

For RBAC environments that restrict inline scripts in `cprid`:

- `await client.check_command_bundle_script(mgmt_name, bundle, domain=...)`: Read-only check returning `RepositoryScriptStatus` (`exists`, `matches_expected`).
- `await client.ensure_command_bundle_script(mgmt_name, bundle, domain=...)`: Idempotently provisions or updates the zero-arg compiled bundle script via `WriteSession`.
- `await client.delete_command_bundle_script(mgmt_name, bundle_or_name, domain=...)`: Removes the script cleanly.
- `client.build_mgmt_cli_bootstrap_script(bundle, domain_statuses)` / `client.build_mgmt_cli_cleanup_script(bundle_or_name, domains)`: Generates offline `mgmt_cli -r true` shell scripts (using safe Base64 payloads and POSIX escaping) for air-gapped or change-window provisioning.

## 5. Offline Replay Testing with `FileReplayCliMock`

Test multi-SGM clusters, ElasticXL chassis, and failure paths completely offline using `FileReplayCliMock`:

```python
from arodonata.testing import FileReplayApiMock, FileReplayCliMock

cli_mock = FileReplayCliMock()
cli_mock.set_sgm_command_output(
    "br-spb-gw-01",
    sgm_id="1_01",
    command_key="fw_ver",
    stdout="This is Check Point's software version R82\n",
    vsid=0,
    vs_name="VS0",
    exit_code=0,
)
cli_mock.set_bundle_stdout("perim-dmz-gw-01", "===ARODONATA_EXEC_BUNDLE_START===\n...")
```


---

## Configuration — Environment & Settings

*(source: `docs/configuration/index.md`)*

# Configuration Overview

Arodonata v2 uses `ArodonataSettings` (`src/arodonata/core/config.py`) built on `pydantic-settings` for type-safe configuration resolution.

## Core Design Principles

1. **No Implicit `.env` Loading**: `ArodonataSettings` reads from explicit constructor keyword arguments and `os.environ` (`env_file=None`). Host applications and CLIs control when `.env` files are loaded.
2. **Automatic Secret Redaction**: `api_key`, `api_keys`, `password`, `gateway_ssh_password`, `gateway_ssh_passphrase`, and `database_url` passwords are automatically masked (`"***REDACTED***"`) in `__repr__()`, `__str__()`, `model_dump()`, and `model_dump_json()`.
3. **Dual Alias Support**: Core Server Topology & Authentication settings (except `auth_mode`) support both prefixed `ARODONATA_*` environment variables and legacy `MGMT_*` / unprefixed aliases, while timeout, storage, TLS, and gateway settings use `ARODONATA_*`.

## `ArodonataSettings` Reference

### Server Topology & Authentication

| Field | Env Variable(s) | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `mgmt_names` | `ARODONATA_MGMT_NAMES`, `MGMT_NAMES` | `list[str]` (CSV/JSON) | `[]` | Logical names of management servers (positional match with `mgmt_servers`) |
| `mgmt_servers` | `ARODONATA_MGMT_SERVERS`, `MGMT_SERVERS` | `list[str]` (CSV/JSON) | `[]` | Target `host`, `host:port`, or `[ipv6]:port` addresses |
| `api_keys` | `ARODONATA_API_KEYS`, `API_KEYS` | `list[str]` (CSV/JSON) | `[]` | Positional API keys for each server in `mgmt_servers` |
| `api_key_vars` | `ARODONATA_API_KEY_VARS`, `API_KEY_VARS` | `list[str]` (CSV/JSON) | `[]` | Names of environment variables holding each server's API key |
| `mgmt_name` | `ARODONATA_MGMT_NAME`, `MGMT_NAME` | `str \| None` | `None` | Single-server logical name convenience fallback |
| `mgmt_ip` | `ARODONATA_MGMT_IP`, `MGMT_IP` | `str \| None` | `None` | Single-server IP/hostname convenience fallback |
| `mgmt_port` | `ARODONATA_MGMT_PORT`, `MGMT_PORT` | `int` | `443` | Default HTTPS port when omitted in `mgmt_servers` |
| `api_key` | `ARODONATA_API_KEY`, `MGMT_API_KEY` | `str \| None` | `None` | Single-server API key fallback |
| `username` | `ARODONATA_USERNAME`, `MGMT_USER`, `MGMT_USERNAME` | `str \| None` | `None` | Administrator username for `"credential"` auth mode |
| `password` | `ARODONATA_PASSWORD`, `MGMT_PASSWORD` | `str \| None` | `None` | Administrator password for `"credential"` auth mode |
| `auth_mode` | `ARODONATA_AUTH_MODE` | `"api_key" \| "credential" \| "dynamic"` | `"dynamic"` | Effective mode is inferred at validation time from configured keys/credentials (`"dynamic"` when neither is static) |

### Timeouts, Concurrency & Rate Limiting

| Field | Env Variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `connect_timeout` | `ARODONATA_CONNECT_TIMEOUT` | `float` | `30.0` | TCP/TLS handshake timeout in seconds |
| `api_timeout` | `ARODONATA_API_TIMEOUT` | `float` | `120.0` | Per-request Management API timeout budget in seconds |
| `login_timeout` | `ARODONATA_LOGIN_TIMEOUT` | `float` | `120.0` | Timeout budget for `login` requests in seconds |
| `task_timeout` | `ARODONATA_TASK_TIMEOUT` | `float` | `900.0` | Maximum polling duration (`TaskWaiter`) for async tasks (`publish`, `show-changes`, `revert-to-revision`) |
| `rate_limit_slot_timeout` | `ARODONATA_RATE_LIMIT_SLOT_TIMEOUT` | `float` | `90.0` | Maximum wait time to acquire a per-MDS-member concurrency slot |
| `readonly_transport_retries` | `ARODONATA_READONLY_TRANSPORT_RETRIES` | `int` (`0..5`) | `2` | Bounded fresh-socket retries for strictly read-only `show-*` commands on truncated/disconnected response reads (`0` disables) |
| `sync_lock_wait_timeout` | `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT` | `float` (`0.0..600.0`) | `0.0` | Optional wait/coalesce budget (seconds) outside per-MDS semaphores when another worker holds a domain sync lock (`0.0` skips immediately) |
| `session_timeout` | `ARODONATA_SESSION_TIMEOUT` | `int` | `600` | Check Point server-side `session-timeout` requested on `login` (seconds) |
| `session_expire_seconds` | `ARODONATA_SESSION_EXPIRE_SECONDS` | `int` | `540` | Local TTL in `arodonata_sid_cache` before proactive keepalive/re-login |
| `concurrent_limit` | `ARODONATA_CONCURRENT_LIMIT` | `int` (`1..20`) | `4` | Max concurrent API requests per MDS member IP (`domain_sync_concurrency = max(1, concurrent_limit - 1)`) |
| `login_throttle_window` | `ARODONATA_LOGIN_THROTTLE_WINDOW` | `float` | `70.0` | Cooldown window (seconds) enforced by `LoginGate` when Check Point throttles logins |
| `login_max_wait` | `ARODONATA_LOGIN_MAX_WAIT` | `float` | `900.0` | Maximum total wait time across throttled login retries |

### Storage, Cache & Telemetry

| Field | Env Variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `database_url` | `ARODONATA_DATABASE_URL` | `str` | `"sqlite+aiosqlite:///:memory:"` | SQLAlchemy async database URL (`sqlite+aiosqlite:///...` or `postgresql+asyncpg://...`) |
| `sqlite_busy_timeout_ms` | `ARODONATA_SQLITE_BUSY_TIMEOUT_MS` | `int` | `30000` | SQLite `PRAGMA busy_timeout` in milliseconds (WAL mode enabled automatically on file DBs) |
| `cache_ttl` | `ARODONATA_CACHE_TTL` | `int` | `300` | Freshness window (seconds) before `"smart"` / `"smart-fast"` probes `show-last-published-session` |
| `domain_list_ttl` | `ARODONATA_DOMAIN_LIST_TTL` | `int` | `3600` | TTL (seconds) for cached MDSM `show-domains` topology (`arodonata_domains`) |
| `max_incremental_changes` | `ARODONATA_MAX_INCREMENTAL_CHANGES` | `int` | `500` | Threshold of `show-changes` entries above which `"smart-fast"` falls back to full type reload |
| `default_object_types` | `ARODONATA_DEFAULT_OBJECT_TYPES` | `list[str]` (CSV/JSON) | `["host", "network", "address-range", "group", "dns-domain"]` | Default Check Point object types synced when `types=None` (supports aliases; e.g., set `host,network,address-range,group,dns-domain,application-site,application-site-category,application-site-group` in `.env` to include Sites) |
| `tls_trust` | `ARODONATA_TLS_TRUST` | `"pinned" \| "tofu" \| "lab-memory"` | `"tofu"` | TLS peer certificate verification mode |
| `tls_known_hosts_path` | `ARODONATA_TLS_KNOWN_HOSTS_PATH` | `str` | `~/.config/arodonata/tls_known_hosts.json` | Path to persistent `0600` JSON trust store |
| `tls_fingerprints` | `ARODONATA_TLS_FINGERPRINTS` | `str` | `""` | Comma-separated pinned SHA-256 certificate fingerprints (`host:port=SHA256:...` or bare hex) |
| `cpcrud_schema_path` | `ARODONATA_CPCRUD_SCHEMA_PATH` | `str \| None` | `None` | Optional path override for `checkpoint_ops_schema.json` |
| `trace_modules` | `ARODONATA_TRACE_MODULES` | `str` | `""` | OpenTelemetry module span gating rules (e.g. `"+arodonata.core,-arodonata.adapters.storage"`) |
| `cprid_script_mode` | `ARODONATA_CPRID_SCRIPT_MODE` | `"inline" \| "repository" \| "auto"` | `"inline"` | Execution mode for Management API `cprid` `run-script` route collection |
| `cprid_repository_script_name` | `ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME` | `str` | `"arodonata-collect-routes-v1"` | Default Check Point Script Repository entry used in `"repository"` and `"auto"` modes |
| `deduplicate_ha_mds_domains` | `ARODONATA_DEDUPLICATE_HA_MDS_DOMAINS` | `bool` | `True` | Deduplicate domains across configured HA MDS peers to active MDS owners during unscoped discovery/sync |
| `vsnext_smo_map` | `ARODONATA_VSNEXT_SMO_MAP` | `dict[str, str]` (JSON/CSV) | `{}` | Optional mapping from unlinked VSNext Virtual Gateways to parent ElasticXL SMO chassis names or IPs (`VS 0`) |

### Gateway Execution & Async SSH

| Field | Env Variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `gateway_ssh_username` | `ARODONATA_GATEWAY_SSH_USERNAME` | `str \| None` | `None` | SSH login username for built-in `AsyncSshGatewayCliAdapter` (`arodonata[ssh]`) |
| `gateway_ssh_password` | `ARODONATA_GATEWAY_SSH_PASSWORD` | `SecretStr \| None` | `None` | SSH login password (auto-masked and scrubbed from outputs) |
| `gateway_ssh_key_path` | `ARODONATA_GATEWAY_SSH_KEY_PATH` | `str \| None` | `None` | Private key path (`~` expanded) for SSH key authentication |
| `gateway_ssh_passphrase` | `ARODONATA_GATEWAY_SSH_PASSPHRASE` | `SecretStr \| None` | `None` | Private key passphrase (auto-masked and scrubbed from outputs) |
| `gateway_ssh_port` | `ARODONATA_GATEWAY_SSH_PORT` | `int` (`1..65535`) | `22` | Default SSH TCP port when not overridden per target |
| `gateway_ssh_host_key_policy` | `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY` | `"known_hosts" \| "tofu" \| "strict"` | `"known_hosts"` | SSH host-key verification policy |
| `gateway_ssh_known_hosts_path` | `ARODONATA_GATEWAY_SSH_KNOWN_HOSTS_PATH` | `str` | `~/.config/arodonata/ssh_known_hosts` | Path to persistent `0600` SSH `known_hosts` trust store (`~` expanded) |
| `gateway_ssh_connect_timeout` | `ARODONATA_GATEWAY_SSH_CONNECT_TIMEOUT` | `float` (`0..120`) | `10.0` | SSH TCP/handshake timeout in seconds |
| `gateway_ssh_concurrency` | `ARODONATA_GATEWAY_SSH_CONCURRENCY` | `int` (`1..64`) | `10` | Max concurrent SSH gateway CLI executions (`SSH` semaphore) |
| `gateway_ssh_pool_idle_ttl` | `ARODONATA_GATEWAY_SSH_POOL_IDLE_TTL` | `float` (`0..86400`) | `300.0` | Idle SSH connection pool TTL in seconds (`0` disables pooling) |
| `gateway_cprid_concurrency` | `ARODONATA_GATEWAY_CPRID_CONCURRENCY` | `int` (`0..16`) | `0` | Independent CPRID `run-script` semaphore (`0` inherits `route_collect_concurrency`) |
| `gateway_gexec_timeout` | `ARODONATA_GATEWAY_GEXEC_TIMEOUT` | `int` (`5..600`) | `30` | Default `-x <seconds>` timeout passed to Scalable Platform `gexec` |


---

## Configuration — Multi-Server Topology & Auth

*(source: `docs/configuration/multi-server.md`)*

# Multi-Server Topology & Authentication Modes

Arodonata v2 natively manages multiple Check Point Security Management Servers (SMS) and Multi-Domain Security Management (MDSM) clusters within a single `ArodonataClient` instance.

## 1. Positional Multi-Server Configuration

Configure multiple servers by providing comma-separated lists (or JSON arrays) in `ARODONATA_MGMT_NAMES` and `ARODONATA_MGMT_SERVERS`:

```ini
ARODONATA_MGMT_NAMES=mdsm-eu,mdsm-us,sms-dmz
ARODONATA_MGMT_SERVERS=10.10.1.10:443,10.20.1.10:443,[2001:db8::10]:443
ARODONATA_API_KEY_VARS=MDSM_EU_KEY,MDSM_US_KEY,SMS_DMZ_KEY

MDSM_EU_KEY=secret-api-key-eu
MDSM_US_KEY=secret-api-key-us
SMS_DMZ_KEY=secret-api-key-dmz
```

### Indirect Secret References (`ARODONATA_API_KEY_VARS`)

Using `ARODONATA_API_KEY_VARS` is recommended for production deployments so each server's secret key resides in its own dedicated secret environment variable rather than a combined comma-separated string.

## 2. Authentication Modes (`AuthMode`)

`ArodonataSettings` automatically determines `auth_mode` using strict precedence:

1. **`"api_key"` Mode**: Active when `api_keys`, `api_key`, or `api_key_vars` are provided. Counts of `mgmt_names`, `mgmt_servers`, and `api_keys` must match exactly.
2. **`"credential"` Mode**: Active when `username` and `password` are provided (and no explicit `api_keys` are set).
3. **`"dynamic"` Mode**: Active when no static credentials or API keys are configured in `ArodonataSettings`. Callers supply per-request credentials at runtime via `with client.auth_context(username=..., password=...):` or an injected `AuthProvider` port.

## 3. Runtime Credential & Attribution Contexts

In multi-tenant web backends (such as FPCR v2), a single long-lived `ArodonataClient` can execute operations under the logged-in administrator's identity using Python `contextvars`:

```python
with (
    client.auth_context(api_key=user_api_key),
    client.user_context(
        user_id="u-1042",
        username="alice@corp.example",
        session_name="fpcr-ticket-9812",
        session_description="Automated firewall rule provisioning",
    ),
):
    async with client.write_session("mdsm-eu", "Domain4") as ws:
        await client.add_object("mdsm-eu", "host", {"name": "h-srv-99", "ipv4-address": "10.10.99.1"}, domain="Domain4")
```

- **Credential Isolation in `arodonata_sid_cache`**: Shared read-only session keys incorporate an HMAC-SHA256 digest of the active credential (`auth_identity`), ensuring two different dynamic credentials never share a cached `sid`.


---

## Configuration — TLS Certificate Verification

*(source: `docs/configuration/tls-verification.md`)*

# TLS Certificate Verification (`TrustPolicy` & `TrustStore`)

Check Point Management and MDSM servers frequently use self-signed or internal CA certificates, and MDSM standby/member CMA IPs often present a certificate issued to the primary MDS hostname. Standard hostname-based TLS verification breaks on CMA IP routing, while disabling TLS verification (`verify_ssl=False`) exposes automation to man-in-the-middle attacks.

Arodonata v2 solves this with **post-handshake, pre-request SHA-256 DER certificate fingerprint verification** (`src/arodonata/adapters/checkpoint/tls.py`).

## How Verification Works

1. Before sending any HTTP request headers or Check Point credentials (`api-key` / `password` / `X-chkp-sid`) over an `aiohttp` connection, `ApiTransport` inspects the peer's raw DER certificate from `transport.get_extra_info("ssl_object").getpeercert(binary_form=True)`.
2. It computes the uppercase SHA-256 hex digest and validates it against `TrustPolicy` **before a single byte of HTTP payload leaves the socket**.
3. If the certificate does not match, the connection is aborted immediately with `CertificateMismatchError` or `UnknownServerCertificateError`.

## Trust Modes (`ARODONATA_TLS_TRUST`)

| Mode | Behavior | Recommended Use |
| --- | --- | --- |
| `"pinned"` | Strictly requires the server's SHA-256 fingerprint to exist in `ARODONATA_TLS_FINGERPRINTS` or `tls_known_hosts.json`. Rejects unknown certificates with `UnknownServerCertificateError`. | **Production** |
| `"tofu"` (default) | **Trust On First Use**: pins the certificate fingerprint to `~/.config/arodonata/tls_known_hosts.json` (with `0600` permissions and `fcntl.flock` cross-process locking on POSIX / `msvcrt` locking on Windows) on first contact, and raises `CertificateMismatchError` if it ever changes. | **Staging / CLI / Standard Deployments** |
| `"lab-memory"` | Stores TOFU pins in memory for the lifetime of the process without writing to disk. Refuses to activate unless `ARODONATA_LAB` is set or explicitly configured for tests. | **CI / Ephemeral Lab Tests** |

## Cross-IP MDSM Member Recognition

On Multi-Domain servers, `show-domains` discovers domain CMA IPs and active MDS member IPs (`active_mds_ip`) that share the same physical server certificate as the primary `mgmt_ip`.

When `TrustPolicy` connects to an MDSM member IP whose certificate SHA-256 fingerprint matches an already-trusted entry in the same management cluster, it automatically recognizes and records that `(host, port)` endpoint without failing.

## Configuring Pinned Fingerprints

You can supply pinned fingerprints via environment variable:

```ini
ARODONATA_TLS_TRUST=pinned
# Host-scoped or global comma-separated SHA-256 fingerprints:
ARODONATA_TLS_FINGERPRINTS="10.10.1.10:443=SHA256:A1B2C3...,10.20.1.10:443=SHA256:D4E5F6..."
```


---

## Development — Testing & Quality Gates

*(source: `docs/development/testing.md`)*

# Testing & Quality Gates

Arodonata v2 enforces strict offline unit test coverage, static typing, linting, OpenSpec specification validation, and an 8-bucket live Check Point MDSM integration suite.

## 1. Unified Test Runner (`./pytest.sh`)

All test execution goes through `./pytest.sh`:

```bash
# Fast offline unit tests (mandatory pre-PR quality gate; zero network access)
./pytest.sh
./pytest.sh unit

# Pass extra pytest arguments (e.g. -k or specific test file)
./pytest.sh unit tests/unit/test_mcp_server.py
```

### Live Check Point MDSM/SMS Integration Buckets (`b1`..`b8`)

Live integration tests require `.env.test`, `.env.secrets`, and an optional lab overlay `.env.lab.<ARODONATA_LAB>` (e.g., `ARODONATA_LAB=home`). They acquire a non-blocking process-wide lock (`tests/integration/run_lock.py`), probe server readiness (`lab_ready.py`), and automatically snapshot and restore mutated domains via `revert-to-revision` (`cp_revision.py`).

| Command | Bucket | Scope |
| --- | --- | --- |
| `./pytest.sh int-1` | `bucket_1` | Authentication, session lifecycle, rate limiter, cached reads, search, rulebase reads, change reports |
| `./pytest.sh int-2` | `bucket_2` | Cache build, streaming sync events (`SyncProgressEvent`), live CPCRUD (`plan` / `apply` / `inverse`) |
| `./pytest.sh int-3` | `bucket_3` | `WriteSession` + `SessionOverlay`, `publish`, `discard`, `revert-to-revision`, and `70s` login throttle recovery |
| `./pytest.sh int-4` | `bucket_4` | Multi-domain isolation (`Domain4` vs `Domain5` vs `Global`) and `CacheMode` matrix (`cache`, `smart`, `smart-fast`, `force`) |
| `./pytest.sh int-5` | `bucket_5` | Full rebuilds, 120-rule layer pagination stitching, publish matrix, and session change reports |
| `./pytest.sh int-6` | `bucket_6` | Bounded soak loop (repeated `publish` → `smart-fast` → `revert` stability cycles) |
| `./pytest.sh int-7` | `bucket_7` | Live MCP server and consolidated tool surface verification |
| `./pytest.sh int-8` | `bucket_8` | Read-only inventory, topology, and SSH/CPRID `gwexec` |
| `./pytest.sh int-inventory` | `bucket_8` | Read-only inventory and policy-tolerant smoke |
| `./pytest.sh int-ro` | `bucket_8` | All Bucket 8 read-only tests (inventory + topology + `gwexec`) |
| `./pytest.sh int-smoke-rw` | `smoke` | Fast read-write smoke (`auth` + session + CPCRUD + `publish`/`revert` + throttle retry) |
| `./pytest.sh int-full` | `b1..b7` | Full sequential integration suite |

## 2. Mandatory Pre-Commit / Pre-PR Quality Gates

```bash
# 1. Python lint and formatting
uv run ruff check .
uv run ruff format --check .

# 2. Strict MyPy type checking (Python 3.13)
uv run mypy src

# 3. Offline unit test suite
./pytest.sh unit

# 4. Markdown linting
npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix

# 5. OpenSpec specification validation
openspec validate --specs --no-interactive
```

## 3. API Request-Contract Gate (`arodonata.testing`)

`FileReplayApiMock` validates every incoming request against the bundled versioned Check Point Management API schema via `ApiContractChecker` (using `MOCK_EXTENSION_COMMANDS` for emulator-only helper commands and `CONTRACT_WAIVERS` for documented schema exceptions).

Hand-written `ApiPort` test doubles in unit tests should be wrapped with `ContractCheckingApiPort` (or the `contract_checked` pytest fixture in `tests/conftest.py`), which records schema violations, raises `ApiContractViolationError`, and fails the test at teardown even if SDK error handling catches the exception:

```python
import asyncio
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import ApiContractChecker, ContractCheckingApiPort


class MyDouble:
    async def api_call(self, mgmt_name, command, payload=None, **_kwargs):
        return ApiCallResult(success=True, status_code=200, data={"sid": "ok"})


async def main() -> None:
    checker = ApiContractChecker(api_version="v2.2")
    wrapped = ContractCheckingApiPort(MyDouble(), checker=checker)
    res = await wrapped.api_call("mds1", "login", {"user": "admin", "password": "secret"})
    assert res.success


asyncio.run(main())
```

## 4. Property-Based Testing (`tests/property/`)

Property-based tests use `hypothesis` (`MPL-2.0`, installed strictly in `[dependency-groups].dev`) and live in `tests/property/` under `@pytest.mark.property`. They are part of the default zero-network unit gate (`./pytest.sh` / `./pytest.sh unit`) and coverage gate (`./pytest.sh cov`).

### Hypothesis Profiles & Replay

`tests/conftest.py` registers three Hypothesis profiles:

- `default` (local runs): `deadline=None`, `max_examples=30`, `print_blob=True`.
- `ci` (selected automatically when `CI` is set and `HYPOTHESIS_PROFILE` is unset): derandomized, `database=None`, `deadline=None`, `max_examples=30`, `print_blob=True`, ensuring identical inputs across repeated runs on the same commit.
- `thorough` (opt-in soak): `deadline=None`, `max_examples=300` (10x default), `print_blob=True`.

Run commands:

```bash
# Default property suite
uv run pytest tests/property

# Thorough randomized profile (10x examples per property)
HYPOTHESIS_PROFILE=thorough uv run pytest tests/property

# Deterministic CI profile
CI=true uv run pytest tests/property
```

When a property fails, Hypothesis prints the minimal shrunk example alongside an `@reproduce_failure(...)` decorator line that can be pasted onto the test locally to replay that exact counterexample.

Measured default-profile wall time for the full `tests/property/` suite (`23` tests at `max_examples=30`): `~30.3s` (within the `60s` local gate budget).

### Findings Policy

When a property reveals a defect in existing code:

1. Defects confined to the mapper, validator, or scrub helper under test are fixed immediately with the property kept as the regression test.
2. Wider architectural or multi-module defects outside the immediate scope are documented in `BACKLOG.md` with their minimal failing input and tracked under `@pytest.mark.xfail(strict=True, reason="BACKLOG: ...")` so the test turns red automatically once fixed.

## 5. Server Profiles & Quirk Matrix (`tests/unit/test_server_profile_matrix.py`)

`arodonata.testing` ships composable server-kind and quirk profiles (`src/arodonata/testing/profiles.py`) that drive `FileReplayApiMock(profile=...)` without subclasses:

- `MDSM_DEFAULT` (`ServerKind.MDS`, `v2.2`): Default multi-domain management behavior (byte-identical baseline).
- `STANDALONE_SMS` (`ServerKind.SMS`, `v2.2`): Rejects `domain` on `login`, serves empty `show-domains`, and rejects MDS-only commands (`show-global-domain`, `show-mdss`, global assignments). Modeled offline per `EA-S1`–`EA-S3` (`unverified`).
- `STANDALONE_SMS_NO_SHOW_DOMAINS` (`ServerKind.SMS`, quirk `SMS_SHOW_DOMAINS_NOT_FOUND`): Returns `generic_err_command_not_found` (`404`) on `show-domains`.
- `MDSM_NO_SHOW_OBJECTS` (`ServerKind.MDS`, `v1.9`, quirk `NO_UNIVERSAL_SHOW_OBJECTS`): Rejects universal `show-objects` with `generic_err_command_not_recognized`, exercising type-scoped CPCRUD/sync fallbacks.
- `MDSM_R82_CHANGES` (`ServerKind.MDS`, `v2.2`, quirk `WRAPPED_SHOW_CHANGES`): Emits R82+ `new-object` / `old-object` wrapped `show-changes` items directly under `changes[i]` without `.operations`.

Run the profile matrix (`28` checks covering `ALL_PROFILES`, `~6.2s`):

```bash
uv run pytest tests/unit/test_server_profile_matrix.py
```

### Adding a New Server Quirk

1. Register an `EA-*` assumption entry in `openspec/external-assumptions.yaml` naming the quirk in its `quirks` list (`status: unverified` unless already proved by schema or an existing integration test).
2. Add the new member to `ServerQuirk` and define or update a named `ServerProfile` in `ALL_PROFILES` (`src/arodonata/testing/profiles.py`), hooking its behavior in `apply_profile_gate()` or the replay emulator handler.
3. Add or extend scenario tests in `tests/unit/test_server_profile_matrix.py`; the meta-test fails if any `ALL_PROFILES` entry lacks matrix coverage.

## 6. External Assumptions Registry (`openspec/external-assumptions.yaml`)

Every assumption about live Check Point server behavior that specs, quirks docs, or mock profiles rely on is recorded in `openspec/external-assumptions.yaml` and validated by `scripts/check_external_assumptions.py` (`REQ-ITEST-042`):

- **Statuses**: `schema-verified` (proved against bundled `ApiReferenceEngine` metadata), `live-verified` (citing an existing test node under `tests/integration/`), or `unverified` (paired with `none: true` and an explanatory `note`).
- **Evidence kinds**: `schema` (`command`, `versions`, `present_fields` / `absent_fields` / `required_fields`), `live` (`tests/integration/<bucket>/test_*.py::test_*`), or `none` with `note`.
- **Author workflow**: Active OpenSpec `design.md` files MUST include `## External Assumptions` (either an assumption table tied to `openspec/external-assumptions.yaml`, or `None – this change relies on no Check Point server behavior.`). Every `unverified` ID relied on by an active change MUST be named in that change's `tasks.md`.

```bash
# Enforce all registry, schema, live-node, quirk, and active-change rules
uv run python scripts/check_external_assumptions.py

# Print findings without failing (useful when auditing drafts)
uv run python scripts/check_external_assumptions.py --report-only
```

## 7. Class Contracts, ADRs & Adversarial Checklist (`scripts/check_contracts.py`)

Core services declare their boundaries, public methods, invariants, and external assumptions in `openspec/contracts/*.yaml` (`LoginCoordinator`, `GatewayExecutionService`, `CPCRUDService`), and durable architectural decisions live in `docs/adr/ADR-NNN-<slug>.md` (see `docs/adr/README.md` for the four-question ADR trigger and template).

- **Invariant traceability**: Every `INV-<COMP>-NNN` declared in a contract MUST be linked to at least one test via `@pytest.mark.invariant("INV-...")` (registered in `pyproject.toml`), with no baseline. Unknown marker IDs also fail.
- **Boundary & reference checks**: `scripts/check_contracts.py` AST-verifies symbol/method existence, `forbidden_imports` at any scope, `EA-*` references in `openspec/external-assumptions.yaml`, `ADR-*` references in `docs/adr/`, and ADR metadata (`Status`, `Date`, `Related`, non-empty `## Rejected Alternatives`, valid `Superseded by ADR-NNN`).
- **Adversarial Checklist**: Active change `design.md` files MUST carry the five-axis `## Adversarial Checklist` right after `## External Assumptions`; `scripts/check_external_assumptions.py` verifies all five axes and resolves every `ADR-NNN` cited in `ADR Trigger`.
- **Pre-merge review**: Before squash-merging, run [PR Validator Checklist](pr-validator-checklist.md) in a clean context.

```bash
uv run python scripts/check_contracts.py
```


---

## Guides — Enterprise Replay Mock Server

*(source: `docs/guides/enterprise-replay-mock-server.md`)*

# Enterprise Raw-Replay Dataset & Standalone HTTPS Mock Server

`arodonata.testing` provides a deterministic, enterprise-scale raw Check Point Management API and Gateway CLI fixture dataset (`tests/fixtures/enterprise_raw_dataset/`), in-memory replay adapters (`FileReplayApiMock`, `FileReplayCliMock`), and a standalone/embeddable HTTPS server (`CheckPointReplayHttpServer`).

This allows downstream applications such as **MMP** and **FPCR** to point `ArodonataClient` at `localhost:443` (or any custom `host:port`) and receive 10 MDSM domains, 315 policy-enforcing gateways, 2,950+ objects (including 7-level nested groups), 1,050+ access rules, 120 NAT rules, and live gateway CLI routes via real HTTPS without requiring physical Check Point appliances or waiting for artificial rate limits / login throttling.

> **Practical Test Scenarios**: Looking for concrete source/destination IP flows across multiple gateways, pre-existing object/service reuse examples for `Evidence` verification, and planted topology discrepancies in **FPCR v2**? See [Mock Testing Scenarios & Rule Creation Guide](mock-testing-scenarios.md).

## 1. Enterprise Dataset Overview (`tests/fixtures/enterprise_raw_dataset/`)

Generated deterministically with `DEFAULT_SEED = 20261108` (`DATASET_VERSION = "1.5.6"`) via `ensure_enterprise_raw_dataset()`:

- **Domains (10 total)**: 9 user domains (`Branch`, `Regional`, `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`, `DC_Pod`, `DB_Seg`, `Partner_DMZ`) plus `Global`.
- **Gateways & Assets (341 total assets / 315 policy-enforcing gateways, 325 CLI routing targets)**:
  - Simple gateways (`simple-gateway`), clusters (`simple-cluster` / `CpmiGatewayCluster` with `cluster-member` nodes), VSX physical chassis (`vsx-cluster` / `CpmiVsxNetobj` / `CpmiVsxSlotObj`), and VSX Virtual Systems (`virtual-system` / `CpmiVsNetobj` / `CpmiVsSlotObj`) distributed heterogeneously across every user domain (`Branch` through `Partner_DMZ`), including 15+ cross-domain VSX Virtual Systems.
  - Covers all Check Point interface topology representations (`interfaces`, `interfaces_installed`, `leads-to-internet`, `leads-to-specific-network`, `anti-spoofing-settings`, `routes_installed`).
- **Network & Service Objects (2,951 network objects, 210 services)**:
  - Hosts, networks, address ranges, DNS domains, and nested object groups up to 7 levels deep (`G_L1_*` through `G_L7_*`).
- **Policy Packages & Rulebases (1,050 access rules, 120 NAT rules)**:
  - Ordered access layers, sections, inline layers, `Global` placeholder rules, and NAT rulebases across all domains.
- **Raw Gateway CLI Routing Outputs (`cli/` & `tasks/`) & Built-In Operational CLI Fixtures**:
  - `vsx stat -l`, `ip -4 route show`, and `clish -c "show route"` covering `kernel`/`C`, `static`/`S`, `bgp`/`B`, `ospf`/`O`, `routed`/`R`, `I` IS-IS, ECMP, and cluster member drift.
  - Base64-encoded `run-script` / `show-task` payloads (`tasks/<node>__vs_<vsid>.json`) for `cprid` fallback testing.
  - Unified 6-tier SSH/CPRID command resolution (`resolve_cli_command_output` in `_cli_hooks.py`): runtime `cli-override` > LIFO CLI hooks > legacy memory overrides > M2 command-keyed disk fixtures > built-in standard Check Point CLI responder (`fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, `clish -c "show configuration"` with R81.20 vs R82/R82.20 syntax, SHA-256 hardware identity, multi-SGM `[1_01]`/`[1_02]`, and VSX `vsenv` blocks; plus the R82.10/R82.20 VPN responders `vpn tu tlist` (`|`-bordered Connected tunnel tables with deterministic Peer/SPI alignment and ClusterXL Active `In Stat:`/`Out Stat:` vs Standby stat-line omission), `fw tab -t <table> [-s]` (whitespace-delimited `localhost <table> <id> <vals> <peak> <slinks>` rows without `#VALS =`, silent `RC=0` for `ike2sas`, `RC=1` for unknown tables), and `cpstat vpn -f IKE|ipsec` (strict case-sensitive flavors; wrong-case, `remote_access`, and missing `-f` fail closed with `RC=1`)) > legacy disk/`tasks/` fixtures.
- **PQC, HTTPS Inspection, VPN Communities, and PKI Fixtures (Dataset v1.4.0 – v1.5.6)**:
  - Populates `show-https-layers`, `show-https-rulebase`, `show-multiple-key-exchanges-objects` (classical DH + hybrid `kyber-768`/`kyber-1024`), `show-vpn-communities-meshed`/`star`/`remote-access` (including R82.20 nested `"encryption"` on `vpn-community-remote-access` and populated `multiple-key-exchanges` with `use-multiple-key-exchanges: false` on even-domain `vpn-community-star`), `show-trusted-cas`, `show-external-trusted-cas`, `show-opsec-trusted-cas`, and `show-interoperable-devices` with full pagination, `details-level`, `filter`, singular 404 lookups, `v1.9` vs `v2.2` contract gating, `where-used`, and delete referential integrity.
  - Dataset `v1.5.6` ships 19 VPN communities (9 meshed, 6 star, 4 remote access) covering the full downstream PQC VPN classification spectrum: the 12 original communities (4 `VPN_Meshed_<dom>_PQC`, 4 `VPN_Star_<dom>_Hub`, 4 `VPN_RemoteAccess_<dom>`) plus 7 additive communities – 4 quantum-safe ready `VPN_Meshed_<dom>_PQC_Ready` (ML-KEM-ready members with active `uid-mke-<dom>-pqc1024` refs and no external peers), `VPN_Star_Perimeter_QSKE_Off` (QSKE explicitly disabled), `VPN_Star_Branch_Kyber_Draft` (R82 Kyber-768 draft members, no MKE configured), and `VPN_Meshed_DC_Pod_Unused_Legacy` (explicit empty `gateways: []` retaining 3DES/SHA1/DH-group-2 and IKEv1 hygiene blockers).

## 2. Running the Standalone HTTPS Mock Server for MMP / FPCR

Start the HTTPS mock server from the command line:

```bash
# Run on localhost:8443 (unprivileged)
uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443

# Or bind to port 443 for applications configured with default HTTPS port
sudo uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 443
```

When started, the server automatically:

1. Generates a self-signed RSA-2048 TLS certificate and prints its SHA-256 fingerprint (`SHA256:...`).
2. Tracks `X-chkp-sid -> domain` mappings created during `POST /web_api/login` (`{"domain": "..."}`) so subsequent domain-scoped `POST /web_api/<command>` calls are routed to the right CMA domain dataset.
3. Rewrites CMA and MDS `ipv4-address` entries in `/web_api/show-domains`, `/web_api/show-global-domain`, and `/web_api/show-mdss` to the mock server's bound host (`127.0.0.1` / `localhost`), so multi-domain `ArodonataClient` connections stay on the local mock server.

### Connecting `ArodonataClient` (or MMP / FPCR) to the Mock Server

```python
from arodonata import ArodonataClient, ArodonataSettings

settings = ArodonataSettings(
    database_url="sqlite+aiosqlite:////tmp/arodonata_mock.sqlite",
    mgmt_name="mds",
    mgmt_ip="127.0.0.1",
    mgmt_port=8443,
    api_key="mock-key",
    tls_trust="tofu",
    tls_known_hosts_path="/tmp/mock_known_hosts",
)

async with ArodonataClient(settings=settings) as client:
    domains = await client.get_domains(mgmt_name="mds", include_global=True)
    await client.topology_service.refresh_topology(mgmt_name="mds", collect_routes=True)
    hops = await client.topology_service.find_affected_gateways(
        sources=["10.11.1.25"],
        destinations=["10.220.77.50"],
        mgmt_name="mds",
        cache_mode="cache",
    )
```

## 3. Using `FileReplayApiMock` and `FileReplayCliMock` in Automated Tests

For fast, zero-socket unit and scale tests, inject `FileReplayApiMock` (`ApiPort`) and `FileReplayCliMock` (`GatewayCliPort`) directly into `ArodonataClient`:

```python
from arodonata import ArodonataClient, ArodonataSettings
from arodonata.testing import FileReplayApiMock, FileReplayCliMock

cli_mock = FileReplayCliMock()
api_mock = FileReplayApiMock(cli_mock=cli_mock)
settings = ArodonataSettings(
    database_url="sqlite+aiosqlite:///:memory:",
    mgmt_name="mds",
    mgmt_ip="127.0.0.1",
    mgmt_port=8443,
    api_key="mock-key",
)

async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=cli_mock) as client:
    await client.topology_service.refresh_topology(mgmt_name="mds", collect_routes=True)
```

## Stateful Session Isolation, CRUD, and MDSM Emulation

Both `FileReplayApiMock` and `CheckPointReplayHttpServer` emulate stateful Check Point Management & MDSM behavior on top of the loaded dataset:

- **Per-`sid` Staging Overlays & Session Lifecycle**: Sessions opened via `login`, `/web_api/login`, or `create_dedicated_session` receive an isolated copy-on-write staging overlay and acquire per-object UID locks on modification. Supports `read-only` sessions, `set-session`, `take-over-session` (including disconnecting the prior active SID), `switch-session`, `discard`, `logout` / `logout_sid`, `publish` (with conflict-checked rebase fallback and post-publish work-session rotation), `show-session`, `show-sessions`, `show-last-published-session`, and `show-changes`.
- **Stateful Object, Service, Group & Rule CRUD**: Supports `show-*` / `add-*` / `set-*` / `delete-*` for `host`, `network`, `address-range`, `dns-domain`, `application-site`, `group`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, `service-other`, `service-group`, `access-rule`, `access-section`, `access-layer` (including inline layers), `https-rule`, `threat-rule`, `nat-rule`, `nat-section`, plus `show-https-rulebase`, `show-threat-rulebase`, `verify-policy`, `install-policy`, `show-unused-objects`, and `delete-unused-objects`.
- **Referential Integrity & Consistency**: Enforces Check Point deletion blocking (`generic_err_object_cannot_be_deleted` with `blocking-errors`) whenever an object or group is referenced by groups, Access rules, or NAT rules, and keeps `where-used`, `show-objects`, `show-object`, and `objects-dictionary` synchronized after every change.
- **MDSM `Global` Read/Write Protection**: `Global` objects and groups are visible across local user domains (`show-object`, `show-objects`, `where-used`, `show-access-rulebase`), while local-domain `set-*` / `delete-*` calls targeting `Global` entities are rejected with `generic_err_object_read_only`. Also supports `show-global-assignments`, `show-global-assignment`, `assign-global-assignment`, and `assign-global-policy`.
- **Stateful Script Repository & `run-script` Permissions**: Supports per-domain `add-repository-script`, `show-repository-script`, `show-repository-scripts`, `set-repository-script`, and `delete-repository-script` (isolated in uncommitted `WorkSession` overlays until `publish`), `script-type="repository"` execution with positional `args`, `read-only` session rejection, configurable `allow_one_time_script` / `allow_repository_script` boolean toggles, and the `manage_repository_scripts` RBAC mode (`"write"`, `"read"`, or `"none"`).

## Fast Snapshot/Restore, Test Control Endpoints, and Call-Log Assertions

### In-Memory Snapshot & Reset (`ReplayStateSnapshot`)

Use `snapshot_state()` and `restore_state(snapshot)` on either `FileReplayApiMock` or `CheckPointReplayHttpServer` to isolate multi-step E2E scenarios in milliseconds without regenerating disk fixtures (capturing domain data, sessions, locks, tasks, global assignments, and `FileReplayCliMock` overrides), or call `reset()` to return to the baseline fixture state.

### Opt-In HTTP Test-Control Endpoints (`--enable-test-control`)

Programmatic `CheckPointReplayHttpServer(..., enable_test_control=True)` (default `False` in both the constructor and CLI; opt-in via `--enable-test-control`, optionally with `--test-control-token`) requires authentication on all control endpoints via `X-Arodonata-Test-Token: <server.test_control_token>` (an active `X-chkp-sid` header is accepted only when the server was started without an explicit `--test-control-token`/`test_control_token`), and exposes:

- `POST /__testing__/reset`: Resets all server state back to dataset baseline.
- `POST /__testing__/snapshot`: Saves a named snapshot (`{"name": "..."}`, defaults to `"default"`).
- `POST /__testing__/restore`: Restores a named snapshot (`{"name": "..."}`, defaults to `"default"`).
- `GET /__testing__/call-log`: Returns the SID-redacted `api_mock.call_log`.

### SID-Safe `call_log` & Assertion Helpers

`FileReplayApiMock.call_log` redacts raw SIDs, passwords, and API keys while recording non-secret `mgmt_name`, `domain`, `command`, `is_mutating`, `sid_ref`, `session_uid`, `read_only_session`, `payload`, `payload_summary`, `status_code`, `success`, and `error_code`. Built-in helpers:

- `get_calls(domain=..., command=..., mutating_only=...)`
- `assert_no_global_mutations()`
- `assert_no_full_object_scans(...)`
- `assert_command_called(command, domain=..., times=...)`
- `assert_command_not_called(command, domain=...)`

## Consumer Testing Kit & Port Conformance Suite

Downstream repositories can exercise a real `ArodonataClient` backed by `FileReplayApiMock`, in-memory SQLite, and `enforce_api_contract=True` in three lines:

```python
from arodonata.testing import MDSM_DEFAULT, replay_client

async with replay_client(
    profile=MDSM_DEFAULT,
    command_overrides={"show-api-versions": lambda ctx: {"current-version": "2.2"}},
) as client:
    domains = await client.get_domains("mds")
```

- Use `make_replay_client(...)` for synchronous DI factories (`CPExecutionManager`) or `async with make_replay_client(...) as client:`.
- Use `mock.register_command_override(command, handler)`, `mock.clear_command_overrides()`, and `mock.seed_domain_object(domain, collection_command, obj)` instead of mutating `_domain_data` or subclassing `FileReplayApiMock` (overrides run strictly after `ApiContractChecker` and isolate cleanly across `snapshot_state()`, `restore_state()`, and `reset()`).
- Validate third-party hexagonal port adapters with `assert_gateway_transport_port_conformance(...)` and `assert_ssh_host_key_verifier_conformance(...)` from `arodonata.testing`.

## Standalone `arodonata-mock` CLI, Profiles, Overlays & Runtime Control (Wave M1)

Install the standalone `[mock]` extra (`pip install 'arodonata[mock]'` or `uvx --from 'arodonata[mock]' arodonata-mock`) or build `Dockerfile.mock` to run the HTTPS replay server without writing Python code:

```bash
# List available server and transport profiles
arodonata-mock --list-profiles

# Start with a composite profile, dataset overlays, and a CLI-only MockExtension
arodonata-mock \
  --host 127.0.0.1 \
  --port 8443 \
  --profile mdsm_cprid_only \
  --overlay-dir ./fixtures/overlay-base \
  --overlay-dir ./fixtures/overlay-rma \
  --extension my_pkg.mock_ext:build_extension \
  --enable-test-control \
  --test-control-token "$MOCK_TEST_TOKEN"
```

### Transport Profiles & Named Registry

`arodonata.testing` decouples SSH/CPRID transport and script-RBAC presets (`TransportProfile`: `hybrid`, `cprid_only`, `cprid_repo_only`, `ssh_only`) from Check Point API quirks (`ServerProfile` / `ALL_PROFILES`). Composite presets (`mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`) and all 5 base profiles resolve via `get_profile(name)` / `list_profiles()` and `get_transport_profile(name)` / `list_transport_profiles()`.

### Declarative Dataset Overlays (`overlay_dirs`)

Pass `overlay_dirs=[...]` (or repeatable `--overlay-dir`) to layer JSON fixtures and `cli/` outputs in memory without mutating `dataset_dir` on disk. Overlays support new domains, new schema-valid `show-*.json` files, collection upsert + `{"__delete__": true}` tombstones (recomputing `from`/`to`/`total`), detail/rulebase deep merges + `{"__replace__": true}`, layered `cli/` resolution (including M2 command-keyed `<node>__sgm_<sgm>__vs_<vsid>__cmd_<key>.txt` fixtures), and optional `logs/` path recording (`mock.logs_dirs`).

### Composable Hooks, `MockExtension`, and `/__testing__/*` Control Endpoints

- **API middleware hooks**: `mock.register_api_hook(handler, commands=...)` composes in LIFO order via `ctx.call_default()`, strictly after `ApiContractChecker` (when `enforce_api_contract=True`) and runtime fault rules.
- **Unified SSH/CPRID CLI hooks**: `cli_mock.register_cli_command_handler(...)` and `cli_mock.set_command_override(...)` share deterministic precedence across SSH and CPRID (`cli-override` > CLI hooks > legacy overrides > M2 disk fixtures > legacy disk/`tasks/` fixtures).
- **Authenticated runtime control (`enable_test_control=True`)**: `POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, and `POST /__testing__/seed` mutate runtime state in memory with full `snapshot_state()` / `restore_state()` / `reset()` isolation.

## 5. Stateful `show-logs` Emulator, HTTPS Inspection & VPN IKE PQC Logs & `logs/` Overlays (Dataset v1.5.6)

`FileReplayApiMock` and `CheckPointReplayHttpServer` emulate Check Point Management API `show-logs` synchronously across `v1.9`..`v2.2` with strict `NewQueryRequest` / `TopRequest` validation, safe recursive-descent SmartConsole filter parsing (`()` > `NOT` > explicit/implicit `AND` > `OR`, `*` wildcards, max 256 tokens / depth 16), bounded 256-entry LRU `query-id` cursor pagination, domain / `System Data` / `standalone_sms` scoping, and reverse-chronological ordering:

- **Built-in v1.5.6 log fixtures (`logs/<domain>.json`, 176 entries)**: Stored with deterministic `relative_age_seconds` offsets (no wall-clock timestamps on disk) and materialized at query time into `{"iso-8601": "...Z", "posix": <ms>}`. The 4 PQC-active domains (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) include:
  - All 4 asymmetric HTTPS Inspection dual-leg postures (`both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, `both_legs_classical` [TLSv1.3 & TLSv1.2]) using R82.20 SmartLog fields (`client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`, `type: "Connection"` for `Inspect` and TLS-failure entries, `type: "Session"` for `Bypass` entries, and `type: "Control"` for control records so `blade:"HTTPS Inspection" AND NOT type:Control` filters them cleanly; `48` total HTTPS Inspection logs).
  - 20 deterministic canonical R82.20 `blade: "VPN"` IKE negotiation records (`5` per PQC-active domain: a 3-record hybrid PQC tunnel and a 2-record classical IKEv2 tunnel emitting `vpn_feature_name: "IKE"`, `action: "Key Install"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` [`ENC:`/`INTEG:`/`KE:`/`AKE1: ML-KEM 1024.`], IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier`, and `srckeyid`/`dstkeyid` + `ike_ids` on Auth, while `blade:"IPsec VPN"` returns `0` and `blade:"VPN-1 & FireWall-1"` Encrypt/Decrypt records remain intact; `total_vpn_ike_logs: 20`). ClusterXL Active-Up fidelity (Dataset `v1.5.6`, `EA-049`): the 3 Perimeter PQC records carry the active cluster-member hostname `orig: "perim-edge-1a"` instead of the parent `perim-edge-cluster` object name, and their `srckeyid`/`dstkeyid` align with the built-in `vpn tu tlist` responder SPIs (`0x0211aa01`/`0x0222bb01`) for the same domain.
  - Firewall, `VPN-1 & FireWall-1`, IPS, Application Control, and Audit logs (`18` total Audit logs) cross-referenced to real policy-enforcing gateways and dataset rules.
- **Paginated plural gateway & cluster reads (`show-simple-gateways`, `show-simple-clusters`)**: Supported across `v1.9`..`v2.2` with `limit`, `offset`, `details-level` (`uid`/`standard`/`full`), `filter`, `order` (`ASC`/`DESC` by `name`), `overlay_dirs`, `seed_domain_object`, and `patch_gateway_attributes`.
- **Declarative `logs/` overlays**: Place `logs/<domain>.json` or `logs/all.json` inside any `overlay_dirs` directory using either a JSON list `[...]` (append/upsert by `id`) or `{"logs": [...], "__replace__": true}` (replace lower layers for that domain). Explicit `"time"` fields are preserved verbatim while participating in time-window filtering.
- **Programmatic & HTTP seeding**: Use `mock.seed_logs(domain, entries, replace=False)` and `mock.set_log_reference_time("2026-12-16T15:00:00Z")` in Python, or `POST /__testing__/seed` with `{"domain": "Branch", "logs": [...], "replace": false, "reference_time": "2026-12-16T15:00:00Z"}` behind `enable_test_control=True` and `X-Arodonata-Test-Token`. All log state, active cursors, and `reference_time` are isolated across `snapshot_state()`, `restore_state()`, and `reset()`.


---

## Guides — Mock Testing Scenarios

*(source: `docs/guides/mock-testing-scenarios.md`)*

# Mock Testing Scenarios & Rule Creation Guide

Practical scenarios for testing multi-gateway rule provisioning, pre-existing object/service reuse in change evidence, and static-vs-route topology discrepancy audits against the deterministic `arodonata` enterprise replay dataset (`DATASET_VERSION = "1.2.0"`, `DEFAULT_SEED = 20261108`) and **FPCR v2**.

> **Reference Server Guide**: For standalone HTTPS mock server options, in-memory snapshots (`ReplayStateSnapshot`), and `/__testing__/*` endpoints, see [Enterprise Raw-Replay Dataset & Standalone HTTPS Mock Server](enterprise-replay-mock-server.md).

## 1. Quick Start

### Standalone `arodonata` HTTPS Mock Server

```bash
uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443
```

### Full FPCR v2 Mock Environment

From the `FPCR_v2` repository root, launch the isolated `fpcr_mock` PostgreSQL database, background `arodonata.testing.mock_server` (`https://127.0.0.1:8443/web_api`, `ARODONATA_MOCK_CLI=true`), and FastAPI + React WebUI:

```bash
./run_fa_mock.sh
```

- **WebUI**: `http://localhost:8080`
- **API Docs**: `http://localhost:8080/docs`
- **Credentials**: Sign in as `admin`, `eng1`..`eng4`, or `AntonR` with any non-empty password. To test Four-Eyes approval end-to-end, stage the change as `eng1` and approve/publish as `eng2`.

## 2. Multi-Gateway Traffic Flows (Source -> Destination Examples)

Use these IP pairs to exercise multi-domain, multi-gateway path prediction in `ArodonataClient.topology_service.find_affected_gateways(...)` and **FPCR v2** (`Predict Gateways` / `fan_out_multi_gateway`).

| Scenario | Source(s) | Destination(s) | `arodonata` Gateways Matched | `FPCR_v2` Prediction Behavior |
| --- | --- | --- | --- | --- |
| **Flow A: 9-Hop Cross-Domain Chain** (`Branch` -> `DB_Seg`) | `10.11.1.10`, `10.11.1.0/24`, `10.11.1.100-10.11.1.199`, or `10.11.1.77` | `10.220.77.0/24` or `10.220.77.88` | **10 gateways** static-only / **11** with routes across **8 domains** | **Primary (4 leaf domains / 5 gateways)**: `Branch`, `Regional`, `DC_Pod`, `DB_Seg`. **Superseded supernets (4 transit domains, expandable in UI)**: `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`. |
| **Flow B: Direct `/16` Transit Core Flow** (no `/24` leaf overlap) | `10.11.200.10` | `10.220.200.50` | **5 gateways** static-only / **6** with routes across `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine` | **Primary**: `WAN_Core`, `Perimeter`, `Transit` (plus `DC_Spine` when routes are loaded), because no narrower `/24` leaf supersedes the `/16` transit networks. |
| **Flow C: Branch to Partner Extranet** (`Branch` -> `Partner_DMZ`) | `10.11.1.10` (or `10.12.1.25` VoIP with routes) | `172.30.1.50` | **9 gateways** across `Branch`, `Regional`, `WAN_Core`, `Perimeter`, `Transit`, `Partner_DMZ` (or **4 gateways** for `10.12.1.25` with routes) | **Primary**: `Branch`, `Regional`, `Partner_DMZ` (plus `lpm-matryoshka-gw` / `/16` transit entries shown under superseded/broad exclusions). |

### Hop-by-Hop Breakdown of Flow A (`10.11.1.x` -> `10.220.77.x`)

1. **`Branch`** -> `br-spb-gw-01` (`Branch_Standard_Pkg` / `Branch_Standard_Pkg Network`): `eth1` (`10.11.1.0/24`, internal) -> `eth0` (external).
2. **`Regional`** -> `reg-nw-cluster` (`Regional_Hub_Pkg` / `Regional_Hub_Pkg Network`): `eth1` (7-level nested group `G_Reg_NW_L1_Root` -> ... -> `G_Reg_NW_L7_Leaf`) -> `eth0`.
3. **`WAN_Core`** -> `wan-core-ecmp-a`, `wan-core-ecmp-b` (active ECMP), and `wan-core-bgp-standby` (`WAN_Core_Transit_Pkg` / `WAN_Core_Transit_Pkg Network`): `/16` transit `10.11.0.0/16` -> `10.220.0.0/16`.
4. **`Perimeter`** -> `perim-edge-cluster` (`Perimeter_Edge_Pkg` / `Perimeter_Edge_Pkg Network`): Global groups `G_Global_Branch_Supernet` -> `G_Global_DC_Supernet`.
5. **`Transit`** -> `ix-transit-gw-01` (`Transit_Interconnect_Pkg` / `Transit_Interconnect_Pkg Network`): `eth1` (`N_Transit_West_10_11`) -> `eth2` (`N_Transit_East_10_220`).
6. **`DC_Spine`** -> `dc-vsx-spine-vs01` (`DC_Spine_VS_Pkg` / `DC_Spine_VS_Pkg Network`): VSX `vsid=1` on `dc-vsx-chassis-01` (matched when `vs_static_route` / CLI routes are present).
7. **`DC_Pod`** -> `dc-vs-tier1-web` (`vsid=11`) and `dc-vs-tier2-app` (dynamic `vsid=12` resolved via `vsx stat -l`) (`DC_Pod_Tier_Pkg` / `DC_Pod_Tier_Pkg Network`).
8. **`DB_Seg`** -> `db-seg-internal-fw-01` (`DB_Vault_Seg_Pkg` / `DB_Vault_Seg_Pkg Network`): internal-only firewall (`eth1` `G_DB_Allowed_Clients` -> `eth2` `10.220.77.0/24`).

> **Tip**: In **FPCR v2** `Predict Gateways`, Flow A explicitly passes `min_internal_prefix_len=16` (the SDK default on `find_affected_gateways()` is `None`) to select the narrow `/24` leaf domains (`Branch`, `Regional`, `DC_Pod`, `DB_Seg`) as **Primary** targets and place the `/16` transit core domains (`WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`) in the expandable **Superseded / Excluded** panel. Check those transit entries in the Target Proposal modal or use Flow B (`10.11.200.10` -> `10.220.200.50`) to target core gateways directly.

## 3. Reusing Pre-Existing Objects & Services in Rules & `Evidence`

With `on_ip_conflict="reuse"` (default in both `arodonata.cpcrud` and **FPCR v2**), the planner matches candidate IPs, subnets, address ranges, and services against existing local-domain and `Global` objects. When a match exists under another name, the rule references the **pre-existing Check Point object name**, and the `Object Changes` section in `Evidence` records **only newly created (`NEW`) objects**.

### Pre-Existing Dataset Objects vs Unused Values

| Object Type | Raw Value / Token | Outcome (`on_ip_conflict="reuse"`) | Resolved Object Name in Rule (`Evidence`) | Scope / Notes |
| --- | --- | --- | --- | --- |
| **Host** | `10.11.1.10` | `reuse` | `H_Branch_001_Server` | `Branch` (`10.11.<b>.10` -> `H_Branch_<b:03d>_Server`, `b=1..140`) |
| **Host** | `10.121.0.2` | `reuse` | `H_Branch_AppNode_001` | `Branch` (`10.<120+d_idx>.0.2` -> `H_<Domain>_AppNode_001` for `d_idx=1..9`) |
| **Host** | `10.253.0.1` | `reuse` | `H_Global_DNS_001` | `Global` (`10.253.0.1..80` -> `H_Global_DNS_001..080`, visible in all domains) |
| **Host (new)** | `10.11.1.77` or `10.220.77.88` | `create` | `Host_10.11.1.77` / `Host_10.220.77.88` | Not in dataset; appears as `NEW` in `Object Changes` |
| **Network** | `10.11.1.0/24` | `reuse` | `N_Branch_001_LAN` (`Branch`) / `N_Reg_Branch_001_LAN` (`Regional`) | Domain-specific `/24` LAN network |
| **Network** | `10.220.77.0/24` | `reuse` in `DC_Pod` / `create` in `Branch` | `N_DC_DB_Vault_Sub` (`DC_Pod`) / `Net_10.220.77.0_24` (`Branch`) | Demonstrates cross-domain contrast in a single multi-domain RITM |
| **Network** | `10.11.0.0/16` | `reuse` | `N_Global_All_Branches` (`Global`) / `N_WAN_Branch_Agg` (`WAN_Core`) | Also `N_Transit_West_10_11` in `Transit` |
| **Address Range** | `10.11.1.100-10.11.1.199` | `reuse` | `R_Branch_001_DHCP` | `Branch` (`b=1..30`) |
| **Address Range** | `10.161.1.10-10.161.1.50` | `reuse` | `R_Branch_Pool_001` | `Branch`; pattern `10.<160+d_idx>.<1..20>.10-50` -> `R_<Domain>_Pool_001..020` (e.g. `10.167.1.10-10.167.1.50` in `DC_Pod`, `10.168.1.10-10.168.1.50` in `DB_Seg`) |
| **Address Range (new)** | `10.11.1.210-10.11.1.220` | `create` | `IPR_10.11.1.210-10.11.1.220` | Not in dataset; appears as `NEW` in `Object Changes` |
| **Service (ICMP)** | `ICMP/8` (`icmp-type: 8`) | `reuse` | `ICMP_Branch_Echo` / `ICMP_<Domain>_Echo` | Resolves raw `ICMP/8` by ICMP type to the domain's pre-existing object name |
| **Service (TCP/UDP)** | `SVC_Branch_TCP_5432`, `SVC_Branch_UDP_53`, `G_Web_Services` | `unchanged` (by name) or `reuse` (by port when requested name differs from `TCP_<port>`) | `SVC_Branch_TCP_5432` / `SVC_<Domain>_TCP_<port>` | Pre-seeded TCP ports: `22, 53, 80, 443, 1521, 3306, 5432, 6379, 8080, 8443, 9092, 9200`; UDP: `53, 123, 161, 500, 514, 1812, 4500`. Note: `Global` also defines `TCP_<port>` and `UDP_<port>`, so raw `TCP/5432` matches `TCP_5432` as `unchanged` (still zero `NEW` objects in `Object Changes`). |
| **Service (new)** | `TCP/15432` | `create` | `TCP_15432` | Not in dataset; appears as `NEW` in `Object Changes` |

### Mixed Rule Example (FPCR v2 Rule Editor)

Enter the following in an **FPCR v2** RITM rule and run **Predict Gateways** -> **Try & Verify**:

- **Source**: `10.11.1.10, 10.121.0.2, 10.11.1.0/24, 10.11.1.100-10.11.1.199, 10.161.1.10-10.161.1.50, 10.11.1.77`
- **Destination**: `10.253.0.1, 10.220.77.0/24, 10.220.77.88`
- **Service**: `ICMP/8, SVC_Branch_TCP_5432, TCP/15432`
- **Action / Track**: `Accept` / `Log`

### Mixed Rule Example (Direct `arodonata.cpcrud` Script + Evidence Output)

```python
import asyncio
import tempfile
from pathlib import Path
from arodonata import ArodonataClient, ArodonataSettings
from arodonata.reports import RenderOptions, SessionScope
from arodonata.testing import FileReplayApiMock, FileReplayCliMock, ensure_enterprise_raw_dataset


async def main() -> None:
    dataset_dir = ensure_enterprise_raw_dataset()
    cli_mock = FileReplayCliMock(dataset_dir)
    api_mock = FileReplayApiMock(dataset_dir, cli_mock=cli_mock)

    with tempfile.TemporaryDirectory() as tmp:
        settings = ArodonataSettings(
            database_url=f"sqlite+aiosqlite:///{Path(tmp) / 'mock.sqlite'}",
            mgmt_name="mds",
            mgmt_ip="127.0.0.1",
            mgmt_port=8443,
            api_key="mock-key",
        )
        async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=cli_mock) as client:
            template = {
                "mgmt_name": "mds",
                "domains": [
                    {
                        "domain": "Branch",
                        "operations": [
                            {"operation": "add", "type": "host", "name": "Host_10.11.1.10", "ipv4-address": "10.11.1.10"},
                            {"operation": "add", "type": "host", "name": "Host_10.121.0.2", "ipv4-address": "10.121.0.2"},
                            {"operation": "add", "type": "network", "name": "Net_10.11.1.0_24", "subnet4": "10.11.1.0", "mask-length4": 24},
                            {
                                "operation": "add",
                                "type": "address-range",
                                "name": "IPR_10.11.1.100-10.11.1.199",
                                "ipv4-address-first": "10.11.1.100",
                                "ipv4-address-last": "10.11.1.199",
                            },
                            {
                                "operation": "add",
                                "type": "address-range",
                                "name": "IPR_10.161.1.10-10.161.1.50",
                                "ipv4-address-first": "10.161.1.10",
                                "ipv4-address-last": "10.161.1.50",
                            },
                            {"operation": "add", "type": "host", "name": "Host_10.11.1.77", "ipv4-address": "10.11.1.77"},
                            {"operation": "add", "type": "host", "name": "Host_10.253.0.1", "ipv4-address": "10.253.0.1"},
                            {"operation": "add", "type": "network", "name": "Net_10.220.77.0_24", "subnet4": "10.220.77.0", "mask-length4": 24},
                            {"operation": "add", "type": "host", "name": "Host_10.220.77.88", "ipv4-address": "10.220.77.88"},
                            {"operation": "add", "type": "service-icmp", "name": "ICMP_8", "icmp-type": 8},
                            {"operation": "add", "type": "service-tcp", "name": "Svc_PG_5432", "port": "5432"},
                            {"operation": "add", "type": "service-tcp", "name": "TCP_15432", "port": "15432"},
                            {
                                "operation": "add",
                                "type": "access-rule",
                                "layer": "Branch_Standard_Pkg Network",
                                "position": "top",
                                "name": "RITM0099001_Branch_to_Vault",
                                "enabled": True,
                                "source": [
                                    "Host_10.11.1.10",
                                    "Host_10.121.0.2",
                                    "Net_10.11.1.0_24",
                                    "IPR_10.11.1.100-10.11.1.199",
                                    "IPR_10.161.1.10-10.161.1.50",
                                    "Host_10.11.1.77",
                                ],
                                "destination": ["Host_10.253.0.1", "Net_10.220.77.0_24", "Host_10.220.77.88"],
                                "service": ["ICMP_8", "Svc_PG_5432", "TCP_15432"],
                                "rule_action": "Accept",
                                "track": {"type": "Log"},
                            },
                        ],
                    }
                ],
            }
            plan = await client.cpcrud.plan(template, on_ip_conflict="reuse")
            await client.cpcrud.apply(plan, no_publish=False, session_name="RITM0099001")
            last_pub = await client.api_call("mds", "show-last-published-session", {}, domain="Branch")
            chg = await client.collect_change_report(
                [SessionScope(mgmt_name="mds", domain="Branch", session_uids=[last_pub.data["uid"]])]
            )
            print(client.render_change_report(chg, formats=["markdown"], options=RenderOptions(title="Evidence: RITM0099001")).markdown)


asyncio.run(main())
```

How to verify object reuse in the resulting **Evidence** report:

- **Rule Changes table** displays the pre-existing object names in `Source`, `Destination`, and `Service` (`H_Branch_001_Server`, `H_Branch_AppNode_001`, `N_Branch_001_LAN`, `R_Branch_001_DHCP`, `R_Branch_Pool_001`, `H_Global_DNS_001`, `ICMP_Branch_Echo`, `SVC_Branch_TCP_5432`) alongside newly created objects (`Host_10.11.1.77`, `Net_10.220.77.0_24`, `Host_10.220.77.88`, `TCP_15432`).
- **Object Changes table** lists **only** the 4 `NEW` objects (`Host_10.11.1.77`, `Host_10.220.77.88`, `Net_10.220.77.0_24`, `TCP_15432`); reused hosts, networks, ranges, and services are absent from `Object Changes`.

## 4. Inspecting Topology Discrepancies in FPCR v2

### Where to View Discrepancies

1. **WebUI (`Topology Audit & Routes` — `http://localhost:8080/topology-audit`)**:
   - Open **Topology Audit & Routes** in the left navigation sidebar.
   - Views are cache-first on navigation: click **Refresh Static Topology** (if needed) and **Collect Live Routes (cprid)** in the top toolbar to pull simulated `ip -4 route show` / `clish -c "show route"` data from `FileReplayCliMock` and run reconciliation.
   - Inspect the four tabs:
     - **Static Diagnostics & Interfaces**: SmartConsole interface config, Anti-Spoofing mode, static health warnings (`not_defined`, `routing_defined_without_routes`, `anti_spoofing_detect_or_off`, `one_arm_topology`), and expandable `[+]` static vs live intervals per interface.
     - **Route vs Static Discrepancies**: Discrepancies grouped by `Domain` -> `Gateway` -> `Interface` (`stale_in_topology`, `missing_in_topology`, `interface_mismatch`, `default_route_mismatch`, `cluster_member_drift`, `resolved_by_routing`), with **Fix / Remediate** and **Add Exception** actions.
     - **Known Networks & Subnets**: Unified `(domain, gateway, interface, CIDR)` pairing table across static and live entries.
     - **Exceptions**: Saved `TopologyAnnotation` suppressions (`confirmed`, `standby_dynamic`, `ignore`, `manual`).
   - Use **Export CSV** (unified or 6 table presets) or **Export JSON** above the tabs to download the full reconciliation bundle.
2. **CLI (`fpcr domains reconcile`, run from `FPCR_v2`)**:

   ```bash
   FPCR_ENV_FILE=.env.mock uv run fpcr domains reconcile --collect-routes
   FPCR_ENV_FILE=.env.mock uv run fpcr domains reconcile -d Partner_DMZ -g partner-b2b-cluster --collect-routes
   FPCR_ENV_FILE=.env.mock uv run fpcr domains reconcile -d Transit -g anomaly-audit-gw --collect-routes
   FPCR_ENV_FILE=.env.mock uv run fpcr domains reconcile -d WAN_Core -g wan-core-bgp-standby --collect-routes
   ```

3. **REST API (`FPCR_v2`)**:
   - `GET /api/v1/domains/topology/reconcile?domain=Partner_DMZ&cache_mode=cache` (read cached report)
   - `POST /api/v1/domains/topology/reconcile` with `{"domain": "Partner_DMZ", "collect_routes": true}` (trigger live route collection and reconciliation)

### Planted Discrepancies & Diagnostics in the Mock Dataset

Across 315 policy-enforcing gateways, full reconciliation surfaces **13 static diagnostics** and **164 route-vs-static discrepancies**:

| Domain | Gateway | Interface | Code / Discrepancy Type | What It Demonstrates |
| --- | --- | --- | --- | --- |
| `Partner_DMZ` | `partner-b2b-cluster` | `eth1` | `stale_in_topology` | `172.30.2.0/24` in SmartConsole static group, absent in live routes |
| `Partner_DMZ` | `partner-b2b-cluster` | `eth1` | `interface_mismatch` | `172.30.3.0/24` declared on `eth1`, routed via `eth2` in live CLI |
| `Partner_DMZ` | `partner-b2b-cluster` | `eth1` | `missing_in_topology` | `172.30.5.0/24` (OSPF) & `172.30.10.0/24` (connected) missing from SmartConsole |
| `Partner_DMZ` | `partner-b2b-cluster` | `eth2` | `cluster_member_drift` | `172.30.6.0/24` (BGP) present only on `partner-b2b-1a`, missing on `partner-b2b-1b` |
| `Partner_DMZ` | `partner-b2b-cluster` | `eth2` | `resolved_by_routing` | `172.30.4.0/24`, `172.30.6.0/24`, `172.30.20.0/24` on `network defined by routing` |
| `Partner_DMZ` | `partner-onearm-gw-01..10` | `eth0` | `one_arm_topology` (diagnostic) | Single-interface layout relying on external fabric/PBR |
| `Transit` | `anomaly-audit-gw` | `eth0` / `eth5` | `default_route_mismatch` | `eth0` marked external, but live `0.0.0.0/0` egresses via internal `eth5` |
| `Transit` | `anomaly-audit-gw` | `eth2` / `eth3` / `eth4` | `anti_spoofing_detect_or_off`, `not_defined`, `routing_defined_without_routes` | Anti-Spoofing in `detect`, undefined topology, and dynamic routing without routes |
| `Transit` | `ix-transit-gw-02..11` | `eth1` | `missing_in_topology` | `10.81.2.0/24`..`10.81.11.0/24` (`clish` RIP routes) missing from static topology |
| `WAN_Core` | `wan-core-bgp-standby` | `eth2` | `stale_in_topology` | `10.220.0.0/16` static on `eth2`, absent from standby BGP routing table |
| `DC_Spine` | `dc-vsx-spine-vs01` | `wrp0` / `eth1.100` | `stale_in_topology` / `missing_in_topology` | `192.168.250.0/30` stale on `wrp0`; `10.220.0.0/16` BGP missing on `eth1.100` |
| `DC_Pod` | `dc-vs-tier1-web` | `eth2.11` | `missing_in_topology` | Connected `10.216.11.0/24` missing when `eth2.11` uses `specific` network |
| `DB_Seg` | `db-seg-internal-fw-01` | `eth1` | `missing_in_topology` | Connected `10.210.1.0/24` missing when `eth1` uses `specific` group |
| `Branch` | `br-spb-gw-01`, `br-reg-gw-002..140` | `eth2` | `resolved_by_routing` | `10.12.1.0/24`..`10.12.140.0/24` OSPF VoIP subnets resolved via CLI routes |

---

## Scenario 6 – Runtime Profile Switching, Fault Injection & Mid-Chain RMA Mutations

Use `enable_test_control=True` (or Python APIs on `FileReplayApiMock`) to exercise mid-scenario mutations – such as hardware RMA replacement, one-shot `429`/`503` API throttling, or temporary SIC/CPRID failures – and snap back cleanly with `snapshot_state()` / `restore_state()` / `reset()`:

1. Switch profiles or transport modes at runtime via `mock.set_profile("mdsm_cprid_repo_only", reset_sessions=True)` or `POST /__testing__/profile`.
2. Inject persistent or one-shot API/SSH/CPRID faults via `mock.configure_faults(...)` or `POST /__testing__/faults` (`api_faults` with `times`, `fail_cprid_nodes` with `count`, `fail_all_ssh`).
3. Patch gateway attributes (`hardware`, `version`, `interfaces`) or upsert domain objects via `mock.patch_gateway_attributes(...)` / `POST /__testing__/seed`, and override per-command CLI/CPRID output via `POST /__testing__/cli-override`.
4. Restore exact mid-scenario state (including remaining one-shot fault counts) with `restore_state(snapshot)`, or revert to the clean overlaid + `MockExtension` baseline with `reset()`.

## 10. Querying HTTPS Inspection PQC Logs & Paginating `show-logs`

To test downstream HTTPS Inspection PQC posture audits or log-collection pipelines offline:

1. Pin a deterministic UTC clock with `mock.set_log_reference_time("2026-12-16T15:00:00Z")` (or via `POST /__testing__/seed` with `"reference_time"`) when testing calendar-aligned windows (`today`, `yesterday`, `this-week`, `this-month`).
2. Issue `api_call("mds", "show-logs", {"new-query": {"filter": 'blade:"HTTPS Inspection" AND NOT type:Control', "time-frame": "all-time", "max-logs-per-request": 5}}, domain="Branch", sid=sid)` and paginate with `{"query-id": reply["query-id"]}` until `logs-count == 0`.
3. Use `{"new-query": {"time-frame": "last-24-hours", "top": {"field": "blades", "count": 5}}}` for top-N aggregation, or seed scenario-specific log entries via `mock.seed_logs("Branch", [...], replace=True)` and revert cleanly with `mock.reset()`.
4. Built-in `v1.5.6` HTTPS Inspection logs use R82.20 SmartLog fields (`client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`, `type: "Connection"` / `"Session"` / `"Control"`), and PQC-active domains also expose canonical R82.20 `blade:"VPN"` IKE negotiation logs (`vpn_feature_name: "IKE"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` with `AKE1: ML-KEM 1024.`, IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier`, `srckeyid`/`dstkeyid`, and `ike_ids`; `blade:"IPsec VPN"` returns `0`; the 3 Perimeter PQC records carry the ClusterXL Active-Up member `orig: "perim-edge-1a"` instead of the parent `perim-edge-cluster` object name, with `srckeyid`/`dstkeyid` aligned to the built-in `vpn tu tlist` SPIs for the same domain). For gateway inventory pagination, query `show-simple-gateways` or `show-simple-clusters` with `limit`, `offset`, `filter`, `order`, and `details-level`. The dataset also ships 19 VPN communities (9 meshed, 6 star, 4 remote access) covering the full PQC classification spectrum: quantum-safe ready `VPN_Meshed_<dom>_PQC_Ready`, QSKE-disabled `VPN_Star_Perimeter_QSKE_Off`, R82 Kyber-draft `VPN_Star_Branch_Kyber_Draft`, and unused-legacy `VPN_Meshed_DC_Pod_Unused_Legacy` (explicit empty `gateways: []` with retained 3DES/SHA1/DH-group-2 and IKEv1 hygiene blockers) alongside the 12 original communities.
5. Exercise the built-in R82.10/R82.20 VPN CLI responders over SSH (`execute_command`), CPRID (`run-script`), or compiled `GatewayCommandBundle`: `vpn tu tlist` emits `|`-bordered Connected tunnel boxes with deterministic Peer/SPI values and ClusterXL Active (`In Stat:`/`Out Stat:`) vs Standby (stat lines omitted, same `Out SPI`) fidelity; `fw tab -t ikev2_sas -s` emits the whitespace-delimited `localhost ikev2_sas 461 1 1 0` row without `#VALS =` while `fw tab -t ike2sas -s` stays silent with `RC=0`; `cpstat vpn -f IKE` / `cpstat vpn -f ipsec` succeed (the latter exposing `IPsec Remote Access Licenses:`) while wrong-case flavors, `remote_access`, and a missing `-f` fail closed with `RC=1`. Non-PQC domains degrade `vpn tu tlist` to `No active IKE tunnels on <node>.`


---

## Guides — AI Builder Developer Guide

*(source: `docs/guides/ai-builder-developer-guide.md`)*

# AI Builder Developer Guide (Check Point Administrators)

A complete step-by-step handbook for Check Point Security Management and MDSM administrators who want to build reliable, auditable Python automation tools using **Arodonata AI Builder** (`arodonata-aibuilder`) and an AI coding assistant such as **Claude Code** (or Antigravity, Codex CLI, Cursor, and Gemini CLI).

You do **not** need to be a Python expert. Your job as the Check Point administrator is to clearly describe the operational goal, review the specification and safety boundaries the agent proposes, verify the offline test results, and enter your real Check Point API key/password locally into `.env` before running against a live SmartCenter or MDSM.

---

## Why Use Arodonata AI Builder Instead of Plain AI Chat?

When a general-purpose AI writes a Check Point script from scratch, it usually invents raw `requests`/`aiohttp` calls or brittle SSH loops — missing Check Point-specific traps such as:

- 70-second login throttle windows (`err_login_failed_too_many_requests`) and leftover session locks after exceptions;
- Check Point Management `show-networks` returning CIDR supernets/subnets cleanly only if post-filtered by exact `subnet4` + `mask-length4`;
- Accidental writes against the MDSM `Global` domain (`generic_err_object_read_only`);
- ClusterXL cluster objects (`is_policy_target=True`) vs. cluster member gateways where CLI/SSH scripts actually run (`is_execution_target=True`);
- Gaia Python 3 availability (`gaia` / `maestro`) vs. Quantum Spark (`gaia_embedded`) having only POSIX `sh`;
- Hanging or locked `clish -c` runs without `< /dev/null` or `CLINFR0771` database lock detection.

Loading the `arodonata-aibuilder` skill teaches the coding agent three key habits:

1. **Delegate, Never Duplicate**: Always call `ArodonataClient`, `CPCRUDService`, `ScriptRepositoryService`, `Asset` classification, and `arlogi` rather than reimplementing transport, session pooling, diffing, or logging.
2. **Verify Before Coding**: Look up exact Check Point Web API commands via `arodonata.api_reference` and check bundled quirk guides before inventing payload fields.
3. **Test Offline First**: Prove every script against `FileReplayApiMock` and `FileReplayCliMock` (using a built-in 10-domain enterprise Check Point dataset) before touching a live Management Server.

---

## 1. Preparing Your New Project Folder (Project-Local Setup)

Always create a **dedicated folder** for each automation tool outside the `arodonata_v2` repository itself. Installing `arodonata` into that project (via `uv` or standard `venv` + `pip`) already brings the `arodonata-aibuilder` skill with it—no Git clone of `arodonata_v2`, no Node.js/`npx`, and no global skill clutter required.

### Step 1A — Create the directory and choose your Python environment (`uv` vs. standard `venv`)

Pick the option that fits your host (corporate jump hosts without `uv` can use Option C with plain Python):

| Option | Best for | Environment setup | How you run scripts & tests |
| --- | --- | --- | --- |
| **A. Single-file `uv` (no `uv init`)** | Quick read-only audits, CSV/JSON inventory reports, scheduled one-off scripts | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit` (dependencies live in the script's `# /// script` PEP 723 header) | `uv run --env-file .env audit.py` |
| **B. Multi-file `uv` project (`uv init`)** | Tools with CLI subcommands, CPCRUD plans, HTML/Markdown reports, and a `pytest` suite | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit && uv init --python 3.13 && uv add arodonata arlogi && uv add --dev pytest pytest-asyncio ruff mypy` | `uv run --env-file .env cp-tool ...` and `uv run pytest` |
| **C. Standard `venv` + `pip` (no `uv`)** | Corporate hosts or air-gapped jump servers with only Python + `pip` | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit && python3.13 -m venv .venv && .venv/bin/pip install arodonata arlogi pytest pytest-asyncio` | `set -a && source .env && set +a && .venv/bin/python audit.py` and `.venv/bin/pytest` |

### Step 1B — Install the bundled `arodonata-aibuilder` skill into the project

Run the pure-Python `arodonata-skill install` command matching your environment:

```bash
# Option B (uv project):
uv run arodonata-skill install

# Option A (PEP 723 single-file script with uvx, no uv init needed):
uvx --from arodonata arodonata-skill install

# Option C (standard venv + pip, no uv / no npx):
.venv/bin/arodonata-skill install
# Or explicitly via Python module (works on Windows/macOS/Linux):
.venv/bin/python -m arodonata.skill_cli install
```

By default, `arodonata-skill install` uses `--target both --mode copy`, placing standalone copies in both `.claude/skills/arodonata-aibuilder` (Claude Code) and `.agents/skills/arodonata-aibuilder` (Antigravity, Codex CLI, Cursor, Gemini CLI):

- **Works everywhere**: copied files survive `.venv` rebuilds, work without symlinks across Windows/macOS/Linux, and can be committed to a team repo without requiring collaborators to have `.venv` or `arodonata_v2` paths matching yours.
- **Updating after `arodonata` upgrade**: re-run `arodonata-skill install --force` (add `--target claude` or `--target agents` if you only want one directory, or `--mode symlink` if you prefer linking into your `.venv`).

### Step 1C — Add `.gitignore` right away

Before generating code or `.env` files (Claude Code will also double-check this for you), create `.gitignore` so credentials, SQLite cache databases, and logs are never committed:

```gitignore
.env
.env.*
!.env.example
.venv/
__pycache__/
*.db
state/
logs/
# Optional: uncomment if you want personal/generated agent skill copies untracked
# .claude/skills/
# .agents/skills/
```

*(Leave `.claude/skills/` and `.agents/skills/` tracked when you want teammates cloning the repo to get the exact pinned `arodonata-aibuilder` skill out of the box.)*

---

## 2. Giving the Task to Claude Code (Prompt Guide & Examples)

Launch `claude` inside your project folder:

```bash
cd ~/Code/cp-hotfix-audit
claude
```

First, press **`Shift+Tab` in Claude Code to switch into Plan Mode** (or explicitly tell Claude to draft `SPEC.md` and pause for approval before writing Python code). This lets you catch Check Point misunderstandings before a single line of code is written. You do **not** need real `.env` credentials yet — Stages 1 and 2 run completely offline.

### What to include in your prompt (7 quick questions)

Before typing your prompt, answer whichever of these apply:

1. **Architecture**: Single SMS (`domain=None`) or MDSM (all user domains or a specific list)? Read `Global` too or skip it?
2. **Risk level**: Strictly read-only, or mutating? (Always ask for `--dry-run` by default if mutating.)
3. **Target devices**: Management DB objects/rules only, **policy targets** (clusters + standalone gateways), or **execution targets** (actual OS nodes for SSH/`cprid`)?
4. **On-box checks** (if running gateway commands): Do we need Gaia `python3`, Quantum Spark `sh`, `cpinfo -y all`, `clish`, or `ScriptRepositoryService`?
5. **Outputs**: Console table, CSV/JSON file, and/or Arodonata `ChangeReport` (Markdown/HTML)?
6. **Project shape**: Single-file PEP 723 script or multi-file project (using `uv` or standard `.venv` + `pip`) with `pytest` tests on `FileReplayApiMock`?
7. **Caching across runs**: By default, Arodonata stores cache **in memory (`:memory:`)** and discards it on exit — fine for occasional one-off audits or daily cron jobs. For **large MDSMs, repeated runs/filtering, rulebases, or `plan` -> `apply`**, ask for **persistent SQLite on disk (`./state/arodonata_cache.db`) + `--cache-mode smart|cache|live`**: in `smart` mode, Arodonata checks each domain's last published session and reuses local disk cache whenever nothing changed.

### Prompt Example 1 — Read-Only MDSM Gateway & Role Inventory (Single-File Script)

```text
Use the `arodonata-aibuilder` skill.
Create `SPEC.md` first and wait for my confirmation before writing code.

Goal: Build a single-file Python 3.13 CLI script (`inventory.py`) that connects to our Check Point MDSM using `ArodonataSettings` (loading `.env` explicitly beforehand via `python-dotenv` or `--env-file`, since `ArodonataSettings` never reads `.env` implicitly), discovers all user domains (excluding `Global`), refreshes gateway assets, and outputs a JSON/CSV/table report separating:
- Policy targets (`is_policy_target=True`) vs. OS execution targets (`is_execution_target=True`)
- Platform families (`gaia`, `gaia_embedded`, `maestro`, `cloudguard`, `open_server`)
- Failed domains (`failed_domains`) so unreachable domains are reported cleanly instead of silently showing zero gateways.

Constraints:
- Strictly read-only; never expose API keys, passwords, or session IDs (`sid`) in logs or output files.
- Use `arlogi.setup_logging(..., json_file_only=False)` writing JSONL audit logs to `./logs/inventory.jsonl`.
- Write offline unit tests in `tests/test_inventory_replay.py` using `FileReplayApiMock` proving read-only safety and failed-domain reporting.
```

### Prompt Example 2 — Gaia On-Box Jumbo Hotfix Compliance Audit (`ScriptRepositoryService`)

```text
Use the `arodonata-aibuilder` skill.
First draft `SPEC.md` describing the architecture, CLI options, Check Point commands, and error handling, and wait for my approval.

Goal: Build a multi-file Python project (`cp-hotfix-audit`, using the environment already set up in this directory) that checks installed Jumbo Hotfix Take numbers across Check Point gateways in MDSM without direct SSH access (using Management API `ScriptRepositoryService`):
1. Query cached/refreshed assets and target only `is_execution_target=True` nodes, ignoring ClusterXL parent objects and VSX Virtual Systems without execution endpoints.
2. Run a single-pass `cpinfo -y all` check via `ScriptRepositoryService` (supporting RBAC `"write"` auto-ensure or `"read"` pre-staged scripts via CLI flags), respecting `gaia` vs. `gaia_embedded` (POSIX `sh` only).
3. Support `--domain`, `--min-take`, `--format table|json|csv`, and `--dry-run` (lists target execution nodes without running any on-box script).
4. Persist cache in `./state/arodonata_cache.db` and logs in `./logs/cp-hotfix-audit.jsonl`.
5. Include full `pytest` replay tests using `FileReplayApiMock` (testing both `"write"` and `"read"` RBAC modes) and `CheckPointReplayHttpServer` smoke instructions.
```

### Prompt Example 3 — Safe `--dry-run` Host & Access Rule Provisioner (CPCRUD)

```text
Use the `arodonata-aibuilder` skill. Write `SPEC.md` first for review.

Goal: Create a Python CLI (`cp-provision`) that reads a YAML list of hosts and access rules and applies them safely to a target MDSM domain (never `Global`) using `CPCRUDService`:
- Default to `--dry-run`: load persistent SQLite cache (`./state/arodonata_cache.db`), run `cpcrud.plan(...)`, and print the planned actions (`CREATE`, `UPDATE`, `UNCHANGED`, `CONFLICT`, `ERROR`) + saved plan JSON without modifying Check Point.
- Require explicit `--apply` to execute `cpcrud.apply(...)` and produce a Markdown + HTML `ChangeReport` in `./reports/`.
- Support `--rollback` using `cpcrud.inverse(...)` when a previous apply report is given.
- Test offline with `FileReplayApiMock` (`assert_no_global_mutations()` and `snapshot_state()`/`restore_state()`).
```

---

## 3. Reviewing `SPEC.md` and Continuing to Implementation

When you ask for `SPEC.md` first, expect a concise 1–2 page engineering spec before code generation begins. Here is an abbreviated example of what `SPEC.md` looks like for **Example 2**:

```markdown
# Specification: cp-hotfix-audit

## 1. Scope & Safety Classification
- Mode: Management API read + bounded on-box execution (`ScriptRepositoryService`), `--dry-run` supported.
- Target Selection: User domains (excluding `Global`); selects `Asset` rows with `is_execution_target=True`.
- Persistence: SQLite cache (`./state/arodonata_cache.db`), audit logs (`./logs/cp-hotfix-audit.jsonl`).

## 2. Check Point API & On-Box Commands
- Management discovery: `ArodonataClient.get_domains()`, `get_gateways(roles=..., platforms=...)`.
- On-box execution: `ScriptRepositoryService.ensure_repository_script(...)` + `run_repository_script(...)` running single-pass `cpinfo -y all` (with POSIX `sh` compatibility for `gaia_embedded`).

## 3. CLI Interface & Configuration
- `cp-hotfix-audit --domain Branch --min-take 90 [--dry-run] [--rbac-mode write|read] [--format table|json|csv]`
- Reads `ARODONATA_*` settings from environment / `.env`; TLS defaults to `tofu` (or `pinned` when `ARODONATA_TLS_FINGERPRINTS` is set).

## 4. Failure Modes & Security Hygiene
- Unreachable domains recorded from `RefreshOutcome.failed_domains` and surfaced with non-zero exit / warning banner.
- Zero `sid`, `api_key`, or `password` values written to stdout, CSV/JSON reports, or `arlogi` logs.

## 5. Offline Verification Plan
- `pytest` suite against `FileReplayApiMock` covering `Asset` execution target filtering (`gw_members` yes, clusters no), `cpinfo` Take parsing, `--dry-run` zero-script-calls check, and `"read"` vs `"write"` RBAC parity.
```

### Check Point Administrator Review Checklist ("What to Verify Before Saying Yes")

Read the generated `SPEC.md` through the eyes of a Check Point firewall admin:

| Question to check in `SPEC.md` | Why it matters |
| --- | --- |
| Does it exclude **`Global`** for writes (`include_global=False` or domain guard)? | Attempting local writes against `Global` fails with `generic_err_object_read_only`; MDSM Global policy needs explicit `System Data` workflows. |
| Does it separate **`is_policy_target`** from **`is_execution_target`**? | You install policy on a ClusterXL object (`is_policy_target`), **never** via SSH/`cprid`. Conversely, `cpinfo`/`clish` run on cluster members (`is_execution_target`), not the parent cluster object. |
| Does it respect **`gaia_embedded`** vs **`gaia`**? | Quantum Spark (`SMB` / `gaia_embedded`) lacks Python 3 and supports only POSIX `sh` (`/bin/sh`). |
| For mutating tools, is **`--dry-run` (or `plan`-first) the default**? | Prevents accidental production changes from a typo or unexpected object conflict. |
| Does the **caching choice** (`:memory:` vs. `./state/arodonata_cache.db` + `--cache-mode`) fit your workflow? | `:memory:` re-fetches from Management on every run (fine for rare one-shot scripts); disk SQLite + `smart` avoids re-downloading unchanged domains on large MDSMs or multi-step `plan` -> `apply`. |
| For Gaia `clish`, does it handle **`CLINFR0771`** and `< /dev/null`? | Prevents hung SSH channels and broken database locks (`lock database override`). |
| Are **`RefreshOutcome.failed_domains`** checked instead of assuming empty = zero devices? | A domain whose CMA is down returns zero assets in that slice; ignoring `failed_domains` produces dangerously misleading compliance "100% clean" reports. |
| Did the agent list any **`# VERIFY:`** comments? | Anything flagged `# VERIFY:` came from Tier 3 (unconfirmed by `arodonata.api_reference`/quirks) — inspect or test it in lab before production. |
| Are **no `sid` / `api_key` / `password`** values printed or exported? | Protects SmartCenter admin sessions from leaking into terminal recordings or SIEM logs. |

### How to Continue After `SPEC.md` Is Created

When `SPEC.md` looks right (Claude Code will pause and print a review summary plus copy-paste next-step choices), reply with one of these prompts:

- **Approve and build**:

  ```text
  Approved — implement the project, generate `.gitignore` + `.env.example` + `.env.mock` + `README.md`, and run the offline replay tests.
  ```

  Once implementation finishes, Claude Code creates your CLI/script, tests, project `README.md`, and `.env.mock`, and prints the exact Stage 1 / Stage 2 commands to run in your terminal.

- **Request adjustments to `SPEC.md` first**:

  ```text
  Update SPEC.md before coding: also export CSV to ./reports/, skip Quantum Spark gateways, and use `.venv/bin/pytest` instead of `uv`.
  ```

---

## 4. Testing Everything Safely in 3 Stages Before Touching Production

Never jump straight from code generation to a production MDSM. Follow this 3-stage ladder:

### Stage 1 — Zero-Network Unit & Replay Tests (`FileReplayApiMock`)

Claude Code writes `pytest` tests using Arodonata's built-in 10-domain, 315-gateway enterprise simulator (`FileReplayApiMock` + `FileReplayCliMock`) — **zero sockets, zero VPN, zero credentials**:

```bash
# If using uv:
uv run pytest -v
uv run ruff check . && uv run mypy src

# If using standard venv + pip:
.venv/bin/pytest -v
```

What Stage 1 proves:

- Your code handles ClusterXL, VSX chassis, Virtual Systems, `Global` domain protections, RBAC restrictions (`manage_repository_scripts="read"` or `"none"`), and missing targets cleanly.
- Call assertions like `api_mock.assert_no_global_mutations()` and `api_mock.assert_command_not_called("publish")` verify your `--dry-run` mode truly sends zero mutations.

### Stage 2 — Real CLI + `.env.mock` End-to-End Against Localhost Mock Server (`CheckPointReplayHttpServer`)

Even when Stage 1 unit tests pass, verify your **real CLI entrypoint, `.env` parsing, argument flags, TLS certificate verification, and `arlogi` output** against a local mock server before creating real Check Point credentials.

Open **Terminal 1** in your project folder and start the local HTTPS Check Point emulator:

```bash
# uv:
uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443

# standard venv:
.venv/bin/python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443
```

Create a temporary **`.env.mock`** file (Claude Code can generate this for you — never put real credentials here!):

```ini
ARODONATA_MGMT_NAME=local-mock-mds
ARODONATA_MGMT_IP=127.0.0.1
ARODONATA_MGMT_PORT=8443
ARODONATA_API_KEY=offline-replay-placeholder
ARODONATA_TLS_TRUST=lab-memory
```

Now in **Terminal 2**, run your real script against the mock HTTPS server:

```bash
# With uv:
uv run --env-file .env.mock python inventory.py --format table
uv run --env-file .env.mock cp-hotfix-audit --domain Branch --min-take 90 --dry-run

# Or with standard venv + pip:
set -a && source .env.mock && set +a
.venv/bin/python inventory.py --format table
```

Inspect stdout and `./logs/*.jsonl` to confirm formatting, filtering, domain lists, and absence of secrets/SIDs look right.

### Stage 3 — Controlled Live Lab / Production Dry-Run

1. Create your real `.env` file using **Section 5** below (keeping API keys/passwords out of LLM chat!).
2. Fill `ARODONATA_API_KEY` (or `ARODONATA_PASSWORD`) locally inside `.env` pointing at your **lab SmartCenter/MDSM** first (`ARODONATA_TLS_TRUST=tofu`).
3. Inspect available CLI options and run `--dry-run` first:

   ```bash
   # With uv:
   uv run --env-file .env python inventory.py --help
   uv run --env-file .env cp-hotfix-audit --domain Branch --min-take 90 --dry-run

   # With standard venv + pip (if script does not call load_dotenv(), source .env first):
   set -a && source .env && set +a
   .venv/bin/python inventory.py --help
   .venv/bin/python -m cp_hotfix_audit --domain Branch --min-take 90 --dry-run
   ```

4. Inspect stdout, `./logs/*.jsonl`, and `./state/arodonata_cache.db` (if file cache is enabled), and verify in SmartConsole *Sessions* view that no open locked sessions remain after exit.
5. Only after `--dry-run` looks exact, run the real read-only audit or single-domain `--apply` (for mutating scripts, review generated `./reports/` and keep the `ApplyReport` JSON in case you ever need `--rollback`).

---

## 5. Creating `.env` Safely (Interactive Prompt & Variable Reference)

Once Stage 2 passes against `.env.mock`, ask Claude Code to generate the real `.env` structure interactively — without ever pasting real passwords or API keys into the chat.

### Fastest Way: Ask Claude Code to Scaffold `.env` for You

Type in Claude Code:

```text
Create .env and .env.example — ask me what to fill (leave secrets blank for me to enter locally).
```

Claude Code (guided by the `arodonata-aibuilder` skill) will:

1. Ensure `.gitignore` ignores `.env` (`chmod 600 .env`) and `.env.*` (while keeping `!.env.example`).
2. Ask short architecture questions (single SMS/MDSM vs. multi-server, auth mode: API key vs. username/password, TLS trust mode: `tofu` / `pinned` / `lab-memory`, optional SQLite cache path).
3. Write `.env` with the right variable names pre-configured, leaving secret lines (`ARODONATA_API_KEY=`, `ARODONATA_PASSWORD=`) blank and telling you the exact line number to edit locally in your editor, followed by exact commands to run after saving `.env`.

> **Security rule**: Commit `.env.example` with placeholders only. **Never paste real API keys, passwords, private keys, or session IDs (`sid`) into LLM prompts or commit `.env`.** Open `.env` locally in VS Code / `nano` / `vim` to paste your secrets.

### Running Your Script After Saving Secrets in `.env`

Pick the commands matching your environment (check the project `README.md` generated by Claude Code for script-specific flags):

```bash
# --- Option A / B: uv (single-file PEP 723 script or uv project) ---
uv run --env-file .env python my_script.py --help
uv run --env-file .env python my_script.py --dry-run
uv run --env-file .env python my_script.py --domain Branch --format table

# --- Option C: Standard venv + pip (without uv) ---
# Load .env into shell env (or omit set/source if your CLI calls python-dotenv load_dotenv())
set -a && source .env && set +a
.venv/bin/python my_script.py --help
.venv/bin/python my_script.py --dry-run
.venv/bin/python my_script.py --domain Branch --format table
```

> **Note**: Never launch Python scripts with `bash ./my_script.py` — `bash` ignores the Python `#!` shebang and tries to run Python source lines as shell commands. Always invoke `.venv/bin/python ./my_script.py` (or activate `.venv/bin/activate` first) in `venv + pip` projects, or `uv run ...` in `uv` projects.

After running, check:

- **Console output / reports**: summary table or `./reports/*.md` / `./reports/*.html` / `.csv`.
- **Audit logs**: `./logs/*.jsonl` (structured JSONL entries via `arlogi`, scrubbed of any secrets or SIDs).
- **Persistent SQLite cache** (when enabled): `./state/arodonata_cache.db`.

### How `ArodonataSettings` loads `.env`

By design (`env_file=None`), `ArodonataSettings()` reads **process environment variables (`os.environ`)**, not `.env` files automatically. This avoids hidden configuration surprises in production libraries. You have three clean ways to load `.env`:

1. **`uv run --env-file .env my_script.py`** (simplest with `uv`, zero extra code).
2. **Shell export** before running without `uv`: `set -a && source .env && set +a && .venv/bin/python my_script.py`.
3. **Explicit `python-dotenv` call in your CLI entrypoint**: ask Claude Code to add `from dotenv import load_dotenv; load_dotenv()` at startup so `.venv/bin/python my_script.py` or `uv run cp-tool ...` picks up `.env` automatically (without overriding already-exported shell variables).

> **Tip — Switching an existing script from in-memory to disk cache via `.env`**: Any script that uses `ArodonataSettings()` can keep cache on disk without editing Python code by adding `ARODONATA_DATABASE_URL=sqlite+aiosqlite:///./state/arodonata_cache.db` to `.env`.

### Template 1: Single SmartCenter (SMS) or MDSM with API Key

```ini
# Server connection
ARODONATA_MGMT_NAME=prod-sms
ARODONATA_MGMT_IP=192.0.2.10
ARODONATA_MGMT_PORT=443
ARODONATA_API_KEY=

# TLS certificate verification ("tofu", "pinned", or "lab-memory")
ARODONATA_TLS_TRUST=tofu
# Optional override path (defaults to ~/.config/arodonata/tls_known_hosts.json):
# ARODONATA_TLS_KNOWN_HOSTS_PATH=./state/tls_known_hosts.json
```

### Template 2: Multi-Server / MDSM Setup with Persistent Cache

Use plural list settings (`ARODONATA_MGMT_NAMES`, `ARODONATA_MGMT_SERVERS`, `ARODONATA_API_KEY_VARS`) when connecting to multiple MDSes or separate management servers:

```ini
# Comma-separated positional lists (1st server -> 1st host -> 1st key env var)
ARODONATA_MGMT_NAMES=mds-eu,mds-us
ARODONATA_MGMT_SERVERS=198.51.100.10,198.51.100.20:443
ARODONATA_API_KEY_VARS=CP_KEY_MDS_EU,CP_KEY_MDS_US

# Actual secret values referenced above (fill locally, never in chat)
CP_KEY_MDS_EU=
CP_KEY_MDS_US=

# TLS pinning for production (recommended)
ARODONATA_TLS_TRUST=pinned
ARODONATA_TLS_FINGERPRINTS=198.51.100.10:443=SHA256:...,198.51.100.20:443=SHA256:...

# Persistent SQLite cache for multi-step plan -> apply workflows (default is :memory:)
ARODONATA_DATABASE_URL=sqlite+aiosqlite:///./state/arodonata_cache.db
```

### Template 3: Username & Password Authentication

If your lab or RBAC policy uses administrator username/password instead of an API key:

```ini
ARODONATA_MGMT_NAME=lab-sms
ARODONATA_MGMT_IP=203.0.113.50
ARODONATA_AUTH_MODE=credential
ARODONATA_USERNAME=admin
ARODONATA_PASSWORD=
ARODONATA_TLS_TRUST=tofu
```

### `.env` Variable Cheat Sheet

| Variable | What it controls | When to set it |
| --- | --- | --- |
| `ARODONATA_MGMT_NAME` / `ARODONATA_MGMT_IP` | Logical name and IP/hostname of a single SMS/MDSM | Any single-server script |
| `ARODONATA_MGMT_NAMES` / `ARODONATA_MGMT_SERVERS` | Comma-separated server names and `host[:port]` entries | Multi-MDS or multi-SMS fleets |
| `ARODONATA_API_KEY` or `ARODONATA_API_KEY_VARS` | API key value (single) or names of key env vars (multi) | Standard API key auth |
| `ARODONATA_TLS_TRUST` | `"tofu"` (save fingerprint on 1st connect), `"pinned"` (require exact `ARODONATA_TLS_FINGERPRINTS`), `"lab-memory"` (trust ephemeral cert in memory only) | Always `"tofu"` or `"pinned"` in production; `"lab-memory"` only for temporary labs or local mock server |
| `ARODONATA_TLS_FINGERPRINTS` | SHA-256 server fingerprints (`host:port=SHA256:...` for strict per-host pins, or bare `SHA256:...` registered as global `*:<idx>` cluster anchors trusted across any managed host in `"tofu"`, `"pinned"`, and `"lab"` modes) | Production / CI with `tls_trust="pinned"` (prefer `host:port=...` unless intentionally sharing a cluster anchor) |
| `ARODONATA_DATABASE_URL` | SQLAlchemy cache DB (`sqlite+aiosqlite:///./state/cache.db` or `:memory:`) | Keep `:memory:` for one-shot reads; set a file path for repeated runs or `plan` -> `apply` |
| `ARODONATA_CPRID_SCRIPT_MODE` | `"inline"` (default), `"repository"`, or `"auto"` | Set `"repository"` if RBAC forbids one-time scripts (`run-script`) |
| `ARODONATA_CONCURRENT_LIMIT` | Parallel requests per server (`1..20`, default `4`) | Lower to `1..2` on overloaded MDSM boxes |

---

## 6. Quick Troubleshooting Reference

| Symptom / Error | Likely Cause | Fix |
| --- | --- | --- |
| `MissingConfigurationError: api_key or username/password required` | `.env` exists on disk with blank secrets or wasn't loaded into process env (`env_file=None`). | Ensure you filled `ARODONATA_API_KEY` / `ARODONATA_PASSWORD` locally in `.env`, then run via `uv run --env-file .env ...`, `source .env`, or `load_dotenv()`. |
| `ServerIdentityError` / TLS fingerprint mismatch | Certificate changed or `--port 8443` mock server regenerated an ephemeral cert while `tofu` stored an older one. | For `CheckPointReplayHttpServer`, use `ARODONATA_TLS_TRUST=lab-memory` in `.env.mock`. For real servers, verify the new cert SHA-256 fingerprint out-of-band before updating `tls_known_hosts.json` or `ARODONATA_TLS_FINGERPRINTS`. |
| `generic_err_object_read_only` | Script tried mutating an object owned by the MDSM `Global` domain. | Filter out `Global` for domain writes (`include_global=False`) or route global changes explicitly. |
| `CLINFR0771` / Gaia configuration locked | Another admin/session holds the Gaia `clish` config database lock. | Ask the agent to respect `CLINFR0771` (fail safely or `lock database override` only when explicitly authorized) and never run `clish` without `< /dev/null`. |
| Claude Code doesn't trigger `arodonata-aibuilder` automatically | Skill folder wasn't installed at `.claude/skills/arodonata-aibuilder` inside CWD, or `claude` started outside the project root. | `cd` into your project root, run `arodonata-skill install`, verify `ls .claude/skills/arodonata-aibuilder/SKILL.md`, and start prompts with `"Use the arodonata-aibuilder skill..."`. |
| Signatures in skill look older than installed `arodonata` | Project skill copy is from an older `arodonata` version. | Run `arodonata-skill install --force` (via `uv run`, `uvx --from arodonata`, or `.venv/bin/arodonata-skill`) to refresh `.claude/skills/` and `.agents/skills/` from the installed wheel. |


---

## Troubleshooting — Check Point API Quirks

*(source: `docs/troubleshooting/checkpoint-api-quirks.md`)*

# Check Point Management API Quirks & SDK Mitigations

Real-world Check Point Management API versions (`R80.x`, `R81.x`, `R82.x`, Management API `v1.9`–`v2.2`) exhibit undocumented or subtle server behaviors that directly shape Arodonata v2's transport, session, caching, CPCRUD, and testing architecture.

## 1. Session Lifecycle & Login Throttling

- **Login Rate-Limit Window (`70s`)**: Check Point Management servers enforce per-source login throttling (roughly once per `60s`+ window). `LoginCoordinator` tracks shared cooldown gates per server IP (`login_throttle_window=70.0`, bounded by `login_max_wait=900.0`) so concurrent tasks back off together instead of hammering the server (`EA-001`, `REQ-SESS-006`).
- **Gated Login Exception vs. General No-Resend**: General `/web_api/<command>` calls NEVER resend after request bytes leave the socket (`request_sent=True`) to avoid duplicating non-idempotent mutations (`REQ-TRANS-007`). Login attempts inside `LoginCoordinator` are an explicit single-retry exception alongside cooldown backoff (`EA-002`).
- **Dirty `logout` Preserves Object Locks**: Calling `logout` on a Check Point session with uncommitted changes does **not** roll back or release locks – it transitions the session to `"disconnected"` while retaining object locks. Always call `discard` (or `publish`) before `logout` (`EA-003`, `REQ-SESS-003`, `SCN-ITEST-010-2`).
- **`take-over-session` Ownership & `application` Quirk**: Check Point exposes no pre-flight flag showing whether an external Web API SID is actively mid-request. For non-disruptive staged adoption (`force_disconnect=False`), `CPCRUDService` omits `disconnect-active-session` from `take-over-session` so active sessions are not terminated, and accepts empty `application == ""` alongside `"web_api"` and `"arodonata"` in `show-session` (`EA-004`, `SCN-CPCRUD-011-4`).
- **Targeted `session_uid` + `take-over-session` Discard Rules**: Never sweep-discard arbitrary sessions on a shared Management Server or MDSM. Always record the workflow's exact `session_uid`, inspect its state with `show-session(uid=session_uid)`, adopt it via `take-over-session(uid=session_uid)` (omitting `disconnect-active-session` unless forced disconnect is explicitly approved), call `discard`, and then `logout` cleanly so unrelated administrators' pending changes and locks remain untouched (`EA-005`).
- **`verify-policy` & `install-policy` Non-Publish Write-Session Requirements**: Policy verification (`verify-policy`) and installation (`install-policy`) require a write-capable (non-`read-only`) session with **zero uncommitted changes** (`changes == 0`). Always run them after `publish` finishes (and task polling completes) or from a clean write session. Both commands return asynchronous `task-id` values that must be polled via `show-task` (inspecting per-target `tasks[].task-details[]`), and callers must ensure session identifiers (`sid`) and credentials never appear in logs or reports (`EA-006`).
- **Unauthenticated Readiness Probe**: `show-api-versions` called with `sid=None` responds either with `success=True` or `generic_err_missing_required_header`, allowing readiness probes without consuming login rate-limit slots (`EA-007`, `SCN-ITEST-004-2`).

## 2. Clean-Session Gate, Incremental Sync & Pagination

- **Fail-Closed Dirty Session Check (`show-session`)**: Before syncing shared cache tables (`arodonata_objects`, `arodonata_services`, `arodonata_rulebase_*`), `DomainSyncCoordinator` verifies the read session has `changes == 0` via `show-session` so uncommitted session state never leaks into the shared cache (`EA-008`, `REQ-CACHE-005`, `REQ-RULE-001`).
- **`show-sessions` Rejects `from` / `to` & Descending Publish-Time Order**: Per Check Point Management API `v1.9`–`v2.2` schema (`ApiReferenceEngine.default().describe_command("show-sessions")`), `show-sessions` accepts only `filter`, `limit`, `offset`, `order`, `view-published-sessions`, and `details-level`, failing with `Unrecognized parameter [from]` if `from` or `to` date keys are passed (enforced offline by `FileReplayApiMock`'s `ApiContractChecker` request gate, `EA-009`, `REQ-ITEST-036`). By default, `show-sessions` returns published sessions sorted descending by publish time (`publish-time`), so `RangeScope(from_date=...)` omits `from`/`to` on the wire, filters by exact UTC `publish-time` client-side, and stops pagination early once a descending page drops older than `from_date` minus a 5-minute safety margin (while `from_session`/`to_session` ranges still scan full history to fail closed on missing UIDs) (`REQ-REPORT-001`, `REQ-TRANS-006`).
- **`show-changes` Time & Payload Differences**: (`EA-010`, `EA-S5`)
  - Prefer `from-session` over `from-date` (when date fallback is needed, Check Point requires UTC `Z`-suffixed ISO-8601 timestamps).
  - R82+ servers may wrap changed objects inside `{"new-object": ...}` and `{"old-object": ...}` inside `changes[]` buckets (either under `changes[i].operations` as observed on API `v2.2` `modified-objects` or directly under `changes[i]`, alongside unwrapped `added-objects`; see `EA-S5`).
  - Bare deleted or modified object UIDs in `show-changes` can be backfilled from pre-change snapshots or `objects-dictionary` (`REQ-REPORT-002`).
- **Task-Based Query Commands**: Commands such as `show-changes`, `show-gateways-and-servers-task`, `show-unused-objects`, and `where-used` return a `task-id` rather than direct inline items and must be polled via `show-task` (`tasks[].task-details[]`) across pagination offsets (`EA-011`, `REQ-TRANS-006`). `show-logs` is deliberately NOT a task query: it executes synchronously via `api_call()` returning a `ShowLogsReply` paginated with `new-query`/`query-id` cursors, and rejects `offset`/`limit`/`details-level` (`EA-044`, `EA-045`).
- **Boundary-Swap Duplicate UIDs on Pagination**: Check Point object listings sorted with equal keys can swap two objects across page boundaries. `AMgmtClient.api_query()` detects duplicate UIDs at page seams and re-reads a small boundary window instead of restarting full scans, restarting once if `total` drifts (`EA-012`, `REQ-TRANS-006`).

## 3. Object Listings, Services & Sentinels

- **Multi-Version `show-objects` Fallback**: Older or restricted Management API versions may return `generic_err_command_not_recognized` for universal `show-objects`. CPCRUD cold-cache lookups automatically fall back to type-scoped endpoints (`show-hosts`, `show-networks`, `show-address-ranges`, `show-services-*`) (`EA-013`, `EA-S4`, `REQ-CPCRUD-004`).
- **Built-In ICMP Names & Non-Numeric Matching**: Built-in ICMP services such as `echo-request` cannot be found by numeric `filter="8"` queries on `show-objects`; Arodonata queries single-page `show-services-icmp` / `show-services-icmp6` directly (`EA-014`, `REQ-CPCRUD-005`).
- **`Any` and NAT `Original` Sentinels**: Access rules start empty cells at `"Any"` (`97aeb369-9aea-11d5-bd16-0090272ccb30`), which Check Point strips automatically as soon as concrete members are added and restores when the last member is removed. NAT rules additionally normalize `"Original"` (`85c0f50f-6d8a-4528-88ab-5fb11d8fe16c`) (`EA-015`, `REQ-CPCRUD-008`, `REQ-RULE-005`).
- **Zero-Mask Host Rules**: Gateway interfaces with `/32` (`255.255.255.255`) or unmasked points and VSX `CpmiVsxSlotObj` / `CpmiVsSlotObj` cross-domain Virtual System bindings require querying generic objects (`show-generic-objects`) beyond standard gateway listings (`EA-016`, `REQ-CACHE-010`, `REQ-TOPO-001`).
- **`show-networks` Mask-Length Post-Filtering**: `show-networks` `filter` performs substring text matching against object names and IP strings rather than CIDR prefix-length matching (for example, `filter="10.1.0.0"` returns both `/16` and `/24` networks). Callers MUST post-filter results on exact `subnet4` and `mask-length4` (`CPObject.subnet4`, `CPObject.mask_length4`) instead of relying on server-side `filter` (`EA-017`).
- **`dns-domain` Leading-Dot Requirement**: Check Point Management API requires `dns-domain` object names to start with a leading dot (for example, `.example.com`). Creating or looking up `example.com` without the leading dot fails or misses the object; Arodonata preserves `.example.com` in `CPObject.name` while populating `CPObject.fqdn = "example.com"` (`EA-018`).
- **`nat-rule` Package Scoping**: NAT rulebase commands (`show-nat-rulebase`, `add-nat-rule`, `set-nat-rule`, `delete-nat-rule`) are scoped strictly by policy `package` (not by access `layer`), and apply `"Original"` / `"Any"` sentinel normalization across `original-*` and `translated-*` columns (`EA-019`, `REQ-CPCRUD-008`, `REQ-RULE-005`).

## 4. MDSM Global Domain & Failover Semantics

- **Global Domain Routing**: Sessions to the `"Global"` MDS domain route to the active server returned by `show-global-domain` rather than treating `"Global"` as a regular CMA (`EA-020`, `SCN-SESS-001-3`).
- **Typed Server-Kind & Domain-Target Classification (`SMC User` Collision Guard)**: `src/arodonata/core/domain_target.py` classifies discovered `DomainInfo` rows (`classify_domain_info`) and domain keys (`classify_domain_key`) once per login/routing boundary into `SystemData`, `GlobalDomain`, `Cma(name)`, or `SmsLocal` (`ServerKind.MDS` vs `ServerKind.SMS`). When cached MDS domains exist with a customer CMA named `"SMC User"` (carrying a server-issued UID), login includes `"domain": "SMC User"`, whereas synthesized `smc:<mgmt>` rows and cold-cache `"SMC User"` omit `"domain"` (`EA-D1`, `REQ-SESS-026`).
- **Global Read Visibility vs. Write Protection & Built-In `data domain` Duplication**: On MDSM (observed in production on 24-domain `US-AZE-FWMDS-01` and verified at `details-level="full"` on live R82+ MDSM `192.168.5.140`), local CMA sessions expose assigned `Global` objects (`domain.domain-type == "global domain"`) read-only with **100% identical `uid` and full JSON payloads** in both rulebase `objects-dictionary` and bulk object/service listings (`show-hosts`, `show-networks`, `show-groups`, `show-address-ranges`, etc.), while unassigned CMAs (`never_assigned`) see zero `global domain` rows. In addition, built-in `data domain` catalogs (`"Check Point Data"` and `"IPS Data"`, `domain.domain-type == "data domain"`, e.g. `DMZ_Zone` and `270+` built-in TCP services/service groups) appear with **100% identical `uid` and full JSON payloads** across `"Global"`, assigned CMAs, and even unassigned CMAs. Local CMA writes targeting `Global` entities fail with `generic_err_object_read_only`, and typed singular lookups (`show-group` on a `host`, etc.) fail cleanly with HTTP `404` / `generic_err_object_not_found` while resolving assigned `Global` hosts by name inside CMAs (`EA-021`, `EA-034`, `REQ-ITEST-014`). `arodonata_shared_objects` / `arodonata_shared_services` + `arodonata_*_refs` deduplicate both `global domain` and `data domain` catalogs to `1x` canonical storage (`ADR-013`, `REQ-CACHE-037`), and `TopologyService` continues using targeted chunked closure loading rather than whole-domain dumps (`ADR-012`, `REQ-TOPO-004`).
- **MDSM Global vs. Local `"Network"` Layer Collisions**: Domains with an assigned Global Policy often expose two access layers both named `"Network"` – one owned by `Global` (`domain.domain-type == "global domain"`) and one owned by the local CMA. Never target `"Network"` ambiguously by bare name on such domains; disambiguate explicitly by layer `uid` or `domain.domain-type` (Arodonata raises `AmbiguousLayerName` when a bare name collides) (`EA-022`).
- **`show-global-assignments` Safeguards**: (`EA-023`)
  - Newly provisioned or unassigned local domains may return `"never_assigned"` or empty assignment lists instead of a normal assignment record – treat `"never_assigned"` as a valid unassigned baseline rather than a hard error.
  - Normalize status strings defensively across whitespace, hyphens, and case (for example, `"up to date"` vs. `"up-to-date"`, `"in progress"`, `"assigned"`).
  - Global policy assignment operations (`assign-global-assignment`, `reassign-global-assignments`) can span many CMAs on large MDSMs; budget up to `15` minutes (`900s`) for `show-task` polling before timing out.
- **Wildcard & Cross-Domain Lookups on MDS**: Unqualified lookups (`domain=None`) keep multi-domain MDS caches strictly local (`cache_mode="cache"`) to prevent costly accidental whole-MDS login storms (`EA-024`, `REQ-CLIENT-006`, `REQ-CACHE-014`).
- **MDSM `run-script` Domain Ownership (`node_domain_name`)**: On Check Point MDSM, `run-script` resolves `targets` strictly within the request session's CMA domain. Physical VSX chassis/members live in their infrastructure CMA (`Dom-Core`), so invoking `run-script` in a tenant Virtual System's domain (`Dom-App`) with the physical member UID fails with HTTP `404 generic_err_object_not_found` (`Requested object [<uid>] not found`) (`EA-035`). Route all CPRID `run-script` calls, dedicated sessions, `AutoScriptModeResolver`, and coalescing via `node_domain_name` (`Dom-Core`), hydrate uncached parent domains on demand without whole-MDS scans (`EA-024`), and query `client.resolve_cprid_execution_domains(...)` when provisioning repository scripts (`REQ-GWEXEC-015`, `ADR-014`).
- **MDSM Multi-Target `run-script` Is All-or-Nothing (`EA-051`)**: On live MDSM, multi-target `run-script` with `targets=[...]` fails all-or-nothing with HTTP `404` `Requested object [<name>] not found` when any included target is a `*_dls` Domain Log Server (e.g. `General_dls`), stale/unresolvable, or owned by a foreign domain, even when the remaining targets are valid gateways. `GatewayExecutionService` already marks `log_server` targets `is_sic_managed=False` and dispatches them as single-target calls, so only direct multi-target callers are exposed – `ScriptRepositoryService.run_repository_script(..., targets=[...])` passes targets through unfiltered, and direct callers MUST filter non-SIC and foreign-domain targets before issuing multi-target calls (`REQ-GWEXEC-004`, `REQ-GWEXEC-015`, `REQ-ITEST-051`).
- **CPMI `show-generic-objects` L2 Virtual Switch Shape (`vsw207`)**: In `show-generic-objects` (`details-level="full"`), L2-only Virtual Switches expose `isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, and empty `ipaddr=""` while omitting `network-security-blades`, whereas Bridge-mode L2 Firewall Virtual Systems carry `firewall="INSTALLED"` (and fail-closed on any unrecognized non-empty `firewall` value) (`EA-036`, `REQ-CACHE-029`).

## 5. VPN Communities, IKE SmartLog & HTTPS Inspection R82.20 Quirks

- **`vpn-community-remote-access` Nested `"encryption"` Schema (`EA-048`)**: In Management API `v2.2` / `R82.20`, `vpn-community-remote-access` nests `encryption-method`, `ike-phase-1`, and `ike-phase-2` under `"encryption"` (`VpnRAEncryptionRequestEdit`) rather than flat top-level `"encryption-method"` or `"encryption-suite"` keys.
- **`vpn-community-star` Stale `multiple-key-exchanges` Reference (`EA-049`)**: Live `R82.20` `show-vpn-community-star` / `show-vpn-communities-star` responses can still populate `ike-phase-1.multiple-key-exchanges` even when `use-multiple-key-exchanges: false` – callers MUST gate PQC detection and reference checks on `use-multiple-key-exchanges is True`.
- **SmartLog `blade:"VPN"` IKE Correlation (`EA-049`)**: `show-logs` queries for IKEv2 negotiation details MUST filter on `blade:"VPN"` (NOT `blade:"IPsec VPN"`, which returns `0` records); live `R82.20` emits `vpn_feature_name: "IKE"`, `action: "Key Install"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` (`ENC:`/`INTEG:`/`KE:` on Initial/Auth and `["AKE1: ML-KEM 1024."]` on Intermediate), IP-literal `peer_gateway`, `peer_gateway_attr: [{"isCHKPObject": "true", "resolved": "<object>"}]`, `cookiei`/`cookier` (`cookier` absent on Initial), and `srckeyid`/`dstkeyid` + `ike_ids` on Auth – correlate records by `(orig, cookiei)` and match active SPIs via `srckeyid` / `dstkeyid`. On ClusterXL Active-Up pairs, IKE records are attributed to the active member's hostname (`orig`); the parent cluster object name carries zero entries, and the standby holds the state-synced SA with an identical `Out SPI` but omitted `In Stat` / `Out Stat`.
- **R82.20 HTTPS Inspection Metadata-Empty `Session` Summary Records (`EA-044`)**: Live `R82.20` HTTPS Inspection emits metadata-empty `type: "Session"` summary records alongside TLS-bearing `type: "Connection"` records for `Inspect` flows – callers evaluating dual-leg TLS/PQC posture MUST select TLS-bearing `type: "Connection"` records.


---

## Troubleshooting — Check Point Operations & CLI Quirks

*(source: `docs/troubleshooting/checkpoint-ops-quirks.md`)*

# Check Point Operational Automation & CLI Quirks

Operational rules and field-proven edge cases for building Check Point automation scripts on top of Arodonata v2, Gaia OS (`clish`, `python3`, `cpinfo`, `cplp`, `autoupdatercli`), Central Deployment Tool (CDT), and `arlogi`.

## 1. Asset, ClusterXL, VSX & Platform Boundaries

- **Native `Asset` Role, Platform & Relationship Classification**:
  - Arodonata's `Asset` model natively resolves ClusterXL (`CLUSTER_PARENT_TYPES` / `CLUSTER_MEMBER_TYPES`) and VSX (`VSX_PARENT_TYPES` / `VSX_CHILD_TYPES`) parent-child graphs, populating `parent_uid`, `parent_name`, `parent_id`, `parent_asset_id`, `member_uids`, `member_asset_ids`, `virtual_system_uids`, and `virtual_system_asset_ids`.
  - Every `Asset` also carries vendor-neutral classification fields computed deterministically from Check Point API metadata (`type`, `management_blades`, `network_security_blades`, `os_name`, `hardware`, and vendor `raw_data` keys – ignoring customer-controlled `name`, `comments`, or `tags`): `asset_role` (`AssetRole`: `"gateway"`, `"cluster"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster"`, `"vsx_cluster_member"`, `"virtual_system"`, `"virtual_switch"`, `"management_server"`, `"mds"`, `"log_server"`, `"interoperable_device"`, `"unknown"`), `platform_family` (`AssetPlatform`: `"gaia"`, `"gaia_embedded"`, `"maestro"`, `"elasticxl"`, `"cloudguard"`, `"open_server"`, `"unknown"`), `is_policy_target` (`POLICY_TARGET_ROLES`), and `is_execution_target` (`EXECUTION_TARGET_ROLES`). Note that `"virtual_switch"` (`Type: Virtual Switch` in `vsx stat -l` – **any** VSID such as `VSID 1` on `10.192.11.74` or `VSID 500`, or CPMI `show-generic-objects` payloads carrying `isBridge=True` + `firewall="NOT_MINUS_INSTALLED"` and empty `ipaddr` without active blades, `EA-036`) and `*_dls` Domain Log Servers (`secondary=True`, `network-policy-management=False`) are excluded from policy targets (whereas Bridge-mode L2 Firewall Virtual Systems carrying `firewall="INSTALLED"` remain `"virtual_system"`); always filter Virtual Switches by `Type: Virtual Switch` / `AssetRole.VIRTUAL_SWITCH` rather than assuming `VSID 500`.
  - Filter and group cached assets directly via `get_gateways(roles=..., platforms=...)`, `AssetRefreshService.get_assets(roles=..., platforms=...)`, or `query_objects(roles=..., platforms=..., is_policy_target=..., is_execution_target=..., group_by=["role", "platform"])` rather than re-implementing ad-hoc `Asset.type` or `raw_data` heuristics.
  - **Cross-Domain VSX CPRID & Script Provisioning (`EA-035`, `ADR-014`)**: When a Virtual System in `Dom-App` is hosted on a physical VSX chassis in `Dom-Core`, MDSM `run-script` must execute in `Dom-Core` (`GatewayCliTarget.node_domain_name`), while routes and policy metadata persist in `Dom-App` (`domain_name`). Downstream scripts provisioning repository scripts must call `await client.resolve_cprid_execution_domains(...)` instead of inspecting `Asset.domain_name` directly.
- **Documented API Types vs. `Cpmi*` Generic Objects**: Standard `show-gateways-and-servers` responses can surface simplified documented types (`simple-gateway`, `simple-cluster`, `cluster-member`), whereas `show-generic-objects` and VSX queries expose internal `Cpmi*` classes (`CpmiGatewayCluster`, `CpmiClusterMember`, `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`, `CpmiVsNetobj`, `CpmiVsSlotObj`). `classify_asset_role()` normalizes both forms uniformly into `AssetRole`.
- **Cluster Member Hardware Inheritance**: Cluster member objects returned by Check Point APIs frequently omit `hardware`, `os_name`, or `version` fields on the member itself; `ClusterRelationshipManager.enrich()` automatically inherits missing `hardware`, `os_name`, and `version` from the parent cluster (`Asset.parent_uid`) without overwriting explicit member values, promotes VSX cluster members to `"vsx_cluster_member"`, and recomputes `platform_family`, `is_policy_target`, and `is_execution_target`.
- **Policy Targets vs. Physical Execution Targets**: Policy installation (`install-policy`) targets logical policy targets (`asset.is_policy_target == True`: `"gateway"`, `"cluster"`, `"virtual_system"`), whereas on-box CLI execution (`run-script`), hotfix checks, and upgrades target OS-backed execution hosts (`asset.is_execution_target == True`: `"gateway"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster_member"`, `"management_server"`, `"mds"`, `"log_server"`). Never pass a logical cluster or VS object directly to per-blade OS commands expecting a physical host response.
- **MDS Active Server vs. Single-Domain SMS**:
  - On MDSM, `DomainInfo.active_ip` resolves from `servers[].active == True` (`parse_domain_entry`); standby MDS/CMA IPs remain in `DomainInfo.standby_ips`, and `DomainInfo.active_mds_ip` resolves from `show-domains` / `show-mdss` falling back to configured `endpoint.host` (never per-CMA `active_ip`) so per-MDS concurrency limits never shatter into per-CMA buckets.
  - Long multi-page `show-*` loops on busy MDS clusters can hit mid-stream chunked payload truncation (`TransferEncodingError` / `ServerDisconnectedError`) from Apache `httpd2`/`cpm`; Arodonata automatically retries strictly read-only `show-*` commands on a fresh non-pooled socket up to `ARODONATA_READONLY_TRANSPORT_RETRIES` (default `2`) while keeping C8 non-resend enforcement intact for all mutating and session-lifecycle commands.
  - Single-domain SmartCenter (SMS) deployments report domain `""` or `"SMC User"` in `show-domains` / session payloads; Arodonata synthesizes `"SMC User"` (`uid="smc:<mgmt>"`) without calling MDS-only `show-global-domain` and omits `"domain"` from `login` payloads for `"SMC User"` and legacy `smc:` cached rows (`REQ-SESS-025`), while callers can pass `domain=None` (or `"SMC User"`) consistently.
- **Zero-Asset Failed-Scope Guard**: Never treat an empty `get_assets()` result after a failed or partially failed `refresh_assets()` (`RefreshOutcome.failed_domains` non-empty) as "zero gateways exist"—abort or report the failed domain scope before making inventory or cleanup decisions.
- **Maestro, ElasticXL, VSNext & Quantum Spark Platform Nuances**:
  - **Check Point Maestro**: Single Management Objects (`SMO`) and Security Group Members (`SGM`) use `gclish` and `asg_cp2blades` for multi-blade operations; non-interactive scripts invoked over `run-script` or SSH must source `/etc/profile.d/CP.sh` (or `$CPDIR/tmp/.CPprofile.sh`) so Check Point environment variables (`$CPDIR`, `$FWDIR`) are defined.
  - **ElasticXL & VSNext**:
    - Direct SSH port `22` to individual VSNext Virtual Gateway management IPs returns `Connection refused` because `sshd` runs only on the parent SMO chassis (`VS 0`). Connect to the SMO chassis (`VS 0`), source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh`, switch VS context outside pipeline subshells (`while ... <<EOF`), verify `$FWDIR` contains `CTX%05d`, restore `vsenv 0` in an `EXIT` trap, and skip `VSID 500` / Virtual Switches.
    - On Maestro and ElasticXL, a local `vsenv <vsid>` in the SMO shell does **not** propagate automatically to remote SGMs; switch `vsenv <vsid>` inside the remote script executed on each SGM.
    - Packet capture (`g_cppcap` vs. `cppcap`, verified `2026-12-14` on ElasticXL/VSNext/VSX `10.192.11.74`, `.76`, `.78`): `g_cppcap` exists and is mandatory on ElasticXL/VSNext when capturing asymmetric flows (such as TLS `ClientHello`/`ServerHello` across cluster blades) – invoke it from SMO using `sgm_scope="local"` (so `g_cppcap` orchestrates blades once rather than nesting `N²` inside `all_sgms`), followed by `sgm_scope="all_sgms"` parsing/cleanup (`global -> local -> all_sgms`). Note that `g_cppcap` rejects several newer `cppcap` flags (such as `-l KERN -d out`), multi-layer `-I lo` capture duplicates packets `2–8x` across `DPDK`/`KERN` layers, idle SGMs produce empty `< 24`-byte `.pcap` files, and `-s <sec>` requires `R82.10+` – use `timeout -s INT <sec> g_cppcap ...` for cross-version capture duration limits.
    - SGMs in the same cluster (even within the same site) can diverge in local Gaia configuration (`show configuration`) and active per-VS dynamic routing (`routed`/BGP), and `gclish -c "show configuration"` can differ from local `clish -c "show configuration"`. Collect per-SGM outputs separately when auditing configuration or multi-SGM routing rather than assuming SMO-only `clish` or `gclish` reflects every blade.
  - **Quantum Spark / SMB (`Gaia Embedded`)**: Runs BusyBox POSIX `sh` with a restricted CLI and **no `python3`**; any script targeting SMB appliances must avoid bashisms, GNU-only flags, and Python dependencies.

## 2. On-Box Execution (`run-script`, `ScriptRepositoryService`, Gaia `python3`, `clish`)

- **Gaia Stdlib `python3` vs. Gaia Embedded `sh`**:
  - Standard Gaia (`R81.x` / `R82+`) ships a system `python3` interpreter (`~3.9` / `$CPDIR/Python/bin/python3`) containing only Python's standard library (no third-party PyPI packages). Using stdlib `python3` (`json`, `re`, `subprocess`, `xml.etree.ElementTree`) inside `run-script` or CDT helpers avoids brittle `awk`/`sed` quoting bugs when parsing structured outputs.
  - Reserve pure POSIX `sh` for minimal bootstrap wrappers or Quantum Spark (`Gaia Embedded`) targets where `python3` is absent.
- **`ScriptRepositoryService` Mechanics**:
  - Prefer `script-type="repository"` via `ScriptRepositoryService.ensure_repository_script()` and `ScriptRepositoryService.run_repository_script()` (or `ArodonataClient`'s repository script facade methods) over one-time inline scripts in restricted RBAC environments.
  - Execution sessions used by `ScriptRepositoryService` operate cleanly without requiring a destructive `publish` of policy changes; keep repository script registration (`add-repository-script` / `set-repository-script`) separated from read-only target execution when possible.
  - Check Point encodes `run-script` output inside Base64 `responseMessage` fields (and R82+ `show-repository-script` encodes script contents in `script-body`); Arodonata's `decode_base64_task_message()` and `ScriptRepositoryService` handle this decoding automatically.
  - Omit `"args"` completely from `run-script` payloads when arguments are empty—sending `args=""` triggers RBAC permission errors on accounts that lack one-time-script execution privileges.
- **`clish` Automation Rules**:
  - Execute configuration commands line-by-line via `clish -c "<cmd>" < /dev/null` (redirecting stdin from `/dev/null` prevents `clish` from hanging on interactive prompts or consuming heredoc input).
  - Always run `clish -c "lock database override" < /dev/null` before mutating commands: treat `CLICMD0201` (already locked by the current context) as benign, but **abort immediately** on `CLINFR0771` (database locked by another active administrator/session).
  - Issue a single trailing `clish -c "save config" < /dev/null` after all `set`/`add`/`delete` commands succeed rather than saving after every line.
  - Watch for Gaia `R81.x` vs. `R82+` `clish` grammar differences (for example, NTP server syntax errors returning `CLINFR0329` and stricter multi-line MOTD/banner quoting on R82+).
  - **Never** run `clish -c "show route"` on gateways carrying large BGP/OSPF routing tables (`>10,000` routes)—`clish` serialization can stall management CPU (`confd`); use kernel `ip route` / `vtysh` or Arodonata's `TopologyService` (`collect_gateway_routes`) instead.
- **SSH vs. CPRID (`run-script`) Performance & Concurrency**:
  - Direct SSH over a pooled or multiplexed connection (`10+` concurrent hosts, zero MDS load) is roughly `8x` faster than Management API CPRID (`~3.5 s` vs. `~28 s` across 9 gateways).
  - CPRID saturates around `2–3` concurrent tasks per MDS (higher concurrency grows CPM/FWM queues with minimal throughput gain) and is bounded by `task_waiter` polling floors. Maintain separate concurrency limits for SSH (`10+`) vs. CPRID (`2–3` per MDS) and treat CPRID as a fallback when SSH is blocked or keys are unavailable.
- **Zero-Argument Repository Scripts (Security & RO Execution)**:
  - Never deploy generic `eval "$1"` wrappers into Check Point Script Repository (arbitrary command execution risk for any caller). Instead, compile fixed, self-detecting, zero-argument bash bundles (omitting `args` on `run-script`), provision them idempotently once under RW credentials (`ensure_repository_script()` or offline `mgmt_cli -r true` bootstrap), and execute the exact same script body over SSH (fast path) or CPRID `repository` (RO API key fallback).
- **Multi-SGM Fan-Out (`gexec` vs. `g_all` vs. `gclish` vs. `asg_route`)**:
  - Prefer `gexec [-a] [-x TMO] -c "echo <b64> | base64 -d | bash" </dev/null` for parallel multi-SGM execution: Base64 wrapping eliminates remote shell quoting bugs, avoids `gclish` `tcgetattr()` errors and `g_all --vs` `CLINFR0139`/`CLINFR0771` races, and prefixes every line with `[<sgm_id>]` (e.g., `[1_01]`, `[2_01]`) for unambiguous demultiplexing. Note `-a` includes non-UP members (default without `-a` targets UP members only) and `-x <seconds>` caps waits on unresponsive blades.
  - Avoid unquoted `g_all` commands (arguments are re-split remotely; `g_all --vs 1,2` can trigger `CLINFR0139`/`CLINFR0771` lock/temp-file races), avoid `g_allc` for `show configuration` deduplication (per-blade hostname/timestamp headers always differ—deduplicate in Python instead), and avoid `asg_route --vs all` for bulk polling (`~40 s`, consumes `stdin` without `</dev/null`, IPv4-only unless `-6` is run separately, includes `VS 500`).

## 3. Software Inventory, Hotfixes & Central Deployment Tool (CDT, `sk111158`)

- **Single-Pass `cpinfo -y all`**: Run `cpinfo -y all` once and parse both `[FW1]` (major release and `Jumbo_Take`) and `[CPUpdates]` (installed hotfix bundles and Takes-less individual hotfixes) from that single output. Never invoke `cpinfo -y FW1` and `cpinfo -y CPUpdates` separately, as each invocation duplicates heavy package inspection overhead.
- **`cplp list` Live Patch Inventory**:
  - Invoke `/opt/cplp/bin/cplp list --json` (or `cplp list` with plain-text fallback when older builds lack `--json`).
  - Account for Check Point's `14`-day live patch retention/lifetime metadata when tracking temporary hotfixes that are not persisted across full Jumbo Hotfix Accumulator (JHA) upgrades.
- **`autoupdatercli show` Quirks**:
  - Parse `"repository-packages"` defensively: Check Point emits the literal string `"empty"` when no packages are present instead of an empty JSON array `[]`.
  - Parse boolean-looking fields defensively: Check Point frequently emits string literals `"true"` and `"false"` rather than JSON booleans.
- **CDT (`sk111158`) XML & CSV Constraints**:
  - Ensure all CDT pre/post/custom helper scripts carry `0700` executable permissions (`chmod 0700`) and Unix LF line endings (strip CRLF `\r\n` -> `\n` before bundling, as Windows line endings break `/bin/sh` shebangs on Gaia).
  - CDT `<execute_script>` XML elements are **non-parameterized**: pass configuration variations via distinct helper wrappers or environment/config files staged alongside the package rather than expecting parameterized XML attributes.
  - Interpret CDT script exit codes accurately: `0` means success with no reboot required, `222` means success requiring a gateway reboot/continuation step, and any other non-zero code signals failure.

## 4. Standalone CLI Lifecycle (`arodonata` SQLite Cache + `arlogi`)

- **Ephemeral `:memory:` vs. Persistent SQLite Cache**:
  - For single-shot read/check CLI scripts, omit `engine` (`engine=None`, defaulting to `sqlite+aiosqlite:///:memory:`) and wrap `ArodonataClient` in `async with` (which calls `await client.close(logout=True)` cleanly).
  - For multi-step human-in-the-loop CLI workflows (`plan` -> review -> `apply`), configure a file-backed SQLite URL (`ARODONATA_DATABASE_URL="sqlite+aiosqlite:///./state/arodonata_cache.db"`) so warm cache tables survive across invocations.
  - Never hold open SQLite write transactions across `api_call()` network I/O (`ArodonataClient` and `SqlCacheAdapter` keep DB reads/writes short and outside HTTP awaits to avoid `database is locked` contention).
- **Idiomatic `arlogi` CLI Logging**:
  - Initialize logging once at CLI startup with `arlogi.setup_logging(level="INFO", json_file_name="logs/cli.jsonl", json_file_only=False)` so human-readable logs appear on stderr/stdout while structured JSONL records are written to disk, and obtain module loggers via `arlogi.get_logger(__name__)`.
  - Pass structured metadata via keyword arguments (`logger.info("sync completed", domain=domain, count=total)`) and **never** pass `sid`, `api_key`, `password`, or raw auth headers in log messages or `extra` kwargs.

## 5. VPN CLI, Kernel Tables & SmartLog IKE Quirks (R82.10 / R82.20)

- **SmartLog `blade:"VPN"` Is Canonical for IKEv2 Phase 1 DH & ML-KEM/Kyber (`EA-049`)**:
  - Neither `vpn tu tlist` nor interactive `vpn tu` prints Phase 1 Diffie-Hellman groups or ML-KEM/Kyber additional key exchanges.
  - Query SmartLog via Management API `show-logs` with `blade:"VPN"` (NOT `blade:"IPsec VPN"`, which returns `0` records). Hybrid PQC negotiations emit `AKE1: ML-KEM 1024.` on `Intermediate` (`IKE_INTERMEDIATE`) records identically regardless of `use_mlkem_over_kyber=0` or `1`; correlate `Initial`, `Intermediate`, and `Auth` records by `(orig, cookiei)` and match active tunnel SPIs via `srckeyid` / `dstkeyid`.
  - On ClusterXL Active-Up pairs, SmartLog IKE records are attributed to the active member's hostname (`orig`); the parent cluster object name carries zero entries, and the standby holds the state-synced SA with an identical `Out SPI` but omitted `In Stat` / `Out Stat` lines (`EA-049`).
- **`vpn shell` Removal & Interactive `vpn tu` EOF Loop**:
  - `vpn shell` is removed on Gaia `R82+`.
  - Interactive `vpn tu` loops indefinitely on EOF unless terminated with a blank `<Enter>` line (for example, `printf "1\n\n" | vpn tu`).
- **`vpn tu tlist` Stale `Disconnected` Boxes & ClusterXL Standby Omissions**:
  - `vpn tu tlist` retains stale `Disconnected` / `No outbound SPI` tunnel boxes for roughly `60s` after teardown (mislabeled as `IKEv1` on `R82.20`).
  - ClusterXL Standby members omit `In Stat` / `Out Stat` lines on state-synced `Connected` tunnel boxes; do not treat missing stat lines on Standby as a parse error or broken tunnel.
  - On R82.10/R82.20, `vpn tu tlist` prints peers as `|`-bordered ASCII table rows – e.g. `| Peer: 10.192.13.64 - cnbei-cl1-8210-64 | MSA: <addr> | i: 2 ref: 3 |` – not bare `Peer:` lines; parsers must strip the `|` borders before extracting fields.
- **Case-Sensitive `cpstat vpn` Flavors**:
  - `cpstat vpn` flavor names are strictly case-sensitive: use `-f IKE` (uppercase) for IKE stats and `-f ipsec` (lowercase), which is the only flavor exposing `IPsec Remote Access Licenses:`. Passing `-f remote_access` fails with `RC=1`.
- **Kernel Table & `fw ctl` Quirks**:
  - `fw tab -t ike2sas` fails silently with `RC=0` (empty/non-existent table); use the real kernel tables `ikev2_sas`, `IKE_SA_table`, and `userc_users`.
  - `fw ctl get int ike_support_ike_fragmentation` fails with `RC=137` on R82.10/R82.20 gateways; do not rely on it in non-interactive probes.
  - `fw tab -t <tbl> -s` prints a whitespace-delimited summary row (e.g. `localhost ikev2_sas 461 1 1 0`) without a `#VALS =` header; parse the row positionally rather than expecting a `#VALS` line.


---

## Project Changelog (v2.12.3)

*(source: `docs/CHANGELOG.md`)*

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## v2.12.3 (2026-12-30)

### Fixed

- **Security & MCP (`#203`):** JWT `AccessToken.subject` + issuer binding and standalone `expires_at` 401 enforcement (`DA-005`), proportional force-mode fan-out quota for `show_rulebase`/`locate_rules` (`DA-006`), multi-MDS shared-domain (`Global`) and combined `domain`+`domains` quota/cache fixes (`DA-017`, `DA-025`), cancel-resilient `StagedSessionRegistry` cleanup & `ServerIdentityError` propagation in `api_call` logout (`DA-014`), `ClientLifecycleMixin.write_session()` `PUBLISH_INDETERMINATE` invalidation (`DA-001`), direct-hostname IP-pin & dual-key TOFU TLS verification (`DA-011`), `authorization` credential redaction (`DA-016`), and `NoDecode` env-var parsing for `vsnext_smo_map` & nested JSON settings (`DA-013`).
- **Discovery, Rulebase & Cache (`#204`):** Fail-closed MDS partial `show-domains` handling preventing fake `SMC User` poisoning (`DA-002`), unified `_extract_server_mds_ip()` cluster IP extraction (`DA-023`), cache-only placeholder `DomainInfo` guard (`DA-018`), `RulebaseRefreshService` full-fresh fast-path discovery failure & `SyncStartedEvent` preservation (`DA-010`), `CachedRulebaseSource` Variant A post-refresh checks (`DA-019`), `EA-052` layer metadata enrichment in `collect_package_rulebase_slice()` & inline-layer cycle/parent guards (`DA-012`, `DA-030`), and pre-upgrade L2 Virtual Switch SQL filter admission (`DA-015`).
- **CPCRUD Safety (`#205`):** Cancel-resilient `_discard_and_logout_staged_info()` & zero-ghost staged-session rollback (`DA-009`), NAT `match_rule()` catch-all hardening (`DA-004`), `REQ-CPCRUD-034` url-list/groups/bool-port validation guards (`DA-022`), entity planner & JSON Schema `$defs` deduplication (`DA-026`), and collision-free `planned:` UID allocation (`DA-029`).
- **Topology, Gateway Execution & Spec Alignment (`#206`):** Per-AF `has_live_routes` isolation in dual-stack scoring (`DA-003`) & IPv6 `/0` prefix preservation (`DA-028`), healthy-VS isolation in `slice_sgms_for_vs()` (`DA-007`), unified `_validate_route_cli_output()` with `VSX_BUNDLE_START_MARKER` handling on SSH-to-inline-CPRID fallback (`DA-008`, `DA-024`), `decode_cprid_task_output()` `"tasks"` guard (`DA-020`), `show-logs` synchronous cursor alignment across `pager.py`/`EA-011`/`SCN-TRANS-006-3` (`DA-021`), and `EA-035`/`EA-051` contract links (`DA-031`).

### Refactored

- **Refactoring (`#207`):** Split `core/context.py` into `core/_context/` with unified guarded discard (`DA-032`), extracted `AssetCacheMixin` into `adapters/storage/cache/assets.py` with streaming expunge (`DA-033`), unified typed-cache overlay/pagination & `SearchService` fallback limit-after-overlay parity (`DA-027`), and consolidated `parse_bool_flag()` across reports & rulebase (`DA-034`).

## v2.12.2 (2026-12-25)

### Fixed

- **sessions,tls,mcp** (`#198`): `WriteSession` indeterminate publish tracking (`WriteSessionCommandTracker`), trailing-dot FQDN TLS canonicalization & `TrustStore` collision guard, multi-server MCP SID redaction, linear-time quoted-secret & mapping-key redaction, `AuthContext.identity_key_for()` pepper precedence, `SessionCleaner` 200-page ceiling guard, `LoginCoordinator` SID metadata cleanup, and MCP `domain`+`domains` quota/cap merge (Audit Wave 1).
- **cpcrud** (`#199`): cleanup-rule lowercase `'any'` guard fix, unnamed auto-name schema/validator relaxation (`REQ-CPCRUD-038`/`039`) + conflict/empty-name fail-closed guards, `_planner_where_used.py` extraction under 700 LOC cap, staged publish `ADR-001` indeterminate/`CancelledError`/`GeneratorExit` handling, and retry warning folding (Audit Wave 2).
- **rulebase,reports,pager,locks** (`#200`): cold-cache `RefreshOutcome` live-fallback & `RULEBASE_REFRESH_FAILED` warnings, `collect_domain_rulebase_snapshot` `show-*-layers` metadata enrichment & self-parenting guard (`EA-052`), context-aware layer prefix selection in change reports, fail-closed `_coerce_page_int` pagination parsing, cancel-resilient lock/asset/rate-limiter cleanup, and SQL `exclude_global` pushdown in `SearchService` (Audit Wave 3).
- **topology,gwexec,scripts,testing** (`#201`): fail-closed topology annotation/exclusion delete guards, `TaskGroup` `BaseExceptionGroup` `ServerIdentityError` priority & SID scrubbing, non-SIC post-dispatch SSH error preservation, consolidated shared SSH/CPRID transport & per-MDS ceiling/narrowing semaphores, fail-closed `ScriptRepositoryService` task-details decoding, `AsyncSshGatewayCliAdapter` stale-retry `dispatch_phase`, hybrid LPM `prefer_live_tier=False`, `check_contracts.py` `from pkg import submod` AST gate, `ADR-019` contract headers, and `show-logs` spaced `field: value` tokenizer alignment (Audit Wave 4).

## v2.12.1 (2026-12-23)

### Fixed

- **core** (`#193`): explicit `known_sids` redaction on `RepositoryScriptExecutionOutcome.args`, in-lock + guarded failure recording in `DomainSyncCoordinator` (never regressing newer `status="ok"` slices or swallowing `ServerIdentityError`), exact requested task-ID coverage in `TaskWaiter`, fail-closed `pager.py` / `show-domains` / `SessionCleaner` pagination and blank-counter handling, and `case_insensitive` preservation in `WriteSession` overlays.
- **gwexec,mcp** (`#194`, `ADR-019`): dispatch-phase-gated ad-hoc SSH→CPRID fallback, fail-closed empty CPRID `tasks: []` decoding across both decoders, VS-wrapped ad-hoc stdout marker validation, pre-dispatch refusal (`ssh_bounded_streaming_unsupported`) for run-only SSH connections under `max_output_bytes`, `cache_control(scope="domains")` selector validation and proportional quota charging, and invocation-owned MCP quota rollback.
- **testing,ci** (`#195`): fail-closed baseline capture and corrupt-state quarantine in `examples/_session_guard.py`, HTTP 400 rejection of malformed/non-object JSON bodies in `mock_server.py`, per-class `check_api_contract_doubles.py` v2 ratchet, process-wide `ContractCheckingApiPort` teardown guard, star-import rejection in `check_outbound_boundary.py`, SHA-256-suffixed lab lock files in `tests/integration/lab_env.py`, and `EA-051` archived task path fix.
- **search,cpcrud** (`#196`): pushdown of `tags`, `port`, ASCII `protocol`, and ASCII `name_pattern` (with opt-in `match_identifiers` and fail-closed `max_scanned_rows` budget) before `max_cache_scan_rows` in `SearchService.query_objects()`, plus decomposition of `cpcrud/differ.py` and `cpcrud/expressions.py` below 700 LOC with dynamic `cpcrud/*.py` LOC gate discovery.

## v2.12.0 (2026-12-20)

### Feat

- **testing**: add R82.10/R82.20 built-in VPN CLI fixtures (`vpn tu tlist`, `fw tab -t <table> -s`, case-sensitive `cpstat vpn`) and ClusterXL active-member SmartLog `orig` attribution (`Dataset v1.5.6`) (#190)

### Fix

- **core**: audit remediation wave 1 – topology external-interface reconciliation (`REQ-TOPO-044`), `WriteSession` indeterminate-publish/cancel-drain/pre-send-rollback integrity (`EA-050`), session-guard self-exclusion, MCP cross-scope live quota, CPCRUD planner empty-key guard, and pager positional fallback (#187)
- **testing**: audit remediation wave 2 – UTF-8 `surrogateescape` test-control auth, `run-script` task path-traversal guard, explicit `uid` uniqueness on `add-*`, `show-changes` unsupported-combination validation, R82.10/R82.20 VPN/run-script quirks (`EA-049`/`EA-051`), and spec/contract hygiene (#188)

### Refactor

- **core**: audit remediation wave 3 – strict `TYPE_CHECKING` typing across `search`, explicit `DomainService` injection, shared `_overlay_pagination` helper, and dead-code cleanup (#189)

### Docs & Tests

- **docs**: fix verified doc-drift findings and rebuild NotebookLM/plugin bundles (#186)
- **integration**: probe bounded `show-changes` session pairs in live `EA-S5` test (#191)

## v2.11.0 (2026-12-18)

### Feat

- **testing**: add PQC VPN classification spectrum to enterprise dataset (#184)
- **cpcrud**: add global domain object prefix for MDSM Global domain (#182)

### Fix

- **cpcrud**: repair global_object_prefix in planner entity steps (#183)
- **testing**: canonical collection-key resolution and split-brain prevention (#181)

## v2.10.2 (2026-12-17)

### Fix

- **storage**: make legacy shared-cache migration resumable with SQL pushdown (#179)
- **testing**: align R82.20 blade:"VPN" SmartLog schema and nested filter matching (#178)

### Fixed

- **storage,cache,contracts,adr,testing** (`REQ-CACHE-001`, `REQ-CACHE-038`, `ADR-018`): Made legacy shared-cache migration in `DatabaseManager.initialize()` resumable and SQL-pushed via `src/arodonata/adapters/storage/_legacy_migration.py` (PostgreSQL `(raw_data -> 'domain') ->> 'domain-type'` and SQLite `json_valid()`-guarded `json_extract()` with Python defense-in-depth), 3-phase per-batch commits under session-level `pg_advisory_lock` (with `shielded_best_effort` rollback-before-unlock and fail-closed `conn.invalidate()`), and nullable `legacy_shared_migrated_at` on `arodonata_schema_version` for O(1) future `schema_hash` skips; documented async-generator (`yield` / SSE) `ContextVar.reset()` warnings in `auth_context()`/`user_context()` and `sdk-quickref.md`; and accepted `ADR-018`.
- **testing,logs,pqc** (`REQ-ITEST-059`, `REQ-ITEST-061`, `EA-049`): Aligned built-in `blade: "VPN"` IKE negotiation log fixtures (`src/arodonata/testing/_dataset_logs.py`) to the canonical R82.20 SmartLog schema (`vpn_feature_name`, `scheme`, `description`, `methods: list[str]`, IP-literal `peer_gateway`, nested `peer_gateway_attr`, `cookier`, `ike_ids`) removing synthetic flat keys (`ike_version`, `ike_phase`, `ike_methods`, `message`); added nested-`Mapping` recursion in `_replay_log_filter.py` while keeping exact scalar matching on `blade:"VPN"`; bumped `enterprise_raw_dataset` to `v1.5.3` preserving all manifest counts (`total_logs=176`, `total_vpn_ike_logs=20`); and updated `EA-049` plus Check Point API quirks and mock-server guides.

## v2.10.1 (2026-12-17)

### Feat

- **testing**: document R82.20 VPN quirks and add blade:"VPN" IKE log fixtures (#176)

### Fix

- **testing**: align R82.20 HTTPS log fields and add plural gateway reads (#175)

## v2.10.0 (2026-12-16)

### Feat

- **testing**: add stateful show-logs emulator and HTTPS Inspection/Firewall/VPN/IPS log fixtures (#172)
- **testing**: add unified SSH/CPRID command fixtures and PQC/HTTPS/VPN/CA policy mock APIs (#171)
- **testing**: add arodonata-mock CLI, transport profiles, dataset overlays, hooks, and runtime test controls (#170)

### Added

- **testing,cli,docker,adr** (`REQ-ITEST-052`, `REQ-ITEST-053`, `REQ-ITEST-054`, `REQ-ITEST-055`, `REQ-ITEST-056`, `ADR-017`, `EA-037`): Added standalone `arodonata-mock` CLI entrypoint (`arodonata.testing.mock_server:main`), optional `mock` extra (`cryptography>=44.0.0`), multi-stage non-root `Dockerfile.mock` (excluded from sdist), and AST extraction boundary enforcement in `tests/unit/test_wave6_testing_decomposition.py`; added frozen `TransportProfile` (`TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, `TRANSPORT_SSH_ONLY`), named profile registry (`get_profile`, `list_profiles`, `get_transport_profile`, `list_transport_profiles`, composite presets `mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`), `--profile`/`--transport`/`--list-profiles`, and runtime `FileReplayApiMock.set_profile()`; added declarative in-memory `overlay_dirs` (`--overlay-dir`, collection upsert + `__delete__` tombstones, detail/rulebase deep merge + `__replace__`, `cli/` overrides, and `logs/` seam); added composable Python API hooks (`ReplayCallContext.call_default()`, `register_api_hook`, `clear_api_hooks`), unified SSH/CPRID CLI hooks (`CliCallContext`, `CliHookResult`, `register_cli_command_handler`, `clear_cli_command_handlers`), and `MockExtension` protocol (`--extension`); added opt-in authenticated runtime control endpoints (`POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, `POST /__testing__/seed`) with deterministic in-memory `snapshot_state()`/`restore_state()`/`reset()` isolation; and published accepted `ADR-017` (#170).
- **testing,cli,pqc** (`REQ-ITEST-057`, `REQ-ITEST-058`, `REQ-ITEST-059`, `EA-038`..`EA-043`): Consolidated SSH and CPRID (`one time` and `repository`, compiled `GatewayCommandBundle` and standalone scripts) command resolution into single-source 6-tier `resolve_cli_command_output()` in `src/arodonata/testing/_cli_hooks.py`; added built-in deterministic Check Point CLI/CPRID fixture responder (`_cli_builtin_fixtures.py`) covering `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, and `clish -c "show configuration"` (`R81.20` vs `R82`/`R82.20` syntax, Scalable Platform per-SGM `gexec -a` blocks, and VSX `vsenv` blocks); bumped `enterprise_raw_dataset` to `v1.4.0` (`_dataset_pqc_policy.py`) and added PQC/HTTPS Inspection/VPN/PKI Management API emulation (`_replay_pqc_reads.py`) for `show-https-layers`, `show-https-rulebase`, `show-multiple-key-exchanges*`, `show-vpn-communities-{meshed,star,remote-access}`, `show-{trusted,external-trusted,opsec-trusted}-cas`, and `show-interoperable-devices` with `v1.9` vs `v2.2` version gating, `ApiContractChecker` validation, `where-used`, and delete referential integrity (#171).
- **testing,logs,pqc** (`REQ-ITEST-060`, `REQ-ITEST-061`, `REQ-ITEST-062`, `EA-044`, `EA-045`): Added stateful synchronous Check Point Management API `show-logs` emulator (`_replay_logs.py`) with two-phase `new-query`/`query-id` cursor pagination (256-cursor LRU), fail-closed recursive-descent SmartConsole filter parser (`_replay_log_filter.py`), `time-frame`/`custom` ISO-8601 window filtering, `top` aggregation, `returned-fields`/`sort`/`group` validation, and `v1.9`..`v2.2` `type` gating; bumped `enterprise_raw_dataset` to `v1.5.0` (`_dataset_logs.py`) with ~156 deterministic `relative_age_seconds` log entries across all 9 user domains covering all 4 HTTPS Inspection PQC dual-leg postures (`both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, `both_legs_classical`), `Bypass`, TLS failures, `Control`, Firewall, VPN, IPS, Application Control, and Audit logs; and wired layered `logs/` overlays, `seed_logs()`/`set_log_reference_time()`, `POST /__testing__/seed` log support, and `snapshot_state()`/`restore_state()`/`reset()` isolation (#172).

### Fixed

- **docs** (#173): Remediated verified documentation drift across architecture, configuration, user-guide, and MCP documentation (`docs/architecture/caching-and-sync.md`, `docs/architecture/index.md`, `docs/configuration/index.md`, `docs/mcp/index.md`, `docs/user-guide/change-report.md`) and synchronized `docs-notebooklm/*`.

## v2.9.4 (2026-12-16)

### Feat

- **topology**: refine routing-defined reconciliation semantics and add hybrid live route prediction (#167)

### Fix

- **storage**: replace external SQLite listeners with lazy per-connection init (#168)

### Added

- **topology,client,contracts,adr,testing** (`REQ-TOPO-044`, `REQ-TOPO-045`, `REQ-CLIENT-009`, `ADR-015`, `INV-TOPO-007`): Added keyword-only `include_routing_defined_live_routes: bool = False` (fail-closed `ValidationError` on non-`bool`) to `find_affected_gateways()` on `ArodonataClient`, `TopologyService`, and `policy_matcher` for cache-only 4-tuple-scoped `(mgmt_name, domain_name, gateway_uid, interface_name)` hybrid static + routing-defined live route prediction with zero extra MDSM/SSH/CPRID calls, zero false `conflict_missing_in_live_routes` penalties on sibling static interfaces, pure-LPM single-tier comparison (`prefer_live_tier=False`), static-first external fallback, and deterministic live-source tie-breaking (`connected_route` < `gaia_static_route`/`clish_route`/`vs_static_route` < `bgp_route`/`ospf_route`); added plain Python `@property` actionable helpers (`TopologyDiscrepancy.is_actionable`, `TopologyReconciliationReport.actionable_discrepancies`, `active_discrepancies_count`) preserving Pydantic `model_dump()` and JSON schemas; and published accepted `ADR-015` plus `INV-TOPO-007` in `openspec/contracts/TopologyService.yaml`.

### Fixed

- **storage,cache,contracts,adr,testing** (`REQ-CACHE-030`, `REQ-CACHE-035`, `REQ-CACHE-036`, `REQ-CACHE-039`, `ADR-016`): Eliminated SQLAlchemy `connect`/`checkout` listener attachment and removal on caller-supplied external SQLite `AsyncEngine` instances in `DatabaseManager` to prevent `RuntimeError: deque mutated during iteration` races under concurrent `ArodonataClient` / `DatabaseManager` lifecycles; added lazy idempotent per-connection initialization (`_ensure_sqlite_connection_ready_sync()` via `await conn.run_sync(...)`) before `BEGIN IMMEDIATE` in `initialize()` and on `session()` checkout (`self._engine.connect()` + `self._session_factory(bind=conn)`) registering `arodonata_lower` once per physical DBAPI connection and enforcing non-downgrading `PRAGMA busy_timeout` without triggering transaction autobegin; published accepted `ADR-016` referenced by `openspec/contracts/InventoryCacheMixin.yaml`; and added concurrent lifecycle churn stress and static AST barrier tests (`tests/unit/test_storage.py`, `tests/unit/test_shared_db_coexistence.py`, `tests/unit/test_cache_streaming_hydration.py`).
- **topology** (`REQ-TOPO-044`, `ADR-015`): Added shared `_is_routing_defined_behind_mode()` and `_is_routing_defined_interface()` helpers in `core/services/topology/_shared.py` (adopted in both `reconciler.py` and `diagnostics.py`) so only non-external routing-defined interfaces (`network defined by routing`, `defined by routes`, `route`/`routes`) emit `resolved_by_routing` (`severity="info"`), while `not defined`, empty `behind_mode`, missing SmartConsole interfaces, and `is_external=True` interfaces emit `missing_in_topology` (`"info"` when suppressed, else `"warning"`).

## v2.9.3 (2026-12-15)

### Fix

- **gateway-exec**: route cross-domain VSX CPRID via node_domain_name and fix CPMI L2 switch classification (#165)

### Fixed

- **gateway-exec,topology,assets,testing** (`REQ-TOPO-033`, `REQ-TOPO-035`, `REQ-GWEXEC-004`, `REQ-GWEXEC-015`, `REQ-CACHE-029`, `REQ-ITEST-051`, `ADR-014`, `EA-035`, `EA-036`): Added `node_domain_name` on `GatewayCliTarget` and `NodeExecutionResult` so cross-domain VSX CPRID `run-script` execution, `AutoScriptModeResolver`, and `VsxNodeCoalescer` CPRID isolation route via the physical VSX member's parent domain while preserving Virtual System `domain_name` persistence and on-demand targeted parent-domain hydration; added public `extract_cprid_execution_domains()` and `resolve_cprid_execution_domains()` downstream seams on `ArodonataClient`, `GatewayExecutionService`, and `TopologyService`; updated `_is_l2_virtual_switch()` and `VSXRelationshipManager._merge_generic_vsx_objects()` to classify CPMI `show-generic-objects` L2 Virtual Switches (`isBridge=True` or `firewall="NOT_MINUS_INSTALLED"`) as `virtual_switch` while guarding Bridge-mode L2 Firewall Virtual Systems; and hardened `FileReplayApiMock` to reject cross-domain `run-script` targets with HTTP 404 `generic_err_object_not_found`.

## v2.9.2 (2026-12-14)

### Feat

- **storage**: deduplicate Global and data-domain objects and services (Wave 4B) (#163)
- **topology,cache**: load targeted BFS objects and stream cache hydration (#162)
- **topology,sessions,ci**: optimize topology reconciliation, harden LoginGate, add outbound boundary gate, and close doc-drift (#161)
- **cpcrud,sessions**: harden CPCRUD, WriteSession, and contracts v2 (Wave 2E) (#160)
- **gateway-exec**: harden gateway exec, ssh adapter, scripts, and v2 contracts (#159)
- **topology**: harden IPv6/interval algebra, v2 contracts, and property oracles (#158)
- **reports,contracts**: harden change reports, add ChangeReportService contract, and extend contract schema v2 (#155)
- **rulebase**: add algebraic types, fail-closed paging/cache policy, contracts, and property oracles (#154)
- **transport**: add algebraic failure/status types, socket hardening, contracts, and fault-injection suites (#153)
- **seams,testing**: add PeerAddressPolicy, downstream re-exports, topology filter, and testing kit (#152)
- **cache**: isolate cache queries via ObjectQuery, ServiceQuery, and RawFilter (ADR-004) (#151)
- **testing,sessions,openspec**: implement and archive Wave A contract gate, property suite, server profiles, and domain target typing (#149)

### Added

- **cache,storage,contracts,adr,testing** (`REQ-CACHE-033`, `REQ-CACHE-036`, `REQ-CACHE-037`, `REQ-CACHE-038`, `ADR-013`, `EA-021`, `EA-034`, `INV-CACHE-004`, `INV-CACHE-005`): Added four additive SQLModel tables (`arodonata_shared_objects`, `arodonata_object_refs`, `arodonata_shared_services`, `arodonata_service_refs`; `ARODONATA_TABLE_NAMES` `18 → 22`) to deduplicate inherited `global domain` (`"Global"`) and built-in `data domain` (`"Check Point Data"`, `"IPS Data"`) catalogs to `1x` canonical storage across `"Global"` and all CMAs without altering `arodonata_objects` or `arodonata_services` DDL; added `global_authoritative` vs `cma_inferred` authority precedence (split PK-sorted unconditional/conditional upserts with monotonic `updated_at` guard preventing PostgreSQL `ON CONFLICT` cardinality errors on mixed-domain batches, non-polluting `include_global=False` CMA auto-seed, and atomic authority demotion when `"Global"` refs are deleted), transaction-scoped `blake2b` PostgreSQL `pg_advisory_xact_lock` serialization (`objects` before `services`), local-vs-reference mutual exclusion, and `<= 500`-chunked / `(mgmt_name, type)` orphan GC; added two-branch `UNION ALL` + `INNER JOIN` query compilation with PK-indexed `NOT EXISTS` rolling-deploy local guards (`adapt_on_names=True`) preserving transparent `CPObject`/`CPService` projections, `exclude_global`, `get_*_by_uid`, `has_cached_objects`, and `list_distinct_object_domains`; upgraded `InventoryCacheMixin.get_services()` to `1,000`-row chunked `stream_scalars` + per-record `expunge()` + `shielded_best_effort(stream.close())` (`INV-CACHE-004`); added `O(N)` two-pass keyset-paginated (`id > :last_id LIMIT 5000`) zero-loss legacy database migration without `DROP TABLE` or resetting `arodonata_domain_sync_state` (requires non-rolling writer shutdown during the schema-hash upgrade); accepted `ADR-013` and updated `docs/architecture/database-schema.md` (`22` tables) plus `docs/troubleshooting/checkpoint-api-quirks.md`; promoted `EA-021` and `EA-034` to `live-verified` with read-only MDSM probe tests (`tests/integration/b1/test_external_assumptions_probe.py`); and expanded unit, legacy-upgrade, streaming-services, downstream-parity (`FileReplayApiMock`), and mixed local+shared Hypothesis oracle suites (`tests/unit/test_shared_object_deduplication.py`, `tests/unit/test_cache_streaming_hydration.py`, `tests/unit/test_storage.py`, `tests/property/test_cache_query_oracle.py`).
- **topology,cache,contracts,adr,testing** (`REQ-TOPO-042`, `REQ-TOPO-043`, `REQ-CACHE-036`, `ADR-012`, `EA-021`, `EA-034`): Added `case_insensitive: bool = False` on `ObjectQuery`/`ServiceQuery` with deterministic SQLite `arodonata_lower` UDF registration on both `connect` and external-engine `checkout` (zero DDL/schema changes) and PostgreSQL `lower(...) IN` compilation; switched `InventoryCacheMixin.get_objects()` to `1000`-row streaming partitions with per-record `expunge()`, inline post-filter `offset`/`limit`, and `shielded_best_effort` cursor cleanup (`INV-CACHE-004`); extracted targeted DB+`WriteSession`-overlay BFS loader in `core/services/topology/_object_loader.py` (indexed `case_insensitive=False` lookup for UUID UIDs, `<= 500`-item SQLite chunking, `topology_hydrated_objects_count` telemetry, soft `> 5000` warning) and public `SessionOverlay.is_object_deleted()`; added `INV-TOPO-006` to `openspec/contracts/TopologyService.yaml`, `INV-CACHE-004` to `openspec/contracts/InventoryCacheMixin.yaml`, accepted `ADR-012`, and `EA-034`; and added fail-closed unfiltered-cache spy, `20,500`-host `< 25 MB` `tracemalloc` scale, overlay rename-shadowing, pre-warmed external `StaticPool` UDF, and streaming cancellation test suites (`tests/unit/test_topology_targeted_object_loading.py`, `tests/unit/test_cache_streaming_hydration.py`).
- **topology,perf,ci,testing** (`REQ-TOPO-041`, `REQ-ITEST-050`): Added dual-stack `MergedIntervalIndex` and static balanced binary `ContainingIntervalIndex` in `core/services/topology/_interval_index.py` (replacing `O(S * R)` reconciliation scans in `reconciler.py` while keeping both modules `<= 700` LOC); added lazy 2-worker `ThreadPoolExecutor` offload in `_shared.py` (`>= 256` aggregate topology entries and `>= 32,768`-char CLI route outputs); added zero-baseline alias-resolving `scripts/check_outbound_boundary.py` wired into `.github/workflows/specs.yml`; and added Hypothesis oracle suite (`tests/property/test_topology_interval_index.py`), deterministic perf/scaling tests (`tests/unit/test_topology_reconcile_perf.py`), and outbound boundary smoke-drill tests (`tests/unit/test_check_outbound_boundary.py`).
- **cpcrud,sessions,contracts,adr,testing** (`REQ-CPCRUD-033`, `REQ-CPCRUD-034`, `REQ-CPCRUD-035`, `REQ-CPCRUD-036`, `REQ-CPCRUD-037`, `REQ-SESS-028`, `REQ-SESS-029`, `ADR-011`, `EA-032`, `EA-033`): Added closed `StrEnum` types (`WriteSessionState`, `PublishOutcomeKind`, `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`) while keeping flat `NameConflictPolicy`/`IpConflictPolicy` `Literal` aliases intact for `typing.get_args()`; added shared `classify_publish_outcome()`, explicit `WriteSession` transition methods and in-block manual `publish`/self-`discard` checkpoint tracking (`last_checkpoint`, `has_uncommitted_writes`, `is_closed`), and `discard_on_exit: bool = True` keyword-only parameter on `write_session()`/`open_api_write_session()`/`run_write_session_lifecycle()`; extracted `cpcrud/_validation.py` (`<= 700` LOC) and `cpcrud/_executor_lifecycle.py` (`<= 700` LOC) with loop-scoped `StagedRegistryGuard` (`asyncio.Lock` + `in_flight_keys` + close guard); added idempotent `CPCRUDService.close()` and `Executor.close()` wired into `ArodonataClient.close()` preserving remote `keep_session=True` staged sessions; published accepted `ADR-011`, `EA-032`/`EA-033`, upgraded `openspec/contracts/CPCRUDService.yaml` (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`) to v2, added `openspec/contracts/WriteSession.yaml` v2 (`INV-WS-001..003`), expanded `tests/property/test_cpcrud_state_machine.py` and `tests/property/test_secret_canary.py`, and added Hypothesis property/stateful suites `tests/property/test_cpcrud_validation_invariants.py`, `tests/property/test_write_session_invariants.py`, and unit suite `tests/unit/test_cpcrud_hardening.py`.
- **gateway-exec,ssh,scripts,contracts,adr,testing** (`REQ-GWEXEC-010`, `REQ-GWEXEC-011`, `REQ-GWEXEC-012`, `REQ-GWEXEC-013`, `REQ-GWEXEC-014`, `ADR-010`, `EA-028`, `EA-029`, `EA-030`, `EA-031`): Added optional `peer_address_policy: PeerAddressPolicy | None = None`, optional `max_output_bytes`, `allow_stale_retry: bool | None = None`, and safe `__repr__`/`__str__` (preserving `_password`/`_passphrase` compatibility attributes) to `AsyncSshGatewayCliAdapter`; added static `N²` global-wrapper misuse guard (`g_cppcap`, `g_fw`, `g_tcpdump`, `g_all`, `gexec`, `gclish` at command position or inside `bash -c` / `sh -c` / `eval` / `$(...)` / backticks / `xargs` within `all_sgms`/`gexec`) and explicit `global -> local -> all_sgms` ordering in `compile_gateway_command_bundle()`; upgraded `openspec/contracts/GatewayExecutionService.yaml` (`INV-GWEXEC-001..005`) to v2 and added v2 contracts `openspec/contracts/ScriptRepositoryService.yaml` (`INV-SCRIPT-001..003`) and `openspec/contracts/AsyncSshGatewayCliAdapter.yaml` (`INV-SSH-001..004`), accepted `ADR-010`, updated `docs/troubleshooting/checkpoint-ops-quirks.md` (`g_cppcap` SMO `local` usage, `-I lo` duplication, `< 24`-byte idle `.pcap`, `timeout -s INT`, `Type: Virtual Switch` filtering for non-`500` VSIDs such as `VSID 1`), and added Hypothesis property/canary suites (`tests/property/test_gateway_exec_invariants.py`, `tests/property/test_asyncssh_invariants.py`) plus real-`bash` fallback tests and `<= 700` LOC enforcement across `gateway_exec/`, `scripts/`, and `adapters/ssh/`.
- **topology,contracts,adr,testing** (`REQ-TOPO-037`, `REQ-TOPO-038`, `REQ-TOPO-039`, `REQ-TOPO-040`, `ADR-009`, `EA-026`, `EA-027`): Added validated frozen/slotted `AddressSpan(ip_version, lo, hi, prefix_len)` (`IPInterval` alias) with `bool`/bounds enforcement and interval helpers (`.contains()`, `.overlaps()`, `.span_len()`, `.is_default_route()`), `strip_ipv6_scope()`, `AddressFamily(IntEnum)`, and eight closed topology `StrEnum` kinds (`TopologySourceKind`, `TopologyZoneKind`, `AntiSpoofingKind`, `FlowMatchKind`, `AnnotationDispositionKind`, `ExclusionScopeKind`, `DiagnosticCodeKind`, `DiscrepancyKind`) compatible with `Literal` aliases and `STATIC_TOPOLOGY_SOURCES`; added keyword-only `min_internal_ipv6_prefix_len: int | None = None` (`0..128`, rejecting `bool`, preserving `external ::/0`) to `find_affected_gateways()` (`ArodonataClient`, `TopologyService`, `policy_matcher`); and published accepted `ADR-009`, `EA-026`/`EA-027`, v2 contract `openspec/contracts/TopologyService.yaml` (`INV-TOPO-001..005`), and Hypothesis property/oracle suites (`tests/property/test_topology_invariants.py`, `tests/unit/test_topology_ipv6_hardening.py`) including an exact 64-address point-set oracle on `/26` IPv4 and `/122` IPv6 spaces and 128-bit SQLite round-trips.
- **testing,openspec,ea** (`REQ-ITEST-040`, `REQ-ITEST-042`, `SCN-ITEST-042-6`, `SCN-ITEST-042-7`, `EA-A1`, `EA-A2`, `EA-S1`, `EA-S3`, `EA-S5`): Extended `scripts/check_external_assumptions.py` with `docs-verified` and `policy` statuses; added strictly read-only integration probe `tests/integration/b1/test_external_assumptions_probe.py` verifying 17 live assumptions against R82+ MDSM and Standalone SMS servers (reducing `unverified` entries in `openspec/external-assumptions.yaml` from 33 to 12, classifying `EA-002`/`EA-024` as `policy` and `EA-P1`/`EA-T3` as `docs-verified`, and recording observed R82+ `show-changes.operations` and `show-sessions` wire details); and aligned `FileReplayApiMock` (`ApiContractChecker`, `STANDALONE_SMS`) to emit exact live Check Point error codes (`generic_err_invalid_parameter_name` on unknown fields, `400 generic_server_error` on domainful SMS login, `404 generic_err_object_not_found` on `show-global-domain`, and `404 generic_err_command_not_found` on `show-mdss`).

- **reports,contracts,adr,testing** (`REQ-REPORT-015`, `REQ-REPORT-017`, `REQ-ITEST-049`, `ADR-008`, `EA-025`): Added closed `StrEnum` types (`ChangeOp`, `ReportFormatKind`, `NumberingSource`, and `ReportWarningCode` including `range_bounds_inverted` alongside flat `WarningCode`), closed decision unions `PlacementDecision` (`placement.py`) and `RangeBounds` (`_collector_range.py`) dispatched with exhaustive `match` / `assert_never`, and stateless `ChangeReportService` facade (`arodonata.reports.service`, re-exported from `arodonata.reports` and `arodonata`) preserving full compatibility with module-level report entry points and `OwnedSession.sid` `str` subclasses; evolved `scripts/check_contracts.py` to contract schema v2 (`public_contracts[].guarantees`, `public_contracts[].enforces`, optional `concurrency`, and `check_kind` test-directory placement checks with `LoginCoordinator.yaml` and `ApiTransport.yaml` exemplars); published accepted `ADR-008`, `EA-025`, `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`), and Hypothesis property/oracle suites (`tests/property/test_reports_renderer_invariants.py`, `tests/property/test_reports_range_oracle.py`).
- **transport,tls,task-waiter,contracts,adr,testing** (`REQ-TRANS-017`, `REQ-TRANS-018`, `REQ-TRANS-019`, `ADR-006`): Added closed algebraic `TransportFailure` variants (`PreConnectFailure`, `PostSendAmbiguous`, `ReadTruncatedRetryable`, `RedirectRejected`, `ResponseOversized`) and `resolve_transport_failure_flags()` with `_UNSET` sentinel constructor validation (`ValueError` on contradictory flags) in `arodonata.core.errors`; added `TaskStatusKind(StrEnum)` and `classify_task_status()` in `TaskWaiter`; replaced raw 4-tuple pool keys in `VerifiedConnectionPool` with frozen `PoolKey(host, port, scope, tls_sni_host)`; added `TlsDecision(StrEnum)` and `KnownHostSource(StrEnum)` with automatic `KnownHostEntry` source normalization (`STORED`) and `TrustStoreError` fallback; added `PeerAddressPolicy.has_ip_checks`; published accepted `ADR-006`, `EA-T2`/`EA-T3`, and class contracts `openspec/contracts/ApiTransport.yaml` (`INV-TRANS-001..004`) and `openspec/contracts/TaskWaiter.yaml` (`INV-TASK-001..002`) backed by Hypothesis fault-injection suites (`tests/property/test_transport_invariants.py`, `tests/property/test_task_waiter_invariants.py`).
- **transport,client,topology,testing,cache,adr** (`REQ-TRANS-016`, `REQ-CLIENT-026`, `REQ-TOPO-036`, `REQ-ITEST-047`, `REQ-ITEST-048`, `REQ-CACHE-035`, `ADR-005`): Added frozen `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError(ServerIdentityError)` wired through `TrustPolicy`, `ApiTransport`, `FingerprintTCPConnector`, `VerifiedConnectionPool` (SNI-keyed pooling), `LoginCoordinator`, `AMgmtClient`, and `ArodonataClient` (`ConfigurationError` on conflict) with construction-time `pinned_ips` normalization, pre-connect/reuse/post-connect fail-closed validation, hostname SNI preservation without DNS lookup for pinned hosts, and zero-retry blocking of disallowed dynamic CMA/failover IPs; re-exported `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` from top-level `arodonata`; added keyword-only `min_internal_prefix_len: int | None = None` (`0..32`, span-based internal IPv4 filtering preserving `external 0.0.0.0/0` and IPv6) to `find_affected_gateways()`; added `make_replay_client()`, `replay_client()`, `ReplayCallContext` (redacted `__repr__`), `FileReplayApiMock.{register_command_override, clear_command_overrides, seed_domain_object}` (with `None` class-level default for legacy subclass compatibility and clean `reset()`/`snapshot_state()`/`restore_state()` isolation), and port conformance helpers `assert_gateway_transport_port_conformance()`, `assert_ssh_host_key_verifier_conformance()`, and `SshHostKeyConformanceScenario` in `arodonata.testing`; added shared-DB external SQLite WAL coexistence and listener-cleanup tests (`tests/unit/test_shared_db_coexistence.py`); and published accepted `ADR-005`.
- **cache,storage,client,adr** (`REQ-CACHE-032`, `REQ-CACHE-033`, `REQ-CACHE-034`, `ADR-004`): Added frozen `RawFilter`, `CacheQueryBase`, `ObjectQuery`, and `ServiceQuery` models in `arodonata.core.models.query` (re-exported from `arodonata`) with strict Check Point JSON path allow-list validation (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max length 128, max depth 8) and nine fail-closed operators (`eq`, `ne`, `contains`, `icontains`, `in`, `exists`, `any_eq`, `any_contains`, `any_icontains`); isolated SQLite JSON1 (`json_type` + `json_extract` + `instr`) and PostgreSQL JSONB (`CAST(raw_data AS JSONB)` / `jsonb_extract_path` with zero DDL changes) compilation inside `adapters/storage/cache/query_compiler.py`; added backward-compatible `query` / `raw_filters` support to `ObjectCachePort`, `ServiceCachePort`, `ObjectService`, `ServiceCacheService`, `SearchService.query_objects`, and `ArodonataClient.{get_objects, get_services, query_objects}` preserving `DA-021` `WriteSession` overlay pagination parity; promoted `ADR-004` to `Accepted`; and added `openspec/contracts/InventoryCacheMixin.yaml` (`INV-CACHE-001..003`) backed by Hypothesis differential oracle and fuzzing tests (`tests/property/test_cache_query_oracle.py`).
- **openspec,contracts,adr,testing** (`REQ-ITEST-043`, `REQ-ITEST-044`, `REQ-ITEST-045`, `REQ-ITEST-046`): Added five-axis `## Adversarial Checklist` and four-question ADR trigger to OpenSpec `design.md` template, schema instructions, `openspec/config.yaml`, and `scripts/check_external_assumptions.py`; added lightweight ADR registry under `docs/adr/` (template + `ADR-001`..`ADR-003` `Accepted`, `ADR-004` `Proposed`) with accepted-only bundling into `docs-notebooklm/04-capabilities-db-mcp-and-openspec.md`; added pilot class contracts under `openspec/contracts/` (`LoginCoordinator`, `GatewayExecutionService`, `CPCRUDService`), `@pytest.mark.invariant`, and `scripts/check_contracts.py` enforced in CI; added registry-driven Secret Canary discovery and leak tests in `tests/property/test_secret_canary.py`; and added the five-axis `docs/development/pr-validator-checklist.md`.
- **testing,openspec** (`REQ-ITEST-040`, `REQ-ITEST-041`, `REQ-ITEST-042`): Added `openspec/external-assumptions.yaml` seeded with `EA-001`..`EA-024`, `EA-A1`..`EA-A3`, `EA-P1`..`EA-P2`, and `EA-S1`..`EA-S5`, plus `scripts/check_external_assumptions.py` enforced in CI; added `arodonata.testing.profiles` (`ServerKind`, `ServerQuirk`, `ServerProfile`, `MDSM_DEFAULT`, `STANDALONE_SMS`, `STANDALONE_SMS_NO_SHOW_DOMAINS`, `MDSM_NO_SHOW_OBJECTS`, `MDSM_R82_CHANGES`, `ALL_PROFILES`), `FileReplayApiMock(profile=...)` wiring, and `tests/unit/test_server_profile_matrix.py`.
- **testing,property** (`REQ-CACHE-031`, `REQ-CPCRUD-032`, `REQ-ITEST-038`, `REQ-ITEST-039`): Added dev-only Hypothesis (`MPL-2.0`) property suite under `tests/property/` covering all 16 cache/rulebase mapper round-trips, VS token allow-list + `bash -n`/`shlex` oracle, `limit` overlay equivalence, `persist_sid_cache` differential parity, CPCRUD `RuleBasedStateMachine` invariants, and `redact_sid` scrubbing, alongside a suite-wide autouse SID leak guard (`@pytest.mark.sid_visible(...)` exemption) in `tests/conftest.py`.

### Breaking

- **cpcrud,sessions** (`REQ-CPCRUD-034`, `REQ-SESS-028`, `ADR-011`, `EA-003`): Made `resolve_rule_position()` strictly fail-closed (`ValidationError` on `bool`, `<= 0`, non-ASCII digits, unknown strings/dict keys, or blank anchors), rejected non-`bool` boolean flags (such as `"false"`) and `bool`-as-`int` / out-of-bounds integers across CPCRUD diff/planner/executor/inverse validation plus blank `members` (`minLength: 1`, `pattern: "\\S"`) in `checkpoint_ops_schema.json`, and enabled shielded auto-`discard` by default (`discard_on_exit: bool = True`) when dirty `publish_on_exit=False` `WriteSession` blocks exit cleanly.
- **gateway-exec,topology** (`REQ-GWEXEC-009`): Replaced the shell-metacharacter deny-list on Virtual System names (`vs_name` and string `vs_scope` items) with strict allow-list validation (`^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$` after outer whitespace trimming – ASCII letters, digits, `_`, `.`, `-`, 1–64 chars, no leading `-`). Values containing spaces, `#`, `%`, `=`, non-ASCII characters, or a leading `-` now raise `ValidationError` before compiling scripts or invoking SSH/CPRID transports.

### Fixed

- **topology,cache,docs** (`REQ-TOPO-042`, `REQ-TOPO-043`, `REQ-CACHE-036`, `ADR-012`, `EA-021`): Eliminated production MDSM OOM by removing all five unfiltered whole-domain `_load_domain_scoped_objects()` reads across `topology/` (`extractor.py`, `refresh.py`, `diagnostics.py`, `policy_matcher.py`, `policy_rules.py`), bypassing `arodonata_objects` on `mode="force"` (failing closed with `ValidationError` on contradictory `force_object_refresh=True` + `allow_live_detail=False`), incrementally hydrating only non-sentinel/non-IP rulebase references in `_DomainRulebaseContext.get_domain_index()`, reordering on-demand name lookup to O(1) typed singular `show-*` commands before a `5`-page `details-level="standard"` `show-objects` fallback with early stop and single `show-object(details-level="full")`, and correcting `EA-021` and `docs/troubleshooting/checkpoint-api-quirks.md` regarding `Global` object visibility in CMA bulk responses.
- **sessions,docs,adr** (`REQ-SESS-030`, `ADR-001`, `INV-LOGIN-001`): Split `LoginGate` state into `_cooldown_until` and `_next_slot_at`, tracked `local_held` inside `asyncio.timeout`, released `local_lock` and `asyncio.shield`-released distributed lock before cooldown sleeps, prevented livelock starvation and fail-fast blocking; remediated all confirmed `/doc-drift` findings across `AGENTS.md`, `docs/adr/ADR-{004,005,008,010}`, `docs/architecture/`, `docs/configuration/`, `docs/development/testing.md`, `docs/examples/07-context-and-overlay.md`, `docs/guides/`, `docs/user-guide/`, and Python docstrings (`client/inventory.py`, `adapters/checkpoint/connection_pool.py`, `core/errors.py`), and regenerated `docs-notebooklm/*` + plugin references.
- **cpcrud,sessions,security** (`REQ-CPCRUD-033`, `REQ-CPCRUD-034`, `REQ-CPCRUD-035`, `REQ-CPCRUD-036`, `REQ-SESS-028`, `REQ-SESS-029`, `ADR-001`, `ADR-003`, `ADR-011`): Replaced raw `"Global"` / `SYSTEM_DOMAIN_KEY` comparisons with `classify_domain_key()` in `_state_reader_constants.py` and `_planner_diff.py` and unified `dom_label` / `head_check` normalization in `Executor`; fixed `SessionOverlay` partial `set-*` field preservation and stale `overlay:<type>:<old_name>` cleanup on rename; blocked read-failover IP-hopping during active `WriteSession` (`ctx.active_ws is None and ctx.using_cached_sid`); gated `ClientInventoryMixin._mutate_object` `ws.discarded` on confirmed `discard` success; implemented multi-step cancel-resilient cleanup (`run_cancel_resilient_cleanup`); fixed double `discard`/`logout_sid` (`cleaned_up_ref[0] = True`), concurrent staged publish/discard races, and dead-SID retention via `notify_sid_logged_out()`; enforced `ADR-001` on indeterminate `publish` (`CancelledError`, `TransportError(request_sent=True)`, timeouts, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, HTTP `502..504`) without discard races while invalidating domain caches and excluding the indeterminate domain from `retry_remaining`; eliminated `assert self._last_*` cross-coroutine state and silent exception suppression (`ServerIdentityError` propagation + SID-redacted warnings); and added full SID redaction across `ApplyReport.warnings`, `PlannedAction.message`/`error`, `head_err`, and session-open errors.
- **gateway-exec,ssh,scripts,sessions,architecture** (`REQ-GWEXEC-007`, `REQ-GWEXEC-010`, `REQ-GWEXEC-011`, `REQ-GWEXEC-012`, `REQ-GWEXEC-013`, `REQ-GWEXEC-014`, `REQ-SESS-027`): Fixed `compile_gateway_command_bundle()` non-`gexec` `all_sgms` fallback `</dev/null` stdin truncation on the `bash` pipe consumer, added `\n` before static end markers without breaking byte determinism (`REQ-GWEXEC-001`), switched unresolvable VS markers from `vsid=0` to `vsid=-1` (`unresolved:<name>`), preserved `gexec_errors` when `gexec_saw_sgm=True` and duplicate `vs_key` errors/stdout, tightened `_GEXEC_LINE_RE`, failed closed on failed/missing SGMs in `slice_sgms_for_vs()` while bypassing VS slicing for `global`-only bundles, and skipped `parse_bundle_stdout()` on unwrapped ad-hoc `run_gateway_script()` while collecting `VsExecutionResult.error`; mapped SSH `exit_status is None` to `ssh_signal_terminated` and `TimeoutError` to `ssh_timeout`, restricted post-dispatch SSH retries to declarative bundles or pre-exec `ChannelOpenError`, rejected `known_hosts` whitespace/newline/control/NUL injection, removed `.is_file()` symlink traversal in `StrictSshHostKeyVerifier.verify()`, enforced `O_RDONLY | O_NOFOLLOW` + `os.fstat(fd)`, moved TOFU host serialization to loop-scoped `WeakKeyDictionary` locks with locked re-read under `fcntl.flock`, and made `close()` cancellation-safe; fixed `VsxNodeCoalescer` cancelled-future `.exception()` crashes, slot reclamation, and unretrieved-exception warnings; enforced `_closed` state, cancellation-safe `close()`, `CliPortGatewayTransport` `asyncio.wait_for` timeout, and unified shared SSH/per-management CPRID semaphores in `GatewayExecutionService`; failed closed on `{"tasks": []}`, missing `task["status"]`, failed outer `task_status`, and errored `RepositoryScriptStatus` in `build_mgmt_cli_bootstrap_script()`; closed `bool`/`NaN`/`inf`/bounds/`\x00`/blank-IP coercions across gateway models/services and `target_resolver.py` (`is_normalized_ip_literal`), preserved `ssh_port` in `RawSshTarget` dedupe, enabled unconditional regex `redact_sid()` when `known_sids` is empty (plus adapter secrets, `args`, `vs_name`, `sgm_id`, and `TaskGroup` exceptions), and decomposed `orchestrator.py` (`_transports.py`, `_hydration.py`), `asyncssh_adapter.py` (`host_key_verifiers.py`, `_helpers.py`), and `scripts/service.py` (`_validation.py`) to `<= 641` LOC each while preserving all `MMP_v2`/`FPCR_v2` paths and top-level exports.
- **topology,storage,testing** (`REQ-TOPO-037`, `REQ-TOPO-038`, `REQ-TOPO-039`): Hardened `GatewayTopologyEntry` numeric fields against `bool` coercion, auto-derived `prefix_len` (`128` bits for IPv6, `32` bits for IPv4), stripped IPv6 `%scope` and canonicalized CIDRs/ranges across `TopologyAnnotation`, `TopologyNetworkExclusion`, `_lookup_topology_annotation`, and `parse_ip_interval` while preserving `len(DEFAULT_TOPOLOGY_EXCLUDED_CIDRS) == 1`; added zero-migration legacy SQLite/PostgreSQL read/upsert resilience in `mappers.py` and `adapters/storage/cache/topology.py` (re-deriving legacy `ip_version=6` `prefix_len=32` rows, skipping corrupted rows with warnings, and deduplicating non-canonical legacy IDs on upsert); isolated `_infer_one_arm_policy_flows` by `ip_version`, suppressed CIDR-vs-range ECMP self-matches by `(ip_version, lo, hi)`, rejected `bool` on `min_confidence` and `cache_ttl`, preserved symmetric ECMP ties across all sources and deterministically sorted multi-external fallback candidates; added `prefix-length6`/`ipv6-prefix-length`, CIDR-suffixed `ipv6-address`, dual-stack inline `specific-network`, snake_case `_unpack_topology_raw_object`, and unroutable IPv6 (`fe80::/10`, `ff00::/8`, `::1/128`, `::/128`) extraction filtering; parsed bare `::` as `::/0`, honored `default_ip_version` on `default dev`, enforced independent per-AF `max_routes` quotas with DoS scan limits (`MAX_CLI_ROUTE_SCAN_LINES`), and populated `interface_ipv6`/`interface_ipv6_mask_length` cleanly; isolated static-vs-live reconciliation per `ip_version`; propagated redacted `failed_gateways > 0` failures into `RefreshOutcome.failed_domains` and streaming failure events on full `refresh_topology(..., collect_routes=True)`; and warmed cross-domain VSX parent chassis domains (`Regional`, `DC_Spine`, `Perimeter`) in `tests/unit/test_topology_raw_replay_scale.py`.
- **reports,testing** (`REQ-REPORT-016`, `REQ-REPORT-017`): Transliterated PDF Unicode symbols strictly before XML escaping, omitted `KeepTogether` on oversized `FieldDiff` blocks to prevent Landscape A4 `LayoutError`, and stripped `\r`/`\n` in PDF `footer_left`; split Markdown inline-code tokens before newline flattening (`escape_markdown_code` with `\|` and no HTML entity mangling) and escaped `[`/`]` in Markdown object-summary lists; switched rulebase type classification in `_collector_diffs.py` and `plan_report.py` to exact/token matching so `"destination"` is classified as `"access"` instead of `"nat"`; required full-page monotone non-increasing timestamps in `_build_range_stop_predicate`, emitted `range_bounds_inverted` warnings for inverted `RangeScope` bounds, safely parsed string booleans (`"false"`) and integer counts without `bool`/crash, matched move fields (`rule-number`/`position`) case-insensitively, filtered `matched_locs` by truthiness on `package_uid`/`package_name`/`layer_uid` in `placement.py`, propagated normalized `known_sids` redaction end-to-end across collection, placement, warnings, raw responses, and all 4 output formats (`html`, `markdown`, `json`, `pdf`), extracted `_collector_range.py` (`collector.py` at 656 LOC <= 700), and made pooled-socket expiry deterministic (`now_box[0] += 11.0`) in `tests/property/test_transport_invariants.py`.
- **transport,tls,task-waiter,testing** (`REQ-TRANS-018`, `REQ-TRANS-019`): Closed transports and pooled sockets deterministically on `asyncio.CancelledError` (`except BaseException:`) and evicted idle host pool entries on `ServerIdentityError` across `FingerprintTCPConnector` and `ApiTransport`; closed non-streaming responses before `ConfigurationError`; removed the URL `host` fallback on missing pooled `peername`, added `getattr(trust_policy, "peer_address_policy", None)` tolerance, failed closed on unpinned custom-sender hostnames when `PeerAddressPolicy.has_ip_checks` is `True`, and documented the `None`-as-allow `PeerIpValidator` contract; treated non-empty non-JSON HTTP `2xx` responses fail-closed as `ApiCallResult(success=False, error_code="invalid_json_response")` with SID-redacted `raw_text` and `error_message` (preserving empty `2xx` as `success=True`); hardened `TaskWaiter` to fail fast with `TaskPollError` on HTTP `404` / `4xx` `generic_err_object_not_found`, return `task_partial_failure_indeterminate` with `pending_task_ids` on partial multi-task failure when sibling IDs are absent, redact `known_sids` in `_extract_task_error_summary()`, and reject malformed non-dict `tasks` payloads; and fixed `tests/property/test_persist_sid_cache_parity.py` determinism using `logout_all(include_cached_readonly=True)` and `initialize(run_startup_cleanup=False)`.
- **sessions,domains** (`REQ-SESS-025`, `REQ-SESS-026`): Added algebraic `DomainTarget` (`SystemData`, `GlobalDomain`, `Cma`, `SmsLocal`) and `ServerKind` classification in `arodonata.core.domain_target`, eliminating the `"SMC User"` domain name collision when an MDS hosts a customer domain named `"SMC User"` with a server-issued UID. Internal signature and helper changes relevant to downstream adapters: `build_login_payload()` in `adapters/checkpoint/session_credentials.py` now takes `target: DomainTarget` instead of `dom_key` / `omit_domain`; `LoginCoordinator._perform_gated_login_with_tls()` reads `cache.get_domains(..., include_global=True)` via `classify_domain_key()`; `core/services/_domain_discovery._SYNTHETIC_DOMAIN_PREFIXES` was replaced by `_SYNTHETIC_DOMAIN_UID_PREFIX` paired with `classify_domain_info()`. Boundary signatures of `DomainService.{get_domains, get_domain, refresh_domains, _discover_server_domains}` and `LoginCoordinator.{get_readonly_session, create_dedicated_session, logout_sid, resolve_target_ips}` retain `domain: str | None`.

### Breaking (Test Harness)

- **testing**: Added `ApiContractChecker`, `ContractCheckingApiPort`, `MOCK_EXTENSION_COMMANDS`, and `CONTRACT_WAIVERS` in `arodonata.testing.contract`, and enabled schema-gated request validation (`enforce_api_contract=True`, `api_version=DEFAULT_API_VERSION`) in `FileReplayApiMock` (with safe class-level defaults `_profile`, `_api_version`, `_enforce_api_contract`, and lazy `_contract_checker` so subclasses skipping `super().__init__()` do not fail with `AttributeError`). Schema-invalid mock requests now return HTTP `400` instead of dispatching silently (`enforce_api_contract=False` emits `DeprecationWarning` until `v2.11.0`); `show-api-versions` now derives its payload from `api_version`; and `scripts/check_api_contract_doubles.py` enforces a shrink-only baseline for hand-written `ApiPort` doubles (`REQ-ITEST-036`, `REQ-ITEST-037`).

## v2.9.1 (2026-12-12)

### Fix

- **sessions,domains**: synthesize SMC User and omit domain on standalone SMS login (#147)
- **wave-18**: remediate 49 deep-audit findings and archive OpenSpec delta (#146)

### Security

- **gateway-exec,ssh,sessions,client** (`DA-001`, `DA-002`, `DA-014`, `DA-018`, `DA-019`, `DA-020`, `DA-026`, `DA-027`, `DA-040`, `DA-041`): Quoted and validated `vs_name`/`vs_scope` values to block shell injection in Gaia bash scripts, enforced `RLock`/POSIX `O_NOFOLLOW`/owner checks and fail-closed `HostKeyNotVerifiable` -> `ServerIdentityError` translation in `AsyncSshGatewayCliAdapter` and `TrustStore`, enabled `persist_sid_cache=False` SID parity via `list_known_sids()`, and redacted `known_sids` across `ApiTransport._parse_cp_json_response()`, domain discovery, `WarmupStatusEntry`, `run_write_session_lifecycle()`, and all `shielded_best_effort()` cleanup paths (`REQ-GWEXEC-008`, `REQ-TRANS-015`, `REQ-SESS-024`, `REQ-CLIENT-025`).
- **mcp,testing** (`DA-004`, `DA-010`, `DA-047`): Normalized/deduplicated explicit `types`, enforced explicit cap validation, and charged `type_count` proportional live quota in `cache_control(action='refresh')`; preserved `general`/`live` quota in `show_rulebase` when `live_domain_refresh` executed; and enforced SID domain binding on `handle_show_changes()` range queries in `FileReplayApiMock` (`REQ-MCP-024`, `REQ-ITEST-035`).

### Fixed

- **gateway-exec,topology** (`DA-009`, `DA-022`, `DA-023`, `DA-029`, `DA-030`, `DA-033`, `DA-034`, `DA-036`, `DA-045`): Extracted shared `_gaia_snippets.py`, `_cprid_executor.py`, and `VsxNodeCoalescer` (`_coalescer.py`); failed closed on non-zero `gexec`/marker-less bundles, empty `run-script` payloads, VS-wrapped ad-hoc errors, and single-VS slicing; isolated custom `GatewayTransportPort` errors per target; isolated CPRID fallback per domain under VSX/SMO coalescing without wiping cached live routes; and preserved IPv6 `ipv6-nexthop`/`ipv6_nexthop` static routes and inline IPv6 objects (`REQ-GWEXEC-008`, `REQ-TOPO-035`).
- **transport,tls,sessions** (`DA-008`, `DA-024`, `DA-025`, `DA-042`, `DA-044`): Skipped `TaskWaiter`/detail unpacking for historical `show-tasks`, guaranteed at least one `show-task` poll when `task_timeout > 0`, rejected `3xx` redirects before reading response bodies, reused `PinnedTarget` metadata on internal session calls (`server_ip=None`) without per-page SID decryption or DNS lookups, and switched `SessionCleaner.cleanup_server_sessions()` to two-phase pagination before issuing live `discard` calls (`REQ-TRANS-015`, `REQ-SESS-024`).
- **cache,storage,cpcrud,rulebase** (`DA-003`, `DA-006`, `DA-007`, `DA-013`, `DA-016`, `DA-021`, `DA-028`, `DA-031`, `DA-032`, `DA-035`, `DA-037`, `DA-039`, `DA-048`): Surfaced failed System Data discovery in `collect_discovery_failures()`, pushed `roles`/`platforms`/`exclude_global` filters into SQL before `LIMIT` and overlay merge, detached SQLite `connect` listeners on `DatabaseManager.close()`, preserved lossless `CPObject` `raw_data` round-trips, hardened CPCRUD `strict_name`/cleanup tuple matching and authoritative `uid`/`entity_type` resolution, classified `https`/`threat` in `check_where_used`, reported single-attempt `discard` warnings in `ApplyReport.warnings` and `CPCRUDEvent`, consolidated bucket exclusivity and `checkpoint_ops_schema.json`, prevented `place-holder` inline expansion when `expand_placeholders=False`, required non-empty layer metadata on non-NAT `rule_to_cpcrud_operation()`, and indexed `original-*`/`translated-*` NAT UIDs without a catalog (`REQ-CACHE-030`, `REQ-CPCRUD-031`, `REQ-RULE-017`).
- **reports,mcp,testing,docs** (`DA-005`, `DA-011`, `DA-012`, `DA-015`, `DA-017`, `DA-038`, `DA-043`, `DA-046`, `DA-049`): Removed unsafe PDF `NOSPLIT` on `splitInRow=1` rule tables and split warning banners row-by-row with `• -> -` ASCII transliteration, required `len(dts) >= 2 and dts[0] > dts[-1]` for `RangeScope` early-stop, added `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'` to `WarningCode`, consolidated HTML/Markdown/PDF header and rule-row helpers without UID collisions, routed non-UUID `generic-object` lookups via `show-generic-objects(name=...)`, fixed inline bundle `UnboundLocalError` and `_bundle_overrides`/`_sgm_command_overrides` snapshot/reset in `FileReplayApiMock`, and aligned Bucket 8 and canonical port inventories across docs and specs (`REQ-REPORT-014`, `REQ-MCP-024`, `REQ-ITEST-035`, `REQ-CLIENT-025`).
- **sessions,domains**: Synthesized canonical `"SMC User"` (`SMC_USER_DOMAIN`, `uid="smc:<mgmt>"`) without calling MDS-only `show-global-domain` on standalone SmartCenter (SMS) servers, and omitted `"domain"` from Web API `login` payloads for `"SMC User"` and legacy `smc:` cached domain rows (`REQ-SESS-025`).

## v2.9.0 (2026-12-11)

### Feat

- **reports**: add offline Landscape A4 PDF change report rendering (#143)
- **topology,assets,sessions**: add dual-stack IPv6 topology, platform hardening, and HA MDS deduplication (#141)

### Added

- **reports**: Added offline Landscape A4 PDF evidence rendering via ReportLab (`reportlab>=4.0.0`, BSD license) in `render_change_report()` and `build_change_report()` (`formats=("pdf",)` -> `RenderedReportBundle.pdf`, keeping default `formats=("html", "markdown", "json")` unchanged) with per-session page breaks, repeated SmartConsole table headers, large-row split resilience, strict XML escaping, SID redaction, `Page X of Y` footers, and Unicode TrueType discovery with Helvetica fallback (`REQ-REPORT-005`, `REQ-REPORT-013`).
- **testing,runner**: Added read-only lab mode (`ARODONATA_LAB_READ_ONLY`, per-lab lock isolation, `ReadOnlyTransportGuard` allowlist) and Bucket 8 (`int-8`, `int-inventory`, `int-ro`) read-only inventory, dual-stack topology, and SSH/CPRID gateway execution suites; added `--lab <profile>`, full `--help`/invalid-arg usage with discovered `.env.lab.*` profiles, and fast `int-smoke-rw` mode to `./pytest.sh`; and expanded live `home` RW tests for invalid `api_key`, mismatched pinned TLS, non-existent domain login, IPv6/dual-stack CPCRUD (`service-icmp6`, RFC-5952 reuse, upgrade, `inverse()`), `dns-domain` reuse + `CustomName:Value`, `application-site` opt-in, and HA Multi-MDS peer domain deduplication (`REQ-ITEST-029`..`REQ-ITEST-034`).
- **config,sessions**: Added `ArodonataSettings.deduplicate_ha_mds_domains` (`ARODONATA_DEDUPLICATE_HA_MDS_DOMAINS`, default `True`) to deduplicate shared domains across HA MDS cluster peers to active MDS owners during unscoped discovery/sync while preserving isolated independent MDS servers and explicit `mgmt_name=...` calls (`REQ-SESS-023`).
- **config,topology**: Added `ArodonataSettings.vsnext_smo_map` (`ARODONATA_VSNEXT_SMO_MAP`) for explicit ElasticXL/SMO chassis mapping alongside inventory-based discovery, plus cross-domain `vs_slot_obj` parent resolution and `cprid` `run-script` fallback diagnostics when VSNext VGWs refuse direct SSH port 22 (`REQ-TOPO-033`).
- **assets**: Added `"elasticxl"` to `AssetPlatform`, `"virtual_switch"` to `AssetRole` (excluded from policy and execution target sets), standalone `vs_slot_obj` cross-domain VSX reconciliation in `VSXRelationshipManager`, and nested `CPVersion` dict normalization in `Asset.from_cp_dict()` (`REQ-CACHE-029`).
- **topology,storage**: Added full dual-stack IPv4/IPv6 support to `GatewayTopologyEntry`, `TopologyNetworkExclusion`, and `ParsedCliRoute` (`ip_version`, `interface_ipv6`, `interface_ipv6_mask_length`, sortable 128-bit `ip_first_hex`/`ip_last_hex` bounds, nullable `BigInteger` IPv4 bounds) with AF-isolated exclusions, IPv6 `"default"` route hint resolution, reconciliation, and flow/NAT64 matching (`REQ-TOPO-032`).
- **testing,examples**: Extended enterprise replay dataset (`1.3.0`) and `FileReplayApiMock`/`FileReplayCliMock` with ElasticXL, unlinked VSNext VGWs, `vs_slot_obj`, Virtual Switch (`VSID 500`), `*_dls`, `CPVersion` dicts, member-only Sync, `show-global-domain` selector validation, `GatewayCommandBundle`/`[<sgm_id>]` replay helpers (`set_bundle_stdout`, `set_sgm_command_output`), and R81.20/R82+/IPv6/wrapped-BGP/kernel-noise CLI outputs (`REQ-ITEST-028`), plus clean standalone recipes under `examples/recipes/` (`01_change_request_evidence.py`).
- **gateway-exec,client**: Added `GatewayExecutionService`, `GatewayCommandBundle`/`GatewayCommand`/`GatewayExecutionOutcome` models, deterministic zero-arg bash compiler (`CP.sh`/`vsenv.sh`/`gexec [-a] -x <tmo>` + Base64 payloads), `[<sgm_id>]` demultiplexer with optional `dedupe_sgms=True` and `redact_sid()` credential scrubbing, pluggable `GatewayTransportPort` chain (`ssh` -> custom -> `cprid`), Script Repository bundle lifecycle, offline `mgmt_cli -r true` generators, and 9 additive `ArodonataClient` facade methods (`ClientGatewayExecMixin`) (`REQ-GWEXEC-001`..`006`, `REQ-CLIENT-024`).
- **ssh,config**: Added optional `arodonata[ssh]` extra (`asyncssh>=2.17.0`, EPL-2.0) with lazy exports, pooled multiplexed `AsyncSshGatewayCliAdapter` (`KnownHostsSshVerifier`, `TofuSshHostKeyVerifier`, `StrictSshHostKeyVerifier`), and `gateway_ssh_*`, `gateway_cprid_concurrency`, and `gateway_gexec_timeout` settings with `SecretStr` masking (`REQ-GWEXEC-007`, `REQ-CONFIG-015`).
- **topology**: Added independent SSH vs. CPRID route-collection concurrency semaphores and cross-domain SSH VSX/SMO coalescing in `TopologyService.collect_gateway_routes()` while preserving `arodonata-collect-routes-v1` and `GatewayCliPort` DI compatibility (`REQ-TOPO-034`).

### Fix

- **reports,examples**: fix RangeScope show-sessions pagination, add early-stop, and add evidence recipe 01 (#144)

### Fixed

- **reports,testing**: Stopped sending unsupported `from`/`to` date parameters in `RangeScope` `show-sessions` queries (fixing `Unrecognized parameter [from]` on live Check Point Management servers), added descending `stop_when` early-stop pagination to `paginate_objects` / `RangeScope(from_date=...)` so recent windows skip historical session pages, enforced the Check Point `show-sessions` parameter allowlist in `FileReplayApiMock`, and asserted zero unexpected warnings in `test_change_report_range_scope` (`REQ-REPORT-001`, `REQ-TRANS-006`).
- **assets**: Excluded `"secondary"` from `_MGMT_POLICY_BLADE_KEYS` so `*_dls` Domain Log Servers classify accurately as `"log_server"` (`REQ-CACHE-029`).
- **topology**: Updated VSX route collection scripts to source `/etc/profile.d/CP.sh` and `vsenv.sh`, avoid pipeline subshells around `vsenv`, restore `vsenv 0` on exit, query IPv4/IPv6 `ip` and `clish` tables on L3 VSs while skipping Virtual Switches (`VSID 500`) (`REQ-TOPO-030`), map Linux `proto 7` with `clish` precedence, handle R81.20 `via 0.0.0.0` / R82+ `cost None` / `gclish` headers / wrapped IPv6 BGP peers, exclude `loop*`/Sync/`cpfifo_*`/`br500`/`wrpj*`/`(S)`/`fe80::/64`/VSX internal kernel subnets (`REQ-TOPO-031`), and gate IPv6 `::/0` external entries on `nif.ipv6_address` plus IPv4-validated uncached `vsnext_smo_map` targets (`REQ-TOPO-032`, `REQ-TOPO-033`).
- **examples**: Normalized empty `EXAMPLE_DOMAIN=""` to `None` in `examples/03_gateway_relationships.py` (`REQ-ITEST-028`).
- **ssh**: Enforced `known_hosts=([], [], [])` and `config=None` in `AsyncSshGatewayCliAdapter` so `_VerifyingSshClient.validate_host_public_key` runs on every handshake, and switched `TofuSshHostKeyVerifier` to lock-free known-host reads with bounded non-blocking `flock` retry.
- **topology**: Handled markerless leader CPRID fallbacks cleanly for SSH-coalesced VSX followers, restored bare `0.0.0.0` default-route parsing in CLISH and `ip route`, and required explicit `ip_version` filtering in `_is_cidr_covered_by_entries`.

## v2.8.1 (2026-12-10)

### Breaking Changes

- **cpcrud** (`DA-003`): Declarative CPCRUD templates now treat `operations` as mutually exclusive with object/rule buckets (`objects`, `access_rules`, `nat_rules`, `https_rules`, `threat_rules`). `TemplateValidator`, `compute_plan()`, and `build_inverse_template()` fail closed with `ValidationError` on mixed-bucket templates, and `build_inverse_template()` emits an `operations`-only template.
- **mcp** (`DA-027`): `create_asgi_app(auth_mode="host")` now attaches `MCPHostPrincipalGuardMiddleware`, returning HTTP `401` when an enclosing host has not bound a non-empty `UserContext` (`client_id` or `user_id`). Direct in-process `create_mcp_server(..., auth_mode="host")` / `mcp_tool_guard` preserves the `"anonymous"` default.

### Security

- **sessions,storage** (`DA-004`, `DA-011`): Salted credential identity digests (`SHA-256` over `(auth_kind, key_or_user, api_key)`) and added optional AES-256-GCM SID-at-rest encryption (`ARODONATA_SID_CACHE_KEY` / `sid_cache_encryption_key` with `arodonata[crypto]`) and `ARODONATA_PERSIST_SID_CACHE=false` opt-out (`REQ-SESS-022`).
- **errors,sse,config** (`DA-013`, `DA-023`): Extended `redact_sid()` / `sanitize_mapping()` credential patterns (`private_key`, `access_token`, `client_secret`, etc.) without false-redacting `vsid`, scrubbed `mask_database_url()` query parameters, and hardened `SSEEvent.encode()` to emit single-line JSON with `ensure_ascii=True` (`REQ-CLIENT-023`).
- **mcp,examples,ci** (`DA-005`, `DA-012`, `DA-021`, `DA-030`, `DA-037`): Removed the hardcoded token from `examples/12_mcp_embedded.py` (requiring `ACME_HOST_API_KEY`, `hmac.compare_digest`, credential-derived principals, and `cpcrud=False`), added atomic `0700`/`0600` symlink-safe locking to `examples/_session_guard.py`, removed `verify-policy` from `docs/mcp/index.md`, required `X-Arodonata-Test-Token` without `X-chkp-sid` fallback when `--test-control-token` is explicitly set in `mock_server.py`, and pinned all CI GitHub Actions to 40-char commit SHAs with least-privilege job permissions and `uv sync --locked` (`REQ-ITEST-027`).

### Fixed

- **wave-17**: remediate 48 deep-audit findings and archive OpenSpec delta (#139)
- **transport,tls** (`DA-010`, `DA-022`, `DA-029`, `DA-040`, `DA-047`): Decoupled `task_timeout` across `ApiPort` and `ClientTransport` signatures, preserved `getaddrinfo()` DNS resolution order while rejecting literal IP bypasses (`_select_preferred_ip`), and consolidated TOFU/TLS pin & connector wiring (`REQ-TRANS-014`).
- **sessions,domains** (`DA-006`, `DA-018`, `DA-024`, `DA-041`): Restricted `replace_domains()` pruning to confirmed full `show-domains` / single-domain responses, shielded `logout_sid` best-effort cleanup, checked `keepalive_sid()` `ApiCallResult.success`, and hardened `SessionCleaner` pagination (`REQ-SESS-022`).
- **cache,sync,rulebase,topology** (`DA-001`, `DA-009`, `DA-014`, `DA-015`, `DA-025`, `DA-031`, `DA-032`, `DA-033`, `DA-034`, `DA-039`, `DA-044`, `DA-046`): Raised `CacheError` on non-unsupported VSX object fetch failures, removed unsafe `is_unsupported_mock` fast-path, added `REPEATABLE READ READ ONLY` / SQLite `BEGIN` snapshot isolation for cached rulebase reads (`REQ-CACHE-028`), removed unpaginated rulebase pager fallback, propagated `rbac_denied_commands`, rejected empty NAT package and `place-holder` rulebase filters (`REQ-RULE-016`), surfaced partial gateway route failures and `cprid` empty/missing-marker outputs without wiping cached routes, added `all=True` delete guard, and unified `collect_gateway_routes()` defaults (`REQ-TOPO-029`).
- **cpcrud,reports,mcp,testing** (`DA-002`, `DA-007`, `DA-008`, `DA-016`, `DA-017`, `DA-019`, `DA-020`, `DA-026`, `DA-028`, `DA-042`, `DA-043`, `DA-045`, `DA-048`): Isolated CPCRUD state reader UIDs/layers and virtual insert offsets, fixed reverse rename diffs, rejected `retry_remaining > 0` with `no_publish`, checked `_shielded_discard` results (`REQ-CPCRUD-030`), closed clients inside nested `try/finally` and handled warmup cancellation (`REQ-CLIENT-023`), extracted `PlanStore`/`StagedSessionRegistry` with shielded cancellation cleanup (`REQ-MCP-023`), set `warmed_via_coordinator` only after refresh succeeds and emitted redacted `ReportWarning`s on fallback failure (`REQ-REPORT-012`), and enforced domain binding on replay `show-session`/`show-changes` (`REQ-ITEST-027`).

## v2.8.0 (2026-12-09)

### Feat

- **examples**: add IPv6 and dual-stack automation example 14 (#137)
- **ipv6,cpcrud,rulebase**: add IPv6 objects, service-icmp6, and IPv6/ICMPv6 rule support (#134)

### Fix

- **wave-16**: remediate 44 deep-audit findings across SDK, MCP, testing, and docs (#136)

### Added

- **primitives,cache,search**: Added IPv6/dual-stack IP interval bounds, RFC-5952 canonicalization (`canonicalize_ipv6`, `canonicalize_ip_str`, `object_ip_bounds`, `parse_ip_interval`), `CPObject`/`CPObjectRecord` persistence for `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last` with additive schema migration and indexes (`ipv6_address`, `subnet6`, `AssetRecord.ipv6_address`), and address-family-isolated IPv6/CIDR/range search and `query_objects`/`describe_objects` filtering (`REQ-CACHE-026`).
- **cpcrud**: Added full IPv6 and dual-stack `host`/`network`/`address-range` lifecycle support (`subnet6`, `mask-length6`, `ipv6-address-first`/`last`, generic `ip-address`/`subnet` routing), `NamingPrefixes.icmp6` (`"ICMP6_"`) and `format_icmp6()`, IPv6/ICMPv6 shorthand parsing (`parse_object_expression`, `parse_range_token`, `parse_service_expression`, `expand_group_expression`), RFC-5952 value-conflict matching with dual-stack complementary-AF `UPDATE` upgrades (failing closed on conflicting AF or split objects), `nat64`/`nat46` rule support, and compensating `inverse()` rollback (`REQ-CPCRUD-027`, `REQ-CPCRUD-028`).
- **rulebase,reports,testing**: Added AF-isolated local rulebase IPv6 address/CIDR matching and `icmp`/`icmp6`/`icmpv6`/`icmp/<type>`/`icmp6/<type>` service filtering (`REQ-RULE-014`), `nat-settings.ipv6-address` reference resolution in change reports, and IPv6/dual-stack/`service-icmp6` replay emulator CRUD handling.
- **examples**: Added `examples/14_ipv6_and_dual_stack.py` (`docs/examples/14-ipv6-and-dual-stack.md`) demonstrating end-to-end IPv6/ICMPv6 shorthand parsing, CPCRUD creation, RFC-5952 conflict reuse, dual-stack upgrades, AF-isolated search/query, local `filter_rulebase`, and compensating `inverse()` rollback in offline `--mock` and guarded live lab modes (`SCN-ITEST-017-1`).

### Changed

- **examples,deps**: Upgraded `arlogi` to `0.612.3` in `uv.lock` and configured `arlogi.setup_logging(...)` in `examples/01_basic_queries.py` with explicit console formatting options including `show_path` (`ARODONATA_LOG_SHOW_PATH`), type-narrowed `path_position` (`ARODONATA_LOG_PATH_POSITION`: `"right"` | `"above"` | `"below"`), and `path_style="relative"`.
- **services**: Added `"service-icmp6"` to `DEFAULT_SERVICE_TYPES` so default `refresh_services()` calls synchronize ICMPv6 services alongside `service-tcp`, `service-udp`, `service-icmp`, and `service-group` (`REQ-CACHE-007`).
- **docs,governance**: Synchronized repository documentation (`database-schema.md` ER diagram + Section 18 for `arodonata_topology_network_exclusions`, `CAPABILITIES.md`, `README.md`, `docs/index.md`, `docs/mcp/index.md`, `AGENTS.md`, `pyproject.toml`, and `docs-notebooklm/*`) with the shipped `18`-table schema, `20`-tool MCP surface (`15` core + `5` CPCRUD), `MCPBearerAuthMiddleware` symbol, and CI quality gates (`REQ-ITEST-026`).

### Fixed

- **transport,sessions**: Preserved bounded read-only retry protection across domain failover and expired-SID retries and enforced streaming response reader caps in `ApiTransport` (`REQ-TRANS-013`), marked incomplete multi-page `show-domains` discovery failed so smart retries are not suppressed, routed explicit customer-domain `keepalive_sid()` via cached active IPs, and paginated `SessionCleaner` beyond 100 sessions (`REQ-SESS-021`).
- **cache,search**: Fixed multi-MDS `resolve_target_domains()` set-membership checks, added portable race-safe `touch_sync_state_verified()`, pushed filters to SQL with `max_cache_scan_rows` caps and lightweight `list_distinct_object_domains()`, and preserved migrated legacy NULL `arodonata_assets` classification parity with startup backfill (`REQ-CACHE-027`).
- **topology**: Scoped gateway-filtered `delete_topology_network_exclusions()` to exact `mgmt_name` gateway rows and reseeded defaults on incompatible table recreation, preserved specific `confirmed`/`manual`/`standby_dynamic` overrides alongside gateway-wide `ignore`, and preserved `vsx_bundle_run_failed` error codes across coalesced VSX CLI slices (`REQ-TOPO-028`).
- **rulebase,cpcrud**: Indexed all distinct-UID layers sharing a name in `rulebase/numbering.py` (`REQ-RULE-015`), enforced fresh `Global` slices and Global virtual overlays on MDSM local CPCRUD lookups, added 1-based integer `RulePosition` placement, replaced `suppress(BaseException)` with `shielded_best_effort()` in `_shielded_discard()`, and guarded prefixed service shorthands (`TCP_` / `UDP_` / `ICMP_` / `ICMP6_`) when paired with `:<Value>` (`REQ-CPCRUD-029`).
- **mcp,testing**: Isolated warm `include_global=False` MCP queries from stale `Global` sync states, discarded `in_flight_staged_keys` synchronously before awaiting locks on cancellation, routed non-UUID live `show_object` lookups through `show-generic-objects` (`REQ-MCP-022`), and added `application-site-group`/`application-site-category` namespace, `where-used`, unused, and parent `groups` parity to `FileReplayApiMock` (`REQ-ITEST-026`).

### Security

- **tls,storage,sessions**: Validated and symmetrically bound unpinned host/IP TLS counterparts in `tofu`/`lab-memory` modes and validated the nearest existing ancestor directory before `mkdir` for `TrustStore` and SQLite caches (`REQ-TRANS-013`), and failed `login` closed after `request_sent=True` or read-phase timeouts without credential re-transmission (`REQ-SESS-006`, `REQ-SESS-021`).
- **redaction,mcp**: Enforced uniform `known_sids` redaction across gateway SSH/`cprid` CLI outputs (`REQ-TOPO-028`), rulebase pager `RuntimeError` paths (`REQ-RULE-015`), and `DomainStamp` / staged `show-session {}` provenance errors (`REQ-CPCRUD-029`), plus proportional MCP force-mode fan-out quotas, list caps (`domains <= 50`, `types <= 20`), pre-ownership `cpcrud_staged_session` rejection without live API calls, and active-window-preserving quota eviction (`REQ-MCP-022`).

## v2.7.7 (2026-12-03)

### Feat

- **topology**: add global and per-gateway network exclusions (#131)

## v2.7.6 (2026-12-03)

### Feat

- **config,sync,mcp**: keep application-site types opt-in via ARODONATA_DEFAULT_OBJECT_TYPES (#129)

### Added

- **config,sync,mcp**: Added `ArodonataSettings.default_object_types` (`ARODONATA_DEFAULT_OBJECT_TYPES`, CSV/JSON/sequence with alias normalization and `ConfigurationError` validation rejecting empty lists or service/asset types; `REQ-CONFIG-013`), `APPLICATION_SITE_OBJECT_TYPES` constant alongside top-level `arodonata` exports (`DEFAULT_OBJECT_TYPES`, `APPLICATION_SITE_OBJECT_TYPES`), and propagation across `ObjectService`, `SearchService` (also auto-including `application-site-category` and `application-site-group` when `max_depth > 0`), and MCP `list_objects` (`REQ-CACHE-006`).

### Changed

- **sync,models**: Restricted `DEFAULT_OBJECT_TYPES` back to the five core network object types `("host", "network", "address-range", "group", "dns-domain")` so default object syncs stay fast while keeping built-in-heavy `application-site*` types opt-in via `ARODONATA_DEFAULT_OBJECT_TYPES` or explicit `types=[...]`.

## v2.7.5 (2026-12-01)

### Feat

- **cpcrud**: harden dns-domain reuse, Global fallback, and CustomName:Value shorthand (#126)
- **sync,transport,sessions**: harden multi-domain bulk sync resilience and add application-site search (#124)

### Fix

- **sessions,mcp,specs**: heal legacy poisoned MDS IP on refresh, add application-site traceability, and log retry backlog (#125)
- **wave-15**: remediate deep-audit findings DA-001..DA-026 across CI, sessions, sync, rulebase, CPCRUD, and MCP (#123)
- **coverage**: wire pytest.sh cov gate, harden check_branch_coverage, and clean up tests (#122)
- **wave-14**: remediate deep-audit findings DA-001..DA-035 and CHAIN-01..CHAIN-09 (#120)

### Added

- **cpcrud**: Added non-destructive `on_name_conflict="reuse"` (`NameConflictPolicy = Literal["update", "reuse", "error"]`) across `checkpoint_ops_schema.json`, `models.py`, and entity/rule planning so `present` operations reuse differing existing entities as `Outcome.REUSE` without overwriting attributes while explicit `set` steps proceed normally (`REQ-CPCRUD-024`), added inherited `Global` lookup fallback on fresh local MDSM domain caches in `HybridStateReader` alongside read-only local-domain mutation/deletion guards (`REQ-CPCRUD-025`), and added `<CustomName>:<Value>` shorthand syntax across `parse_object_expression`, `parse_service_expression`, and `expand_group_expression` / `parse_group_expression` with strict IPv6/protocol/URL collision guards (`REQ-CPCRUD-026`).
- **transport,sessions,sync,config**: Hardened multi-domain bulk object sync resilience (`REQ-TRANS-007`, `REQ-TRANS-012`, `REQ-SESS-020`, `REQ-CACHE-025`, `REQ-CONFIG-012`): bounded fresh-socket retry (`readonly_transport_retries`, default `2`) for strictly idempotent `show-*` commands on mid-stream HTTP payload truncation or peer disconnect (`ClientPayloadError`/`TransferEncodingError`, `ServerDisconnectedError`, `ConnectionResetError`) while strictly preserving C8 non-resend safety; hardened R80.40–R82 `show-domains`/`show-mdss` `active_mds_ip` resolution with non-CMA `endpoint.host` fallback and legacy poisoned-row guard across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`; accurate `LockAcquisitionError` active holder diagnostics (`holder_owner_id`, `holder_expires_at`, `requester_owner_id`); and optional deadlock-free cross-worker wait/coalescing (`sync_lock_wait_timeout`, default `0.0`).
- **objects,search,testing**: Added `application-site`, `application-site-category`, and `application-site-group` object sync, cache mapping (`additional_categories`), URL regex unescaping/search matching, and mock/replay emulator support.
- **testing,coverage**: Added branch-coverage configuration (`[tool.coverage.run]` / `[tool.coverage.report]` with `branch = true` and `fail_under = 90`), `scripts/check_branch_coverage.py` pure branch-coverage gate CLI, and expanded unit test suites across core, adapters, storage, CPCRUD, rulebase, topology, reports, search, API reference, and MCP modules.

### Changed

- **cpcrud**: Extracted `CPCRUDService._run_ensure_initialized()` in `src/arodonata/cpcrud/service.py` to deduplicate initialization hook handling across planner, apply, streaming, and staged-session entry points.

### Fixed

- **cpcrud**: Prevented spurious `is-sub-domain` diffs in `compute_object_diff()` when cached `dns-domain` rows have `is_sub_domain=None`, eliminating false `on_name_conflict="error"` failures and cascading `SKIPPED_DEPENDENCY` on dependent `set-group` or rule actions (`REQ-CPCRUD-024`).
- **integration-tests**: Updated the `throttled_once` transport mock in `tests/integration/b3/test_throttling.py` to accept and forward `session_scope` and `tls_identity_host` keyword arguments.

## v2.7.4 (2026-11-28)

### Changed

- **ai-builder,docs,skill**: Added plain-language SQLite caching guidance (`:memory:` vs. persistent `./state/arodonata_cache.db` + `--cache-mode smart|cache|live`) to `docs/guides/ai-builder-developer-guide.md`, and required coding agents in `SKILL.md` and `cli-architecture-and-arlogi.md` to clarify caching strategy explicitly and display it in the `SPEC.md` Review Gate summary. (#118)

## v2.7.3 (2026-11-28)

### Changed

- **ai-builder,skill**: Enforced strict `#`-only comment syntax, minimal mode-specific variable output, and zero-warning `python-dotenv` validation when scaffolding `.env` files in `SKILL.md` and `cli-architecture-and-arlogi.md`. (#116)

## v2.7.2 (2026-11-28)

### Changed

- **ai-builder,docs,skill**: Enhanced `SKILL.md`, `cli-architecture-and-arlogi.md`, `docs/guides/ai-builder-developer-guide.md`, and `plugins/arodonata-aibuilder/README.md` with explicit `SPEC.md` review-gate handoffs, `uv` vs. `.venv` environment auto-detection + shebang guidance, interactive `.env` scaffolding where secrets (`ARODONATA_API_KEY`, `ARODONATA_PASSWORD`) remain blank for manual local editing (never entered in chat), and bumped starter template pins to `arodonata>=2.7.1`.

## v2.7.1 (2026-11-28)

### Feat

- **ai-builder**: bundle skill in wheel with arodonata-skill CLI and update setup docs (#112)

### Added

- **ai-builder,cli,packaging**: Bundled `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/` inside the `arodonata` wheel (`arodonata/_aibuilder_skill/`, excluded `docs-notebooklm/` and plugin manifests) and added pure-stdlib `arodonata-skill` (`python -m arodonata.skill_cli`) with `install` (default `--target both --mode copy` for `.claude/skills/` and `.agents/skills/`, `--force` overwrite guard, `--mode symlink`, no `npx`/`uv`/repo clone required) and `path` subcommands (`REQ-AIBUILD-001`, `REQ-AIBUILD-008`).

### Changed

- **ai-builder,docs**: Updated `docs/guides/ai-builder-developer-guide.md`, `plugins/arodonata-aibuilder/README.md`, and `README.md` to make `arodonata-skill install` the primary project-local setup workflow across `uv`, PEP 723/`uvx`, and standard `venv + pip`, and synced `add-bundled-skill-installer` into `openspec/specs/ai-builder/spec.md`.

## v2.7.0 (2026-11-28)

### Feat

- **aibuilder,assets,wave-11,wave-12**: add ai-builder plugin, asset classification, and wave 11-12 audit remediations (#108)

### Fix

- **wave-13**: remediate 38 deep-audit findings and archive OpenSpec change (#110)
- **wave-10**: remediate 43 deep-audit findings and sync specs (#107)

### Added

- **ai-builder,docs**: Added the Check Point administrator [AI Builder Developer Guide](docs/guides/ai-builder-developer-guide.md) (project-local `.claude/skills/` and `.agents/skills/` setup, `uv` PEP 723 / `uv init` / `venv` options, `.env` loading and TLS modes, Claude Code prompt templates, `SPEC.md` review checklist, and 3-stage offline-to-live testing), streamlined `plugins/arodonata-aibuilder/README.md` for project-local quick start, and added mandatory `docs/scripts/build_notebooklm_docs.py` synchronization steps to `AGENTS.md`, `/archive-task`, and `/git-workflow release`.
- **ai-builder,plugin**: Added self-contained multi-agent `plugins/arodonata-aibuilder/` plugin bundle with synchronized Antigravity (`plugin.json`) and Claude Code (`.claude-plugin/plugin.json`) manifests (`[tool.commitizen].version_files`), multi-agent `README.md`, portable `SKILL.md`, deterministic `sync_plugin_references()` output (`sdk-quickref.md`, `checkpoint-api-quirks.md`, `checkpoint-ops-quirks.md`), verified PEP 723 / `uv` / `FileReplayApiMock` starter templates (`templates/`), and packaging isolation across wheel and sdist builds (`REQ-AIBUILD-001`, `REQ-AIBUILD-004`..`REQ-AIBUILD-007`).
- **assets,cache,search,mcp**: Added vendor-neutral `Asset` role and platform classification (`AssetRole`, `AssetPlatform`, `POLICY_TARGET_ROLES`, `EXECUTION_TARGET_ROLES`, `classify_asset_role`, `classify_asset_platform`, `classify_asset`, `management_blades`, `asset_role`, `platform_family`, `is_policy_target`, `is_execution_target`), cluster-member metadata inheritance (`hardware`, `os_name`, `version`, `vsx_cluster_member`), in-place nullable `arodonata_assets` persistence with transparent legacy `NULL` row classification, `roles`/`platforms` filtering on `AssetRefreshService.get_assets()`, `ArodonataClient.get_gateways()`, `SearchService.query_objects()`, `describe_objects()`, and MCP `list_assets`/`query_objects` (plus `is_policy_target`/`is_execution_target`), and canonical `"mds"`/`"CpmiMds"` asset routing (`REQ-CACHE-019`, `REQ-MCP-017`).
- **ai-builder,docs**: Added consolidated Check Point operational quirks (`docs/troubleshooting/checkpoint-ops-quirks.md`), AST-derived deterministic `docs-notebooklm/05-sdk-quickref.md` with valid `ast.Lambda` default-factory rendering and complete `arodonata.testing` method coverage, and `sdist`/`wheel` exclusion of `plugins/` and `docs-notebooklm/` (`REQ-AIBUILD-001`..`REQ-AIBUILD-003`).

### Security

- **wave-13-security**: Replaced eager MCP imports in `arodonata.__init__` with PEP 562 lazy `__getattr__` exports (`REQ-CLIENT-021`), restricted `ArodonataMCPSettings` to `ARODONATA_MCP_*` env resolution preserving constructor kwargs (`REQ-CONFIG-011`), unified `canonicalize_host()` with RFC-1035 lowercase `TrustPolicy`/`TrustStore` hostname keys and pinned IP/`tls_identity_host` dialing across default `login`, `logout_sid`, `SessionCleaner`, and `_retry_domain_failover()` (`REQ-TRANS-009`, `REQ-SESS-017`), enforced caller `owner_key` checks in `adopt_staged_session()` and `_stream_publish_staged_session_with_box()` (`REQ-CPCRUD-020`), added SID/secret sanitization to `RenderOptions` and HTML/Markdown report renderers (`REQ-REPORT-011`), serialized `staged_session_store` mutations/evictions under `staged_store_lock` + `in_flight_staged_keys` while deferring `plan_store` writes until staging succeeds, and hardened MCP fan-out quota caps (`change_report`, `list_objects`, `list_services`) with atomic upfront rollback (`REQ-MCP-019`).
- **wave-12-security**: Enforced nested Pydantic v2 `@field_serializer` secret masking on `ArodonataSettings`/`ArodonataMCPSettings` (`REQ-CONFIG-010`), atomic multi-key `TrustStore.record_many()` and symmetric `(hostname, port)` TOFU binding (`REQ-TRANS-008`), DNS-pinned IP/port/`tls_identity_host` in `SessionCleaner` (`REQ-SESS-016`), recursive sensitive-key stripping in `update_overlay_from_command()`, `_validate_and_harden_sqlite_file()` symlink/mode checks (`REQ-CACHE-021`), backslash-first Markdown escaping (`escape_markdown_cell`/`escape_markdown_code` in `core/primitives.py`, `REQ-REPORT-010`), combined `AuthContext`+`UserContext` staged owner isolation without single-peer eviction (`REQ-CPCRUD-019`), bounded MCP `change_report` `session_uids` (`<= 50`) + proportional live quota + caller `owned_sessions` stripping (`REQ-MCP-018`), atomic multi-domain `cpcrud_apply` staged batch rollback, and removed `"verify-policy"` from `READONLY_EXACT_COMMANDS` while enforcing clean write-session/domain guards (`REQ-ITEST-022`).
- **tls,sessions,sse,reports**: Bound `(host, port)` alongside `(id_host, port)` in `TrustPolicy.verify_fingerprint()` (`REQ-SESS-014`), added `REDACTED_PLACEHOLDER` serialization masks for `password`/`api_key` on `AuthContext` and `ServerEndpointConfig`, enforced `0o600` permissions and symlink rejection on existing SQLite cache files (`REQ-CACHE-020`), stripped CR/LF/NUL control characters and redacted SIDs in `SSEEvent.encode()` (`REQ-CLIENT-019`), escaped nested `[` and `]` inside bold/italic inline Markdown spans (`REQ-REPORT-008`), and scrubbed bare SIDs across `ScriptRepositoryService` write paths and targeted topology refresh errors (`REQ-TOPO-022`).
- **mcp,cpcrud**: Hardened `mcp_tool_guard` error lookups against uninitialized DB errors, registered `stored_staged.sid` before staged execution, enforced owner-fair `plan_store` eviction (`REQ-MCP-016`), and failed closed on `Executor.publish_staged_session(..., allow_stale=False)` when no verified baseline stamp is available (`REQ-CPCRUD-017`).
- **sessions,scripts,transport,cpcrud**: Extended `redact_sid()` for `key=value` secrets and DB URL passwords, added `shielded_best_effort()` and cancellation-safe write-session `publish`/`discard`/`logout` teardown (discarding failed `_mutate_object()` calls cleanly), re-raised `ServerIdentityError` explicitly in `SessionCleaner`, prevented `auth_identity=None` fallback in `LoginCoordinator.keepalive_sid()` while routing dedicated SIDs, guarded `evict_sid` and single-DNS `prevalidated_target` in `get_readonly_session()`, scrubbed active `WriteSession` SIDs in `ScriptRepositoryService`, enforced owner-fair staged registry eviction (`_select_staged_eviction_key`), and protected single-session peers in `staged_session_store` (`REQ-SESS-015`, `REQ-CLIENT-020`, `REQ-CPCRUD-018`, `REQ-MCP-017`).

### Fixed

- **wave-13-deep-audit**: Remediated 38 Wave-13 audit findings across Transport/Sessions (cumulative `asyncio.timeout(read_timeout)` across header/body streaming in `ApiTransport`, narrowed transient `SessionCleaner` catches preserving `ServerIdentityError`), Storage/Sync (serialized SQLite hardening inside `_init_lock`, bounded `show-changes` pagination, domain discovery failure cooldowns, decomposed `core/services/sync/` submodules, strict `_typed_cache_sync` empty-page handling, `REQ-CACHE-022`), Topology (non-global `WriteSession` SQL isolation, domain-scoped route caching, multi-line Gaia static/ECMP parsing, destination scoring, wildcard/group/subnet reconciliation memoization, CIDR `flow_matching`, `REQ-TOPO-025`), Rulebase/Reports (UID-conflict-safe matching and shared `resolve_package_identity()`, `@traced` moved to `fetch_paged_rulebase`, `object_ipv4_bounds()` delegation, decomposed `_collector_changes.py` and `placement.py`, `REQ-RULE-011`, `REQ-REPORT-011`), CPCRUD/Scripts (shared `StagedSessionPublishOptions`/`StagedSessionDiscardOptions`, active `WriteSession` `sid`/`server_ip` propagation in `ScriptRepositoryService`, `'Any'` stripping on partial cell patches, `planned:` placeholder UID leak elimination + `depends_on` edges, decomposed rule planner & domain batch executor, `REQ-CPCRUD-020`), MCP (`probed_servers` accurate miss tracking, live `list_assets` `details_level="full"` query before projection, live `names`/`uids` filtering, `REQ-MCP-019`), API Reference (`invalid_type` root payload validation and `resolve_nested=False` in `ApiReferenceEngine.validate_payload()`, `REQ-APIREF-005`), and Testing/Examples (`platformdirs` stdlib cache fallback in `arodonata.testing`, shared `_emulator_projection` helpers resolving `inline-layer` and `EXTRA_OBJECT_BUCKETS` in `show-changes`, and `result.error_code` in `examples/_session_guard.py`, `REQ-ITEST-023`).
- **wave-12-deep-audit**: Remediated all 52 Wave-12 findings across Transport & Sessions (read-only SID preservation across read timeouts/connect errors, `LoginGate` cooldown before distributed DB lock, exact stage attribution on `ScriptRepositoryPermissionError`), Storage/Assets/Search (`DomainListRefreshTracker.mark_refreshed` `target_seq` preservation, cold-failure `synced_at=None`, discovery/result SID scrubbing, partial-column `AssetRefreshService.reconcile_cross_domain()` upserts, cluster VS and VSX-member exclusions, `Asset` `ip_subnet` matching, explicit `types=[]` short-circuit, `partition_entity_types()`), Topology (`refresh_topology(mode="cache")` read-only + `WriteSession` overlay isolation + `cache_ttl` coalescing + uncached-domain route hydration, multi-line ECMP & Gaia `proto routed` BGP/OSPF parsing, upstream `base_result` failure precedence, `subnet4`/unresolved-dict normalizer safety, `group-with-exclusion` `except` subtraction, same-interface covering live route and `ann_by_if_wildcard` scoring, `_lookup_indexed_object()` & decomposed `_resolve_topology_objects_on_demand()`), Rulebase & Reports (exact-first + CI fallback across `numbering.py` and `source.py`, `placeholder_domain_layer_uid` precedence, decomposed `fetch_paged_rulebase()`, read-only `show-object` 404 retry keeping healthy `OwnedSession`, partial-slice warming on `sync_state is None`, `range_session_timestamp_missing` `WarningCode`), CPCRUD & MCP (virtual rule UID override precedence & trailing cleanup anchoring, `{add, remove}` cell deltas and full rule fields in `_apply_update_to_virtual_rule`, unnamed virtual rule fail-closed guards, `check_where_used` rule/rename handling, `list_assets(..., cache_mode="live")` local filtering), and Testing (`manage_repository_scripts` validation & constructor flag preservation on `reset()`, `spec.is_group`/non-self-containment/cross-session parent locks, `DROP_UID` default track, shared projection ref columns, JSON 400 on malformed `CheckPointReplayHttpServer` commands, `verify-policy`/`install-policy` session/domain guards).
- **wave-10-deep-audit**: Remediated 43 deep-audit findings across Sessions/MDSM (`DomainService` `status == "ok"` discovery gate, `LoginGate` `AuthenticationError` translation, target-MDS `SessionCleaner` rate-limit scoping, decomposed `AMgmtClient.api_call()` failover/IP-pin retries), Cache/Sync (`DomainSyncCoordinator` `mode="cache"` / looser-TTL / mid-flight invalidation isolation and healthy sibling preservation), Topology (`VsxBundleSlice` per-VS error isolation, post-collection `SyncCompletedEvent` ordering, LPM `best_entry` scoring, manual gateway prefix export, spaced VS `awk` extraction), Rulebase (`list_collection_with_fallback` fail-closed `paging_inconsistent` / non-RBAC errors, bounded `fetch_paged_rulebase` drift detection, unified synthetic UIDs, empty Global-placeholder / inline layer prefixes), CPCRUD & Reports (unified `check_where_used` / entity diff planning, empty `groups`/`tags` inverse rollback, fail-closed unparsed `RangeScope` timestamps, non-propagating invalidated `OwnedSession`), MCP & API Reference (`cache_mode="cache"` zero-live domain pre-validation, upfront explicit fan-out quota ordering, unified multi-MDS `search_objects`, `min(synced_at)` stalest cache age, UUID/`Cpmi*` `show_object`, clamped cached `show_rulebase`, Gaia/CME schema preservation under `v2.2`/`v2.0.1`), and Testing (`FileReplayApiMock` atomic section/group rollback, `switch-session` aliased SID rotation, read-only `disconnect` guard, clean direct-mutation baselines).
- **wave-11-deep-audit**: Bounded `AMgmtClient.api_query()` (`max_query_pages=5000`, `max_query_objects=1_000_000`, `code="paging_limit_exceeded"`) and `fetch_paged_rulebase()` (`MAX_RULEBASE_OBJECTS=1_000_000`, `REQ-CONFIG-009`), added `RepositoryScriptUnsupportedError` (`REQ-CLIENT-020`), added `vsx_cluster_member`/`vs_netobj` aliases and centralized self-link/invalid-child guards in `_asset_linking.py` while decomposing `reconcile_cross_domain()`, isolated persistent topology SQL cache writes from active `WriteSession` while enforcing `verify_session_clean()`, scoped CLI targets to `gateway_asset.mgmt_name`, matched all canonical annotation IDs, preserved `/0` prefixes (`REQ-TOPO-023`), hardened CPCRUD (blank/duplicate ID rejection via shared verb normalization, intra-plan virtual rule overlays and traffic-tuple collision guards, `ip_protocol=0` and `AccessRuleEntry` inline layer preservation, empty `description`/`additional-categories` restoration on `inverse()` `UPDATE`, isolated per-call `ApplyReport` via `CPCRUDCompletedEvent.report`, `REQ-CPCRUD-018`), added `"range_session_not_found"` and omitted server dates for `RangeScope(to_session=...)` with `_OwnedSessionContext` (`REQ-REPORT-009`), and updated MCP `list_domains` hints, multi-domain `_upgrade_uninitialized_cache_mode()`, shared `_run_typed_collection_tool()`, and `group_by` asset-scope forwarding (`REQ-MCP-017`).

### Changed

- **openspec,docs,tests**: Synced and archived `wave-13-audit-remediation` across 12 canonical `openspec/specs/` capabilities (`201` requirements, `430` scenarios, `100%` traceability), saved session note under `docs/_notes/`, and regenerated `docs-notebooklm/01..05.md` alongside synced `plugins/arodonata-aibuilder/` references.
- **openspec,docs,tests**: Synced and archived `add-arodonata-aibuilder-plugin` and `wave-12-audit-remediation` into canonical `openspec/specs/` (`189` requirements, `407` scenarios, `100%` traceability), aligned `AGENTS.md`, `openspec/config.yaml`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/replay-testing-guide.md`, and regenerated `docs-notebooklm/01..05.md` alongside synced plugin references.
- **openspec,tests**: Synced all 10 `wave-10-audit-remediation` delta specs into canonical `openspec/specs/` (replacing legacy startup-seed `REQ-SESS-004` with fail-closed session cleanup without RW cache seeding and adding `REQ-CACHE-020`, `REQ-CLIENT-019`, `REQ-CPCRUD-017`, `REQ-MCP-016`, `REQ-REPORT-008`, `REQ-RULE-009`, `REQ-SESS-014`, `REQ-TOPO-022`, `REQ-ITEST-021`, plus `REQ-APIREF-003`/`REQ-MCP-013` updates) with full `@pytest.mark.spec("SCN-...")` traceability across 361 scenarios.
- **openspec,docs**: Synced `add-asset-role-and-platform-classification` and `wave-11-audit-remediation` (including Wave-7 `configuration` and `transport-and-tls` clauses) into canonical `openspec/specs/` (`175` requirements, `380` scenarios, `100%` traceability), regenerated `docs-notebooklm/01..05.md`, and updated `README.md`, `AGENTS.md`, and `docs/architecture/database-schema.md`.

## v2.6.7 (2026-11-25)

### Feat

- **topology,scripts**: zero-arg VSX repository route script and R82 parity (#101)

### Fix

- **wave-8**: remediate policy-layer, topology, asset, and emulator audit findings (#104)
- **security,cache,mcp**: wave 7 security hardening, cache integrity, and review remediation (#103)

### Refactor

- **wave-9**: unify sync/session/cpcrud pipelines, optimize hot paths, and remediate audit findings (#105)
- **testing**: decompose replay mock, CRUD engine, and dataset generator (#102)
- **cpcrud,rulebase,reports**: decompose domain engines, fix virtual overlay coherency, and unify rulebase BFS (#100)
- **mcp,security,specs**: decompose mcp/tools, harden fail-closed policy, add per-client quotas, and fix IPv6/split-brain (#99)
- **client,adapters,tls,sessions**: decompose client/adapters, fix SessionCleaner/TOFU concurrency, and harden TLS auditability (#98)
- **topology**: decompose topology_service and route_collector into topology package with SID redaction (#97)
- **core,ports,cpcrud,rulebase,testing**: unify core primitives, ISP CachePort, sentinels, and hexagonal boundaries (#96)

### Security

- **cpcrud,reports,rulebase,search**: Redacted leaked SIDs and credentials via `redact_sid(..., known_sids=...)` across `ActionResult`, `CPCRUDEvent`, `check_current_domain_head`, `_executor_pass`, and recursive `FieldDiff` (`is_sensitive_key`) / `ChangeReport` / `reports/collector` sanitization (`DA-001`, `DA-009`), escaped `[` / `]`, `![img](...)`, backticks, newlines, and Markdown table pipes in `render_safe_inline_markdown_md`, `_esc_md`, `_esc_md_code`, and `format_rules_markdown` (`DA-010`, `DA-015`), enforced an explicit `ALLOWED_QUERY_GROUP_BY_FIELDS` allowlist in `query_objects` (`DA-011`), and propagated `ServerIdentityError` in `resolve_implicit_domain_mode` (`DA-013`).
- **transport,ssrf,storage,tls**: Tightened `validate_explicit_server_ip()` to require `.issubset()` across all resolved DNS answers and return canonical pinned IPs without host re-resolution (`DA-001`), defaulted `RateLimitTimeoutError` to `phase="connect"` / `request_sent=False`, canonicalized `ConnectionPool` IPv4/IPv6/DNS keys, enforced bounded `max_response_bytes` (`67_108_864` default) streaming reads and valid TCP port bounds (`1..65535`), refused symlinked/group-writable `TrustStore` files and parent dirs while preserving `0444`/`0644` `uid=0` Kubernetes ConfigMap mounts (`VVAH-CLAUDE-05`), and created new file-backed SQLite parent directories (`0700`) and files (`0600`).
- **sessions,cleaner,scripts,routes**: Enforced fail-closed `SessionCleaner` cleanup without seeding read-write SIDs into `arodonata_sid_cache` (`DA-042`), respected explicit `SIDCacheEntry.expires_at` in `is_sid_entry_fresh()`, normalized `domain_name=normalize_domain_key(...)` unconditionally in `get_write_session()` (`DA-003`), passed `cached.domain_name` in `keepalive_sid` eviction, caught `Exception` (not `BaseException`) in `logout_sid()`, and enforced SID redaction across `ScriptTargetExecutionResult`, `RepositoryScriptExecutionOutcome`, `GatewayCliResult`, `route_executor`, and all `ScriptRepositoryService.run_repository_script()` session exception branches (`DA-011`, `VVAH-SID-01`).
- **mcp,cpcrud**: Rejected present-but-blank `Origin` headers (`origin_matches_allowed`), bound `plan_id` into `_sign_plan()`, blocked cross-caller `plan_id` overwrites, prioritized same-caller `staged_session_store` eviction (`VVAH-MCP-CPCRUD-01`), registered per-call extra dedicated SIDs via `_ACTIVE_MCP_EXTRA_SIDS` + shielded `logout_sid` + `TaskPollError(..., known_sids=...)` + `json_tool_result(..., known_sids=...)` (`DA-037`), and documented the service-account / server-wide domain visibility trust boundary in `docs/mcp/index.md`.
- **tls,sessions,testing**: Failed closed with `ValidationError` when an explicit hostname resolves to zero DNS A/AAAA records (`REQ-SESS-010`), enforced unconditional startup stale-session inspection despite cached read-only System Data SIDs (`REQ-SESS-011`), preserved hostname-bound `TrustPolicy` pinned and TOFU fingerprint verification (`identity_host` / `tls_identity_host`) across canonical IP pinning and pooled socket reuse (`REQ-SESS-012`), and aligned `FileReplayApiMock` command-name validation with `AMgmtClient` (`REQ-ITEST-007`).

### Added

- **topology,scripts,specs**: Added zero-argument self-detecting VSX route collection bundle script (`build_route_collection_repository_script()`) emitting multi-VS bundles (`===ARODONATA_VSX_BUNDLE_START===` ... `===ARODONATA_VSX_BUNDLE_END===`) with per-VS error isolation (`===ARODONATA_VS_ERROR...===`), bundle parser and slice extractor (`parse_vsx_bundle_output()`, `extract_vs_slice_from_bundle()`, `VsxBundleSlice`), and per-physical-node zero-argument CPRID bundle coalescing (`(mgmt_name, node_key)`) traced to `REQ-TOPO-008` (`SCN-TOPO-008-4`).
- **scripts,models,specs**: Added safe Base64 `"script-body"` decoding in `RepositoryScript.from_cp_dict()` with shared `_try_decode_base64_text()` heuristic, giving explicit precedence to `"script-body-base64"` over `"script-body"` and eliminating Check Point R82 false-positive outdated script drift traced to `REQ-CLIENT-010` (`SCN-CLIENT-010-4`).
- **testing,emulator,specs**: Added Check Point R82 parity in `FileReplayApiMock` (`encode_repository_script_body_base64=True`), rejection of non-empty `"args"` on repository scripts when `allow_one_time_script=False` (`HTTP 400 err_validation_failed`), synthetic zero-argument VSX bundle generation on VSX chassis nodes, and field-order-independent `list_virtual_systems()` parsing traced to `REQ-TOPO-018` (`SCN-TOPO-018-2`).
- **sessions,rate_limiter,specs**: Added principal identity logging (`username`, `user-name`, or non-secret static identifier) on login throttle cooldown events in `LoginGate` and `LoginCoordinator` traced to `REQ-SESS-006` (`SCN-SESS-006-1`).
- **mcp,security,specs**: Added `MCPToolQuotaManager` (`src/arodonata/mcp/quota.py`, `QuotaDecision`) wired into `mcp_tool_guard` (`src/arodonata/mcp/errors.py`) enforcing independent per-`client_id` sliding-window quotas (`tool_rate_limit_per_minute=120`, `live_tool_rate_limit_per_minute=30`, defaulting unauthenticated callers to `"anonymous"`, emitting `arlogi` `WARNING` logs and `arodonata.mcp_rate_limited` / `arodonata.mcp_client_id` span attributes, and returning structured `rate_limit_exceeded` JSON `ToolFailure` responses; closes SAST #6), unified `ArodonataMCPSettings.validate_security_policy()` with `allow_insecure_unauthenticated` opt-in (`ARODONATA_MCP_ALLOW_INSECURE_UNAUTHENTICATED` / `--allow-insecure-unauthenticated`), `LOOPBACK_HOSTS` / `is_loopback_host()`, `REQ-MCP-012` (`SCN-MCP-012-1`) and `SCN-MCP-001-6`..`7` in `openspec/specs/mcp-server/spec.md`, and `"mcp"` hexagonal import-boundary enforcement (`arodonata.adapters`, `arodonata.testing`) in `tests/unit/test_architecture_boundaries.py` (`SCN-CLIENT-018-1`).
- **openspec,tests**: Added `REQ-TOPO-020` (`SCN-TOPO-020-1`..`3`) in `openspec/specs/gateway-topology/spec.md` and comprehensive regression coverage in `tests/unit/test_topology_compat_and_security.py` specifying shim compatibility, boundary SID redaction, and fail-fast `ServerIdentityError` propagation across live route collection and targeted topology refresh.
- **core,ports,specs**: Added `arodonata.core.models.sentinels` (canonical Check Point built-in UIDs, token sets, and sentinel normalizers), `arodonata.core.primitives` (`UUID_RE`, `is_uuid`, `format_composite_id`, `parse_composite_id`, `normalize_str_sequence`, `MAX_IPV4_INT`, `mask_to_prefix_len`, `prefix_len_to_mask`, `effective_range_prefix_len`, `object_ipv4_bounds`, `parse_cidr_or_range_bounds`), `RulebaseRefreshPort`, and AST architectural boundary tests in `tests/unit/test_architecture_boundaries.py` traced to `REQ-CLIENT-018` (`SCN-CLIENT-018-1`..`3`).
- **ports**: Decomposed `CachePort` into eight `@runtime_checkable` Interface Segregation sub-protocols (`DomainCachePort`, `SidCachePort`, `SyncStatePort`, `ObjectCachePort`, `ServiceCachePort`, `AssetCachePort`, `TopologyCachePort`, `RulebaseCachePort`) and narrowed all core, checkpoint, CPCRUD, rulebase, and report cache consumers to the exact sub-protocols they use while preserving `CachePort` as the composite protocol.

### Changed

- **wave-9,architecture,performance**: Precomputed `_RulebaseFilterIndex` once per `filter_numbered_rulebase` call (`REQ-RULE-008`), replaced quadratic per-object emulator scans with single-pass `collect_referenced_uids()` (`REQ-ITEST-020`), unified canonical object summaries in `src/arodonata/reports/_object_summary.py` (`REQ-REPORT-007`), extracted shared typed cache sync/overlay engine `_typed_cache_sync.py` (`REQ-CACHE-018`), decomposed `search_service.py` into acyclic `core/services/search/` and extracted `_asset_linking.py` + `_domain_discovery.py` (`REQ-CACHE-018`, `REQ-SESS-013`), unified canonical `parse_domain_entry` / `parse_domain_dict` in `core/models/domains.py` and shared `open_api_write_session` lifecycle in `core/context.py` alongside `details-level="standard"` MDS fallback (`REQ-SESS-013`), and consolidated `_HybridStateReaderBase` (fixing `get_service_by_name` exact-name guard), `_DomainPlanState` single-pass step caching, `_run_on_adopted_staged_session`, `_copy_prior_fields`, and split per-type `differ.py` helpers (`REQ-CPCRUD-016`).
- **cpcrud,rulebase,reports**: Decomposed all 6 oversized domain-engine modules into cohesive, acyclic submodules (`<= 677` LOC each) while preserving exact backward-compatible imports, `arlogi.get_logger(...)` channel names, and `@traced` span parity (`cpcrud`: `state_reader.py` → `_state_reader_common.py`, `_state_reader_objects.py`, `_state_reader_services.py`; `planner.py` → `_planner_helpers.py`, `_planner_diff.py`, `_planner_entity_steps.py`, `_planner_rule_steps.py`; `executor.py` → `_executor_helpers.py`, `_executor_pass.py`, `_executor_staged.py`; `rulebase`: `refresh.py` → `collector.py`; `reports`: `collector.py` → `_collector_diffs.py`, `_collector_changes.py`; `renderer.py` → `_renderer_formatting.py`, `_renderer_html.py`, `_renderer_markdown.py`), unified `collect_package_rulebase_slice` and `collect_domain_rulebase_snapshot` over shared `_traverse_rulebase_layers` BFS traversal and `_fetch_nat_package_rules` with single-pass `_extract_package_layers_and_seeds`, and unified group/member payload metadata helpers (`_append_common_create_metadata`, `parse_existing_member_entries`).
- **testing,emulator**: Decomposed `replay_mock.py` (3,737 LOC), `_emulator_crud.py` (2,581 LOC), and `dataset_generator.py` (2,817 LOC) into cohesive, acyclic `_replay_*`, `_emulator_*`, and `_dataset_*` submodules (`<= 626` LOC each), consolidated shared projection, pagination, object-inlining, and rulebase-slicing helpers in `_emulator_projection` (`project_replay_details_level`, `project_details_level`, `paginate_items`, `inline_rule_objects`, `slice_rulebase_with_sections`), preserved all public and backward-compatible re-exports (`FileReplayApiMock`, `FileReplayCliMock`, `ReplayStateSnapshot`, `ensure_enterprise_raw_dataset`, `generate_enterprise_raw_dataset`, `_normalize_subnet_fields`), and verified byte-for-byte deterministic dataset parity.
- **mcp,core,client**: Decomposed monolithic `src/arodonata/mcp/tools.py` (2,457 LOC) into the cohesive, acyclic `src/arodonata/mcp/tools/` package (`__init__`, `_common`, `_show_object`, `objects`, `lookup`, `topology`, `rulebase`, `admin`, `cpcrud`) with every file `<= 477` LOC, full legacy helper/constant re-exports, deduplicated `RULEBASE_TYPE_TO_COMMAND` and live collection fetching, and zero `client._*` private accesses or `arodonata.adapters` imports; moved `READONLY_EXACT_COMMANDS`, `is_readonly_command`, `validate_command_name`, and `format_host_attr_for_url` into `arodonata.core.primitives` (preserving exact identity re-exports in `arodonata.adapters.checkpoint.*`); and exposed `build_validated_trust_policy` / `TrustPolicy` via `arodonata.client` plus public `resolve_api_version`, `ensure_and_load_snapshot`, and `resolve_implicit_domain_mode` methods.
- **client,search,config,boundaries**: Replaced monolithic `src/arodonata/client.py` with the cohesive, acyclic `src/arodonata/client/` package (`_base`, `warmup`, `lifecycle`, `inventory`, `rulebase_reports`, `topology`, `__init__`), moved `find_object` resolution into `SearchService.find_object()` with cache fallbacks when optional sub-services are omitted and concurrent cross-domain Pass-1/Pass-2 cache lookups, consolidated repeated database initialization checks into `_ensure_initialized()`, removed the dead `_CaptureExplicitAuthMode` validator from `ArodonataSettings` and unused internal facade aliases, added `"adapters"` hexagonal import-boundary enforcement in `tests/unit/test_architecture_boundaries.py` (`SCN-CLIENT-018-1`), and preserved exact 61 `@traced` spans, service properties, and shared `logger` identity.
- **adapters,storage,checkpoint**: Decomposed `cache_adapter.py` into `src/arodonata/adapters/storage/cache/` (`_base`, `mappers`, `rulebase_mappers`, `control`, `inventory`, `topology`, `rulebase`, `__init__`) with unified dialect upserts and removed 5 unused `*_to_record` helpers; split `sessions.py` (`response_classifiers`, `target_resolver`, `session_cleaner`, `session_credentials`, `sessions`) and `transport.py` (`connection_pool`, `connector`, `transport`) with `PolicyBoundSSLContext` validation and clean `LoginCoordinator` helper boundaries.
- **topology,services**: Decomposed `topology_service.py` and `route_collector.py` into the cohesive, acyclic `src/arodonata/core/services/topology/` package (`_shared`, `normalizer`, `objects`, `scoring`, `policy_rules`, `extractor`, `flow_matching`, `policy_matcher`, `diagnostics`, `reconciler`, `refresh`, `route_scripts`, `route_parsers`, `route_executor`, `route_collection`, `service`) while keeping `topology_service.py` and `route_collector.py` as import-compatible re-export shims for `__all__`, public helpers, formerly re-exported route helpers on `topology_service`, and exact shared `logger` identity supporting method-level monkeypatching (`topology_service.logger.warning`), removing internal `collect_gateway_routes` from `arodonata.core.services.topology.__all__`, and emitting structured `WARNING` logs alongside `DomainSyncFailedEvent` when targeted gateway topology refresh fails.
- **core,cpcrud,rulebase,mcp,testing**: Moved `parse_cp_publish_timestamp` to `core.models.common`, `SERVICE_COMMAND_TYPES` / `NON_OVERLAY_MUTATION_TARGETS` / `update_overlay_from_command` to `core.context`, and `PolicyPackageInfo` / `extract_policy_packages` to `core.models.rulebase` with 100% backward-compatible re-exports; eliminated hexagonal violations across `core`, `cpcrud`, and `rulebase`; decoupled `TopologyService` via `RulebaseRefreshPort` DI (logging a warning when omitted during cold package refresh); and migrated duplicate UUID/CSV/IPv4 helpers and `dataset_generator.py` sentinel literals to the unified core modules.

### Fixed

- **wave-9-deep-audit**: Remediated 34 Wave-9 deep-audit findings across CPCRUD (`StagedSessionInfo.baseline_readable` fail-closed publish guard + `allow_stale` propagation, single cancellation-safe `asyncio.shield(logout_sid)` cleanup, `_resolve_domain_name` `None` fallback, `groups` diffing, non-blank rule item safety, unset `install-on` normalization, clean `checkpoint_ops_schema.json`), Rulebase (`_service_matches_term` strict `proto/port` and `svc.type` matching, cycle-safe `_expand_parent_identifiers`), Sessions/MDSM (`WriteSession` exception preservation + shielded `logout_sid`, bounded stall-safe MDS pagination in `_domain_discovery.py`, `cached_domains` preservation in `validate_explicit_server_ip`, `ServerIdentityError`/`TaskError` propagation in script/route execution), Cache/Search (`SessionOverlay.apply_to_single_object` / `apply_to_single_service` isolation, empty/foreign `types` early short-circuits, `vsx-reconcile` `wait_timeout=15.0` and non-fatal `LockAcquisitionError` handling, `VSXRelationshipManager.enrich` `vsx_ref` fallback, lazy single-domain freshness checks in `find_object`, `exact_match=True` IP-range containment, shared `resolve_query_scopes` skipping `objects` on `port`/`protocol` queries, preserved `SearchService.__module__ == "arodonata.core.services.search_service"`), Emulator (`groups` filter `seed_uids`, gateway detail `leads-to-specific-network` name resolution, `delete-unused-objects` cross-session lock preflight), and documentation sync (`README.md`, `build_notebooklm_docs.py` covering 13 examples / 12 OpenSpec specs / 33 HTML pages).
- **cpcrud,reports,rulebase,topology,assets,testing**: Remediated Wave 8 policy-layer audit findings (`REQ-CPCRUD-014`, `REQ-CPCRUD-015`, `REQ-REPORT-006`, `REQ-RULE-007`, `REQ-TOPO-021`, `REQ-CACHE-017`, `REQ-ITEST-019`) across CPCRUD (`track` wire encoding per rulebase, fail-closed rule actions, `install-on` anti-Any and empty-list guards, `is_cleanup_rule` fix, offline `validate()` parity, `planned:` UID stripping in `inverse()`, staged session `logout_sid` shielding and domain-head staleness checks), Change Reports (fail-closed `RangeScope` UIDs, `OwnedSession` `sid=None` fallback, nested `old_rule_number` and dotted `rule_number` preservation, order-only `FieldDiff` suppression, inline Markdown/`_esc_md` sanitization), Rulebase (paginated `show-*-layers`, advancing zero-rule pages, `< total_reported` truncation error, empty/name-keyed `LayerPrefixLocation`), Topology (`ServerIdentityError` propagation, full-domain `routes` sync state, `(mgmt_name, domain_name, node_key)` VSX coalescing, list `next-hop` unwrapping, spaced `_VS_ERROR_RE`, `manual` export parity), Assets (`(mgmt_name, uid)` VSX keying, per-management distributed lock, `cache`/no-op skip), and `FileReplayApiMock` (per-rulebase `track` wire validation, failed `set` rollback, `read_only` `switch-session`/`discard` guards, lazy in-memory baseline snapshots).
- **cache,sync,rulebase,mcp**: Preserved in-flight domain/wildcard invalidations across `probe_domain_staleness` (`REQ-CACHE-015`) and slice sync handlers (`REQ-CACHE-016` — stamping `DomainSyncState.synced_at` at `probe.probe_started_at` and guarding `stream_ensure` / live route `_record_slice_synced` on `invalidation_at_start`), honored `cache_ttl` on single-package `refresh_package_rulebase` once slice invalidation is satisfied (`REQ-RULE-003`), kept `cache_mode="cache"` domain pre-validation free of live refreshes and quota charges (`REQ-MCP-013`), capped implicit all-domain `cache_control(action="refresh")` at `live_tool_rate_limit_per_minute` on empty live buckets while rejecting oversize explicit fan-out calls upfront with zero leaked slots (`REQ-MCP-014`), and reported `max(...)` `cache_age_seconds` across touched scopes in `query_objects` and `search_objects` (`REQ-MCP-015`).
- **cache,sync,search,models**: Replaced destructive `.discard()` domain invalidation with timestamped + monotonic-sequence slice tracking in `DomainSyncCoordinator` and `DomainListRefreshTracker.invalidate(None)`, wired `WriteSession` publish invalidation for externally injected `AMgmtClient` (`DA-002`), committed `smart-fast` incremental diffs atomically via `apply_object_diff()` / `apply_service_diff()` after `show-object` hydration (`DA-004`), normalized service type aliases/casing across SQL and `SessionOverlay` (`DA-025`), preserved `mask-length4 == 0` (`0.0.0.0/0`, `DA-023`), scoped `SessionOverlay` merges across `ObjectService`, `ServiceCacheService`, and `SearchService` (`DA-024`), fixed `SearchService.find_object()` non-default `obj_type` sync and single-pass `force` refresh (`DA-005`), preserved multi-domain `Global` UID memberships (`DA-030`), prevented non-group `CPObject`/`CPService` shadowing and cross-domain `parent_name` cluster leaks (`DA-031`), and clamped `query_objects` `limit` (`1..1000`), `offset >= 0`, and `group_by` pagination (`VVAH-SEARCH-01`).
- **mcp,quota,apiref,docs**: Honored `cache_mode="cache"` and MDS downgrades in `show_object` (`DA-044`), enforced multi-scope/composite-ID live quota and proportional bounded fan-out (`cache_control`, `change_report`, `DA-016`, `VVAH-MCP-QUOTA-01`), validated explicit domains when `mgmt_name` is omitted (`DA-045`), validated `valid_values` on `list[enum]` payloads (`DA-055`) and capped deduplicated `describe_command` batches at `<= 50` (`VVAH-APIREF-01`), and synchronized docs/specs (`arodonata_distributed_locks`, `17` tables, `SSEEvent.encode()`).
- **testing,emulator**: Remediated Wave 6 audit findings across `src/arodonata/testing/`: fixed NAT rule lock preflight when `package` is omitted (`str(None) == "None"` bypass), preserved constructor `fail_ssh_nodes` defaults across `reset()`, rotated all active SID bindings on `discard` by `uid` and rejected mutations on non-open sessions, separated `project_replay_details_level()` (`REPLAY_STANDARD_SUMMARY_KEYS` excluding `"groups"`) from deterministic `project_details_level()` (`CRUD_STANDARD_KEEP_KEYS` ordered tuple), restored `min_limit=0` pagination behavior across `_paginate_list` and `handle_show_repository_scripts` (now reusing `paginate_items()`), enforced MDS/Global domain binding on `assign-global-policy` / `assign-global-assignment`, and routed both live writes and `run-script` tasks through `mock._apply_domain_mutation()` and `mock._next_task_id()`.
- **topology,executor,coalescing**: Fixed `execute_gateway_cli()` in repository mode to return extracted per-target Virtual System slices with attached `bundle_stdout` (instead of raw chassis bundles), fail closed on missing bundle markers (`vsx_bundle_missing`) or truncated bundles (`vsx_bundle_truncated`), preserve run failure status without discarding error messages, and isolate coalesced leader cancellations via non-cancellation exceptions to protect sibling followers across independent gateways.
- **tls,platform**: Added Windows cross-process file locking via `msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)` in `TrustStore._save_atomic()` and non-blocking `msvcrt` locks in `IntegrationRunLock`, resolving Windows platform compatibility and file contention races.
- **cpcrud,rulebase,reports**: Fixed intra-plan virtual overlay coherency in `Planner` and `HybridStateReader` so `group` and `service-group` `Outcome.UPDATE` paths record updated models (`members`, `comments`, `color`, `tags`, `new-name`, `raw_data`) in the virtual overlay, object/service updates, `DELETE` tombstones, fresh-cache `dns-domain` leading-dot lookups, and `res_map`/`Plan.name_resolutions` stay coherent across subsequent template steps (including clearing stale rename aliases upon re-creation and pruning deleted targets), same-template `CREATE -> UPDATE` / `CREATE -> DELETE` link `depends_on` and emit valid `"name"` wire identifiers instead of synthetic `"planned:"` UIDs (`REQ-CPCRUD-003` / `SCN-CPCRUD-003-6`), `Executor._stream_single_pass` routes head-freshness checks and invalidation through `Executor._check_current_domain_head` / `Executor._invalidate_domain`, `_traverse_rulebase_layers` backfills `parent_layer_uid`/`parent_rule_uid` onto queued pre-seeded inline/domain layers (`SCN-RULE-001-2`), and `_discover_target_sessions` applies `redact_sid()` / `sanitize_mapping()` across session listing errors and `RawResponse` payloads.
- **mcp,security,server**: Enforced `ArodonataMCPSettings.validate_security_policy()` across all three MCP entry points (`arodonata-mcp` CLI, `create_mcp_server()`, and `create_asgi_app()`), failing closed on wildcard `allowed_hosts`/`allowed_origins` while DNS rebinding protection is active and on unsafe `auth_mode="none"` configurations (non-loopback `host`, disabled DNS rebinding protection, non-loopback `allowed_hosts`/`allowed_origins`, wildcards, `allow_write_api`, or `cpcrud`) unless `allow_insecure_unauthenticated=True` is explicitly set (closing SAST #1, #2, and #5), bracketed IPv6 literals (`::1`, `::`, `fe80::1`) in `AuthSettings.issuer_url` via `format_host_attr_for_url()`, eliminated split-brain drift in `create_asgi_app(mcp_server=...)` (allowing matching `settings` parity while rejecting conflicts and `trust_policy` overrides), ensured CLI exits cleanly with code `2` on factory errors with single `SECURITY WARNING` emission and managed client disposal, fixed `collect_known_sids()` to inspect active dedicated SIDs via `ArodonataClient.get_active_dedicated_sids()` and retained closed dedicated SIDs for `api_call` redaction, isolated per-caller (`client_id[:user_id]`) CPCRUD plan signatures / stores / staged sessions with automatic discard+logout on eviction, charged cold/stale `smart` syncs, domain-miss refreshes, and live fallbacks to `live` quota once per call via `MCPToolQuotaManager.check_and_consume_live_only()`, mapped invalid ISO-8601 dates in `change_report` to actionable `ToolFailure`, protected structured `ToolFailure` core JSON keys, and restored forwarding `_ensure_and_load_snapshot` / `_resolve_implicit_domain_mode` wrappers on `CachedRulebaseSource` and `SearchService`.
- **tls,security**: Bound `FingerprintTCPConnector` `SSLContext` creation explicitly to validated `TrustPolicy` via `PolicyBoundSSLContext` (`TrustPolicy.create_ssl_context()`, `create_verified_ssl_context()`, and upfront `TrustPolicy` validation in `FingerprintTCPConnector`, removing unreferenced `_DEFAULT_CHECKPOINT_SSL_CONTEXT`), prevented failed concurrent TOFU merges or disk write errors in `TrustStore.record()` / `_save_atomic()` from poisoning in-memory `_entries`, added structured `arlogi` `WARNING` audit logs on first-contact TOFU and `lab-memory` acceptance (`event="tls_tofu_first_contact"`) plus `ERROR`/`WARNING` logs on certificate mismatch/rejection/missing cert, and recorded `arodonata.tls_decision` span attributes (including `"stored_match"` for legacy known-hosts entries) via `span_attrs()` (`SCN-TRANS-002-6`, closing SAST #3 and #4).
- **sessions,client**: Prevented unbounded recursion in `LoginCoordinator` max-sessions recovery (`allow_max_sessions_cleanup=False` on `SessionCleaner` logins plus per-management `_cleaning_max_sessions` guard), preserved live fresh cached SIDs across all principals and domains regardless of `seed_system_sid` while logging out (`logout_sid`) and evicting only the active principal's expired cached SIDs, and eliminated the duplicate `invalidate_domain()` call when publishing via `ArodonataClient.api_call()`.
- **topology,scripts,security**: Enforced regex-based `redact_sid()` at Pydantic model boundaries (`GatewayCliResult`, `GatewayRouteCollectionStatus`, `DomainSyncState.last_error`, `RefreshOutcome.failed_domains`, `SyncProgressEvent.error`, `DomainSyncFailedEvent`, `ScriptTargetExecutionResult`, and `RepositoryScriptExecutionOutcome`), threaded `known_sids` through `ScriptRepositoryService.run_repository_script()` (covering internally opened `arodonata-run-repo-script` sessions as well as injected getters), scrubbed SSH-only and `_vs_error=` `GatewayCliResult` paths, scrubbed targeted refresh `WARNING` logs, propagated fatal `ServerIdentityError` fail-fast (with `asyncio.TaskGroup` sibling cancellation and clean dedicated-session logout, without downgrading domain `routes` sync states) across both targeted gateway topology refresh (`_stream_targeted_gateway_refresh`) and live route collection (`execute_gateway_cli`, `collect_gateway_routes`, `AutoScriptModeResolver`), and restored legacy `cprid` fallback error formatting when an injected `gateway_cli` callback returns `None`.
- **testing,sentinels**: Resolved UID `6c488338-8eec-4103-ad21-cd461ac2c476` misclassification in the replay emulator by removing `DROP_UID_ALT` and mapping it canonically to `Policy Targets` (`type="Global"`), matching Check Point Management API semantics (`6c488338-8eec-4103-ad21-cd461ac2c473` remains `Drop`), and switched `_normalize_action` / `_normalize_track` to validate strictly against `ACTION_UID_TO_NAME` / `TRACK_UID_TO_NAME`.
- **cpcrud,primitives**: Implemented single-pass contiguous netmask validation in `mask_to_prefix_len` (supporting integral floats such as `24.0` and explicit `allow_hostmask` / `allow_prefix_int` flags) and added `strict=True` validation in `normalize_mask_length` for desired CPCRUD network specs so invalid `mask_length4` or `subnet_mask` values raise `ValidationError` instead of being silently dropped.

## v2.6.6 (2026-11-19)

### Fix

- **core,cpcrud,mcp,reports,specs**: adopt traceable OpenSpec schema, resolve Phase 1b audit findings, and achieve 100% spec coverage (#94)

### Added

- **openspec,tests**: Forked minimal `arodonata` OpenSpec schema (`openspec/schemas/arodonata/`) enforcing `REQ-<DOM>-<NNN>` and `SCN-<DOM>-<NNN>-<K>` scenario traceability across all 12 domain specifications (`132` requirements, `284` scenarios), registered `@pytest.mark.spec(...)` in `pyproject.toml`, added `scripts/check_spec_traceability.py` with `tests/unit/test_check_spec_traceability.py` and `.github/workflows/specs.yml`, and achieved 100% scenario test coverage (`0` untested baseline scenarios) via `tests/spec/`.
- **reports**: Added symmetric per-object `Field Diffs` Markdown column support alongside rule `Field Diffs` in `render_change_report()`.
- **docs**: Synchronized `docs/architecture/` documentation with `v2.6.5`, added `docs/examples/13-gateway-topology-matching.md`, and documented Check Point Management Web API quirks and workarounds in `docs/troubleshooting/checkpoint-api-quirks.md`.

### Fixed

- **security,sessions,telemetry**: Validated explicit `server_ip` via `resolve_target_ips()` and enforced resolved MDS rate-limit slots in `LoginCoordinator.logout_sid()` and cache-hit `get_readonly_session()` (`FC-01`), and added recursive `sanitize_mapping` / sequence / `bytes` redaction in `core/telemetry.py` (`span_attrs`, `_coerce_span_value`) so credentials and session tokens never leak into OpenTelemetry spans (`FC-02`).
- **client,mcp,search,cpcrud,topology,testing**: Determined ephemeral database cleanup on close from the actual SQLAlchemy engine URL in `ArodonataClient.close()` and `AMgmtClient.close()` (`FC-03`), auto-upgraded cold `list_domains(cache_mode="cache")` (`FC-04`), normalized mixed-case canonical `group_by` fields in `SearchService.query_objects()` (`FC-05`), diffed existing auto-named entities under `on_ip_conflict="create_new"` in `Planner` (`FC-06`), completed audit findings `FC-07`–`FC-12` (including synthetic `show-task` log status codes in `FileReplayApiMock`), and removed the dead `live_compat` configuration flag.

## v2.6.5 (2026-11-18)

### Feat

- **scripts,topology,testing**: add Check Point Script Repository service, route modes, and emulator (#92)
- **cpcrud,reports,config**: add incremental rule/URL diffs, naming profiles, and dry-run plan reports (#91)

### Added

- **config,cpcrud**: Extended `NamingPrefixes` (`src/arodonata/core/config.py`, re-exported in `arodonata.cpcrud.models`) with `range_separator`, `compress_range_same_subnet`, `group_suffix`, `app_site`, `app_site_wildcard_marker`, `format_group()`, and `format_app_site()`, and wired `ArodonataSettings.cpcrud_naming_prefixes` (`ARODONATA_CPCRUD_*` and fallback `CPCRUD_*` environment variables without implicit `.env` loading) as the default profile in `CPCRUDService` and `Planner`.
- **cpcrud**: Added `arodonata.cpcrud.expressions` (`parse_object_expression`, `parse_range_token`, `parse_app_site_expression`, `parse_service_expression`, `parse_group_expression`, `expand_group_expression`, `normalize_wildcard_domain`, `wildcard_domain_to_cp_regex_urls`) for pure shorthand parsing of hosts, CIDRs, compressed same-`/24` ranges, `.domain` DNS objects, `*domain`/`*.domain` Check Point regex `application-site` specs, services, and recursive nested inline groups.
- **cpcrud,testing**: Added `{"add": [...], "remove": [...]}` incremental patch support in `checkpoint_ops_schema.json`, `FieldChange` (`added_items`, `removed_items`), `differ.py` (`application-site.url-list` and Access/HTTPS/Threat/NAT rule cells `source`, `destination`, `service`, `protected-scope`, `site-category`, `install-on`), `Planner` (`depends_on` ordering, UID dereferencing in `_build_prior_rule_state`, case-folded non-regex `url-list` value reuse via `normalize_app_site_url_key`), `inverse.py` rule rename rollback, and `FileReplayApiMock` (`_emulator_crud.py`, `_emulator_changes.py`).
- **reports,client**: Added offline Dry-Run `ChangeReport` synthesis via `build_change_report_from_plan()` (`src/arodonata/reports/plan_report.py`, re-exported via `arodonata.reports`, `arodonata`, and `ArodonataClient.build_change_report_from_plan`) for pre-session HTML, Markdown, and JSON previews via `render_change_report()`.
- **scripts,client**: Added application-agnostic Check Point Script Repository support via `ScriptRepositoryService` (`src/arodonata/core/services/script_service.py`), models and normalized body helpers (`CpridScriptMode`, `RepositoryScript`, `RepositoryScriptStatus`, `EnsureRepositoryScriptResult`, `ScriptTargetExecutionResult`, `RepositoryScriptExecutionOutcome` in `arodonata.core.models.scripts`), typed SID-redacted exceptions and shared classifiers (`RepositoryScriptError`, `RepositoryScriptNotFoundError`, `RepositoryScriptPermissionError`, `is_script_permission_error`, `is_unsupported_script_command_error` in `arodonata.core.errors`), and `@traced` `ArodonataClient` methods (`get_repository_script`, `list_repository_scripts`, `check_repository_script`, `ensure_repository_script`, `delete_repository_script`, `run_repository_script`) with `"repository-script"`, `"api-key"`, `"md-permissions-profile"`, and `"domain-permissions-profile"` excluded from `SessionOverlay` (`NON_OVERLAY_MUTATION_TARGETS`).
- **config,topology,testing**: Added `ArodonataSettings.cprid_script_mode` (`"inline" | "repository" | "auto"`, default `"inline"`, env `ARODONATA_CPRID_SCRIPT_MODE`) and `cprid_repository_script_name` (`ARODONATA_CPRID_REPOSITORY_SCRIPT_NAME`, default `"arodonata-collect-routes-v1"`), canonical parameterized bash route-collection script (`build_route_collection_repository_script()`, `format_route_collection_repository_args()`), single-flight `AutoScriptModeResolver` `"auto"` probing without semaphore starvation, `check_route_collection_script()` / `ensure_route_collection_script()` helpers, fail-closed `GatewayRouteCollectionStatus.error_code` reporting, stateful per-domain `repository-script` CRUD and permission emulation in `FileReplayApiMock`, and gated live lifecycle integration test `tests/integration/b3/test_repository_scripts_live.py`.

### Fixed

- **cpcrud**: Enforced fail-closed `Outcome.ERROR` / `DiffSafetyError` invariants preventing unsafe `"Any"` widening (blocking removals that empty rule cells or `application-site.url-list` without `application-signature`, requiring explicit `"Any"` removal when narrowing `"Any"` cells while stripping `"Any"` from Check Point wire `remove`, blocking incremental `{"add": ["Any"]}`, rejecting `set`/`update` targeting missing entities, rejecting unmatched rules carrying `{add, remove}` cell deltas under any verb, and preserving `rule_number` positional renames under `strict_name`).
- **context,scripts**: Consolidated `SYSTEM_DOMAIN_KEY`, `normalize_domain_key()`, and shared `open_api_write_session()` in `arodonata.core.context` so `ScriptRepositoryService`, `DomainService`, `LoginCoordinator`, and `ArodonataClient.write_session()` share identical `"System Data"` scoping without cross-domain `WriteSession` bleed on `domain=None`, and restored lenient UTF-8 / control-character Base64 task decoding (`decode_base64_task_message`).

## v2.6.4 (2026-11-16)

### Feat

- **testing**: expand replay dataset v1.2.0 with heterogeneous domain gateways (#88)
- **testing,cpcrud**: add replay policy verification, inline layers, and staged session discard (#87)

### Added

- **testing**: Upgraded `dataset_generator.py` and `tests/fixtures/enterprise_raw_dataset/` to `DATASET_VERSION = "1.2.0"` (`341` total domain assets, `315` policy-enforcing gateways, `325` CLI routing targets), adding `+7` standalone `simple-gateway` appliances, `+7` `CpmiGatewayCluster` HA clusters (`14` cluster members), `+4` `CpmiVsxNetobj` VSX chassis hosts, and `+25` local and cross-domain `CpmiVsNetobj` Virtual Systems with unique per-domain gateway/interface IPs and Virtual System internal `/24` subnets and complete `CpmiVsxSlotObj` / `CpmiVsSlotObj` coverage across all VSX chassis hosts so every user MDSM domain (`Branch`, `Regional`, `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`, `DC_Pod`, `DB_Seg`, `Partner_DMZ`) exercises heterogeneous appliance, cluster, Virtual System, and cross-domain VSX topologies.
- **testing**: Extended `FileReplayApiMock` (`_emulator_crud.py`, `_emulator_models.py`, `replay_mock.py`) with `verify-policy` and `install-policy` task simulation, `access-layer` / inline-layer CRUD (`add-access-layer`, `set-access-layer`, `delete-access-layer`, `show-access-layer`), and `show-https-rulebase` / `show-threat-rulebase` (`https-rule`, `threat-rule`) CRUD and `where-used` resolution (#87).

### Fixed

- **cpcrud,client**: Propagated `ArodonataClient.logout_sid()` notifications through `CPCRUDService.notify_sid_logged_out()` and `Executor.notify_sid_logged_out()` so `StagedSessionInfo.clear_sid()` clears logged-out SIDs while preserving session provenance for external `publish` or `discard` adoption (#87).

## v2.6.3 (2026-11-14)

### Feat

- **testing,cpcrud**: add stateful Check Point replay emulator and MDSM session lifecycle (#85)

### Added

- **testing**: Extended `FileReplayApiMock` and `CheckPointReplayHttpServer` (`src/arodonata/testing/_emulator_models.py`, `_emulator_crud.py`, `_emulator_changes.py`, `replay_mock.py`, `mock_server.py`) into a stateful Check Point Management and MDSM replay emulator supporting per-`sid` staging overlays, read-your-own-writes isolation, read-only session enforcement, cross-session object locking (`generic_err_object_locked`), `set-session`, `take-over-session`, `switch-session`, `publish`, `discard`, `logout`, and structured `show-changes` deltas.
- **testing**: Implemented stateful CRUD, bidirectional group membership maintenance, Check Point uniqueness checks, and referential integrity validation (`generic_err_object_cannot_be_deleted`) across hosts, networks, address ranges, DNS domains, application sites, groups, TCP/UDP/ICMP/ICMPv6/other services, service groups, `show-unused-objects` / `delete-unused-objects`, and Access/NAT rules and sections with automatic `rule-number`, section bounds, `objects-dictionary`, and `where-used` recomputation.
- **testing**: Added MDSM `Global` domain visibility for local reads, local write protection (`generic_err_object_read_only`), and `assign-global-assignment` / `assign-global-policy` task emulation, and upgraded `dataset_generator.py` to `DATASET_VERSION = "1.1.0"` with `mds/show-global-assignments.json` and deterministic `Global` references in Access rule `#104`.
- **testing**: Added fast in-memory state management (`ReplayStateSnapshot`, `snapshot_state()`, `restore_state()`, `reset()`), SID-redacted `call_log` records, and test assertion helpers (`get_calls()`, `assert_no_global_mutations()`, `assert_no_full_object_scans()`, `assert_command_called()`, `assert_command_not_called()`), plus comprehensive E2E test suites and updated documentation in `docs/guides/enterprise-replay-mock-server.md`.

### Fixed

- **cpcrud**: Updated `Executor._extract_published_session_uid()` and shared `_resolve_session_uid()` in `src/arodonata/cpcrud/executor.py` to extract published session UIDs from `show-task` `task-details[].revision` and `publishResponse` payloads without redundant pre-publish `show-session` round-trips.

### Security

- **testing**: Gated `CheckPointReplayHttpServer` `/__testing__/*` control endpoints behind opt-in `enable_test_control=False` (`--enable-test-control`) and `X-Arodonata-Test-Token` / active `X-chkp-sid` authentication, enforced domain session pinning on `FileReplayApiMock`, and verified zero raw SID or credential leakage across `call_log` entries and OpenTelemetry spans.

## v2.6.2 (2026-11-14)

### Fix

- **search,mcp,testing**: normalize Cpmi asset aliases, group_by aliases, and replay where-used (#83)

### Added

- **models,testing**: Added `ASSET_TYPE_EQUIVALENTS`, `QUERY_GROUP_BY_ALIASES`, `expand_asset_type()`, and `expand_asset_types()` in `arodonata.core.models`, and implemented `where-used` (direct and indirect groups, access control rules, NAT rules via `show-packages`, and `System Data` package metadata) plus `use-object-dictionary=False` inline object dictionary expansion and layer/package UID lookup in `arodonata.testing.replay_mock.FileReplayApiMock`.

### Fixed

- **search,assets,mcp**: Expanded `Cpmi*` internal Check Point asset type aliases (`CpmiGatewayPlain` <-> `simple-gateway`, `CpmiGatewayCluster` <-> `simple-cluster`, `CpmiClusterMember` / `CpmiVsxClusterMember` <-> `cluster-member` / `vsx-cluster-member`, `CpmiVsxNetobj` / `CpmiVsxClusterNetobj` <-> `vsx-gateway` / `vsx-cluster`, `CpmiVsNetobj` / `CpmiVsClusterNetobj` <-> `virtual-system` / `vs-netobj`, `CpmiHostCkp` <-> `checkpoint-host`) across `SqlCacheAdapter.get_assets()`, `AssetRefreshService.get_assets()`, `SearchService.search_objects()`, `SearchService.query_objects()`, and MCP `list_assets`, and mapped `query_objects` `group_by` aliases (`domain` -> `domain_name`, `mgmt` / `server` / `management` -> `mgmt_name`, `object_type` / `asset_type` / `service_type` -> `type`, `orig_domain` -> `original_domain`) so grouped results preserve domain/server metadata and emit both requested alias keys and canonical column keys.

## v2.6.1 (2026-11-13)

### Fix

- **transport,sessions**: pool dedicated-session keep-alive sockets and harden lifecycle (#81)

### Changed

- **transport,sessions**: Reuse fingerprint-verified keep-alive HTTPS connections across sequential non-boundary commands within dedicated sessions (`WriteSession` / explicit `sid`) via non-reversible SHA-256 `session_scope`, while isolating shared read-only `show-*` pooling and enforcing `Connection: close` on session-boundary and un-scoped mutating commands.
- **transport**: Use a pre-built lightweight TLS 1.2+ `SSLContext` without disk CA bundle loads for fingerprint-verified Check Point connections.

### Fixed

- **transport**: Prevent `aiohttp.ServerDisconnectedError` (`0`-byte EOF) caused by stale idle pooled sockets and Check Point `httpd2` `MaxKeepAliveRequests` (`100`) exhaustion by evicting matching idle sockets before non-pooled or fresh session handshakes, rotating pooled sockets at `95` requests in `FingerprintTCPConnector`, and closing session-scoped sockets on `logout_sid`.

## v2.6.0 (2026-11-13)

### Feat

- **sync,rulebase,topology,cpcrud**: add lightweight package catalog, targeted lookups, and unreachable server resilience (#79)

### Added

- Lightweight Policy Package Catalog & Targeted Single-Package Rulebase Synchronization (`RulebaseRefreshService`, `CachedRulebaseSource`, `CachePort`, `SqlCacheAdapter`, `ArodonataClient`):
  - Added `RulebaseRefreshService.refresh_policy_packages()` and `ArodonataClient.refresh_policy_packages()` (`scope="rulebase"`, `item_type="packages"`), synchronizing `PolicyPackageInfo` metadata via `show-packages` and `CachePort.replace_domain_rulebase_packages()` without downloading NAT, HTTPS, threat-prevention, or access rulebases when `get_policy_packages(..., cache_mode="smart")` runs on a cold domain.
  - Added `RulebaseRefreshService.refresh_package_rulebase()` and `ArodonataClient.refresh_package_rulebase()` (`scope="rulebase"`, `item_type="package:<rulebase_type>:<package_uid>"`), synchronizing only the target package's catalog metadata, ordered layers for the requested `rulebase_type`, Global placeholder expansions, and referenced inline sub-layers via `CachePort.upsert_domain_rulebase_layers()` without stamping `item_type="*"` or fetching sibling packages, while keeping `locate_rules()` gated on a full `item_type="*"` domain snapshot.
- Single-Flight Background Cache Warm-Up Status & Static Topology Candidate Filtering (`ArodonataClient`, `WarmupStatusEntry`, `TopologyService`, `STATIC_TOPOLOGY_SOURCES`):
  - Coalesced concurrent `ArodonataClient.start_object_cache_warmup()` calls by `(mgmt_name, domains, types, include_global, include_services, force)`, suppressed unretrieved `asyncio.Task` exception warnings for fire-and-forget callers with SID-redacted structured warning logs, and added `ArodonataClient.get_warmup_status()` returning `WarmupStatusEntry` (`running`, `completed`, `failed`, `cancelled`).
  - Added `STATIC_TOPOLOGY_SOURCES`, `source_types: Sequence[TopologySourceType] | None = None`, and `include_annotations: bool = True` parameters to `TopologyService.find_affected_gateways()` and `ArodonataClient.find_affected_gateways()` so callers can restrict candidate matching to static SmartConsole topology intervals without mutating cached route or annotation rows.
- Check Point `show-objects` Replay Support (`FileReplayApiMock`): Implemented `show-objects` (`type`, `filter`, `ip-only`, `details-level`, `limit`, `offset`) across `objects_raw.json`, `services_raw.json`, and `gateways_and_servers.json` in `arodonata.testing.replay_mock.FileReplayApiMock`.

### Changed

- Replaced full-domain `DEFAULT_OBJECT_TYPES` (`show-hosts`, `show-dns-domains`) refreshes during cold `TopologyService.refresh_topology()` and `stream_refresh_topology()` with targeted on-demand `show-objects` / `show-group` / `show-object` resolution across the target domain and `"Global"` persisted via `CachePort.upsert_objects()` without stamping whole-domain `"objects"` sync slices, while re-validating cached groups/objects whenever `"objects"` sync states lag behind a newer domain `publish` (`src/arodonata/core/services/topology_service.py`).
- Switched cold-cache CPCRUD value-conflict lookups (`find_host_by_ip`, `find_network_by_subnet`, `find_range_by_bounds`, `find_tcp_udp_service` in `HybridStateReader`) to targeted `show-objects` queries with exact attribute verification, intra-plan virtual overlays, and `generic_err_command_not_recognized` fallback instead of paginating full-domain `show-hosts`, `show-networks`, or `show-services-tcp` / `show-services-udp`, while retaining single-page `show-services-icmp` / `show-services-icmp6` listing for `find_icmp_service` (`src/arodonata/cpcrud/state_reader.py`).

### Fixed

- Hardened multi-server (`mgmt_name=None`) domain discovery and scoped synchronization against unreachable management servers (`DomainService.get_domains()`, `DomainSyncCoordinator`, `LoginCoordinator`): caught transport/authentication errors during `show-domains` discovery and pagination without redundant RBAC `details-level="standard"` retries on transport failure or pointless MDS self-failover, continued syncing reachable management servers while recording unreachable servers in `RefreshOutcome.failed_domains`, and suppressed unrelated server failures when all explicit `domains` resolved on reachable servers.
- Refined `SearchService.search_objects()` and `ObjectService` so `exact_match=True` excludes wider containing supernets on IPv4/CIDR queries, mixed `types=["host", "network", "gateway"]` filters strip non-object types before `ObjectService` API calls while refreshing and matching gateway/VSX assets from `arodonata_assets`, and asset-only `search_objects(..., max_depth > 0)` still loads group hierarchy nodes (`src/arodonata/core/services/search_service.py`, `src/arodonata/core/services/object_service.py`).
- Updated MCP listing/search and `query_objects(..., aggregate="describe")` cold-cache handling (`src/arodonata/mcp/tools.py`) to report `cache_age_seconds: null` when no `synced_at` timestamp exists, search across all configured `mgmt_names` when `mgmt_name` is omitted, and auto-upgrade `cache_mode="cache"` to `"smart"` whenever a scope has `0` sync state stamps (including when `arodonata_objects` holds only partial topology-hydrated rows).

## v2.5.0 (2026-11-11)

### Feat

- **testing,topology**: add enterprise raw-replay scale suite and HTTPS mock server (#76)
- **topology**: add policy/NAT topology inference, VPN domain extraction, and policy reconciliation (#75)
- **topology**: add route collection, reconciliation, annotations, and confidence scoring (#73)

### Fix

- **sync,topology**: batch Core cache writes, serialize VSX route CLI, and harden single-flight locks (#77)
- **sessions**: fail fast on unreachable login transport and suppress startup cleanup tracebacks (#74)

### Added

- Gateway Topology Diagnostics, Live Route Collection via SSH Dependency Injection & `cprid` Fallback, Static-vs-Route Reconciliation, Persistent Administrator Annotations, IPAM Prefix Export, and Evidence Delta Confidence Scoring (`arodonata.core.models.topology`, `arodonata.core.services.route_collector`, `arodonata.core.services.topology_service`, `arodonata.adapters.storage`, `ArodonataClient`, `arodonata.mcp.tools`):
  - **Static Topology Health Diagnostics (`get_topology_diagnostics()`)**: Detects incomplete or untrustworthy SmartConsole interface topology settings (`not_defined`, `routing_defined_without_routes`, `anti_spoofing_detect_or_off`, `unresolved_specific`, `empty_specific`, `missing_ip_mask`, `no_interfaces`) while treating internal-only segmentation gateways as valid (zero warnings) and classifying single-interface or external-only service-graph gateways (e.g., Cisco ACI) as `one_arm_topology` (`severity="info"`).
  - **Live OS/Clish Route Collection (`collect_gateway_routes()`, `GatewayCliPort`, `GatewayCliCallable`)**: Collects live IPv4 routing tables (`connected_route`, `gaia_static_route`, `clish_route`, `bgp_route`, `ospf_route`, and `0.0.0.0/0` default routes) across simple gateways, cluster members (detecting cross-member route drift), and VSX Virtual Systems (via `vsenv` context switching on the physical VSX parent, `$FWDIR` `CTX%05d` verification, and dynamic `vsx stat -l` VSID lookup), invoking an injected SSH bash callback first and falling back to Check Point Management API `run-script` (`cprid` via `TaskWaiter`).
  - **Targeted Per-Gateway Refresh**: `refresh_topology(..., gateways=..., collect_routes=...)`, `stream_refresh_topology(..., gateways=..., collect_routes=...)`, and `CachePort.replace_domain_topology(..., gateway_uids=..., source_types=..., active_gateway_uids=...)` refresh and replace cached topology/route rows for specific gateways without re-downloading or deleting other gateways in the domain while pruning orphaned live routes on full domain refresh.
  - **Static vs. Live Route Reconciliation (`reconcile_gateway_topology()`)**: Compares SmartConsole static topology intervals against live CLI-collected routing intervals and across cluster members to report `TopologyReconciliationReport` discrepancies (`stale_in_topology`, `missing_in_topology`, `interface_mismatch`, `default_route_mismatch`, `cluster_member_drift`, `resolved_by_routing`).
  - **Persistent Administrator Annotations & IPAM Export (`arodonata_topology_annotations`, `upsert_topology_annotations()`, `get_topology_annotations()`, `delete_topology_annotations()`, `export_topology_prefixes()`)**: Persists administrator dispositions (`confirmed`, `standby_dynamic`, `ignore`, `manual`), `trust_static_topology` overrides, and IPAM metadata (`zone`, `site`, `comment`, `custom_metadata`) across topology resyncs and exports consolidated prefix inventories.
  - **Evidence Delta Confidence Scoring (`TopologyConfidenceWeights`, `ConfidenceDelta`)**: Computes endpoint and flow `confidence` (`0.0..1.0`), `is_standby_path`, and `confidence_factors` on `TrafficFlowMatch` and `AffectedGatewayCandidate` (with `min_confidence` and `include_standby` filters on `find_affected_gateways()` and MCP `locate_gateways`).
  - **Stage 2 Policy & NAT Topology Inference, VPN Encryption Domain Extraction, and Policy-vs-Topology Reconciliation**:
    - Extracts gateway and cluster `vpn-domain` (`encryption-domain`) references (honoring `vpn-domain-type`), recursively expands referenced network/group objects into `arodonata_gateway_topology` (`source_type="vpn_domain"`), and applies `vpn_encryption_domain` (`+0.45`) in confidence scoring.
    - Evaluates cached installed Access Control (`arodonata_rulebase_access_rule`) and NAT (`arodonata_rulebase_nat_rule` `original` and `translated`) rules in `find_affected_gateways(..., include_policy_inferred: bool = True)` and MCP `locate_gateways(..., include_policy_inferred: bool = True)`, awarding `+policy_rule_evidence` (`+0.25`) to cross-interface L3 candidates and discovering one-arm (e.g., Cisco ACI service-graph) and incomplete-topology gateways with `match_type="policy_inferred"`.
    - Adds `check_policy: bool = False` to `reconcile_gateway_topology()` (`TopologyService` and `ArodonataClient`) to detect `policy_topology_mismatch` discrepancies when enabled Access or NAT rules explicitly targeting a gateway via `install_on` have no explicit source or destination intervals overlapping that gateway's internal topology or routes.
- Enterprise Raw-Replay Topology Scale Suite, File-Backed Check Point API/CLI Replay Doubles, and Standalone HTTPS Mock Server for Downstream Applications (`arodonata.testing`, `tests/fixtures/enterprise_raw_dataset/`, `tests/unit/test_topology_raw_replay_scale.py`, `docs/guides/enterprise-replay-mock-server.md`):
  - **Deterministic Enterprise Raw Dataset & Generator (`ensure_enterprise_raw_dataset()`, `generate_enterprise_raw_dataset()`)**: Fixed-seed (`20261108`) generator producing raw Check Point Management API JSON files and gateway CLI routing outputs across 9 MDSM user domains (`Branch`, `Regional`, `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`, `DC_Pod`, `DB_Seg`, `Partner_DMZ`) plus `Global` (284 total assets / 276 policy-enforcing gateways, 2,951 network objects with 7-level nested groups, 210 services, 1,050 access rules, 120 NAT rules, and 279 CLI routing targets).
  - **File-Backed Replay Adapters (`FileReplayApiMock`, `FileReplayCliMock`)**: Full `ApiPort` and `GatewayCliPort` implementations reading raw fixtures from disk with pagination (`limit`, `offset`, `from`, `to`, `total`), `details-level` (`uid`, `standard`, `full`), `uid`/`name` and `class-name` filtering, `run-script` + `show-task` Base64 task execution, VSX `vsenv` / `vsx stat -l` / `CTX%05d` bash validation, per-domain/per-command/per-node call counters, and in-memory mutation helpers for targeted refresh testing.
  - **Standalone & Embeddable Check Point HTTPS Mock Server (`CheckPointReplayHttpServer`, `python -m arodonata.testing.mock_server`)**: `aiohttp.web` HTTPS server serving `POST /web_api/{command}` with auto-generated self-signed TLS certificates, `/web_api/login` credential validation, domain-bound `X-chkp-sid` session tracking, and dynamic CMA/MDS `ipv4-address` host rewriting in `/web_api/show-domains` so external applications (MMP, FPCR) can point `ArodonataClient` at `localhost:<port>` (`8443` or `443`) without hardware appliances or artificial rate limits.
  - **Smart Route Collection Caching & Per-Domain `cprid` Session Reuse (`TopologyService`, `execute_gateway_cli`)**: `refresh_topology(..., collect_routes=True, mode="smart")` now skips redundant SSH/`cprid` route collection for unchanged domains whose `DomainSyncState(scope="topology", item_type="routes", status="ok")` is within `cache_ttl` (while retrying domains with partial gateway failures), and `collect_gateway_routes()` reuses at most one dedicated `run-script` session per `(mgmt_name, domain_name)`.
- Configurable Domain Sync & Route Collection Concurrency Knobs and Lightweight Rulebase Package Queries (`ArodonataSettings`, `CachePort.get_domain_rulebase_packages`, `SqlCacheAdapter`, `CachedRulebaseSource`):
  - Added `domain_sync_concurrency` (`ARODONATA_DOMAIN_SYNC_CONCURRENCY`, auto-default `min(2, max(1, concurrent_limit - 1))`), `route_collect_concurrency` (`ARODONATA_ROUTE_COLLECT_CONCURRENCY`, auto-default `min(4, max(1, concurrent_limit // 2))`), and `max_routes_per_gateway` (`ARODONATA_MAX_ROUTES_PER_GATEWAY`, default `50000`) on `ArodonataSettings`.
  - Added `CachePort.get_domain_rulebase_packages()` (`SqlCacheAdapter.get_domain_rulebase_packages`) to load `package_layers` and distinct NAT package metadata without reading full rule tables during topology extraction, route collection, and `CachedRulebaseSource.get_policy_packages()`.

### Changed

- Replaced per-row SQLModel ORM `session.add()` writes across `SqlCacheAdapter.replace_domain_objects()`, `replace_domain_services()`, `replace_domain_assets()`, `replace_domain_topology()`, and all seven `replace_domain_rulebase()` tables with chunked SQLAlchemy Core multi-row `INSERT` batches (`_insert_rows_batched`, `_BATCH_ROWS = 500`) and direct `_*_to_row` dictionary builders to eliminate ORM identity-map memory spikes on large Check Point domains (`src/arodonata/adapters/storage/cache_adapter.py`).
- Moved cross-domain VSX parent/child reconciliation (`AssetRefreshService._reconcile_cross_domain_vsx`) from per-domain sync handlers to once per refresh run with a `finally:` fallback so early `stream_refresh_assets()` disconnects or mid-run exceptions still reconcile committed domains (`src/arodonata/core/services/asset_service.py`).

### Fixed

- Shared per-MDS domain sync semaphores and `(mgmt_name, domain_name, scope)` single-flight coalescing process-wide across coordinators attached to the same database engine (weakly keyed per `AbstractEventLoop`), while reusing the caller's active MDS permit via `ContextVar` on nested re-entrant `DomainSyncCoordinator.ensure()` calls so empty-cache asset lookups inside `TopologyService._sync_domain_topology()` cannot deadlock (`src/arodonata/core/services/sync_coordinator.py`).
- Serialized gateway CLI/`cprid` route collection per physical `node_uid` before acquiring the per-management concurrency slot so multiple VSX Virtual Systems sharing one `VS0` chassis execute sequentially without starving independent gateways, coalesced identical concurrent `refresh_topology()` and `collect_gateway_routes()` calls while preserving waiter `CancelledError` (`asyncio.timeout`), capped collected routes in a single `ip -4 route show` `awk` pass (skipping `clish -c "show route"` above `10,000` kernel routes), and emitted truncation warnings strictly when routes are dropped beyond `max_routes_per_gateway` (`src/arodonata/core/services/topology_service.py`, `src/arodonata/core/services/route_collector.py`).
- Failed fast on unreachable management login transport errors without redundant retries and suppressed noisy startup session-cleanup tracebacks (`src/arodonata/adapters/checkpoint/sessions.py`).

## v2.4.1 (2026-11-05)

### Added

- Streaming gateway topology refresh progress (`TopologyService.stream_refresh_topology()` and `ArodonataClient.stream_refresh_topology()`), yielding `DomainSyncProgressEvent` items across `"assets"`, `"objects"`, and `"topology"` phases along with per-gateway `gateway-topology` progress events carrying `gateway_uid`, `gateway_name`, `gateway_type`, `installed_access_policy`, and `interval_count` (`src/arodonata/core/services/topology_service.py`, `src/arodonata/client.py`).

### Fixed

- Resolved each gateway's single active policy package (`installed_access_policy` and single-element `policy_packages`) in `TopologyService._resolve_gateway_installed_policy()` by explicit `policy.access-policy-name` (when `access-policy-installed` is truthy), latest installation timestamp across `installation-targets-revision` / `access-policy-installation-date`, single-package `installation-targets` membership, or single-package domain fallback rather than assigning all domain packages to every gateway in multi-package domains (`src/arodonata/core/services/topology_service.py`, `src/arodonata/core/models/topology.py`).
- Parsed Check Point `"leads-to-specific-network"` interface topology dictionaries (with inline `subnet4`/`mask-length4` fallback) in `_normalize_interface()` and CPMI `destination`/`nextHop`/`interfaceName` static route objects in `_parse_route_destination()` / `_parse_route_nexthop_and_interface()` (`src/arodonata/core/services/topology_service.py`).
- Evicted cached read-only session SIDs (`arodonata_sid_cache`) immediately upon `ApiTimeoutError` or `TransportError` in `AMgmtClient.api_call()`, and allowed `DomainSyncCoordinator.probe_domain_staleness()` to recover transiently failed sync state rows (`status="failed"` with matching `last_published_at` / `last_session_uid` and `object_count > 0`) back to `status="ok"` without forcing a full domain re-download (`src/arodonata/adapters/checkpoint/client.py`, `src/arodonata/core/services/sync_coordinator.py`).

### Fix

- **topology**: resolve single installed gateway policy, stream refresh progress, and parse leads-to-specific-network (#71)
- **sync,sessions**: evict cached SID on transport/read timeout and recover transient failed sync states (#70)

## v2.4.0 (2026-11-04)

### Feat

- **topology,sync**: add matched endpoints on gateway candidates and structured sync/session logging (#68)

### Added

- Per-gateway filtered `matched_sources` and `matched_destinations` on `AffectedGatewayCandidate` (`arodonata.core.models.topology`, `arodonata.core.services.topology_service`, `ArodonataClient.find_affected_gateways`, and MCP `locate_gateways`): `TopologyService.find_affected_gateways()` now populates `matched_sources: list[str]` and `matched_destinations: list[str]` on each returned `AffectedGatewayCandidate` with the deduplicated caller query strings from that gateway's cross-interface `matched_flows` (`src_interface != dst_interface` and not `external == external`), strictly preserving the caller's input order from `sources` and `destinations`.
- Structured `arlogi` operational logging and RBAC `show-domains` fallback (`arodonata.core.services.sync_coordinator`, `arodonata.core.services.domain_service`, `arodonata.adapters.checkpoint.rate_limiter`, `arodonata.adapters.checkpoint.sessions`): `DomainSyncCoordinator` emits structured `DEBUG` logs on sync start, per-domain progress, and completion and `WARNING` logs on domain sync failure; `DomainService` emits structured `DEBUG`/`WARNING` logs during domain discovery and retries `show-domains` with `details-level="standard"` when `details-level="full"` is rejected by Check Point RBAC while preserving previously cached CMA `active_ip`, `active_mds_ip`, `standby_ips`, and `servers`; and `LoginGate`, `LoginCoordinator`, and `SessionCleaner` emit structured `WARNING` logs on login throttle/read-timeout cooldowns and `DEBUG` logs on active CMA IP failover resolution, max-sessions cleanup triggers, and stale session discards.

## v2.3.0 (2026-11-03)

### Feat

- **topology**: add gateway interface topology cache and candidate matching (#65)
- **cpcrud,cache**: support Check Point application-site objects and access-rule negate flags (#62)
- **api-reference,mcp**: bundle multi-version API schema index and unified api_reference tool (#61)

### Fix

- **audit**: remediate findings R1-R10 from audit 2611022007 (#64)
- **cpcrud**: allow same-creator WEB_API staged session adoption and discard adopt helper session (#63)
- **reports**: log system_objects_filtered at DEBUG instead of emitting ReportWarning (#60)

### Added

- Gateway Interface Topology Cache & Candidate Policy-Enforcing Gateway Matching (`arodonata.core.models.topology`, `arodonata.core.services.topology_service`, `arodonata.core.services.asset_service`, `arodonata.adapters.storage`, `ArodonataClient`, `arodonata.mcp.tools`, `examples/13_gateway_topology_matching.py`): SQL-backed `arodonata_gateway_topology` table (`GatewayTopologyRecord` / `GatewayTopologyEntry` with 64-bit integer IPv4 bounds `ip_first_int` / `ip_last_int`), cross-domain VSX slot reconciliation (`CpmiVsxSlotObj` and `CpmiVsSlotObj` linking tenant `CpmiVsNetobj` Virtual Systems via `targetCustomer` to their physical VSX parent gateway/cluster and merging `interfaces_installed` and `routes_installed`), `TopologyService` (`refresh_topology()`, `stream_refresh_topology()`, `get_gateway_topology()`, `summarize_gateway_interfaces()`, and `find_affected_gateways()`), `ArodonataClient` facade methods, and MCP `locate_gateways` tool and `cache_control(scope="topology")` support — resolving IPv4 addresses, CIDRs, ranges, and domain-scoped Check Point object/group names across connected subnets, recursive `specific-network` groups, VS static routes, and external interfaces while excluding physical cluster members, VS0 chassis, non-firewall hosts, `external_to_external` transits, and same-interface (`src_interface == dst_interface`) flows.
- Check Point `application-site` (`application-site`, `application-site-category`, `application-site-group`) support across `ServiceCacheService`, `HybridStateReader`, `SearchService`, `CachedRulebaseSource`, `CPCRUD`, and MCP tools (`arodonata.core.services.service_cache_service`, `arodonata.cpcrud`, `arodonata.rulebase`, `arodonata.mcp.tools`), plus `source-negate`, `destination-negate`, and `service-negate` boolean flags on CPCRUD `access-rule` operations (`checkpoint_ops_schema.json`, `Planner`, `Differ`, `Executor`, `inverse()`).
- Bundled multi-version Check Point API Reference & Offline Payload Validation Engine (`arodonata.api_reference`, `ArodonataClient`, `arodonata.mcp.tools`): packaged `cp_api_index.json.gz` (~395 KB compressed, covering 1,161 Management `v1.9`..`v2.2` and Gaia `v2.0.1` commands, 724 shared nested objects, and 430 enums) with lazy in-memory `ApiReferenceEngine` (`get_api_reference()`, `search_api_commands()`, `describe_api_command()` for single or batch command names with dynamic version filtering, and `validate_api_payload()` checking unknown/version-unsupported commands and fields, required parameters, mutually exclusive `field_alternatives`, types, and enum `valid_values`), `ArodonataClient` facade helpers with automatic `api_version` inference per `mgmt_name`, and the unified MCP `api_reference(action="search" | "describe" | "validate")` tool and `lookup_api_command` prompt.

### Changed

- Replaced the user-facing `system_objects_filtered` `ReportWarning` in `collect_change_report()` with a structured `DEBUG`-level log entry via `arlogi` (`src/arodonata/reports/collector.py`, `openspec/specs/change-reports/spec.md`) so routine filtering of background Check Point `"System"` maintenance objects does not clutter rendered HTML/Markdown evidence reports.

### Fixed

- CPCRUD staged-session cross-process adoption provenance and detached `arodonata-cpcrud-adopt` helper session cleanup (`arodonata.cpcrud.executor`, `arodonata.cpcrud.service`, `arodonata.client`): `Executor._adopt_staged_session()` now inspects `show-session {}` on the fresh helper session before takeover to obtain both `initial_uid` and the authenticated administrator's `user-name`, permits adopting custom-named `WEB_API` staged sessions (such as MMP `[ant]-MMP_Rules-...`) owned by the same administrator after a process restart or across workers/CLI while still refusing human `SmartConsole` GUI sessions and other administrators' sessions by default, accepts optional `expected_session_name: str | None = None` (`403 session_name_mismatch` on mismatch) and `allow_foreign: bool = False` across `publish_staged_session()`, `stream_publish_staged_session()`, and `discard_staged_session()`, and immediately calls `discard {"uid": initial_uid}` after `take-over-session` / `switch-session` so no empty `arodonata-cpcrud-adopt` helper session remains open on Check Point.

## v2.2.0 (2026-10-31)

### Feat

- **reports**: synthesize snapshot field diffs and style HTML evidence like SmartConsole (#58)

### Added

- Snapshot-based `FieldDiff` synthesis, pre-change bare-UID resolution, `"System"` maintenance noise filtering, and SmartConsole-styled inline diff rendering (`arodonata.reports`, `arodonata.mcp.tools`): `collect_change_report()` now synthesizes `FieldDiff` entries (`old_value`, `new_value`, `added_items`, `removed_items`) directly from `old-object` and `new-object` snapshots whenever explicit `field-changes` are absent or partial (avoiding false-positive rule diffs when an unchanged referenced group has internal member edits), recursively harvests `{uid, name}` dictionaries across `old-object` and `new-object` and resolves bare UUIDs appearing only in `old-object` or `track` (such as removed `group.members` or `track.type`) via `CachePort` and bounded `show-object` lookups, populates structured `ObjectChangeEntry.summary_fields` and enriched `ObjectChangeEntry.summary` (`ipv6-address`, `subnet4/mask-length4`, `subnet6/mask-length6`, `address-range` bounds, `members`, `comments`), and excludes non-deleted background Check Point `"System"` maintenance non-rule objects by default (`RenderOptions.include_system_objects: bool = False`, also exposed on the `change_report` MCP tool) while emitting a `system_objects_filtered` `ReportWarning` (`details={"filtered_count": ...}`) and preserving `ChangeReport.raw_responses`; `apply_session_rule_placement()` groups rules by `(package, rulebase_type, layer)` before sorting in ascending SmartConsole order; and `render_change_report()` renders SmartConsole-styled HTML tables (dark-blue `#253245` headers, full-width pale-yellow `#eee8aa` access section banner rows `▾ <section_name> (<section_range>)`, shaded `No.` column, `Track` column in both HTML and Markdown, and `Accept`/`Drop` action indicators) with inline cell-level removed/added/before-after diffs (including composite `subnet4=net/mask` and `range=first-last` diffs) in both HTML and Markdown.

## v2.1.1 (2026-10-30)

### Fix

- **reports**: support post-publish OwnedSession placement, cold-cache fallback, and cross-domain lookups (#56)

### Security

- Explicit `server_ip` trust validation and MCP staged-session boundary hardening (`arodonata.adapters.checkpoint.sessions`, `arodonata.cpcrud.executor`, `arodonata.mcp.tools`): `LoginCoordinator.resolve_target_ips()` and `LoginCoordinator.create_dedicated_session()` now verify that any caller-supplied `server_ip` belongs to the configured management host or cached `DomainInfo` IPs (`active_ip`, `active_mds_ip`, `standby_ips`, `servers`) before opening a socket, raising `ValidationError` on untrusted destinations; and MCP `cpcrud_staged_session` resolves target domain endpoints internally rather than accepting an unverified `server_ip` argument.

### Fixed

- Post-publish `OwnedSession` live rulebase numbering, object-only session placement short-circuit, cold-cache live published rulebase fallback, and bare `layer_uid` resolution (`arodonata.reports`): `apply_session_rule_placement()` now accepts a clean post-publish `OwnedSession` (`state == "published"` or `published_at is not None` with `changes == 0`, `locks == 0`, `number-of-published-changes == 0`, and matching domain) to read the published rulebase live via `sid` without emitting `owned_session_not_used` and best-effort warm `CachePort.replace_domain_rulebase()` alongside `arodonata_domain_sync_state` (`numbering_source = "live_published"`, `numbering_basis = "Numbering read live after publish at <time> UTC"` derived from `session_report.publish_time`, skipping cache overwrite if a concurrent refresh advanced `arodonata_domain_sync_state`); short-circuits immediately when `session_report.rule_changes` is empty (`numbering_source = "not_applicable"`, `numbering_basis = ""`) while omitting `.basis-banner` and `- **Numbering Basis**:` in HTML and Markdown renderers; falls back to a single-fetch read-only `collect_domain_rulebase_snapshot()` + cache warm when the local SQL rulebase cache is cold (`numbering_source = "live_published"`, `numbering_basis = "Numbering read live from published rulebase at <time> UTC"`); and resolves bare UUID `layer` references on rule changes via cache and bounded `show-object` lookups into top-level `RuleChangeEntry.layer_name`.
- Cross-domain cache-first `domain=None` lookups and ambiguity detection (`arodonata.core.errors`, `arodonata.client`, `arodonata.core.services.search_service`, `arodonata.mcp.tools`): `ArodonataClient.find_object()`, `SearchService.get_group_members()`, and MCP `show_object` / `get_group_members` now enforce `cache_mode="cache"` and `include_global=True` when `domain` is omitted (preventing multi-domain network refresh storms), reject blank/whitespace targets with `ValidationError`, raise `AmbiguousObjectError` in the Python SDK when multiple domains match, and return `match_type="ambiguous"` with candidate objects in MCP tools.
- `LoginGate` inter-login spacing without distributed lock starvation, post-revert read-only session recovery, and CPCRUD staged session takeover cleanup (`arodonata.adapters.checkpoint.rate_limiter`, `arodonata.adapters.checkpoint.sessions`, `arodonata.adapters.checkpoint.client`, `arodonata.cpcrud.executor`): `LoginGate.acquire()` now releases the cross-process `login_gate:{mds_ip}` distributed lock immediately after recording `mark_login_attempt` and sleeps `login_attempt_spacing` outside the distributed lock; `is_session_expired_result()` classifies `show-session` (without `uid`) returning `generic_err_object_not_found` after `revert-to-revision` as an expired session so `AMgmtClient.api_call()` automatically evicts the wiped SID and re-authenticates; and `Executor._adopt_staged_session()` passes `{"uid": session_uid, "disconnect-active-session": True}` to `take-over-session` with fallback to `switch-session` (`{"uid": session_uid}`) while logging out the initial dedicated session on exit.

## v2.1.0 (2026-10-26)

### Feat

- **cache,docs**: add human-readable composite IDs and v2 documentation (#53)

### Fix

- **docs**: fix pymdownx.snippets syntax across example pages (#54)

### Added

- Human-readable composite identifiers (`object_id`, `service_id`, `asset_id`) and dual UID/human-readable topology links (`arodonata.core.models`, `arodonata.adapters.storage`, `arodonata.core.services`, `arodonata.client`, `arodonata.mcp`): non-unique indexed `object_id = "{mgmt_name}:{domain_name}:{name}"` on `CPObject` / `CPObjectRecord` (`arodonata_objects`), `service_id = "{mgmt_name}:{domain_name}:{name}"` on `CPService` / `CPServiceRecord` (`arodonata_services`), and `asset_id = "{mgmt_name}:{domain_name}:{name}"` on `Asset` / `AssetRecord` (`arodonata_assets`) alongside UID primary keys `id = "{mgmt_name}:{domain_name}:{uid}"`; `id`, `object_id`, and `parent_object_ids` on `GroupMembershipNode` in `SearchResult.memberships`; `parent_id`, `parent_asset_id`, `member_asset_ids`, and `virtual_system_asset_ids` on `Asset` / `AssetRecord` with cross-domain VSX gateway/cluster to Virtual System reconciliation across domains on the same management server; and composite identifier support across `find_object()`, `get_group_members()`, `search_objects()`, `query_objects()`, and MCP tools (`show_object`, `list_assets`, `get_group_members`, `query_objects`).
- Complete MkDocs Material documentation site (`docs/`, `mkdocs.yml`, `.github/workflows/docs.yml`), portable standalone HTML guide (`docs/_html/arodonata-v2-docs.html`), and NotebookLM knowledge bundles (`docs-notebooklm/01..04.md`).

## v2.0.0 (2026-10-26)

### Feat

- **mcp**: consolidate MCP tool surface into cache-aligned catalog (#9)
- **sdk**: live integration tests (b1..b7), SDK examples (01..12), and host-app integration hardening (#8)
- **mcp**: implement Streamable-HTTP MCP server, CLI, security guards, and tool surface (Milestone 6) (#7)
- **cpcrud**: implement declarative Policy-as-Code CPCRUD engine (#6)
- **rulebase,reports**: implement rulebase introspection, numbering, and change reports (#5)
- **sync**: implement core sync/search services and ArodonataClient facade (#4)
- **checkpoint**: implement native aiohttp transport, TLS verification, and session lifecycle (#3)
- **core,storage**: implement milestone 1 core foundation and sql storage adapters (#2)

### Security

- Comprehensive security and specification conformance remediation (`audit-remediation-261025` across `arodonata.adapters`, `arodonata.core`, `arodonata.cpcrud`, `arodonata.rulebase`, and `arodonata.mcp`): strict Web API command-name validation (`^[a-z0-9]+(-[a-z0-9]+)*$`), disabled HTTP redirects (`allow_redirects=False`) and ambient proxies (`trust_env=False`), and phase-classified `TransportError` (`connect` vs `post-send`) preventing post-write request resends on failover; cross-process `fcntl.flock` locking, `0600` permission enforcement, and IPv6 `[host]:port` key normalization in `TrustStore`; full secret and `database_url` password masking across `ArodonataSettings`/`ArodonataMCPSettings` and recursive secret/SID redaction across nested collections and exception chains; `arodonata_` prefix on all 15 SQLModel tables with positive v1 column fingerprint checks (`mdm_dmn`, `mgmt_dmn_key`), cross-worker serialized migration locks (`pg_advisory_xact_lock` / `BEGIN IMMEDIATE`), atomic single-transaction cache + sync-state commits, dialect `ON CONFLICT` upserts, and owner-verified distributed lock renewal heartbeats; HMAC-SHA256 credential-bound `arodonata_sid_cache` keys, `LoginGate` self-deadlock elimination and inter-login spacing, Arodonata-only `SessionCleaner` filtering (`changes == 0` and `locks == 0`), and strict prohibition of mutating commands on the shared read-only `arodonata_sid_cache` session; CPCRUD `(object_type, operation)` command allowlisting, per-plan `HybridStateReader` isolation, pre-publish head drift re-verification, and report-verified `inverse()` generation; and MCP read-only command allowlisting, HMAC-SHA256 signed `cpcrud_plan` verification in `cpcrud_apply`/`cpcrud_inverse`, `cpcrud_staged_session` tool, base64-safe 32-char minimum static token parsing with SHA-256 `hmac.compare_digest`, and fail-closed `jwt` authentication.

### Added

- Consolidated cache-aligned MCP tool surface (`arodonata.mcp`, `arodonata.core.services`, `arodonata.client`): 13 base tools (`list_domains`, `list_objects`, `list_services`, `list_assets`, `show_object` with 3-tier exact/anchored-wildcard/substring matching across objects, services, assets, and rulebase layers, `search_objects`, `get_group_members` expanding network groups, service groups, and cluster/VSX child assets, `query_objects` with `aggregate="list" | "count" | "describe"`, `show_rulebase`, `locate_rules`, `change_report`, `cache_control`, and `api_call`) plus 5 opt-in CPCRUD tools (`cpcrud_validate`, `cpcrud_plan`, `cpcrud_apply`, `cpcrud_inverse`, `cpcrud_staged_session`) and multi-table `ArodonataClient.find_object`.
- Host application integration hardening (`arodonata.adapters.storage`, `arodonata.core.services`, `arodonata.cpcrud`, `arodonata.rulebase`): `to_naive_utc()` helper and uniform naive UTC timestamps (`DateTime(timezone=False)`, `tzinfo=None`) across all database tables, domain models, and Check Point timestamp parsers; `ARODONATA_TABLE_NAMES` namespace isolation and `arodonata_assets` table rename (preventing collision with host application `assets` tables and ignoring non-Arodonata tables in `SQLModel.metadata`); savepoint-wrapped (`begin_nested()`) multi-worker schema evolution with automatic `DROP` + `CREATE` recovery for incompatible legacy v1 cache tables (`domains`, `sid_cache`, `arodonata_schema_version`); `exact_match: bool = False` in `SearchService.search_objects()`, `ArodonataClient.search_objects()`, and MCP `search_objects`; staged session finalization (`publish_staged_session`, `stream_publish_staged_session`, `discard_staged_session`) on `CPCRUDService` and `ArodonataClient` via `take-over-session` (`uid=session_uid`); and `rule_to_cpcrud_operation()` with `output_format="cpcrud"` support in `filter_rulebase()` for exporting cached rules into schema-valid CPCRUD operations.
- Live Check Point MDSM/SMS integration test harness (`tests/integration/`, `openspec/specs/integration-testing-and-examples/spec.md`), `./pytest.sh` test runner (`unit`, `int-1`..`int-7`, `int-full` with `-v` enabled by default), and 12 progressive runnable SDK examples (`examples/01..12`, `examples/_session_guard.py`, `examples/crud_example.yaml`, `examples/README.md`, `examples/README_CRUD.md`): layered lab environment loader (`tests/integration/lab_env.py` supporting `ARODONATA_LAB=<profile>`), non-blocking process-wide `fcntl.flock` run lock (`tests/integration/run_lock.py`), live API readiness probe (`tests/integration/lab_ready.py`), crash-safe domain revision snapshot and `revert-to-revision` baseline recovery (`tests/integration/cp_revision.py` and `restore_baseline.py`), standalone diagnostic utilities (`probe_lab_domains.py`, `probe_login_throttle.py`, `lab_build.py`), 60 live integration tests across 7 buckets (`b1` auth/sessions/reads/search/rate-limiting, `b2` cache build & CPCRUD live operations, `b3` publish/revert & 70s login throttle recovery, `b4` cache mode matrix & multi-domain isolation, `b5` full rebuild/120-rule pagination/rulebase session refresh/publish matrix/change reports, `b6` bounded soak loop, `b7` MCP server & tools), top-level re-exports (`Asset`, `CPObject`, `CPService`, `DomainInfo`, `RefreshOutcome`, `SearchResult`), `ArodonataClient.cleanup_server_sessions()`, and `otel` optional dependency group (`arodonata[otel]`).
- Streamable-HTTP MCP server and standalone CLI (`arodonata.mcp`, `arodonata[mcp]`, `arodonata-mcp`): `ArodonataMCPSettings` (`ARODONATA_MCP_*` configuration with secret-safe `__repr__` and standalone startup validation refusing `auth_mode="host"` or `"jwt"` and missing `pinned` TLS trust material with exit code `2`), `create_mcp_server` and `create_asgi_app` (`ArodonataASGIApp` for Starlette/FastAPI embedding), `StaticTokenVerifier` and `MCPBearerAuthMiddleware` (constant-time `hmac.compare_digest` verification across `ARODONATA_MCP_TOKEN_VARS` mapping variable names to `client_id` in logs and `UserContext` without logging token values), `MCPOriginHostGuardMiddleware` (DNS rebinding protection returning HTTP `421` for unlisted `Host` and HTTP `403` for unlisted `Origin`), pre-login `domain` validation against the cached `arodonata_domains` table (with single domain-list refresh on miss) and `InvalidCredentialsError` translation into actionable `ToolFailure` messages listing known domains, and MCP prompt templates (`audit_session_changes`, `locate_ip_in_policy`, `plan_declarative_change`).
- Declarative Policy-as-Code CPCRUD engine (`arodonata.cpcrud`) wired into `ArodonataClient` (`client.cpcrud`): offline JSON Schema Draft-07 template validator (`CPCRUDService.validate` / `validate_template` over `checkpoint_ops_schema.json` with zero network or database calls), `HybridStateReader` (isolated per-plan state reader serving objects from `arodonata_objects` and services from `arodonata_services` strictly when `arodonata_domain_sync_state` for `(scope, item_type)` matches the planner's `DomainStamp` `last_published_at` and `last_session_uid`, with transparent live API fallback and intra-plan virtual state overlay), `Planner` and `Differ` (pre-lookup `DomainStamp` capture, two-axis conflict resolution `NameConflictPolicy` x `IpConflictPolicy` with `NamingPrefixes` auto-naming, `Outcome.ERROR` and `Outcome.SKIPPED_DEPENDENCY` on lookup failures instead of false `CREATE`, rule identity matching by key or traffic tuple with Check Point NAT `"Original"` / `"Any"` sentinel normalization, and cleanup-rule-aware `"bottom"` placement anchoring `{"above": "<cleanup_rule_uid>"}`), dedicated-session `Executor` (`apply` and `stream_apply` with `Outcome.PLAN_STALE` safeguard, per-domain `WriteSession` + `SessionOverlay` updates, `no_publish=True, keep_session=True` staging with `StagedSessionInfo`/`StagedSessionEvent` and SID redaction, post-publish `invalidate_domain`, and `retry_remaining` folding), and compensating rollback generator (`CPCRUDService.inverse` / `build_inverse_template`).
- Rulebase introspection, SmartConsole hierarchical numbering (`arodonata.rulebase`), and auditable session change reports (`arodonata.reports`) wired into `ArodonataClient`: section-stitching rulebase pager (`fetch_paged_rulebase` merging split `rulebase-section` headers across 100-rule pages and recovering empty trailing sections), `RulebaseRefreshService` (`refresh_rulebases` / `stream_refresh_rulebases` with dirty-session refusal, full package/NAT/access/HTTPS/threat/inline/Global placeholder traversal, and atomic `replace_domain_rulebase` replacement), `CachedRulebaseSource` (`get_policy_packages`, `get_package_rulebase`, `get_layer_rulebase`, `locate_rules`, automatic domain resolution with `AmbiguousLayerName`, and local `filter_rulebase` evaluation over cached rules/objects/services), and change report pipeline (`collect_change_report` with `SessionScope`/`RangeScope` UTC validation, deduplication, `ReportWarning` partial-failure tracking, bounded 200-UID `show-object` lookup, read-only live `OwnedSession` rule numbering with full SID redaction and cached snapshot fallback, and offline `render_change_report` / `build_change_report` for self-contained HTML, Markdown, and versioned JSON).
- Core synchronization, search services (`arodonata.core.services`), and unified `ArodonataClient` facade (`arodonata.client`): `DomainService` and `DomainListRefreshTracker` (MDSM `show-domains` discovery, `Global` domain synthesis, `include_global` filtering, active/standby failover IP re-resolution, and 1-hour TTL), `DomainSyncCoordinator` (parallel domain traversal per `active_mds_ip` at `max(1, concurrent_limit - 1)`, per-domain distributed locks, dirty-session checks via `show-session`, `(last_published_at, last_session_uid)` staleness comparison in `arodonata_domain_sync_state`, and probe `InvalidCredentialsError` failure handling), `ObjectService` (paired `refresh_objects` / `stream_refresh_objects`, `CacheMode` `"cache" | "smart" | "smart-fast" | "force"`, `"smart-fast"` incremental diff via `show-changes` with fallback on `> max_incremental_changes`, default `("host", "network", "address-range", "group", "dns-domain")`, and type-scoped replacement), `ServiceCacheService` (`arodonata_services` with default `("service-tcp", "service-udp", "service-icmp", "service-group")` and selective on-demand `types=[...]`), `AssetRefreshService` (`ClusterRelationshipManager` and `VSXRelationshipManager` via encapsulated `generic-object` queries), `SearchService` (`search_objects` with IP/CIDR/range/wildcard/UID/name classification and recursive group traversal up to `max_depth`, `describe_objects`, `query_objects`, and `get_cache_status`), and `ArodonataClient` (typed getters, `WriteSession` overlay merging, `write_session`, `auth_context`, `add_object`, `set_object`, `delete_object`, `find_object`, `get_group_members`, `start_object_cache_warmup`, and `invalidate_domain`).
- Check Point native `asyncio` transport and session adapter (`arodonata.adapters.checkpoint`): `TrustStore` and `TrustPolicy` (`pinned`, `tofu`, `lab-memory` with atomic `0600` `tls_known_hosts.json` persistence and cross-IP MDS member certificate recognition), `ApiTransport` over `aiohttp` (post-handshake pre-request SHA-256 fingerprint verification, separate `connect_timeout`/`read_timeout` `ApiTimeoutError` phases, no automatic re-send after socket write, and `VerifiedConnectionPool` reusing keep-alive sockets up to 10s idle strictly for `show-*` commands), `TaskWaiter` (exponential backoff `2s..10s` polling under `task_timeout` tolerating up to 5 transient poll errors), continuity-verified object pager (`pager.py` with `±10` boundary swap window recovery and single restart on discontinuity), per-MDS-member `RateLimiter` (database slot locks + FIFO waiter queue + coalesced keepalive sweeps) and `LoginGate` (`70s` throttle recovery and fast-fail `InvalidCredentialsError`), `LoginCoordinator`, `SessionCleaner`, context-bound `WriteSession` (`SessionOverlay` updates, auto-`publish` / `discard`), and `AMgmtClient` implementing `ApiPort`.
- Core foundation (`arodonata.core`) and SQL storage adapter (`arodonata.adapters.storage`): `ArodonataSettings`, exception hierarchy with SID/secret redaction, `@traced` and `span_attrs` instrumentation, typed domain progress events (`SyncProgressEvent`, `CPCRUDEvent`), `contextvars`-bound `AuthContext`, `UserContext`, and `WriteSession` with `SessionOverlay`, Pydantic v2 domain models, hexagonal protocols (`ApiPort`, `CachePort`, `LockPort`, `AuthProvider`), `DatabaseManager` (SQLite + PostgreSQL with SHA-256 schema hash auto-migration via `arodonata_schema_version`), `SqlLockAdapter`, `SqlCacheAdapter`, and SSE boundary adapter (`arodonata.adapters.sse`).

### Changed

- Revised all OpenSpec capability specifications for Arodonata v2 clean-slate hexagonal architecture: native `aiohttp` transport (replacing `cpapi`), `SqlCacheAdapter` (replacing `PostgresCacheAdapter`/`CacheRepository`), canonical `CacheMode` names (`cache`, `smart`, `smart-fast`, `force`), paired coroutine and `stream_*` domain event APIs (removing `SSEEvent` from core), and unified `ArodonataClient` facade (replacing `arodonata.helpers`).

### Fixed

- Check Point R82 live compatibility and persistent cache/session reuse fixes: `ArodonataClient` and `AMgmtClient` now honor `settings.database_url` when `engine=None`, auto-create parent directories for file-backed SQLite URLs, preserve `arodonata_sid_cache` entries on `close()` for persistent databases, and skip redundant startup `SessionCleaner` logins when a valid system-domain SID is already cached; `LoginCoordinator` classifies generic R82 `"Authentication to server failed."` (`err_login_failed`) as non-retryable `InvalidCredentialsError`; `DomainSyncCoordinator` and `ObjectService` extract `"iso-8601"` from dict-formatted `publish-time` and unwrap task-based `show-changes` `operations` arrays; `Collector` passes `view-published-sessions=True` for published session discovery; and `Planner._find_existing_nat_rule` resolves inline object/service names to UIDs for idempotent NAT rule re-planning.