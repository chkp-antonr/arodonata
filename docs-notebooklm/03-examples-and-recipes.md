# Arodonata v2 — Runnable Examples & Recipes (01..14)

Worked examples showing common tasks with Arodonata v2: basic queries, multi-term search and structured cross-domain aggregation (`query_objects`), gateway/cluster/VSX relationships, paired streaming and batch smart refresh, rulebase queries and local filtering, session lifecycle, `WriteSession` + `SessionOverlay` read-your-own-writes isolation, declarative CPCRUD (`plan`/`apply`/`inverse`), auditable change reports (`OwnedSession` live numbering vs published cached numbering), OpenTelemetry tracing, embedded FastAPI MCP servers, gateway topology matching (`examples/13_gateway_topology_matching.py`), and IPv6 and dual-stack automation (`examples/14_ipv6_and_dual_stack.py`).


---

*(source: `docs/examples/index.md`)*

# Arodonata v2 Examples

Progressive runnable scripts demonstrating `ArodonataClient` usage from basic cache-backed queries to advanced multi-user session overlays, declarative Policy-as-Code (`CPCRUD`), auditable change reports, OpenTelemetry tracing, and embedded MCP servers.

## Catalog Overview

| Script | Doc Page | Topic | Mutates Lab? |
| --- | --- | --- | --- |
| `01_basic_queries.py` | [01 — Basic Queries](01-basic-queries.md) | Discovers domains (`get_domains`) and queries cached hosts, networks, and services (`get_hosts`, `get_networks`, `get_services`) | No |
| `02_search_and_query.py` | [02 — Search & Structured Query](02-search-and-query.md) | Multi-term object search with recursive group memberships (`search_objects`), progressive disclosure (`describe_objects`), structured cross-domain aggregation (`query_objects`), and cache freshness (`get_cache_status`) | No |
| `03_gateway_relationships.py` | [03 — Gateway & VSX Topology](03-gateway-relationships.md) | Gateway, cluster, and VSX asset topology (`get_gateways`) linking cluster members and virtual systems via `parent_uid` and `member_uids` | No |
| `04_smart_refresh.py` | [04 — Smart & Streaming Refresh](04-smart-refresh.md) | Paired streaming (`stream_refresh_*`) and batch (`refresh_*`) cache synchronization across assets, objects, services, and rulebases — **run this first to warm a persistent DB** | No |
| `05_rulebase_queries.py` | [05 — Rulebase Queries](05-rulebase-queries.md) | Policy package discovery (`get_policy_packages`), hierarchical SmartConsole numbering (`get_package_rulebase`), reverse UID lookup (`locate_rules`), and local rule filtering (`filter_rulebase`) | No |
| `06_session_basics.py` | [06 — Session Lifecycle Basics](06-session-basics.md) | Low-level session lifecycle: capture baseline (`show-last-published-session`), `create_dedicated_session`, `add-host`, `publish`, and `revert-to-revision` | Yes (auto-reverted via `_session_guard.py`) |
| `07_context_and_overlay.py` | [07 — Contexts & Session Overlay](07-context-and-overlay.md) | Dynamic `auth_context`, `user_context`, and `write_session` with `SessionOverlay` read-your-own-writes isolation (discards on exit without publishing) | No (discards uncommitted session) |
| `08_cpcrud_operations.py` | [08 — CPCRUD Operations](08-cpcrud-operations.md) | Declarative Policy-as-Code (`client.cpcrud.validate`, `plan`, `apply`) applying `crud_example.yaml` twice to prove idempotency — see [CPCRUD User Guide](../user-guide/cpcrud.md) | Yes (auto-reverted via `_session_guard.py`) |
| `09_cpcrud_inverse.py` | [09 — CPCRUD Inverse Rollback](09-cpcrud-inverse.md) | Compensating rollback workflow: `plan` -> `apply` -> `inverse(plan, report)` -> `plan` -> `apply` | Yes (auto-reverted via `_session_guard.py`) |
| `10_change_report_evidence.py` | [10 — Change Report Evidence](10-change-report-evidence.md) | Auditable `ChangeReport` evidence: live unpublished numbering via `OwnedSession` vs published cached numbering rendered to HTML, Markdown, JSON, and PDF | Yes (auto-reverted via `_session_guard.py`) |
| `11_otel_tracing.py` | [11 — OpenTelemetry Tracing](11-otel-tracing.md) | Provider-agnostic OpenTelemetry instrumentation (`arlogi.otel.setup_tracing`) with a per-span timing breakdown from exported JSONL traces | No |
| `12_mcp_embedded.py` | [12 — Embedded FastAPI MCP](12-mcp-embedded.md) | Embedding Arodonata's MCP server (`create_mcp_server`, `create_asgi_app`) inside a FastAPI application with custom tools | No |
| `13_gateway_topology_matching.py` | [13 — Gateway Topology Matching](13-gateway-topology-matching.md) | Gateway topology sync, interface summaries, affected-gateway LPM matching, diagnostics, reconciliation, and annotations | No |
| `14_ipv6_and_dual_stack.py` | [14 — IPv6 & Dual-Stack Automation](14-ipv6-and-dual-stack.md) | End-to-end IPv6 & dual-stack workflow (`--mock` offline or live lab): shorthand parsing, CPCRUD (`service-icmp6`, RFC-5952 reuse, dual-stack upgrade), search/query/rule filtering, and `inverse()` rollback | Yes in live mode (auto-reverted); No with `--mock` |
| `_session_guard.py` | — | Crash-safe baseline snapshot/restore context manager (`guarded_session`) and standalone CLI tool for manual testing | Helper / CLI |

## Setup & Execution

```bash
# 1. Install dependencies (including dev/example dependencies)
uv sync --all-extras

# 2. Configure environment files (.env.lib / .env.test / .env.secrets)
cp .env.example .env.lib

# 3. Warm the cache first (when using a persistent SQLite or PostgreSQL DATABASE_URL)
uv run examples/04_smart_refresh.py

# 4. Run read-only query, search, topology, rulebase, and overlay examples
uv run examples/01_basic_queries.py
uv run examples/02_search_and_query.py
uv run examples/03_gateway_relationships.py
uv run examples/05_rulebase_queries.py
uv run examples/07_context_and_overlay.py
uv run examples/11_otel_tracing.py

# 5. Run mutating lab examples (automatically snapshot and revert Domain4/Domain5 baseline)
ARODONATA_LAB=home uv run examples/06_session_basics.py
ARODONATA_LAB=home uv run examples/08_cpcrud_operations.py
ARODONATA_LAB=home uv run examples/09_cpcrud_inverse.py
ARODONATA_LAB=home uv run examples/10_change_report_evidence.py

# 6. Run the embedded FastAPI + MCP server on http://127.0.0.1:8000/mcp
uv run examples/12_mcp_embedded.py

# 7. Run gateway topology & affected-gateway candidate matching against replay fixtures
uv run examples/13_gateway_topology_matching.py

# 8. Run IPv6 & dual-stack automation offline (--mock) or against a live IPv6 lab
uv run examples/14_ipv6_and_dual_stack.py --mock
ARODONATA_LAB=ipv6 uv run examples/14_ipv6_and_dual_stack.py
```

## Crash-Safe Manual Testing with `_session_guard.py`

When experimenting manually in SmartConsole or with ad-hoc scripts against a lab domain:

```bash
# 1st invocation: snapshots and saves the current last-published session to examples/_tmp/session_guard_state.json
ARODONATA_LAB=home uv run examples/_session_guard.py 192.168.5.140 Domain4

# ... perform manual changes/publishes in Domain4 ...

# 2nd invocation: discards open sessions, reverts Domain4 to the saved baseline, and removes the state file
ARODONATA_LAB=home uv run examples/_session_guard.py 192.168.5.140 Domain4
```


---

*(source: `docs/examples/01-basic-queries.md`)*

# 01 — Basic Queries (`01_basic_queries.py`)

Demonstrates discovering domains (`client.get_domains()`) and querying cached hosts, networks, and services (`client.get_hosts()`, `client.get_networks()`, `client.get_services()`) using `ArodonataClient`.

## Source Code (`examples/01_basic_queries.py`)

```python title="examples/01_basic_queries.py"
"""Example 01 — Basic typed queries (`get_domains`, `get_hosts`, `get_networks`, `get_services`).

Run:
    uv run examples/01_basic_queries.py

Reads configuration from `.env.lib` and `.env.secrets` (or `.env`).
Demonstrates how `ArodonataClient` discovers domains and queries cached network and service
objects with `cache_mode="smart"`.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Literal

import arlogi
from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

_PATH_POSITIONS: dict[str, Literal["right", "above", "below"]] = {
    "right": "right",
    "above": "above",
    "below": "below",
}

arlogi.setup_logging(
    level=os.getenv("ARODONATA_LOG_LEVEL", "INFO"),  # "TRACE" | "DEBUG" | "INFO" | "WARNING" | "ERROR" | "CRITICAL"
    module_levels=None,  # e.g. {"arodonata.adapters.checkpoint": "DEBUG"}
    json_file_name=None,  # e.g. "logs/arodonata.jsonl"
    json_file_only=False,  # True disables console output and writes JSON only
    use_syslog=False,  # True enables syslog handler
    syslog_address="/dev/log",  # Unix socket path or (host, port) tuple
    rotate_schedule=None,  # "hour" | "day" | "week" | "month"
    rotate_retention_count=None,  # >= 1 (defaults to 7 when rotate_schedule is set)
    show_time=False,  # show timestamps in console output
    show_level=True,  # show single-character level indicator (T/D/I/W/E/C)
    show_path=os.getenv("ARODONATA_LOG_SHOW_PATH", "true").lower()
    in ("true", "1", "yes"),  # show relative file path and line number (set False to hide)
    path_position=_PATH_POSITIONS.get(
        os.getenv("ARODONATA_LOG_PATH_POSITION", "right").strip().lower(), "right"
    ),  # "right" | "above" | "below" (path placement relative to log message)
    path_style="relative",  # "relative" | "filename"
)

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


async def main() -> None:
    """Query domains, hosts, networks, and services across configured management servers."""
    settings = ArodonataSettings()
    print(f"Using database: {settings.database_url or 'sqlite+aiosqlite:///:memory:'}")
    print(f"Management servers: {settings.mgmt_names}")

    t0 = time.perf_counter()
    async with ArodonataClient(settings=settings) as client:
        print("\n[Step 1/4] Discovering MDS domains (get_domains)...", flush=True)
        s0 = time.perf_counter()
        domains = await client.get_domains(include_global=True)
        print(f"Discovered domains ({len(domains)}) in {time.perf_counter() - s0:.2f}s:")
        for dom in domains[:10]:
            print(f"  - {dom.name} (mgmt={dom.mgmt_name}, active_ip={dom.active_ip}, global={dom.is_global})")

        target_domain = os.getenv("EXAMPLE_DOMAIN") or (domains[0].name if domains else None)
        if not target_domain:
            print("No domains found.")
            return

        print(f"\n[Step 2/4] Querying hosts in domain {target_domain!r} (get_hosts, cache_mode='smart')...", flush=True)
        s0 = time.perf_counter()
        hosts = await client.get_hosts(domain=target_domain, cache_mode="smart")
        print(f"Hosts ({len(hosts)}) in {time.perf_counter() - s0:.2f}s:")
        for host in hosts[:5]:
            print(f"  - {host.name}: {host.ipv4_address} (uid={host.uid})")

        print(
            f"\n[Step 3/4] Querying networks in domain {target_domain!r} (get_networks, cache_mode='smart')...",
            flush=True,
        )
        s0 = time.perf_counter()
        networks = await client.get_networks(domain=target_domain, cache_mode="smart")
        print(f"Networks ({len(networks)}) in {time.perf_counter() - s0:.2f}s:")
        for net in networks[:5]:
            print(f"  - {net.name}: {net.subnet4}/{net.mask_length4}")

        print(
            f"\n[Step 4/4] Querying services in domain {target_domain!r} (get_services, cache_mode='smart')...",
            flush=True,
        )
        s0 = time.perf_counter()
        services = await client.get_services(domain=target_domain, cache_mode="smart")
        print(f"Services ({len(services)}) in {time.perf_counter() - s0:.2f}s:")
        for svc in services[:5]:
            print(f"  - {svc.name} ({svc.type}): port={svc.port} proto={svc.protocol}")

    elapsed = time.perf_counter() - t0
    print(f"\nCompleted in {elapsed:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/02-search-and-query.md`)*

# 02 — Search & Structured Query (`02_search_and_query.py`)

Demonstrates multi-term object search with recursive parent group memberships (`client.search_objects()`, including `exact_match=True`), progressive-disclosure schema discovery (`client.describe_objects()`), SQL-free cross-domain aggregation (`client.query_objects()`), and cache freshness inspection (`client.get_cache_status()`).

## Source Code (`examples/02_search_and_query.py`)

```python title="examples/02_search_and_query.py"
"""Example 02 — Object search, group membership resolution, and structured `query_objects`.

Run:
    uv run examples/02_search_and_query.py

Demonstrates:
1. `client.search_objects(query, max_depth=2)` — classifies comma-separated search terms
   (IPv4, CIDR, range, wildcard, UID, name) and resolves parent group memberships recursively.
2. `client.describe_objects()` — progressive-disclosure schema and type counts across domains.
3. `client.query_objects()` — cross-domain filtering, grouping (`group_by`), and aggregation
   (`aggregate="count" | "list"`), including `scope_origin="local" | "global"`.
4. `client.get_cache_status()` — per-scope cache freshness and `cache_age_seconds`.
"""

from __future__ import annotations

import asyncio
import os
import time

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


async def main() -> None:
    """Run search_objects, describe_objects, query_objects, and get_cache_status."""
    settings = ArodonataSettings()
    t0 = time.perf_counter()

    async with ArodonataClient(settings=settings) as client:
        print("[Step 1/4] Resolving target domain (get_domains)...", flush=True)
        domains = await client.get_domains()
        target_domain = os.getenv("EXAMPLE_DOMAIN") or (domains[0].name if domains else None)

        # 1. Search objects by wildcard and IPv4/CIDR with recursive parent group resolution
        query_str = os.getenv("EXAMPLE_SEARCH_QUERY", "*host*, 10.0.0.0/8")
        print(
            f"\n[Step 2/4] Searching objects across all 5 types in {target_domain!r} "
            f"(search_objects={query_str!r}, max_depth=2, cache_mode='smart')...",
            flush=True,
        )
        s0 = time.perf_counter()
        search_res = await client.search_objects(
            query_str,
            domains=[target_domain] if target_domain else None,
            max_depth=2,
            cache_mode="smart",
        )
        print(
            f"Search query {query_str!r} matched {len(search_res.matches)} object(s) in {time.perf_counter() - s0:.2f}s:"
        )
        for match in search_res.matches[:5]:
            groups = search_res.memberships.get(match.uid, [])
            group_names = [f"{g.name} (depth={g.depth})" for g in groups]
            print(f"  - {match.name} ({match.type}, domain={match.domain_name}) -> groups={group_names}")

        # 2. Progressive-disclosure metadata via describe_objects
        print(
            "\n[Step 3/4] Inspecting cached schema & aggregating objects (describe_objects / query_objects)...",
            flush=True,
        )
        desc = await client.describe_objects(domain_name=target_domain)
        print(f"Cached summary: {desc['total_objects']} objects, {desc['total_services']} services")
        print(f"  Object types: {desc['object_types']}")
        print(f"  Groupable fields: {desc['groupable_fields']}")

        # 3. Structured cross-domain aggregation via query_objects
        grouped = await client.query_objects(
            domain_name=target_domain,
            group_by=["domain_name", "type"],
            aggregate="count",
        )
        print(f"\nGrouped counts (total={grouped['total']}):")
        for row in grouped.get("groups", [])[:10]:
            print(f"  - {row['domain_name']} / {row['type']}: {row['count']}")

        # 4. Inspect domain_sync_state freshness via get_cache_status
        print("\n[Step 4/4] Checking cache freshness (get_cache_status)...", flush=True)
        status = await client.get_cache_status(domain_name=target_domain)
        print(f"Cache status entries ({status['total_entries']}):")
        for entry in status["entries"][:5]:
            print(
                f"  - [{entry['scope']}:{entry['item_type']}] {entry['mgmt_name']}:{entry['domain_name']} "
                f"status={entry['status']} count={entry['object_count']} age={entry['cache_age_seconds']}s"
            )

    print(f"\nCompleted in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/03-gateway-relationships.md`)*

# 03 — Gateway & VSX Topology (`03_gateway_relationships.py`)

Demonstrates querying cached gateways, clusters, cluster members, and VSX virtual systems (`client.get_gateways()`) and traversing both UID (`id`, `parent_uid`, `member_uids`, `virtual_system_uids`) and human-readable composite identifiers (`asset_id`, `parent_id`, `parent_asset_id`, `member_asset_ids`, `virtual_system_asset_ids`, including cross-domain VSX links), along with `interfaces` and `network_security_blades`.

## Source Code (`examples/03_gateway_relationships.py`)

```python title="examples/03_gateway_relationships.py"
"""Example 03 — Gateway, cluster, and VSX asset topology (`get_gateways`, `refresh_assets`).

Run:
    uv run examples/03_gateway_relationships.py

Demonstrates how `AssetRefreshService` links cluster members and VSX virtual systems to their
parent cluster or VSX gateway via `parent_uid`, `parent_name`, `member_uids`, and
`virtual_system_uids`.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import defaultdict

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arodonata import ArodonataClient, ArodonataSettings, Asset  # noqa: E402


async def main() -> None:
    """Inspect standalone gateways, clusters, cluster members, and VSX systems."""
    settings = ArodonataSettings()
    target_domain = (os.getenv("EXAMPLE_DOMAIN") or "").strip() or None
    t0 = time.perf_counter()

    async with ArodonataClient(settings=settings) as client:
        print(
            f"[Step 1/2] Fetching gateway/cluster/VSX assets for domain={target_domain!r} (get_gateways)...", flush=True
        )
        gateways = await client.get_gateways(domain=target_domain, cache_mode="smart")
        print("[Step 2/2] Resolving parent-child cluster & VSX topology...", flush=True)
        by_uid: dict[str, Asset] = {gw.uid: gw for gw in gateways}

        members_by_parent: dict[str, list[Asset]] = defaultdict(list)
        standalone: list[Asset] = []

        for gw in gateways:
            if gw.parent_uid:
                members_by_parent[gw.parent_uid].append(gw)
            elif not gw.member_uids and not gw.virtual_system_uids:
                standalone.append(gw)

        print(f"Total cached gateway/server assets: {len(gateways)}")
        print(f"Standalone gateways/servers: {len(standalone)}")
        for gw in standalone[:5]:
            print(f"  - {gw.name} ({gw.type}, ip={gw.ipv4_address}, domain={gw.domain_name})")

        print(f"\nClusters / VSX parents with linked members: {len(members_by_parent)}")
        for parent_uid, members in list(members_by_parent.items())[:5]:
            parent = by_uid.get(parent_uid)
            parent_label = f"{parent.name} ({parent.type})" if parent else parent_uid
            member_names = ", ".join(f"{m.name} ({m.ipv4_address or 'no-ip'})" for m in members)
            print(f"  - {parent_label}: {member_names}")

    print(f"\nCompleted in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/04-smart-refresh.md`)*

# 04 — Smart & Streaming Refresh (`04_smart_refresh.py`)

Demonstrates paired streaming (`stream_refresh_*`) and batch (`refresh_*`) cache synchronization across assets, objects, services, and rulebases, including SSE conversion via `arodonata.adapters.sse.to_sse_event`.

## Source Code (`examples/04_smart_refresh.py`)

```python title="examples/04_smart_refresh.py"
"""Example 04 — Paired batch & streaming cache synchronization (`refresh_*` and `stream_refresh_*`).

Run:
    uv run examples/04_smart_refresh.py

Run this script first against a persistent SQLite or PostgreSQL database (`DATABASE_URL`) to
warm the cache across all discovered domains. Demonstrates both streaming (`stream_refresh_*`)
and awaitable (`refresh_*`) synchronization methods and optional SSE wire formatting.
"""

from __future__ import annotations

import asyncio
import os
import time

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402
from arodonata.adapters.sse import to_sse_event  # noqa: E402


async def main() -> None:
    """Stream progress events while refreshing assets, objects, services, and rulebases."""
    settings = ArodonataSettings()
    target_domains = [os.environ["EXAMPLE_DOMAIN"]] if os.getenv("EXAMPLE_DOMAIN") else None
    t0 = time.perf_counter()

    async with ArodonataClient(settings=settings) as client:
        print("[Step 1/5] Streaming asset synchronization (gateways, clusters, VSX)...", flush=True)
        async for ev in client.stream_refresh_assets(domains=target_domains, mode="smart"):
            if ev.phase in ("started", "completed", "skipped", "failed"):
                print(f"  [{ev.phase}] {ev.message or f'{ev.mgmt_name}:{ev.domain} ({ev.item_type})'}")

        print("\n[Step 2/5] Streaming network object synchronization (hosts, networks, ranges, groups)...", flush=True)
        async for ev in client.stream_refresh_objects(domains=target_domains, mode="smart"):
            if ev.phase in ("started", "completed", "skipped", "failed"):
                print(f"  [{ev.phase}] {ev.message or f'{ev.mgmt_name}:{ev.domain} ({ev.item_type})'}")
                # Example of converting a domain event to an SSE frame for web endpoints:
                _sse_frame = to_sse_event(ev).encode()

        print("\n[Step 3/5] Batch refreshing services...", flush=True)
        svc_outcome = await client.refresh_services(domains=target_domains, mode="smart")
        print(
            f"  Services sync: refreshed={len(svc_outcome.refreshed_domains)}, "
            f"skipped={len(svc_outcome.skipped_domains)}, items={svc_outcome.total_items}"
        )

        print("\n[Step 4/5] Batch refreshing policy rulebases...", flush=True)
        rb_outcome = await client.refresh_rulebases(domains=target_domains, mode="smart")
        print(
            f"  Rulebases sync: refreshed={len(rb_outcome.refreshed_domains)}, "
            f"skipped={len(rb_outcome.skipped_domains)}, items={rb_outcome.total_items}"
        )

        print("\n[Step 5/5] Batch refreshing gateway interface topology...", flush=True)
        topo_outcome = await client.refresh_topology(domains=target_domains, mode="smart")
        print(
            f"  Topology sync: refreshed={len(topo_outcome.refreshed_domains)}, "
            f"skipped={len(topo_outcome.skipped_domains)}, items={topo_outcome.total_items}"
        )

    print(f"\nCache warm-up completed in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/05-rulebase-queries.md`)*

# 05 — Rulebase Queries (`05_rulebase_queries.py`)

Demonstrates policy package discovery (`client.get_policy_packages()`), hierarchical SmartConsole numbering (`client.get_package_rulebase()`, `client.get_layer_rulebase()`), reverse UID lookup (`client.locate_rules()`), and local rulebase filtering (`client.filter_rulebase()`, including `output_format="cpcrud"`).

## Source Code (`examples/05_rulebase_queries.py`)

```python title="examples/05_rulebase_queries.py"
"""Example 05 — Rulebase introspection, hierarchical SmartConsole numbering, and local filtering.

Run:
    uv run examples/05_rulebase_queries.py

Demonstrates:
1. `client.get_policy_packages(mgmt_name, domain)` — list cached policy packages and layers.
2. `client.get_package_rulebase(mgmt_name, domain, package)` — hierarchical SmartConsole rule
   numbers (`1`, `2.1`, `2.2.1`) across ordered Global/Domain layers and inline sub-layers.
3. `client.locate_rules(mgmt_name, domain, rule_uids=[...])` — reverse lookup from rule UID to
   SmartConsole rule numbers across packages.
4. `client.filter_rulebase(...)` — local rulebase query evaluation (`src:`, `dst:`, `svc:`,
   `action:`, free text, CIDR containment) rendered in `markdown` or `model_friendly` format.
"""

from __future__ import annotations

import asyncio
import os
import time

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


async def main() -> None:
    """Inspect policy packages, numbered rulebases, rule locations, and local rule filtering."""
    settings = ArodonataSettings()
    t0 = time.perf_counter()

    async with ArodonataClient(settings=settings) as client:
        print("[Step 1/5] Resolving target domain (get_domains)...", flush=True)
        domains = await client.get_domains()
        if not domains:
            print("No domains discovered.")
            return

        dom = next((d for d in domains if d.name == os.getenv("EXAMPLE_DOMAIN")), domains[0])
        mgmt_name = dom.mgmt_name
        domain_name = dom.name

        print(f"[Step 2/5] Ensuring rulebase cache for {mgmt_name}:{domain_name} (refresh_rulebases)...", flush=True)
        await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain_name], mode="smart")

        print(f"[Step 3/5] Listing policy packages in {domain_name} (get_policy_packages)...", flush=True)
        packages = await client.get_policy_packages(mgmt_name, domain_name, cache_mode="cache")
        if not packages:
            print(f"No policy packages cached in {domain_name}.")
            return

        pkg = packages[0]
        print(f"\nPolicy Package: {pkg.name} (uid={pkg.uid})")
        print(f"  Access layers: {[lay.layer_name for lay in pkg.access_layers]}")

        print(
            f"\n[Step 4/5] Computing hierarchical SmartConsole rule numbers for {pkg.name!r} (get_package_rulebase)...",
            flush=True,
        )
        pkg_rb = await client.get_package_rulebase(
            mgmt_name,
            domain_name,
            pkg.name,
            rulebase_type="access",
            cache_mode="cache",
        )
        for layer in pkg_rb.layers:
            print(f"\nLayer {layer.layer_name!r} (prefix={layer.prefix!r}, rules={len(layer.rules)}):")
            for nr in layer.rules[:5]:
                print(f"  #{nr.rule_number:<6} {nr.name or '(unnamed)':<28} action={nr.action} enabled={nr.enabled}")

        access_rules = await client.get_access_rules(mgmt_name, domain_name)
        if access_rules:
            sample = access_rules[0]
            locs = await client.locate_rules(
                mgmt_name,
                domain_name,
                rule_uids=[sample.uid],
                cache_mode="cache",
            )
            print(f"\nLocated rule UID {sample.uid}: {locs.rule_locations.get(sample.uid)}")

        print("\n[Step 5/5] Filtering rulebase locally (filter_rulebase)...", flush=True)
        filtered = await client.filter_rulebase(
            mgmt_name,
            domain_name,
            package=pkg.name,
            rulebase_type="access",
            filter_query=os.getenv("EXAMPLE_RULE_FILTER", "action:Accept"),
            output_format="markdown",
            cache_mode="cache",
        )
        print(f"\nFiltered rulebase ({filtered.matched_count}/{filtered.total_rules} matching rules):")
        print("\n".join(filtered.rendered_text.splitlines()[:15]))

    print(f"\nCompleted in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/06-session-basics.md`)*

# 06 — Session Lifecycle Basics (`06_session_basics.py`)

Demonstrates low-level Check Point session lifecycle operations (`create_dedicated_session`, `add-host`, `publish`, and crash-safe `revert-to-revision` via `_session_guard.py`).

## Source Code (`examples/06_session_basics.py`)

```python title="examples/06_session_basics.py"
"""Example 06 — Check Point session lifecycle basics: baseline, dedicated session, publish, and revert.

Run:
    uv run examples/06_session_basics.py

Demonstrates:
1. Reading the domain's current baseline revision (`show-last-published-session`).
2. Opening an isolated write session via `client.create_dedicated_session(mgmt_name, domain)`.
3. Creating a test host (`add-host`) and publishing (`publish` with `wait_for_task=True`).
4. Verifying that `show-last-published-session` moved to the newly published session UID.
5. Reverting the domain back to the saved baseline revision (`revert-to-revision`) via
   `_session_guard.guarded_session`.
"""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


def _extract_iso_time(time_field: Any) -> str:
    if isinstance(time_field, dict):
        return str(time_field.get("iso-8601") or time_field)
    return str(time_field or "unknown")


async def main() -> None:
    """Run the baseline -> create_dedicated_session -> add-host -> publish -> revert cycle."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")
    host_name = f"example-session-host-{uuid.uuid4().hex[:6]}"

    async with ArodonataClient(settings=settings) as client:
        async with guarded_session(client, mgmt_name, domains=[domain]) as baseline:
            base_rev = baseline[domain]
            print(f"Step 1: Captured baseline on {mgmt_name}:{domain}:")
            print(f"  UID:  {base_rev['uid']}")
            print(f"  Name: {base_rev['name']}")
            print(f"  Time: {_extract_iso_time(base_rev['publish_time'])}")

            print(f"\nStep 2: Opening dedicated write session and creating host {host_name!r}...")
            sid, server_ip = await client.create_dedicated_session(
                mgmt_name,
                domain,
                session_name=f"example-06-{host_name[-6:]}",
                session_description="Example 06 dedicated write session",
            )
            try:
                add_res = await client.api_call(
                    mgmt_name,
                    "add-host",
                    {
                        "name": host_name,
                        "ipv4-address": "198.51.100.240",
                        "comments": "Created by examples/06_session_basics.py",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                )
                assert add_res.success, f"add-host failed: {add_res.error_message}"
                print(f"  Created host {host_name} (uid={add_res.data.get('uid')})")

                print("\nStep 3: Publishing session...")
                pub_res = await client.api_call(
                    mgmt_name,
                    "publish",
                    {},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                    wait_for_task=True,
                )
                assert pub_res.success, f"publish failed: {pub_res.error_message}"
                print("  Published successfully.")
            finally:
                await client.logout_sid(mgmt_name, sid, server_ip=server_ip)

            print("\nStep 4: Verifying show-last-published-session advanced...")
            after_res = await client.api_call(mgmt_name, "show-last-published-session", {}, domain=domain)
            assert after_res.success
            new_uid = after_res.data.get("uid")
            print(f"  Previous UID: {base_rev['uid']}")
            print(f"  Current UID:  {new_uid}")
            assert new_uid != base_rev["uid"]

            print("\nStep 5: Exiting guarded_session will automatically revert domain to baseline...")

        final_res = await client.api_call(mgmt_name, "show-last-published-session", {}, domain=domain)
        print(f"Step 6: Verified post-revert UID: {final_res.data.get('uid')}")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/07-context-and-overlay.md`)*

# 07 — Contexts & Session Overlay (`07_context_and_overlay.py`)

Demonstrates runtime `auth_context`, `user_context`, and isolated `write_session` with `SessionOverlay` read-your-own-writes isolation (verifying that uncommitted objects appear immediately in `get_hosts()`, `find_object()`, and `search_objects()` before discarding cleanly on exit via `publish_on_exit=False` and explicit `discard`).

## Source Code (`examples/07_context_and_overlay.py`)

```python title="examples/07_context_and_overlay.py"
"""Example 07 — Dynamic `auth_context`, `user_context`, and `write_session` with `SessionOverlay`.

Run:
    uv run examples/07_context_and_overlay.py

Demonstrates Arodonata v2's context-aware multi-user and transactional features:
1. `with client.auth_context(username=..., password=...)` — dynamically overrides credentials
   per asyncio task without mutating client settings.
2. `with client.user_context(username=..., session_name=..., session_description=...)` —
   propagates operator attribution and Check Point session naming into `write_session` and logs.
3. `async with client.write_session(mgmt_name, domain, publish_on_exit=False)` — opens an
   isolated `WriteSession` backed by `SessionOverlay` so uncommitted `add_object` / `set_object` /
   `delete_object` mutations are immediately visible to `get_hosts`, `find_object`, and
   `search_objects` inside the context ("read-your-own-writes") while remaining invisible to
   other readers and the shared SQLite cache until published.
"""

from __future__ import annotations

import asyncio
import os
import uuid

from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


async def main() -> None:
    """Demonstrate auth_context, user_context, and WriteSession SessionOverlay isolation."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")
    tag = uuid.uuid4().hex[:6]
    temp_host = f"overlay-demo-host-{tag}"

    async with ArodonataClient(settings=settings) as client:
        # Warm the host cache for the target domain
        await client.refresh_objects(mgmt_name=mgmt_name, domains=[domain], types=["host"], mode="smart")

        eng_password = os.getenv("USER_eng1") or os.getenv("USER_Eng1") or os.getenv("USER_admin", "")  # noqa: SIM112
        eng_user = "eng1" if (os.getenv("USER_eng1") or os.getenv("USER_Eng1")) else "admin"  # noqa: SIM112

        print(f"1. Entering auth_context(username={eng_user!r}) + user_context(session_name=' Ticket-700 ')...")
        with (
            client.auth_context(username=eng_user, password=eng_password),
            client.user_context(
                user_id=eng_user,
                username=eng_user,
                session_name=f"CHG-Overlay-{tag}",
                session_description="Read-your-own-writes SessionOverlay demo",
            ),
        ):
            # Use publish_on_exit=False and discard explicitly so the lab is never mutated
            async with client.write_session(
                mgmt_name,
                domain,
                publish_on_exit=False,
            ) as ws:
                print(f"2. Opened WriteSession (session_name={ws.session_name!r}, server_ip={ws.server_ip})")

                add_res = await client.add_object(
                    mgmt_name,
                    "host",
                    {
                        "name": temp_host,
                        "ipv4-address": "198.51.100.241",
                        "comments": "Uncommitted host in SessionOverlay",
                    },
                    domain=domain,
                )
                assert add_res.success, add_res.error_message
                print(f"3. Added uncommitted host {temp_host!r} inside WriteSession.")

                # Read-your-own-writes: find_object and search_objects see the uncommitted host!
                found = await client.find_object(mgmt_name, domain, temp_host, obj_type="host", cache_mode="cache")
                assert found is not None
                print(f"4. Inside WriteSession, find_object({temp_host!r}) -> {found.name} ({found.ipv4_address})")

                search_res = await client.search_objects(
                    "198.51.100.241",
                    mgmt_name=mgmt_name,
                    domains=[domain],
                    cache_mode="cache",
                )
                print(
                    f"5. Inside WriteSession, search_objects('198.51.100.241') matched: {[m.name for m in search_res.matches]}"
                )

                # Discard uncommitted changes before exiting so nothing is published
                disc = await client.api_call(
                    mgmt_name,
                    "discard",
                    {},
                    domain=domain,
                    sid=ws.sid,
                    server_ip=ws.server_ip,
                )
                assert disc.success
                ws.discarded = True
                print("6. Discarded WriteSession cleanly without publishing.")

        # Outside the WriteSession, the discarded host is not in the cache
        outside = await client.find_object(mgmt_name, domain, temp_host, obj_type="host", cache_mode="cache")
        print(f"7. Outside WriteSession, find_object({temp_host!r}) -> {outside}")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/08-cpcrud-operations.md`)*

# 08 — CPCRUD Operations (`08_cpcrud_operations.py`)

Demonstrates offline JSON Schema validation (`client.cpcrud.validate()`), deterministic planning (`client.cpcrud.plan()`), and idempotent execution (`client.cpcrud.apply()`) using `examples/crud_example.yaml`.

## Declarative Template (`examples/crud_example.yaml`)

```yaml title="examples/crud_example.yaml"
# CPCRUD v2 example template: hosts, networks, TCP service, group, access rule, and NAT rule.
#
# Validated offline against `checkpoint_ops_schema.json` via `client.cpcrud.validate()`.
# Adjust `mgmt_name`, `domain`, `layer`, and `package` to match your target environment.

version: 1
mgmt_name: "mdsH5b"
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
    comments: "CPCRUD example network"
    color: "blue"

services:
  - type: "service-tcp"
    name: "cpcrud-example-tcp-8443"
    port: "8443"
    comments: "CPCRUD example custom HTTPS port"

groups:
  - type: "group"
    name: "cpcrud-example-group"
    members:
      - "cpcrud-example-host-1"
      - "cpcrud-example-net-1"
    comments: "CPCRUD example group"

rules:
  - type: "access-rule"
    layer: "FPCR_UAT_Active Network"
    position: "bottom"
    name: "cpcrud-example-access-rule"
    source:
      - "cpcrud-example-host-1"
    destination:
      - "Any"
    service:
      - "cpcrud-example-tcp-8443"
    rule_action: "Drop"
    comments: "CPCRUD example access rule"

  - type: "nat-rule"
    package: "FPCR_UAT_Active"
    position: "top"
    name: "cpcrud-example-nat-rule"
    method: "hide"
    original-source: "cpcrud-example-host-1"
    original-destination: "Any"
    original-service: "Any"
    translated-source: "cpcrud-example-host-1"
    translated-destination: "Original"
    translated-service: "Original"
    comments: "CPCRUD example NAT rule"
```

## Source Code (`examples/08_cpcrud_operations.py`)

```python title="examples/08_cpcrud_operations.py"
"""Example 08 — Declarative CPCRUD operations (`validate`, `plan`, `apply`, and idempotency).

Run:
    uv run examples/08_cpcrud_operations.py

Demonstrates:
1. Loading `examples/crud_example.yaml` and validating it offline (`client.cpcrud.validate`).
2. Planning (`await client.cpcrud.plan`) and applying (`await client.cpcrud.apply`) the template.
3. Re-planning and re-applying the exact same template to prove idempotency (Pass 2 produces
   `unchanged` / `reuse` outcomes and zero `create` actions).
4. Wrapping execution in `_session_guard.guarded_session` so the lab domain is automatically
   reverted to its pre-run baseline revision on exit.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path

import yaml
from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)
logging.basicConfig(level=logging.WARNING)

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402

YAML_FILE = Path(__file__).parent / "crud_example.yaml"


async def main() -> None:
    """Validate, plan, and apply `examples/crud_example.yaml` twice to demonstrate idempotency."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")

    raw_template = yaml.safe_load(YAML_FILE.read_text(encoding="utf-8"))
    raw_template["mgmt_name"] = mgmt_name
    raw_template["domain"] = domain

    async with ArodonataClient(settings=settings) as client:
        # 1. Offline JSON Schema validation (zero network calls)
        print("[Step 1/4] Validating template against offline CPCRUD JSON Schema...", flush=True)
        errors = client.cpcrud.validate(raw_template)
        assert not errors, f"Template validation failed: {errors}"
        print("Template passed offline JSON Schema validation.")

        print(f"[Step 2/4] Capturing baseline revision on {mgmt_name}:{domain}...", flush=True)
        async with guarded_session(client, mgmt_name, domains=[domain]):
            for run in (1, 2):
                step_num = run + 1
                print(
                    f"[Step {step_num}/4] Planning and applying CPCRUD template (Run {run}/2)...",
                    flush=True,
                )
                plan = await client.cpcrud.plan(raw_template)
                print(f"\n--- Run {run}: Planned {len(plan.actions)} action(s) ---")
                for act in plan.actions:
                    print(
                        f"  plan:  [{act.mgmt_name}:{act.domain_name}] {act.outcome.value:9} {act.object_type} {act.name}"
                    )

                report = await client.cpcrud.apply(
                    plan,
                    session_name=f"cpcrud-example-run-{run}",
                )
                print(
                    f"Run {run} apply report: success={report.success} "
                    f"created={report.created_count} updated={report.updated_count} "
                    f"unchanged={report.unchanged_count} failed={report.failed_count}"
                )
                for res in report.results:
                    print(
                        f"  apply: [{res.mgmt_name}:{res.domain_name}] {res.outcome.value:9} {res.object_type} {res.name}"
                    )
            print(f"\nReverting {mgmt_name}:{domain} to baseline revision...", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/09-cpcrud-inverse.md`)*

# 09 — CPCRUD Inverse Rollback (`09_cpcrud_inverse.py`)

Demonstrates generating a compensating rollback template via `client.cpcrud.inverse(plan, report)` and applying it to restore the domain state.

## Source Code (`examples/09_cpcrud_inverse.py`)

```python title="examples/09_cpcrud_inverse.py"
"""Example 09 — CPCRUD compensating rollback template (`plan` -> `apply` -> `inverse` -> `apply`).

Run:
    uv run examples/09_cpcrud_inverse.py

Demonstrates how `client.cpcrud.inverse(plan, report)` builds a schema-valid compensating
template from the original `Plan` and `ApplyReport`:
- Created objects/services/groups/rules become `delete` operations keyed by `uid`.
- Updated objects/rules roll back to their captured `prior_state`.
- Deleted objects/rules are re-created from their captured `prior_state`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)
logging.basicConfig(level=logging.WARNING)

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402


async def main() -> None:
    """Plan, apply, generate an inverse rollback template, and apply the rollback."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")

    template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": mgmt_name,
        "domain": domain,
        "objects": [
            {
                "type": "host",
                "name": "cpcrud-example-inverse-host",
                "ipv4-address": "198.51.100.19",
                "comments": "Created for CPCRUD inverse rollback demo",
            }
        ],
    }

    print(f"[Step 1/4] Capturing baseline revision on {mgmt_name}:{domain}...", flush=True)
    async with ArodonataClient(settings=settings) as client, guarded_session(client, mgmt_name, domains=[domain]):
        # 1. Plan ONCE and keep the Plan instance for inverse()
        print("[Step 2/4] Planning and applying forward CPCRUD template...", flush=True)
        plan = await client.cpcrud.plan(template)
        report = await client.cpcrud.apply(plan, session_name="cpcrud-inverse-forward")
        print(f"Forward apply: success={report.success} created={report.created_count}")
        for r in report.results:
            print(f"  forward: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")

        # 2. Generate compensating inverse template from (plan, report)
        print("\n[Step 3/4] Generating and validating compensating inverse template...", flush=True)
        inverse_template = client.cpcrud.inverse(plan, report)
        val_errors = client.cpcrud.validate(inverse_template)
        assert not val_errors, f"Inverse template failed schema validation: {val_errors}"

        # 3. Plan and apply the compensating template
        print("[Step 4/4] Planning and applying inverse rollback template...", flush=True)
        inv_plan = await client.cpcrud.plan(inverse_template)
        inv_report = await client.cpcrud.apply(inv_plan, session_name="cpcrud-inverse-rollback")
        print(f"\nInverse rollback: success={inv_report.success} deleted={inv_report.deleted_count}")
        for r in inv_report.results:
            print(f"  inverse: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")
        print(f"\nVerifying/reverting {mgmt_name}:{domain} baseline on exit...", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/10-change-report-evidence.md`)*

# 10 — Change Report Evidence (`10_change_report_evidence.py`)

Demonstrates collecting and rendering auditable `ChangeReport` evidence (`HTML`, `Markdown`, `JSON`, `PDF`), staging newly created objects (`network`, `host`, `service-tcp`) alongside pre-existing built-in Check Point objects (`CP_default_Office_Mode_addresses_pool`, `https`) and comparing live unpublished rulebase numbering (`OwnedSession`) against published cached numbering.

## Source Code (`examples/10_change_report_evidence.py`)

```python title="examples/10_change_report_evidence.py"
"""Example 10 — Auditable change report evidence (`OwnedSession` pending vs published HTML/Markdown/JSON/PDF).

Run:
    ARODONATA_LAB=home uv run examples/10_change_report_evidence.py

Demonstrates:
1. Creating a baseline setup session and a change session in a lab domain (`Domain5` by default).
2. Staging newly created objects (`network`, `host`, `service-tcp`) alongside pre-existing built-in
   objects (`CP_default_Office_Mode_addresses_pool`, `https`) in a single access rule so the report
   contrasts `NEW` session objects in Object Changes against reused built-ins in Rule Changes.
3. Collecting and rendering a `ChangeReport` while the session is still unpublished using
   `OwnedSession(sid=..., server_ip=...)` (`numbering_source == "owned_session"`).
4. Publishing the session and rendering the final auditable bundle (`html`, `markdown`, `json`, `pdf`)
   to `examples/_tmp/`.
5. Reverting the domain to its original baseline via `_session_guard.guarded_session`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)
logging.basicConfig(level=logging.WARNING)

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402
from arodonata.core.errors import redact_sid  # noqa: E402
from arodonata.reports import (  # noqa: E402
    OwnedSession,
    RenderedReportBundle,
    RenderOptions,
    SessionScope,
)

OUT_DIR = Path(__file__).parent / "_tmp"


def _require_ok(resp: Any, action: str, *, known_sids: Sequence[str] = ()) -> None:
    """Raise a RuntimeError when a Check Point API call fails (without exposing secrets or SIDs)."""
    if not resp.success:
        safe_msg = redact_sid(resp.error_message or "unknown error", known_sids=known_sids)
        raise RuntimeError(f"{action} failed: {safe_msg}")


def _write_bundle(bundle: RenderedReportBundle, prefix: str) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if bundle.html is not None:
        (OUT_DIR / f"{prefix}.html").write_bytes(bundle.html)
    if bundle.markdown is not None:
        (OUT_DIR / f"{prefix}.md").write_text(bundle.markdown, encoding="utf-8")
    if bundle.json_text is not None:
        (OUT_DIR / f"{prefix}.json").write_text(bundle.json_text, encoding="utf-8")
    if bundle.pdf is not None:
        (OUT_DIR / f"{prefix}.pdf").write_bytes(bundle.pdf)

    for sess in bundle.report.sessions:
        print(
            f"{prefix}: session={sess.session_name!r} state={sess.state} "
            f"numbering_source={sess.numbering_source} "
            f"rules={len(sess.rule_changes)} objects={len(sess.object_changes)}"
        )
    print(f"  -> wrote {OUT_DIR / prefix}.{{html,md,json,pdf}}")


async def main() -> None:
    """Create a sample firewall change, generate pending and published evidence reports, and revert."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("TEST_DOMAIN_B", "Domain5")
    tag = uuid.uuid4().hex[:6]
    options = RenderOptions(
        title="Evidence: **RITM-EXAMPLE** — *Firewall Policy Change*",
        header_fields={"RITM": "RITM-EXAMPLE", "Requester": "secops"},
    )

    print(f"[Step 1/5] Capturing baseline revision on {mgmt_name}:{domain}...", flush=True)
    async with ArodonataClient(settings=settings) as client, guarded_session(client, mgmt_name, domains=[domain]):
        print(f"[Step 2/5] Refreshing rulebase cache for {mgmt_name}:{domain}...", flush=True)
        await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")
        packages = await client.get_policy_packages(mgmt_name, domain, cache_mode="cache")
        if not packages or not packages[0].access_layers:
            print(f"No policy package/access layer found in {domain}.")
            return
        layer_name = next(
            (lay.layer_name for lay in packages[0].access_layers if lay.layer_name != "Global"),
            packages[0].access_layers[0].layer_name,
        )

        print(
            f"[Step 3/5] Opening dedicated session on {mgmt_name}:{domain} and staging network, host, "
            f"TCP/1234 service, and rule referencing pre-existing CP_default_Office_Mode_addresses_pool "
            f"and https in {layer_name!r}...",
            flush=True,
        )
        sid, server_ip = await client.create_dedicated_session(
            mgmt_name,
            domain,
            session_name=f"ritm-example-{tag}",
            session_description="Change report evidence example",
        )
        try:
            s_info = await client.api_call(
                mgmt_name,
                "show-session",
                {},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )
            _require_ok(s_info, "show-session", known_sids=(sid,))
            session_uid = str(s_info.data["uid"])

            existing_src_net = "CP_default_Office_Mode_addresses_pool"
            existing_svc = "https"
            src_net_name = f"cr-branch-net-{tag}"
            host_name = f"cr-web-{tag}"
            svc_name = f"cr-tcp-1234-{tag}"
            rule_name = f"cr-allow-web-{tag}"

            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-network",
                    {
                        "name": src_net_name,
                        "subnet4": "203.0.113.0",
                        "mask-length4": 24,
                        "comments": "Remote branch office subnet",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-network",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-host",
                    {"name": host_name, "ipv4-address": "198.51.100.245", "comments": "DMZ web server"},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-host",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-service-tcp",
                    {
                        "name": svc_name,
                        "port": "1234",
                        "comments": "Custom application API port",
                        # TCP/1234 overlaps built-in Check Point `search-agent`; ignore warning in demo
                        "ignore-warnings": True,
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-service-tcp",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-access-rule",
                    {
                        "layer": layer_name,
                        "position": "top",
                        "name": rule_name,
                        "source": [existing_src_net, src_net_name],
                        "destination": host_name,
                        "service": [existing_svc, svc_name],
                        "action": "Accept",
                        "track": {"type": "Log"},
                        "comments": "Allow Office Mode & branch subnet to DMZ web/API (RITM-EXAMPLE)",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-access-rule",
                known_sids=(sid,),
            )

            # 1. Pending session evidence numbered live via OwnedSession
            print("[Step 4/5] Building pending change report via OwnedSession...", flush=True)
            owned = OwnedSession(
                sid=sid,
                server_ip=server_ip,
                session_uid=session_uid,
                mgmt_name=mgmt_name,
                domain=domain,
            )
            pending_scope = SessionScope(
                mgmt_name=mgmt_name,
                domain=domain,
                session_uids=[session_uid],
                owned_sessions=owned,
            )
            pending_bundle = await client.build_change_report(
                [pending_scope],
                formats=("html", "markdown", "json", "pdf"),
                options=options,
            )
            _write_bundle(pending_bundle, "evidence-1-pending")

            # 2. Publish the session and refresh rulebase cache
            print("[Step 5/5] Publishing session and building published change report...", flush=True)
            pub_resp = await client.api_call(
                mgmt_name,
                "publish",
                {},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=True,
            )
            _require_ok(pub_resp, "publish", known_sids=(sid,))
        finally:
            await client.logout_sid(mgmt_name, sid, server_ip=server_ip)

        await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")
        pub_scope = SessionScope(
            mgmt_name=mgmt_name,
            domain=domain,
            session_uids=[session_uid],
        )
        pub_bundle = await client.build_change_report(
            [pub_scope],
            formats=("html", "markdown", "json", "pdf"),
            options=options,
        )
        _write_bundle(pub_bundle, "evidence-2-published")
        print(f"Reverting {mgmt_name}:{domain} to baseline revision...", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/11-otel-tracing.md`)*

# 11 — OpenTelemetry Tracing (`11_otel_tracing.py`)

Demonstrates provider-agnostic OpenTelemetry span instrumentation (`arlogi.otel.setup_tracing` + `ARODONATA_TRACE_MODULES`) and per-span latency analysis from exported JSONL traces.

## Source Code (`examples/11_otel_tracing.py`)

```python title="examples/11_otel_tracing.py"
"""Example 11 — Provider-agnostic OpenTelemetry tracing with per-span timing breakdown.

Run:
    uv run examples/11_otel_tracing.py

Arodonata v2 is a provider-agnostic OpenTelemetry span producer (`opentelemetry-api` +
`arlogi.otel.traced`) and never owns or configures a global `TracerProvider`. When an application
or script configures tracing via `arlogi.otel.setup_tracing()`, all `@traced` methods across
`ArodonataClient`, `DomainSyncCoordinator`, `ObjectService`, `AMgmtClient`, and `ApiTransport`
automatically emit nested spans with sanitized attributes (never leaking SIDs or secrets).
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arlogi.otel import setup_tracing, shutdown_tracing  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402
from arodonata.core.telemetry import set_trace_modules  # noqa: E402

TRACE_DIR = Path(__file__).parent / "_tmp" / "otel_traces"


def _iter_spans(trace_dir: Path) -> Iterator[dict[str, Any]]:
    """Yield every exported span dict across rotated JSONL trace files."""
    for file_path in sorted(trace_dir.glob("*.jsonl")):
        for line in file_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            payload = json.loads(line)
            for resource_span in payload.get("resourceSpans", []):
                for scope_span in resource_span.get("scopeSpans", []):
                    yield from scope_span.get("spans", [])


def _print_span_summary(trace_dir: Path) -> None:
    durations_ms: dict[str, list[float]] = {}
    for span in _iter_spans(trace_dir):
        start = int(span.get("startTimeUnixNano", 0))
        end = int(span.get("endTimeUnixNano", 0))
        durations_ms.setdefault(span.get("name", "?"), []).append(max(end - start, 0) / 1e6)

    if not durations_ms:
        print("  (no spans exported in TRACE_DIR)")
        return

    print(f"\n{'Span Name':<65} {'Count':>6} {'Total ms':>10} {'Avg ms':>10}")
    print("-" * 95)
    for name, values in sorted(durations_ms.items(), key=lambda kv: -sum(kv[1])):
        print(f"  {name:<63} {len(values):>6} {sum(values):>10.1f} {sum(values) / len(values):>10.1f}")


async def main() -> None:
    """Run asset and object refresh with OpenTelemetry JSONL trace export and summarize spans."""
    shutil.rmtree(TRACE_DIR, ignore_errors=True)
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    setup_tracing(service_name="arodonata-example-11", file_dir=TRACE_DIR)
    set_trace_modules({"arodonata": True})

    settings = ArodonataSettings(trace_modules="arodonata:on")
    target_domains = [os.environ["EXAMPLE_DOMAIN"]] if os.getenv("EXAMPLE_DOMAIN") else None
    t0 = time.perf_counter()

    try:
        async with ArodonataClient(settings=settings) as client:
            print("[Step 1/2] Refreshing assets with OpenTelemetry tracing active...", flush=True)
            await client.refresh_assets(domains=target_domains, mode="smart")

            print("[Step 2/2] Refreshing network objects with OpenTelemetry tracing active...", flush=True)
            await client.refresh_objects(domains=target_domains, types=["host", "network"], mode="smart")
    finally:
        shutdown_tracing()

    print(f"\nTotal wall time: {time.perf_counter() - t0:.2f}s")
    _print_span_summary(TRACE_DIR)


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/12-mcp-embedded.md`)*

# 12 — Embedded FastAPI MCP Server (`12_mcp_embedded.py`)

Demonstrates embedding Arodonata's Streamable-HTTP MCP server (`create_mcp_server`, `create_asgi_app`) inside a FastAPI application alongside custom host-defined MCP tools.

## Source Code (`examples/12_mcp_embedded.py`)

```python title="examples/12_mcp_embedded.py"
"""Example 12 — Embedding Arodonata's MCP server inside a FastAPI application (`create_asgi_app`).

Run:
    ACME_HOST_API_KEY="replace-with-strong-secret" uv run examples/12_mcp_embedded.py

Then connect an MCP client to `http://127.0.0.1:8000/mcp`.
Demonstrates:
1. Requiring explicit host credentials (`ACME_HOST_API_KEY`) without hardcoded fallback secrets.
2. Deriving caller principals from the validated credential with constant-time comparison (`hmac.compare_digest`).
3. Wrapping `create_mcp_server(..., auth_mode="host")` in `create_asgi_app` with `cpcrud=False` by default.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

import uvicorn  # noqa: E402
from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings, user_context  # noqa: E402
from arodonata.mcp import ArodonataMCPSettings, create_asgi_app, create_mcp_server  # noqa: E402


def load_host_api_key() -> str:
    """Return the required host bearer token from `ACME_HOST_API_KEY`, failing closed when unset."""
    api_key = os.environ.get("ACME_HOST_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "ACME_HOST_API_KEY environment variable is required to start the embedded MCP server; "
            "refusing to start with a default token."
        )
    return api_key


def derive_principal_from_key(api_key: str) -> str:
    """Derive a stable, non-spoofable caller principal identifier from a validated bearer credential."""
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
    return f"acme-key-{digest}"


def build_app(
    *,
    host_api_key: str | None = None,
    client: ArodonataClient | None = None,
    cpcrud: bool | None = None,
) -> FastAPI:
    """Construct the hardened FastAPI application wrapping Arodonata's host-mode MCP ASGI app."""
    expected_key = load_host_api_key() if host_api_key is None else host_api_key.strip()
    if not expected_key:
        raise RuntimeError("host_api_key must not be empty.")

    eff_client = client if client is not None else ArodonataClient(settings=ArodonataSettings())
    eff_cpcrud = (
        os.environ.get("ACME_ENABLE_CPCRUD", "").strip().lower() in ("1", "true", "yes")
        if cpcrud is None
        else bool(cpcrud)
    )
    mcp_settings = ArodonataMCPSettings(
        server_name="acme-firewall-assistant",
        auth_mode="host",
        port=8000,
        path="/mcp",
        cpcrud=eff_cpcrud,
    )
    mcp_server = create_mcp_server(eff_client, mcp_settings=mcp_settings)

    @mcp_server.tool(
        name="acme_change_ticket",
        description="Look up the ACME change ticket that introduced a firewall rule (demo stub).",
    )
    async def acme_change_ticket(rule_uid: str) -> dict[str, str]:
        """Return a demo change ticket reference for `rule_uid`."""
        return {"rule_uid": rule_uid, "ticket": "CHG-2026-0001"}

    mcp_app = create_asgi_app(eff_client, mcp_server=mcp_server, mcp_settings=mcp_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """Initialize ArodonataClient and the Streamable-HTTP MCP router lifespan."""
        async with eff_client, mcp_app.router.lifespan_context(mcp_app.starlette_app):
            yield

    app = FastAPI(title="ACME Firewall Assistant (Arodonata v2 MCP)", lifespan=lifespan)

    @app.middleware("http")
    async def host_authentication_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Enclosing ASGI host authentication middleware required when `auth_mode='host'` (`I18`)."""
        if request.url.path == "/healthz":
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        provided_token = auth_header[len("Bearer ") :].strip()
        if not provided_token or not hmac.compare_digest(
            provided_token.encode("utf-8"),
            expected_key.encode("utf-8"),
        ):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)

        # Principal is bound strictly from the verified credential; untrusted headers such as X-Client-ID are ignored.
        principal = derive_principal_from_key(expected_key)
        with user_context(user_id=principal, client_id=principal):
            return await call_next(request)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        """Health check endpoint."""
        return {"status": "ok"}

    app.mount("/", mcp_app)
    return app


if __name__ == "__main__":
    uvicorn.run(build_app(), host="127.0.0.1", port=8000)
```


---

*(source: `docs/examples/13-gateway-topology-matching.md`)*

# 13 — Gateway Topology Matching (`13_gateway_topology_matching.py`)

Demonstrates offline and live gateway topology workflows (`refresh_topology`, `get_gateway_topology`, `summarize_gateway_interfaces`, `find_affected_gateways`, `get_topology_diagnostics`, `reconcile_gateway_topology`, and `upsert_topology_annotations`) using replay fixtures.

## Source Code (`examples/13_gateway_topology_matching.py`)

```python title="examples/13_gateway_topology_matching.py"
"""Example 13 — Gateway interface topology caching & affected gateway candidate matching (`get_gateway_topology`, `find_affected_gateways`).

Run:
    uv run examples/13_gateway_topology_matching.py

Demonstrates:
1. Synchronizing and querying the gateway interface topology cache (`arodonata_gateway_topology`) via
   `client.get_gateway_topology(...)`.
2. Summarizing flat topology intervals per gateway interface (`TopologyService.summarize_gateway_interfaces`).
3. Discovering which policy-enforcing gateways (simple gateways, clusters, and VSX Virtual Systems),
   domains, policy packages, and access layers are affected by traffic between `sources` and `destinations`
   via `client.find_affected_gateways(sources, destinations, ...)`, excluding gateways where both endpoints
   reside behind the same interface (`src_interface == dst_interface`).
"""

from __future__ import annotations

import asyncio
import os
import time

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

from arodonata import ArodonataClient, ArodonataSettings, TopologyService  # noqa: E402


async def main() -> None:
    """Inspect cached gateway interface topology and locate candidate gateways for sample traffic flows."""
    settings = ArodonataSettings()
    raw_domain = os.getenv("EXAMPLE_DOMAIN")
    target_domain = raw_domain.strip() if raw_domain and raw_domain.strip() else None
    sample_sources = [
        s.strip() for s in os.getenv("EXAMPLE_FLOW_SOURCES", "10.0.0.0/8, 192.168.0.0/16").split(",") if s.strip()
    ]
    sample_destinations = [
        d.strip() for d in os.getenv("EXAMPLE_FLOW_DESTINATIONS", "172.16.0.0/12, 8.8.8.8").split(",") if d.strip()
    ]
    t0 = time.perf_counter()

    async with ArodonataClient(settings=settings) as client:
        print(
            f"[Step 1/3] Fetching gateway topology entries for domain={target_domain!r} (get_gateway_topology)...",
            flush=True,
        )
        entries = await client.get_gateway_topology(domain=target_domain, cache_mode="smart")
        print(f"  Cached topology intervals: {len(entries)}")

        print("\n[Step 2/3] Summarizing topology per gateway interface...", flush=True)
        summaries = TopologyService.summarize_gateway_interfaces(entries)
        print(f"  Policy-enforcing gateway interfaces: {len(summaries)}")
        for summary in summaries[:10]:
            cidrs_preview = ", ".join(summary.cidrs_and_ranges[:4])
            if len(summary.cidrs_and_ranges) > 4:
                cidrs_preview += f", ... (+{len(summary.cidrs_and_ranges) - 4} more)"
            dmz_tag = " [DMZ]" if summary.leads_to_dmz else ""
            print(
                f"  - {summary.gateway_asset_id} :: {summary.interface_name} "
                f"({summary.topology_zone}{dmz_tag}, sources={summary.source_types}): {cidrs_preview}"
            )

        print(
            f"\n[Step 3/3] Finding affected gateways for sources={sample_sources} -> destinations={sample_destinations}...",
            flush=True,
        )
        candidates = await client.find_affected_gateways(
            sources=sample_sources,
            destinations=sample_destinations,
            domain=target_domain,
            cache_mode="cache",
        )
        print(f"  Affected policy-enforcing gateways found: {len(candidates)}")
        for cand in candidates:
            print(
                f"  * {cand.gateway_asset_id} ({cand.gateway_type}, ip={cand.ipv4_address}) "
                f"policy={cand.installed_access_policy!r} packages={cand.policy_packages} layers={cand.access_layers}"
            )
            for flow in cand.matched_flows[:5]:
                print(
                    f"      {flow.source_query} ({flow.src_interface} [{flow.src_topology_zone}: {flow.src_matched_cidr}]) "
                    f"-> {flow.destination_query} ({flow.dst_interface} [{flow.dst_topology_zone}: {flow.dst_matched_cidr}]) "
                    f"[{flow.match_type}]"
                )

    print(f"\nCompleted in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
```


---

*(source: `docs/examples/14-ipv6-and-dual-stack.md`)*

# 14 — IPv6 & Dual-Stack Automation (`14_ipv6_and_dual_stack.py`)

Demonstrates offline (`--mock`) and live guarded Check Point IPv6 / dual-stack workflows: IPv6 and ICMPv6 shorthand parsing (`parse_object_expression`, `parse_service_expression`), CPCRUD creation of IPv6 `host`/`network`/`address-range`/`group`/`service-icmp6`/access-rule entities, RFC-5952 compressed vs. expanded IPv6 conflict detection, complementary IPv4->dual-stack host upgrade, AF-isolated `search_objects`, `query_objects(ip_subnet=...)`, local `filter_rulebase` (`src:...` and `svc:icmp6/128`), and compensating `inverse()` rollback.

## Source Code (`examples/14_ipv6_and_dual_stack.py`)

```python title="examples/14_ipv6_and_dual_stack.py"
"""Example 14 — End-to-end IPv6 and dual-stack automation (shorthand, CPCRUD, search, query, and rulebase filter).

Run offline against the built-in Check Point replay emulator:
    uv run examples/14_ipv6_and_dual_stack.py --mock

Run live against a Check Point IPv6 lab (auto-reverted via `guarded_session`):
    ARODONATA_LAB=ipv6 uv run examples/14_ipv6_and_dual_stack.py

Demonstrates:
1. Offline IPv6/ICMPv6 shorthand parsing (`parse_object_expression`, `parse_service_expression`)
   and JSON Schema validation (`client.cpcrud.validate`).
2. Declarative CPCRUD Pass 1 creation of IPv6 `host`, `network`, `address-range`, `group`,
   `service-icmp6`, IPv4 host, and an IPv6 access rule referencing `service-icmp6`.
3. Declarative CPCRUD Pass 2 RFC-5952 IPv6 canonical conflict detection (reusing compressed
   `2001:db8:cafe::10` when expanded `2001:0db8:cafe:0000:0000:0000:0000:0010` is requested) and
   complementary address-family dual-stack host upgrade (adding `ipv6-address` to an IPv4 host).
4. Forced cache refresh (`service-icmp6` included automatically), AF-isolated IPv6/IPv4
   `search_objects`, progressive disclosure (`describe_objects`, `query_objects`), and local
   rulebase filtering (`filter_rulebase` on `src:2001:db8:cafe::10` and `svc:icmp6/128`).
5. Compensating `client.cpcrud.inverse()` rollback and crash-safe `_session_guard.guarded_session`.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import (  # noqa: E402
    ArodonataClient,
    ArodonataSettings,
    parse_object_expression,
    parse_service_expression,
)


def _load_live_env() -> None:
    """Load env files with caller env > `.env.lab.<ARODONATA_LAB>` > `.env.secrets` > `.env.lib` > `.env.test`."""
    caller_pinned = {k: v for k, v in os.environ.items() if k != "ARODONATA_LAB"}
    explicit_lab = os.environ.get("ARODONATA_LAB")
    load_dotenv(".env.test", override=False)
    load_dotenv(".env.secrets", override=True)
    lab = (explicit_lab if explicit_lab is not None else os.environ.get("ARODONATA_LAB", "")).strip()
    if lab:
        load_dotenv(f".env.lab.{lab}", override=True)
    else:
        load_dotenv(".env.lib", override=False)
    os.environ.update(caller_pinned)
    if lab:
        os.environ["ARODONATA_LAB"] = lab


def _verify_shorthand_expressions() -> dict[str, Any]:
    """Parse IPv6 and ICMPv6 shorthand expressions offline to verify normalized CPCRUD dicts."""
    parsed = {
        "host_v6": parse_object_expression("2001:db8:cafe::10"),
        "net_v6": parse_object_expression("2001:db8:cafe::/48"),
        "range_v6": parse_object_expression("2001:db8:cafe::100-2001:db8:cafe::1ff"),
        "custom_host_v6": parse_object_expression("CustomV6Host:2001:db8:cafe::20"),
        "icmp6_echo": parse_service_expression("icmp6/128/0"),
        "custom_icmp6": parse_service_expression("MyPing6:icmp6/128/0"),
    }
    assert parsed["host_v6"]["type"] == "host"
    assert parsed["net_v6"]["subnet6"] == "2001:db8:cafe::" and parsed["net_v6"]["mask-length6"] == 48
    assert parsed["range_v6"]["type"] == "address-range"
    assert parsed["custom_host_v6"]["name"] == "CustomV6Host"
    assert parsed["icmp6_echo"]["type"] == "service-icmp6" and parsed["icmp6_echo"]["icmp-type"] == 128
    assert parsed["custom_icmp6"]["name"] == "MyPing6"
    return parsed


async def _execute_ipv6_workflow(client: ArodonataClient, mgmt_name: str, domain: str) -> dict[str, Any]:
    """Run the 5-step IPv6 & dual-stack workflow against `client` inside `(mgmt_name, domain)`."""
    print(f"[Step 1/5] Verifying IPv6/ICMPv6 shorthand parsing & discovering policy layer on {mgmt_name}:{domain}...")
    shorthand = _verify_shorthand_expressions()
    print(
        "  Parsed shorthands: "
        f"host={shorthand['host_v6']['name']}, "
        f"net={shorthand['net_v6']['name']}, "
        f"range={shorthand['range_v6']['name']}, "
        f"service={shorthand['icmp6_echo']['name']}"
    )

    packages = await client.get_policy_packages(mgmt_name, domain, cache_mode="force")
    layer_name = "Network"
    for pkg in packages:
        if pkg.access_layers:
            layer_name = pkg.access_layers[0].layer_name
            break
    print(f"  Using target access layer: {layer_name!r}")

    pass1_template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": mgmt_name,
        "domain": domain,
        "objects": [
            {"type": "host", "name": "Demo_V6_App", "ipv6-address": "2001:db8:cafe::10", "comments": "IPv6 app host"},
            {"type": "network", "name": "Demo_V6_Net", "subnet6": "2001:db8:cafe::", "mask-length6": 48},
            {
                "type": "address-range",
                "name": "Demo_V6_Range",
                "ipv6-address-first": "2001:db8:cafe::100",
                "ipv6-address-last": "2001:db8:cafe::1ff",
            },
            {
                "type": "host",
                "name": "Demo_DualStack_Web",
                "ipv4-address": "198.51.100.42",
                "comments": "Initial IPv4 web host",
            },
        ],
        "services": [
            {"type": "service-icmp6", "name": "Demo_ICMP6_Echo", "icmp-type": 128, "icmp-code": 0},
        ],
        "groups": [
            {"type": "group", "name": "Demo_V6_Group", "members": ["Demo_V6_App", "Demo_V6_Net"]},
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": layer_name,
                "position": "top",
                "name": "Demo_Allow_IPv6_ICMP6",
                "source": ["Demo_V6_Group"],
                "destination": ["Demo_V6_Range"],
                "service": ["Demo_ICMP6_Echo"],
                "rule_action": "Accept",
                "comments": "Example 14 IPv6 ICMPv6 rule",
            },
        ],
    }

    val_errors = client.cpcrud.validate(pass1_template)
    assert not val_errors, f"Pass 1 template validation failed: {val_errors}"

    print("\n[Step 2/5] Pass 1 CPCRUD plan/apply (IPv6 objects, service-icmp6, group, access rule)...")
    pass1_plan = await client.cpcrud.plan(pass1_template)
    pass1_report = await client.cpcrud.apply(pass1_plan, session_name="example-14-ipv6-pass1")
    assert pass1_report.success, f"Pass 1 apply failed: {pass1_report}"
    for r in pass1_report.results:
        print(f"  pass1: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")

    print("\n[Step 3/5] Pass 2 CPCRUD (RFC-5952 expanded IPv6 reuse + dual-stack IPv4->IPv4+IPv6 upgrade)...")
    pass2_template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": mgmt_name,
        "domain": domain,
        "on_ip_conflict": "reuse",
        "on_name_conflict": "update",
        "objects": [
            {
                "type": "host",
                "name": "Alias_Expanded_V6",
                "ipv6-address": "2001:0db8:cafe:0000:0000:0000:0000:0010",
            },
            {
                "type": "host",
                "name": "Demo_DualStack_Web",
                "ipv4-address": "198.51.100.42",
                "ipv6-address": "2001:db8:cafe::42",
                "comments": "Upgraded dual-stack web host",
            },
        ],
    }
    pass2_plan = await client.cpcrud.plan(pass2_template)
    pass2_report = await client.cpcrud.apply(pass2_plan, session_name="example-14-ipv6-pass2")
    assert pass2_report.success, f"Pass 2 apply failed: {pass2_report}"
    pass2_outcomes = {act.name: act.outcome.value for act in pass2_plan.actions}
    for r in pass2_report.results:
        print(f"  pass2: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")

    print("\n[Step 4/5] Refreshing cache and running AF-isolated search, query_objects, and filter_rulebase...")
    await client.refresh_objects(
        mgmt_name=mgmt_name,
        domains=[domain],
        types=["host", "network", "address-range", "group"],
        mode="force",
    )
    await client.refresh_services(mgmt_name=mgmt_name, domains=[domain], mode="force")
    await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")

    search_v6 = await client.search_objects(
        "2001:0db8:cafe::10, 2001:db8:cafe::/48",
        mgmt_name=mgmt_name,
        domains=[domain],
        cache_mode="cache",
        max_depth=2,
    )
    matched_v6_names = sorted({m.name for m in search_v6.matches})
    group_names = sorted(
        {node.name for nodes in search_v6.memberships.values() for node in nodes},
    )
    print(f"  search_objects(IPv6): matches={matched_v6_names}, parent_groups={group_names}")

    search_v4 = await client.search_objects(
        "198.51.100.42",
        mgmt_name=mgmt_name,
        domains=[domain],
        cache_mode="cache",
        max_depth=1,
    )
    matched_v4_names = sorted({m.name for m in search_v4.matches})
    print(f"  search_objects(IPv4): matches={matched_v4_names} (AF-isolated)")
    assert "Demo_DualStack_Web" in matched_v4_names and "Demo_V6_App" not in matched_v4_names

    desc = await client.describe_objects(mgmt_name=mgmt_name, domain_name=domain, include_global=False)
    for field_name in ("ipv6_address", "subnet6", "mask_length6"):
        assert field_name in desc["filterable_fields"], f"Missing {field_name} in describe_objects()"

    q_res = await client.query_objects(
        mgmt_name=mgmt_name,
        domain_name=domain,
        ip_subnet="2001:db8:cafe::/48",
        group_by=["type"],
        aggregate="count",
        cache_mode="cache",
    )
    query_counts = {row["type"]: row["count"] for row in q_res.get("groups", [])}
    print(f"  query_objects(ip_subnet='2001:db8:cafe::/48'): total={q_res['total']}, by_type={query_counts}")

    src_rules = await client.filter_rulebase(
        mgmt_name,
        domain,
        layer=layer_name,
        filter_query="src:2001:db8:cafe::10",
        cache_mode="cache",
    )
    icmp6_rules = await client.filter_rulebase(
        mgmt_name,
        domain,
        layer=layer_name,
        filter_query="svc:icmp6/128",
        cache_mode="cache",
    )
    src_hits = [r.name for r in src_rules.rules]
    icmp6_hits = [r.name for r in icmp6_rules.rules]
    print(f"  filter_rulebase(src:2001:db8:cafe::10): {src_hits}")
    print(f"  filter_rulebase(svc:icmp6/128):        {icmp6_hits}")

    print("\n[Step 5/5] Applying compensating inverse rollback (Pass 2 -> Pass 1)...")
    inverse_deleted = 0
    for label, p, rep in (("pass2", pass2_plan, pass2_report), ("pass1", pass1_plan, pass1_report)):
        inv_tmpl = client.cpcrud.inverse(p, rep)
        inv_err = client.cpcrud.validate(inv_tmpl)
        assert not inv_err, f"Inverse {label} schema validation failed: {inv_err}"
        inv_plan = await client.cpcrud.plan(inv_tmpl)
        inv_rep = await client.cpcrud.apply(inv_plan, session_name=f"example-14-inverse-{label}")
        assert inv_rep.success, f"Inverse {label} apply failed: {inv_rep}"
        inverse_deleted += inv_rep.deleted_count
        print(
            f"  inverse {label}: updated={inv_rep.updated_count} "
            f"recreated={inv_rep.created_count} deleted={inv_rep.deleted_count}"
        )

    return {
        "mgmt_name": mgmt_name,
        "domain": domain,
        "layer": layer_name,
        "pass1_created": pass1_report.created_count,
        "pass2_outcomes": pass2_outcomes,
        "search_matched_names": matched_v6_names,
        "search_parent_groups": group_names,
        "search_v4_matched_names": matched_v4_names,
        "query_counts": query_counts,
        "rule_filter_src_hits": src_hits,
        "rule_filter_icmp6_hits": icmp6_hits,
        "inverse_deleted": inverse_deleted,
    }


async def run_ipv6_demo(*, use_mock: bool = False) -> dict[str, Any]:
    """Execute Example 14 in offline `--mock` mode or guarded live lab mode and return summary metrics."""
    if use_mock:
        from arodonata.testing import FileReplayApiMock

        mgmt_name = "mds"
        domain = "Branch"
        settings = ArodonataSettings(
            mgmt_name=mgmt_name,
            mgmt_ip="127.0.0.1",
            api_key="offline-replay-placeholder",
            database_url="sqlite+aiosqlite:///:memory:",
        )
        api_mock = FileReplayApiMock()
        async with ArodonataClient(settings=settings, api=api_mock) as client:
            summary = await _execute_ipv6_workflow(client, mgmt_name, domain)
            summary["mode"] = "mock"
            return summary

    _load_live_env()
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")

    async with ArodonataClient(settings=settings) as client, guarded_session(client, mgmt_name, domains=[domain]):
        summary = await _execute_ipv6_workflow(client, mgmt_name, domain)
        summary["mode"] = "live"
        return summary


def main() -> None:
    """CLI entry point supporting `--mock` (offline emulator) and live Check Point lab execution."""
    parser = argparse.ArgumentParser(description="Arodonata v2 IPv6 and dual-stack automation example.")
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run offline against FileReplayApiMock and an in-memory SQLite cache.",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    summary = asyncio.run(run_ipv6_demo(use_mock=args.mock))
    print(f"\nCompleted Example 14 ({summary['mode']}) cleanly.")


if __name__ == "__main__":
    main()
```


---

### Helper used by mutating lab examples: `examples/_session_guard.py`

```python
"""Crash-safe session baseline guard for Arodonata v2 examples.

Snapshots the target domain(s)' last-published session before running example code and reverts
back to it afterward so examples leave the lab exactly as they found it. The baseline is
persisted to ``examples/_tmp/session_guard_state.json`` so that if a run crashes before its own
revert, the *next* run recovers by restoring that same recorded baseline first rather than
snapshotting an already-drifted state.

Baseline capture and restore fail closed (REQ-ITEST-025 / SCN-ITEST-025-3): an unsuccessful
``show-last-published-session``, a non-object payload, or a missing/empty ``uid`` aborts before
any state is persisted or example code runs, and recovery state is never unlinked without a
valid baseline. A deterministically refused legacy baseline (empty ``uid`` entry) is quarantined
by renaming it aside – never deleted – so the next run captures a fresh baseline instead of
deadlocking on the corrupt record.

Library usage (scripted, e.g. ``08_cpcrud_operations.py``):
    from _session_guard import guarded_session

    async with guarded_session(client, mgmt_name, domains=["Domain4"]):
        ...  # apply templates, publish, etc.

Manual CLI usage (ad-hoc live testing):
    uv run examples/_session_guard.py [mgmt_ip] [domain ...]   # 1st call: saves baseline
    ... do manual testing ...
    uv run examples/_session_guard.py [mgmt_ip] [domain ...]   # 2nd call: reverts to baseline
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import secrets
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from arodonata import ArodonataClient, ArodonataSettings, ServerIdentityError

log = logging.getLogger(__name__)

STATE_FILE = Path(__file__).parent / "_tmp" / "session_guard_state.json"
STATE_VERSION = 1


class BaselineRestoreRefused(RuntimeError):
    """Raised when a baseline entry is deterministically unusable (e.g. empty ``uid``).

    Recovery call sites quarantine the state file aside on this refusal instead of unlinking it,
    so a corrupt legacy baseline cannot wedge every future guarded run.
    """


def _ensure_state_dir(state_file: Path) -> Path:
    """Create and tighten `state_file.parent` (`0700`) while refusing symlinks."""
    state_dir = state_file.parent
    if state_dir.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard directory: {state_dir}")
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    if state_file.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard state file: {state_file}")
    return state_dir


@contextmanager
def _acquire_guard_lock(state_file: Path) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock alongside `state_file`."""
    state_dir = _ensure_state_dir(state_file)
    lock_path = state_dir / f"{state_file.stem}.lock"
    if lock_path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    os.chmod(lock_path, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.lseek(fd, 0, os.SEEK_SET)
            holder = os.read(fd, 64).decode("utf-8", errors="replace").strip() or "unknown"
            raise RuntimeError(
                f"Another session guard run is already active on {state_file} (holder_pid={holder})."
            ) from exc
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        os.fsync(fd)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_state_file(
    mgmt_name: str,
    domains: list[str],
    baseline: dict[str, dict[str, Any]],
) -> None:
    """Persist scope-tagged baseline state atomically (`0600` temp file + `os.replace`) for crash recovery."""
    payload = {
        "version": STATE_VERSION,
        "mgmt_name": mgmt_name,
        "domains": sorted(domains),
        "pid": os.getpid(),
        "baseline": baseline,
    }
    state_dir = _ensure_state_dir(STATE_FILE)
    encoded = json.dumps(payload, indent=2).encode("utf-8")
    tmp_path = state_dir / f".{STATE_FILE.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        try:
            view = memoryview(encoded)
            written = 0
            while written < len(encoded):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, STATE_FILE)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _load_and_validate_state(
    mgmt_name: str,
    domains: list[str],
) -> dict[str, dict[str, Any]]:
    """Read and validate the persisted recovery scope before restoring, failing closed on corruption."""
    if STATE_FILE.is_symlink():
        raise RuntimeError(f"Refusing to read symlinked session guard state file: {STATE_FILE}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(STATE_FILE, flags)
    try:
        chunks: list[bytes] = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        raw_text = b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Corrupt session guard state file {STATE_FILE}: {exc}. "
            "Inspect or remove the file manually before continuing."
        ) from exc
    if (
        not isinstance(raw, dict)
        or raw.get("version") != STATE_VERSION
        or not isinstance(raw.get("mgmt_name"), str)
        or not isinstance(raw.get("domains"), list)
        or not isinstance(raw.get("baseline"), dict)
    ):
        raise RuntimeError(
            f"Refusing to restore untagged or legacy session guard state file {STATE_FILE}: "
            "missing required scope metadata ('version', 'mgmt_name', 'domains', 'baseline'). "
            "Inspect or remove the file manually before continuing."
        )

    recorded_mgmt = raw["mgmt_name"]
    recorded_domains = sorted(str(d) for d in raw["domains"])
    requested_domains = sorted(domains)
    if recorded_mgmt != mgmt_name or recorded_domains != requested_domains:
        raise RuntimeError(
            f"Refusing to restore session guard state file {STATE_FILE}: "
            f"recorded scope (mgmt_name={recorded_mgmt!r}, domains={recorded_domains}) "
            f"does not match requested scope (mgmt_name={mgmt_name!r}, domains={requested_domains})."
        )
    return raw["baseline"]


def _quarantine_state_file(reason: str) -> Path:
    """Rename ``STATE_FILE`` aside (never unlink) so a refused legacy baseline cannot wedge recovery.

    The quarantined file preserves forensic content for manual inspection; the next run starts
    from a fresh fail-closed baseline capture (REQ-ITEST-025 / SCN-ITEST-025-3).
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    quarantined = STATE_FILE.with_name(f"{STATE_FILE.stem}.failed-{stamp}-{os.getpid()}{STATE_FILE.suffix}")
    STATE_FILE.replace(quarantined)
    log.error("Quarantined unusable session guard state file to %s (%s)", quarantined, reason)
    return quarantined


async def _last_published_session(client: ArodonataClient, mgmt_name: str, domain: str) -> dict[str, Any]:
    """Query ``show-last-published-session`` for ``(mgmt_name, domain)``, failing closed on unusable results.

    Raises ``RuntimeError`` when the call is unsuccessful, the payload is not a JSON object, or the
    ``uid`` is missing/empty, so guarded work never starts without a valid baseline
    (REQ-ITEST-025 / SCN-ITEST-025-3).
    """
    result = await client.api_call(mgmt_name, "show-last-published-session", {}, domain=domain)
    if not result.success:
        raise RuntimeError(
            f"show-last-published-session failed for domain {domain!r} on {mgmt_name!r}: "
            f"{result.error_message} (code={result.error_code}); "
            "refusing to run guarded work without a valid baseline."
        )
    if not isinstance(result.data, dict):
        raise RuntimeError(
            f"show-last-published-session returned a non-object payload for domain {domain!r} on "
            f"{mgmt_name!r} ({type(result.data).__name__}); refusing to run guarded work without a valid baseline."
        )
    uid = str(result.data.get("uid") or "")
    if not uid:
        raise RuntimeError(
            f"show-last-published-session for domain {domain!r} on {mgmt_name!r} lacks a non-empty uid; "
            "refusing to run guarded work without a valid baseline."
        )
    return {
        "uid": uid,
        "name": str(result.data.get("name") or ""),
        "publish_time": result.data.get("publish-time") or "",
    }


async def _discard_open_sessions(client: ArodonataClient, mgmt_name: str, domain: str) -> None:
    """Discard unpublished sessions holding changes or locks that would block ``revert-to-revision``."""
    result = await client.api_call(
        mgmt_name,
        "show-sessions",
        {"details-level": "full", "limit": 200},
        domain=domain,
    )
    if not result.success or not isinstance(result.data, dict):
        return
    objs = result.data.get("objects")
    if not isinstance(objs, list):
        return
    dirty_uids: list[str] = []
    for sess in objs:
        if not isinstance(sess, dict) or sess.get("state") == "published":
            continue
        uid = str(sess.get("uid") or "")
        changes = int(sess.get("changes") or 0)
        locks = int(sess.get("locks") or 0)
        if not uid or (changes == 0 and locks == 0):
            continue
        dirty_uids.append(uid)

    if not dirty_uids:
        return

    sid, server_ip = await client.create_dedicated_session(
        mgmt_name,
        domain,
        session_name="cp-guard-discard",
    )
    # Resolve the guard's own session uid so the sweep never discards its own session: a listed
    # `uid` can never equal the raw SID (different identifier spaces), so the former
    # `uid == sid` comparison was dead code (REQ-ITEST-027 / SCN-ITEST-027-1).
    own_uid = ""
    # The uid lookup lives inside the logout-protected try below: a cancellation (or any
    # interrupt) during `show-session` must still reach `finally: logout_sid()` so the guard
    # session never leaks open on the lab server (REQ-ITEST-027 / SCN-ITEST-027-1).
    try:
        try:
            own = await client.api_call(mgmt_name, "show-session", {}, domain=domain, sid=sid, server_ip=server_ip)
            if own.success and isinstance(own.data, dict):
                own_uid = str(own.data.get("uid") or "")
        except ServerIdentityError:
            raise
        except Exception:
            own_uid = ""
        if not own_uid:
            # Fail-safe: without a resolvable uid we rely on the zero-changes/zero-locks filter only.
            log.warning("[%s] guard session uid unresolved; relying on the changes/locks filter only", domain)
        for uid in dirty_uids:
            if own_uid and uid == own_uid:
                continue
            disc = await client.api_call(
                mgmt_name,
                "discard",
                {"uid": uid},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )
            if disc.success:
                log.info("[%s] discarded stale session uid=%.8s", domain, uid)
            else:
                log.warning("[%s] could not discard uid=%.8s: %s", domain, uid, disc.error_message)
    finally:
        await client.logout_sid(mgmt_name, sid, server_ip=server_ip)


async def _restore_to_baseline(
    client: ArodonataClient,
    mgmt_name: str,
    baseline: dict[str, dict[str, Any]],
) -> list[str]:
    """Revert every domain whose last-published revision drifted from ``baseline``.

    Raises ``BaselineRestoreRefused`` on a baseline entry without a usable ``uid`` instead of
    silently skipping it, so callers can quarantine the unusable record (REQ-ITEST-025 /
    SCN-ITEST-025-3). Transient ``_last_published_session`` capture failures propagate as plain
    ``RuntimeError`` without quarantine: recovery state is preserved and the next run retries.
    """
    reverted: list[str] = []
    for domain, rev in baseline.items():
        target_uid = str(rev.get("uid") or "")
        if not target_uid:
            raise BaselineRestoreRefused(
                f"Baseline entry for domain {domain!r} lacks a non-empty uid; "
                "refusing to restore without a valid baseline."
            )
        await _discard_open_sessions(client, mgmt_name, domain)
        current = await _last_published_session(client, mgmt_name, domain)
        if current["uid"] == target_uid:
            continue

        sid, server_ip = await client.create_dedicated_session(
            mgmt_name,
            domain,
            session_name="cp-guard-revert",
        )
        try:
            result = await client.api_call(
                mgmt_name,
                "revert-to-revision",
                {"to-session": target_uid},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=True,
            )
        finally:
            await client.logout_sid(mgmt_name, sid, server_ip=server_ip)
        if not result.success:
            err_msg = (result.error_message or "").lower()
            if result.error_code == "err_validation_failed" and "current revision" in err_msg:
                continue
            raise RuntimeError(
                f"revert-to-revision failed for domain {domain!r}: {result.error_message} (code={result.error_code})"
            )
        client.invalidate_domain(mgmt_name, domain)
        log.warning("[%s] reverted to baseline %r (uid=%.8s)", domain, rev.get("name"), target_uid)
        reverted.append(domain)
    return reverted


@asynccontextmanager
async def guarded_session(
    client: ArodonataClient,
    mgmt_name: str,
    domains: list[str],
) -> AsyncIterator[dict[str, dict[str, Any]]]:
    """Snapshot ``domains`` before running work and revert back to baseline on exit."""
    with _acquire_guard_lock(STATE_FILE):
        if STATE_FILE.exists() or STATE_FILE.is_symlink():
            recovered_baseline = _load_and_validate_state(mgmt_name, domains)
            log.warning(
                "Recovered baseline from previous unclean run (%s) -- restoring before continuing.",
                STATE_FILE,
            )
            try:
                await _restore_to_baseline(client, mgmt_name, recovered_baseline)
            except BaselineRestoreRefused as exc:
                quarantined = _quarantine_state_file(str(exc))
                raise BaselineRestoreRefused(
                    f"{exc} Quarantined unusable recovery state to {quarantined}; "
                    "the next run will capture a fresh fail-closed baseline."
                ) from exc
            baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
            _write_state_file(mgmt_name, domains, baseline)
        else:
            baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
            _write_state_file(mgmt_name, domains, baseline)

        try:
            yield baseline
        finally:
            reverted = await _restore_to_baseline(client, mgmt_name, baseline)
            log.warning("Reverted domains to baseline: %s", reverted or "none (no drift)")
            STATE_FILE.unlink(missing_ok=True)


async def _main() -> None:
    from dotenv import load_dotenv

    load_dotenv(".env.test", override=True)
    load_dotenv(".env.lib", override=True)
    load_dotenv(".env.secrets", override=True)
    if os.environ.get("ARODONATA_LAB"):
        load_dotenv(f".env.lab.{os.environ['ARODONATA_LAB']}", override=True)
    logging.basicConfig(level=logging.WARNING)

    settings = ArodonataSettings()
    mgmt_name = sys.argv[1] if len(sys.argv) > 1 else settings.mgmt_names[0]
    domains = sys.argv[2:] or [os.environ.get("EXAMPLE_DOMAIN") or os.environ.get("TEST_DOMAIN_A", "Domain4")]

    with _acquire_guard_lock(STATE_FILE):
        async with ArodonataClient(settings=settings) as client:
            if STATE_FILE.exists() or STATE_FILE.is_symlink():
                baseline = _load_and_validate_state(mgmt_name, domains)
                print(f"Found saved baseline in {STATE_FILE} -- reverting {list(baseline)} to it now.")
                try:
                    reverted = await _restore_to_baseline(client, mgmt_name, baseline)
                except BaselineRestoreRefused as exc:
                    quarantined = _quarantine_state_file(str(exc))
                    raise BaselineRestoreRefused(
                        f"{exc} Quarantined unusable recovery state to {quarantined}; "
                        "the next run will capture a fresh fail-closed baseline."
                    ) from exc
                print(f"Reverted domains: {reverted or 'none (no drift)'}")
                STATE_FILE.unlink(missing_ok=True)
                print("Baseline file removed. Guard cycle complete.")
            else:
                baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
                _write_state_file(mgmt_name, domains, baseline)
                print(f"Saved baseline for {list(baseline)} to {STATE_FILE}.")
                print("Do your manual work now, then re-run this script (same args) to revert.")


if __name__ == "__main__":
    asyncio.run(_main())
```