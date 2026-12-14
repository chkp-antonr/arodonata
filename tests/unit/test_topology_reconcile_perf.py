"""Deterministic performance, scaling, executor offload, and <= 700 LOC tests (`SCN-TOPO-041-2`)."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import sys
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

import arodonata.core.services.topology._shared as topo_shared
from arodonata.core.config import ArodonataSettings, TopologyConfidenceWeights
from arodonata.core.models.assets import Asset
from arodonata.core.models.rulebase import DomainRulebaseSnapshot
from arodonata.core.models.topology import GatewayCliResult, GatewayTopologyEntry
from arodonata.core.services.topology import reconciler, route_collection
from arodonata.core.services.topology._interval_index import ContainingIntervalIndex


def _is_under_coverage() -> bool:
    return (
        (sys.gettrace() is not None)
        or (hasattr(sys, "monitoring") and sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID) is not None)
        or bool(os.environ.get("COV_CORE_SOURCE"))
    )


def _make_v4_entry(
    *,
    gw_uid: str = "gw-perf",
    gw_name: str = "gw-perf",
    if_name: str,
    lo: int,
    hi: int,
    source_type: str,
    zone: str = "internal",
) -> GatewayTopologyEntry:
    return GatewayTopologyEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid=gw_uid,
        gateway_name=gw_name,
        gateway_type="simple-gateway",
        interface_name=if_name,
        ip_version=4,
        topology_zone=zone,  # type: ignore[arg-type]
        source_type=source_type,  # type: ignore[arg-type]
        cidr_or_range=f"{ipaddress.IPv4Address(lo)}/24"
        if hi - lo == 255
        else f"{ipaddress.IPv4Address(lo)}-{ipaddress.IPv4Address(hi)}",
        ip_first_int=lo,
        ip_last_int=hi,
    )


class _PerfStubCache:
    def __init__(self, assets: list[Asset], entries: list[GatewayTopologyEntry]) -> None:
        self._assets = assets
        self._entries = entries

    async def get_gateway_topology(self, **_kw: Any) -> list[GatewayTopologyEntry]:
        return list(self._entries)

    async def get_topology_network_exclusions(self, **_kw: Any) -> list[Any]:
        return []

    async def get_assets(self, **_kw: Any) -> list[Asset]:
        return list(self._assets)

    async def get_topology_annotations(self, **_kw: Any) -> list[Any]:
        return []

    async def get_sync_state(self, **_kw: Any) -> list[Any]:
        return []


@pytest.mark.spec("SCN-TOPO-041-2")
async def test_reconcile_2000_static_x_5000_live_routes_sub_second_and_sub_quadratic() -> None:
    """Reconciling 2,000 static x 5,000 live routes completes sub-second with sub-quadratic tree visits."""
    gw = Asset(mgmt_name="mds1", domain_name="Corp", uid="gw-perf", name="gw-perf", type="simple-gateway")
    base = int(ipaddress.IPv4Address("10.0.0.0"))

    entries: list[GatewayTopologyEntry] = []
    # Include adversarial 0.0.0.0/0 and /8 supernets on eth9 to prove tree pruning stays O((k+1) log R)
    entries.append(
        GatewayTopologyEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            gateway_uid="gw-perf",
            gateway_name="gw-perf",
            gateway_type="simple-gateway",
            interface_name="eth9",
            ip_version=4,
            topology_zone="internal",
            source_type="bgp_route",
            cidr_or_range="0.0.0.0/0",
            ip_first_int=0,
            ip_last_int=(1 << 32) - 1,
        )
    )
    for i in range(2000):
        lo = base + i * 256
        entries.append(_make_v4_entry(if_name=f"eth{i % 4}", lo=lo, hi=lo + 255, source_type="interface_specific"))
    for j in range(4999):
        lo = base + j * 256
        entries.append(_make_v4_entry(if_name=f"eth{j % 4}", lo=lo, hi=lo + 255, source_type="gaia_static_route"))

    cache = _PerfStubCache([gw], entries)
    t0 = time.perf_counter()
    report = await reconciler.reconcile_gateway_topology(
        cache=cache,  # type: ignore[arg-type]
        rulebase_refresh=None,
        weights=TopologyConfidenceWeights(),
        refresh_topology_fn=AsyncMock(),
        collect_routes_fn=AsyncMock(),
        cache_mode="cache",
    )
    elapsed = time.perf_counter() - t0
    limit = 2.5 if _is_under_coverage() else 0.5
    assert elapsed < limit, f"2000x5000 reconcile took {elapsed:.3f}s (limit {limit}s)"
    assert report.gateway_count == 1

    # Deterministic scaling check (1x vs 4x) via ContainingIntervalIndex.total_visits
    def _measure_visits(s_cnt: int, r_cnt: int) -> int:
        route_by_if: dict[str, list[GatewayTopologyEntry]] = defaultdict(list)
        route_by_if["eth9"].append(entries[0])  # 0.0.0.0/0 supernet
        for j in range(r_cnt - 1):
            lo = base + j * 256
            ifn = f"eth{j % 4}"
            route_by_if[ifn].append(_make_v4_entry(if_name=ifn, lo=lo, hi=lo + 255, source_type="gaia_static_route"))
        c_idx = ContainingIntervalIndex.from_grouped_entries(route_by_if)
        for i in range(s_cnt):
            lo = base + (r_cnt + i) * 256
            c_idx.query_containing(4, lo, lo + 255, exclude_interface="eth0")
        return c_idx.total_visits

    visits_1x = _measure_visits(250, 500)
    visits_4x = _measure_visits(1000, 2000)
    assert visits_4x < visits_1x * 6.0, f"Expected sub-quadratic scaling: 1x={visits_1x}, 4x={visits_4x}"


@pytest.mark.spec("SCN-TOPO-041-2")
async def test_lazy_executor_aggregate_reconcile_and_route_collection_offload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Executor is created lazily (never at import) and offloads aggregate >=256 entries and >=32768-char stdout."""
    # Reset module executor to verify lazy creation semantics cleanly and avoid thread leaks
    monkeypatch.setattr(topo_shared, "_TOPOLOGY_EXECUTOR", None)
    assert topo_shared._TOPOLOGY_EXECUTOR is None

    try:
        offload_calls: list[str] = []
        orig_runner = topo_shared.run_in_topology_executor

        async def _spy_runner(fn: Any, *args: Any, **kwargs: Any) -> Any:
            offload_calls.append(getattr(fn, "__name__", repr(fn)))
            return await orig_runner(fn, *args, **kwargs)

        monkeypatch.setattr(reconciler, "run_in_topology_executor", _spy_runner)
        monkeypatch.setattr(route_collection, "run_in_topology_executor", _spy_runner)

        # 1. Many small gateways (< 256 entries each) totaling 300 >= 256 MUST offload batch
        assets = [
            Asset(mgmt_name="mds1", domain_name="Corp", uid=f"gw-{i}", name=f"gw-{i}", type="simple-gateway")
            for i in range(30)
        ]
        base = int(ipaddress.IPv4Address("10.10.0.0"))
        many_small_entries: list[GatewayTopologyEntry] = []
        for i in range(30):
            for j in range(5):
                lo = base + (i * 10 + j) * 256
                many_small_entries.append(
                    _make_v4_entry(
                        gw_uid=f"gw-{i}",
                        gw_name=f"gw-{i}",
                        if_name="eth1",
                        lo=lo,
                        hi=lo + 255,
                        source_type="interface_specific",
                    )
                )
                many_small_entries.append(
                    _make_v4_entry(
                        gw_uid=f"gw-{i}",
                        gw_name=f"gw-{i}",
                        if_name="eth1",
                        lo=lo,
                        hi=lo + 255,
                        source_type="gaia_static_route",
                    )
                )
        assert len(many_small_entries) == 300

        await reconciler.reconcile_gateway_topology(
            cache=_PerfStubCache(assets, many_small_entries),  # type: ignore[arg-type]
            rulebase_refresh=None,
            weights=TopologyConfidenceWeights(),
            refresh_topology_fn=AsyncMock(),
            collect_routes_fn=AsyncMock(),
            cache_mode="cache",
        )
        assert offload_calls == ["_reconcile_gateways_routes_batch_sync"]
        assert topo_shared._TOPOLOGY_EXECUTOR is not None

        # Verify fork child reset clears inherited executor reference cleanly
        test_executor = topo_shared._TOPOLOGY_EXECUTOR
        topo_shared._reset_topology_executor_in_child()
        assert topo_shared._TOPOLOGY_EXECUTOR is None
        test_executor.shutdown(wait=True)

        # 2. Below aggregate threshold (50 < 256) stays inline
        offload_calls.clear()
        await reconciler.reconcile_gateway_topology(
            cache=_PerfStubCache(assets[:5], many_small_entries[:50]),  # type: ignore[arg-type]
            rulebase_refresh=None,
            weights=TopologyConfidenceWeights(),
            refresh_topology_fn=AsyncMock(),
            collect_routes_fn=AsyncMock(),
            cache_mode="cache",
        )
        assert offload_calls == []
        assert topo_shared._TOPOLOGY_EXECUTOR is None

        # 3. route_collection offloads parse_combined_cli_routes_with_status at len(stdout) >= 32768
        gw_one = assets[0]
        small_out = "===ARODONATA_IP_ROUTE_START===\n10.1.0.0/24 dev eth1\n===ARODONATA_IP_ROUTE_END===\n"
        large_lines = "\n".join(f"10.{(i // 250) % 250}.{i % 250}.0/24 dev eth1" for i in range(1600))
        large_out = f"===ARODONATA_IP_ROUTE_START===\n{large_lines}\n===ARODONATA_IP_ROUTE_END===\n"
        assert len(small_out) < route_collection._PARSE_ROUTES_THREAD_THRESHOLD <= len(large_out)

        class _FakeRouteCache:
            async def get_assets(self, **_kw: Any) -> list[Asset]:
                return [gw_one]

            async def get_domain_rulebase_packages(self, mgmt_name: str, domain_name: str) -> DomainRulebaseSnapshot:
                return DomainRulebaseSnapshot(mgmt_name=mgmt_name, domain_name=domain_name)

            async def replace_domain_topology(self, *_a: Any, **_kw: Any) -> None:
                return None

            async def replace_gateway_live_routes(self, **_kw: Any) -> None:
                return None

            async def upsert_sync_state(self, *_a: Any, **_kw: Any) -> None:
                return None

            async def get_sid(self, *_a: Any, **_kw: Any) -> None:
                return None

        async def _run_with_stdout(stdout_text: str) -> None:
            async def _fake_cli(*_a: Any, **_kw: Any) -> GatewayCliResult:
                return GatewayCliResult(success=True, stdout=stdout_text, executor="ssh")

            await route_collection.collect_gateway_routes(
                api=AsyncMock(),
                cache=_FakeRouteCache(),  # type: ignore[arg-type]
                settings=ArodonataSettings(),
                asset_service=AsyncMock(),
                script_service=AsyncMock(),
                rulebase_refresh=None,
                default_gateway_cli=None,
                now_fn=lambda: datetime.now(UTC).replace(tzinfo=None),
                route_collect_flights={},
                get_node_lock=lambda _m, _k: asyncio.Lock(),
                get_semaphore=lambda _m, _c: asyncio.Semaphore(4),
                gateway_cli=_fake_cli,
                mgmt_name="mds1",
                domain="Corp",
                include_global=False,
                fallback_to_cprid=False,
            )

        offload_calls.clear()
        await _run_with_stdout(small_out)
        assert offload_calls == []

        await _run_with_stdout(large_out)
        assert offload_calls == ["parse_combined_cli_routes_with_status"]
    finally:
        if topo_shared._TOPOLOGY_EXECUTOR is not None:
            topo_shared._TOPOLOGY_EXECUTOR.shutdown(wait=True)
            topo_shared._TOPOLOGY_EXECUTOR = None


@pytest.mark.spec("SCN-TOPO-041-2")
def test_reconciler_and_interval_index_within_700_loc() -> None:
    """Enforce <= 700 LOC ceiling on `reconciler.py` and `_interval_index.py`."""
    topo_dir = Path(__file__).resolve().parents[2] / "src" / "arodonata" / "core" / "services" / "topology"
    for fname in ("reconciler.py", "_interval_index.py"):
        loc = len((topo_dir / fname).read_text(encoding="utf-8").splitlines())
        assert loc <= 700, f"{fname} exceeds 700 LOC ({loc})"
