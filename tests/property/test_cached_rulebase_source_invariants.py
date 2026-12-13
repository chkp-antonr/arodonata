"""Hypothesis property invariants for `CachedRulebaseSource` Variant A policy and SID redaction (`INV-RULE-001`, `INV-RULE-003`)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.core.context import SYSTEM_DOMAIN_KEY
from arodonata.core.models.common import CacheMode
from arodonata.core.models.domains import DomainInfo, DomainSyncState, RefreshOutcome, SIDCacheEntry
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
)
from arodonata.rulebase.source import CachedRulebaseSource
from tests.property.strategies import run_async_isolated


class _FakeVariantACache:
    """In-memory cache satisfying `_RulebaseSourceCachePort` for Variant A property sweeps."""

    def __init__(
        self,
        *,
        domain_name: str,
        initial_sync: DomainSyncState | None,
        post_sync: DomainSyncState | None,
        secret_sid: str,
        has_data: bool,
    ) -> None:
        self._domain_name = domain_name
        self._sync_state = initial_sync
        self._post_sync = post_sync
        self._secret_sid = secret_sid
        self._snap = (
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name=domain_name,
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name=domain_name,
                        package_uid="pkg-1",
                        package_name="Standard",
                        rulebase_type="access",
                        layer_uid="l-1",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1",
                        domain_name=domain_name,
                        uid="l-1",
                        name="Network",
                        rulebase_type="access",
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name=domain_name,
                        layer_uid="l-1",
                        layer_name="Network",
                        uid="r-1",
                        name="WarmRule",
                        position=1,
                    )
                ],
            )
            if has_data
            else DomainRulebaseSnapshot(mgmt_name="mds1", domain_name=domain_name)
        )

    def apply_post_refresh(self) -> None:
        if self._post_sync is not None:
            self._sync_state = self._post_sync

    async def get_domains(self, *_a: Any, **_kw: Any) -> list[DomainInfo]:
        return [DomainInfo(mgmt_name="mds1", uid="d-1", name=self._domain_name, active_ip="10.0.0.1")]

    async def list_sync_states(self, *_a: Any, **_kw: Any) -> list[DomainSyncState]:
        return [self._sync_state] if self._sync_state is not None else []

    async def get_sync_state(
        self,
        _m: str,
        _d: str,
        _scope: str,
        item_type: str,
    ) -> DomainSyncState | None:
        if item_type == "*" or item_type.startswith("package:"):
            return self._sync_state
        return None

    async def get_domain_rulebase(self, *_a: Any, **_kw: Any) -> DomainRulebaseSnapshot:
        return self._snap

    async def get_domain_rulebase_packages(self, *_a: Any, **_kw: Any) -> DomainRulebaseSnapshot:
        return self._snap

    async def list_sids(self, **_kw: Any) -> list[SIDCacheEntry]:
        return [
            SIDCacheEntry(
                mgmt_name="mds1",
                domain_name=self._domain_name,
                sid=self._secret_sid,
                server_ip="10.0.0.1",
                is_readonly=True,
            )
        ]


class _FailingRefreshService:
    """Stub `RulebaseRefreshService` producing controllable failures with embedded SID."""

    def __init__(self, cache: _FakeVariantACache, *, fail_key: str, secret_sid: str) -> None:
        self._cache = cache
        self._fail_key = fail_key
        self._secret_sid = secret_sid

    async def refresh_rulebases(self, **_kw: Any) -> RefreshOutcome:
        await asyncio.sleep(0)
        self._cache.apply_post_refresh()
        return RefreshOutcome(scope="rulebase", failed_domains={self._fail_key: f"dirty session {self._secret_sid}"})

    async def refresh_package_rulebase(self, *_a: Any, **_kw: Any) -> RefreshOutcome:
        await asyncio.sleep(0)
        self._cache.apply_post_refresh()
        return RefreshOutcome(scope="rulebase", failed_domains={self._fail_key: f"dirty session {self._secret_sid}"})

    async def refresh_policy_packages(self, **_kw: Any) -> RefreshOutcome:
        await asyncio.sleep(0)
        self._cache.apply_post_refresh()
        return RefreshOutcome(scope="rulebase", failed_domains={self._fail_key: f"dirty session {self._secret_sid}"})


@pytest.mark.property
@pytest.mark.invariant("INV-RULE-001", "INV-RULE-003")
@pytest.mark.spec("SCN-RULE-020-1", "SCN-RULE-020-2")
@given(
    cache_mode=st.sampled_from(("force", "smart", "smart-fast", "cache")),
    cache_state=st.sampled_from(("cold", "partial_write_cold", "warm")),
    fail_key_kind=st.sampled_from(("domain", "system_data", "dunder_system")),
    follower_outcome_mode=st.sampled_from(("outcome_failed", "follower_status_failed")),
    secret_sid=st.text(
        alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
        min_size=12,
        max_size=24,
    ),
)
def test_cached_rulebase_source_variant_a_and_sid_redaction(
    cache_mode: CacheMode,
    cache_state: str,
    fail_key_kind: str,
    follower_outcome_mode: str,
    secret_sid: str,
) -> None:
    """INV-RULE-001/003: Variant A fail-closed policy holds across modes/warmth states and redacts all SIDs."""

    async def _run() -> None:
        now = datetime(2026, 6, 1, 12, 0, 0)
        dom = "Corp"
        if fail_key_kind == "domain":
            fail_key = f"mds1:{dom}"
        elif fail_key_kind == "system_data":
            fail_key = f"mds1:{SYSTEM_DOMAIN_KEY}"
        else:
            fail_key = "mds1:__system__"

        if cache_state == "cold":
            initial_sync = None
            has_data = False
        elif cache_state == "partial_write_cold":
            # Prior failed partial write must stay classified cold because synced_at is None
            initial_sync = DomainSyncState(
                mgmt_name="mds1",
                domain_name=dom,
                scope="rulebase",
                item_type="*",
                synced_at=None,
                status="failed",
                last_error="partial",
            )
            has_data = True
        else:
            initial_sync = DomainSyncState(
                mgmt_name="mds1",
                domain_name=dom,
                scope="rulebase",
                item_type="*",
                synced_at=now - timedelta(seconds=30),
                status="ok",
            )
            has_data = True

        post_sync = DomainSyncState(
            mgmt_name="mds1",
            domain_name=dom,
            scope="rulebase",
            item_type="*",
            synced_at=initial_sync.synced_at if initial_sync else None,
            status="failed",
            last_error=f"failed sid={secret_sid}",
        )

        cache = _FakeVariantACache(
            domain_name=dom,
            initial_sync=initial_sync,
            post_sync=post_sync,
            secret_sid=secret_sid,
            has_data=has_data,
        )

        class _FollowerZeroOutcomeRefresh(_FailingRefreshService):
            async def refresh_rulebases(self, **_kw: Any) -> RefreshOutcome:
                await asyncio.sleep(0)
                self._cache.apply_post_refresh()
                return RefreshOutcome(scope="rulebase", failed_domains={})

            async def refresh_package_rulebase(self, *_a: Any, **_kw: Any) -> RefreshOutcome:
                await asyncio.sleep(0)
                self._cache.apply_post_refresh()
                return RefreshOutcome(scope="rulebase", failed_domains={})

        refresh_svc: _FailingRefreshService
        if follower_outcome_mode == "follower_status_failed":
            refresh_svc = _FollowerZeroOutcomeRefresh(cache, fail_key=fail_key, secret_sid=secret_sid)
        else:
            refresh_svc = _FailingRefreshService(cache, fail_key=fail_key, secret_sid=secret_sid)

        source = CachedRulebaseSource(
            cache=cache,  # type: ignore[arg-type]
            refresh_service=refresh_svc,  # type: ignore[arg-type]
            now_fn=lambda: now,
        )

        is_warm = cache_state == "warm"
        should_raise = cache_mode == "force" or (cache_mode in ("smart", "smart-fast") and not is_warm)

        if should_raise:
            results = await asyncio.gather(
                source.get_layer_rulebase("mds1", dom, "Network", cache_mode=cache_mode),
                source.get_package_rulebase("mds1", dom, "Standard", cache_mode=cache_mode),
                return_exceptions=True,
            )
            assert all(isinstance(r, RuntimeError) for r in results)
            for err in results:
                assert secret_sid not in str(err)
        elif cache_mode == "cache":
            layer_rb = await source.get_layer_rulebase("mds1", dom, "Network", cache_mode="cache")
            if is_warm:
                assert layer_rb.sync_status == "ok"
            else:
                assert layer_rb.sync_status in ("idle", "failed")
        else:
            # Warm smart/smart-fast falls back gracefully with sync_status='failed'
            layer_rb = await source.get_layer_rulebase("mds1", dom, "Network", cache_mode=cache_mode)
            pkg_rb = await source.get_package_rulebase("mds1", dom, "Standard", cache_mode=cache_mode)
            if follower_outcome_mode == "outcome_failed":
                assert layer_rb.sync_status == "failed"
                assert pkg_rb.sync_status == "failed"
            assert [r.uid for r in layer_rb.flat_rules] == ["r-1"]

    run_async_isolated(_run)
