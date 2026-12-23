"""Regression tests for `WriteSession` overlay prefilter case folding (`DA-016`, `SCN-CACHE-036-4`)."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata.core.context import SessionOverlay, WriteSession, write_session_context
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery, ServiceQuery, matches_object_query, matches_service_query
from arodonata.core.models.services import CPService
from arodonata.core.services._overlay_pagination import query_with_overlay_pagination
from arodonata.core.services.object_service import ObjectService
from arodonata.core.services.service_cache import ServiceCacheService


def _session_with_object(obj: CPObject) -> WriteSession:
    overlay = SessionOverlay("mds1", "Corp")
    overlay.record_object_upsert(obj)
    return WriteSession(mgmt_name="mds1", domain_name="Corp", sid="ws-sid", server_ip="10.0.0.1", overlay=overlay)


def _session_with_service(svc: CPService) -> WriteSession:
    overlay = SessionOverlay("mds1", "Corp")
    overlay.record_service_upsert(svc)
    return WriteSession(mgmt_name="mds1", domain_name="Corp", sid="ws-sid", server_ip="10.0.0.1", overlay=overlay)


@pytest.mark.spec("SCN-CACHE-036-4")
async def test_object_overlay_prefilter_honors_case_insensitive_names_and_uids() -> None:
    """SCN-CACHE-036-4: overlay-merged rows named `web`/`AbC-1` survive `names=["Web"]`/`uids=["ABC-1"]` only case-insensitively."""
    cached = [
        CPObject(uid="AbC-1", name="web", type="host", mgmt_name="mds1", domain_name="Corp"),
        CPObject(uid="h-2", name="db", type="host", mgmt_name="mds1", domain_name="Corp"),
    ]
    overlay_row = cached[0].model_copy(update={"ipv4_address": "10.9.9.9"})

    async def fetch_cached(**_kw: Any) -> list[CPObject]:
        return list(cached)

    with write_session_context(_session_with_object(overlay_row)):
        merged = await query_with_overlay_pagination(
            ObjectQuery(mgmt_name="mds1", domain_name="Corp", names=["Web"], case_insensitive=True),
            fetch_cached=fetch_cached,
            apply_overlay=ObjectService.apply_context_overlay,
            matches_query=matches_object_query,
        )
        assert [o.name for o in merged] == ["web"]
        assert merged[0].ipv4_address == "10.9.9.9"  # the overlay row itself survived the prefilter

        merged_uids = await query_with_overlay_pagination(
            ObjectQuery(mgmt_name="mds1", domain_name="Corp", uids=["ABC-1"], case_insensitive=True),
            fetch_cached=fetch_cached,
            apply_overlay=ObjectService.apply_context_overlay,
            matches_query=matches_object_query,
        )
        assert [o.uid for o in merged_uids] == ["AbC-1"]

        merged_ci_off = await query_with_overlay_pagination(
            ObjectQuery(mgmt_name="mds1", domain_name="Corp", names=["Web"]),
            fetch_cached=fetch_cached,
            apply_overlay=ObjectService.apply_context_overlay,
            matches_query=matches_object_query,
        )
        assert merged_ci_off == []


@pytest.mark.spec("SCN-CACHE-036-4")
async def test_service_overlay_prefilter_honors_case_insensitive_names_and_uids() -> None:
    """SCN-CACHE-036-4: the service-side overlay prefilter folds case identically to the matcher."""
    cached = [
        CPService(
            uid="AbC-1",
            name="http",
            type="service-tcp",
            mgmt_name="mds1",
            domain_name="Corp",
            port="80",
            protocol="tcp",
        ),
        CPService(
            uid="svc-2",
            name="https",
            type="service-tcp",
            mgmt_name="mds1",
            domain_name="Corp",
            port="443",
            protocol="tcp",
        ),
    ]
    overlay_row = cached[0].model_copy(update={"port": "8080"})

    async def fetch_cached(**_kw: Any) -> list[CPService]:
        return list(cached)

    with write_session_context(_session_with_service(overlay_row)):
        merged = await query_with_overlay_pagination(
            ServiceQuery(mgmt_name="mds1", domain_name="Corp", names=["Http"], case_insensitive=True),
            fetch_cached=fetch_cached,
            apply_overlay=ServiceCacheService.apply_context_overlay,
            matches_query=matches_service_query,
        )
        assert [s.name for s in merged] == ["http"]
        assert merged[0].port == "8080"

        merged_ci_off = await query_with_overlay_pagination(
            ServiceQuery(mgmt_name="mds1", domain_name="Corp", uids=["abc-1"]),
            fetch_cached=fetch_cached,
            apply_overlay=ServiceCacheService.apply_context_overlay,
            matches_query=matches_service_query,
        )
        assert merged_ci_off == []
