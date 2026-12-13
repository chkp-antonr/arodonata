"""Unit tests for typed query forwarding, conflict rejection, and WriteSession overlay parity."""

from __future__ import annotations

import pytest

from arodonata import ArodonataClient, ArodonataSettings, ObjectQuery, RawFilter, ServiceQuery
from arodonata.core.context import WriteSession, write_session_context
from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.testing import FileReplayApiMock


async def _seed_client() -> ArodonataClient:
    settings = ArodonataSettings(db_url="sqlite+aiosqlite:///:memory:")
    client = ArodonataClient(settings=settings, api_port=FileReplayApiMock())
    await client.initialize()
    await client.cache.upsert_objects(
        [
            CPObject(
                uid="u1",
                name="alpha_web",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.1",
                tags=["Prod", "Web"],
                raw_data={"ipv4-address": "10.0.0.1", "color": "blue", "nat-settings": {"auto-rule": True}},
            ),
            CPObject(
                uid="u2",
                name="beta_db",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.2",
                tags=["Prod", "DB"],
                raw_data={"ipv4-address": "10.0.0.2", "color": "red", "nat-settings": {"auto-rule": False}},
            ),
            CPObject(
                uid="u3",
                name="global_net",
                type="network",
                mgmt_name="mds1",
                domain_name="Global",
                subnet4="192.168.0.0",
                mask_length4=24,
                tags=["Shared"],
                raw_data={"subnet4": "192.168.0.0", "color": "blue"},
            ),
        ]
    )
    await client.cache.upsert_services(
        [
            CPService(
                uid="s1",
                name="https_custom",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="TCP",
                tags=["Web"],
                raw_data={"port": "443", "session-timeout": 3600},
            ),
            CPService(
                uid="s2",
                name="dns_udp",
                type="service-udp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="53",
                protocol="UDP",
                tags=["Core"],
                raw_data={"port": "53", "session-timeout": 40},
            ),
        ]
    )
    return client


@pytest.mark.spec("SCN-CACHE-034-1")
async def test_flat_kwargs_preserve_existing_behavior() -> None:
    client = await _seed_client()
    try:
        objs = await client.get_objects("mds1", "Corp", types=["host"], cache_mode="cache")
        assert [o.uid for o in objs] == ["u1", "u2"]

        no_global = await client.get_objects("mds1", cache_mode="cache")
        assert [o.uid for o in no_global] == ["u1", "u2"]

        with_global = await client.get_objects("mds1", include_global=True, cache_mode="cache")
        assert [o.uid for o in with_global] == ["u1", "u2", "u3"]

        svcs = await client.get_services("mds1", "Corp", types=["service-tcp"], cache_mode="cache")
        assert [s.uid for s in svcs] == ["s1"]
    finally:
        await client.close()


@pytest.mark.spec("SCN-CACHE-034-2")
async def test_client_and_search_forward_query_and_reject_conflicts() -> None:
    client = await _seed_client()
    try:
        # ObjectQuery forwarding
        res_objs = await client.get_objects(
            cache_mode="cache",
            query=ObjectQuery(
                mgmt_name="mds1",
                domain_name="Corp",
                tags=["prod"],
                raw_filters=[RawFilter(path="nat-settings.auto-rule", op="eq", value=True)],
            ),
        )
        assert [o.uid for o in res_objs] == ["u1"]

        # raw_filters shorthand on get_objects / get_services
        res_raw = await client.get_objects(
            "mds1",
            "Corp",
            cache_mode="cache",
            raw_filters=[RawFilter(path="color", op="eq", value="red")],
        )
        assert [o.uid for o in res_raw] == ["u2"]

        res_svc_q = await client.get_services(
            cache_mode="cache",
            query=ServiceQuery(
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="tcp",
                raw_filters=[RawFilter(path="session-timeout", op="eq", value=3600)],
            ),
        )
        assert [s.uid for s in res_svc_q] == ["s1"]

        res_svc_raw = await client.get_services(
            "mds1",
            "Corp",
            cache_mode="cache",
            raw_filters=[RawFilter(path="session-timeout", op="eq", value=40)],
        )
        assert [s.uid for s in res_svc_raw] == ["s2"]

        # SearchService / ArodonataClient.query_objects raw_filters forwarding
        q_res = await client.query_objects(
            mgmt_name="mds1",
            domain_name="Corp",
            raw_filters=[RawFilter(path="nat-settings.auto-rule", op="eq", value=True)],
            cache_mode="cache",
        )
        assert q_res["total"] == 1
        assert q_res["objects"][0]["uid"] == "u1"

        q_svc_res = await client.query_objects(
            mgmt_name="mds1",
            domain_name="Corp",
            types=["service-tcp", "service-udp"],
            raw_filters=[RawFilter(path="session-timeout", op="eq", value=40)],
            cache_mode="cache",
        )
        assert q_svc_res["total"] == 1
        assert q_svc_res["objects"][0]["uid"] == "s2"

        # Conflict rejection: query + flat kwargs -> ValidationError
        with pytest.raises(ValidationError):
            await client.get_objects("mds1", query=ObjectQuery(), cache_mode="cache")
        with pytest.raises(ValidationError):
            await client.get_objects(types=["host"], query=ObjectQuery(), cache_mode="cache")
        with pytest.raises(ValidationError):
            await client.get_objects(
                raw_filters=[RawFilter(path="color", op="exists")],
                query=ObjectQuery(),
                cache_mode="cache",
            )
        with pytest.raises(ValidationError):
            await client.get_services("mds1", query=ServiceQuery(), cache_mode="cache")
        with pytest.raises(ValidationError):
            await client.cache.get_objects("mds1", query=ObjectQuery())
        with pytest.raises(ValidationError):
            await client.cache.get_services("mds1", query=ServiceQuery())
    finally:
        await client.close()


@pytest.mark.spec("SCN-CACHE-033-3")
async def test_write_session_overlay_merges_before_raw_filters_ordering_and_pagination() -> None:
    client = await _seed_client()
    try:
        ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-dummy", server_ip="127.0.0.1")
        # Delete u1 (which matched auto-rule=True in DB), edit u2 to auto-rule=True, add u4 matching auto-rule=True.
        ws.overlay.record_object_delete(uid="u1", name="alpha_web", obj_type="host")
        ws.overlay.record_object_upsert(
            CPObject(
                uid="u2",
                name="beta_db",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.2",
                tags=["Prod"],
                raw_data={"ipv4-address": "10.0.0.2", "color": "green", "nat-settings": {"auto-rule": True}},
            )
        )
        ws.overlay.record_object_upsert(
            CPObject(
                uid="u4",
                name="aaa_new",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.0.0.4",
                tags=["Prod"],
                raw_data={"ipv4-address": "10.0.0.4", "color": "green", "nat-settings": {"auto-rule": True}},
            )
        )
        ws.overlay.record_service_upsert(
            CPService(
                uid="s3",
                name="aaa_svc",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="TCP",
                tags=["Web"],
                raw_data={"port": "443", "session-timeout": 3600},
            )
        )
        # Edit s1 so it STOPS matching session-timeout=3600 (matching -> non-matching).
        ws.overlay.record_service_upsert(
            CPService(
                uid="s1",
                name="https_custom",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="TCP",
                tags=["Web"],
                raw_data={"port": "443", "session-timeout": 60},
            )
        )

        with write_session_context(ws):
            page0 = await client.get_objects(
                cache_mode="cache",
                query=ObjectQuery(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    tags=["prod"],
                    raw_filters=[RawFilter(path="nat-settings.auto-rule", op="eq", value=True)],
                    order_by=["name"],
                    offset=0,
                    limit=1,
                ),
            )
            assert [o.uid for o in page0] == ["u4"]

            page1 = await client.get_objects(
                cache_mode="cache",
                query=ObjectQuery(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    tags=["prod"],
                    raw_filters=[RawFilter(path="nat-settings.auto-rule", op="eq", value=True)],
                    order_by=["name"],
                    offset=1,
                    limit=1,
                ),
            )
            assert [o.uid for o in page1] == ["u2"]

            svc_page = await client.get_services(
                cache_mode="cache",
                query=ServiceQuery(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    port="443",
                    protocol="tcp",
                    raw_filters=[RawFilter(path="session-timeout", op="eq", value=3600)],
                    order_by=["name"],
                    offset=0,
                    limit=10,
                ),
            )
            assert [s.uid for s in svc_page] == ["s3"]
    finally:
        await client.close()
