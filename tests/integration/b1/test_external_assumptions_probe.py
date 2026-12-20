"""Bucket 1 – Strictly read-only live probe for Check Point external assumptions.

Every test in this module is strictly read-only (`pytestmark = [pytest.mark.read_only]`),
executes zero mutating Check Point Web API commands, and runs safely under
``ARODONATA_LAB_READ_ONLY=true`` with ``install_readonly_transport_guard``.

Covers:
- ``EA-007``: ``show-api-versions`` with ``sid=None``.
- ``EA-008``: ``show-session`` exposes integer ``changes`` count.
- ``EA-014``: ``show-services-icmp`` / ``show-services-icmp6`` vs ``show-objects`` numeric filter.
- ``EA-015``: ``Any`` and ``Original`` sentinel object UUIDs.
- ``EA-016``: ``show-generic-objects`` for gateways and VSX slots.
- ``EA-017``: ``show-networks`` substring ``filter`` without prefix-length matching.
- ``EA-021``: Inherited ``Global`` and ``data domain`` (``Check Point Data`` / ``IPS Data``) ``uid`` + ``details-level="full"`` field parity in CMAs.
- ``EA-022``: Local vs Global ``Network`` access-layer collision when Global Policy is assigned.
- ``EA-023``: ``show-global-assignments`` status strings and empty/unassigned handling.
- ``EA-025``: ``show-sessions`` descending ``publish-time`` across paginated offsets.
- ``EA-034``: Typed singular lookups return HTTP 404 ``generic_err_object_not_found`` on wrong-type/missing names and resolve assigned Global hosts by name.
- ``EA-A1`` / ``EA-A2``: Negative read-only calls for unknown fields, invalid enums, missing required, and type mismatch.
- ``EA-P1``: Live VS/VSX gateway names match ``^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$``.
- ``EA-S5``: Live ``show-changes`` wrapper shape (``new-object`` / ``old-object`` under ``changes[i]``).
- ``EA-T1``: Live HTTPS TLS SNI handshake with ``PeerAddressPolicy`` pinned-IP routing + ``TrustPolicy``.
- ``EA-T2``: ``show-task`` on a nonexistent UUID returns HTTP 404 / not-found and fails fast in ``TaskWaiter``.
- Optional Standalone SMS probes (when ``SMS_API_MGMT`` and credentials are configured):
  ``EA-S1``, ``EA-S2``, ``EA-S3``.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import uuid
from collections.abc import Generator, Mapping
from pathlib import Path
from typing import Any

import pytest
from arlogi import get_logger

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.checkpoint.peer_policy import PeerAddressPolicy
from arodonata.adapters.checkpoint.task_waiter import TaskWaiter
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import ApiTransport
from arodonata.core.errors import TaskPollError
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.gateway_exec import validate_vs_token
from arodonata.core.services._asset_linking import VSX_GENERIC_OBJECT_CLASSES
from tests.integration.ro_guard import ReadOnlyTransportGuard

logger = get_logger(__name__)

pytestmark = [pytest.mark.read_only]

_ANY_SENTINEL_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30"
_ORIGINAL_SENTINEL_UID = "85c0f50f-6d8a-4528-88ab-5fb11d8fe16c"

_GENERIC_GW_VSX_CLASSES: tuple[str, ...] = (
    *VSX_GENERIC_OBJECT_CLASSES,
    "com.checkpoint.objects.classes.dummy.CpmiGatewayCluster",
    "com.checkpoint.objects.classes.dummy.CpmiClusterMember",
    "com.checkpoint.objects.classes.dummy.CpmiGatewayPlain",
)


def _guarded_tofu_transport(
    host_for_settings: str,
    known_hosts_path: Path,
    *,
    peer_address_policy: PeerAddressPolicy | None = None,
) -> ApiTransport:
    """Construct an ``ApiTransport`` with TOFU trust and ``ReadOnlyTransportGuard``."""
    settings = ArodonataSettings(
        mgmt_ip=host_for_settings,
        connect_timeout=15.0,
        api_timeout=15.0,
        login_timeout=15.0,
    )
    trust_policy = TrustPolicy(
        mode="tofu",
        known_hosts_path=known_hosts_path,
        peer_address_policy=peer_address_policy,
    )
    transport = ApiTransport(
        settings=settings,
        trust_policy=trust_policy,
        peer_address_policy=peer_address_policy,
    )
    transport.execute = ReadOnlyTransportGuard(  # type: ignore[method-assign, assignment]
        transport.execute,
        allow_ro_cprid=False,
    )
    return transport


def _get_sms_config() -> tuple[str, dict[str, str]]:
    """Return ``(sms_host, login_auth_fields)`` or ``pytest.skip`` when SMS env vars are unset."""
    sms_host = (os.environ.get("SMS_API_MGMT") or os.environ.get("ARODONATA_SMS_MGMT") or "").strip()
    if not sms_host:
        pytest.skip("Standalone SMS env var SMS_API_MGMT / ARODONATA_SMS_MGMT not set")

    api_key = (os.environ.get("SMS_APIKEY") or os.environ.get("ARODONATA_SMS_API_KEY") or "").strip()
    if api_key:
        return sms_host, {"api-key": api_key}

    user = (os.environ.get("SMS_USER") or os.environ.get("ARODONATA_SMS_USER") or "").strip()
    password = (os.environ.get("SMS_PASSWORD") or os.environ.get("ARODONATA_SMS_PASSWORD") or "").strip()
    if user and password:
        return sms_host, {"user": user, "password": password}

    pytest.skip("Standalone SMS credentials (SMS_APIKEY or SMS_USER/SMS_PASSWORD) not set")


_SMS_SID_CACHE: dict[str, str] = {}


@pytest.fixture(scope="module", autouse=True)
def _cleanup_cached_sms_sessions() -> Generator[None]:
    """Ensure any module-cached Standalone SMS SID is logged out cleanly at module end."""
    yield
    if not _SMS_SID_CACHE:
        return

    async def _logout_all() -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            for host, sid in list(_SMS_SID_CACHE.items()):
                transport = _guarded_tofu_transport(host, Path(tmp_dir) / "sms_cleanup_hosts.json")
                try:
                    await transport.execute(host, "logout", {}, sid=sid)
                except Exception:
                    pass
                finally:
                    await transport.close()
        _SMS_SID_CACHE.clear()

    asyncio.run(_logout_all())


async def _sms_acquire_sid(
    transport: ApiTransport,
    sms_host: str,
    auth_fields: dict[str, str],
) -> str:
    """Return a cached domainless Standalone SMS SID or log in once (retrying once on 403 throttle)."""
    cached = _SMS_SID_CACHE.get(sms_host)
    if cached:
        return cached
    res = await transport.execute(sms_host, "login", dict(auth_fields))
    if not res.success and res.error_code == "err_too_many_requests":
        logger.info("sms_login_throttled_waiting_70s")
        await asyncio.sleep(70.0)
        res = await transport.execute(sms_host, "login", dict(auth_fields))
    assert res.success, (
        f"Standalone SMS domainless login failed: {res.status_code} {res.error_code} {res.error_message}"
    )
    sid = str((res.data or {}).get("sid") or "")
    assert sid, f"Standalone SMS login returned empty sid: {res.data}"
    _SMS_SID_CACHE[sms_host] = sid
    return sid


def _longest_common_prefix(a: str, b: str) -> str:
    limit = min(len(a), len(b))
    idx = 0
    while idx < limit and a[idx] == b[idx]:
        idx += 1
    return a[:idx]


def _longest_common_substring(a: str, b: str) -> str:
    best = ""
    for start in range(len(a)):
        for end in range(start + len(best) + 1, len(a) + 1):
            sub = a[start:end]
            if sub in b:
                best = sub
    return best


# ---------------------------------------------------------------------------
# MDSM / General Check Point probes
# ---------------------------------------------------------------------------


async def test_ea_007_show_api_versions_unauthenticated(mgmt_ip: str, tmp_path: Path) -> None:
    """EA-007: ``show-api-versions`` with ``sid=None`` returns version metadata or missing-header error."""
    transport = _guarded_tofu_transport(mgmt_ip, tmp_path / "known_hosts.json")
    try:
        res = await transport.execute(mgmt_ip, "show-api-versions", {})
    finally:
        await transport.close()

    data = res.data if isinstance(res.data, dict) else {}
    logger.info(
        f"ea_007_probe success={res.success} status={res.status_code} "
        f"error_code={res.error_code} current_version={data.get('current-version')} "
        f"supported={data.get('supported-versions')}"
    )
    if res.success:
        assert "current-version" in data, f"Expected current-version in show-api-versions response: {data}"
    else:
        assert res.error_code == "generic_err_missing_required_header", (
            f"Unexpected unauthenticated show-api-versions error: {res.error_code} ({res.error_message})"
        )


async def test_ea_008_show_session_exposes_changes_count(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-008: ``show-session`` exposes integer ``changes`` count for clean-session checks."""
    res = await apikey_client.api_call(mgmt_name, "show-session", {}, domain=test_domain_a)
    assert res.success, f"show-session failed: {res.error_code} {res.error_message}"
    data = res.data if isinstance(res.data, dict) else {}
    logger.info(f"ea_008_probe domain={test_domain_a} changes={data.get('changes')} keys={sorted(data.keys())}")
    assert "changes" in data, f"Expected 'changes' key in show-session response: {sorted(data.keys())}"
    assert isinstance(data["changes"], int) and data["changes"] >= 0


async def test_ea_014_icmp_services_vs_show_objects_numeric_filter(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-014: Built-in ``echo-request`` resolves via ``show-services-icmp``, not ``show-objects(filter='8')``."""
    icmp_res = await apikey_client.api_call(
        mgmt_name,
        "show-services-icmp",
        {"limit": 100, "details-level": "full"},
        domain=test_domain_a,
    )
    assert icmp_res.success, f"show-services-icmp failed: {icmp_res.error_code} {icmp_res.error_message}"
    icmp_objs = list((icmp_res.data or {}).get("objects") or [])
    echo_v4 = next((o for o in icmp_objs if o.get("name") == "echo-request"), None)
    assert echo_v4 is not None, f"echo-request missing from show-services-icmp ({len(icmp_objs)} objects)"
    assert echo_v4.get("icmp-type") == 8, f"Unexpected echo-request icmp-type: {echo_v4}"

    icmp6_res = await apikey_client.api_call(
        mgmt_name,
        "show-services-icmp6",
        {"limit": 100, "details-level": "full"},
        domain=test_domain_a,
    )
    assert icmp6_res.success, f"show-services-icmp6 failed: {icmp6_res.error_code} {icmp6_res.error_message}"
    icmp6_objs = list((icmp6_res.data or {}).get("objects") or [])

    obj_res = await apikey_client.api_call(
        mgmt_name,
        "show-objects",
        {"filter": "8", "limit": 50, "details-level": "standard"},
        domain=test_domain_a,
    )
    filtered_names = (
        [str(o.get("name")) for o in ((obj_res.data or {}).get("objects") or [])] if obj_res.success else []
    )

    typed_obj_res = await apikey_client.api_call(
        mgmt_name,
        "show-objects",
        {"type": "service-icmp", "filter": "8", "limit": 50, "details-level": "standard"},
        domain=test_domain_a,
    )
    typed_names = (
        [str(o.get("name")) for o in ((typed_obj_res.data or {}).get("objects") or [])] if typed_obj_res.success else []
    )

    logger.info(
        f"ea_014_probe icmp_count={len(icmp_objs)} icmp6_count={len(icmp6_objs)} "
        f"echo_v4_type={echo_v4.get('icmp-type')} "
        f"show_objects_8={(obj_res.success, obj_res.status_code, obj_res.error_code, filtered_names)} "
        f"show_objects_typed_8={(typed_obj_res.success, typed_obj_res.status_code, typed_obj_res.error_code, typed_names)}"
    )
    assert "echo-request" not in filtered_names, (
        f"Expected numeric filter='8' on show-objects not to match echo-request, got {filtered_names}"
    )
    assert "echo-request" not in typed_names, (
        f"Expected typed show-objects(service-icmp, filter='8') not to match echo-request, got {typed_names}"
    )


async def test_ea_015_sentinel_any_and_original_uuids(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-015: ``Any`` and ``Original`` rulebase sentinels resolve to their canonical Check Point UUIDs."""
    any_res = await apikey_client.api_call(
        mgmt_name,
        "show-object",
        {"uid": _ANY_SENTINEL_UID, "details-level": "standard"},
        domain=test_domain_a,
    )
    assert any_res.success, f"show-object(Any) failed: {any_res.error_code} {any_res.error_message}"
    any_obj = (any_res.data or {}).get("object") or {}
    assert any_obj.get("name") == "Any"

    orig_res = await apikey_client.api_call(
        mgmt_name,
        "show-object",
        {"uid": _ORIGINAL_SENTINEL_UID, "details-level": "standard"},
        domain=test_domain_a,
    )
    assert orig_res.success, f"show-object(Original) failed: {orig_res.error_code} {orig_res.error_message}"
    orig_obj = (orig_res.data or {}).get("object") or {}
    assert orig_obj.get("name") == "Original"
    logger.info(f"ea_015_probe any_type={any_obj.get('type')} original_type={orig_obj.get('type')}")


async def test_ea_016_show_generic_objects_gateways_and_vsx(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-016: ``show-generic-objects`` returns gateway/VSX ``Cpmi*`` records beyond standard listings."""
    class_counts: dict[str, int] = {}
    gw_count = 0
    by_name_count = 0
    for dom in all_domains[:6]:
        gw_res = await apikey_client.api_call(
            mgmt_name,
            "show-gateways-and-servers",
            {"limit": 100, "details-level": "standard"},
            domain=dom,
        )
        gw_objs = list((gw_res.data or {}).get("objects") or []) if gw_res.success else []
        gw_count += len(gw_objs)
        for gw in gw_objs[:2]:
            gw_name = str(gw.get("name") or "").strip()
            if not gw_name:
                continue
            by_name_res = await apikey_client.api_call(
                mgmt_name,
                "show-generic-objects",
                {"name": gw_name, "details-level": "full"},
                domain=dom,
            )
            if by_name_res.success:
                by_name_count += len((by_name_res.data or {}).get("objects") or [])

        for cls_name in _GENERIC_GW_VSX_CLASSES:
            res = await apikey_client.api_call(
                mgmt_name,
                "show-generic-objects",
                {"class-name": cls_name, "limit": 50, "details-level": "full"},
                domain=dom,
            )
            if res.success:
                objs = list((res.data or {}).get("objects") or [])
                short_cls = cls_name.rsplit(".", 1)[-1]
                class_counts[short_cls] = class_counts.get(short_cls, 0) + len(objs)

    logger.info(
        f"ea_016_probe domains={all_domains[:6]} gw_count={gw_count} "
        f"by_name_count={by_name_count} class_counts={class_counts}"
    )
    total_found = sum(class_counts.values()) + by_name_count
    if total_found == 0:
        pytest.skip(f"No Cpmi* gateway/VSX generic objects present across domains {all_domains[:6]}")
    assert total_found > 0


async def test_ea_017_show_networks_substring_filter(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-017: ``show-networks`` ``filter`` performs substring matching across differing prefix lengths."""
    chosen: tuple[str, str] | None = None
    fallback: tuple[str, str] | None = None

    diag_summary: list[tuple[str, int, list[int]]] = []
    for dom in all_domains:
        res = await apikey_client.api_call(
            mgmt_name,
            "show-networks",
            {"limit": 100, "details-level": "standard"},
            domain=dom,
        )
        if not res.success:
            continue
        nets = [
            o
            for o in ((res.data or {}).get("objects") or [])
            if isinstance(o, dict) and o.get("subnet4") and o.get("mask-length4") is not None
        ]
        masks_found = sorted({int(n["mask-length4"]) for n in nets})
        diag_summary.append((dom, len(nets), masks_found))
        # Prefer two networks with the exact same subnet4 and different mask-length4.
        by_subnet: dict[str, set[int]] = {}
        for net in nets:
            by_subnet.setdefault(str(net["subnet4"]), set()).add(int(net["mask-length4"]))
        same_subnet = next((sub for sub, masks in by_subnet.items() if len(masks) >= 2), None)
        if same_subnet:
            chosen = (dom, same_subnet)
            break

        # Otherwise find the longest common dotted prefix (or subnet4 substring >= 2 chars)
        # shared by >= 2 distinct mask lengths.
        if fallback is None and len(masks_found) >= 2:
            best_prefix = ""
            best_sub = ""
            for i, first in enumerate(nets):
                for second in nets[i + 1 :]:
                    if int(first["mask-length4"]) == int(second["mask-length4"]):
                        continue
                    s1, s2 = str(first["subnet4"]), str(second["subnet4"])
                    pref = _longest_common_prefix(s1, s2)
                    if len(pref) > len(best_prefix):
                        best_prefix = pref
                    sub = _longest_common_substring(s1, s2)
                    if len(sub) > len(best_sub):
                        best_sub = sub
            if len(best_prefix) >= 3:
                fallback = (dom, best_prefix)
            elif len(best_sub) >= 2:
                fallback = (dom, best_sub)

    target = chosen or fallback
    if target is None:
        logger.info(f"ea_017_probe_skipped summary={diag_summary}")
        pytest.skip("No domain has IPv4 networks with >= 2 distinct mask lengths sharing a prefix")

    dom, query_filter = target
    filtered = await apikey_client.api_call(
        mgmt_name,
        "show-networks",
        {"filter": query_filter, "limit": 100, "details-level": "standard"},
        domain=dom,
    )
    assert filtered.success, f"show-networks(filter={query_filter!r}) failed: {filtered.error_code}"
    matched = list((filtered.data or {}).get("objects") or [])
    matched_masks = sorted({int(o["mask-length4"]) for o in matched if o.get("mask-length4") is not None})
    logger.info(f"ea_017_probe domain={dom} filter={query_filter!r} matched={len(matched)} masks={matched_masks}")
    assert len(matched_masks) >= 2, (
        f"Expected substring filter {query_filter!r} to return multiple mask lengths, got {matched_masks}"
    )


async def test_ea_021_global_and_data_domain_uid_and_payload_parity(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-021: CMA ``details-level="full"`` listings share identical UIDs and payloads with ``Global`` and ``data domain``."""
    assign_res = await apikey_client.api_call(
        mgmt_name,
        "show-global-assignments",
        {"limit": 100, "details-level": "full"},
        domain=None,
    )
    if not assign_res.success and "command" in (assign_res.error_code or "").lower():
        pytest.skip(f"show-global-assignments unsupported on {mgmt_name}: {assign_res.error_code}")

    assigned_domains: list[str] = []
    unassigned_domains: list[str] = []
    for item in list((assign_res.data or {}).get("objects") or []):
        if not isinstance(item, dict):
            continue
        dom_name = str((item.get("dependent-domain") or {}).get("name") or "").strip()
        status = str(item.get("assignment-status") or "").strip().lower().replace("-", "_")
        if dom_name and dom_name in all_domains:
            if status in {"never_assigned", ""}:
                unassigned_domains.append(dom_name)
            else:
                assigned_domains.append(dom_name)

    if not assigned_domains:
        pytest.skip(f"No CMA domain in {all_domains} has an assigned Global Policy for EA-021 probe")

    target_cma = assigned_domains[0]
    probe_commands = ("show-hosts", "show-networks", "show-groups", "show-services-tcp", "show-service-groups")
    glb_by_uid: dict[str, dict[str, Any]] = {}
    for cmd in probe_commands:
        res = await apikey_client.api_call(
            mgmt_name,
            cmd,
            {"limit": 500, "details-level": "full"},
            domain="Global",
        )
        if not res.success:
            continue
        for obj in list((res.data or {}).get("objects") or []):
            if isinstance(obj, dict) and obj.get("uid"):
                glb_by_uid[str(obj["uid"])] = obj

    cma_shared_checked = 0
    for cmd in probe_commands:
        res = await apikey_client.api_call(
            mgmt_name,
            cmd,
            {"limit": 500, "details-level": "full"},
            domain=target_cma,
        )
        if not res.success:
            continue
        for obj in list((res.data or {}).get("objects") or []):
            if not isinstance(obj, dict):
                continue
            dom_type = str((obj.get("domain") or {}).get("domain-type") or "").strip().lower()
            if dom_type not in {"global domain", "data domain"}:
                continue
            uid = str(obj.get("uid") or "")
            if uid in glb_by_uid:
                cma_shared_checked += 1
                # Compare persistent payload keys at details-level="full" (read-only / meta-info may reflect session locks)
                glb_obj = glb_by_uid[uid]
                for k in sorted((set(glb_obj.keys()) | set(obj.keys())) - {"meta-info", "read-only"}):
                    assert obj.get(k) == glb_obj.get(k), f"EA-021 field drift on {uid} key={k}"

    if unassigned_domains:
        unassigned_res = await apikey_client.api_call(
            mgmt_name,
            "show-hosts",
            {"limit": 500, "details-level": "full"},
            domain=unassigned_domains[0],
        )
        assert unassigned_res.success
        unassigned_global = [
            o
            for o in list((unassigned_res.data or {}).get("objects") or [])
            if str((o.get("domain") or {}).get("domain-type") or "").strip().lower() == "global domain"
        ]
        assert unassigned_global == []

    logger.info(
        f"ea_021_probe cma={target_cma} global_catalog={len(glb_by_uid)} "
        f"matched_full_parity={cma_shared_checked} unassigned={unassigned_domains}"
    )
    assert cma_shared_checked > 0, f"Expected shared Global/data domain objects in assigned CMA {target_cma}"


async def test_ea_034_typed_singular_lookup_404_and_global_resolution(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-034: Typed singular lookups return HTTP 404 ``generic_err_object_not_found`` on wrong type and resolve Global hosts."""
    for dom in all_domains:
        hosts_res = await apikey_client.api_call(
            mgmt_name,
            "show-hosts",
            {"limit": 100, "details-level": "full"},
            domain=dom,
        )
        if not hosts_res.success:
            continue
        hosts = list((hosts_res.data or {}).get("objects") or [])
        glb_host = next(
            (
                o
                for o in hosts
                if str((o.get("domain") or {}).get("domain-type") or "").strip().lower() == "global domain"
            ),
            None,
        )
        sample_host = glb_host or (hosts[0] if hosts else None)
        if sample_host is None or not sample_host.get("name"):
            continue
        host_name = str(sample_host["name"])

        wrong_type = await apikey_client.api_call(
            mgmt_name,
            "show-group",
            {"name": host_name, "details-level": "full"},
            domain=dom,
        )
        assert not wrong_type.success
        assert wrong_type.status_code == 404
        assert wrong_type.error_code == "generic_err_object_not_found"

        if glb_host is not None:
            right_type = await apikey_client.api_call(
                mgmt_name,
                "show-host",
                {"name": host_name, "details-level": "full"},
                domain=dom,
            )
            assert right_type.success, f"CMA show-host failed on Global host {host_name}: {right_type.error_code}"
            assert str((right_type.data or {}).get("uid") or "") == str(glb_host.get("uid") or "")
        logger.info(f"ea_034_probe domain={dom} host={host_name} wrong_type_code={wrong_type.error_code}")
        return

    pytest.skip(f"No domain in {all_domains} has a host object for EA-034 probe")


async def test_ea_022_global_and_local_network_layer_collision(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-022: Domains with an assigned Global Policy expose both local and Global ``Network`` layers."""
    for dom in all_domains:
        res = await apikey_client.api_call(
            mgmt_name,
            "show-access-layers",
            {"limit": 100, "details-level": "full"},
            domain=dom,
        )
        if not res.success:
            continue
        layers = list((res.data or {}).get("access-layers") or [])
        net_layers = [lyr for lyr in layers if lyr.get("name") == "Network"]
        if len(net_layers) >= 2:
            domain_types = {
                str((lyr.get("domain") or {}).get("domain-type") or "") for lyr in net_layers if isinstance(lyr, dict)
            }
            uids = {str(lyr.get("uid") or "") for lyr in net_layers if isinstance(lyr, dict)}
            logger.info(f"ea_022_probe domain={dom} layer_count={len(net_layers)} domain_types={sorted(domain_types)}")
            if "global domain" in domain_types and len(uids) >= 2:
                assert len(domain_types) >= 2
                return

    pytest.skip(f"No domain in {all_domains} has both local and Global 'Network' access layers")


async def test_ea_023_show_global_assignments(
    apikey_client: ArodonataClient,
    mgmt_name: str,
) -> None:
    """EA-023: ``show-global-assignments`` returns assignment records (including ``never_assigned`` / statuses)."""
    res = await apikey_client.api_call(
        mgmt_name,
        "show-global-assignments",
        {"limit": 50, "details-level": "full"},
        domain=None,
    )
    if not res.success and "command" in (res.error_code or "").lower():
        pytest.skip(f"show-global-assignments unsupported on {mgmt_name}: {res.error_code}")
    assert res.success, f"show-global-assignments failed: {res.error_code} {res.error_message}"

    data = res.data if isinstance(res.data, dict) else {}
    objs = data.get("objects")
    assert isinstance(objs, list), f"Expected list in show-global-assignments.objects, got {type(objs)}"
    statuses: list[dict[str, Any]] = []
    for item in objs:
        if not isinstance(item, dict):
            continue
        st = item.get("assignment-status")
        if st is not None:
            assert isinstance(st, str) and st.strip()
        statuses.append(
            {
                "dependent_domain": (item.get("dependent-domain") or {}).get("name"),
                "assignment_status": st,
                "global_access_policy": item.get("global-access-policy"),
            }
        )
    logger.info(f"ea_023_probe count={len(objs)} sample_statuses={statuses[:10]}")


async def test_ea_025_show_sessions_descending_publish_time_across_pages(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-025: ``show-sessions`` returns published sessions in descending ``publish-time`` across pages."""
    chosen_dom: str | None = None
    first_page: list[dict[str, Any]] = []
    total = 0

    for dom in all_domains:
        p0 = await apikey_client.api_call(
            mgmt_name,
            "show-sessions",
            {"view-published-sessions": True, "details-level": "full", "limit": 2, "offset": 0},
            domain=dom,
        )
        if not p0.success:
            continue
        d0 = p0.data or {}
        cand_total = int(d0.get("total") or 0)
        objs0 = list(d0.get("objects") or [])
        if cand_total >= 3 and len(objs0) == 2:
            chosen_dom = dom
            first_page = objs0
            total = cand_total
            break

    if chosen_dom is None:
        pytest.skip(f"No domain in {all_domains} has >= 3 published sessions for multi-page ordering check")

    p1 = await apikey_client.api_call(
        mgmt_name,
        "show-sessions",
        {"view-published-sessions": True, "details-level": "full", "limit": 2, "offset": 2},
        domain=chosen_dom,
    )
    assert p1.success, f"show-sessions page 1 failed: {p1.error_code} {p1.error_message}"
    second_page = list((p1.data or {}).get("objects") or [])
    assert second_page, "Expected non-empty page 1 from show-sessions"

    combined = first_page + second_page
    timestamps: list[int] = []
    for sess in combined:
        raw_posix = (sess.get("publish-time") or {}).get("posix")
        assert raw_posix is not None, f"Missing publish-time.posix in session: {sess}"
        timestamps.append(int(raw_posix))
    logger.info(f"ea_025_probe domain={chosen_dom} total={total} posix_timestamps={timestamps}")
    assert len(timestamps) >= 3
    assert timestamps == sorted(timestamps, reverse=True), (
        f"show-sessions publish-time not descending across page boundary: {timestamps}"
    )


async def test_ea_a1_unknown_field_error_code(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-A1: Unknown field in ``show-sessions`` returns HTTP 400 ``generic_err_invalid_parameter_name``."""
    res = await apikey_client.api_call(
        mgmt_name,
        "show-sessions",
        {"from": "2026-01-01T00:00:00Z", "limit": 1},
        domain=test_domain_a,
    )
    logger.info(
        f"ea_a1_probe status={res.status_code} error_code={res.error_code} "
        f"error_message={res.error_message!r} data={res.data}"
    )
    assert not res.success
    assert res.status_code == 400
    assert res.error_code == "generic_err_invalid_parameter_name"
    assert "Unrecognized parameter [from]" in (res.error_message or "")


async def test_ea_a2_invalid_enum_missing_required_and_type_mismatch(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-A2: Capture live HTTP 400 error codes for invalid enum, missing required field, and type mismatch."""
    res_enum = await apikey_client.api_call(
        mgmt_name,
        "show-sessions",
        {"details-level": "invalid_enum_probe", "limit": 1},
        domain=test_domain_a,
    )
    res_missing = await apikey_client.api_call(
        mgmt_name,
        "show-task",
        {},
        domain=test_domain_a,
    )
    res_type = await apikey_client.api_call(
        mgmt_name,
        "show-sessions",
        {"limit": "not_an_integer"},
        domain=test_domain_a,
    )

    logger.info(
        f"ea_a2_probe enum={(res_enum.status_code, res_enum.error_code, res_enum.error_message, res_enum.data)} "
        f"missing={(res_missing.status_code, res_missing.error_code, res_missing.error_message, res_missing.data)} "
        f"type={(res_type.status_code, res_type.error_code, res_type.error_message, res_type.data)}"
    )
    for label, res in (("enum", res_enum), ("missing", res_missing), ("type", res_type)):
        assert not res.success, f"Expected failure for {label} negative probe"
        assert res.status_code == 400, f"Expected HTTP 400 for {label}, got {res.status_code}"
        assert res.error_code, f"Expected non-empty error_code for {label}"


async def test_ea_p1_live_vs_names_match_allowlist_regex(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-P1: Live VS and VSX gateway names satisfy ``^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$``."""
    outcome = await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="force")
    assert not outcome.failed_domains, f"Asset refresh failed: {outcome.failed_domains}"

    assets = await apikey_client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    vs_assets = [
        a
        for a in assets
        if a.domain_name in set(all_domains)
        and a.asset_role in {"virtual_system", "vsx_gateway", "vsx_cluster", "vsx_cluster_member"}
    ]
    logger.info(
        f"ea_p1_probe total_assets={len(assets)} vs_asset_count={len(vs_assets)} vs_names={[a.name for a in vs_assets]}"
    )
    if not vs_assets:
        pytest.skip(f"No VS/VSX gateway assets present in domains {all_domains}")

    for asset in vs_assets:
        validated = validate_vs_token(asset.name, label="vs_name")
        assert validated == asset.name


async def test_ea_s5_show_changes_r82_wrapper_shape(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-S5: Capture live R82+ ``show-changes`` payload shape (``operations`` container and item keys)."""
    ver_res = await apikey_client.api_call(mgmt_name, "show-api-versions")
    api_ver = (ver_res.data or {}).get("current-version") if ver_res.success else None

    candidates: list[tuple[str, str, str, str]] = []
    for dom in all_domains:
        sess_res = await apikey_client.api_call(
            mgmt_name,
            "show-sessions",
            {"view-published-sessions": True, "details-level": "full", "limit": 20, "offset": 0},
            domain=dom,
        )
        if not sess_res.success:
            continue
        sessions = list((sess_res.data or {}).get("objects") or [])
        for idx in range(len(sessions) - 1):
            newer = sessions[idx]
            older = sessions[idx + 1]
            pub_changes = int(
                newer.get("changes") or newer.get("number-of-published-changes") or newer.get("published-changes") or 0
            )
            if pub_changes > 0 and newer.get("uid") and older.get("uid"):
                user_name = str(newer.get("user-name") or "")
                candidates.append((dom, str(older["uid"]), str(newer["uid"]), user_name))

    if not candidates:
        pytest.skip(f"No domain in {all_domains} has adjacent published sessions with changes > 0")

    # Prefer non-system admin sessions first so we inspect user object/rule edits when available.
    ordered = sorted(candidates, key=lambda item: item[3] == "system_admin")
    # R82+ does not always materialize a show-changes bucket for every published
    # session pair (observed live: task-details with total=1 but changes=[]). Probe
    # bounded candidates until one returns a non-empty changes list; skip cleanly if none do.
    dom = user_name = ""
    changes: list[Any] = []
    for cand_dom, cand_older, cand_newer, cand_user in ordered[:10]:
        ch_res = await apikey_client.api_call(
            mgmt_name,
            "show-changes",
            {"from-session": cand_older, "to-session": cand_newer, "details-level": "full"},
            domain=cand_dom,
            wait_for_task=True,
        )
        assert ch_res.success, f"show-changes failed: {ch_res.error_code} {ch_res.error_message}"

        tasks = list((ch_res.data or {}).get("tasks") or [])
        assert tasks, f"Expected tasks in show-changes response: {ch_res.data}"
        task_details = list(tasks[0].get("task-details") or [])
        assert task_details, f"Expected task-details in show-changes task: {tasks[0]}"
        changes = list(task_details[0].get("changes") or [])
        if changes:
            dom, user_name = cand_dom, cand_user
            break

    if not changes:
        pytest.skip(
            f"None of the first {min(len(ordered), 10)} candidate session pairs returned "
            "a materialized show-changes bucket (all probed candidates had changes=[])"
        )

    first_bucket = changes[0]
    assert isinstance(first_bucket, Mapping)
    bucket_keys = sorted(first_bucket.keys())
    ops_container = (
        first_bucket.get("operations") if isinstance(first_bucket.get("operations"), Mapping) else first_bucket
    )
    assert isinstance(ops_container, Mapping)
    op_keys = sorted(ops_container.keys())
    sample_item_keys: list[str] = []
    for op_key in (
        "added-objects",
        "modified-objects",
        "deleted-objects",
        "added-rules",
        "modified-rules",
        "deleted-rules",
    ):
        items = ops_container.get(op_key)
        if isinstance(items, list) and items:
            first_item = items[0]
            if isinstance(first_item, Mapping):
                sample_item_keys.append(f"{op_key}:{sorted(first_item.keys())}")

    logger.info(
        f"ea_s5_probe api_version={api_ver} domain={dom} user={user_name} "
        f"bucket_keys={bucket_keys} op_keys={op_keys} sample_item_keys={sample_item_keys}"
    )
    has_op_buckets = any(
        k in ops_container
        for k in (
            "added-objects",
            "modified-objects",
            "deleted-objects",
            "added-rules",
            "modified-rules",
            "deleted-rules",
        )
    )
    assert has_op_buckets, f"Expected Check Point change buckets in show-changes, got {bucket_keys} / {op_keys}"


async def test_ea_t1_peer_address_policy_sni_live_tls(mgmt_ip: str, tmp_path: Path) -> None:
    """EA-T1: Live Management API accepts hostname SNI on pinned-IP ``PeerAddressPolicy`` connections."""
    sni_hostname = "cp-sni-probe.arodonata.local"
    policy = PeerAddressPolicy(
        pinned_ips={sni_hostname: [mgmt_ip]},
        require_pinned_hostnames=True,
    )
    transport = _guarded_tofu_transport(
        sni_hostname,
        tmp_path / "sni_known_hosts.json",
        peer_address_policy=policy,
    )
    try:
        res = await transport.execute(sni_hostname, "show-api-versions", {})
    finally:
        await transport.close()

    data = res.data if isinstance(res.data, dict) else {}
    logger.info(
        f"ea_t1_probe sni={sni_hostname} pinned_ip={mgmt_ip} success={res.success} "
        f"status={res.status_code} error_code={res.error_code} current_version={data.get('current-version')}"
    )
    assert (res.success and "current-version" in data) or res.error_code == "generic_err_missing_required_header"


async def test_ea_t2_show_task_nonexistent_uuid_404(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    test_domain_a: str,
) -> None:
    """EA-T2: ``show-task`` on nonexistent UUID returns HTTP 404 / not-found and ``TaskWaiter`` fails fast."""
    bogus_uid = str(uuid.uuid4())
    res = await apikey_client.api_call(
        mgmt_name,
        "show-task",
        {"task-id": bogus_uid, "details-level": "standard"},
        domain=test_domain_a,
        wait_for_task=False,
    )
    logger.info(
        f"ea_t2_probe status={res.status_code} error_code={res.error_code} "
        f"error_message={res.error_message!r} data={res.data}"
    )
    assert not res.success
    assert res.status_code == 404
    assert res.error_code == "generic_err_object_not_found"

    polls = 0

    async def _poll(payload: dict[str, Any]) -> ApiCallResult:
        nonlocal polls
        polls += 1
        return await apikey_client.api_call(
            mgmt_name,
            "show-task",
            payload,
            domain=test_domain_a,
            wait_for_task=False,
        )

    waiter = TaskWaiter(initial_delay=0.0, task_timeout=15.0)
    with pytest.raises(TaskPollError):
        await waiter.wait_for_tasks(bogus_uid, _poll)
    assert polls == 1, f"Expected TaskWaiter to fail fast on attempt 1, got {polls} polls"


# ---------------------------------------------------------------------------
# Optional Standalone SMS probes (EA-S1..S3)
# ---------------------------------------------------------------------------


async def test_ea_s1_standalone_sms_rejects_login_with_domain(tmp_path: Path) -> None:
    """EA-S1: Standalone SMS rejects ``login`` payloads carrying ``domain`` and accepts domainless login."""
    sms_host, auth_fields = _get_sms_config()
    transport = _guarded_tofu_transport(sms_host, tmp_path / "sms_known_hosts.json")
    try:
        bad_payload = dict(auth_fields)
        bad_payload["domain"] = "Global"
        res_with_dom = await transport.execute(sms_host, "login", bad_payload)
        logger.info(
            f"ea_s1_probe_with_domain sms_host={sms_host} success={res_with_dom.success} "
            f"status={res_with_dom.status_code} error_code={res_with_dom.error_code} "
            f"error_message={res_with_dom.error_message!r}"
        )
        assert not res_with_dom.success
        assert "sid" not in (res_with_dom.data or {})

        await _sms_acquire_sid(transport, sms_host, auth_fields)
    finally:
        await transport.close()


async def test_ea_s2_standalone_sms_show_domains(tmp_path: Path) -> None:
    """EA-S2: Standalone SMS answers ``show-domains`` with an empty list or command-not-found."""
    sms_host, auth_fields = _get_sms_config()
    transport = _guarded_tofu_transport(sms_host, tmp_path / "sms_known_hosts.json")
    try:
        sid = await _sms_acquire_sid(transport, sms_host, auth_fields)
        res = await transport.execute(sms_host, "show-domains", {"details-level": "standard"}, sid=sid)
        logger.info(
            f"ea_s2_probe sms_host={sms_host} success={res.success} status={res.status_code} "
            f"error_code={res.error_code} error_message={res.error_message!r} "
            f"objects={(res.data or {}).get('objects') if isinstance(res.data, dict) else None}"
        )
        if res.success:
            objs = (res.data or {}).get("objects")
            assert objs == [], f"Expected empty objects from standalone SMS show-domains, got {objs}"
        else:
            err = (res.error_code or "").lower()
            assert "not_found" in err or "not_recognized" in err or res.status_code in (400, 404), (
                f"Unexpected standalone SMS show-domains failure: {res.status_code} {res.error_code} {res.error_message}"
            )
    finally:
        await transport.close()


async def test_ea_s3_standalone_sms_rejects_mds_commands(tmp_path: Path) -> None:
    """EA-S3: Standalone SMS rejects MDS-only ``show-global-domain`` and ``show-mdss``."""
    sms_host, auth_fields = _get_sms_config()
    transport = _guarded_tofu_transport(sms_host, tmp_path / "sms_known_hosts.json")
    try:
        sid = await _sms_acquire_sid(transport, sms_host, auth_fields)
        global_res = await transport.execute(sms_host, "show-global-domain", {"name": "Global"}, sid=sid)
        mdss_res = await transport.execute(sms_host, "show-mdss", {}, sid=sid)
        logger.info(
            f"ea_s3_probe sms_host={sms_host} "
            f"show_global_domain={(global_res.status_code, global_res.error_code, global_res.error_message)} "
            f"show_mdss={(mdss_res.status_code, mdss_res.error_code, mdss_res.error_message)}"
        )
        assert not global_res.success, f"Expected show-global-domain to fail on SMS, got {global_res.data}"
        assert not mdss_res.success, f"Expected show-mdss to fail on SMS, got {mdss_res.data}"
    finally:
        await transport.close()


async def test_ea_035_run_script_foreign_domain_404(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-035: Targeting a physical node UID via ``run-script`` from a foreign CMA domain returns HTTP 404."""
    from tests.integration.ro_guard import ReadOnlyLabViolationError

    outcome = await apikey_client.refresh_assets(mgmt_name=mgmt_name, domains=all_domains, mode="smart")
    assert not outcome.failed_domains, f"Asset refresh failed: {outcome.failed_domains}"

    assets = await apikey_client.get_gateways(mgmt_name=mgmt_name, cache_mode="cache")
    by_uid = {a.uid: a for a in assets}
    cross_pair: tuple[str, str, str] | None = None
    for asset in assets:
        if asset.asset_role == "virtual_system" and asset.parent_uid and asset.parent_uid in by_uid:
            parent = by_uid[asset.parent_uid]
            if parent.domain_name != asset.domain_name:
                cross_pair = (asset.domain_name, parent.domain_name, parent.uid)
                break
    if cross_pair is None:
        pytest.skip(f"No cross-domain VSX parent/child pair present across domains {all_domains}")

    vs_domain, parent_domain, parent_uid = cross_pair
    try:
        foreign_res = await apikey_client.api_call(
            mgmt_name,
            "run-script",
            {"script-name": "arodonata-collect-routes-v1", "targets": [parent_uid]},
            domain=vs_domain,
            wait_for_task=False,
        )
    except ReadOnlyLabViolationError:
        pytest.skip("EA-035 live run-script probe requires allow_ro_cprid=True on ReadOnlyTransportGuard")

    logger.info(
        f"ea_035_probe vs_domain={vs_domain} parent_domain={parent_domain} "
        f"status={foreign_res.status_code} error_code={foreign_res.error_code}"
    )
    assert not foreign_res.success
    assert foreign_res.status_code == 404
    assert foreign_res.error_code == "generic_err_object_not_found"


async def test_ea_036_vsw_generic_object_shape(
    apikey_client: ArodonataClient,
    mgmt_name: str,
    all_domains: list[str],
) -> None:
    """EA-036: Inspect CPMI ``show-generic-objects`` L2 Virtual Switch vs Bridge Firewall VS payload shape."""
    from arodonata.core.models.assets import Asset

    vsw_objects: list[tuple[str, dict[str, Any]]] = []
    for dom in all_domains[:6]:
        for cls_name in (
            "com.checkpoint.objects.classes.dummy.CpmiVsClusterNetobj",
            "com.checkpoint.objects.classes.dummy.CpmiVsNetobj",
        ):
            res = await apikey_client.api_call(
                mgmt_name,
                "show-generic-objects",
                {"class-name": cls_name, "limit": 50, "details-level": "full"},
                domain=dom,
            )
            if not res.success:
                continue
            for obj in list((res.data or {}).get("objects") or []):
                if not isinstance(obj, dict):
                    continue
                if (
                    obj.get("isBridge") is True
                    or str(obj.get("firewall") or "").strip().upper() == "NOT_MINUS_INSTALLED"
                ):
                    vsw_objects.append((dom, obj))

    if not vsw_objects:
        pytest.skip(f"No L2 Virtual Switch / Bridge VS generic objects present in domains {all_domains[:6]}")

    for dom, obj in vsw_objects:
        classified = Asset.from_cp_dict(mgmt_name, dom, obj)
        fw_val = str(obj.get("firewall") or "").strip().upper()
        if fw_val == "INSTALLED":
            assert classified.asset_role == "virtual_system"
        elif fw_val == "NOT_MINUS_INSTALLED" and not str(obj.get("ipaddr") or "").strip():
            assert classified.asset_role == "virtual_switch"
