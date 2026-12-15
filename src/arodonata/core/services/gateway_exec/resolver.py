"""Unified gateway, cluster member, cross-domain VSX, VSNext SMO, and non-SIC target resolution."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.models.assets import Asset, classify_asset_platform, classify_asset_role
from arodonata.core.models.gateway_exec import RawSshTarget
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.services.gateway_exec._coalescer import target_execution_domain

NON_SIC_ROLES: frozenset[str] = frozenset(
    {
        "management_server",
        "mds",
        "log_server",
        "maestro_orchestrator",
        "mho",
        "raw_ssh",
    }
)


def classify_execution_role(asset: Asset) -> str:
    """Classify an `Asset` for execution, detecting Maestro Orchestrators (`maestro_orchestrator`) and non-SIC hosts."""
    base_role = classify_asset_role(asset)
    if base_role in ("virtual_switch", "interoperable_device"):
        return base_role
    t_low = asset.type.lower()
    hw_low = (asset.hardware or "").lower()
    class_low = str(asset.raw_data.get("class-name") or "").lower()
    if (
        "maestro-orchestrator" in t_low
        or "maestro_orchestrator" in t_low
        or "mho" in t_low
        or "maestro-orchestrator" in class_low
        or (base_role in ("management_server", "unknown") and ("orchestrator" in hw_low or "mho" in hw_low))
    ):
        return "maestro_orchestrator"
    return base_role


def is_non_sic_target(target: GatewayCliTarget) -> bool:
    """Return `True` if `target` is non-SIC managed and MUST NOT fall back to Check Point CPRID `run-script`."""
    return (not target.is_sic_managed) or (target.target_role in NON_SIC_ROLES)


def _extract_raw_vsid(asset: Asset) -> int | None:
    """Extract an integer VSID from `asset.raw_data` or trailing/delimited `VS_<n>` name token."""
    for key in ("vsid", "vs-id", "vs_id", "virtual-system-id"):
        raw_vsid = asset.raw_data.get(key)
        if raw_vsid is not None and raw_vsid != "" and not isinstance(raw_vsid, bool):
            try:
                return int(raw_vsid)
            except (TypeError, ValueError):
                pass
    m = re.search(r"(?:^|_)VS_?(\d+)(?:_|$)", asset.name, re.IGNORECASE)
    return int(m.group(1)) if m else None


def _extract_ref_tokens(raw_ref: Any) -> list[str]:
    """Extract identifier tokens from a scalar string or Check Point object reference dict."""
    if isinstance(raw_ref, str):
        tok = raw_ref.strip()
        return [tok] if tok else []
    if isinstance(raw_ref, Mapping):
        tokens: list[str] = []
        for key in ("uid", "id", "asset_id", "asset-id", "name"):
            val = raw_ref.get(key)
            if isinstance(val, str) and val.strip():
                tokens.append(val.strip())
        return tokens
    return []


def _match_asset_by_ref(
    ref: str,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    *,
    exclude_uid: str | None = None,
) -> Asset | None:
    """Resolve an asset reference token (`uid`, `id`, `asset_id`, `name`, or `ipv4_address`) within `scoped_assets`."""
    tok = ref.strip()
    if not tok:
        return None
    for lookup in (by_uid, by_id, by_asset_id):
        cand = lookup.get(tok)
        if cand is not None and cand.uid != exclude_uid:
            return cand
    tok_cf = tok.casefold()
    for asset in scoped_assets:
        if asset.uid == exclude_uid:
            continue
        if asset.name.casefold() == tok_cf or (asset.ipv4_address and asset.ipv4_address == tok):
            return asset
    return None


def _is_vs_slot_stub(asset: Asset) -> bool:
    """Return `True` when `asset` represents a standalone VSX slot stub (`vs_slot_obj`)."""
    t_low = asset.type.lower()
    return t_low == "vs_slot_obj" or "vsslotobj" in t_low


def _resolve_slot_parent(
    slot_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    *,
    exclude_uid: str,
) -> Asset | None:
    """Locate the physical VSX/ElasticXL parent referenced by a `vs_slot_obj` stub."""
    direct_refs: list[str] = [r for r in (slot_asset.parent_id, slot_asset.parent_uid, slot_asset.parent_asset_id) if r]
    for key in ("vsx-gateway", "vsxGateway", "vsx-cluster", "contained-in", "parent"):
        direct_refs.extend(_extract_ref_tokens(slot_asset.raw_data.get(key)))
    for ref in direct_refs:
        parent = _match_asset_by_ref(ref, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=exclude_uid)
        if parent is not None and not _is_vs_slot_stub(parent):
            return parent
    return None


def _slot_matches_target(slot_asset: Asset, target_asset: Asset, parent: Asset) -> bool:
    """Return `True` if `slot_asset` describes `target_asset` (by target UID or name)."""
    for key in ("linked-target", "target-uid", "virtual-system-uid"):
        if target_asset.uid in _extract_ref_tokens(slot_asset.raw_data.get(key)):
            return True
    s_cf = slot_asset.name.casefold()
    t_cf = target_asset.name.casefold()
    return s_cf == t_cf or s_cf == f"{parent.name.casefold()}_{t_cf}"


def _find_vsx_parent(
    gateway_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
) -> tuple[Asset | None, int | None]:
    """Locate the physical VSX parent across domains and optional inherited VSID from slot metadata."""
    for lookup, key in (
        (by_id, gateway_asset.parent_id),
        (by_uid, gateway_asset.parent_uid),
        (by_asset_id, gateway_asset.parent_asset_id),
    ):
        if key and key in lookup:
            return lookup[key], None

    for key in ("vsx-gateway", "vsx-cluster", "contained-in", "parent", "vsx"):
        for tok in _extract_ref_tokens(gateway_asset.raw_data.get(key)):
            parent = _match_asset_by_ref(tok, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid)
            if parent is not None:
                return parent, None

    for other in scoped_assets:
        if other.uid == gateway_asset.uid or _is_vs_slot_stub(other):
            continue
        if gateway_asset.uid in other.virtual_system_uids or gateway_asset.asset_id in other.virtual_system_asset_ids:
            return other, None

    for slot_asset in scoped_assets:
        if slot_asset.uid == gateway_asset.uid or not _is_vs_slot_stub(slot_asset):
            continue
        parent = _resolve_slot_parent(
            slot_asset, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid
        )
        if parent is not None and _slot_matches_target(slot_asset, gateway_asset, parent):
            return parent, _extract_raw_vsid(slot_asset)

    return None, None


def _lookup_smo_ref(gateway_asset: Asset, smo_mapping: Mapping[str, str] | None) -> str | None:
    """Resolve an explicit SMO chassis reference from `smo_mapping` or `raw_data` annotations."""
    for key in ("smo-chassis", "smo_chassis", "parent-smo"):
        tokens = _extract_ref_tokens(gateway_asset.raw_data.get(key))
        if tokens:
            return tokens[0]
    if not smo_mapping:
        return None
    candidates = [
        gateway_asset.uid,
        gateway_asset.asset_id,
        gateway_asset.name,
        f"{gateway_asset.domain_name}/{gateway_asset.name}",
    ]
    if gateway_asset.ipv4_address:
        candidates.append(gateway_asset.ipv4_address)
    for cand in candidates:
        if cand in smo_mapping and str(smo_mapping[cand]).strip():
            return str(smo_mapping[cand]).strip()
    lowered = {str(k).strip().casefold(): str(v).strip() for k, v in smo_mapping.items() if str(v).strip()}
    for cand in candidates:
        matched = lowered.get(cand.casefold())
        if matched:
            return matched
    return None


def _is_unlinked_vgw_candidate(gateway_asset: Asset) -> bool:
    """Return `True` when `gateway_asset` is an unlinked Open-server / VSNext Virtual Gateway candidate."""
    if gateway_asset.type not in ("simple-gateway", "CpmiGatewayPlain"):
        return False
    if gateway_asset.parent_id or gateway_asset.parent_uid or gateway_asset.parent_asset_id:
        return False
    hw_low = (gateway_asset.hardware or "").lower()
    return (
        "open server" in hw_low
        or "vgw" in gateway_asset.name.lower()
        or classify_asset_platform(gateway_asset) == "elasticxl"
    )


def _find_vsnext_smo_parent(
    gateway_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    smo_mapping: Mapping[str, str] | None,
) -> tuple[Asset | None, str | None, int | None]:
    """Resolve a parent ElasticXL/SMO chassis for a VSNext Virtual Gateway from config or inventory."""
    vsid_val = _extract_raw_vsid(gateway_asset)
    smo_ref = _lookup_smo_ref(gateway_asset, smo_mapping)
    if smo_ref is not None:
        matched = _match_asset_by_ref(smo_ref, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid)
        return (matched, None, vsid_val) if matched is not None else (None, smo_ref, vsid_val)

    if not _is_unlinked_vgw_candidate(gateway_asset):
        return None, None, None

    smo_candidates = [
        cand
        for cand in scoped_assets
        if cand.uid != gateway_asset.uid
        and not _is_vs_slot_stub(cand)
        and (
            classify_asset_platform(cand) == "elasticxl"
            or "elasticxl" in (cand.hardware or "").lower()
            or classify_asset_role(cand) in ("vsx_gateway", "vsx_cluster")
        )
    ]
    for cand in smo_candidates:
        if gateway_asset.uid in cand.virtual_system_uids or gateway_asset.asset_id in cand.virtual_system_asset_ids:
            return cand, None, vsid_val

    smo_by_uid = {c.uid: c for c in smo_candidates}
    for slot_asset in scoped_assets:
        if slot_asset.uid == gateway_asset.uid or not _is_vs_slot_stub(slot_asset):
            continue
        parent = _resolve_slot_parent(
            slot_asset, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid
        )
        if parent is not None and parent.uid in smo_by_uid and _slot_matches_target(slot_asset, gateway_asset, parent):
            return parent, None, vsid_val if vsid_val is not None else _extract_raw_vsid(slot_asset)

    return None, None, None


def resolve_gateway_cli_targets(
    gateway_asset: Asset,
    all_assets: Sequence[Asset],
    *,
    smo_mapping: Mapping[str, str] | None = None,
) -> list[GatewayCliTarget]:
    """Resolve a gateway, cluster, VSX/VSNext VS, or non-SIC management/MHO asset into CLI execution targets.

    - `virtual_switch` -> `[]` (L2-only switch excluded from CLI execution)
    - `management_server` / `mds` / `log_server` / `maestro_orchestrator` -> `[target]` (`is_sic_managed=False`)
    - `simple-gateway` -> `[gateway_asset]` (or ElasticXL SMO chassis/members when mapped/discovered for VSNext VGW)
    - `simple-cluster` / `CpmiGatewayCluster` -> each `cluster-member` linked to the cluster
    - `virtual-system` / `CpmiVsNetobj` / `CpmiVsClusterNetobj` -> cross-domain physical VSX parent (`VS0`) or members
    """
    exec_role = classify_execution_role(gateway_asset)
    if exec_role == "virtual_switch":
        return []
    if exec_role in NON_SIC_ROLES:
        return [
            GatewayCliTarget(
                mgmt_name=gateway_asset.mgmt_name,
                domain_name=gateway_asset.domain_name,
                node_domain_name=gateway_asset.domain_name,
                gateway_id=gateway_asset.id,
                gateway_asset_id=gateway_asset.asset_id,
                gateway_uid=gateway_asset.uid,
                gateway_name=gateway_asset.name,
                gateway_type=gateway_asset.type,
                node_uid=gateway_asset.uid,
                node_name=gateway_asset.name,
                node_ipv4=gateway_asset.ipv4_address,
                is_sic_managed=False,
                target_role=exec_role,
            )
        ]

    scoped_assets = [a for a in all_assets if a.mgmt_name == gateway_asset.mgmt_name]
    by_uid: dict[str, Asset] = {a.uid: a for a in scoped_assets}
    by_id: dict[str, Asset] = {a.id: a for a in scoped_assets}
    by_asset_id: dict[str, Asset] = {a.asset_id: a for a in scoped_assets}

    is_vs = (
        exec_role == "virtual_system"
        or "virtual-system" in gateway_asset.type.lower()
        or gateway_asset.type in ("vs-netobj", "CpmiVsNetobj", "CpmiVsClusterNetobj")
    )
    vsid_val: int | None = _extract_raw_vsid(gateway_asset) if is_vs else None
    use_vs_context = is_vs
    execution_root = gateway_asset
    vsx_parent_resolved = True

    if is_vs:
        parent, slot_vsid = _find_vsx_parent(gateway_asset, scoped_assets, by_uid, by_id, by_asset_id)
        if parent is not None:
            execution_root = parent
        else:
            vsx_parent_resolved = False
        if vsid_val is None and slot_vsid is not None:
            vsid_val = slot_vsid
    else:
        smo_parent, smo_host, smo_vsid = _find_vsnext_smo_parent(
            gateway_asset, scoped_assets, by_uid, by_id, by_asset_id, smo_mapping
        )
        if smo_host is not None:
            smo_ipv4: str | None = None
            try:
                if isinstance(ipaddress.ip_address(smo_host), ipaddress.IPv4Address):
                    smo_ipv4 = smo_host
            except ValueError:
                smo_ipv4 = None
            return [
                GatewayCliTarget(
                    mgmt_name=gateway_asset.mgmt_name,
                    domain_name=gateway_asset.domain_name,
                    node_domain_name=gateway_asset.domain_name,
                    gateway_id=gateway_asset.id,
                    gateway_asset_id=gateway_asset.asset_id,
                    gateway_uid=gateway_asset.uid,
                    gateway_name=gateway_asset.name,
                    gateway_type=gateway_asset.type,
                    node_uid="",
                    node_name=smo_host,
                    node_ipv4=smo_ipv4,
                    vsid=smo_vsid,
                    vs_name=gateway_asset.name,
                    is_sic_managed=True,
                    target_role=exec_role,
                )
            ]
        if smo_parent is not None:
            execution_root = smo_parent
            use_vs_context = True
            if vsid_val is None and smo_vsid is not None:
                vsid_val = smo_vsid

    member_assets: list[Asset] = []
    seen_member_uids: set[str] = set()
    for m_uid in execution_root.member_uids:
        m_asset = by_uid.get(m_uid)
        if m_asset is not None and m_asset.uid not in seen_member_uids:
            seen_member_uids.add(m_asset.uid)
            member_assets.append(m_asset)

    for other in scoped_assets:
        if other.uid in seen_member_uids or other.uid == execution_root.uid:
            continue
        if (
            other.parent_uid == execution_root.uid
            or other.parent_id == execution_root.id
            or other.parent_asset_id == execution_root.asset_id
        ) and "member" in other.type.lower():
            seen_member_uids.add(other.uid)
            member_assets.append(other)

    nodes = member_assets if member_assets else [execution_root]
    node_domain_unresolved = is_vs and not vsx_parent_resolved
    targets: list[GatewayCliTarget] = []
    for node in nodes:
        targets.append(
            GatewayCliTarget(
                mgmt_name=gateway_asset.mgmt_name,
                domain_name=gateway_asset.domain_name,
                node_domain_name=node.domain_name,
                node_domain_unresolved=node_domain_unresolved,
                gateway_id=gateway_asset.id,
                gateway_asset_id=gateway_asset.asset_id,
                gateway_uid=gateway_asset.uid,
                gateway_name=gateway_asset.name,
                gateway_type=gateway_asset.type,
                node_uid=node.uid,
                node_name=node.name,
                node_ipv4=node.ipv4_address or gateway_asset.ipv4_address,
                vsid=vsid_val,
                vs_name=gateway_asset.name if use_vs_context else None,
                is_sic_managed=True,
                target_role=exec_role,
            )
        )
    return targets


def _coerce_raw_target(item: RawSshTarget | Mapping[str, Any] | str) -> RawSshTarget:
    if isinstance(item, RawSshTarget):
        return item
    if isinstance(item, Mapping):
        return RawSshTarget.model_validate(item)
    return RawSshTarget(host=str(item))


def resolve_execution_targets(
    assets: Sequence[Asset],
    all_assets: Sequence[Asset],
    *,
    raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None = None,
    smo_mapping: Mapping[str, str] | None = None,
    include_non_sic: bool = False,
) -> list[GatewayCliTarget]:
    """Resolve Check Point inventory assets and explicit raw SSH hosts into deduplicated `GatewayCliTarget` items."""
    resolved: list[GatewayCliTarget] = []
    seen_keys: set[tuple[str, str, str, str, int | None, str | None, int | None]] = set()

    def _append(target: GatewayCliTarget) -> None:
        key = (
            target.mgmt_name,
            target.domain_name,
            target.gateway_uid,
            target.node_uid or target.node_name,
            target.vsid,
            target.vs_name,
            target.ssh_port,
        )
        if key not in seen_keys:
            seen_keys.add(key)
            resolved.append(target)

    for asset in assets:
        role = classify_execution_role(asset)
        if role in ("virtual_switch", "interoperable_device") or _is_vs_slot_stub(asset):
            continue
        if role in NON_SIC_ROLES and not include_non_sic:
            continue
        for target in resolve_gateway_cli_targets(asset, all_assets, smo_mapping=smo_mapping):
            _append(target)

    for raw_item in raw_targets or ():
        raw = _coerce_raw_target(raw_item)
        raw_ipv4: str | None = None
        try:
            if isinstance(ipaddress.ip_address(raw.host), ipaddress.IPv4Address):
                raw_ipv4 = raw.host
        except ValueError:
            raw_ipv4 = None
        raw_dom = raw.domain_name or "__raw__"
        _append(
            GatewayCliTarget(
                mgmt_name=raw.mgmt_name or "__raw__",
                domain_name=raw_dom,
                node_domain_name=raw_dom,
                gateway_uid=raw.host,
                gateway_name=raw.name or raw.host,
                gateway_type="raw_ssh",
                node_uid=raw.host,
                node_name=raw.host,
                node_ipv4=raw_ipv4,
                is_sic_managed=False,
                target_role=raw.target_role or "raw_ssh",
                ssh_port=raw.port,
            )
        )

    return resolved


def extract_cprid_execution_domains(targets: Sequence[GatewayCliTarget]) -> dict[str, list[str]]:
    """Return sorted unique physical CPRID execution domains per `mgmt_name`, excluding non-SIC and unresolved VS targets."""
    grouped: dict[str, dict[str, str]] = {}
    for target in targets:
        if is_non_sic_target(target) or target.node_domain_unresolved:
            continue
        m_name = (target.mgmt_name or "").strip()
        exec_dom = target_execution_domain(target).strip()
        if not m_name or not exec_dom or m_name == "__raw__" or exec_dom == "__raw__":
            continue
        dom_map = grouped.setdefault(m_name, {})
        dom_map.setdefault(exec_dom.casefold(), exec_dom)
    return {m_name: sorted(dom_map.values()) for m_name, dom_map in sorted(grouped.items())}


__all__ = [
    "NON_SIC_ROLES",
    "_extract_raw_vsid",
    "_is_unlinked_vgw_candidate",
    "classify_execution_role",
    "extract_cprid_execution_domains",
    "is_non_sic_target",
    "resolve_execution_targets",
    "resolve_gateway_cli_targets",
]
