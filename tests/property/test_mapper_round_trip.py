"""Property-based store/load round-trip and idempotency tests for all 16 cache mappers (P1)."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.cache.mappers import (
    _asset_to_row,
    _cp_object_to_row,
    _cp_service_to_row,
    _domain_to_row,
    _record_to_asset,
    _record_to_cp_object,
    _record_to_cp_service,
    _record_to_domain,
    _record_to_sid_entry,
    _record_to_sync_state,
    _record_to_topology_annotation,
    _record_to_topology_entry,
    _record_to_topology_network_exclusion,
    _sid_entry_to_row,
    _sync_state_to_row,
    _topology_annotation_to_row,
    _topology_entry_to_row,
    _topology_network_exclusion_to_row,
)
from arodonata.adapters.storage.cache.rulebase_mappers import (
    _access_rule_to_row,
    _https_rule_to_row,
    _nat_rule_to_row,
    _package_layer_to_row,
    _record_to_access_rule,
    _record_to_https_rule,
    _record_to_nat_rule,
    _record_to_package_layer,
    _record_to_rulebase_layer,
    _record_to_rulebase_section,
    _record_to_threat_rule,
    _rulebase_layer_to_row,
    _rulebase_section_to_row,
    _threat_rule_to_row,
)
from arodonata.adapters.storage.tables import (
    AccessRuleRecord,
    AssetRecord,
    CPObjectRecord,
    CPServiceRecord,
    DomainRecord,
    DomainSyncStateRecord,
    GatewayTopologyRecord,
    HttpsRuleRecord,
    NatRuleRecord,
    RulebaseLayerRecord,
    RulebasePackageLayerRecord,
    RulebaseSectionRecord,
    SIDCacheRecord,
    ThreatRuleRecord,
    TopologyAnnotationRecord,
    TopologyNetworkExclusionRecord,
)
from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
    ThreatRuleEntry,
)
from arodonata.core.models.services import CPService
from arodonata.core.models.topology import (
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyNetworkExclusion,
)
from tests.property.strategies import (
    access_rule_entries,
    assets,
    cp_objects,
    cp_services,
    domain_infos,
    domain_sync_states,
    gateway_topology_entries,
    https_rule_entries,
    nat_rule_entries,
    rulebase_layer_entries,
    rulebase_package_layer_entries,
    rulebase_section_entries,
    run_async_isolated,
    sid_cache_entries,
    threat_rule_entries,
    topology_annotations,
    topology_network_exclusions,
)

# Fields excluded from equality / idempotency comparison because storage intentionally
# defaults or normalizes them (REQ-CACHE-031 Non-goals / Design D4):
# - `updated_at`: SqlCacheAdapter upserts/timestamps and naive-UTC normalization
# - `original_domain`: documented fallback defaulting to `domain_name`
# - `raw_data`: CPObject serializer intentionally materializes typed fields (`description`, `groups`,
#   and application-site fields) into `raw_data` on first store
_CP_OBJECT_EXCLUDED_ON_FIRST_LOAD = frozenset({"updated_at", "raw_data"})


def _strip_keys(row: dict[str, Any], excluded: frozenset[str]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in excluded}


@pytest.mark.property
@pytest.mark.spec("SCN-CACHE-031-1")
@given(obj=cp_objects(include_raw_data=False))
def test_cp_object_without_raw_data_round_trips_all_caller_fields(obj: CPObject) -> None:
    """Any valid CPObject built directly with raw_data={} preserves all caller-settable fields across store/load."""
    assert obj.raw_data == {}

    async def _run() -> CPObject | None:
        db = DatabaseManager()
        await db.initialize()
        try:
            cache = SqlCacheAdapter(db)
            await cache.upsert_objects([obj])
            return await cache.get_object_by_uid(obj.mgmt_name, obj.domain_name, obj.uid)
        finally:
            await db.close()

    loaded = run_async_isolated(_run)
    assert loaded is not None
    expected = obj.model_dump(exclude=set(_CP_OBJECT_EXCLUDED_ON_FIRST_LOAD))
    actual = loaded.model_dump(exclude=set(_CP_OBJECT_EXCLUDED_ON_FIRST_LOAD))
    assert actual == expected


@pytest.mark.property
@pytest.mark.spec("SCN-CACHE-031-2")
@given(
    dom=domain_infos(),
    sid=sid_cache_entries(),
    sync=domain_sync_states(),
    obj=cp_objects(include_raw_data=False),
    svc=cp_services(),
    asset=assets(),
    topo=gateway_topology_entries(),
    ann=topology_annotations(),
    excl=topology_network_exclusions(),
    pkg_layer=rulebase_package_layer_entries(),
    layer=rulebase_layer_entries(),
    section=rulebase_section_entries(),
    access=access_rule_entries(),
    nat=nat_rule_entries(),
    https=https_rule_entries(),
    threat=threat_rule_entries(),
)
def test_all_16_mapper_pairs_are_store_load_idempotent(
    dom: DomainInfo,
    sid: SIDCacheEntry,
    sync: DomainSyncState,
    obj: CPObject,
    svc: CPService,
    asset: Asset,
    topo: GatewayTopologyEntry,
    ann: TopologyAnnotation,
    excl: TopologyNetworkExclusion,
    pkg_layer: RulebasePackageLayerEntry,
    layer: RulebaseLayerEntry,
    section: RulebaseSectionEntry,
    access: AccessRuleEntry,
    nat: NatRuleEntry,
    https: HttpsRuleEntry,
    threat: ThreatRuleEntry,
) -> None:
    """Store -> load -> store again yields identical stored rows across all 16 model/row mapper pairs."""
    # `updated_at` falls back cleanly to naive UTC; already normalized by model validators, so
    # direct mapper round-trips keep `updated_at` identical across second store as well.
    row_excluded: frozenset[str] = frozenset()

    inventory_pairs: list[tuple[str, Any, Any, Any]] = [
        ("Domain", dom, DomainRecord, (_domain_to_row, _record_to_domain)),
        ("SIDCacheEntry", sid, SIDCacheRecord, (_sid_entry_to_row, _record_to_sid_entry)),
        ("DomainSyncState", sync, DomainSyncStateRecord, (_sync_state_to_row, _record_to_sync_state)),
        ("CPObject", obj, CPObjectRecord, (_cp_object_to_row, _record_to_cp_object)),
        ("CPService", svc, CPServiceRecord, (_cp_service_to_row, _record_to_cp_service)),
        ("Asset", asset, AssetRecord, (_asset_to_row, _record_to_asset)),
        ("GatewayTopologyEntry", topo, GatewayTopologyRecord, (_topology_entry_to_row, _record_to_topology_entry)),
        (
            "TopologyAnnotation",
            ann,
            TopologyAnnotationRecord,
            (_topology_annotation_to_row, _record_to_topology_annotation),
        ),
        (
            "TopologyNetworkExclusion",
            excl,
            TopologyNetworkExclusionRecord,
            (_topology_network_exclusion_to_row, _record_to_topology_network_exclusion),
        ),
    ]

    for label, model, record_cls, (to_row, from_rec) in inventory_pairs:
        row1 = to_row(model)
        rec = record_cls(**row1)
        loaded = from_rec(rec)
        row2 = to_row(loaded)
        assert _strip_keys(row2, row_excluded) == _strip_keys(row1, row_excluded), f"{label} row mismatch"

    rulebase_pairs: list[tuple[str, Any, Any, Any]] = [
        (
            "RulebasePackageLayerEntry",
            pkg_layer,
            RulebasePackageLayerRecord,
            (_package_layer_to_row, _record_to_package_layer),
        ),
        ("RulebaseLayerEntry", layer, RulebaseLayerRecord, (_rulebase_layer_to_row, _record_to_rulebase_layer)),
        (
            "RulebaseSectionEntry",
            section,
            RulebaseSectionRecord,
            (_rulebase_section_to_row, _record_to_rulebase_section),
        ),
        ("AccessRuleEntry", access, AccessRuleRecord, (_access_rule_to_row, _record_to_access_rule)),
        ("NatRuleEntry", nat, NatRuleRecord, (_nat_rule_to_row, _record_to_nat_rule)),
        ("HttpsRuleEntry", https, HttpsRuleRecord, (_https_rule_to_row, _record_to_https_rule)),
        ("ThreatRuleEntry", threat, ThreatRuleRecord, (_threat_rule_to_row, _record_to_threat_rule)),
    ]

    for label, model, record_cls, (to_row, from_rec) in rulebase_pairs:
        row1 = to_row(model, model.mgmt_name, model.domain_name)
        rec = record_cls(**row1)
        loaded = from_rec(rec)
        row2 = to_row(loaded, loaded.mgmt_name, loaded.domain_name)
        assert _strip_keys(row2, row_excluded) == _strip_keys(row1, row_excluded), f"{label} row mismatch"

    async def _db_roundtrip() -> None:
        db = DatabaseManager()
        await db.initialize()
        try:
            cache = SqlCacheAdapter(db)
            await cache.upsert_domains([dom])
            loaded_dom = await cache.get_domain(dom.mgmt_name, dom.name)
            assert loaded_dom is not None
            assert _domain_to_row(loaded_dom) == _domain_to_row(dom)

            await cache.upsert_sid(sid)
            loaded_sid = await cache.get_sid(sid.mgmt_name, sid.domain_name, auth_identity=sid.auth_identity)
            assert loaded_sid is not None
            assert _sid_entry_to_row(loaded_sid) == _sid_entry_to_row(sid)

            await cache.upsert_sync_state(sync)
            loaded_sync = await cache.get_sync_state(sync.mgmt_name, sync.domain_name, sync.scope, sync.item_type)
            assert loaded_sync is not None
            assert _sync_state_to_row(loaded_sync) == _sync_state_to_row(sync)

            await cache.upsert_objects([obj])
            loaded_obj = await cache.get_object_by_uid(obj.mgmt_name, obj.domain_name, obj.uid)
            assert loaded_obj is not None
            assert _strip_keys(_cp_object_to_row(loaded_obj), frozenset({"updated_at"})) == _strip_keys(
                _cp_object_to_row(obj), frozenset({"updated_at"})
            )

            await cache.upsert_services([svc])
            loaded_svc = await cache.get_service_by_uid(svc.mgmt_name, svc.domain_name, svc.uid)
            assert loaded_svc is not None
            assert _strip_keys(_cp_service_to_row(loaded_svc), frozenset({"updated_at"})) == _strip_keys(
                _cp_service_to_row(svc), frozenset({"updated_at"})
            )

            await cache.upsert_assets([asset])
            loaded_assets = await cache.get_assets(asset.mgmt_name, domains=[asset.domain_name])
            assert len(loaded_assets) == 1
            assert _strip_keys(_asset_to_row(loaded_assets[0]), frozenset({"updated_at"})) == _strip_keys(
                _asset_to_row(asset), frozenset({"updated_at"})
            )
        finally:
            await db.close()

    run_async_isolated(_db_roundtrip)
