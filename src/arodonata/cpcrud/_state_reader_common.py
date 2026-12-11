"""Shared constants, overlay helpers, and base state reader (`arodonata.cpcrud._state_reader_common`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Protocol

from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.common import SyncScope
from arodonata.core.models.domains import DomainSyncState as DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.ports import ApiPort, ObjectCachePort, ServiceCachePort, SyncStatePort
from arodonata.cpcrud._state_reader_constants import (
    OBJECT_ITEM_TYPES as OBJECT_ITEM_TYPES,
)
from arodonata.cpcrud._state_reader_constants import (
    SERVICE_ITEM_TYPES as SERVICE_ITEM_TYPES,
)
from arodonata.cpcrud._state_reader_constants import (
    TYPE_TO_SHOW_PLURAL_CMD as TYPE_TO_SHOW_PLURAL_CMD,
)
from arodonata.cpcrud._state_reader_constants import (
    TYPE_TO_SHOW_SINGLE_CMD as TYPE_TO_SHOW_SINGLE_CMD,
)
from arodonata.cpcrud._state_reader_constants import (
    StateLookupError as StateLookupError,
)
from arodonata.cpcrud._state_reader_constants import (
    _apply_fetched_entity_overlay as _apply_fetched_entity_overlay,
)
from arodonata.cpcrud._state_reader_constants import (
    _apply_live_entity_overlay,
    _is_local_mdsm_domain,
    _live_single_lookup_api,
    _lookup_virtual_entity_by_names,
    _lookup_virtual_entity_by_uid,
    _match_cached_names,
    _merge_entity_overlay,
    _merge_entity_overlays_for_domain,
    _query_filtered_objects_live,
    _record_virtual_entity,
    _record_virtual_entity_delete,
)
from arodonata.cpcrud._state_reader_constants import (
    _is_command_not_recognized as _is_command_not_recognized,
)
from arodonata.cpcrud._state_reader_constants import (
    _sync_state_matches_stamp as _sync_state_matches_stamp,
)
from arodonata.cpcrud._state_reader_constants import (
    fetch_domain_stamp as fetch_domain_stamp,
)
from arodonata.cpcrud._state_reader_constants import (
    is_not_found_error as is_not_found_error,
)
from arodonata.cpcrud._state_reader_constants import (
    match_deleted_entity_overlay as match_deleted_entity_overlay,
)
from arodonata.cpcrud._state_reader_constants import (
    normalize_app_site_url_key as normalize_app_site_url_key,
)
from arodonata.cpcrud._state_reader_constants import (
    normalize_mask_length as normalize_mask_length,
)
from arodonata.cpcrud.models import DomainStamp as DomainStamp
from arodonata.rulebase.pager import PagedRulebaseResult


class _StateReaderCachePort(ObjectCachePort, ServiceCachePort, SyncStatePort, Protocol):
    """Cache capabilities required by `HybridStateReader`."""


class _HybridStateReaderBase:
    """Shared domain-stamp, slice-freshness, virtual-overlay, and `show-objects` plumbing."""

    def __init__(
        self,
        *,
        api: ApiPort,
        cache: _StateReaderCachePort,
        domain_stamps: dict[str, DomainStamp] | None = None,
    ) -> None:
        self._api = api
        self._cache = cache
        self._stamps: dict[str, DomainStamp] = dict(domain_stamps or {})

        # Memoized cache-eligibility decisions per (mgmt_name, domain_name, scope, item_type)
        self._slice_fresh_memo: dict[tuple[str, str, str, str], bool] = {}

        # Memoized live listings per (mgmt_name, domain_name, item_type) to avoid redundant full queries in one plan
        self._live_objects_memo: dict[tuple[str, str, str], list[CPObject]] = {}
        self._live_services_memo: dict[tuple[str, str, str], list[CPService]] = {}

        # Memoized targeted `show-objects` queries per (mgmt_name, domain_name, obj_type, filter_text, ip_only)
        self._filtered_objects_memo: dict[tuple[str, str, str, str, bool], list[dict[str, Any]]] = {}

        # Memoized rulebases per (mgmt_name, domain_name, rulebase_type, layer_or_pkg)
        self._rulebase_memo: dict[tuple[str, str, str, str], PagedRulebaseResult] = {}

        # Intra-plan virtual state overlay keyed by (mgmt_name, domain_name)
        self._virtual_objects: dict[tuple[str, str], dict[str, CPObject]] = {}
        self._deleted_objects: dict[tuple[str, str], set[str]] = {}
        self._virtual_services: dict[tuple[str, str], dict[str, CPService]] = {}
        self._deleted_services: dict[tuple[str, str], set[str]] = {}
        # Intra-plan virtual rulebase overlay keyed by (mgmt_name, domain_name, rulebase_type, layer_or_pkg)
        self._virtual_rules: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._virtual_rule_anchors: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._deleted_rules: dict[tuple[str, str, str, str], set[str]] = {}

    def set_domain_stamp(self, stamp: DomainStamp) -> None:
        """Record or update a `DomainStamp` for `(stamp.mgmt_name, stamp.domain_name)`."""
        self._stamps[stamp.key] = stamp

    def get_domain_stamp(self, mgmt_name: str, domain_name: str = "") -> DomainStamp | None:
        """Return the recorded `DomainStamp` for `(mgmt_name, domain_name)`."""
        return self._stamps.get(f"{mgmt_name}:{domain_name}")

    async def is_slice_cache_fresh(
        self,
        mgmt_name: str,
        domain_name: str,
        scope: SyncScope,
        item_type: str,
    ) -> bool:
        """Check whether `(mgmt_name, domain_name, scope, item_type)` in `domain_sync_state` matches `DomainStamp`."""
        memo_key = (mgmt_name, domain_name, scope, item_type)
        if memo_key in self._slice_fresh_memo:
            return self._slice_fresh_memo[memo_key]

        stamp = self.get_domain_stamp(mgmt_name, domain_name)
        if stamp is None or not stamp.readable:
            self._slice_fresh_memo[memo_key] = False
            return False

        try:
            sync_state = await self._cache.get_sync_state(mgmt_name, domain_name, scope, item_type)
        except Exception as exc:
            raise StateLookupError(
                f"Failed to read domain_sync_state for {mgmt_name}:{domain_name} ({scope}/{item_type}): {exc}"
            ) from exc

        fresh = _sync_state_matches_stamp(sync_state, stamp)
        self._slice_fresh_memo[memo_key] = fresh
        return fresh

    async def _probe_global_domain_stamp(self, mgmt_name: str) -> DomainStamp:
        """Lazily read `show-last-published-session` for `(mgmt_name, 'Global')` internal to this reader."""
        return await fetch_domain_stamp(self._api, mgmt_name, "Global")

    async def _is_global_slice_cache_fresh(self, mgmt_name: str, scope: SyncScope, item_type: str) -> bool:
        """Check whether `Global` cache slice is fresh, lazily probing `Global` head only when synced."""
        memo_key = (mgmt_name, "Global", scope, item_type)
        if memo_key in self._slice_fresh_memo:
            return self._slice_fresh_memo[memo_key]
        try:
            sync_state = await self._cache.get_sync_state(mgmt_name, "Global", scope, item_type)
        except Exception as exc:
            raise StateLookupError(
                f"Failed to read domain_sync_state for {mgmt_name}:Global ({scope}/{item_type}): {exc}"
            ) from exc
        if sync_state is None or sync_state.status != "ok":
            self._slice_fresh_memo[memo_key] = False
            return False
        stamp = self.get_domain_stamp(mgmt_name, "Global")
        if stamp is None:
            stamp = await self._probe_global_domain_stamp(mgmt_name)
            self._stamps[stamp.key] = stamp
        fresh = stamp.readable and _sync_state_matches_stamp(sync_state, stamp)
        self._slice_fresh_memo[memo_key] = fresh
        return fresh

    # ------------------------------------------------------------------
    # Intra-plan Virtual Overlay Recording
    # ------------------------------------------------------------------

    def record_virtual_object(self, obj: CPObject, *, previous_name: str | None = None) -> None:
        """Record an object planned for creation or update within the current `plan()` run."""
        _record_virtual_entity(self._virtual_objects, self._deleted_objects, obj, previous_name=previous_name)

    def record_virtual_object_delete(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        obj_type: str,
        name: str | None = None,
        uid: str | None = None,
    ) -> None:
        """Record an object planned for deletion within the current `plan()` run."""
        _record_virtual_entity_delete(
            self._virtual_objects,
            self._deleted_objects,
            mgmt_name,
            domain_name,
            entity_type=obj_type,
            name=name,
            uid=uid,
        )

    def record_virtual_service(self, svc: CPService, *, previous_name: str | None = None) -> None:
        """Record a service planned for creation or update within the current `plan()` run."""
        _record_virtual_entity(self._virtual_services, self._deleted_services, svc, previous_name=previous_name)

    def record_virtual_service_delete(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        svc_type: str,
        name: str | None = None,
        uid: str | None = None,
    ) -> None:
        """Record a service planned for deletion within the current `plan()` run."""
        _record_virtual_entity_delete(
            self._virtual_services,
            self._deleted_services,
            mgmt_name,
            domain_name,
            entity_type=svc_type,
            name=name,
            uid=uid,
        )

    def record_virtual_rule(
        self,
        mgmt_name: str,
        domain_name: str,
        rulebase_type: str,
        target_key: str,
        rule: Any,
        *,
        previous_name: str | None = None,
        placement_position: Any = None,
    ) -> None:
        """Record a rule planned for creation or update within the current `plan()` run."""
        rb_key = (mgmt_name, domain_name, rulebase_type, target_key)
        bucket = self._virtual_rules.setdefault(rb_key, {})
        deleted = self._deleted_rules.setdefault(rb_key, set())
        if previous_name and previous_name != rule.name:
            deleted.add(f"name:{previous_name}")
            bucket.pop(f"name:{previous_name}", None)
        if rule.name:
            bucket[f"name:{rule.name}"] = rule
            deleted.discard(f"name:{rule.name}")
        if rule.uid:
            bucket[f"uid:{rule.uid}"] = rule
            deleted.discard(f"uid:{rule.uid}")
        if placement_position is not None:
            anchors = self._virtual_rule_anchors.setdefault(rb_key, {})
            if rule.uid:
                anchors[f"uid:{rule.uid}"] = placement_position
            if rule.name:
                anchors[f"name:{rule.name}"] = placement_position

    def record_virtual_rule_delete(
        self,
        mgmt_name: str,
        domain_name: str,
        rulebase_type: str,
        target_key: str,
        *,
        uid: str | None = None,
        name: str | None = None,
    ) -> None:
        """Record a rule planned for deletion within the current `plan()` run."""
        rb_key = (mgmt_name, domain_name, rulebase_type, target_key)
        bucket = self._virtual_rules.setdefault(rb_key, {})
        deleted = self._deleted_rules.setdefault(rb_key, set())
        anchors = self._virtual_rule_anchors.setdefault(rb_key, {})
        if name:
            deleted.add(f"name:{name}")
            bucket.pop(f"name:{name}", None)
            anchors.pop(f"name:{name}", None)
        if uid:
            deleted.add(f"uid:{uid}")
            bucket.pop(f"uid:{uid}", None)
            anchors.pop(f"uid:{uid}", None)

    def is_entity_virtually_deleted(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        uid: str | None = None,
        name: str | None = None,
        entity_type: str | None = None,
        rulebase_key: tuple[str, str] | None = None,
    ) -> bool:
        """Return `True` if `(uid, name)` was already marked deleted in this run's virtual overlay."""
        dom_key = (mgmt_name, domain_name)
        rule_buckets = [
            (r_del, self._virtual_rules.get((m, d, _rt, _tk), {}))
            for (m, d, _rt, _tk), r_del in self._deleted_rules.items()
            if (m, d) == dom_key
        ]
        target_rule_bucket: tuple[set[str], Mapping[str, Any]] | None = None
        if rulebase_key is not None:
            rb_key = (mgmt_name, domain_name, rulebase_key[0], rulebase_key[1])
            target_rule_bucket = (
                self._deleted_rules.get(rb_key, set()),
                self._virtual_rules.get(rb_key, {}),
            )
        return match_deleted_entity_overlay(
            uid=uid,
            name=name,
            entity_type=entity_type,
            virt_objects=self._virtual_objects.get(dom_key, {}),
            virt_services=self._virtual_services.get(dom_key, {}),
            del_objects=self._deleted_objects.get(dom_key, set()),
            del_services=self._deleted_services.get(dom_key, set()),
            rule_buckets=rule_buckets,
            target_rule_bucket=target_rule_bucket,
        )

    @staticmethod
    def _merge_entity_overlay[T: (CPObject, CPService)](
        entity_type: str,
        base_list: list[T],
        del_set: set[str],
        virt_map: dict[str, T],
    ) -> list[T]:
        """Merge intra-plan virtual creations, updates, and deletions onto `base_list`."""
        return _merge_entity_overlay(entity_type, base_list, del_set, virt_map)

    def _merge_object_overlay(
        self,
        mgmt_name: str,
        domain_name: str,
        obj_type: str,
        base_list: list[CPObject],
    ) -> list[CPObject]:
        """Merge intra-plan virtual creations, updates, and deletions onto `base_list`."""
        dom_key = (mgmt_name, domain_name)
        return self._merge_entity_overlay(
            obj_type,
            base_list,
            self._deleted_objects.get(dom_key, set()),
            self._virtual_objects.get(dom_key, {}),
        )

    def _merge_service_overlay(
        self,
        mgmt_name: str,
        domain_name: str,
        svc_type: str,
        base_list: list[CPService],
    ) -> list[CPService]:
        """Merge intra-plan virtual service creations, updates, and deletions onto `base_list`."""
        dom_key = (mgmt_name, domain_name)
        return self._merge_entity_overlay(
            svc_type,
            base_list,
            self._deleted_services.get(dom_key, set()),
            self._virtual_services.get(dom_key, {}),
        )

    async def _query_filtered_objects(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        obj_type: str,
        filter_text: str,
        ip_only: bool = False,
    ) -> list[dict[str, Any]] | None:
        """Query `show-objects` for cold-cache value lookups; returns `None` on `command_not_recognized`."""
        return await _query_filtered_objects_live(
            self._api,
            mgmt_name,
            domain_name,
            obj_type=obj_type,
            filter_text=filter_text,
            ip_only=ip_only,
            memo=self._filtered_objects_memo,
        )

    async def _live_single_lookup(
        self,
        mgmt_name: str,
        domain_name: str,
        entity_type: str,
        payload: dict[str, Any],
        label: str,
    ) -> dict[str, Any] | None:
        """Invoke `show-<type>` with single-key `payload`; returns `None` on not-found."""
        return await _live_single_lookup_api(self._api, mgmt_name, domain_name, entity_type, payload, label)

    async def _get_entity_by_name[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        entity_type: str,
        name: str,
        *,
        valid_types: frozenset[str],
        invalid_type_label: str,
        scope: SyncScope,
        deleted_store: dict[tuple[str, str], set[str]],
        virtual_store: dict[tuple[str, str], dict[str, T]],
        cache_fetch_by_names: Callable[[list[str]], Awaitable[Sequence[T]]],
        global_cache_fetch_by_names: Callable[[list[str]], Awaitable[Sequence[T]]] | None = None,
        parser: Callable[[dict[str, Any]], T],
        allow_dot_domain_fallback: bool = False,
    ) -> T | None:
        """Shared cache-first + live API + overlay name lookup for objects and services."""
        if entity_type not in valid_types:
            raise ValidationError(f"Unsupported CPCRUD {invalid_type_label} type: {entity_type!r}")
        dom_key = (mgmt_name, domain_name)
        del_set = deleted_store.get(dom_key, set())
        virt_map = virtual_store.get(dom_key, {})
        if f"name:{entity_type}:{name}" in del_set:
            return None
        virt = virt_map.get(f"name:{entity_type}:{name}")
        if virt is not None:
            return virt

        dot_fallback = allow_dot_domain_fallback and entity_type == "dns-domain" and not name.startswith(".")
        lookup_names = [name, f".{name}"] if dot_fallback else [name]
        global_dom_key = (mgmt_name, "Global")
        global_del_set = deleted_store.get(global_dom_key, set())
        global_virt_map = virtual_store.get(global_dom_key, {})

        if await self.is_slice_cache_fresh(mgmt_name, domain_name, scope, entity_type):
            try:
                items = await cache_fetch_by_names(lookup_names)
            except Exception as exc:
                raise StateLookupError(
                    f"Cache lookup failed for {entity_type} {name!r} in {mgmt_name}:{domain_name}: {exc}"
                ) from exc
            matched = _match_cached_names(entity_type, name, lookup_names, items, del_set, virt_map)
            if matched is not None:
                return matched
            if not _is_local_mdsm_domain(domain_name) or global_cache_fetch_by_names is None:
                return None

            g_hit, g_entity = _lookup_virtual_entity_by_names(
                entity_type, lookup_names, global_del_set, global_virt_map
            )
            if g_hit:
                return g_entity

            if await self._is_global_slice_cache_fresh(mgmt_name, scope, entity_type):
                try:
                    g_items = await global_cache_fetch_by_names(lookup_names)
                except Exception as exc:
                    raise StateLookupError(
                        f"Cache lookup failed for {entity_type} {name!r} in {mgmt_name}:Global: {exc}"
                    ) from exc
                return _match_cached_names(entity_type, name, lookup_names, g_items, global_del_set, global_virt_map)

        raw = await self._live_single_lookup(mgmt_name, domain_name, entity_type, {"name": name}, f"{name!r}")
        if raw is None and dot_fallback:
            dot_name = f".{name}"
            if f"name:dns-domain:{dot_name}" in del_set:
                return None
            dot_virt = virt_map.get(f"name:dns-domain:{dot_name}")
            if dot_virt is not None:
                return dot_virt
            raw = await self._live_single_lookup(mgmt_name, domain_name, entity_type, {"name": dot_name}, f".{name!r}")
        if raw is None:
            if _is_local_mdsm_domain(domain_name):
                g_hit, g_entity = _lookup_virtual_entity_by_names(
                    entity_type, lookup_names, global_del_set, global_virt_map
                )
                if g_hit:
                    return g_entity
            return None
        return _apply_live_entity_overlay(
            entity_type, domain_name, parser(raw), del_set, virt_map, global_del_set, global_virt_map
        )

    async def _get_entity_by_uid[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        entity_type: str,
        uid: str,
        *,
        valid_types: frozenset[str],
        invalid_type_label: str,
        scope: SyncScope,
        deleted_store: dict[tuple[str, str], set[str]],
        virtual_store: dict[tuple[str, str], dict[str, T]],
        cache_fetch_by_uid: Callable[[], Awaitable[T | None]],
        global_cache_fetch_by_uid: Callable[[], Awaitable[T | None]] | None = None,
        parser: Callable[[dict[str, Any]], T],
    ) -> T | None:
        """Shared cache-first + live API + overlay UID lookup for objects and services."""
        if entity_type not in valid_types:
            raise ValidationError(f"Unsupported CPCRUD {invalid_type_label} type: {entity_type!r}")
        dom_key = (mgmt_name, domain_name)
        del_set = deleted_store.get(dom_key, set())
        virt_map = virtual_store.get(dom_key, {})
        if f"uid:{uid}" in del_set:
            return None
        virt = virt_map.get(f"uid:{uid}")
        if virt is not None:
            return virt if virt.type == entity_type else None

        global_dom_key = (mgmt_name, "Global")
        global_del_set = deleted_store.get(global_dom_key, set())
        global_virt_map = virtual_store.get(global_dom_key, {})

        if await self.is_slice_cache_fresh(mgmt_name, domain_name, scope, entity_type):
            try:
                item = await cache_fetch_by_uid()
            except Exception as exc:
                raise StateLookupError(
                    f"Cache UID lookup failed for {entity_type} {uid!r} in {mgmt_name}:{domain_name}: {exc}"
                ) from exc
            if item is not None and item.type == entity_type:
                return _apply_fetched_entity_overlay(entity_type, item, del_set, virt_map)
            if not _is_local_mdsm_domain(domain_name) or global_cache_fetch_by_uid is None:
                return None

            g_hit, g_entity = _lookup_virtual_entity_by_uid(entity_type, uid, global_del_set, global_virt_map)
            if g_hit:
                return g_entity

            if await self._is_global_slice_cache_fresh(mgmt_name, scope, entity_type):
                try:
                    g_item = await global_cache_fetch_by_uid()
                except Exception as exc:
                    raise StateLookupError(
                        f"Cache UID lookup failed for {entity_type} {uid!r} in {mgmt_name}:Global: {exc}"
                    ) from exc
                if g_item is not None and g_item.type == entity_type:
                    return _apply_fetched_entity_overlay(entity_type, g_item, global_del_set, global_virt_map)
                return None

        raw = await self._live_single_lookup(mgmt_name, domain_name, entity_type, {"uid": uid}, f"{uid!r}")
        if raw is None:
            if _is_local_mdsm_domain(domain_name):
                g_hit, g_entity = _lookup_virtual_entity_by_uid(entity_type, uid, global_del_set, global_virt_map)
                if g_hit:
                    return g_entity
            return None
        return _apply_live_entity_overlay(
            entity_type, domain_name, parser(raw), del_set, virt_map, global_del_set, global_virt_map
        )

    def _merge_entity_overlays_for_domain[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        entity_type: str,
        base_list: list[T],
        deleted_store: dict[tuple[str, str], set[str]],
        virtual_store: dict[tuple[str, str], dict[str, T]],
        *,
        global_base_list: list[T] | None = None,
    ) -> list[T]:
        """Apply optional `Global` (for MDSM local domains) and local intra-plan overlays cleanly."""
        dom_key = (mgmt_name, domain_name)
        g_key = (mgmt_name, "Global")
        return _merge_entity_overlays_for_domain(
            domain_name,
            entity_type,
            base_list,
            deleted_store.get(dom_key, set()),
            virtual_store.get(dom_key, {}),
            deleted_store.get(g_key, set()),
            virtual_store.get(g_key, {}),
            global_base_list=global_base_list,
        )

    async def _is_entity_slices_fresh_for_domain(
        self,
        mgmt_name: str,
        domain_name: str,
        scope: SyncScope,
        entity_type: str,
    ) -> bool:
        """Return `True` when local slice is fresh AND (for MDSM local domains) `Global` slice is also fresh."""
        if not await self.is_slice_cache_fresh(mgmt_name, domain_name, scope, entity_type):
            return False
        if _is_local_mdsm_domain(domain_name):
            return await self._is_global_slice_cache_fresh(mgmt_name, scope, entity_type)
        return True

    async def _candidates_for_entity_value_lookup[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        entity_type: str,
        filter_text: str,
        ip_only: bool,
        valid_types: frozenset[str],
        invalid_type_label: str,
        scope: SyncScope,
        live_memo: dict[tuple[str, str, str], list[T]],
        deleted_store: dict[tuple[str, str], set[str]],
        virtual_store: dict[tuple[str, str], dict[str, T]],
        list_all: Callable[[], Awaitable[list[T]]],
        parser: Callable[[dict[str, Any]], T],
    ) -> list[T]:
        """Shared candidate lookup from fresh cache, live memo, or targeted `show-objects`."""
        if entity_type not in valid_types:
            raise ValidationError(f"Unsupported CPCRUD {invalid_type_label} type: {entity_type!r}")
        if (
            await self._is_entity_slices_fresh_for_domain(mgmt_name, domain_name, scope, entity_type)
            or (mgmt_name, domain_name, entity_type) in live_memo
        ):
            return await list_all()

        raw_items = await self._query_filtered_objects(
            mgmt_name,
            domain_name,
            obj_type=entity_type,
            filter_text=filter_text,
            ip_only=ip_only,
        )
        if raw_items is None:
            return await list_all()

        base_list = [parser(raw) for raw in raw_items]
        return self._merge_entity_overlays_for_domain(
            mgmt_name,
            domain_name,
            entity_type,
            base_list,
            deleted_store,
            virtual_store,
        )

    async def _list_entities_of_type[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        entity_type: str,
        *,
        valid_types: frozenset[str],
        invalid_type_label: str,
        scope: SyncScope,
        live_memo: dict[tuple[str, str, str], list[T]],
        deleted_store: dict[tuple[str, str], set[str]],
        virtual_store: dict[tuple[str, str], dict[str, T]],
        cache_list: Callable[[], Awaitable[list[T]]],
        parser: Callable[[dict[str, Any]], T],
        global_cache_list: Callable[[], Awaitable[list[T]]] | None = None,
    ) -> list[T]:
        """Shared full type listing from fresh cache or memoized live `api_query` with overlay."""
        if entity_type not in valid_types:
            raise ValidationError(f"Unsupported CPCRUD {invalid_type_label} type: {entity_type!r}")

        base_list: list[T]
        global_base_list: list[T] | None = None
        is_local_mdsm = _is_local_mdsm_domain(domain_name) and global_cache_list is not None
        slices_fresh = await self.is_slice_cache_fresh(mgmt_name, domain_name, scope, entity_type) and (
            not is_local_mdsm or await self._is_global_slice_cache_fresh(mgmt_name, scope, entity_type)
        )
        if slices_fresh:
            try:
                base_list = await cache_list()
                if is_local_mdsm and global_cache_list is not None:
                    global_base_list = await global_cache_list()
            except Exception as exc:
                raise StateLookupError(
                    f"Cache listing failed for {entity_type} in {mgmt_name}:{domain_name}: {exc}"
                ) from exc
        else:
            memo_key = (mgmt_name, domain_name, entity_type)
            if memo_key in live_memo:
                base_list = list(live_memo[memo_key])
            else:
                plural_cmd = TYPE_TO_SHOW_PLURAL_CMD[entity_type]
                try:
                    q_res = await self._api.api_query(
                        mgmt_name,
                        plural_cmd,
                        domain=domain_name or None,
                        details_level="standard",
                    )
                except ServerIdentityError:
                    raise
                except Exception as exc:
                    raise StateLookupError(
                        f"Live API query ({plural_cmd}) failed in {mgmt_name}:{domain_name}: {exc}"
                    ) from exc

                if not q_res.success or q_res.code == "paging_inconsistent":
                    reason = q_res.error_message or q_res.code or f"{plural_cmd} query failed"
                    raise StateLookupError(
                        f"Live API query ({plural_cmd}) failed in {mgmt_name}:{domain_name}: {reason}"
                    )

                base_list = [parser(raw) for raw in q_res.objects if isinstance(raw, dict)]
                live_memo[memo_key] = list(base_list)

        return self._merge_entity_overlays_for_domain(
            mgmt_name,
            domain_name,
            entity_type,
            base_list,
            deleted_store,
            virtual_store,
            global_base_list=global_base_list,
        )
