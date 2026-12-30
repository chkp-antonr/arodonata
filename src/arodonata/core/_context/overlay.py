"""Read-your-own-writes overlay subsystem: `SessionOverlay`, command classification sets, and `update_overlay_from_command()`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.errors import is_sensitive_key, redact_sid
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService

SERVICE_COMMAND_TYPES: frozenset[str] = frozenset(
    {
        "service-tcp",
        "service-udp",
        "service-icmp",
        "service-icmp6",
        "service-other",
        "service-dce-rpc",
        "service-rpc",
        "service-sctp",
        "service-gtp",
        "service-citrix-tcp",
        "service-compound-tcp",
        "service-group",
    }
)

NON_OVERLAY_MUTATION_TARGETS: frozenset[str] = frozenset(
    {
        "access-rule",
        "access-section",
        "access-layer",
        "nat-rule",
        "nat-section",
        "https-rule",
        "https-section",
        "https-layer",
        "threat-rule",
        "threat-exception",
        "threat-layer",
        "package",
        "domain",
        "administrator",
        "session",
        "trust",
        "repository-script",
        "api-key",
        "md-permissions-profile",
        "domain-permissions-profile",
    }
)


class SessionOverlay:
    """In-memory read-your-own-writes overlay for an active `WriteSession`.

    Tracks uncommitted object and service creations, updates, and deletions so read
    methods within the same `WriteSession` context reflect uncommitted state without
    mutating the shared database cache prior to `publish`.
    """

    def __init__(self, mgmt_name: str, domain_name: str) -> None:
        self.mgmt_name = mgmt_name
        self.domain_name = domain_name
        self._upserted_objects: dict[str, CPObject] = {}
        self._deleted_object_uids: set[str] = set()
        self._deleted_object_names: set[tuple[str, str]] = set()

        self._upserted_services: dict[str, CPService] = {}
        self._deleted_service_uids: set[str] = set()
        self._deleted_service_names: set[tuple[str, str]] = set()

    @property
    def upserted_objects(self) -> dict[str, CPObject]:
        """Return a shallow copy of upserted `CPObject` instances keyed by UID."""
        return dict(self._upserted_objects)

    @property
    def deleted_object_uids(self) -> set[str]:
        """Return a copy of deleted object UID tombstones."""
        return set(self._deleted_object_uids)

    @property
    def upserted_services(self) -> dict[str, CPService]:
        """Return a shallow copy of upserted `CPService` instances keyed by UID."""
        return dict(self._upserted_services)

    @property
    def deleted_service_uids(self) -> set[str]:
        """Return a copy of deleted service UID tombstones."""
        return set(self._deleted_service_uids)

    def record_object_upsert(self, obj: CPObject) -> None:
        """Record an uncommitted object creation or update in this session."""
        # Remove any prior upserted entry with the same (type, name) if UID changed
        stale_uids = [
            uid
            for uid, existing in self._upserted_objects.items()
            if existing.type == obj.type and existing.name == obj.name and uid != obj.uid
        ]
        for stale_uid in stale_uids:
            del self._upserted_objects[stale_uid]

        self._upserted_objects[obj.uid] = obj
        self._deleted_object_uids.discard(obj.uid)
        self._deleted_object_names.discard((obj.type, obj.name))

    def record_object_delete(
        self,
        *,
        uid: str | None = None,
        name: str | None = None,
        obj_type: str | None = None,
    ) -> None:
        """Record an uncommitted object deletion in this session."""
        if uid:
            existing = self._upserted_objects.pop(uid, None)
            if existing is not None:
                self._deleted_object_names.add((existing.type, existing.name))
            self._deleted_object_uids.add(uid)
        if name:
            matched_uids = [
                u
                for u, existing in self._upserted_objects.items()
                if existing.name == name and (obj_type is None or existing.type == obj_type)
            ]
            for matched_uid in matched_uids:
                removed = self._upserted_objects.pop(matched_uid)
                self._deleted_object_uids.add(removed.uid)
                self._deleted_object_names.add((removed.type, removed.name))
            if obj_type:
                self._deleted_object_names.add((obj_type, name))
            else:
                self._deleted_object_names.add(("*", name))

    def record_service_upsert(self, svc: CPService) -> None:
        """Record an uncommitted service creation or update in this session."""
        stale_uids = [
            uid
            for uid, existing in self._upserted_services.items()
            if existing.type == svc.type and existing.name == svc.name and uid != svc.uid
        ]
        for stale_uid in stale_uids:
            del self._upserted_services[stale_uid]

        self._upserted_services[svc.uid] = svc
        self._deleted_service_uids.discard(svc.uid)
        self._deleted_service_names.discard((svc.type, svc.name))

    def record_service_delete(
        self,
        *,
        uid: str | None = None,
        name: str | None = None,
        svc_type: str | None = None,
    ) -> None:
        """Record an uncommitted service deletion in this session."""
        if uid:
            existing = self._upserted_services.pop(uid, None)
            if existing is not None:
                self._deleted_service_names.add((existing.type, existing.name))
            self._deleted_service_uids.add(uid)
        if name:
            matched_uids = [
                u
                for u, existing in self._upserted_services.items()
                if existing.name == name and (svc_type is None or existing.type == svc_type)
            ]
            for matched_uid in matched_uids:
                removed = self._upserted_services.pop(matched_uid)
                self._deleted_service_uids.add(removed.uid)
                self._deleted_service_names.add((removed.type, removed.name))
            if svc_type:
                self._deleted_service_names.add((svc_type, name))
            else:
                self._deleted_service_names.add(("*", name))

    def is_object_deleted(self, obj: CPObject) -> bool:
        """Return `True` when `obj` is marked deleted by UID or `(type, name)` tombstone."""
        return self._is_object_deleted(obj)

    def _is_object_deleted(self, obj: CPObject) -> bool:
        return (
            obj.uid in self._deleted_object_uids
            or (obj.type, obj.name) in self._deleted_object_names
            or ("*", obj.name) in self._deleted_object_names
        )

    def _is_service_deleted(self, svc: CPService) -> bool:
        return (
            svc.uid in self._deleted_service_uids
            or (svc.type, svc.name) in self._deleted_service_names
            or ("*", svc.name) in self._deleted_service_names
        )

    def apply_to_objects(
        self,
        cached_objects: Sequence[CPObject],
        *,
        types: Sequence[str] | None = None,
    ) -> list[CPObject]:
        """Merge uncommitted object creations, updates, and deletions onto `cached_objects`."""
        allowed_types = set(types) if types is not None else None
        merged: list[CPObject] = []
        seen_uids: set[str] = set()
        upserted_by_name: dict[tuple[str, str], CPObject] = {
            (o.type, o.name): o for o in self._upserted_objects.values()
        }

        for item in cached_objects:
            if allowed_types is not None and item.type not in allowed_types:
                continue
            if self._is_object_deleted(item):
                continue
            replacement = self._upserted_objects.get(item.uid) or upserted_by_name.get((item.type, item.name))
            if replacement is not None:
                if allowed_types is None or replacement.type in allowed_types:
                    merged.append(replacement)
                    seen_uids.add(replacement.uid)
                seen_uids.add(item.uid)
            else:
                merged.append(item)
                seen_uids.add(item.uid)

        for uid, upserted in self._upserted_objects.items():
            if uid in seen_uids:
                continue
            if allowed_types is not None and upserted.type not in allowed_types:
                continue
            merged.append(upserted)
            seen_uids.add(uid)

        return merged

    def apply_to_services(
        self,
        cached_services: Sequence[CPService],
        *,
        types: Sequence[str] | None = None,
    ) -> list[CPService]:
        """Merge uncommitted service creations, updates, and deletions onto `cached_services`."""
        allowed_types = set(types) if types is not None else None
        merged: list[CPService] = []
        seen_uids: set[str] = set()
        upserted_by_name: dict[tuple[str, str], CPService] = {
            (s.type, s.name): s for s in self._upserted_services.values()
        }

        for item in cached_services:
            if allowed_types is not None and item.type not in allowed_types:
                continue
            if self._is_service_deleted(item):
                continue
            replacement = self._upserted_services.get(item.uid) or upserted_by_name.get((item.type, item.name))
            if replacement is not None:
                if allowed_types is None or replacement.type in allowed_types:
                    merged.append(replacement)
                    seen_uids.add(replacement.uid)
                seen_uids.add(item.uid)
            else:
                merged.append(item)
                seen_uids.add(item.uid)

        for uid, upserted in self._upserted_services.items():
            if uid in seen_uids:
                continue
            if allowed_types is not None and upserted.type not in allowed_types:
                continue
            merged.append(upserted)
            seen_uids.add(uid)

        return merged

    def lookup_object_by_uid(self, uid: str) -> tuple[bool, CPObject | None]:
        """Check whether `uid` is overridden or deleted in this overlay.

        Returns:
            `(True, None)` if deleted in the overlay,
            `(True, obj)` if created/updated in the overlay,
            `(False, None)` if untouched by the overlay.
        """
        if uid in self._deleted_object_uids:
            return True, None
        if uid in self._upserted_objects:
            return True, self._upserted_objects[uid]
        return False, None

    def lookup_service_by_uid(self, uid: str) -> tuple[bool, CPService | None]:
        """Check whether service `uid` is overridden or deleted in this overlay."""
        if uid in self._deleted_service_uids:
            return True, None
        if uid in self._upserted_services:
            return True, self._upserted_services[uid]
        return False, None

    def apply_to_single_object(self, obj: CPObject) -> CPObject | None:
        """Apply uncommitted updates/deletions to a single `CPObject` without appending unrelated entities."""
        if self._is_object_deleted(obj):
            return None
        if obj.uid in self._upserted_objects:
            return self._upserted_objects[obj.uid]
        for replacement in self._upserted_objects.values():
            if replacement.type == obj.type and replacement.name == obj.name:
                return replacement if replacement.uid == obj.uid else None
        return obj

    def apply_to_single_service(self, svc: CPService) -> CPService | None:
        """Apply uncommitted updates/deletions to a single `CPService` without appending unrelated entities."""
        if self._is_service_deleted(svc):
            return None
        if svc.uid in self._upserted_services:
            return self._upserted_services[svc.uid]
        for replacement in self._upserted_services.values():
            if replacement.type == svc.type and replacement.name == svc.name:
                return replacement if replacement.uid == svc.uid else None
        return svc

    def clear(self) -> None:
        """Discard all uncommitted overlay state (called on publish or discard)."""
        self._upserted_objects.clear()
        self._deleted_object_uids.clear()
        self._deleted_object_names.clear()
        self._upserted_services.clear()
        self._deleted_service_uids.clear()
        self._deleted_service_names.clear()


def _sanitize_overlay_value(val: Any) -> Any:
    """Recursively omit sensitive mapping keys and redact SIDs in overlay payloads."""
    if isinstance(val, Mapping):
        return {k: _sanitize_overlay_value(v) for k, v in val.items() if not is_sensitive_key(str(k))}
    if isinstance(val, list):
        return [_sanitize_overlay_value(item) for item in val]
    if isinstance(val, tuple):
        return tuple(_sanitize_overlay_value(item) for item in val)
    if isinstance(val, str):
        return redact_sid(val)
    return val


def _find_overlay_entry_for_set(
    store: Mapping[str, CPObject | CPService],
    *,
    target_type: str,
    req_uid: str,
    old_name: str,
) -> CPObject | CPService | None:
    if req_uid and req_uid in store:
        return store[req_uid]
    if old_name:
        synth = f"overlay:{target_type}:{old_name}"
        if synth in store:
            return store[synth]
        for entry in store.values():
            if entry.type == target_type and entry.name == old_name:
                return entry
    return None


def _base_raw_from_existing(existing: CPObject | CPService | None) -> dict[str, Any]:
    if existing is None:
        return {}
    base = existing.model_dump(
        by_alias=True,
        exclude={"raw_data", "id", "object_id", "service_id", "mgmt_name", "domain_name"},
        exclude_none=True,
    )
    if isinstance(existing.raw_data, Mapping):
        for k, v in existing.raw_data.items():
            if not is_sensitive_key(str(k)):
                base[k] = v
    return base


def update_overlay_from_command(
    overlay: SessionOverlay,
    command: str,
    payload: dict[str, Any] | None,
    result: ApiCallResult,
) -> None:
    """Update `SessionOverlay` when `add-*`, `set-*`, or `delete-*` succeeds inside a `WriteSession`."""
    if not result.success:
        return
    clean = command.strip().lower().lstrip("/")
    if not clean.startswith(("add-", "set-", "delete-")):
        return

    verb, _, target_type = clean.partition("-")
    if not target_type or target_type in NON_OVERLAY_MUTATION_TARGETS:
        return

    is_service = target_type in SERVICE_COMMAND_TYPES or target_type.startswith("service-")
    req_data = payload or {}
    resp_data = result.data if isinstance(result.data, dict) else {}

    if verb in ("add", "set"):
        clean_req_raw = _sanitize_overlay_value(req_data)
        clean_resp_raw = _sanitize_overlay_value(resp_data)
        clean_req = dict(clean_req_raw) if isinstance(clean_req_raw, dict) else {}
        clean_resp = dict(clean_resp_raw) if isinstance(clean_resp_raw, dict) else {}

        old_name = str(clean_req.get("name") or "").strip()
        new_name_raw = clean_req.get("new-name")
        new_name = str(new_name_raw).strip() if isinstance(new_name_raw, str) and new_name_raw.strip() else ""
        req_uid = str(clean_resp.get("uid") or clean_req.get("uid") or "").strip()

        existing_entry: CPObject | CPService | None = None
        if verb == "set":
            store: Mapping[str, CPObject | CPService] = (
                overlay._upserted_services if is_service else overlay._upserted_objects
            )
            existing_entry = _find_overlay_entry_for_set(
                store, target_type=target_type, req_uid=req_uid, old_name=old_name
            )

        base_raw = _base_raw_from_existing(existing_entry)
        merged_raw: dict[str, Any] = {**base_raw, **clean_req, **clean_resp}
        merged_raw.pop("new-name", None)
        if "type" not in merged_raw or not merged_raw.get("type"):
            merged_raw["type"] = target_type

        eff_name = str(
            clean_resp.get("name") or new_name or clean_req.get("name") or base_raw.get("name") or ""
        ).strip()
        if eff_name:
            merged_raw["name"] = eff_name

        eff_uid = req_uid
        if not eff_uid and existing_entry is not None and not existing_entry.uid.startswith("overlay:"):
            eff_uid = existing_entry.uid
        if not eff_uid and not eff_name:
            return
        if not eff_uid:
            eff_uid = f"overlay:{target_type}:{eff_name}"
        merged_raw["uid"] = eff_uid

        # Clean up stale synthetic entry (and suppress cached pre-rename name when synthetic) on rename
        if verb == "set" and new_name and old_name and eff_name and old_name != eff_name:
            old_synth = f"overlay:{target_type}:{old_name}"
            if is_service:
                overlay._upserted_services.pop(old_synth, None)
                if eff_uid.startswith("overlay:"):
                    overlay._deleted_service_names.add((target_type, old_name))
            else:
                overlay._upserted_objects.pop(old_synth, None)
                if eff_uid.startswith("overlay:"):
                    overlay._deleted_object_names.add((target_type, old_name))

        if is_service:
            svc = CPService.from_cp_dict(overlay.mgmt_name, overlay.domain_name, merged_raw)
            overlay.record_service_upsert(svc)
        else:
            obj = CPObject.from_cp_dict(overlay.mgmt_name, overlay.domain_name, merged_raw)
            overlay.record_object_upsert(obj)
        return

    if verb == "delete":
        uid_val = req_data.get("uid") or resp_data.get("uid")
        name_val = req_data.get("name") or resp_data.get("name")
        uid_str = str(uid_val) if isinstance(uid_val, str) and uid_val else None
        name_str = str(name_val) if isinstance(name_val, str) and name_val else None
        if is_service:
            overlay.record_service_delete(uid=uid_str, name=name_str, svc_type=target_type)
        else:
            overlay.record_object_delete(uid=uid_str, name=name_str, obj_type=target_type)
