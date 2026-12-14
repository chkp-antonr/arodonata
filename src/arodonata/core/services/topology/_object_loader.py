"""Targeted chunked DB and `WriteSession` overlay BFS loader for `TopologyService`."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Any

from arodonata.core.context import SessionOverlay, get_write_session
from arodonata.core.errors import (
    AuthenticationError,
    ServerIdentityError,
    SessionError,
    TransportError,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery
from arodonata.core.ports import ApiPort, ObjectCachePort
from arodonata.core.primitives import is_uuid
from arodonata.core.services.topology._shared import logger
from arodonata.core.telemetry import span_attrs

_TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE = 500
_TOPOLOGY_HYDRATED_WARNING_THRESHOLD = 5000
_TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES = 5
_TOPOLOGY_SINGULAR_NAME_COMMANDS: tuple[str, ...] = (
    "show-group",
    "show-network",
    "show-address-range",
    "show-host",
    "show-group-with-exclusion",
)
_TOPOLOGY_LOOKUP_CONTINUE_CODES: frozenset[str] = frozenset(
    {
        "generic_err_object_not_found",
        "err_object_not_found",
        "generic_err_command_not_recognized",
        "generic_err_command_not_found",
        "generic_err_wrong_object_type",
    }
)
_TOPOLOGY_FATAL_API_ERRORS: tuple[type[BaseException], ...] = (
    ServerIdentityError,
    AuthenticationError,
    TransportError,
    SessionError,
)


def _extract_clause_refs(clause: Any) -> list[tuple[str | None, str | None]]:
    """Extract `(uid, name)` reference tuples from a `group-with-exclusion` `include` or `except` clause."""
    items = clause if isinstance(clause, list) else ([clause] if clause is not None else [])
    refs: list[tuple[str | None, str | None]] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            refs.append((item.strip(), None))
        elif isinstance(item, dict):
            c_uid = str(item.get("uid") or "").strip() or None
            c_name = str(item.get("name") or "").strip() or None
            if c_uid or c_name:
                refs.append((c_uid, c_name))
    return refs


def _expand_composite_token_forms(
    token: str,
    *,
    mgmt_name: str,
    domain_name: str,
) -> list[str]:
    """Return `token` plus stripped tail when prefixed with `{mgmt}:{domain}:` or `{mgmt}:Global:`."""
    forms = [token]
    tok_lower = token.lower()
    prefixes = [f"{mgmt_name}:{domain_name}:".lower()]
    global_prefix = f"{mgmt_name}:Global:".lower()
    if global_prefix not in prefixes:
        prefixes.append(global_prefix)
    for prefix_lower in prefixes:
        if tok_lower.startswith(prefix_lower):
            tail = token[len(prefix_lower) :].strip()
            if tail and tail.lower() != tok_lower:
                forms.append(tail)
            break
    return forms


def _extract_unqueried_tokens(
    refs: Sequence[tuple[str | None, str | None]],
    *,
    mgmt_name: str,
    domain_name: str,
    queried_uids_lower: set[str],
    queried_names_lower: set[str],
) -> tuple[list[str], list[str]]:
    """Classify new unqueried `(uid_tokens, name_tokens)` from `(ref_uid, ref_name)` tuples."""
    uid_tokens: list[str] = []
    name_tokens: list[str] = []

    def _add_uid(tok: str) -> None:
        key = tok.lower()
        if key not in queried_uids_lower:
            queried_uids_lower.add(key)
            uid_tokens.append(tok)

    def _add_name(tok: str) -> None:
        key = tok.lower()
        if key not in queried_names_lower:
            queried_names_lower.add(key)
            name_tokens.append(tok)

    for raw_uid, raw_name in refs:
        clean_uid = raw_uid.strip() if isinstance(raw_uid, str) and raw_uid.strip() else None
        clean_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None

        if clean_uid:
            for form in _expand_composite_token_forms(clean_uid, mgmt_name=mgmt_name, domain_name=domain_name):
                _add_uid(form)
                # Non-UUID UID/member strings may hold object names in Check Point/unit fixtures.
                if not is_uuid(form) and clean_name is None:
                    _add_name(form)

        if clean_name:
            for form in _expand_composite_token_forms(clean_name, mgmt_name=mgmt_name, domain_name=domain_name):
                _add_name(form)
                if is_uuid(form):
                    _add_uid(form)

    return uid_tokens, name_tokens


def _partition_ascii_chunks(
    tokens: Sequence[str],
    chunk_size: int = _TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE,
) -> list[list[str]]:
    """Partition tokens into separate ASCII and non-ASCII `<= chunk_size` slices."""
    ascii_tokens: list[str] = []
    non_ascii_tokens: list[str] = []
    for tok in tokens:
        if tok.isascii():
            ascii_tokens.append(tok)
        else:
            non_ascii_tokens.append(tok)
    chunks: list[list[str]] = []
    for bucket in (ascii_tokens, non_ascii_tokens):
        for i in range(0, len(bucket), chunk_size):
            chunks.append(bucket[i : i + chunk_size])
    return chunks


class _IndexedDomainOverlay:
    """Case-insensitive index of a single active `WriteSession` `SessionOverlay`."""

    def __init__(self, overlay: SessionOverlay) -> None:
        self.overlay = overlay
        self.upserted_uids: set[str] = set(overlay.upserted_objects.keys())
        self.by_uid_lower: dict[str, CPObject] = {}
        self.by_name_lower: dict[str, list[CPObject]] = {}
        for obj in overlay.upserted_objects.values():
            self.by_uid_lower[obj.uid.lower()] = obj
            for key in (obj.name, obj.object_id, obj.id):
                if key:
                    self.by_name_lower.setdefault(key.lower(), []).append(obj)

    def match(self, uid_tokens: Iterable[str], name_tokens: Iterable[str]) -> list[CPObject]:
        matched: list[CPObject] = []
        seen_uids: set[str] = set()
        for tok in uid_tokens:
            obj = self.by_uid_lower.get(tok.lower())
            if obj is not None and obj.uid not in seen_uids:
                seen_uids.add(obj.uid)
                matched.append(obj)
        for tok in name_tokens:
            for obj in self.by_name_lower.get(tok.lower(), ()):
                if obj.uid not in seen_uids:
                    seen_uids.add(obj.uid)
                    matched.append(obj)
        return matched

    def shadows_or_deletes(self, db_obj: CPObject) -> bool:
        return db_obj.uid in self.upserted_uids or self.overlay.is_object_deleted(db_obj)


def _load_active_overlays(mgmt_name: str, domain_name: str) -> dict[str, _IndexedDomainOverlay]:
    """Build `_IndexedDomainOverlay` entries keyed by `domain_name` (and `"Global"` when distinct)."""
    overlays: dict[str, _IndexedDomainOverlay] = {}
    target_domains = [domain_name] if domain_name == "Global" else [domain_name, "Global"]
    for dom in target_domains:
        ws = get_write_session(mgmt_name=mgmt_name, domain_name=dom)
        if ws is not None:
            overlays[dom] = _IndexedDomainOverlay(ws.overlay)
    return overlays


async def _load_targeted_objects_from_cache(
    cache: ObjectCachePort,
    mgmt_name: str,
    domain_name: str,
    *,
    seed_refs: Sequence[tuple[str | None, str | None]],
    apply_overlay: bool = True,
) -> list[CPObject]:
    """Load strictly `O(referenced closure)` objects for `(mgmt_name, domain_name)` + `Global` via chunked BFS."""
    if not seed_refs:
        return []

    overlays = _load_active_overlays(mgmt_name, domain_name) if apply_overlay else {}
    query_scope_base: dict[str, Any] = (
        {"mgmt_name": mgmt_name, "domain_name": "Global"}
        if domain_name == "Global"
        else {"mgmt_name": mgmt_name, "domains": [domain_name, "Global"]}
    )
    ci_scope: dict[str, Any] = {**query_scope_base, "case_insensitive": True}

    collected_by_dom_uid: dict[tuple[str, str], CPObject] = {}
    expanded_dom_uids: set[tuple[str, str]] = set()
    queried_uids_lower: set[str] = set()
    queried_names_lower: set[str] = set()
    frontier: list[tuple[str | None, str | None]] = list(seed_refs)

    while frontier:
        uid_tokens, name_tokens = _extract_unqueried_tokens(
            frontier,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            queried_uids_lower=queried_uids_lower,
            queried_names_lower=queried_names_lower,
        )
        if not uid_tokens and not name_tokens:
            break

        wave_objects: list[CPObject] = []
        # Index and resolve active WriteSession overlay objects first.
        for dom_ov in overlays.values():
            wave_objects.extend(dom_ov.match(uid_tokens, name_tokens))

        # Partition UUID-shaped tokens into exact indexed `uid IN (...)` lookups (`case_insensitive=False`)
        # so SQLite and PostgreSQL use B-tree/PK indexes on `uid`, keeping `case_insensitive=True` for names.
        exact_uuid_tokens: list[str] = []
        seen_exact_uuid: set[str] = set()
        non_uuid_uid_tokens: list[str] = []
        for tok in uid_tokens:
            if is_uuid(tok):
                for form in (tok.lower(), tok):
                    if form not in seen_exact_uuid:
                        seen_exact_uuid.add(form)
                        exact_uuid_tokens.append(form)
            else:
                non_uuid_uid_tokens.append(tok)

        db_hits: list[CPObject] = []
        for idx in range(0, len(exact_uuid_tokens), _TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE):
            uuid_chunk = exact_uuid_tokens[idx : idx + _TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE]
            db_hits.extend(
                await cache.get_objects(query=ObjectQuery(**query_scope_base, uids=uuid_chunk, case_insensitive=False))
            )
        for uid_chunk in _partition_ascii_chunks(non_uuid_uid_tokens):
            db_hits.extend(await cache.get_objects(query=ObjectQuery(**ci_scope, uids=uid_chunk)))
        for name_chunk in _partition_ascii_chunks(name_tokens):
            db_hits.extend(await cache.get_objects(query=ObjectQuery(**ci_scope, names=name_chunk)))

        # Apply overlay UID replacements (handling renames OldName -> NewName) and deletions before merging DB rows.
        for db_obj in db_hits:
            db_dom_ov = overlays.get(db_obj.domain_name)
            if db_dom_ov is not None and db_dom_ov.shadows_or_deletes(db_obj):
                continue
            wave_objects.append(db_obj)

        next_frontier: list[tuple[str | None, str | None]] = []
        for obj in wave_objects:
            dom_uid = (obj.domain_name, obj.uid)
            # Keep overlay object when both overlay and DB could produce an entry for the same key.
            if dom_uid not in collected_by_dom_uid:
                collected_by_dom_uid[dom_uid] = obj
            if dom_uid in expanded_dom_uids:
                continue
            expanded_dom_uids.add(dom_uid)
            for member_ref in obj.members:
                if member_ref:
                    next_frontier.append((member_ref, None))
            if obj.type == "group-with-exclusion":
                next_frontier.extend(_extract_clause_refs(obj.raw_data.get("include")))
                next_frontier.extend(_extract_clause_refs(obj.raw_data.get("except")))

        frontier = next_frontier

    if domain_name == "Global":
        result = [o for o in collected_by_dom_uid.values() if o.domain_name == "Global"]
    else:
        global_objs = [o for o in collected_by_dom_uid.values() if o.domain_name == "Global"]
        local_objs = [o for o in collected_by_dom_uid.values() if o.domain_name == domain_name]
        result = [*global_objs, *local_objs]

    span_attrs(topology_hydrated_objects_count=len(result))
    if len(result) > _TOPOLOGY_HYDRATED_WARNING_THRESHOLD:
        logger.warning(
            "Targeted topology BFS hydrated a large object closure.",
            mgmt_name=mgmt_name,
            domain=domain_name,
            hydrated_objects=len(result),
            threshold=_TOPOLOGY_HYDRATED_WARNING_THRESHOLD,
        )
    return result


async def _fallback_show_objects_by_name(
    api: ApiPort,
    *,
    mgmt_name: str,
    search_dom: str,
    name_target: str,
    enrich_fn: Callable[[ApiPort, str, str, dict[str, Any]], Awaitable[dict[str, Any]]],
) -> tuple[str, dict[str, Any]] | None:
    """Last-resort bounded `show-objects(details_level='standard')` lookup + single full `show-object` fetch."""
    pages_seen = 0
    page_cap_hit = False
    lower_target = name_target.lower()

    def _stop_when(page_items: list[dict[str, Any]]) -> bool:
        nonlocal pages_seen, page_cap_hit
        pages_seen += 1
        if any(isinstance(it, dict) and str(it.get("name") or "").lower() == lower_target for it in page_items):
            return True
        if pages_seen >= _TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES:
            page_cap_hit = True
            return True
        return False

    query_kwargs: dict[str, Any] = {
        "domain": search_dom,
        "details_level": "standard",
        "payload": {"filter": name_target},
    }
    try:
        sig = inspect.signature(api.api_query)
        params = sig.parameters
        if "stop_when" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            query_kwargs["stop_when"] = _stop_when
    except (TypeError, ValueError):
        pass

    try:
        q_res = await api.api_query(mgmt_name, "show-objects", **query_kwargs)
    except _TOPOLOGY_FATAL_API_ERRORS:
        raise
    except Exception:
        q_res = None

    if q_res is None:
        return None
    if not q_res.success:
        if q_res.code == "paging_limit_exceeded":
            logger.warning(
                "Topology show-objects fallback exceeded page cap without matching object.",
                code="paging_limit_exceeded",
                name_target=name_target,
                domain=search_dom,
                max_pages=_TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES,
            )
        return None

    matched_item: dict[str, Any] | None = None
    for item in q_res.objects:
        if isinstance(item, dict) and str(item.get("name") or "") == name_target:
            matched_item = dict(item)
            break
    if matched_item is None:
        lower_target = name_target.lower()
        for item in q_res.objects:
            if isinstance(item, dict) and str(item.get("name") or "").lower() == lower_target:
                matched_item = dict(item)
                break

    if matched_item is None or not matched_item.get("uid"):
        if page_cap_hit and q_res.total > len(q_res.objects):
            logger.warning(
                "Topology show-objects fallback reached max page cap without matching object.",
                code="paging_limit_exceeded",
                name_target=name_target,
                domain=search_dom,
                max_pages=_TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES,
            )
        return None

    matched_uid = str(matched_item["uid"])
    try:
        full_res = await api.api_call(
            mgmt_name,
            "show-object",
            {"uid": matched_uid, "details-level": "full"},
            domain=search_dom,
        )
    except _TOPOLOGY_FATAL_API_ERRORS:
        raise
    except Exception:
        full_res = None

    if full_res is not None and full_res.success and isinstance(full_res.data, dict):
        full_raw = full_res.data.get("object") if isinstance(full_res.data.get("object"), dict) else full_res.data
        if isinstance(full_raw, dict) and full_raw.get("uid"):
            enriched_full = await enrich_fn(api, mgmt_name, search_dom, dict(full_raw))
            return search_dom, enriched_full

    enriched_match = await enrich_fn(api, mgmt_name, search_dom, matched_item)
    return search_dom, enriched_match


__all__ = [
    "_TOPOLOGY_CACHE_LOOKUP_CHUNK_SIZE",
    "_TOPOLOGY_FATAL_API_ERRORS",
    "_TOPOLOGY_HYDRATED_WARNING_THRESHOLD",
    "_TOPOLOGY_LOOKUP_CONTINUE_CODES",
    "_TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES",
    "_TOPOLOGY_SINGULAR_NAME_COMMANDS",
    "_extract_clause_refs",
    "_fallback_show_objects_by_name",
    "_load_targeted_objects_from_cache",
]
