"""Shared WriteSession overlay + filter + sort + pagination orchestration for typed cache queries.

Extracted from the near-verbatim query paths of `ObjectService.get_objects()` and
`ServiceCacheService.get_services()` (audit finding DA-019): this helper owns the overlay
probe, the unlimited cache query, the overlay merge, the matcher filter, the deterministic
order sort, and the offset/limit slice. Callers supply only the three divergent pieces:
the cached-fetch callable, the overlay applier, and the query matcher.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import CacheQueryBase, sort_entities_by_order
from arodonata.core.models.services import CPService
from arodonata.core.services._typed_cache_sync import has_matching_write_overlay


async def query_with_overlay_pagination[QueryT: CacheQueryBase, EntityT: (CPObject, CPService)](
    query: QueryT,
    *,
    fetch_cached: Callable[..., Awaitable[list[EntityT]]],
    apply_overlay: Callable[..., list[EntityT]],
    matches_query: Callable[[EntityT, QueryT], bool],
) -> list[EntityT]:
    """Return cached `query` results with the active `WriteSession` overlay merged, filtered, sorted, and paginated.

    When no `WriteSession` overlay matches the query scope, the raw cached results are returned
    unchanged (the query's own `limit`/`offset` were already applied by the cache layer). When an
    overlay matches, the cache is queried without pagination, the overlay is applied, the matcher
    filter runs, results are sorted by `query.order_by`, and the `limit`/`offset` slice is applied
    here (`limit=None` means "to the end").
    """
    eff_mgmt = query.mgmt_name
    eff_domain = query.domain_name
    eff_include_global = (
        (not query.exclude_global)
        or (eff_domain == "Global")
        or (query.domains is not None and "Global" in query.domains)
    )
    has_overlay = has_matching_write_overlay(
        mgmt_name=eff_mgmt,
        domain_name=eff_domain,
        allowed_domains=query.domains,
        include_global=eff_include_global,
    )
    cache_query = query.model_copy(update={"limit": None, "offset": 0}) if has_overlay else query
    cached = await fetch_cached(query=cache_query)
    if not has_overlay:
        return cached

    merged = apply_overlay(
        cached,
        mgmt_name=eff_mgmt,
        domain_name=eff_domain,
        allowed_domains=query.domains,
        include_global=eff_include_global,
        types=query.types,
        names=query.names,
        uids=query.uids,
        case_insensitive=query.case_insensitive,
    )
    filtered = [item for item in merged if matches_query(item, query)]
    ordered = sort_entities_by_order(filtered, query.order_by)
    end = (query.offset + query.limit) if query.limit is not None else None
    return ordered[query.offset : end]
