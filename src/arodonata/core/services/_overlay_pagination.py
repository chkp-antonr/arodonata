"""Shared WriteSession overlay + filter + sort + pagination orchestration for typed cache queries.

Extracted from the near-verbatim query paths of `ObjectService.get_objects()` and
`ServiceCacheService.get_services()` (audit finding DA-019) and consolidated further under
`DA-027`: these helpers own the flat/filter conflict validation, the typed-query refresh
dispatch, the overlay probe, the unlimited cache query, the overlay merge, the matcher
filter, the deterministic order sort, and the offset/limit slice. Callers supply only the
divergent pieces: the cached-fetch callable, the overlay applier, the query matcher, the
type normalizer, and the refresh dispatcher.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence

from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import CacheQueryBase, sort_entities_by_order
from arodonata.core.models.services import CPService
from arodonata.core.services._typed_cache_sync import has_matching_write_overlay

RefreshTypedScopeFn = Callable[[str | None, list[str] | None, list[str], bool], Awaitable[None]]
"""`(mgmt_name, domains, target_types, include_global)` refresh dispatcher (may no-op in `cache` mode)."""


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


def validate_flat_filter_conflict(
    fn_name: str,
    *,
    mgmt_name: str | None,
    domain: str | None,
    types: Sequence[str] | None,
    names: Sequence[str] | None,
    uids: Sequence[str] | None,
    include_global: bool,
    limit: int | None,
    raw_filters: object | None,
) -> None:
    """Raise `ValidationError` when `query=` is combined with any flat filter argument on `{fn_name}()`."""
    if (
        mgmt_name is not None
        or domain is not None
        or types is not None
        or names is not None
        or uids is not None
        or include_global
        or limit is not None
        or raw_filters is not None
    ):
        raise ValidationError(f"Cannot pass 'query' together with flat filter arguments on {fn_name}()")


async def typed_query_flow[QueryT: CacheQueryBase, EntityT: (CPObject, CPService)](
    query: QueryT,
    *,
    fetch_cached: Callable[..., Awaitable[list[EntityT]]],
    apply_overlay: Callable[..., list[EntityT]],
    matches_query: Callable[[EntityT, QueryT], bool],
    normalize_types: Callable[[Sequence[str]], list[str]],
    default_types: Sequence[str],
    refresh: RefreshTypedScopeFn,
) -> list[EntityT]:
    """Run the shared typed-`query` path: type normalization, refresh dispatch, overlay merge, and pagination."""
    norm_types = normalize_types(query.types) if query.types is not None else None
    if norm_types is not None and not norm_types:
        return []
    eff_query = query.model_copy(update={"types": tuple(norm_types)}) if norm_types is not None else query
    eff_mgmt = eff_query.mgmt_name
    eff_domain = eff_query.domain_name
    eff_domains = list(eff_query.domains) if eff_query.domains is not None else ([eff_domain] if eff_domain else None)
    eff_include_global = (
        (not eff_query.exclude_global)
        or (eff_domain == "Global")
        or (eff_query.domains is not None and "Global" in eff_query.domains)
    )
    target_types = list(norm_types) if norm_types is not None else list(default_types)
    await refresh(eff_mgmt, eff_domains, target_types, eff_include_global)
    return await query_with_overlay_pagination(
        eff_query,
        fetch_cached=fetch_cached,
        apply_overlay=apply_overlay,
        matches_query=matches_query,
    )


async def flat_query_with_overlay_pagination[EntityT: (CPObject, CPService)](
    *,
    fetch_cached: Callable[..., Awaitable[list[EntityT]]],
    apply_overlay: Callable[..., list[EntityT]],
    mgmt_name: str | None,
    domain_name: str | None,
    include_global: bool,
    types: Sequence[str] | None = None,
    names: Sequence[str] | None = None,
    uids: Sequence[str] | None = None,
    limit: int | None = None,
) -> list[EntityT]:
    """Fetch flat-filtered cache rows enforcing limit-after-overlay parity (`SCN-CACHE-030-2`).

    When a matching `WriteSession` overlay exists, `limit` is deferred to the cache layer
    (`defer_limit`), the overlay is merged over the full result set, and the truncation is
    applied after the merge; otherwise the cache applies `limit` directly. Global-domain
    rows are dropped before the merge whenever `include_global=False` and `domain_name=None`.
    """
    defer_limit = limit is not None and has_matching_write_overlay(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        include_global=include_global,
    )
    cached = await fetch_cached(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        types=types,
        names=names,
        uids=uids,
        exclude_global=(not include_global and domain_name is None),
        limit=None if defer_limit else limit,
    )
    if not include_global and domain_name is None:
        cached = [item for item in cached if item.domain_name != "Global"]

    result = apply_overlay(
        cached,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        include_global=include_global,
        types=types,
        names=names,
        uids=uids,
    )
    if limit is not None:
        return result[: max(0, int(limit))]
    return result


async def typed_flat_flow[EntityT: (CPObject, CPService)](
    *,
    fetch_cached: Callable[..., Awaitable[list[EntityT]]],
    apply_overlay: Callable[..., list[EntityT]],
    normalize_types: Callable[[Sequence[str] | None], list[str]],
    default_types: Sequence[str],
    refresh: RefreshTypedScopeFn,
    mgmt_name: str | None,
    domain: str | None,
    types: Sequence[str] | None,
    names: Sequence[str] | None,
    uids: Sequence[str] | None,
    include_global: bool,
    limit: int | None,
) -> list[EntityT]:
    """Run the shared flat-kwarg path: type normalization, refresh dispatch, and limit-after-overlay fetch."""
    norm_types = normalize_types(types) if types is not None else None
    if norm_types is not None and not norm_types:
        return []
    target_types = list(norm_types) if norm_types is not None else list(default_types)
    await refresh(mgmt_name, [domain] if domain else None, target_types, include_global or (domain == "Global"))
    return await flat_query_with_overlay_pagination(
        fetch_cached=fetch_cached,
        apply_overlay=apply_overlay,
        mgmt_name=mgmt_name,
        domain_name=domain,
        include_global=include_global,
        types=norm_types,
        names=names,
        uids=uids,
        limit=limit,
    )
