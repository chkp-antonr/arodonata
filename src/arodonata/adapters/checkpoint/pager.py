"""Continuity-verified Check Point object listing pagination (`pager.py`).

Pages object listings in chunks (default 300, max 500), acquiring and releasing
a `RateLimiter` slot per page, recovering displaced objects across page boundaries
via a single `±10` window re-read on duplicate UID, and restarting once on
`total` or `from`/`to` discontinuity before failing with `code="paging_inconsistent"`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.primitives import validate_command_name
from arodonata.core.telemetry import span_attrs, traced

DEFAULT_PAGE_LIMIT: int = 300
MAX_PAGE_LIMIT: int = 500
BOUNDARY_WINDOW_RADIUS: int = 10
DEFAULT_MAX_QUERY_PAGES: int = 5000
DEFAULT_MAX_QUERY_OBJECTS: int = 1_000_000

# Commands whose paginated responses are returned inside polled `show-task` payloads (`tasks[].task-details[]`).
# `show-logs` is deliberately NOT a task query: per `EA-044`/`EA-045` it executes synchronously returning a
# `ShowLogsReply` with `new-query`/`query-id` cursor pagination (`api_call()`, never `api_query()` offset paging).
TASK_QUERY_COMMANDS: frozenset[str] = frozenset(
    {
        "show-unused-objects",
        "where-used",
        "show-changes",
        "show-gateways-and-servers-task",
    }
)

# Common collection keys used by Check Point `show-*` listing commands
_COLLECTION_KEYS: tuple[str, ...] = (
    "objects",
    "access-layers",
    "nat-rules",
    "https-layers",
    "threat-layers",
    "packages",
    "domains",
    "sessions",
    "gateways-and-servers",
    "tasks",
    "changes",
    "used-directly",
    "used-indirectly",
)

PageCaller = Callable[[dict[str, Any]], Awaitable[ApiCallResult]]
PageStopPredicate = Callable[[list[dict[str, Any]]], bool]


def _coerce_page_int(
    raw_value: Any,
    *,
    field_name: str,
    command: str,
    offset: int,
    min_value: int = 0,
) -> int:
    """Parse a pagination integer field fail-closed: reject `bool`, unparseable, fractional, and out-of-range values.

    `SCN-TRANS-006-6`: integer values, integer-valued floats (`5.0`), and exact integer strings are
    accepted; `bool`, fractional floats, negative/out-of-range ints, and dicts/lists/non-numeric
    values raise `_DiscontinuityError`.
    """
    if isinstance(raw_value, bool):
        raise _DiscontinuityError(f"Non-integer {field_name!r} (bool) for {command!r} at offset {offset}.")
    if isinstance(raw_value, int):
        parsed = raw_value
    elif isinstance(raw_value, float):
        if not raw_value.is_integer():
            raise _DiscontinuityError(f"Fractional {field_name!r} {raw_value!r} for {command!r} at offset {offset}.")
        parsed = int(raw_value)
    elif isinstance(raw_value, str):
        try:
            parsed = int(raw_value.strip())
        except ValueError:
            raise _DiscontinuityError(
                f"Non-integer {field_name!r} {raw_value!r} for {command!r} at offset {offset}."
            ) from None
    else:
        raise _DiscontinuityError(f"Non-integer {field_name!r} {raw_value!r} for {command!r} at offset {offset}.")
    if parsed < min_value:
        raise _DiscontinuityError(f"Negative {field_name!r} {parsed} for {command!r} at offset {offset}.")
    return parsed


def _coerce_page_total(raw_total: Any, *, command: str, offset: int) -> int:
    """Parse a page `total` fail-closed via `_coerce_page_int`."""
    return _coerce_page_int(raw_total, field_name="total", command=command, offset=offset, min_value=0)


def _unpack_task_details_page(data: dict[str, Any]) -> dict[str, Any]:
    """Unpack the inner pagination dictionary from `tasks[].task-details[]` if present."""
    tasks = data.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        return data

    first_task = tasks[0]
    if not isinstance(first_task, dict):
        return data

    details = first_task.get("task-details")
    if isinstance(details, list) and details:
        first_detail = details[0]
        if isinstance(first_detail, dict):
            # If the detail itself has `objects` or `total` or `changes`, use it
            if any(k in first_detail for k in ("objects", "total", "from", "to", "changes")):
                return first_detail
            response_sub = first_detail.get("response")
            if isinstance(response_sub, dict):
                return response_sub
    return data


def _extract_page_items(page_data: dict[str, Any], collection_key: str | None = None) -> list[dict[str, Any]]:
    """Extract the list of object dictionaries from a Check Point page payload."""
    if collection_key and isinstance(page_data.get(collection_key), list):
        return [item for item in page_data[collection_key] if isinstance(item, dict)]

    for key in _COLLECTION_KEYS:
        val = page_data.get(key)
        if isinstance(val, list):
            return [item for item in val if isinstance(item, dict)]

    # Fallback: find any list value when `total` is present
    if "total" in page_data:
        for key, val in page_data.items():
            if key not in ("errors", "warnings", "blocking-errors") and isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


def _get_item_identity(item: dict[str, Any], fallback_idx: int, *, is_task_query: bool = False) -> str:
    """Return the unique identifier (`uid`, `id`, positional, or `name`) for deduplication across pages.

    `fallback_idx` must be the item's absolute server-side offset within the listing. For task queries
    (e.g. `show-changes`), collections legitimately contain duplicate `(type, name)` pairs, so such
    items keep positional identity `__idx_{absolute_offset+idx}` instead of collapsing by name
    (SCN-TRANS-006-5); a positional identity is never fabricated as a UID.
    """
    uid = item.get("uid")
    if isinstance(uid, str) and uid:
        return uid
    item_id = item.get("id")
    if isinstance(item_id, str) and item_id:
        return item_id
    if is_task_query:
        return f"__idx_{fallback_idx}"
    name = item.get("name")
    if isinstance(name, str) and name:
        obj_type = str(item.get("type") or "")
        return f"{obj_type}:{name}"
    return f"__idx_{fallback_idx}"


class _DiscontinuityError(Exception):
    """Internal signal that a pagination pass violated `from`/`to`/`total` continuity."""


class _PaginationLimitExceededError(Exception):
    """Internal signal that a pagination pass exceeded safety page or object ceilings."""

    def __init__(self, message: str, *, total: int = 0) -> None:
        super().__init__(message)
        self.total = total


@traced
async def paginate_objects(
    command: str,
    page_caller: PageCaller,
    *,
    details_level: str = "standard",
    payload: dict[str, Any] | None = None,
    limit: int = DEFAULT_PAGE_LIMIT,
    collection_key: str | None = None,
    max_pages: int = DEFAULT_MAX_QUERY_PAGES,
    max_objects: int = DEFAULT_MAX_QUERY_OBJECTS,
    stop_when: PageStopPredicate | None = None,
) -> ApiQueryResult:
    """Execute a continuity-verified paginated Check Point query (`api_query`).

    Acquires and releases a `RateLimiter` slot per page (via `page_caller`), recovers
    boundary-swapped duplicate UIDs via a single `±10` window re-read, and restarts
    the listing at most once on `from`/`to`/`total` discontinuity before returning
    `ApiQueryResult(success=False, code="paging_inconsistent")`.
    """
    clean_cmd = validate_command_name(command)
    effective_limit = max(1, min(int(limit), MAX_PAGE_LIMIT))
    base_payload: dict[str, Any] = dict(payload) if payload else {}
    initial_offset = int(base_payload.get("offset", 0))
    if "details-level" not in base_payload and details_level:
        base_payload["details-level"] = details_level

    is_task_query = clean_cmd in TASK_QUERY_COMMANDS
    span_attrs(cp_command=clean_cmd, page_limit=effective_limit, is_task_query=is_task_query)

    last_inconsistency_reason = "Pagination continuity check failed."

    for attempt in range(2):
        try:
            return await _run_single_pagination_pass(
                command=clean_cmd,
                page_caller=page_caller,
                base_payload=base_payload,
                initial_offset=initial_offset,
                limit=effective_limit,
                is_task_query=is_task_query,
                collection_key=collection_key,
                max_pages=max_pages,
                max_objects=max_objects,
                stop_when=stop_when,
            )
        except _PaginationLimitExceededError as exc:
            return ApiQueryResult(
                success=False,
                objects=[],
                total=exc.total,
                error_message=str(exc),
                code="paging_limit_exceeded",
            )
        except _DiscontinuityError as exc:
            last_inconsistency_reason = str(exc)
            if attempt == 0:
                continue

    return ApiQueryResult(
        success=False,
        objects=[],
        total=0,
        error_message=last_inconsistency_reason,
        code="paging_inconsistent",
    )


async def _run_single_pagination_pass(
    *,
    command: str,
    page_caller: PageCaller,
    base_payload: dict[str, Any],
    initial_offset: int,
    limit: int,
    is_task_query: bool,
    collection_key: str | None,
    max_pages: int = DEFAULT_MAX_QUERY_PAGES,
    max_objects: int = DEFAULT_MAX_QUERY_OBJECTS,
    stop_when: PageStopPredicate | None = None,
) -> ApiQueryResult:
    offset = initial_offset
    expected_total: int | None = None
    collected: list[dict[str, Any]] = []
    seen_uids: set[str] = set()
    pages_fetched = 0
    stopped_early = False

    while True:
        if pages_fetched >= max_pages:
            raise _PaginationLimitExceededError(
                f"Pagination exceeded max_query_pages={max_pages} for {command!r}.",
                total=expected_total or 0,
            )
        pages_fetched += 1
        req_payload = dict(base_payload)
        req_payload["limit"] = limit
        req_payload["offset"] = offset

        call_res = await page_caller(req_payload)
        if not call_res.success:
            return ApiQueryResult(
                success=False,
                objects=[],
                total=expected_total or 0,
                error_message=call_res.error_message or f"{command} failed at offset {offset}",
                code=call_res.error_code or f"http_{call_res.status_code}",
            )

        page_data = (
            _unpack_task_details_page(call_res.data)
            if command != "show-tasks" and (is_task_query or "tasks" in call_res.data)
            else call_res.data
        )
        items = _extract_page_items(page_data, collection_key=collection_key)

        raw_total = page_data.get("total")
        raw_from = page_data.get("from")
        raw_to = page_data.get("to")

        # DA-004 fail-closed: the non-paginated single-shot fast return applies only to a first page
        # without `from`/`to` markers, without an established expected total, and with a non-full page.
        # A page lacking `total` while carrying pagination markers, arriving mid-listing, or filling the
        # requested limit (indistinguishable from a truncated first page) is a continuity violation and
        # must never return a possibly truncated set as a complete result (SCN-TRANS-006-6).
        if raw_total is None:
            if (
                offset == initial_offset
                and expected_total is None
                and raw_from is None
                and raw_to is None
                and len(items) < limit
            ):
                return ApiQueryResult(
                    success=True,
                    objects=items,
                    total=len(items),
                )
            raise _DiscontinuityError(
                f"Missing pagination 'total' for {command!r} at offset {offset} "
                f"(from={raw_from}, to={raw_to}, expected_total={expected_total}, items={len(items)}, limit={limit}): "
                "refusing to trust a page without total in a paginated context."
            )

        page_total = _coerce_page_total(raw_total, command=command, offset=offset)
        if expected_total is None:
            expected_total = page_total
        elif page_total != expected_total:
            raise _DiscontinuityError(
                f"Total object count changed mid-listing for {command!r}: "
                f"expected {expected_total}, got {page_total} at offset {offset}."
            )

        # DA-004 fail-closed: `total == 0` alongside non-empty items is contradictory metadata and must
        # not collapse to a successful empty result; only a genuinely empty listing may fast-return.
        if page_total == 0:
            if items:
                raise _DiscontinuityError(
                    f"Contradictory pagination metadata for {command!r}: total=0 with {len(items)} "
                    f"item(s) at offset {offset}."
                )
            return ApiQueryResult(success=True, objects=[], total=0)

        if not items:
            raise _DiscontinuityError(
                f"Pagination stalled for {command!r} at offset {offset}: "
                f"received 0 items while total={expected_total} (collected={len(collected)})."
            )

        expected_from = offset + 1
        expected_to = offset + len(items)
        parsed_from = (
            _coerce_page_int(raw_from, field_name="from", command=command, offset=offset, min_value=0)
            if raw_from is not None
            else None
        )
        parsed_to = (
            _coerce_page_int(raw_to, field_name="to", command=command, offset=offset, min_value=0)
            if raw_to is not None
            else None
        )
        if parsed_from is not None and parsed_from != expected_from:
            raise _DiscontinuityError(
                f"Pagination 'from' discontinuity for {command!r} at offset {offset}: "
                f"expected from={expected_from}, got from={parsed_from}."
            )
        if parsed_to is not None and parsed_to != expected_to:
            raise _DiscontinuityError(
                f"Pagination 'to' discontinuity for {command!r} at offset {offset}: "
                f"expected to={expected_to}, got to={parsed_to}."
            )

        boundary_duplicates_detected = False
        for idx, item in enumerate(items):
            uid = _get_item_identity(item, offset + idx, is_task_query=is_task_query)
            if uid in seen_uids:
                boundary_duplicates_detected = True
                continue
            seen_uids.add(uid)
            collected.append(item)
            if len(collected) > max_objects:
                raise _PaginationLimitExceededError(
                    f"Pagination exceeded max_query_objects={max_objects} for {command!r}.",
                    total=expected_total or 0,
                )

        # If a duplicate UID occurred on this page (boundary swap of equal-named objects),
        # re-read a small window (up to 10 objects on each side of the boundary) in a single request.
        if boundary_duplicates_detected and offset > initial_offset:
            if pages_fetched >= max_pages:
                raise _PaginationLimitExceededError(
                    f"Pagination exceeded max_query_pages={max_pages} during boundary recovery for {command!r}.",
                    total=expected_total or 0,
                )
            pages_fetched += 1
            win_offset = max(initial_offset, offset - BOUNDARY_WINDOW_RADIUS)
            win_limit = BOUNDARY_WINDOW_RADIUS * 2
            win_payload = dict(base_payload)
            win_payload["offset"] = win_offset
            win_payload["limit"] = win_limit

            win_res = await page_caller(win_payload)
            if not win_res.success:
                return ApiQueryResult(
                    success=False,
                    objects=[],
                    total=expected_total,
                    error_message=win_res.error_message or f"{command} boundary window recovery failed",
                    code=win_res.error_code or f"http_{win_res.status_code}",
                )
            win_data = (
                _unpack_task_details_page(win_res.data)
                if command != "show-tasks" and (is_task_query or "tasks" in win_res.data)
                else win_res.data
            )
            win_total = win_data.get("total")
            if win_total is not None:
                parsed_win_total = _coerce_page_int(
                    win_total,
                    field_name="total",
                    command=command,
                    offset=win_offset,
                    min_value=0,
                )
                if parsed_win_total != expected_total:
                    raise _DiscontinuityError(
                        f"Total count changed during boundary recovery for {command!r}: "
                        f"expected {expected_total}, got {parsed_win_total}."
                    )
            win_items = _extract_page_items(win_data, collection_key=collection_key)
            for idx, w_item in enumerate(win_items):
                w_uid = _get_item_identity(w_item, win_offset + idx, is_task_query=is_task_query)
                if w_uid not in seen_uids:
                    seen_uids.add(w_uid)
                    collected.append(w_item)
                    if len(collected) > max_objects:
                        raise _PaginationLimitExceededError(
                            f"Pagination exceeded max_query_objects={max_objects} for {command!r}.",
                            total=expected_total or 0,
                        )

        effective_to = parsed_to if parsed_to is not None else expected_to
        if effective_to <= offset:
            raise _DiscontinuityError(
                f"Pagination failed to advance for {command!r}: offset={offset}, to={effective_to}."
            )

        offset = effective_to
        if offset >= expected_total:
            break
        if stop_when is not None and stop_when(items):
            stopped_early = True
            break

    expected_distinct_count = max(0, expected_total - initial_offset)
    if not stopped_early and len(collected) != expected_distinct_count:
        raise _DiscontinuityError(
            f"Final distinct object count mismatch for {command!r}: "
            f"collected {len(collected)} distinct objects, expected {expected_distinct_count} (total={expected_total})."
        )

    return ApiQueryResult(
        success=True,
        objects=collected,
        total=expected_total,
    )


__all__ = [
    "BOUNDARY_WINDOW_RADIUS",
    "DEFAULT_MAX_QUERY_OBJECTS",
    "DEFAULT_MAX_QUERY_PAGES",
    "DEFAULT_PAGE_LIMIT",
    "MAX_PAGE_LIMIT",
    "TASK_QUERY_COMMANDS",
    "PageStopPredicate",
    "paginate_objects",
]
