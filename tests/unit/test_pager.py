"""Unit tests for `paginate_objects` (`src/arodonata/adapters/checkpoint/pager.py`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from arodonata.adapters.checkpoint.pager import TASK_QUERY_COMMANDS, paginate_objects
from arodonata.core.models.common import ApiCallResult


@pytest.mark.spec("SCN-TRANS-006-1")
async def test_boundary_swap_duplicate_uid_recovery() -> None:
    """Scenario: Boundary swap duplicate UID recovery via ±10 window re-read without restarting full listing."""
    # Suppose 30 objects total, page size = 15.
    # On page 1 (offset=0, limit=15): returns uids 0..14 (uid-14 is at index 14).
    # Before page 2 (offset=15, limit=15): Check Point swaps uid-14 and uid-15 across the boundary!
    # So page 2 (offset=15, limit=15) returns [uid-14, uid-16, uid-17, ..., uid-29] (uid-15 was displaced to index 14!).
    # The pager detects duplicate uid-14, drops it, and re-reads window offset=5, limit=20 (covering indices 5..24),
    # which now includes uid-15 at index 14!
    all_items_after_swap = [{"uid": f"uid-{i}", "name": f"obj-{i}"} for i in range(30)]
    # Swap index 14 and 15 in the post-page-1 state
    all_items_after_swap[14], all_items_after_swap[15] = all_items_after_swap[15], all_items_after_swap[14]

    calls: list[tuple[int, int]] = []

    async def page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        calls.append((offset, limit))

        if len(calls) == 1:
            # First page before swap
            initial_items = [{"uid": f"uid-{i}", "name": f"obj-{i}"} for i in range(15)]
            return ApiCallResult(
                success=True,
                data={"objects": initial_items, "from": 1, "to": 15, "total": 30},
            )

        slice_items = all_items_after_swap[offset : offset + limit]
        return ApiCallResult(
            success=True,
            data={
                "objects": slice_items,
                "from": offset + 1,
                "to": offset + len(slice_items),
                "total": 30,
            },
        )

    res = await paginate_objects("show-hosts", page_caller, limit=15)
    assert res.success is True
    assert res.total == 30
    assert len(res.objects) == 30
    returned_uids = {obj["uid"] for obj in res.objects}
    assert returned_uids == {f"uid-{i}" for i in range(30)}
    # Calls should be: page 1 (0, 15), page 2 (15, 15), window recovery (5, 20) — no full restart!
    assert calls == [(0, 15), (15, 15), (5, 20)]


@pytest.mark.spec("SCN-TRANS-006-2")
async def test_total_count_change_or_continuity_break_triggers_single_restart() -> None:
    """Scenario: Total count change or continuity break triggers single restart, and second failure returns paging_inconsistent."""
    # Case A: First pass has a total count change on page 2, second pass succeeds cleanly.
    pass_num = 0
    calls_a: list[int] = []

    async def caller_recovers_on_restart(payload: dict[str, Any]) -> ApiCallResult:
        nonlocal pass_num
        offset = int(payload["offset"])
        calls_a.append(offset)
        if offset == 0:
            pass_num += 1
            return ApiCallResult(
                success=True,
                data={
                    "objects": [{"uid": "u1"}, {"uid": "u2"}],
                    "from": 1,
                    "to": 2,
                    "total": 4,
                },
            )
        if pass_num == 1:
            # Total changed mid-listing from 4 to 5!
            return ApiCallResult(
                success=True,
                data={
                    "objects": [{"uid": "u3"}, {"uid": "u4"}],
                    "from": 3,
                    "to": 4,
                    "total": 5,
                },
            )
        return ApiCallResult(
            success=True,
            data={
                "objects": [{"uid": "u3"}, {"uid": "u4"}],
                "from": 3,
                "to": 4,
                "total": 4,
            },
        )

    res_a = await paginate_objects("show-hosts", caller_recovers_on_restart, limit=2)
    assert res_a.success is True
    assert len(res_a.objects) == 4
    assert calls_a == [0, 2, 0, 2]

    # Case B: Both passes fail continuity -> returns success=False, code="paging_inconsistent"
    calls_b: list[int] = []

    async def caller_always_inconsistent(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        calls_b.append(offset)
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "u1"}, {"uid": "u2"}], "from": 1, "to": 2, "total": 4},
            )
        # Broken `from` continuity (from=4 instead of 3)
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": "u3"}, {"uid": "u4"}], "from": 4, "to": 4, "total": 4},
        )

    res_b = await paginate_objects("show-hosts", caller_always_inconsistent, limit=2)
    assert res_b.success is False
    assert res_b.code == "paging_inconsistent"
    assert calls_b == [0, 2, 0, 2]


async def test_task_based_query_commands_paged_through_task_waiter() -> None:
    """Scenario: Task-based query commands paged through TaskWaiter (`tasks[].task-details[]`)."""
    assert "show-unused-objects" in TASK_QUERY_COMMANDS

    async def task_page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-id": "t-page-1",
                            "status": "succeeded",
                            "task-details": [
                                {
                                    "objects": [{"uid": "unused-1"}, {"uid": "unused-2"}],
                                    "from": 1,
                                    "to": 2,
                                    "total": 3,
                                }
                            ],
                        }
                    ]
                },
            )
        return ApiCallResult(
            success=True,
            data={
                "tasks": [
                    {
                        "task-id": "t-page-2",
                        "status": "succeeded",
                        "task-details": [
                            {
                                "objects": [{"uid": "unused-3"}],
                                "from": 3,
                                "to": 3,
                                "total": 3,
                            }
                        ],
                    }
                ]
            },
        )

    res = await paginate_objects("show-unused-objects", task_page_caller, limit=2)
    assert res.success is True
    assert res.total == 3
    assert [o["uid"] for o in res.objects] == ["unused-1", "unused-2", "unused-3"]


@pytest.mark.spec("SCN-TRANS-010-2")
async def test_boundary_recovery_enforces_max_pages_and_max_objects() -> None:
    """SCN-TRANS-010-2: Boundary-swap recovery counts against max_query_pages and max_query_objects."""

    async def dup_page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        if offset == 0 and int(payload["limit"]) == 4:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": f"u{i}"} for i in range(1, 5)], "from": 1, "to": 4, "total": 6},
            )
        if offset == 4 and int(payload["limit"]) == 4:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "u4"}, {"uid": "u5"}], "from": 5, "to": 6, "total": 6},
            )
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": f"u{i}"} for i in range(1, 7)], "from": 1, "to": 6, "total": 6},
        )

    res_pages = await paginate_objects("show-hosts", dup_page_caller, limit=4, max_pages=2, max_objects=10)
    assert res_pages.success is False
    assert res_pages.code == "paging_limit_exceeded"

    res_objs = await paginate_objects("show-hosts", dup_page_caller, limit=4, max_pages=5, max_objects=5)
    assert res_objs.success is False
    assert res_objs.code == "paging_limit_exceeded"


@pytest.mark.spec("SCN-TRANS-006-4")
async def test_paginate_objects_stop_when_halts_early_without_count_mismatch() -> None:
    """SCN-TRANS-006-4: Optional `stop_when` stops descending pagination cleanly without `paging_inconsistent`."""
    calls: list[int] = []

    async def multi_page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        calls.append(offset)
        items = [{"uid": f"u{i}"} for i in range(offset + 1, min(offset + limit, 10) + 1)]
        return ApiCallResult(
            success=True,
            data={"objects": items, "from": offset + 1, "to": offset + len(items), "total": 10},
        )

    # 1. Stop immediately on page 1
    res1 = await paginate_objects("show-sessions", multi_page_caller, limit=4, stop_when=lambda _items: True)
    assert res1.success is True
    assert res1.total == 10
    assert [o["uid"] for o in res1.objects] == ["u1", "u2", "u3", "u4"]
    assert calls == [0]

    # 2. Stop on page 2 when page contains u6
    calls.clear()
    res2 = await paginate_objects(
        "show-sessions",
        multi_page_caller,
        limit=4,
        stop_when=lambda items: any(x["uid"] == "u6" for x in items),
    )
    assert res2.success is True
    assert res2.total == 10
    assert [o["uid"] for o in res2.objects] == [f"u{i}" for i in range(1, 9)]
    assert calls == [0, 4]

    # 3. Mid-listing `total` discontinuity still triggers restart/failure even with stop_when
    async def drifting_total_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": f"u{i}"} for i in range(1, 5)], "from": 1, "to": 4, "total": 10},
            )
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": f"u{i}"} for i in range(5, 9)], "from": 5, "to": 8, "total": 12},
        )

    res_drift = await paginate_objects(
        "show-sessions",
        drifting_total_caller,
        limit=4,
        stop_when=lambda items: any(x["uid"] == "u6" for x in items),
    )
    assert res_drift.success is False
    assert res_drift.code == "paging_inconsistent"


@pytest.mark.spec("SCN-TRANS-015-2")
@pytest.mark.asyncio
async def test_show_tasks_skips_task_unpacking_and_positive_short_timeout_polls_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-015-2 (DA-018, DA-020): show-tasks bypasses unpacking/polling; TaskWaiter polls once for timeout > 0."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.adapters.checkpoint.pager import paginate_objects
    from arodonata.adapters.checkpoint.task_waiter import TaskTimeoutError, TaskWaiter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.common import ApiCallResult

    # 1. paginate_objects("show-tasks") returns top-level tasks without unpacking task-details
    tasks_page = {
        "tasks": [
            {"task-id": "t-1", "task-name": "Install Policy", "status": "succeeded"},
            {"task-id": "t-2", "task-name": "Publish", "status": "succeeded"},
        ],
        "from": 1,
        "to": 2,
        "total": 2,
    }

    async def _page_caller(payload: dict[str, Any]) -> ApiCallResult:
        _ = payload
        return ApiCallResult(success=True, data=tasks_page)

    paged = await paginate_objects("show-tasks", _page_caller)
    assert paged.success is True
    assert [t["task-id"] for t in paged.objects] == ["t-1", "t-2"]

    # 2. AMgmtClient._poll_task_if_needed skips show-tasks even when wait_for_task=True
    monkeypatch.setenv("ARODONATA_LAB", "1")
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="127.0.0.1",
        api_key="k",
        tls_trust="lab-memory",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'show_tasks.db'}",
    )
    client = AMgmtClient(settings=settings)
    try:
        from arodonata.adapters.checkpoint.client import _ResolvedCallSession

        dummy_ctx = _ResolvedCallSession(
            active_sid="sid-1",
            target_ip="127.0.0.1",
            mds_ip="127.0.0.1",
            port=443,
            raw_target_ip="127.0.0.1",
            tls_identity_host=None,
            using_cached_sid=True,
            active_auth_identity="k",
            active_ws=None,
            session_scope=None,
        )
        raw_res = ApiCallResult(success=True, data=tasks_page)
        out = await client._poll_task_if_needed(raw_res, "show-tasks", True, 5.0, dummy_ctx)
        assert out is raw_res
    finally:
        await client.close(logout=False)

    # 3. Positive short task_timeout <= initial_delay still executes at least one poll before timing out
    now_t = [0.0]
    polls = 0

    async def _advance_sleep(sec: float) -> None:
        now_t[0] += sec

    async def _poll_pending(_p: dict[str, Any]) -> ApiCallResult:
        nonlocal polls
        polls += 1
        return ApiCallResult(success=True, data={"tasks": [{"task-id": "t-short", "status": "in progress"}]})

    waiter = TaskWaiter(
        task_timeout=0.5,
        initial_delay=2.0,
        monotonic_fn=lambda: now_t[0],
        sleep_fn=_advance_sleep,
    )
    with pytest.raises(TaskTimeoutError):
        await waiter.wait_for_tasks("t-short", _poll_pending)
    assert polls >= 1


def _task_page(items: list[dict[str, Any]], *, offset: int, limit: int, total: int) -> ApiCallResult:
    """Wrap listing items into the `tasks[].task-details[]` shape task-query commands replay."""
    to = min(offset + len(items), total)
    return ApiCallResult(
        success=True,
        data={
            "tasks": [
                {
                    "task-id": f"task-{offset}",
                    "status": "succeeded",
                    "task-details": [
                        {"objects": items, "from": offset + 1, "to": to, "total": total},
                    ],
                }
            ]
        },
    )


@pytest.mark.spec("SCN-TRANS-006-5")
def test_get_item_identity_task_query_positional_vs_object_name_based() -> None:
    """SCN-TRANS-006-5: task-query items lacking uid/id keep positional identity; object listings keep name-based identity."""
    from arodonata.adapters.checkpoint.pager import _get_item_identity

    row = {"type": "change", "name": "dup-op"}
    assert _get_item_identity(row, 12, is_task_query=True) == "__idx_12"
    assert _get_item_identity(row, 12) == "change:dup-op"  # object listings unchanged
    assert _get_item_identity({"uid": "u-1"}, 12, is_task_query=True) == "u-1"
    assert _get_item_identity({"id": "id-1"}, 12, is_task_query=True) == "id-1"
    assert _get_item_identity({}, 7, is_task_query=True) == "__idx_7"


@pytest.mark.spec("SCN-TRANS-006-5")
async def test_task_query_duplicate_type_name_rows_without_uid_complete_without_inconsistency() -> None:
    """SCN-TRANS-006-5: distinct task-query entries sharing (type, name) and lacking uid collect under distinct positional identities; the final count matches total (no paging_inconsistent)."""
    dup_row = {"type": "change", "name": "dup-op"}
    calls: list[tuple[int, int]] = []

    async def page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        calls.append((offset, limit))
        if offset == 0:
            return _task_page([dict(dup_row), dict(dup_row)], offset=0, limit=limit, total=3)
        return _task_page([dict(dup_row)], offset=offset, limit=limit, total=3)

    res = await paginate_objects("show-changes", page_caller, limit=2)
    assert res.success is True  # old name-collapse dedup raised paging_inconsistent here
    assert res.total == 3
    assert len(res.objects) == 3
    assert calls == [(0, 2), (2, 2)]


@pytest.mark.spec("SCN-TRANS-006-5")
async def test_task_query_boundary_window_overlap_never_double_counts() -> None:
    """SCN-TRANS-006-5: an overlapping boundary-window re-read reproduces the same positional identity for uid-less rows already collected (no double-count), while uid rows keep UID-based dedup."""
    t1 = {"uid": "task-1"}
    t2 = {"uid": "task-2"}
    dup_a = {"type": "change", "name": "dupA"}
    t4 = {"uid": "task-4"}
    t5 = {"uid": "task-5"}
    t6 = {"uid": "task-6"}
    all_rows = [t1, t2, dup_a, t4, t5, t6]
    calls: list[tuple[int, int]] = []

    async def page_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        calls.append((offset, limit))
        if len(calls) == 3:
            # Window re-read at the absolute win_offset=0 (overlaps already-collected rows)
            return _task_page(all_rows, offset=0, limit=limit, total=6)
        if offset == 0:
            return _task_page(all_rows[0:3], offset=0, limit=limit, total=6)
        # Server re-sends task-2 across the boundary -> UID collision triggers the window re-read
        return _task_page([t2, t4, t5], offset=3, limit=limit, total=6)

    res = await paginate_objects("show-changes", page_caller, limit=3)
    assert res.success is True
    assert res.total == 6
    assert len(res.objects) == 6  # dupA collected exactly once despite the overlapping window
    assert sum(1 for o in res.objects if o.get("name") == "dupA") == 1
    assert calls == [(0, 3), (3, 3), (0, 20)]  # window recovery, no full restart


@pytest.mark.spec("SCN-TRANS-006-5")
async def test_task_query_total_change_mid_listing_fails_closed() -> None:
    """SCN-TRANS-006-5: uid-less task rows use positional identity, so the total/continuity check is the only drift guard – a mid-listing total change restarts once, then fails closed."""
    calls: list[int] = []

    async def task_caller(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        calls.append(offset)
        if offset == 0:
            return _task_page(
                [{"name": "row-1", "type": "host"}, {"name": "row-2", "type": "host"}],
                offset=0,
                limit=limit,
                total=4,
            )
        # Total changed mid-listing from 4 to 5 on both passes: positional identity cannot
        # detect the drift via boundary dedup, so the total check must fail closed.
        return _task_page([{"name": "row-3", "type": "host"}], offset=2, limit=limit, total=5)

    res = await paginate_objects("show-unused-objects", task_caller, limit=2)
    assert res.success is False
    assert res.code == "paging_inconsistent"
    assert calls == [0, 2, 0, 2]


@pytest.mark.spec("SCN-TRANS-006-6")
async def test_malformed_contradictory_or_suspect_missing_total_fails_closed() -> None:
    """SCN-TRANS-006-6 (DA-004): malformed/contradictory/suspect-missing totals yield paging_inconsistent."""

    async def _run(page_fn: Any, limit: int = 15) -> None:
        res = await paginate_objects("show-hosts", page_fn, limit=limit)
        assert res.success is False
        assert res.code == "paging_inconsistent"

    for bad_total in ("abc", True, -4, 5.5, "12.5"):

        async def malformed(_payload: dict[str, Any], _bad: Any = bad_total) -> ApiCallResult:
            return ApiCallResult(success=True, data={"objects": [{"uid": "u1"}], "total": _bad})

        await _run(malformed)

    async def contradictory(_payload: dict[str, Any]) -> ApiCallResult:
        # `total == 0` alongside non-empty items must not collapse to a successful empty listing.
        return ApiCallResult(success=True, data={"objects": [{"uid": "u1"}], "total": 0})

    await _run(contradictory)

    async def markers_without_total(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"objects": [{"uid": "u1"}], "from": 1, "to": 1})

    await _run(markers_without_total)

    async def full_page_without_total(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"objects": [{"uid": f"u{i}"} for i in range(3)]})

    await _run(full_page_without_total, limit=3)

    async def missing_mid_listing(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "u1"}, {"uid": "u2"}], "from": 1, "to": 2, "total": 4},
            )
        return ApiCallResult(success=True, data={"objects": [{"uid": "u3"}, {"uid": "u4"}]})

    await _run(missing_mid_listing, limit=2)


@pytest.mark.spec("SCN-TRANS-006-6")
async def test_integer_valued_floats_numeric_strings_and_nonpaginated_fast_path_stay_accepted() -> None:
    """SCN-TRANS-006-6 (DA-004): exact-integer totals (float/numeric-string) and a non-full unmarked page stay trusted."""
    for total_value in (3.0, "3"):

        async def caller(payload: dict[str, Any], _t: Any = total_value) -> ApiCallResult:
            offset = int(payload["offset"])
            items = [{"uid": f"u{i}", "name": f"o{i}"} for i in range(offset, min(offset + 5, 3))]
            return ApiCallResult(
                success=True,
                data={"objects": items, "from": offset + 1, "to": offset + len(items), "total": _t},
            )

        res = await paginate_objects("show-hosts", caller, limit=5)
        assert res.success is True
        assert len(res.objects) == 3
        assert res.total == 3

    async def nonpaginated(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"objects": [{"uid": "one"}, {"uid": "two"}]})

    res = await paginate_objects("show-object-by-name", nonpaginated, limit=15)
    assert res.success is True
    assert len(res.objects) == 2


@pytest.mark.spec("SCN-TRANS-006-6")
@pytest.mark.parametrize("bad_val", ["bad", {}, [], True, False, -1, 1.9])
async def test_malformed_from_to_and_boundary_recovery_total_fail_closed(bad_val: Any) -> None:
    """SCN-TRANS-006-6 (DA-011): Malformed from, to, and boundary-recovery total fail closed as paging_inconsistent."""

    # 1. Malformed `from`
    async def bad_from(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": "u1"}], "from": bad_val, "to": 1, "total": 1},
        )

    res_from = await paginate_objects("show-hosts", bad_from, limit=10)
    assert res_from.success is False
    assert res_from.code == "paging_inconsistent"

    # 2. Malformed `to`
    async def bad_to(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": "u1"}], "from": 1, "to": bad_val, "total": 1},
        )

    res_to = await paginate_objects("show-hosts", bad_to, limit=10)
    assert res_to.success is False
    assert res_to.code == "paging_inconsistent"

    # 3. Malformed `total` during boundary recovery (triggered by duplicate UID on page 2)
    async def bad_boundary_total(payload: dict[str, Any]) -> ApiCallResult:
        offset = int(payload["offset"])
        limit = int(payload["limit"])
        if limit == 20:  # BOUNDARY_WINDOW_RADIUS * 2
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "u1"}, {"uid": "u2"}], "total": bad_val},
            )
        if offset == 0:
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "u1"}], "from": 1, "to": 1, "total": 2},
            )
        # Duplicate u1 on page 2 triggers boundary recovery
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": "u1"}], "from": 2, "to": 2, "total": 2},
        )

    res_win = await paginate_objects("show-hosts", bad_boundary_total, limit=1)
    assert res_win.success is False
    assert res_win.code == "paging_inconsistent"
