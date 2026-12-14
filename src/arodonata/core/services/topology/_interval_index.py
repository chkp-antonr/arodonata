"""Dual-stack interval indexes (`MergedIntervalIndex` and `ContainingIntervalIndex`) for O((S + R) log(S + R)) topology reconciliation."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from arodonata.core.models.topology import GatewayTopologyEntry


def _validate_bounds(lo: int | None, hi: int | None) -> tuple[int, int]:
    """Validate that an interval has non-None integer bounds with `lo <= hi`."""
    if lo is None or hi is None:
        raise ValueError(f"Interval bounds must be integers, got ({lo!r}, {hi!r}).")
    if lo > hi:
        raise ValueError(f"Interval requires lo <= hi, got ({lo}, {hi}).")
    return lo, hi


def _merge_sorted_intervals(raw: list[tuple[int, int]]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Sort and merge overlapping or adjacent (`hi + 1 >= next_lo`) intervals."""
    if not raw:
        return (), ()
    raw.sort()
    starts: list[int] = []
    ends: list[int] = []
    cur_lo, cur_hi = raw[0]
    for nxt_lo, nxt_hi in raw[1:]:
        if nxt_lo <= cur_hi + 1:
            if nxt_hi > cur_hi:
                cur_hi = nxt_hi
        else:
            starts.append(cur_lo)
            ends.append(cur_hi)
            cur_lo, cur_hi = nxt_lo, nxt_hi
    starts.append(cur_lo)
    ends.append(cur_hi)
    return tuple(starts), tuple(ends)


class MergedIntervalIndex:
    """Dual-stack sorted merged-interval index with O(log N) `covers` and `overlaps` queries."""

    __slots__ = ("_v4", "_v6")

    def __init__(
        self,
        v4: tuple[tuple[int, ...], tuple[int, ...]],
        v6: tuple[tuple[int, ...], tuple[int, ...]],
    ) -> None:
        self._v4 = v4
        self._v6 = v6

    @classmethod
    def from_intervals(
        cls,
        intervals_v4: Sequence[tuple[int | None, int | None]],
        intervals_v6: Sequence[tuple[int | None, int | None]],
    ) -> MergedIntervalIndex:
        """Build a `MergedIntervalIndex` from validated IPv4 and IPv6 `(lo, hi)` sequences."""
        v4_clean = [_validate_bounds(lo, hi) for lo, hi in intervals_v4]
        v6_clean = [_validate_bounds(lo, hi) for lo, hi in intervals_v6]
        return cls(_merge_sorted_intervals(v4_clean), _merge_sorted_intervals(v6_clean))

    @classmethod
    def from_entries(cls, entries: Sequence[GatewayTopologyEntry]) -> MergedIntervalIndex:
        """Build a `MergedIntervalIndex` from `GatewayTopologyEntry` records isolated by `ip_version`."""
        v4_raw: list[tuple[int, int]] = []
        v6_raw: list[tuple[int, int]] = []
        for entry in entries:
            if entry.ip_version == 4:
                v4_raw.append(_validate_bounds(entry.ip_first_int, entry.ip_last_int))
            elif entry.ip_version == 6:
                v6_raw.append(_validate_bounds(entry.ip_first_int, entry.ip_last_int))
        return cls(_merge_sorted_intervals(v4_raw), _merge_sorted_intervals(v6_raw))

    def _bucket(self, ip_version: int) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
        if ip_version == 4:
            return self._v4
        if ip_version == 6:
            return self._v6
        return None

    def covers(self, ip_version: int, q_lo: int, q_hi: int) -> bool:
        """Return `True` iff `[q_lo, q_hi]` is completely covered by the merged union for `ip_version`."""
        if q_lo > q_hi:
            return False
        bucket = self._bucket(ip_version)
        if bucket is None:
            return False
        starts, ends = bucket
        if not starts:
            return False
        idx = bisect_right(starts, q_lo) - 1
        return idx >= 0 and ends[idx] >= q_hi

    def overlaps(self, ip_version: int, q_lo: int, q_hi: int) -> bool:
        """Return `True` iff `[q_lo, q_hi]` overlaps any merged interval for `ip_version`."""
        if q_lo > q_hi:
            return False
        bucket = self._bucket(ip_version)
        if bucket is None:
            return False
        starts, ends = bucket
        if not starts:
            return False
        idx = bisect_right(starts, q_hi) - 1
        return idx >= 0 and ends[idx] >= q_lo


@dataclass(frozen=True, slots=True)
class _TreeNode:
    """Static balanced binary interval tree node storing subtree `max_hi` for O((k + 1) log R) containment."""

    lo: int
    hi: int
    rank: int
    entry: GatewayTopologyEntry
    max_hi: int
    left: _TreeNode | None
    right: _TreeNode | None


def _build_interval_tree(
    items: list[tuple[int, int, int, GatewayTopologyEntry]], lo_idx: int, hi_idx: int
) -> _TreeNode | None:
    if lo_idx >= hi_idx:
        return None
    mid = (lo_idx + hi_idx) // 2
    lo, hi, rank, entry = items[mid]
    left = _build_interval_tree(items, lo_idx, mid)
    right = _build_interval_tree(items, mid + 1, hi_idx)
    max_hi = hi
    if left is not None and left.max_hi > max_hi:
        max_hi = left.max_hi
    if right is not None and right.max_hi > max_hi:
        max_hi = right.max_hi
    return _TreeNode(lo=lo, hi=hi, rank=rank, entry=entry, max_hi=max_hi, left=left, right=right)


class ContainingIntervalIndex:
    """Dual-stack static balanced binary interval tree preserving `route_by_if` traversal order."""

    __slots__ = ("_v4_root", "_v6_root", "last_query_visits", "total_visits")

    def __init__(self, v4_root: _TreeNode | None, v6_root: _TreeNode | None) -> None:
        self._v4_root = v4_root
        self._v6_root = v6_root
        self.last_query_visits = 0
        self.total_visits = 0

    @classmethod
    def from_grouped_entries(
        cls,
        route_by_if: Mapping[str, Sequence[GatewayTopologyEntry]],
    ) -> ContainingIntervalIndex:
        """Build per-AF static interval trees assigning monotonic `rank` in `route_by_if.items()` order."""
        v4_items: list[tuple[int, int, int, GatewayTopologyEntry]] = []
        v6_items: list[tuple[int, int, int, GatewayTopologyEntry]] = []
        rank = 0
        for r_list in route_by_if.values():
            for entry in r_list:
                if entry.ip_version == 4:
                    lo, hi = _validate_bounds(entry.ip_first_int, entry.ip_last_int)
                    v4_items.append((lo, hi, rank, entry))
                    rank += 1
                elif entry.ip_version == 6:
                    lo, hi = _validate_bounds(entry.ip_first_int, entry.ip_last_int)
                    v6_items.append((lo, hi, rank, entry))
                    rank += 1
        v4_items.sort(key=lambda item: (item[0], item[2]))
        v6_items.sort(key=lambda item: (item[0], item[2]))
        return cls(
            _build_interval_tree(v4_items, 0, len(v4_items)),
            _build_interval_tree(v6_items, 0, len(v6_items)),
        )

    def query_containing(
        self,
        ip_version: int,
        q_lo: int,
        q_hi: int,
        *,
        exclude_interface: str | None = None,
    ) -> list[GatewayTopologyEntry]:
        """Return all entries with `lo <= q_lo <= q_hi <= hi` in deterministic `route_by_if` rank order."""
        self.last_query_visits = 0
        if q_lo > q_hi:
            return []
        root = self._v4_root if ip_version == 4 else (self._v6_root if ip_version == 6 else None)
        if root is None:
            return []

        matches: list[tuple[int, GatewayTopologyEntry]] = []
        stack: list[_TreeNode] = [root]
        visits = 0
        while stack:
            node = stack.pop()
            visits += 1
            if node.max_hi < q_hi:
                continue
            if node.lo <= q_lo:
                if q_hi <= node.hi and (exclude_interface is None or node.entry.interface_name != exclude_interface):
                    matches.append((node.rank, node.entry))
                if node.right is not None and node.right.max_hi >= q_hi:
                    stack.append(node.right)
            if node.left is not None and node.left.max_hi >= q_hi:
                stack.append(node.left)

        self.last_query_visits = visits
        self.total_visits += visits
        matches.sort(key=lambda item: item[0])
        return [entry for _, entry in matches]
