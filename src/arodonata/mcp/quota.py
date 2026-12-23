"""Per-client sliding-window tool quota management for the Arodonata MCP server (`arodonata.mcp.quota`)."""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from arodonata.mcp.config import ArodonataMCPSettings

QuotaBucket = Literal["general", "live"]


@dataclass(frozen=True, slots=True)
class QuotaDecision:
    """Outcome of evaluating a single MCP tool invocation against a client's sliding-window quota."""

    allowed: bool
    client_id: str
    bucket: QuotaBucket
    limit: int
    remaining: int
    retry_after_seconds: float


class MCPToolQuotaManager:
    """Asyncio-safe per-client sliding-window rate limiter for MCP tool calls.

    Tracks general tool invocations and stricter live/mutating tool invocations separately
    per `client_id` (defaulting to `"anonymous"` when unauthenticated). All state updates
    occur synchronously without yielding across `await` boundaries, ensuring atomic window
    accounting in single-threaded asyncio event loops. Setting a limit to `0` disables
    enforcement for that bucket.
    """

    def __init__(
        self,
        *,
        rate_limit_per_minute: int = 120,
        live_rate_limit_per_minute: int = 30,
        window_seconds: float = 60.0,
        monotonic_fn: Callable[[], float] = time.monotonic,
        max_tracked_clients: int = 4096,
    ) -> None:
        if rate_limit_per_minute < 0:
            raise ValueError("rate_limit_per_minute must be >= 0.")
        if live_rate_limit_per_minute < 0:
            raise ValueError("live_rate_limit_per_minute must be >= 0.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0.")
        if max_tracked_clients < 1:
            raise ValueError("max_tracked_clients must be >= 1.")

        self._general_limit = int(rate_limit_per_minute)
        self._live_limit = int(live_rate_limit_per_minute)
        self._window_seconds = float(window_seconds)
        self._monotonic = monotonic_fn
        self._max_tracked_clients = int(max_tracked_clients)
        # Each slot records `(consumed_at, owner_token)`: the per-invocation token lets rollback remove only
        # the rolling-back invocation's own slots when concurrent invocations share one `client_id` (DA-015).
        self._clients: OrderedDict[str, tuple[deque[tuple[float, str | None]], deque[tuple[float, str | None]]]] = (
            OrderedDict()
        )

    @classmethod
    def from_settings(
        cls,
        mcp_settings: ArodonataMCPSettings,
        *,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> MCPToolQuotaManager:
        """Construct an `MCPToolQuotaManager` configured from `ArodonataMCPSettings`."""
        return cls(
            rate_limit_per_minute=mcp_settings.tool_rate_limit_per_minute,
            live_rate_limit_per_minute=mcp_settings.live_tool_rate_limit_per_minute,
            monotonic_fn=monotonic_fn,
        )

    @property
    def rate_limit_per_minute(self) -> int:
        """Configured per-client general tool calls allowed per window (`0` = unlimited)."""
        return self._general_limit

    @property
    def live_rate_limit_per_minute(self) -> int:
        """Configured per-client live/mutating tool calls allowed per window (`0` = unlimited)."""
        return self._live_limit

    @property
    def window_seconds(self) -> float:
        """Sliding window length in seconds."""
        return self._window_seconds

    def _get_buckets_if_capacity_allows(
        self,
        client_id: str,
        *,
        cutoff: float,
    ) -> tuple[deque[tuple[float, str | None]], deque[tuple[float, str | None]]] | None:
        """Return `(general_dq, live_dq)` for `client_id`, evicting only idle/expired entries at capacity."""
        buckets = self._clients.get(client_id)
        if buckets is not None:
            self._clients.move_to_end(client_id)
            return buckets

        if len(self._clients) >= self._max_tracked_clients:
            expired_cids: list[str] = []
            for cid, (gen_dq, liv_dq) in self._clients.items():
                while gen_dq and gen_dq[0][0] <= cutoff:
                    gen_dq.popleft()
                while liv_dq and liv_dq[0][0] <= cutoff:
                    liv_dq.popleft()
                if not gen_dq and not liv_dq:
                    expired_cids.append(cid)
            for cid in expired_cids:
                del self._clients[cid]

        if len(self._clients) >= self._max_tracked_clients:
            return None

        buckets = (deque(), deque())
        self._clients[client_id] = buckets
        return buckets

    def _get_buckets(self, client_id: str) -> tuple[deque[tuple[float, str | None]], deque[tuple[float, str | None]]]:
        """Return `(general_dq, live_dq)` for `client_id` within capacity (empty fallback if saturated)."""
        cutoff = float(self._monotonic()) - self._window_seconds
        buckets = self._get_buckets_if_capacity_allows(client_id, cutoff=cutoff)
        if buckets is not None:
            return buckets
        return (deque(), deque())

    def _capacity_retry_after(self, *, now: float) -> float:
        oldest_ts: float | None = None
        for gen_dq, liv_dq in self._clients.values():
            for dq in (gen_dq, liv_dq):
                if dq and (oldest_ts is None or dq[0][0] < oldest_ts):
                    oldest_ts = dq[0][0]
        if oldest_ts is None:
            return 0.001
        return max(0.001, round((oldest_ts + self._window_seconds) - now, 3))

    def check_and_consume(
        self,
        client_id: str | None,
        *,
        is_live: bool = False,
        owner_token: str | None = None,
    ) -> QuotaDecision:
        """Check per-client quotas and consume a slot if permitted."""
        clean_cid = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "anonymous"
        if self._general_limit == 0 and (not is_live or self._live_limit == 0):
            return QuotaDecision(
                allowed=True,
                client_id=clean_cid,
                bucket="live" if is_live else "general",
                limit=0,
                remaining=-1,
                retry_after_seconds=0.0,
            )

        now = float(self._monotonic())
        cutoff = now - self._window_seconds
        buckets = self._get_buckets_if_capacity_allows(clean_cid, cutoff=cutoff)
        if buckets is None:
            bucket: QuotaBucket = "live" if is_live else "general"
            limit = self._live_limit if (is_live and self._live_limit > 0) else self._general_limit
            return QuotaDecision(
                allowed=False,
                client_id=clean_cid,
                bucket=bucket,
                limit=limit,
                remaining=0,
                retry_after_seconds=self._capacity_retry_after(now=now),
            )
        general_dq, live_dq = buckets

        while general_dq and general_dq[0][0] <= cutoff:
            general_dq.popleft()
        while live_dq and live_dq[0][0] <= cutoff:
            live_dq.popleft()

        # Validate both buckets before mutating either so a live rejection never consumes general quota.
        if is_live and self._live_limit > 0 and len(live_dq) >= self._live_limit:
            retry_after = max(0.001, round((live_dq[0][0] + self._window_seconds) - now, 3))
            return QuotaDecision(
                allowed=False,
                client_id=clean_cid,
                bucket="live",
                limit=self._live_limit,
                remaining=0,
                retry_after_seconds=retry_after,
            )

        if self._general_limit > 0 and len(general_dq) >= self._general_limit:
            retry_after = max(0.001, round((general_dq[0][0] + self._window_seconds) - now, 3))
            return QuotaDecision(
                allowed=False,
                client_id=clean_cid,
                bucket="general",
                limit=self._general_limit,
                remaining=0,
                retry_after_seconds=retry_after,
            )

        if self._general_limit > 0:
            general_dq.append((now, owner_token))
        if is_live and self._live_limit > 0:
            live_dq.append((now, owner_token))

        if is_live and self._live_limit > 0:
            live_rem = max(0, self._live_limit - len(live_dq))
            if self._general_limit > 0:
                gen_rem = max(0, self._general_limit - len(general_dq))
                remaining = min(live_rem, gen_rem)
            else:
                remaining = live_rem
            return QuotaDecision(
                allowed=True,
                client_id=clean_cid,
                bucket="live",
                limit=self._live_limit,
                remaining=remaining,
                retry_after_seconds=0.0,
            )

        remaining = max(0, self._general_limit - len(general_dq)) if self._general_limit > 0 else -1
        return QuotaDecision(
            allowed=True,
            client_id=clean_cid,
            bucket="general",
            limit=self._general_limit,
            remaining=remaining,
            retry_after_seconds=0.0,
        )

    def check_and_consume_live_only(
        self,
        client_id: str | None,
        *,
        cost: int = 1,
        owner_token: str | None = None,
    ) -> QuotaDecision:
        """Check and consume `cost` slots from the `live` quota bucket after `general` was already charged."""
        # DA-015: stamp slots with the invoking call's `owner_token` when provided so rollback can never
        # evict a concurrent same-client invocation's newer slots; `None` keeps legacy unowned behavior.
        return self._consume_live_slots(client_id, cost=cost, owner_token=owner_token)

    def _consume_live_slots(
        self,
        client_id: str | None,
        *,
        cost: int = 1,
        owner_token: str | None = None,
    ) -> QuotaDecision:
        """Consume `cost` live slots, stamping each with `owner_token` when provided."""
        eff_cost = max(1, int(cost))
        clean_cid = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "anonymous"
        if self._live_limit == 0:
            return QuotaDecision(
                allowed=True,
                client_id=clean_cid,
                bucket="live",
                limit=0,
                remaining=-1,
                retry_after_seconds=0.0,
            )

        now = float(self._monotonic())
        cutoff = now - self._window_seconds
        buckets = self._get_buckets_if_capacity_allows(clean_cid, cutoff=cutoff)
        if buckets is None:
            return QuotaDecision(
                allowed=False,
                client_id=clean_cid,
                bucket="live",
                limit=self._live_limit,
                remaining=0,
                retry_after_seconds=self._capacity_retry_after(now=now),
            )
        _general_dq, live_dq = buckets
        while live_dq and live_dq[0][0] <= cutoff:
            live_dq.popleft()

        if len(live_dq) + eff_cost > self._live_limit:
            oldest = live_dq[0][0] if live_dq else now
            retry_after = max(0.001, round((oldest + self._window_seconds) - now, 3))
            return QuotaDecision(
                allowed=False,
                client_id=clean_cid,
                bucket="live",
                limit=self._live_limit,
                remaining=max(0, self._live_limit - len(live_dq)),
                retry_after_seconds=retry_after,
            )

        for _ in range(eff_cost):
            live_dq.append((now, owner_token))
        return QuotaDecision(
            allowed=True,
            client_id=clean_cid,
            bucket="live",
            limit=self._live_limit,
            remaining=max(0, self._live_limit - len(live_dq)),
            retry_after_seconds=0.0,
        )

    def live_bucket_count(self, client_id: str | None) -> int:
        """Return the number of active (non-expired) slots in `client_id`'s `live` quota bucket."""
        clean_cid = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "anonymous"
        buckets = self._clients.get(clean_cid)
        if buckets is None:
            return 0
        _general_dq, live_dq = buckets
        cutoff = float(self._monotonic()) - self._window_seconds
        while live_dq and live_dq[0][0] <= cutoff:
            live_dq.popleft()
        return len(live_dq)

    @staticmethod
    def _remove_owned_slots(dq: deque[tuple[float, str | None]], count: int, owner_token: str) -> None:
        """Remove up to `count` newest slots whose owner token matches (newest-first within the owner)."""
        removed = 0
        idx = len(dq) - 1
        while idx >= 0 and removed < count:
            if dq[idx][1] == owner_token:
                del dq[idx]
                removed += 1
            idx -= 1

    def rollback_consumed(
        self,
        client_id: str | None,
        *,
        general: int = 0,
        live: int = 0,
        owner_token: str | None = None,
    ) -> None:
        """Roll back consumed slots for `client_id`.

        With `owner_token`, removes up to `general`/`live` slots owned by that invocation only (never slots of a
        concurrent same-client invocation). Without it, keeps the legacy newest-first-by-count behavior.
        """
        clean_cid = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "anonymous"
        buckets = self._clients.get(clean_cid)
        if buckets is None:
            return
        general_dq, live_dq = buckets
        if owner_token is None:
            for _ in range(max(0, int(general))):
                if general_dq:
                    general_dq.pop()
            for _ in range(max(0, int(live))):
                if live_dq:
                    live_dq.pop()
            return
        self._remove_owned_slots(general_dq, max(0, int(general)), owner_token)
        self._remove_owned_slots(live_dq, max(0, int(live)), owner_token)


__all__ = [
    "MCPToolQuotaManager",
    "QuotaBucket",
    "QuotaDecision",
]
