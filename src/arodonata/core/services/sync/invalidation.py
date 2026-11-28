"""Per-domain and per-slice monotonic invalidation tracking (`invalidation.py`)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from arodonata.core.models.common import to_naive_utc


class SyncInvalidationMixin:
    """Mixin managing monotonic invalidation watermarks for `DomainSyncCoordinator`."""

    _invalidated_at: dict[tuple[str, str], datetime]
    _invalidated_seq: dict[tuple[str, str], int]
    _invalidation_counter: int
    _slice_synced_seq: dict[tuple[str, str, str, str], int]

    @property
    def invalidated_domains(self) -> set[tuple[str, str]]:
        """Set of `(mgmt_name, domain_name)` pairs invalidated via `invalidate_domain`.

        Entries act as monotonic lifetime watermarks (retained across subsequent syncs and compared
        against per-slice `synced_at` timestamps and `_slice_synced_seq` rather than deleted on sync).
        """
        return set(self._invalidated_at.keys())

    def _effective_invalidation(
        self,
        mgmt_name: str,
        domain_name: str | None = None,
    ) -> tuple[datetime | None, int]:
        """Return `(latest_inv_ts, latest_inv_seq)` matching `(mgmt_name, domain_name)` or wildcard `*`."""
        candidates: list[tuple[datetime, int]] = []
        if domain_name is None or not domain_name.strip():
            for (m, _d), ts in self._invalidated_at.items():
                if m == mgmt_name:
                    candidates.append((ts, self._invalidated_seq.get((m, _d), 0)))
        else:
            clean_dom = domain_name.strip()
            for key in ((mgmt_name, clean_dom), (mgmt_name, "*")):
                ts_entry = self._invalidated_at.get(key)
                if ts_entry is not None:
                    candidates.append((ts_entry, self._invalidated_seq.get(key, 0)))
        if not candidates:
            return None, 0
        return max(candidates, key=lambda pair: (pair[0], pair[1]))

    def invalidation_timestamp(self, mgmt_name: str, domain_name: str | None = None) -> datetime | None:
        """Return the latest invalidation UTC timestamp for `(mgmt_name, domain_name)` (including `*` wildcard)."""
        ts, _ = self._effective_invalidation(mgmt_name, domain_name)
        return ts

    def is_slice_invalidated(
        self,
        mgmt_name: str,
        domain_name: str,
        scope: str,
        item_type: str,
        synced_at: datetime | None,
    ) -> bool:
        """Return `True` when `(mgmt_name, domain_name)` invalidation is newer than `(scope, item_type)` `synced_at`."""
        inv_ts, inv_seq = self._effective_invalidation(mgmt_name, domain_name)
        if inv_ts is None:
            return False
        if synced_at is None:
            return True
        norm_sync = to_naive_utc(synced_at)
        if norm_sync < inv_ts:
            return True
        if norm_sync > inv_ts:
            return False
        return self._slice_synced_seq.get((mgmt_name, domain_name, scope, item_type), 0) < inv_seq

    def is_domain_invalidated(
        self,
        mgmt_name: str,
        domain_name: str | None = None,
        *,
        scope: str | None = None,
        item_type: str | None = None,
        synced_at: datetime | None = None,
    ) -> bool:
        """Return `True` if `(mgmt_name, domain_name)` has an active invalidation (optionally compared against `synced_at`)."""
        inv_ts, inv_seq = self._effective_invalidation(mgmt_name, domain_name)
        if inv_ts is None:
            return False
        if synced_at is not None:
            norm_sync = to_naive_utc(synced_at)
            if norm_sync < inv_ts:
                return True
            if norm_sync > inv_ts:
                return False
            if domain_name and scope is not None and item_type is not None:
                return self._slice_synced_seq.get((mgmt_name, domain_name.strip(), scope, item_type), 0) < inv_seq
            return True
        if domain_name and scope is not None and item_type is not None:
            return self._slice_synced_seq.get((mgmt_name, domain_name.strip(), scope, item_type), 0) < inv_seq
        return True

    def _is_domain_invalidated(self, mgmt_name: str, domain_name: str) -> bool:
        return self.is_domain_invalidated(mgmt_name, domain_name)

    def _record_slice_synced(
        self,
        mgmt_name: str,
        domain_name: str,
        scope: str,
        item_types: Sequence[str],
        *,
        target_seq: int | None = None,
    ) -> None:
        """Record that `(scope, item_type)` slices refreshed after invalidation sequence `target_seq`.

        `target_seq` is the sequence observed *before* the probe/sync began (never the post-sync counter), so
        invalidations that arrive mid-flight still win in `is_slice_invalidated`.
        """
        seq = self._invalidation_counter if target_seq is None else target_seq
        if not seq:
            return
        for item_type in item_types:
            self._slice_synced_seq[(mgmt_name, domain_name, scope, item_type)] = seq


__all__ = ["SyncInvalidationMixin"]
