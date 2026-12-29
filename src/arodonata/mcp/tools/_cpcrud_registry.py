"""In-memory HMAC-signed CPCRUD plan store and cancellation-safe staged session registry."""

from __future__ import annotations

import asyncio
import hmac
import secrets
import sys
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Hashable, Sequence
from typing import Any

import arlogi

from arodonata.client import ArodonataClient
from arodonata.core.context import normalize_domain_key, shielded_best_effort
from arodonata.core.errors import ServerIdentityError, redact_sid
from arodonata.cpcrud import ApplyReport, Plan, StagedSessionInfo
from arodonata.mcp.errors import ToolFailure, collect_known_sids, register_active_mcp_sid
from arodonata.mcp.tools._common import MAX_STORED_PLANS, _sign_plan

logger = arlogi.get_logger(__name__)


def _resolve_logger() -> Any:
    """Resolve `cpcrud.logger` dynamically so logger monkeypatches in `cpcrud` observe registry warnings."""
    cpcrud_mod = sys.modules.get("arodonata.mcp.tools.cpcrud")
    if cpcrud_mod is not None:
        cpcrud_logger = getattr(cpcrud_mod, "logger", None)
        if cpcrud_logger is not None:
            return cpcrud_logger
    return logger


def _resolve_default_max_entries() -> int:
    """Resolve `MAX_STORED_PLANS` dynamically so test monkeypatches on `cpcrud.MAX_STORED_PLANS` take effect."""
    cpcrud_mod = sys.modules.get("arodonata.mcp.tools.cpcrud")
    if cpcrud_mod is not None:
        patched = getattr(cpcrud_mod, "MAX_STORED_PLANS", None)
        if isinstance(patched, int) and not isinstance(patched, bool):
            return patched
    return MAX_STORED_PLANS


def _select_store_eviction_key[KeyT: Hashable](
    store: OrderedDict[KeyT, Any],
    owner_id: str,
    owner_of: Callable[[KeyT], str],
    *,
    exclude_key: KeyT | None = None,
    exclude_keys: Sequence[KeyT] | set[KeyT] | frozenset[KeyT] = (),
    allow_single_peer_fallback: bool = True,
) -> KeyT | None:
    """Pick the oldest entry to evict while protecting single-session peer callers (`DA-032`)."""
    excluded = set(exclude_keys)
    if exclude_key is not None:
        excluded.add(exclude_key)
    same_owner_key = next((k for k in store if owner_of(k) == owner_id and k not in excluded), None)
    if same_owner_key is not None:
        return same_owner_key
    owner_counts: dict[str, int] = defaultdict(int)
    for k in store:
        if k not in excluded:
            owner_counts[owner_of(k)] += 1
    greedy_peer_key = next(
        (k for k in store if k not in excluded and owner_counts.get(owner_of(k), 0) > 1),
        None,
    )
    if greedy_peer_key is not None:
        return greedy_peer_key
    if allow_single_peer_fallback:
        return next((k for k in store if k not in excluded), None)
    return None


class PlanStore:
    """Process-local per-caller HMAC-signed plan and last-report LRU store."""

    def __init__(self, *, max_entries: int | None = None) -> None:
        self._max_entries = max_entries
        self.hmac_key = secrets.token_bytes(32)
        self.plans: OrderedDict[str, tuple[str, Plan, ApplyReport | None]] = OrderedDict()
        self.last_report_by_caller: OrderedDict[str, ApplyReport] = OrderedDict()

    @property
    def _effective_max_entries(self) -> int:
        return self._max_entries if self._max_entries is not None else _resolve_default_max_entries()

    def sign_plan(self, payload: dict[str, Any], *, owner_id: str, plan_id: str) -> str:
        """Compute HMAC-SHA256 plan signature bound to `owner_id` and `plan_id`."""
        return _sign_plan(self.hmac_key, payload, owner_id=owner_id, plan_id=plan_id)

    def record_last_report(self, owner_id: str, report_obj: ApplyReport) -> None:
        """Record the latest `ApplyReport` for `owner_id`."""
        max_entries = self._effective_max_entries
        self.last_report_by_caller[owner_id] = report_obj
        self.last_report_by_caller.move_to_end(owner_id)
        while len(self.last_report_by_caller) > max_entries:
            self.last_report_by_caller.popitem(last=False)

    def store_plan(
        self,
        owner_id: str,
        plan_id: str,
        plan_obj: Plan,
        report_obj: ApplyReport | None = None,
    ) -> None:
        """Store or update a caller-scoped plan entry, enforcing capacity and owner isolation."""
        max_entries = self._effective_max_entries
        existing_entry = self.plans.get(plan_id)
        if existing_entry is not None and existing_entry[0] != owner_id:
            raise ToolFailure(f"CPCRUD plan_id {plan_id!r} belongs to another caller.")
        self.plans[plan_id] = (owner_id, plan_obj, report_obj)
        self.plans.move_to_end(plan_id)
        while len(self.plans) > max_entries:
            evict_key = _select_store_eviction_key(
                self.plans,
                owner_id,
                lambda k: self.plans[k][0],
                exclude_key=plan_id,
                allow_single_peer_fallback=True,
            )
            if evict_key is None:
                break
            self.plans.pop(evict_key, None)
        if report_obj is not None:
            self.record_last_report(owner_id, report_obj)

    def resolve_verified_plan(
        self,
        plan: dict[str, Any] | None,
        plan_id: str | None,
        *,
        caller_id: str,
    ) -> tuple[str | None, Plan, ApplyReport | None]:
        """Resolve and HMAC-verify a stored or caller-supplied CPCRUD plan."""
        if plan_id and plan is None:
            entry = self.plans.get(plan_id)
            if entry is None or entry[0] != caller_id:
                raise ToolFailure(f"Unknown or expired CPCRUD plan_id {plan_id!r}. Run cpcrud_plan first.")
            return plan_id, entry[1], entry[2]

        if not isinstance(plan, dict):
            raise ToolFailure("Provide a signed 'plan' dictionary returned by cpcrud_plan or a 'plan_id'.")

        sig = plan.get("plan_signature")
        raw_embedded = plan.get("plan_id") if isinstance(plan.get("plan_id"), str) else None
        if plan_id and raw_embedded and plan_id != raw_embedded:
            raise ToolFailure("Conflicting 'plan_id' values between parameter and plan payload.")
        embedded_id = raw_embedded or plan_id
        if not embedded_id:
            raise ToolFailure("Untrusted or tampered CPCRUD plan: missing 'plan_id'.")

        try:
            expected_sig = _sign_plan(self.hmac_key, plan, owner_id=caller_id, plan_id=embedded_id)
            parsed_plan = Plan.model_validate({k: v for k, v in plan.items() if k not in ("plan_id", "plan_signature")})
        except Exception as exc:
            raise ToolFailure(f"Invalid or tampered CPCRUD plan payload: {exc}") from exc

        if not isinstance(sig, str) or not hmac.compare_digest(sig, expected_sig):
            raise ToolFailure(
                "Untrusted or tampered CPCRUD plan (or cross-worker/post-restart plan; plan HMAC keys are process-local): "
                "plans passed to cpcrud_apply/cpcrud_inverse must be created and signed by cpcrud_plan in the same "
                "server process for the active caller."
            )

        stored_report: ApplyReport | None = None
        if embedded_id and embedded_id in self.plans and self.plans[embedded_id][0] == caller_id:
            stored_report = self.plans[embedded_id][2]
        return embedded_id, parsed_plan, stored_report


class StagedSessionRegistry:
    """Thread-safe, cancellation-safe per-caller staged session registry."""

    def __init__(self, *, max_entries: int | None = None) -> None:
        self._max_entries = max_entries
        self.sessions: OrderedDict[tuple[str, str, str, str], StagedSessionInfo] = OrderedDict()
        self.lock = asyncio.Lock()
        self.in_flight_keys: set[tuple[str, str, str, str]] = set()

    @property
    def _effective_max_entries(self) -> int:
        return self._max_entries if self._max_entries is not None else _resolve_default_max_entries()

    async def discard_entry(
        self,
        client: ArodonataClient,
        ev_owner: str,
        ev_mgmt: str,
        ev_uid: str,
        ev_info: StagedSessionInfo,
    ) -> None:
        """Discard and log out one staged server session with SID-redacted warning logging."""
        register_active_mcp_sid(ev_info.sid)
        try:
            ev_res = await client.cpcrud.discard_staged_session(
                ev_mgmt,
                ev_info.domain_name,
                session_uid=ev_uid,
                sid=ev_info.sid,
                server_ip=ev_info.server_ip,
                force_disconnect=False,
            )
            known_ev_sids = await collect_known_sids(client, ev_mgmt)
            if ev_info.sid and ev_info.sid not in known_ev_sids:
                known_ev_sids.append(ev_info.sid)
            _resolve_logger().warning(
                "Evicted oldest CPCRUD staged session due to registry capacity",
                owner_id=ev_owner,
                mgmt_name=ev_mgmt,
                domain=ev_info.domain_name,
                session_uid=ev_uid,
                discarded=bool(ev_res.success),
                error=(
                    redact_sid(ev_res.error_message, known_sids=known_ev_sids)
                    if not ev_res.success and ev_res.error_message
                    else None
                ),
            )
        except ServerIdentityError:
            raise
        except Exception as exc:
            known_ev_sids = await collect_known_sids(client, ev_mgmt)
            if ev_info.sid and ev_info.sid not in known_ev_sids:
                known_ev_sids.append(ev_info.sid)
            _resolve_logger().warning(
                "Evicted oldest CPCRUD staged session discard failed",
                owner_id=ev_owner,
                mgmt_name=ev_mgmt,
                domain=ev_info.domain_name,
                session_uid=ev_uid,
                error=redact_sid(str(exc), known_sids=known_ev_sids),
            )

    async def _discard_entries_shielded(
        self,
        client: ArodonataClient,
        entries: Sequence[tuple[str, str, str, StagedSessionInfo]],
    ) -> None:
        """Discard every session in `entries` inside one shielded loop so cancellation cannot drop tail items."""

        async def _run_all() -> None:
            first_identity_err: ServerIdentityError | None = None
            for ev_owner, ev_mgmt, ev_uid, ev_info in entries:
                try:
                    await self.discard_entry(client, ev_owner, ev_mgmt, ev_uid, ev_info)
                except ServerIdentityError as exc:
                    if first_identity_err is None:
                        first_identity_err = exc
                except Exception as exc:
                    _resolve_logger().warning(
                        f"Staged session cleanup error on '{ev_mgmt}:{ev_info.domain_name}': "
                        f"{redact_sid(str(exc), known_sids=[ev_info.sid] if ev_info.sid else None)}",
                        owner_id=ev_owner,
                        mgmt_name=ev_mgmt,
                        session_uid=ev_uid,
                    )
            if first_identity_err is not None:
                raise first_identity_err

        await shielded_best_effort(_run_all(), label="Staged session cleanup")

    async def store_batch(
        self,
        client: ArodonataClient,
        owner_id: str,
        staged_items: Sequence[StagedSessionInfo],
    ) -> None:
        """Atomically reserve capacity and register every staged session from one `apply()` batch."""
        batch_entries: list[tuple[tuple[str, str, str, str], StagedSessionInfo]] = []
        seen_batch_keys: set[tuple[str, str, str, str]] = set()
        for info in staged_items:
            if not info.session_uid or not info.session_uid.strip():
                continue
            clean_uid = info.session_uid.strip()
            key = (owner_id, info.mgmt_name, normalize_domain_key(info.domain_name), clean_uid)
            if key not in seen_batch_keys:
                seen_batch_keys.add(key)
                batch_entries.append((key, info))
        if not batch_entries:
            return

        evicted_items: list[tuple[tuple[str, str, str, str], StagedSessionInfo]] = []
        cap_error_msg: str | None = None
        committed = False

        try:
            async with self.lock:
                conflict_keys = seen_batch_keys & self.in_flight_keys
                if conflict_keys:
                    cap_error_msg = (
                        "One or more staged session keys are currently being finalized concurrently; "
                        "wait for the active operation to complete."
                    )
                else:
                    max_entries = self._effective_max_entries
                    new_keys = [k for k, _info in batch_entries if k not in self.sessions]
                    if len(new_keys) > max_entries:
                        cap_error_msg = f"Staged session batch exceeds maximum store capacity ({max_entries} entries)."
                    else:
                        evict_plan: list[tuple[str, str, str, str]] = []
                        sim_store = OrderedDict(self.sessions)
                        protected_keys = seen_batch_keys | self.in_flight_keys
                        needed_evictions = max(0, len(self.sessions) + len(new_keys) - max_entries)
                        for _ in range(needed_evictions):
                            evict_key = _select_store_eviction_key(
                                sim_store,
                                owner_id,
                                lambda k: k[0],
                                exclude_keys=protected_keys,
                                allow_single_peer_fallback=False,
                            )
                            if evict_key is None:
                                cap_error_msg = (
                                    f"Staged session registry is full ({max_entries} active single-caller sessions); "
                                    "publish or discard an existing staged session before creating another."
                                )
                                break
                            sim_store.pop(evict_key)
                            evict_plan.append(evict_key)

                        if cap_error_msg is None:
                            for evict_key in evict_plan:
                                evicted_items.append((evict_key, self.sessions.pop(evict_key)))
                            for key, info in batch_entries:
                                self.sessions[key] = info
                                self.sessions.move_to_end(key)
                            committed = True
        except BaseException:
            if not committed:
                discard_targets = [
                    (owner_id, info.mgmt_name, info.session_uid.strip(), info)
                    for info in staged_items
                    if info.session_uid and info.session_uid.strip()
                ]
                if discard_targets:
                    await self._discard_entries_shielded(client, discard_targets)
            raise

        if cap_error_msg is not None:
            discard_targets = [
                (owner_id, info.mgmt_name, info.session_uid.strip(), info)
                for info in staged_items
                if info.session_uid and info.session_uid.strip()
            ]
            if discard_targets:
                await self._discard_entries_shielded(client, discard_targets)
            raise ToolFailure(
                cap_error_msg,
                mgmt_name=batch_entries[0][1].mgmt_name,
                domain=batch_entries[0][1].domain_name,
            )

        if evicted_items:
            evict_targets = [
                (ev_owner, ev_mgmt, ev_uid, ev_info)
                for (ev_owner, ev_mgmt, _ev_dom_key, ev_uid), ev_info in evicted_items
            ]
            await self._discard_entries_shielded(client, evict_targets)


__all__ = [
    "PlanStore",
    "StagedSessionRegistry",
    "_select_store_eviction_key",
]
