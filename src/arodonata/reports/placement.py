"""Rulebase placement numbering (`arodonata.reports.placement`) for session change reports.

Numbers added, modified, moved, and deleted rules according to SmartConsole hierarchy:
1. When a matching unpublished `OwnedSession` (`sid`, `server_ip`) is supplied:
   - Verifies session ownership and unpublished state via read-only `show-session`.
   - Reads `show-packages` and `show-*-rulebase` using that SID strictly read-only
     (never calling `publish`, `discard`, or `logout`).
   - Labels the session `"Numbering read live in the owned session at <time> UTC"`.
   - Scrubs any occurrence of the SID from warnings, errors, and raw responses.
2. When no `OwnedSession` is supplied, or the `OwnedSession` is already published / fails:
   - Records an `owned_session_not_used` or `owned_session_error` `ReportWarning`.
   - Falls back to numbering from the domain's cached rulebase snapshot (`CachePort.get_domain_rulebase`),
     warming it first via the coordinator-backed `refresh_rulebase_fn` when provided and the cache is cold,
     or performing a read-only in-memory published rulebase snapshot read when no coordinator callback is provided.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, assert_never

from arodonata.core.errors import ServerIdentityError, redact_sid
from arodonata.core.models.common import utc_now
from arodonata.core.models.domains import RefreshOutcome
from arodonata.core.models.rulebase import DomainRulebaseSnapshot
from arodonata.core.ports import ApiPort, RulebaseCachePort, SyncStatePort
from arodonata.core.telemetry import span_attrs, traced
from arodonata.reports._collector_range import _parse_strict_int
from arodonata.reports.models import (
    NumberingSource,
    OwnedSession,
    ReportWarning,
    ReportWarningCode,
    RuleChangeEntry,
    SessionChangeReport,
    _normalize_known_sids,
)
from arodonata.rulebase.models import LayerPrefixLocation, LocationContext, RuleLocation
from arodonata.rulebase.numbering import locate_rules_in_snapshot
from arodonata.rulebase.refresh import collect_domain_rulebase_snapshot


@dataclass(frozen=True, slots=True)
class OwnedUnpublishedLive:
    """Rulebase numbering read live inside an unpublished `OwnedSession`."""

    session_uid: str
    ts_str: str


@dataclass(frozen=True, slots=True)
class OwnedPostPublishClean:
    """Rulebase numbering read live via a clean post-publish `OwnedSession`."""

    session_uid: str
    ts_str: str


@dataclass(frozen=True, slots=True)
class CachedSnapshot:
    """Rulebase numbering resolved from the cached `DomainRulebaseSnapshot`."""

    last_session_uid: str | None
    last_published_at: datetime | None


@dataclass(frozen=True, slots=True)
class LivePublishedFallback:
    """Rulebase numbering resolved via read-only live published rulebase fallback."""

    ts_str: str


@dataclass(frozen=True, slots=True)
class Unnumbered:
    """Fallback state when neither live nor cached rulebase snapshots are available."""


PlacementDecision = OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered


def _format_utc_timestamp(dt: datetime) -> str:
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S")


def _snapshot_has_rules_or_layers(snapshot: DomainRulebaseSnapshot) -> bool:
    return bool(
        snapshot.access_rules or snapshot.nat_rules or snapshot.https_rules or snapshot.threat_rules or snapshot.layers
    )


def _rule_sort_key(
    rc: RuleChangeEntry,
    idx: int,
    group_order: dict[tuple[str, str, str], int],
) -> tuple[int, int, tuple[int, ...], int]:
    group_key = (rc.package_name or rc.package_uid or "", rc.rulebase_type, rc.layer_name or rc.layer_uid or "")
    grp_rank = group_order.get(group_key, idx)
    num_str = (rc.rule_number or "").strip()
    if num_str:
        parts = num_str.split(".")
        if all(p.isdigit() for p in parts):
            return (grp_rank, 0, tuple(int(p) for p in parts), idx)
    return (grp_rank, 1, (), idx)


def _select_best_rule_location(rc: RuleChangeEntry, matched_locs: list[RuleLocation]) -> RuleLocation:
    """Narrow `matched_locs` by package/layer context on `rc` before preferring `LocationContext.PACKAGE`."""
    candidates = matched_locs
    if rc.package_uid:
        by_pkg_uid = [loc for loc in candidates if loc.package_uid == rc.package_uid]
        if by_pkg_uid:
            candidates = by_pkg_uid
    if rc.package_name:
        pkg_low = rc.package_name.strip().lower()
        by_pkg_name = [loc for loc in candidates if loc.package_name and loc.package_name.strip().lower() == pkg_low]
        if by_pkg_name:
            candidates = by_pkg_name
    if rc.layer_uid:
        by_layer = [loc for loc in candidates if loc.layer_uid == rc.layer_uid]
        if by_layer:
            candidates = by_layer
    pkg_locs = [loc for loc in candidates if loc.context == LocationContext.PACKAGE]
    return pkg_locs[0] if pkg_locs else candidates[0]


def _select_best_layer_prefix(
    rc: RuleChangeEntry,
    prefixes: list[LayerPrefixLocation],
    *,
    preferred_package_uid: str | None = None,
    preferred_package_name: str | None = None,
) -> LayerPrefixLocation:
    """Narrow `prefixes` by package/layer context before preferring `LocationContext.PACKAGE`."""
    candidates = prefixes
    eff_pkg_uid = preferred_package_uid or rc.package_uid
    if eff_pkg_uid:
        by_pkg_uid = [p for p in candidates if p.package_uid == eff_pkg_uid]
        if by_pkg_uid:
            candidates = by_pkg_uid
    eff_pkg_name = preferred_package_name or rc.package_name
    if eff_pkg_name:
        pkg_low = eff_pkg_name.strip().lower()
        by_pkg_name = [p for p in candidates if p.package_name and p.package_name.strip().lower() == pkg_low]
        if by_pkg_name:
            candidates = by_pkg_name
    if rc.layer_uid:
        by_layer = [p for p in candidates if p.layer_uid == rc.layer_uid]
        if by_layer:
            candidates = by_layer
    pkg_locs = [p for p in candidates if p.context == LocationContext.PACKAGE]
    return pkg_locs[0] if pkg_locs else candidates[0]


def _apply_snapshot_locations_to_rules(
    rule_changes: list[RuleChangeEntry],
    snapshot: DomainRulebaseSnapshot,
) -> None:
    """Assign SmartConsole hierarchical numbers and section info from `snapshot` onto `rule_changes`."""
    if not rule_changes:
        return

    all_rule_uids = [rc.uid for rc in rule_changes if rc.uid]
    all_layer_uids = [rc.layer_uid for rc in rule_changes if rc.layer_uid]
    all_layer_names = [rc.layer_name for rc in rule_changes if rc.layer_name]
    locations = locate_rules_in_snapshot(
        snapshot,
        rule_uids=all_rule_uids,
        layer_uids=[*all_layer_uids, *all_layer_names],
    )

    for rc in rule_changes:
        matched_locs: list[RuleLocation] = locations.rule_locations.get(rc.uid, [])
        if matched_locs:
            best = _select_best_rule_location(rc, matched_locs)
            if rc.old_rule_number:
                layer_prefix = ""
                if best.position is not None and best.rule_number.endswith(f".{best.position}"):
                    layer_prefix = best.rule_number[: -len(str(best.position))]
                elif best.layer_uid and best.layer_uid in locations.layer_prefixes:
                    p_locs = locations.layer_prefixes[best.layer_uid]
                    if p_locs:
                        best_prefix = _select_best_layer_prefix(
                            rc,
                            p_locs,
                            preferred_package_uid=best.package_uid,
                            preferred_package_name=best.package_name,
                        )
                        layer_prefix = best_prefix.prefix
                prefixed_old = (
                    f"{layer_prefix}{rc.old_rule_number}"
                    if (
                        layer_prefix
                        and "." not in rc.old_rule_number
                        and not rc.old_rule_number.startswith(layer_prefix)
                    )
                    else rc.old_rule_number
                )
                if prefixed_old != best.rule_number:
                    rc.moved = True
                    rc.old_rule_number = prefixed_old
            rc.rule_number = best.rule_number
            if not rc.package_uid and best.package_uid:
                rc.package_uid = best.package_uid
            if not rc.package_name and best.package_name:
                rc.package_name = best.package_name
            if not rc.layer_uid and best.layer_uid:
                rc.layer_uid = best.layer_uid
            if not rc.layer_name and best.layer_name:
                rc.layer_name = best.layer_name
            if not rc.section_uid and best.section_uid:
                rc.section_uid = best.section_uid
            if not rc.section_name and best.section_name:
                rc.section_name = best.section_name
            if not rc.section_range and best.section_range:
                rc.section_range = best.section_range
            continue

        # If a deleted or modified rule is not directly in the current snapshot by UID,
        # check if its layer has a known prefix so a relative rule number can still be prefixed.
        if rc.operation == "deleted" and not rc.rule_number:
            rc.rule_number = rc.old_rule_number or "DELETED"

        prefixes = locations.layer_prefixes.get(rc.layer_uid or "") or locations.layer_prefixes.get(rc.layer_name or "")
        if prefixes:
            p_loc = _select_best_layer_prefix(rc, prefixes)
            if not rc.package_uid and p_loc.package_uid:
                rc.package_uid = p_loc.package_uid
            if not rc.package_name and p_loc.package_name:
                rc.package_name = p_loc.package_name
            if (
                rc.rule_number
                and rc.rule_number != "DELETED"
                and p_loc.prefix
                and not rc.rule_number.startswith(p_loc.prefix)
            ):
                rc.rule_number = f"{p_loc.prefix}{rc.rule_number}"
            if (
                rc.old_rule_number
                and p_loc.prefix
                and "." not in rc.old_rule_number
                and not rc.old_rule_number.startswith(p_loc.prefix)
            ):
                rc.old_rule_number = f"{p_loc.prefix}{rc.old_rule_number}"

    group_order: dict[tuple[str, str, str], int] = {}
    for idx, rc in enumerate(rule_changes):
        group_key = (rc.package_name or rc.package_uid or "", rc.rulebase_type, rc.layer_name or rc.layer_uid or "")
        if group_key not in group_order:
            group_order[group_key] = idx

    indexed = list(enumerate(rule_changes))
    indexed.sort(key=lambda pair: _rule_sort_key(pair[1], pair[0], group_order))
    rule_changes[:] = [rc for _, rc in indexed]


class _PlacementCachePort(RulebaseCachePort, SyncStatePort, Protocol):
    """Cache capabilities required by rulebase placement numbering."""


@traced
async def _try_resolve_owned_session_decision(
    session_report: SessionChangeReport,
    *,
    api: ApiPort,
    owned_session: OwnedSession | None,
    warnings: list[ReportWarning],
    now_fn: Callable[[], datetime],
    known_sids: Sequence[str] = (),
) -> tuple[PlacementDecision, DomainRulebaseSnapshot] | None:
    """Attempt live rulebase snapshot read via `owned_session`; return `(decision, snapshot)` if handled."""
    if owned_session is None:
        return None

    mgmt_name = session_report.mgmt_name
    domain_name = session_report.domain_name
    session_uid = session_report.session_uid
    eff_sids = _normalize_known_sids([*known_sids, owned_session.sid])
    if (
        owned_session.domain is not None
        and domain_name
        and owned_session.domain.strip().lower() != domain_name.strip().lower()
    ):
        warnings.append(
            ReportWarning(
                code=ReportWarningCode.OWNED_SESSION_NOT_USED,
                mgmt_name=mgmt_name,
                domain=domain_name,
                session_uid=session_uid,
                message=redact_sid(
                    (
                        f"OwnedSession domain ({owned_session.domain!r}) does not match target domain "
                        f"({domain_name!r}); falling back to cached rulebase snapshot."
                    ),
                    known_sids=eff_sids,
                ),
            )
        )
        return None

    raw_sid = owned_session.sid
    srv_ip = owned_session.server_ip or None
    try:
        # Verify ownership and unpublished state strictly read-only via show-session
        verify_res = await api.api_call(
            mgmt_name,
            "show-session",
            {},
            domain=domain_name or None,
            sid=raw_sid,
            server_ip=srv_ip,
        )
        if not verify_res.success:
            err_msg = redact_sid(
                verify_res.error_message or verify_res.error_code or "show-session failed",
                known_sids=eff_sids,
            )
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.OWNED_SESSION_ERROR,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_uid,
                    message=(
                        f"OwnedSession verification failed for session {session_uid}: {err_msg}; "
                        "falling back to cached rulebase snapshot."
                    ),
                )
            )
            return None

        s_data = verify_res.data if isinstance(verify_res.data, dict) else {}
        live_uid = str(s_data.get("uid") or "")
        live_state = str(s_data.get("state") or "").strip().lower()
        has_pub_time = bool(s_data.get("publish-time"))
        raw_dom = s_data.get("domain")
        rep_dom = (
            str(raw_dom.get("name") or "")
            if isinstance(raw_dom, dict)
            else (str(raw_dom) if isinstance(raw_dom, str) else "")
        ).strip()
        domain_matches = not (domain_name and rep_dom and rep_dom.lower() != domain_name.strip().lower())
        owned_uid_matches = not (
            owned_session.session_uid
            and owned_session.session_uid.strip()
            and owned_session.session_uid.strip() != session_uid
        )

        live_changes = _parse_strict_int(s_data.get("changes"), default=-1)
        live_locks = _parse_strict_int(s_data.get("locks"), default=-1)
        has_changes_key = "changes" in s_data and s_data["changes"] is not None and live_changes >= 0
        has_locks_key = "locks" in s_data and s_data["locks"] is not None and live_locks >= 0
        live_pub_changes = _parse_strict_int(s_data.get("number-of-published-changes"), default=0)
        target_is_published = (
            session_report.state.strip().lower() == "published" or session_report.published_at is not None
        )

        if (
            domain_matches
            and owned_uid_matches
            and (not live_uid or live_uid == session_uid)
            and live_state not in ("published", "discarded")
            and not has_pub_time
            and not target_is_published
        ):
            # Case 1: Live read-only rulebase collection in the unpublished owned session
            live_snapshot = await collect_domain_rulebase_snapshot(
                api,
                mgmt_name,
                domain_name,
                sid=raw_sid,
                server_ip=srv_ip,
            )
            return OwnedUnpublishedLive(session_uid=session_uid, ts_str=_format_utc_timestamp(now_fn())), live_snapshot

        if (
            domain_matches
            and owned_uid_matches
            and target_is_published
            and live_state not in ("published", "discarded")
            and not has_pub_time
            and has_changes_key
            and has_locks_key
            and live_changes == 0
            and live_locks == 0
            and live_pub_changes == 0
        ):
            # Case 2: Target session is published and OwnedSession is verified clean (post-publish before logout).
            # Number strictly in-memory without writing uncoordinated snapshots into CachePort (C2).
            live_snapshot = await collect_domain_rulebase_snapshot(
                api,
                mgmt_name,
                domain_name,
                sid=raw_sid,
                server_ip=srv_ip,
            )
            return OwnedPostPublishClean(session_uid=session_uid, ts_str=_format_utc_timestamp(now_fn())), live_snapshot

        if not domain_matches:
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.OWNED_SESSION_NOT_USED,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_uid,
                    message=redact_sid(
                        (
                            f"OwnedSession domain ({rep_dom!r}) does not match target domain ({domain_name!r}); "
                            "falling back to cached rulebase snapshot."
                        ),
                        known_sids=eff_sids,
                    ),
                )
            )
        elif live_uid and live_uid != session_uid:
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.OWNED_SESSION_NOT_USED,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_uid,
                    message=redact_sid(
                        (
                            f"OwnedSession UID ({live_uid}) does not match target session ({session_uid}) or is not clean; "
                            "falling back to cached rulebase snapshot."
                        ),
                        known_sids=eff_sids,
                    ),
                )
            )
        else:
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.OWNED_SESSION_NOT_USED,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_uid,
                    message=redact_sid(
                        (
                            f"OwnedSession for {session_uid} is already {live_state or 'published'} or not clean; "
                            "falling back to cached rulebase snapshot."
                        ),
                        known_sids=eff_sids,
                    ),
                )
            )
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=eff_sids)
        warnings.append(
            ReportWarning(
                code=ReportWarningCode.OWNED_SESSION_ERROR,
                mgmt_name=mgmt_name,
                domain=domain_name,
                session_uid=session_uid,
                message=(
                    f"OwnedSession live rulebase read failed for session {session_uid}: {safe_err}; "
                    "falling back to cached rulebase snapshot."
                ),
            )
        )
    return None


async def _resolve_fallback_placement_decision(
    session_report: SessionChangeReport,
    *,
    api: ApiPort,
    cache: _PlacementCachePort,
    now_fn: Callable[[], datetime],
    refresh_rulebase_fn: Callable[[str, str], Awaitable[Any]] | None,
    warnings: list[ReportWarning],
    known_sids: Sequence[str] = (),
) -> tuple[PlacementDecision, DomainRulebaseSnapshot | None]:
    """Resolve `CachedSnapshot`, `LivePublishedFallback`, or `Unnumbered` placement decision."""
    mgmt_name = session_report.mgmt_name
    domain_name = session_report.domain_name
    clean_domain = (domain_name or "").strip()
    is_system_or_empty_domain = not clean_domain or clean_domain.lower() == "system data"

    cached_snapshot = await cache.get_domain_rulebase(mgmt_name, domain_name)
    sync_state = await cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")

    has_cached_rules = _snapshot_has_rules_or_layers(cached_snapshot)
    warmed_via_coordinator = False
    if (
        (not has_cached_rules or sync_state is None)
        and refresh_rulebase_fn is not None
        and not is_system_or_empty_domain
    ):
        try:
            outcome = await refresh_rulebase_fn(mgmt_name, clean_domain)
            cached_snapshot = await cache.get_domain_rulebase(mgmt_name, domain_name)
            sync_state = await cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")
            has_cached_rules = _snapshot_has_rules_or_layers(cached_snapshot)

            failed_detail: str | None = None
            if isinstance(outcome, RefreshOutcome) and outcome.failed_domains:
                raw_detail = "; ".join(f"{k}: {v}" for k, v in outcome.failed_domains.items())
                failed_detail = redact_sid(raw_detail, known_sids=known_sids)
            elif sync_state is not None and sync_state.status == "failed" and not has_cached_rules:
                raw_detail = sync_state.last_error or "rulebase sync state status is 'failed'"
                failed_detail = redact_sid(raw_detail, known_sids=known_sids)

            skipped_cold = (
                isinstance(outcome, RefreshOutcome)
                and bool(outcome.skipped_domains)
                and not has_cached_rules
                and (sync_state is None or sync_state.status != "ok")
            )

            if failed_detail is not None:
                warnings.append(
                    ReportWarning(
                        code=ReportWarningCode.RULEBASE_REFRESH_FAILED,
                        mgmt_name=mgmt_name,
                        domain=domain_name,
                        session_uid=session_report.session_uid,
                        message=f"Rulebase refresh failed for domain {clean_domain!r}: {failed_detail}",
                    )
                )
                warmed_via_coordinator = False
            elif skipped_cold:
                warmed_via_coordinator = False
            else:
                warmed_via_coordinator = True
        except ServerIdentityError:
            raise
        except Exception as exc:
            safe_err = redact_sid(str(exc), known_sids=known_sids)
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.RULEBASE_REFRESH_FAILED,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_report.session_uid,
                    message=f"Rulebase refresh failed for domain {clean_domain!r}: {safe_err}",
                )
            )
            has_cached_rules = _snapshot_has_rules_or_layers(cached_snapshot)

    if has_cached_rules:
        return (
            CachedSnapshot(
                last_session_uid=sync_state.last_session_uid if sync_state is not None else None,
                last_published_at=sync_state.last_published_at if sync_state is not None else None,
            ),
            cached_snapshot,
        )

    # Cold-cache fallback when no coordinator refresh succeeded: attempt read-only in-memory
    # live published rulebase fetch without mutating CachePort (C2).
    fallback_snapshot: DomainRulebaseSnapshot | None = None
    if not warmed_via_coordinator and clean_domain.lower() != "system data":
        try:
            fallback_snapshot = await collect_domain_rulebase_snapshot(api, mgmt_name, domain_name)
        except ServerIdentityError:
            raise
        except Exception as exc:
            safe_err = redact_sid(str(exc), known_sids=known_sids)
            warnings.append(
                ReportWarning(
                    code=ReportWarningCode.RULEBASE_FALLBACK_FAILED,
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    session_uid=session_report.session_uid,
                    message=f"Live published rulebase fallback failed for domain {clean_domain!r}: {safe_err}",
                )
            )
            fallback_snapshot = None

    if fallback_snapshot is not None and _snapshot_has_rules_or_layers(fallback_snapshot):
        return LivePublishedFallback(ts_str=_format_utc_timestamp(now_fn())), fallback_snapshot

    return Unnumbered(), None


def _apply_placement_decision(
    session_report: SessionChangeReport,
    decision: PlacementDecision,
    snapshot: DomainRulebaseSnapshot | None,
) -> None:
    """Apply a closed `PlacementDecision` onto `session_report` via exhaustive `match` + `assert_never`."""
    match decision:
        case OwnedUnpublishedLive(ts_str=ts_str):
            assert snapshot is not None
            _apply_snapshot_locations_to_rules(session_report.rule_changes, snapshot)
            session_report.numbering_basis = f"Numbering read live in the owned session at {ts_str} UTC"
            session_report.numbering_source = NumberingSource.OWNED_SESSION
        case OwnedPostPublishClean(ts_str=ts_str):
            assert snapshot is not None
            _apply_snapshot_locations_to_rules(session_report.rule_changes, snapshot)
            session_report.numbering_basis = f"Numbering read live after publish at {ts_str} UTC"
            session_report.numbering_source = NumberingSource.LIVE_PUBLISHED
        case CachedSnapshot(last_session_uid=last_uid, last_published_at=last_pub):
            assert snapshot is not None
            _apply_snapshot_locations_to_rules(session_report.rule_changes, snapshot)
            if last_uid:
                pub_str = f" ({_format_utc_timestamp(last_pub)} UTC)" if last_pub is not None else ""
                session_report.numbering_basis = (
                    f"Numbering from cached rulebase snapshot (session {last_uid}{pub_str})"
                )
            else:
                session_report.numbering_basis = "Numbering from cached rulebase snapshot"
            session_report.numbering_source = NumberingSource.CACHE
        case LivePublishedFallback(ts_str=ts_str):
            assert snapshot is not None
            _apply_snapshot_locations_to_rules(session_report.rule_changes, snapshot)
            session_report.numbering_basis = f"Numbering read live from published rulebase at {ts_str} UTC"
            session_report.numbering_source = NumberingSource.LIVE_PUBLISHED
        case Unnumbered():
            for rc in session_report.rule_changes:
                if rc.operation == "deleted" and not rc.rule_number:
                    rc.rule_number = rc.old_rule_number or "DELETED"
            session_report.numbering_basis = "Numbering from cached rulebase snapshot (unavailable)"
            session_report.numbering_source = NumberingSource.UNNUMBERED
        case _ as unreachable:
            assert_never(unreachable)


async def apply_session_rule_placement(
    session_report: SessionChangeReport,
    *,
    api: ApiPort,
    cache: _PlacementCachePort,
    owned_session: OwnedSession | None = None,
    warnings: list[ReportWarning],
    now_fn: Callable[[], datetime] = utc_now,
    refresh_rulebase_fn: Callable[[str, str], Awaitable[Any]] | None = None,
    known_sids: Sequence[str] | None = None,
) -> None:
    """Populate SmartConsole rule numbers on `session_report.rule_changes` via `OwnedSession` or cached snapshot."""
    span_attrs(
        mgmt_name=session_report.mgmt_name,
        domain=session_report.domain_name,
        session_uid=session_report.session_uid,
        has_owned_session=(owned_session is not None),
    )

    if not session_report.rule_changes:
        session_report.numbering_basis = ""
        session_report.numbering_source = NumberingSource.NOT_APPLICABLE
        return

    eff_sids = _normalize_known_sids([*(known_sids or ()), *([owned_session.sid] if owned_session else [])])

    owned_result = await _try_resolve_owned_session_decision(
        session_report,
        api=api,
        owned_session=owned_session,
        warnings=warnings,
        now_fn=now_fn,
        known_sids=eff_sids,
    )
    if owned_result is not None:
        decision, snapshot = owned_result
        _apply_placement_decision(session_report, decision, snapshot)
        return

    fallback_decision, fallback_snapshot = await _resolve_fallback_placement_decision(
        session_report,
        api=api,
        cache=cache,
        now_fn=now_fn,
        refresh_rulebase_fn=refresh_rulebase_fn,
        warnings=warnings,
        known_sids=eff_sids,
    )
    _apply_placement_decision(session_report, fallback_decision, fallback_snapshot)


__all__ = [
    "CachedSnapshot",
    "LivePublishedFallback",
    "OwnedPostPublishClean",
    "OwnedUnpublishedLive",
    "PlacementDecision",
    "Unnumbered",
    "apply_session_rule_placement",
]
