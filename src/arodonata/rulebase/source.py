"""Cached rulebase introspection source (`CachedRulebaseSource`).

Provides:
- `get_policy_packages(mgmt_name, domain_name, ...)`
- `get_package_rulebase(mgmt_name, domain_name, package, rulebase_type=..., ...)`
- `get_layer_rulebase(mgmt_name, domain_name, layer, rulebase_type=..., ...)`
- `locate_rules(mgmt_name, domain_name, rule_uids=..., layer_uids=..., ...)`
- `filter_rulebase(...)`
- Automatic domain resolution when `domain_name` is `None` or `""`, raising
  `AmbiguousLayerName` listing all `(domain, uid)` candidates when multiple cached
  domains match.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Literal, Protocol

from arodonata.core.context import SYSTEM_DOMAIN_KEY
from arodonata.core.errors import AmbiguousLayerName, DomainNotFoundError, redact_sid
from arodonata.core.models.common import CacheMode, SyncStatus, to_naive_utc, utc_now
from arodonata.core.models.domains import DomainSyncState, RefreshOutcome
from arodonata.core.models.rulebase import DomainRulebaseSnapshot, RulebaseType
from arodonata.core.ports import (
    DomainCachePort,
    ObjectCachePort,
    RulebaseCachePort,
    ServiceCachePort,
    SyncStatePort,
)
from arodonata.core.services.object_service import ObjectService
from arodonata.core.services.service_cache import ServiceCacheService
from arodonata.core.telemetry import span_attrs, traced
from arodonata.rulebase._helpers import failed_domain_key
from arodonata.rulebase.filter import filter_numbered_rulebase
from arodonata.rulebase.models import (
    FilteredRulebaseResult,
    LocationContext,
    NumberedLayerRulebase,
    PackageRulebase,
    PolicyPackageInfo,
    RuleFormat,
    RuleLocations,
)
from arodonata.rulebase.numbering import (
    extract_policy_packages,
    locate_rules_in_snapshot,
    number_layer_rulebase,
    number_package_rulebase,
    resolve_package_identity,
)
from arodonata.rulebase.refresh import RulebaseRefreshService


class _RulebaseSourceCachePort(
    DomainCachePort,
    ObjectCachePort,
    ServiceCachePort,
    RulebaseCachePort,
    SyncStatePort,
    Protocol,
):
    """Cache capabilities required by `CachedRulebaseSource`."""


class CachedRulebaseSource:
    """High-level cached rulebase introspection, SmartConsole numbering, and local filtering engine."""

    def __init__(
        self,
        *,
        cache: _RulebaseSourceCachePort,
        refresh_service: RulebaseRefreshService | None = None,
        object_service: ObjectService | None = None,
        service_cache: ServiceCacheService | None = None,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._cache = cache
        self._refresh_service = refresh_service
        self._object_service = object_service
        self._service_cache = service_cache
        self._now: Callable[[], datetime] = lambda: to_naive_utc(now_fn())

    @staticmethod
    def _is_warm_state(st: DomainSyncState | None) -> bool:
        """Return `True` only when a prior refresh completed successfully (`synced_at` recorded)."""
        return st is not None and st.synced_at is not None

    @staticmethod
    def _extract_relevant_failures(
        outcome: RefreshOutcome | None,
        *,
        mgmt_name: str,
        domains: Sequence[str] | None,
    ) -> dict[str, str]:
        """Extract `RefreshOutcome.failed_domains` entries relevant to `(mgmt_name, domains)`."""
        if outcome is None:
            return {}
        if not isinstance(outcome, RefreshOutcome):
            dom_label = failed_domain_key(mgmt_name, domains[0]) if domains else mgmt_name
            return {dom_label: f"Unexpected refresh outcome type {type(outcome).__name__}"}
        if not outcome.failed_domains:
            return {}
        if not domains:
            return dict(outcome.failed_domains)
        expected_keys = {failed_domain_key(mgmt_name, d) for d in domains}
        system_keys = {
            failed_domain_key(mgmt_name, SYSTEM_DOMAIN_KEY),
            failed_domain_key(mgmt_name, "__system__"),
            mgmt_name,
        }
        bare_domains = set(domains)
        relevant: dict[str, str] = {}
        unrecognized: dict[str, str] = {}
        mgmt_prefix = f"{mgmt_name}:"
        for k, err in outcome.failed_domains.items():
            if k in expected_keys or k in system_keys or k in bare_domains:
                relevant[k] = err
            elif not k.startswith(mgmt_prefix):
                unrecognized[k] = err
        return relevant or unrecognized

    async def _collect_known_sids(self, mgmt_name: str) -> list[str]:
        """Collect known cached SIDs (best-effort) so raised errors cannot leak bare SID tokens."""
        list_sids_fn = getattr(self._cache, "list_sids", None)
        if not callable(list_sids_fn):
            return []
        try:
            entries = await list_sids_fn(mgmt_name=mgmt_name)
        except Exception:
            return []
        collected: list[str] = []
        for entry in entries:
            sid = getattr(entry, "sid", None)
            if isinstance(sid, str) and sid and sid not in collected:
                collected.append(sid)
        return collected

    async def _handle_refresh_failure(
        self,
        outcome: RefreshOutcome | None,
        *,
        mgmt_name: str,
        domains: Sequence[str] | None,
        mode: CacheMode,
        was_warm: bool,
        post_failed_error: str | None = None,
    ) -> bool:
        """Apply Variant A fail-closed policy; return `True` when falling back on a degraded warm cache."""
        relevant = self._extract_relevant_failures(outcome, mgmt_name=mgmt_name, domains=domains)
        if not relevant and post_failed_error is not None and mode != "cache":
            dom_label = failed_domain_key(mgmt_name, domains[0]) if domains else mgmt_name
            relevant = {dom_label: post_failed_error}
        if not relevant:
            return False

        if mode == "force" or not was_warm:
            summary = "; ".join(f"{k}: {v}" for k, v in sorted(relevant.items()))
            known_sids = await self._collect_known_sids(mgmt_name)
            safe_msg = redact_sid(
                f"Rulebase refresh failed for {mgmt_name}: {summary}",
                known_sids=known_sids or None,
            )
            raise RuntimeError(safe_msg)
        return True

    async def _is_domain_warm_for_packages(self, mgmt_name: str, domain_name: str) -> bool:
        st_pkg = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "packages")
        if self._is_warm_state(st_pkg):
            return True
        st_full = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")
        return self._is_warm_state(st_full)

    async def _list_candidate_domains(self, mgmt_name: str) -> list[str]:
        """List all known domain names on `mgmt_name` from `domains` and `domain_sync_state`."""
        seen: list[str] = []
        domains = await self._cache.get_domains(mgmt_name=mgmt_name, include_global=True)
        for d in domains:
            if d.name not in seen:
                seen.append(d.name)
        sync_states = await self._cache.list_sync_states(mgmt_name=mgmt_name, scope="rulebase")
        for st in sync_states:
            if st.domain_name not in seen:
                seen.append(st.domain_name)
        return seen

    async def resolve_domain_for_target(
        self,
        mgmt_name: str,
        domain_name: str | None,
        target_name_or_uid: str,
        *,
        kind: LocationContext | Literal["package", "layer"],
        rulebase_type: RulebaseType | None = None,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> str:
        """Resolve `domain_name` when `None` or `""`, raising `AmbiguousLayerName` if multiple domains match."""
        return await self._resolve_domain_for_target(
            mgmt_name,
            domain_name,
            target_name_or_uid,
            kind=kind,
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )

    async def _resolve_domain_for_target(
        self,
        mgmt_name: str,
        domain_name: str | None,
        target_name_or_uid: str,
        *,
        kind: LocationContext | Literal["package", "layer"],
        rulebase_type: RulebaseType | None = None,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> str:
        """Resolve `domain_name` when `None` or `""`, raising `AmbiguousLayerName` if multiple domains match."""
        if domain_name is not None and domain_name.strip():
            return domain_name.strip()

        candidate_domains = await self._list_candidate_domains(mgmt_name)
        non_global = [d for d in candidate_domains if d != "Global"]

        target = target_name_or_uid.strip()
        target_low = target.lower()

        async def _find_matches(dom_list: list[str]) -> list[tuple[str, str]]:
            exact_found: list[tuple[str, str]] = []
            ci_found: list[tuple[str, str]] = []
            for dom in dom_list:
                if kind == "package":
                    pkg_snap = await self._cache.get_domain_rulebase_packages(mgmt_name, dom)
                    exact_match = resolve_package_identity(pkg_snap, target, case_insensitive=False)
                    if exact_match is not None:
                        exact_found.append((dom, exact_match[0]))
                    else:
                        ci_match = resolve_package_identity(pkg_snap, target, case_insensitive=True)
                        if ci_match is not None:
                            ci_found.append((dom, ci_match[0]))
                else:
                    snap = await self._cache.get_domain_rulebase(mgmt_name, dom)
                    layer_uid_exact: str | None = None
                    layer_uid_ci: str | None = None
                    for l_entry in snap.layers:
                        if rulebase_type is not None and l_entry.rulebase_type != rulebase_type:
                            continue
                        if l_entry.uid == target or l_entry.name == target:
                            layer_uid_exact = l_entry.uid
                            break
                        if layer_uid_ci is None and (
                            l_entry.uid.lower() == target_low or l_entry.name.lower() == target_low
                        ):
                            layer_uid_ci = l_entry.uid
                    if layer_uid_exact is None:
                        for pl in snap.package_layers:
                            if rulebase_type is not None and pl.rulebase_type != rulebase_type:
                                continue
                            if pl.layer_uid == target or pl.layer_name == target:
                                layer_uid_exact = pl.layer_uid
                                break
                            if layer_uid_ci is None and (
                                pl.layer_uid.lower() == target_low or pl.layer_name.lower() == target_low
                            ):
                                layer_uid_ci = pl.layer_uid
                    if layer_uid_exact is not None:
                        exact_found.append((dom, layer_uid_exact))
                    elif layer_uid_ci is not None:
                        ci_found.append((dom, layer_uid_ci))
            return exact_found or ci_found

        matches = await _find_matches(candidate_domains)
        if not matches and cache_mode != "cache" and self._refresh_service is not None:
            pkg_outcome = await self._refresh_service.refresh_policy_packages(
                mgmt_name=mgmt_name,
                include_global=True,
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            candidate_domains = await self._list_candidate_domains(mgmt_name)
            non_global = [d for d in candidate_domains if d != "Global"]
            matches = await _find_matches(candidate_domains)
            rb_outcome: RefreshOutcome | None = None
            if not matches and kind == "layer":
                rb_outcome = await self._refresh_service.refresh_rulebases(
                    mgmt_name=mgmt_name,
                    include_global=True,
                    mode=cache_mode,
                    cache_ttl=cache_ttl,
                )
                matches = await _find_matches(candidate_domains)
            if not matches:
                await self._handle_refresh_failure(
                    rb_outcome if rb_outcome is not None else pkg_outcome,
                    mgmt_name=mgmt_name,
                    domains=None,
                    mode=cache_mode,
                    was_warm=False,
                )
                if rb_outcome is not None:
                    await self._handle_refresh_failure(
                        pkg_outcome,
                        mgmt_name=mgmt_name,
                        domains=None,
                        mode=cache_mode,
                        was_warm=False,
                    )

        if len(matches) == 1:
            return matches[0][0]
        if len(matches) > 1:
            raise AmbiguousLayerName(target, matches)

        # If no snapshot matched yet, check if there is a single unambiguous domain on this server
        if len(non_global) == 1:
            return non_global[0]
        if len(candidate_domains) == 1:
            return candidate_domains[0]

        raise DomainNotFoundError(f"Could not resolve domain for {kind} {target!r} on management server {mgmt_name!r}.")

    async def ensure_and_load_snapshot(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> tuple[DomainRulebaseSnapshot, str | None, datetime | None, SyncStatus, float | None]:
        """Optionally refresh full rulebase for `(mgmt_name, domain_name)` and return snapshot + sync metadata."""
        was_warm = False
        outcome: RefreshOutcome | None = None
        if cache_mode != "cache" and self._refresh_service is not None:
            pre_st = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")
            was_warm = self._is_warm_state(pre_st)
            outcome = await self._refresh_service.refresh_rulebases(
                mgmt_name=mgmt_name,
                domains=[domain_name],
                include_global=(domain_name == "Global"),
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )

        snapshot = await self._cache.get_domain_rulebase(mgmt_name, domain_name)
        st = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")
        post_failed_error: str | None = None
        if (
            cache_mode != "cache"
            and st is not None
            and st.status == "failed"
            and (cache_mode == "force" or not was_warm)
        ):
            post_failed_error = st.last_error or "Rulebase refresh failed."

        degraded = await self._handle_refresh_failure(
            outcome,
            mgmt_name=mgmt_name,
            domains=[domain_name],
            mode=cache_mode,
            was_warm=was_warm,
            post_failed_error=post_failed_error,
        )
        if st is None:
            return snapshot, None, None, ("failed" if degraded else "idle"), None

        age: float | None = None
        if st.synced_at is not None:
            age = max(0.0, (self._now() - st.synced_at).total_seconds())
        eff_status: SyncStatus = "failed" if degraded else st.status
        return snapshot, st.last_session_uid, st.last_published_at, eff_status, age

    async def _ensure_and_load_package_snapshot(
        self,
        mgmt_name: str,
        domain_name: str,
        package: str,
        *,
        rulebase_type: RulebaseType = "access",
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> tuple[DomainRulebaseSnapshot, str | None, datetime | None, SyncStatus, float | None]:
        """Refresh only `(package, rulebase_type)` when `item_type='*'` is not fresh and return snapshot + sync metadata."""
        target = package.strip()
        was_warm = False
        outcome: RefreshOutcome | None = None
        if cache_mode != "cache" and self._refresh_service is not None:
            pre_full = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")
            was_warm = self._is_warm_state(pre_full)
            if not was_warm:
                pre_pkg_snap = await self._cache.get_domain_rulebase_packages(mgmt_name, domain_name)
                pre_resolved = resolve_package_identity(pre_pkg_snap, target, rulebase_type=rulebase_type)
                if pre_resolved is not None:
                    pre_slice = await self._cache.get_sync_state(
                        mgmt_name,
                        domain_name,
                        "rulebase",
                        f"package:{rulebase_type}:{pre_resolved[0]}",
                    )
                    was_warm = self._is_warm_state(pre_slice)
            outcome = await self._refresh_service.refresh_package_rulebase(
                mgmt_name,
                domain_name,
                package,
                rulebase_type=rulebase_type,
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )

        snapshot = await self._cache.get_domain_rulebase(mgmt_name, domain_name)
        resolved = resolve_package_identity(snapshot, target, rulebase_type=rulebase_type)
        pkg_uid = resolved[0] if resolved is not None else target

        st_slice = await self._cache.get_sync_state(
            mgmt_name,
            domain_name,
            "rulebase",
            f"package:{rulebase_type}:{pkg_uid}",
        )
        st_full = await self._cache.get_sync_state(mgmt_name, domain_name, "rulebase", "*")

        st = st_slice or st_full
        if st_slice is not None and st_full is not None:
            # DA-019 (SCN-RULE-020-1): On live-refresh paths (force or cold cache), an explicit
            # `failed` targeted slice outranks an older full-snapshot `ok` row so a concurrent
            # worker's failed slice refresh cannot hide behind stale warm metadata. Smart-mode
            # skips with a fresh `st_full` keep the older failed slice masked as before.
            slice_failed_post_refresh = (
                cache_mode != "cache" and (cache_mode == "force" or not was_warm) and st_slice.status == "failed"
            )
            if slice_failed_post_refresh:
                st = st_slice
            elif st_full.synced_at is not None and (
                st_slice.synced_at is None or st_full.synced_at > st_slice.synced_at
            ):
                st = st_full
            else:
                st = st_slice

        post_failed_error: str | None = None
        if (
            cache_mode != "cache"
            and (cache_mode == "force" or not was_warm)
            and st is not None
            and st.status == "failed"
        ):
            post_failed_error = st.last_error or "Rulebase package refresh failed."

        degraded = await self._handle_refresh_failure(
            outcome,
            mgmt_name=mgmt_name,
            domains=[domain_name],
            mode=cache_mode,
            was_warm=was_warm,
            post_failed_error=post_failed_error,
        )
        if st is None:
            return snapshot, None, None, ("failed" if degraded else "idle"), None

        age: float | None = None
        if st.synced_at is not None:
            age = max(0.0, (self._now() - st.synced_at).total_seconds())
        eff_status: SyncStatus = "failed" if degraded else st.status
        return snapshot, st.last_session_uid, st.last_published_at, eff_status, age

    async def _load_package_only_snapshot(
        self,
        mgmt_name: str,
        domain_name: str,
    ) -> DomainRulebaseSnapshot:
        return await self._cache.get_domain_rulebase_packages(mgmt_name, domain_name)

    @traced
    async def get_policy_packages(
        self,
        mgmt_name: str,
        domain_name: str | None = None,
        *,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> list[PolicyPackageInfo]:
        """Return cached `PolicyPackageInfo` entries for `(mgmt_name, domain_name)`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, cache_mode=cache_mode)
        if domain_name is None or not domain_name.strip():
            domains = await self._list_candidate_domains(mgmt_name)
            non_global = [d for d in domains if d != "Global"]
            target_domains = non_global or domains
            if cache_mode != "cache" and self._refresh_service is not None:
                was_warm = bool(target_domains) and all(
                    [await self._is_domain_warm_for_packages(mgmt_name, d) for d in target_domains]
                )
                outcome = await self._refresh_service.refresh_policy_packages(
                    mgmt_name=mgmt_name,
                    domains=target_domains or None,
                    include_global=("Global" in target_domains),
                    mode=cache_mode,
                    cache_ttl=cache_ttl,
                )
                if not target_domains:
                    domains = await self._list_candidate_domains(mgmt_name)
                    non_global = [d for d in domains if d != "Global"]
                    target_domains = non_global or domains
                # DA-019 (SCN-RULE-020-1): Domainless reads MUST inspect post-refresh
                # `item_type="packages"` sync states for every resolved target domain, so a
                # lock-holding worker's persisted `failed` state fails closed even when the
                # concurrent caller's `RefreshOutcome` reports only `skipped_domains` (mirrors
                # the explicit-domain guard below).
                post_pkg_err: str | None = None
                if cache_mode == "force" or not was_warm:
                    for dom in target_domains:
                        post_pkg = await self._cache.get_sync_state(mgmt_name, dom, "rulebase", "packages")
                        if post_pkg is not None and post_pkg.status == "failed":
                            post_pkg_err = post_pkg.last_error or "Policy package refresh failed."
                            break
                await self._handle_refresh_failure(
                    outcome,
                    mgmt_name=mgmt_name,
                    domains=target_domains or None,
                    mode=cache_mode,
                    was_warm=was_warm,
                    post_failed_error=post_pkg_err,
                )
            results: list[PolicyPackageInfo] = []
            for dom in target_domains:
                snap = await self._load_package_only_snapshot(mgmt_name, dom)
                results.extend(extract_policy_packages(snap))
            return results

        clean_dom = domain_name.strip()
        if cache_mode != "cache" and self._refresh_service is not None:
            was_warm = await self._is_domain_warm_for_packages(mgmt_name, clean_dom)
            outcome = await self._refresh_service.refresh_policy_packages(
                mgmt_name=mgmt_name,
                domains=[clean_dom],
                include_global=(clean_dom == "Global"),
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            post_pkg = await self._cache.get_sync_state(mgmt_name, clean_dom, "rulebase", "packages")
            post_err: str | None = None
            if post_pkg is not None and post_pkg.status == "failed" and (cache_mode == "force" or not was_warm):
                post_err = post_pkg.last_error or "Policy package refresh failed."
            await self._handle_refresh_failure(
                outcome,
                mgmt_name=mgmt_name,
                domains=[clean_dom],
                mode=cache_mode,
                was_warm=was_warm,
                post_failed_error=post_err,
            )
        snap = await self._load_package_only_snapshot(mgmt_name, clean_dom)
        return extract_policy_packages(snap)

    @traced
    async def get_package_rulebase(
        self,
        mgmt_name: str,
        domain_name: str | None,
        package: str,
        *,
        rulebase_type: RulebaseType = "access",
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> PackageRulebase:
        """Return a SmartConsole-numbered `PackageRulebase` for `package` in `(mgmt_name, domain_name)`."""
        resolved_domain = await self._resolve_domain_for_target(
            mgmt_name,
            domain_name,
            package,
            kind="package",
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )
        span_attrs(
            mgmt_name=mgmt_name,
            domain=resolved_domain,
            package=package,
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
        )
        snap, session_uid, published_at, status, _ = await self._ensure_and_load_package_snapshot(
            mgmt_name,
            resolved_domain,
            package,
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )
        return number_package_rulebase(
            snap,
            package,
            rulebase_type=rulebase_type,
            snapshot_session_uid=session_uid,
            snapshot_published_at=published_at,
            sync_status=status,
        )

    @traced
    async def get_layer_rulebase(
        self,
        mgmt_name: str,
        domain_name: str | None,
        layer: str,
        *,
        rulebase_type: RulebaseType | None = None,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> NumberedLayerRulebase:
        """Return a SmartConsole-numbered `NumberedLayerRulebase` for `layer` in `(mgmt_name, domain_name)`."""
        resolved_domain = await self._resolve_domain_for_target(
            mgmt_name,
            domain_name,
            layer,
            kind="layer",
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )
        span_attrs(
            mgmt_name=mgmt_name,
            domain=resolved_domain,
            layer=layer,
            rulebase_type=rulebase_type,
            cache_mode=cache_mode,
        )
        snap, session_uid, published_at, status, _ = await self.ensure_and_load_snapshot(
            mgmt_name,
            resolved_domain,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )
        return number_layer_rulebase(
            snap,
            layer,
            rulebase_type=rulebase_type,
            prefix="",
            expand_placeholders=False,
            expand_inline_layers=True,
            snapshot_session_uid=session_uid,
            snapshot_published_at=published_at,
            sync_status=status,
        )

    @traced
    async def locate_rules(
        self,
        mgmt_name: str,
        domain_name: str | None = None,
        *,
        rule_uids: Sequence[str] | None = None,
        layer_uids: Sequence[str] | None = None,
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> RuleLocations:
        """Locate SmartConsole rule numbers and layer prefixes across all packages and layers of a domain."""
        if domain_name is None or not domain_name.strip():
            domains = await self._list_candidate_domains(mgmt_name)
            non_global = [d for d in domains if d != "Global"]
            if len(non_global) == 1:
                resolved_domain = non_global[0]
            elif len(domains) == 1:
                resolved_domain = domains[0]
            else:
                raise DomainNotFoundError(
                    f"Domain name is required for locate_rules on multi-domain server {mgmt_name!r}."
                )
        else:
            resolved_domain = domain_name.strip()

        span_attrs(
            mgmt_name=mgmt_name,
            domain=resolved_domain,
            rule_count=len(rule_uids) if rule_uids else 0,
            layer_count=len(layer_uids) if layer_uids else 0,
        )
        snap, session_uid, published_at, status, _ = await self.ensure_and_load_snapshot(
            mgmt_name,
            resolved_domain,
            cache_mode=cache_mode,
            cache_ttl=cache_ttl,
        )
        return locate_rules_in_snapshot(
            snap,
            rule_uids=rule_uids,
            layer_uids=layer_uids,
            snapshot_session_uid=session_uid,
            snapshot_published_at=published_at,
            sync_status=status,
        )

    @traced
    async def filter_rulebase(
        self,
        mgmt_name: str,
        domain_name: str | None = None,
        *,
        package: str | None = None,
        layer: str | None = None,
        rulebase_type: RulebaseType = "access",
        filter_query: str = "",
        output_format: RuleFormat = "model_friendly",
        cache_mode: CacheMode = "cache",
        cache_ttl: float | None = None,
    ) -> FilteredRulebaseResult:
        """Evaluate `filter_query` locally against cached rulebase and cached objects/services."""
        if not package and not layer:
            raise ValueError("Either 'package' or 'layer' must be specified for filter_rulebase.")

        if package is not None:
            resolved_domain = await self._resolve_domain_for_target(
                mgmt_name,
                domain_name,
                package,
                kind="package",
                rulebase_type=rulebase_type,
                cache_mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            snap, session_uid, published_at, status, age = await self._ensure_and_load_package_snapshot(
                mgmt_name,
                resolved_domain,
                package,
                rulebase_type=rulebase_type,
                cache_mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            rb: PackageRulebase | NumberedLayerRulebase = number_package_rulebase(
                snap,
                package,
                rulebase_type=rulebase_type,
                snapshot_session_uid=session_uid,
                snapshot_published_at=published_at,
                sync_status=status,
            )
        else:
            assert layer is not None
            resolved_domain = await self._resolve_domain_for_target(
                mgmt_name,
                domain_name,
                layer,
                kind="layer",
                rulebase_type=rulebase_type,
                cache_mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            snap, session_uid, published_at, status, age = await self.ensure_and_load_snapshot(
                mgmt_name,
                resolved_domain,
                cache_mode=cache_mode,
                cache_ttl=cache_ttl,
            )
            rb = number_layer_rulebase(
                snap,
                layer,
                rulebase_type=rulebase_type,
                prefix="",
                expand_placeholders=False,
                expand_inline_layers=True,
                snapshot_session_uid=session_uid,
                snapshot_published_at=published_at,
                sync_status=status,
            )

        # Load cached objects and services for rich IP/CIDR/group/port filter matching
        if self._object_service is not None:
            objects = await self._object_service.get_objects(
                mgmt_name=mgmt_name,
                domain=resolved_domain,
                include_global=True,
                cache_mode="cache",
            )
        else:
            objects = await self._cache.get_objects(mgmt_name=mgmt_name, domain_name=resolved_domain)

        if self._service_cache is not None:
            services = await self._service_cache.get_services(
                mgmt_name=mgmt_name,
                domain=resolved_domain,
                include_global=True,
                cache_mode="cache",
            )
        else:
            services = await self._cache.get_services(mgmt_name=mgmt_name, domain_name=resolved_domain)

        return filter_numbered_rulebase(
            rb,
            filter_query=filter_query,
            output_format=output_format,
            objects=objects,
            services=services,
            cache_age_seconds=age,
        )


__all__ = [
    "CachedRulebaseSource",
]
