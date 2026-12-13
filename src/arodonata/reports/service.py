"""Stateless `ChangeReportService` contract facade (`arodonata.reports.service`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from arodonata.core.models.common import utc_now
from arodonata.core.ports import ApiPort
from arodonata.cpcrud.models import Plan
from arodonata.reports.collector import MAX_UID_LOOKUPS, _ReportCachePort, collect_change_report
from arodonata.reports.models import (
    ChangeReport,
    OwnedSession,
    RenderedReportBundle,
    RenderOptions,
    ReportScope,
    ReportWarning,
    SessionChangeReport,
)
from arodonata.reports.placement import _PlacementCachePort, apply_session_rule_placement
from arodonata.reports.plan_report import build_change_report_from_plan
from arodonata.reports.renderer import build_change_report, render_change_report


class ChangeReportService:
    """Stateless contract facade for change-report collection, placement, plan conversion, and rendering."""

    async def collect(
        self,
        api: ApiPort,
        cache: _ReportCachePort,
        scopes: Sequence[ReportScope | dict[str, Any]],
        *,
        options: RenderOptions | None = None,
        max_uid_lookups: int = MAX_UID_LOOKUPS,
        now_fn: Callable[[], datetime] = utc_now,
        refresh_rulebase_fn: Callable[[str, str], Awaitable[Any]] | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> ChangeReport:
        """Collect read-only session change evidence across `SessionScope` and `RangeScope` definitions."""
        return await collect_change_report(
            api,
            cache,
            scopes,
            options=options,
            max_uid_lookups=max_uid_lookups,
            now_fn=now_fn,
            refresh_rulebase_fn=refresh_rulebase_fn,
            known_sids=known_sids,
        )

    def render(
        self,
        report: ChangeReport,
        *,
        formats: Sequence[str] = ("html", "markdown", "json"),
        options: RenderOptions | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> RenderedReportBundle:
        """Render `report` offline into any subset of `'html'`, `'json'`, `'markdown'`, and `'pdf'`."""
        return render_change_report(
            report,
            formats=formats,
            options=options,
            known_sids=known_sids,
        )

    async def build(
        self,
        api: ApiPort,
        cache: _ReportCachePort,
        scopes: Sequence[ReportScope | dict[str, Any]],
        *,
        formats: Sequence[str] = ("html", "markdown", "json"),
        options: RenderOptions | None = None,
        max_uid_lookups: int = MAX_UID_LOOKUPS,
        now_fn: Callable[[], datetime] = utc_now,
        refresh_rulebase_fn: Callable[[str, str], Awaitable[Any]] | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> RenderedReportBundle:
        """Collect a `ChangeReport` and render it into `formats` in a single call."""
        return await build_change_report(
            api,
            cache,
            scopes,
            formats=formats,
            options=options,
            max_uid_lookups=max_uid_lookups,
            now_fn=now_fn,
            refresh_rulebase_fn=refresh_rulebase_fn,
            known_sids=known_sids,
        )

    def from_plan(
        self,
        plan: Plan,
        *,
        title: str | None = None,
        header_fields: Mapping[str, str] | None = None,
        include_unchanged: bool = False,
    ) -> ChangeReport:
        """Synthesize an offline `ChangeReport` directly from a CPCRUD `Plan` for dry-run previews."""
        return build_change_report_from_plan(
            plan,
            title=title,
            header_fields=header_fields,
            include_unchanged=include_unchanged,
        )

    async def apply_placement(
        self,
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
        """Populate SmartConsole rule numbers on `session_report.rule_changes` via `OwnedSession` or cache."""
        await apply_session_rule_placement(
            session_report,
            api=api,
            cache=cache,
            owned_session=owned_session,
            warnings=warnings,
            now_fn=now_fn,
            refresh_rulebase_fn=refresh_rulebase_fn,
            known_sids=known_sids,
        )


__all__ = [
    "ChangeReportService",
]
