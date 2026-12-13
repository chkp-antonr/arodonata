"""Multi-format offline evidence rendering (`arodonata.reports.renderer`).

Implements `render_change_report` and `build_change_report`:
- Offline rendering of `ChangeReport` into `"html"` (`bytes`), `"markdown"` (`str`),
  `"json"` (`str`), and `"pdf"` (`bytes`), raising `UnsupportedFormat` for unknown formats.
- Escapes all Check Point strings in every format while supporting safe inline markdown
  (`**bold**`, `*italic*`, `` `code` ``, `[text](http/https/mailto)`) in `RenderOptions.title`
  and `header_fields`.
- Produces self-contained UTF-8 HTML (`bytes`) with inline CSS, zero `<script>` tags, zero
  external network assets, visual change indicators (`NEW`, `DELETED`, yellow field diffs,
  moved rule badges, disabled `✗` markers), and per-rule field diff detail tables.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime
from typing import Any

from arodonata.core.errors import UnsupportedFormat, sanitize_mapping
from arodonata.core.models.common import utc_now
from arodonata.core.ports import ApiPort
from arodonata.core.telemetry import span_attrs, traced
from arodonata.reports._renderer_formatting import (
    SUPPORTED_REPORT_FORMATS,
    render_safe_inline_markdown_html,
    render_safe_inline_markdown_md,
    render_safe_inline_markdown_pdf,
)
from arodonata.reports._renderer_html import _INLINE_CSS, _render_html_document
from arodonata.reports._renderer_markdown import _render_markdown_document
from arodonata.reports._renderer_pdf import _render_pdf_document
from arodonata.reports.collector import MAX_UID_LOOKUPS, _ReportCachePort, collect_change_report
from arodonata.reports.models import (
    ChangeReport,
    OwnedSession,
    RenderedReportBundle,
    RenderOptions,
    ReportScope,
    SessionScope,
    _normalize_known_sids,
)


def _normalize_report_formats(formats: Sequence[str]) -> list[str]:
    normalized: list[str] = []
    for fmt in formats:
        clean = str(fmt).strip().lower()
        if clean == "md":
            clean = "markdown"
        if clean not in SUPPORTED_REPORT_FORMATS:
            raise UnsupportedFormat(
                f"Unsupported report format {fmt!r}. Supported formats are: html, json, markdown, pdf."
            )
        if clean not in normalized:
            normalized.append(clean)
    return normalized


def _extract_sids_from_scopes(
    scopes: Sequence[ReportScope | dict[str, Any]],
    extra_known_sids: Sequence[str] | None = None,
) -> tuple[str, ...]:
    raw_sids: list[str] = list(extra_known_sids or ())
    for s in scopes:
        owned_raw: Any = None
        if isinstance(s, SessionScope):
            owned_raw = s.owned_sessions
        elif isinstance(s, dict):
            owned_raw = s.get("owned_sessions")
        if owned_raw is None:
            continue
        items: list[Any]
        if isinstance(owned_raw, OwnedSession):
            items = [owned_raw]
        elif isinstance(owned_raw, dict):
            items = [owned_raw] if "sid" in owned_raw else list(owned_raw.values())
        else:
            items = list(owned_raw)
        for item in items:
            if isinstance(item, OwnedSession) and item.sid:
                raw_sids.append(item.sid)
            elif isinstance(item, dict) and isinstance(item.get("sid"), str) and item["sid"]:
                raw_sids.append(item["sid"])
    return _normalize_known_sids(raw_sids)


@traced
def render_change_report(
    report: ChangeReport,
    *,
    formats: Sequence[str] = ("html", "markdown", "json"),
    options: RenderOptions | None = None,
    known_sids: Sequence[str] | None = None,
) -> RenderedReportBundle:
    """Render `report` offline into any requested subset of `'html'`, `'json'`, `'markdown'`, and `'pdf'`.

    Raises `UnsupportedFormat` if any unrecognized format is requested.
    """
    normalized_formats = _normalize_report_formats(formats)
    norm_sids = _normalize_known_sids(known_sids)
    span_attrs(formats=normalized_formats, session_count=len(report.sessions))
    eff_options = options or RenderOptions(
        title=report.title,
        header_fields=dict(report.header_fields),
    )

    html_bytes = (
        _render_html_document(report, eff_options, known_sids=norm_sids) if "html" in normalized_formats else None
    )
    md_text = (
        _render_markdown_document(report, eff_options, known_sids=norm_sids)
        if "markdown" in normalized_formats
        else None
    )
    if "json" in normalized_formats:
        if norm_sids:
            json_text: str | None = json.dumps(
                sanitize_mapping(report.model_dump(mode="json"), known_sids=norm_sids),
                indent=2,
            )
        else:
            json_text = report.model_dump_json(indent=2)
    else:
        json_text = None
    pdf_bytes = _render_pdf_document(report, eff_options, known_sids=norm_sids) if "pdf" in normalized_formats else None

    return RenderedReportBundle(
        report=report,
        html=html_bytes,
        markdown=md_text,
        json_text=json_text,
        pdf=pdf_bytes,
    )


@traced
async def build_change_report(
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
    # Pre-validate requested formats before making network calls
    _normalize_report_formats(formats)
    all_sids = _extract_sids_from_scopes(scopes, extra_known_sids=known_sids)

    report = await collect_change_report(
        api,
        cache,
        scopes,
        options=options,
        max_uid_lookups=max_uid_lookups,
        now_fn=now_fn,
        refresh_rulebase_fn=refresh_rulebase_fn,
        known_sids=all_sids,
    )
    return render_change_report(report, formats=formats, options=options, known_sids=all_sids)


__all__ = [
    "SUPPORTED_REPORT_FORMATS",
    "_INLINE_CSS",
    "_render_html_document",
    "_render_markdown_document",
    "_render_pdf_document",
    "build_change_report",
    "render_change_report",
    "render_safe_inline_markdown_html",
    "render_safe_inline_markdown_md",
    "render_safe_inline_markdown_pdf",
]
