"""Safe inline markdown, cell formatters, and object detail renderers (`arodonata.reports._renderer_formatting`)."""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from arodonata.core.errors import redact_sid, sanitize_mapping
from arodonata.core.primitives import escape_markdown_cell, escape_markdown_code
from arodonata.reports._object_summary import (
    render_object_details_with_diffs,
)
from arodonata.reports.models import ChangeReport, FieldDiff, ObjectChangeEntry, RenderOptions, RuleChangeEntry

SUPPORTED_REPORT_FORMATS: frozenset[str] = frozenset({"html", "json", "markdown", "pdf"})

_INLINE_TOKEN_RE = re.compile(r"(`[^`\r\n]+`|\*\*[^*\r\n]+\*\*|\*[^*\r\n]+\*|!?\[[^\]\r\n]+\]\([^)\r\n]+\))")


def _is_safe_href(url: str) -> bool:
    stripped = url.strip()
    if any(ch.isspace() or ch in "<>\"'" or ord(ch) < 32 for ch in stripped):
        return False
    clean = stripped.lower()
    return clean.startswith(("http://", "https://", "mailto:"))


def render_safe_inline_markdown_html(text: str) -> str:
    """Escape `text` for HTML while converting safe inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[label](http/https/mailto)`)."""
    if not text:
        return ""
    parts = _INLINE_TOKEN_RE.split(text)
    out: list[str] = []
    for part in parts:
        if not part:
            continue
        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            out.append(f"<code>{html.escape(part[1:-1], quote=True)}</code>")
        elif part.startswith("**") and part.endswith("**") and len(part) >= 4:
            out.append(f"<strong>{html.escape(part[2:-2], quote=True)}</strong>")
        elif part.startswith("*") and part.endswith("*") and len(part) >= 2:
            out.append(f"<em>{html.escape(part[1:-1], quote=True)}</em>")
        elif part.startswith("!["):
            out.append(html.escape(part, quote=True))
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            bracket_end = part.find("](")
            label = part[1:bracket_end]
            href = part[bracket_end + 2 : -1].strip()
            if _is_safe_href(href):
                out.append(
                    f'<a href="{html.escape(href, quote=True)}" rel="noopener noreferrer">'
                    f"{html.escape(label, quote=True)}</a>"
                )
            else:
                out.append(html.escape(part, quote=True))
        else:
            out.append(html.escape(part, quote=True))
    return "".join(out)


def _escape_inline_md_fragment(raw: str, *, quote: bool) -> str:
    """Escape HTML characters, literal backslashes, and Markdown brackets inside inline fragments."""
    return html.escape(raw, quote=quote).replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def render_safe_inline_markdown_md(text: str) -> str:
    """Sanitize inline markdown for Markdown output (neutralizing HTML tags and unsafe link/image schemes)."""
    if not text:
        return ""
    clean_text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    parts = _INLINE_TOKEN_RE.split(clean_text)
    out: list[str] = []
    for part in parts:
        if not part:
            continue
        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            out.append(f"`{html.escape(part[1:-1], quote=False)}`")
        elif part.startswith("**") and part.endswith("**") and len(part) >= 4:
            inner = _escape_inline_md_fragment(part[2:-2], quote=True)
            out.append(f"**{inner}**")
        elif part.startswith("*") and part.endswith("*") and len(part) >= 2:
            inner = _escape_inline_md_fragment(part[1:-1], quote=True)
            out.append(f"*{inner}*")
        elif part.startswith("!["):
            out.append(_escape_inline_md_fragment(part, quote=True))
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            bracket_end = part.find("](")
            label = _escape_inline_md_fragment(part[1:bracket_end], quote=False)
            href = part[bracket_end + 2 : -1].strip()
            if _is_safe_href(href):
                out.append(f"[{label}]({html.escape(href, quote=True)})")
            else:
                out.append(_escape_inline_md_fragment(part, quote=True))
        else:
            out.append(_escape_inline_md_fragment(part, quote=False))
    return "".join(out)


def _esc_html(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        return ", ".join(html.escape(str(x), quote=True) for x in val)
    return html.escape(str(val), quote=True)


def _esc_pdf(val: Any) -> str:
    """Escape text for ReportLab `Paragraph` strict XML markup, normalizing line breaks to `<br/>`."""
    if val is None:
        return ""
    if isinstance(val, list):
        return ", ".join(_esc_pdf(x) for x in val)
    escaped = _xml_escape(str(val), {'"': "&quot;"})
    return escaped.replace("\r\n", "<br/>").replace("\r", "<br/>").replace("\n", "<br/>")


def render_safe_inline_markdown_pdf(text: str, *, mono_font: str = "Courier") -> str:
    """Escape `text` for ReportLab XML while converting safe inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[label](http/https/mailto)`)."""
    if not text:
        return ""
    parts = _INLINE_TOKEN_RE.split(text)
    out: list[str] = []
    safe_mono = _esc_pdf(mono_font)
    for part in parts:
        if not part:
            continue
        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            out.append(f'<font name="{safe_mono}" backColor="#f3f4f6">{_esc_pdf(part[1:-1])}</font>')
        elif part.startswith("**") and part.endswith("**") and len(part) >= 4:
            out.append(f"<b>{_esc_pdf(part[2:-2])}</b>")
        elif part.startswith("*") and part.endswith("*") and len(part) >= 2:
            out.append(f"<i>{_esc_pdf(part[1:-1])}</i>")
        elif part.startswith("!["):
            out.append(_esc_pdf(part))
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            bracket_end = part.find("](")
            label = part[1:bracket_end]
            href = part[bracket_end + 2 : -1].strip()
            if _is_safe_href(href):
                out.append(f'<a href="{_esc_pdf(href)}" color="#1d4ed8"><u>{_esc_pdf(label)}</u></a>')
            else:
                out.append(_esc_pdf(part))
        else:
            out.append(_esc_pdf(part))
    return "".join(out)


def _esc_md(val: Any) -> str:
    return escape_markdown_cell(val)


def _esc_md_code(val: Any) -> str:
    return escape_markdown_code(val)


def _format_dt_utc(dt: datetime | None) -> str:
    if dt is None:
        return "N/A"
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass(frozen=True)
class _CellFormatter:
    esc: Callable[[Any], str]
    added_item: Callable[[str], str]
    removed_item: Callable[[str], str]
    transition: Callable[[str, str], str]
    same_highlight: Callable[[str], str]
    enabled_mark: Callable[[bool], str]
    enabled_transition: Callable[[bool, bool], str]


_HTML_FMT = _CellFormatter(
    esc=_esc_html,
    added_item=lambda s: f'<span class="diff-added">+ {_esc_html(s)}</span>',
    removed_item=lambda s: f'<span class="diff-removed">- {_esc_html(s)}</span>',
    transition=lambda old_s, new_s: (
        f'<span class="diff-removed">{_esc_html(old_s)}</span>'
        f'<span class="diff-arrow">→</span>'
        f'<span class="diff-highlight">{_esc_html(new_s)}</span>'
    ),
    same_highlight=lambda s: f'<span class="diff-highlight">{_esc_html(s)}</span>',
    enabled_mark=lambda en: "✓" if en else '<span class="disabled-marker" title="Disabled">✗</span>',
    enabled_transition=lambda old_b, new_b: (
        f'<span class="diff-removed">{"✓" if old_b else "✗"}</span>'
        f'<span class="diff-arrow">→</span>'
        f"{'✓' if new_b else '''<span class="disabled-marker" title="Disabled">✗</span>'''}"
    ),
)

_MD_FMT = _CellFormatter(
    esc=_esc_md,
    added_item=lambda s: f"[+{_esc_md(s)}]",
    removed_item=lambda s: f"[-{_esc_md(s)}]",
    transition=lambda old_s, new_s: f"{_esc_md(old_s)} -> {_esc_md(new_s)}",
    same_highlight=_esc_md,
    enabled_mark=lambda en: "✓" if en else "✗",
    enabled_transition=lambda old_b, new_b: f"{'✓' if old_b else '✗'} -> {'✓' if new_b else '✗'}",
)


def _make_pdf_formatter(*, unicode_symbols: bool = True) -> _CellFormatter:
    """Build a ReportLab XML `_CellFormatter` using Unicode or ASCII fallback symbols."""
    arrow = "→" if unicode_symbols else "->"
    yes_mark = "✓" if unicode_symbols else "YES"
    no_mark = "✗" if unicode_symbols else "NO"
    no_span = f'<font color="#dc2626"><b>{no_mark}</b></font>'
    return _CellFormatter(
        esc=_esc_pdf,
        added_item=lambda s: f'<font backColor="#dcfce7" color="#166534"><b>+ {_esc_pdf(s)}</b></font>',
        removed_item=lambda s: f'<strike><font backColor="#fee2e2" color="#991b1b">- {_esc_pdf(s)}</font></strike>',
        transition=lambda old_s, new_s: (
            f'<strike><font backColor="#fee2e2" color="#991b1b">{_esc_pdf(old_s)}</font></strike>'
            f' <font color="#6b7280"><b>{arrow}</b></font> '
            f'<font backColor="#fef08a">{_esc_pdf(new_s)}</font>'
        ),
        same_highlight=lambda s: f'<font backColor="#fef08a">{_esc_pdf(s)}</font>',
        enabled_mark=lambda en: yes_mark if en else no_span,
        enabled_transition=lambda old_b, new_b: (
            f'<strike><font backColor="#fee2e2" color="#991b1b">{yes_mark if old_b else no_mark}</font></strike>'
            f' <font color="#6b7280"><b>{arrow}</b></font> '
            f"{yes_mark if new_b else no_span}"
        ),
    )


_PDF_FMT = _make_pdf_formatter(unicode_symbols=True)


def _parse_bool_diff_val(val: Any, *, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes", "on", "enabled"):
            return True
        if norm in ("false", "0", "no", "off", "disabled", ""):
            return False
    return default


def _extract_added_removed(diff: FieldDiff) -> tuple[list[str], list[str]] | None:
    if diff.removed_items or diff.added_items:
        return list(diff.removed_items), list(diff.added_items)
    if isinstance(diff.old_value, list) and isinstance(diff.new_value, list):
        old_l = [str(x) for x in diff.old_value]
        new_l = [str(x) for x in diff.new_value]
        old_s = set(old_l)
        new_s = set(new_l)
        return (
            list(dict.fromkeys(x for x in old_l if x not in new_s)),
            list(dict.fromkeys(x for x in new_l if x not in old_s)),
        )
    return None


def _render_enabled_cell(enabled: bool, diff: FieldDiff | None, fmt: _CellFormatter) -> tuple[str, bool]:
    curr = fmt.enabled_mark(enabled)
    if diff is None:
        return curr, False
    old_bool = _parse_bool_diff_val(diff.old_value, default=(not enabled))
    if old_bool == enabled:
        return curr, False
    return fmt.enabled_transition(old_bool, enabled), True


def _render_scalar_cell(
    current_val: Any,
    diff: FieldDiff | None,
    fmt: _CellFormatter,
    *,
    fallback: str = "",
) -> tuple[str, bool]:
    curr_str = str(current_val) if (current_val is not None and str(current_val) != "") else fallback
    if diff is None:
        return fmt.esc(curr_str), False
    old_str = str(diff.old_value) if diff.old_value is not None else ""
    new_str = str(diff.new_value) if (diff.new_value is not None and str(diff.new_value) != "") else curr_str
    if not old_str and new_str:
        return fmt.added_item(new_str), True
    if old_str and not new_str:
        return fmt.removed_item(old_str), True
    if old_str == new_str:
        return fmt.same_highlight(new_str), True
    return fmt.transition(old_str, new_str), True


def _render_list_cell(
    current_items: Sequence[str],
    diff: FieldDiff | None,
    fmt: _CellFormatter,
    *,
    empty_fallback: str = "Any",
    negate: bool = False,
) -> tuple[str, bool]:
    eff_curr = list(current_items) if current_items else ([empty_fallback] if empty_fallback else [])
    annotated = False
    if diff is None:
        base = fmt.esc(eff_curr)
    else:
        ar = _extract_added_removed(diff)
        if ar is None:
            base, annotated = _render_scalar_cell(", ".join(eff_curr), diff, fmt)
        else:
            removed_list, added_list = ar
            added_set = set(added_list)
            kept_items = [x for x in eff_curr if x not in added_set]
            tokens: list[str] = [fmt.esc(k) for k in kept_items]
            tokens.extend(fmt.removed_item(r) for r in removed_list)
            tokens.extend(fmt.added_item(a) for a in added_list)
            base = ", ".join(tokens) if tokens else fmt.esc(eff_curr)
            annotated = bool(removed_list or added_list)
    if negate:
        base = f"NOT ({base})"
    return base, annotated


def _render_nat_rule_cells(
    rc: RuleChangeEntry,
    diffs_map: dict[str, FieldDiff],
    fmt: _CellFormatter,
    *,
    arrow: str,
) -> tuple[str, bool, str, bool, str, bool, str, bool]:
    """Render `(src, src_ann, dst, dst_ann, svc, svc_ann, act, act_ann)` for a NAT rule."""
    orig_src, os_ann = _render_scalar_cell(
        rc.original_source or "Any", diffs_map.get("original-source"), fmt, fallback="Any"
    )
    trans_src, ts_ann = _render_scalar_cell(
        rc.translated_source or "Original", diffs_map.get("translated-source"), fmt, fallback="Original"
    )
    orig_dst, od_ann = _render_scalar_cell(
        rc.original_destination or "Any", diffs_map.get("original-destination"), fmt, fallback="Any"
    )
    trans_dst, td_ann = _render_scalar_cell(
        rc.translated_destination or "Original", diffs_map.get("translated-destination"), fmt, fallback="Original"
    )
    orig_svc, osvc_ann = _render_scalar_cell(
        rc.original_service or "Any", diffs_map.get("original-service"), fmt, fallback="Any"
    )
    trans_svc, tsvc_ann = _render_scalar_cell(
        rc.translated_service or "Original", diffs_map.get("translated-service"), fmt, fallback="Original"
    )
    act_str, act_ann = _render_scalar_cell(rc.method or "nat", diffs_map.get("method"), fmt, fallback="nat")
    return (
        f"{orig_src} {arrow} {trans_src}",
        os_ann or ts_ann,
        f"{orig_dst} {arrow} {trans_dst}",
        od_ann or td_ann,
        f"{orig_svc} {arrow} {trans_svc}",
        osvc_ann or tsvc_ann,
        act_str,
        act_ann,
    )


def _render_object_details(oc: ObjectChangeEntry, fmt: _CellFormatter) -> str:
    return render_object_details_with_diffs(
        oc,
        render_scalar=lambda val, diff: _render_scalar_cell(val, diff, fmt)[0],
        render_list=lambda curr, diff: _render_list_cell(curr, diff, fmt, empty_fallback="")[0],
        esc=fmt.esc,
    )


@dataclass(frozen=True, slots=True)
class _RenderedRuleRowCells:
    """Rendered per-column cell fragments and normalized changed-field set for one `RuleChangeEntry`."""

    en_cell: str
    en_ann: bool
    src_str: str
    src_ann: bool
    dst_str: str
    dst_ann: bool
    svc_str: str
    svc_ann: bool
    act_str: str
    act_ann: bool
    track_str: str
    track_ann: bool
    name_str: str
    name_ann: bool
    comments_str: str
    comments_ann: bool
    changed_f: set[str]


def _prepare_report_header(report: ChangeReport, options: RenderOptions) -> tuple[str, dict[str, Any]]:
    """Resolve and SID-sanitize the effective report title and merged header fields."""
    eff_title_raw = redact_sid(options.title if options.title else report.title)
    raw_headers = dict(report.header_fields)
    raw_headers.update(options.header_fields)
    return eff_title_raw, sanitize_mapping(raw_headers)


def _render_rule_row_cells(
    rc: RuleChangeEntry,
    fmt: _CellFormatter,
    *,
    nat_arrow: str,
    render_action: Callable[[Any, FieldDiff | None], tuple[str, bool]],
) -> _RenderedRuleRowCells:
    """Render all data columns and compute per-entry `changed_f` without UID collisions."""
    changed_f = {d.field_name.strip().lower() for d in rc.field_diffs}
    diffs_map: dict[str, FieldDiff] = (
        {d.field_name.strip().lower(): d for d in rc.field_diffs} if rc.operation == "modified" else {}
    )
    en_cell, en_ann = _render_enabled_cell(rc.enabled, diffs_map.get("enabled"), fmt)
    if rc.rulebase_type == "nat":
        src_str, src_ann, dst_str, dst_ann, svc_str, svc_ann, act_str, act_ann = _render_nat_rule_cells(
            rc, diffs_map, fmt, arrow=nat_arrow
        )
    else:
        src_str, src_ann = _render_list_cell(
            rc.source, diffs_map.get("source"), fmt, empty_fallback="Any", negate=rc.source_negate
        )
        dst_str, dst_ann = _render_list_cell(
            rc.destination,
            diffs_map.get("destination"),
            fmt,
            empty_fallback="Any",
            negate=rc.destination_negate,
        )
        svc_str, svc_ann = _render_list_cell(
            rc.service, diffs_map.get("service"), fmt, empty_fallback="Any", negate=rc.service_negate
        )
        act_str, act_ann = render_action(rc.action or "", diffs_map.get("action"))

    track_str, track_ann = _render_scalar_cell(rc.track or "", diffs_map.get("track"), fmt)
    name_str, name_ann = _render_scalar_cell(rc.name, diffs_map.get("name"), fmt)
    comments_str, comments_ann = _render_scalar_cell(rc.comments, diffs_map.get("comments"), fmt)
    return _RenderedRuleRowCells(
        en_cell=en_cell,
        en_ann=en_ann,
        src_str=src_str,
        src_ann=src_ann,
        dst_str=dst_str,
        dst_ann=dst_ann,
        svc_str=svc_str,
        svc_ann=svc_ann,
        act_str=act_str,
        act_ann=act_ann,
        track_str=track_str,
        track_ann=track_ann,
        name_str=name_str,
        name_ann=name_ann,
        comments_str=comments_str,
        comments_ann=comments_ann,
        changed_f=changed_f,
    )
