"""Self-contained HTML document rendering and CSS styles (`arodonata.reports._renderer_html`)."""

from __future__ import annotations

import html
from collections.abc import Callable, Sequence
from typing import Any

from arodonata.core.errors import redact_sid
from arodonata.reports._renderer_formatting import (
    _CellFormatter,
    _esc_html,
    _format_dt_utc,
    _make_html_formatter,
    _prepare_report_header,
    _render_object_details,
    _render_rule_row_cells,
    _render_scalar_cell,
    render_safe_inline_markdown_html,
)
from arodonata.reports.models import (
    ChangeReport,
    FieldDiff,
    RenderOptions,
    RuleChangeEntry,
    SessionChangeReport,
    _normalize_known_sids,
)

_INLINE_CSS = """
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: #1f2937;
  background-color: #f9fafb;
  margin: 0;
  padding: 24px;
  line-height: 1.5;
}
.report-container {
  max-width: 1280px;
  margin: 0 auto;
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 8px;
  padding: 28px;
}
h1, h2, h3, h4 {
  color: #111827;
  margin-top: 0;
}
.header-meta {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
  background: #f3f4f6;
  padding: 14px 18px;
  border-radius: 6px;
  margin-bottom: 24px;
  font-size: 0.9rem;
}
.session-card {
  border: 1px solid #d1d5db;
  border-radius: 6px;
  padding: 20px;
  margin-bottom: 24px;
}
.session-meta {
  font-size: 0.875rem;
  color: #4b5563;
  margin-bottom: 14px;
}
.basis-banner {
  background: #eff6ff;
  border-left: 4px solid #3b82f6;
  padding: 8px 12px;
  font-size: 0.85rem;
  color: #1e40af;
  margin-bottom: 16px;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin-bottom: 16px;
  font-size: 0.85rem;
}
th, td {
  border: 1px solid #d1d5db;
  padding: 7px 10px;
  text-align: left;
  vertical-align: middle;
}
th {
  background: #253245;
  color: #ffffff;
  border-color: #37475e;
  font-weight: 600;
  font-size: 0.8125rem;
  white-space: nowrap;
}
tr.section-row td {
  background: #eee8aa;
  color: #262626;
  border-top: 1px solid #d4c87a;
  border-bottom: 1px solid #d4c87a;
  font-weight: 600;
  padding: 5px 10px;
}
.section-caret {
  display: inline-block;
  margin-right: 6px;
  font-size: 0.75rem;
  color: #1f2937;
}
.section-layer {
  font-weight: 400;
  color: #57534e;
  margin-left: 8px;
  font-size: 0.8rem;
}
td.col-num {
  background: #f1f3f5;
  color: #374151;
  text-align: center;
  width: 44px;
  font-variant-numeric: tabular-nums;
}
.action-accept {
  color: #16a34a;
  font-weight: 700;
  margin-right: 4px;
}
.action-drop {
  color: #dc2626;
  font-weight: 700;
  margin-right: 4px;
}
.any-token {
  color: #6b7280;
}
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
}
.badge-new {
  background: #dcfce7;
  color: #166534;
  border: 1px solid #86efac;
}
.badge-deleted {
  background: #fee2e2;
  color: #991b1b;
  border: 1px solid #fca5a5;
}
.badge-modified {
  background: #fef9c3;
  color: #854d0e;
  border: 1px solid #fde047;
}
.badge-moved {
  background: #e0e7ff;
  color: #3730a3;
  border: 1px solid #a5b4fc;
}
.disabled-marker {
  color: #dc2626;
  font-weight: 700;
}
.diff-highlight {
  background-color: #fef08a;
  padding: 1px 4px;
  border-radius: 3px;
}
.diff-removed {
  background-color: #fee2e2;
  color: #991b1b;
  text-decoration: line-through;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 0.82rem;
}
.diff-added {
  background-color: #dcfce7;
  color: #166534;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 0.82rem;
  font-weight: 600;
}
.diff-arrow {
  color: #6b7280;
  padding: 0 3px;
  font-weight: 600;
}
.diff-table {
  margin-top: 8px;
  margin-bottom: 14px;
  background: #fffbeb;
}
.warning-box {
  background: #fff7ed;
  border-left: 4px solid #f97316;
  padding: 10px 14px;
  margin-bottom: 16px;
  font-size: 0.875rem;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  background: #f3f4f6;
  padding: 1px 4px;
  border-radius: 3px;
}
""".strip()


def _operation_badge_html(rc: RuleChangeEntry, esc_fn: Callable[[Any], str] = _esc_html) -> str:
    badges: list[str] = []
    if rc.operation == "added":
        badges.append('<span class="badge badge-new">NEW</span>')
    elif rc.operation == "deleted":
        badges.append('<span class="badge badge-deleted">DELETED</span>')
    elif rc.operation == "moved":
        badges.append('<span class="badge badge-moved">MOVED</span>')
    else:
        badges.append('<span class="badge badge-modified">MODIFIED</span>')

    if rc.moved and rc.operation != "moved":
        move_lbl = f"MOVED (from #{esc_fn(rc.old_rule_number)})" if rc.old_rule_number else "MOVED"
        badges.append(f'<span class="badge badge-moved">{move_lbl}</span>')
    return " ".join(badges)


def _render_field_diffs_html(diffs: Sequence[FieldDiff], esc_fn: Callable[[Any], str] = _esc_html) -> str:
    if not diffs:
        return ""
    rows: list[str] = [
        '<table class="diff-table">',
        "<thead><tr><th>Field</th><th>Before</th><th>After</th><th>Added</th><th>Removed</th></tr></thead>",
        "<tbody>",
    ]
    for d in diffs:
        rows.append(
            "<tr>"
            f'<td><span class="diff-highlight">{esc_fn(d.field_name)}</span></td>'
            f"<td>{esc_fn(d.old_value)}</td>"
            f'<td><span class="diff-highlight">{esc_fn(d.new_value)}</span></td>'
            f"<td>{esc_fn(d.added_items)}</td>"
            f"<td>{esc_fn(d.removed_items)}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _format_action_token_html(action_val: str, esc_fn: Callable[[Any], str] = _esc_html) -> str:
    low = action_val.strip().lower()
    escaped = esc_fn(action_val)
    if low == "accept":
        return f'<span class="action-accept">●</span>{escaped}'
    if low in ("drop", "reject"):
        return f'<span class="action-drop">●</span>{escaped}'
    return escaped


def _render_action_cell_html(
    current_val: Any,
    diff: FieldDiff | None,
    html_fmt: _CellFormatter | None = None,
) -> tuple[str, bool]:
    fmt = html_fmt or _make_html_formatter()
    curr_str = str(current_val) if current_val is not None else ""
    if diff is None:
        return _format_action_token_html(curr_str, fmt.esc), False
    return _render_scalar_cell(curr_str, diff, fmt)


def _render_section_banner_html(rc: RuleChangeEntry, esc_fn: Callable[[Any], str] = _esc_html) -> str:
    layer_label = rc.layer_name or rc.package_name or rc.layer_uid or "Policy"
    if rc.section_name:
        sec_r = f" ({esc_fn(rc.section_range)})" if rc.section_range else ""
        title_html = (
            f'<span class="section-caret">▾</span>{esc_fn(rc.section_name)}{sec_r}'
            f'<span class="section-layer">[{esc_fn(layer_label)}]</span>'
        )
    else:
        title_html = f'<span class="section-caret">▾</span>{esc_fn(layer_label)}'
    return f'<tr class="section-row"><td colspan="10">{title_html}</td></tr>'


def _render_session_html(
    s: SessionChangeReport,
    options: RenderOptions,
    *,
    known_sids: Sequence[str] = (),
) -> str:
    html_fmt = _make_html_formatter(known_sids=known_sids)
    esc = html_fmt.esc
    dom_str = s.domain_name or "default"
    lines: list[str] = [
        '<div class="session-card">',
        f"<h2>Session: {esc(s.session_name or s.session_uid)} ({esc(s.mgmt_name)} / {esc(dom_str)})</h2>",
        '<div class="session-meta">',
        f"<strong>UID:</strong> <code>{esc(s.session_uid)}</code> | "
        f"<strong>Admin:</strong> {esc(s.user_name or 'N/A')} | "
        f"<strong>State:</strong> {esc(s.state)} | "
        f"<strong>Published:</strong> {esc(_format_dt_utc(s.published_at))}",
    ]
    if s.description:
        lines.append(f"<br><strong>Description:</strong> {esc(s.description)}")
    lines.append("</div>")
    if s.rule_changes and s.numbering_basis:
        lines.append(f'<div class="basis-banner">{esc(s.numbering_basis)}</div>')

    if s.rule_changes:
        lines.append("<h3>Rule Changes</h3>")
        lines.append("<table>")
        lines.append(
            "<thead><tr>"
            "<th>No.</th><th>Status</th><th>Enabled</th><th>Name</th>"
            "<th>Source</th><th>Destination</th><th>Services &amp; Applications</th>"
            "<th>Action</th><th>Track</th><th>Comments</th>"
            "</tr></thead><tbody>"
        )
        last_section_key: tuple[str, str, str] | None = None
        for rc in s.rule_changes:
            layer_label = rc.layer_name or rc.package_name or rc.layer_uid or "Policy"
            section_key = (layer_label, rc.section_name or "", rc.section_range or "")
            if section_key != last_section_key:
                lines.append(_render_section_banner_html(rc, esc))
                last_section_key = section_key

            cells = _render_rule_row_cells(
                rc,
                html_fmt,
                nat_arrow="→",
                render_action=lambda val, diff: _render_action_cell_html(val, diff, html_fmt),
            )
            changed_f = cells.changed_f
            en_cell, en_ann = cells.en_cell, cells.en_ann
            src_str, src_ann = cells.src_str, cells.src_ann
            dst_str, dst_ann = cells.dst_str, cells.dst_ann
            svc_str, svc_ann = cells.svc_str, cells.svc_ann
            act_str, act_ann = cells.act_str, cells.act_ann
            track_str, track_ann = cells.track_str, cells.track_ann
            name_str, name_ann = cells.name_str, cells.name_ann
            comments_str, comments_ann = cells.comments_str, cells.comments_ann

            def _hl(cell_html: str, is_annotated: bool, *field_names: str, _cf: set[str] = changed_f) -> str:
                if not is_annotated and any(fn in _cf for fn in field_names):
                    return f'<span class="diff-highlight">{cell_html}</span>'
                return cell_html

            num_display = esc(rc.rule_number or "—")
            lines.append(
                "<tr>"
                f'<td class="col-num">{num_display}</td>'
                f"<td>{_operation_badge_html(rc, esc)}</td>"
                f"<td>{_hl(en_cell, en_ann, 'enabled')}</td>"
                f"<td>{_hl(name_str, name_ann, 'name')}</td>"
                f"<td>{_hl(src_str, src_ann, 'source', 'source-negate', 'original-source', 'translated-source')}</td>"
                f"<td>{_hl(dst_str, dst_ann, 'destination', 'destination-negate', 'original-destination', 'translated-destination')}</td>"
                f"<td>{_hl(svc_str, svc_ann, 'service', 'service-negate', 'original-service', 'translated-service')}</td>"
                f"<td>{_hl(act_str, act_ann, 'action', 'method')}</td>"
                f"<td>{_hl(track_str, track_ann, 'track')}</td>"
                f"<td>{_hl(comments_str, comments_ann, 'comments')}</td>"
                "</tr>"
            )
        lines.append("</tbody></table>")

        if options.include_field_diffs:
            for rc in s.rule_changes:
                if rc.field_diffs:
                    lines.append(
                        f"<h4>Field Diffs for Rule #{esc(rc.rule_number or rc.uid)} ({esc(rc.name or rc.uid)})</h4>"
                    )
                    lines.append(_render_field_diffs_html(rc.field_diffs, esc))

    if options.include_object_changes and s.object_changes:
        lines.append("<h3>Object Changes</h3>")
        lines.append("<table>")
        lines.append(
            "<thead><tr><th>Status</th><th>Type</th><th>Name</th><th>UID</th><th>Details</th></tr></thead><tbody>"
        )
        for oc in s.object_changes:
            op_badge = (
                '<span class="badge badge-new">NEW</span>'
                if oc.operation == "added"
                else (
                    '<span class="badge badge-deleted">DELETED</span>'
                    if oc.operation == "deleted"
                    else '<span class="badge badge-modified">MODIFIED</span>'
                )
            )
            oc_diffs_map: dict[str, FieldDiff] = (
                {d.field_name.strip().lower(): d for d in oc.field_diffs} if oc.operation == "modified" else {}
            )
            oc_name_html, _ = _render_scalar_cell(oc.name, oc_diffs_map.get("name"), html_fmt)
            lines.append(
                "<tr>"
                f"<td>{op_badge}</td>"
                f"<td>{esc(oc.object_type)}</td>"
                f"<td>{oc_name_html}</td>"
                f"<td><code>{esc(oc.uid)}</code></td>"
                f"<td>{_render_object_details(oc, html_fmt)}</td>"
                "</tr>"
            )
        lines.append("</tbody></table>")
        if options.include_field_diffs:
            for oc in s.object_changes:
                if oc.field_diffs:
                    lines.append(f"<h4>Field Diffs for Object {esc(oc.name or oc.uid)} ({esc(oc.object_type)})</h4>")
                    lines.append(_render_field_diffs_html(oc.field_diffs, esc))

    lines.append("</div>")
    return "\n".join(lines)


def _render_html_document(
    report: ChangeReport,
    options: RenderOptions,
    *,
    known_sids: Sequence[str] | None = None,
) -> bytes:
    """Render a self-contained UTF-8 HTML document (`bytes`) with inline CSS and zero `<script>` tags."""
    norm_sids = _normalize_known_sids(known_sids)
    eff_title_raw, eff_headers = _prepare_report_header(report, options, known_sids=norm_sids)

    title_html = render_safe_inline_markdown_html(eff_title_raw, known_sids=norm_sids)
    plain_title = html.escape(eff_title_raw, quote=True)

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>{plain_title}</title>",
        f"<style>{_INLINE_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="report-container">',
        f"<h1>{title_html}</h1>",
        '<div class="header-meta">',
        f"<div><strong>Generated At:</strong> {_esc_html(_format_dt_utc(report.generated_at))}</div>",
        f"<div><strong>Format Version:</strong> {_esc_html(report.format_version)}</div>",
        f"<div><strong>Sessions:</strong> {len(report.sessions)}</div>",
    ]

    for k, v in eff_headers.items():
        safe_k = html.escape(redact_sid(str(k), known_sids=norm_sids), quote=True)
        safe_v = render_safe_inline_markdown_html(redact_sid(str(v), known_sids=norm_sids), known_sids=norm_sids)
        parts.append(f"<div><strong>{safe_k}:</strong> {safe_v}</div>")
    parts.append("</div>")

    if options.include_warnings and report.warnings:
        parts.append('<div class="warning-box"><h3>Warnings</h3><ul>')
        for w in report.warnings:
            ctx_bits = [b for b in (w.mgmt_name, w.domain, w.session_uid) if b]
            prefix = f"[{_esc_html(':'.join(ctx_bits), known_sids=norm_sids)}] " if ctx_bits else ""
            parts.append(
                f"<li><strong>{_esc_html(w.code, known_sids=norm_sids)}</strong>: "
                f"{prefix}{_esc_html(w.message, known_sids=norm_sids)}</li>"
            )
        parts.append("</ul></div>")

    for s in report.sessions:
        parts.append(_render_session_html(s, options, known_sids=norm_sids))

    parts.append("</div></body></html>")
    return "\n".join(parts).encode("utf-8")
