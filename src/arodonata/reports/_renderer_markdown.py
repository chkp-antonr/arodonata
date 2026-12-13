"""Standalone Markdown document rendering (`arodonata.reports._renderer_markdown`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from arodonata.core.errors import redact_sid
from arodonata.reports._renderer_formatting import (
    _esc_md,
    _esc_md_code,
    _format_dt_utc,
    _make_md_formatter,
    _prepare_report_header,
    _render_object_details,
    _render_rule_row_cells,
    _render_scalar_cell,
    render_safe_inline_markdown_md,
)
from arodonata.reports.models import (
    ChangeReport,
    FieldDiff,
    RenderOptions,
    RuleChangeEntry,
    _normalize_known_sids,
)


def _operation_label_md(rc: RuleChangeEntry, esc_fn: Callable[[Any], str] = _esc_md) -> str:
    parts: list[str] = []
    if rc.operation == "added":
        parts.append("NEW")
    elif rc.operation == "deleted":
        parts.append("DELETED")
    elif rc.operation == "moved":
        parts.append("MOVED")
    else:
        parts.append("MODIFIED")
    if rc.moved and rc.operation != "moved":
        parts.append(f"MOVED (from #{esc_fn(rc.old_rule_number)})" if rc.old_rule_number else "MOVED")
    return ", ".join(parts)


def _append_field_diffs_markdown(
    lines: list[str],
    heading: str,
    diffs: Sequence[FieldDiff],
    esc_fn: Callable[[Any], str] = _esc_md,
) -> None:
    """Append a Markdown `Field Diffs` table for a rule or object change entry."""
    lines.append(heading)
    lines.append("")
    lines.append("| Field | Before | After | Added | Removed |")
    lines.append("| --- | --- | --- | --- | --- |")
    for d in diffs:
        lines.append(
            f"| {esc_fn(d.field_name)} | {esc_fn(d.old_value)} | {esc_fn(d.new_value)} | "
            f"{esc_fn(d.added_items)} | {esc_fn(d.removed_items)} |"
        )
    lines.append("")


def _render_markdown_document(
    report: ChangeReport,
    options: RenderOptions,
    *,
    known_sids: Sequence[str] | None = None,
) -> str:
    """Render `report` into a standalone Markdown document (`str`)."""
    norm_sids = _normalize_known_sids(known_sids)
    md_fmt = _make_md_formatter(known_sids=norm_sids)
    esc = md_fmt.esc

    def _esc_code(v: Any) -> str:
        return _esc_md_code(v, known_sids=norm_sids)

    eff_title_raw, eff_headers = _prepare_report_header(report, options, known_sids=norm_sids)

    lines: list[str] = [
        f"# {render_safe_inline_markdown_md(eff_title_raw, known_sids=norm_sids)}",
        "",
        f"- **Generated At**: {esc(_format_dt_utc(report.generated_at))}",
        f"- **Format Version**: {report.format_version}",
        f"- **Sessions**: {len(report.sessions)}",
    ]
    for k, v in eff_headers.items():
        safe_k = esc(redact_sid(str(k), known_sids=norm_sids))
        safe_v = render_safe_inline_markdown_md(redact_sid(str(v), known_sids=norm_sids), known_sids=norm_sids)
        lines.append(f"- **{safe_k}**: {safe_v}")
    lines.append("")

    if options.include_warnings and report.warnings:
        lines.append("## Warnings")
        lines.append("")
        for w in report.warnings:
            ctx_bits = [b for b in (w.mgmt_name, w.domain, w.session_uid) if b]
            prefix = f"[{esc(':'.join(ctx_bits))}] " if ctx_bits else ""
            lines.append(f"- **{esc(w.code)}**: {prefix}{esc(w.message)}")
        lines.append("")

    for s in report.sessions:
        dom_str = s.domain_name or "default"
        lines.append(f"## Session: {esc(s.session_name or s.session_uid)} ({esc(s.mgmt_name)} / {esc(dom_str)})")
        lines.append("")
        lines.append(f"- **UID**: `{_esc_code(s.session_uid)}`")
        lines.append(f"- **Admin**: {esc(s.user_name or 'N/A')}")
        lines.append(f"- **State**: {esc(s.state)}")
        lines.append(f"- **Published**: {esc(_format_dt_utc(s.published_at))}")
        if s.description:
            lines.append(f"- **Description**: {esc(s.description)}")
        if s.rule_changes and s.numbering_basis:
            lines.append(f"- **Numbering Basis**: {esc(s.numbering_basis)}")
        lines.append("")

        if s.rule_changes:
            lines.append("### Rule Changes")
            lines.append("")
            lines.append(
                "| # | Status | Enabled | Layer / Section | Name | Source | Destination | Service | Action | Track | Comments |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
            for rc in s.rule_changes:
                cells = _render_rule_row_cells(
                    rc,
                    md_fmt,
                    nat_arrow="->",
                    render_action=lambda val, diff: _render_scalar_cell(val, diff, md_fmt),
                )
                layer_sec = esc(rc.layer_name or rc.package_name or rc.layer_uid)
                if rc.section_name:
                    sec_r = f" ({esc(rc.section_range)})" if rc.section_range else ""
                    layer_sec = f"{layer_sec} / {esc(rc.section_name)}{sec_r}"
                en_mark = cells.en_cell
                src, dst, svc, act = cells.src_str, cells.dst_str, cells.svc_str, cells.act_str
                track_md, name_md, comments_md = cells.track_str, cells.name_str, cells.comments_str
                lines.append(
                    f"| {esc(rc.rule_number or '—')} | {_operation_label_md(rc, esc)} | {en_mark} | "
                    f"{layer_sec} | {name_md} | {src} | {dst} | {svc} | {act} | {track_md} | {comments_md} |"
                )
            lines.append("")

            if options.include_field_diffs:
                for rc in s.rule_changes:
                    if rc.field_diffs:
                        _append_field_diffs_markdown(
                            lines,
                            f"#### Field Diffs for Rule #{esc(rc.rule_number or rc.uid)} ({esc(rc.name or rc.uid)})",
                            rc.field_diffs,
                            esc,
                        )

        if options.include_object_changes and s.object_changes:
            lines.append("### Object Changes")
            lines.append("")
            lines.append("| Status | Type | Name | UID | Details |")
            lines.append("| --- | --- | --- | --- | --- |")
            for oc in s.object_changes:
                op_lbl = "NEW" if oc.operation == "added" else ("DELETED" if oc.operation == "deleted" else "MODIFIED")
                oc_diffs_md: dict[str, FieldDiff] = (
                    {d.field_name.strip().lower(): d for d in oc.field_diffs} if oc.operation == "modified" else {}
                )
                oc_name_md, _ = _render_scalar_cell(oc.name, oc_diffs_md.get("name"), md_fmt)
                lines.append(
                    f"| {op_lbl} | {esc(oc.object_type)} | {oc_name_md} | "
                    f"`{_esc_code(oc.uid)}` | {_render_object_details(oc, md_fmt)} |"
                )
            lines.append("")
            if options.include_field_diffs:
                for oc in s.object_changes:
                    if oc.field_diffs:
                        _append_field_diffs_markdown(
                            lines,
                            f"#### Field Diffs for Object {esc(oc.name or oc.uid)} ({esc(oc.object_type)})",
                            oc.field_diffs,
                            esc,
                        )

    return "\n".join(lines)
