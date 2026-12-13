"""Landscape A4 PDF evidence rendering via ReportLab (`arodonata.reports._renderer_pdf`).

Renders a `ChangeReport` strictly offline into single-file Landscape A4 PDF bytes:
- SmartConsole color palette (`#253245` table headers, `#eee8aa` section banners,
  `NEW` / `DELETED` / `MODIFIED` / `MOVED` badges, inline diff chips).
- Deterministic multi-session pagination: each subsequent session starts on a new page,
  table headers repeat across page breaks (`repeatRows=1`), rows keep intact where
  possible while large multi-item cells split cleanly (`splitInRow=1`), and section
  banners stay paired with their first rule row (`NOSPLIT`).
- Automatic system Unicode TrueType font discovery with safe Type1 Helvetica fallback.
"""

from __future__ import annotations

import io
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from arodonata.core.errors import redact_sid
from arodonata.reports._renderer_formatting import (
    _ASCII_TRANSLITERATIONS,
    _CellFormatter,
    _format_dt_utc,
    _make_pdf_formatter,
    _prepare_pdf_text,
    _prepare_report_header,
    _render_object_details,
    _render_rule_row_cells,
    _render_scalar_cell,
    render_safe_inline_markdown_pdf,
)
from arodonata.reports.models import (
    ChangeReport,
    FieldDiff,
    RenderOptions,
    RuleChangeEntry,
    SessionChangeReport,
    _normalize_known_sids,
)

_PAGE_SIZE = landscape(A4)
_MARGIN_H = 10 * mm
_MARGIN_TOP = 10 * mm
_MARGIN_BOTTOM = 13 * mm
_USABLE_WIDTH = _PAGE_SIZE[0] - 2 * _MARGIN_H

_COLOR_HEADER_BG = colors.HexColor("#253245")
_COLOR_HEADER_BORDER = colors.HexColor("#37475e")
_COLOR_CELL_BORDER = colors.HexColor("#d1d5db")
_COLOR_SECTION_BG = colors.HexColor("#eee8aa")
_COLOR_SECTION_BORDER = colors.HexColor("#d4c87a")
_COLOR_NUM_BG = colors.HexColor("#f1f3f5")
_COLOR_META_BG = colors.HexColor("#f3f4f6")
_COLOR_META_BORDER = colors.HexColor("#e5e7eb")
_COLOR_BASIS_BG = colors.HexColor("#eff6ff")
_COLOR_BASIS_BORDER = colors.HexColor("#3b82f6")
_COLOR_WARN_BG = colors.HexColor("#fff7ed")
_COLOR_WARN_BORDER = colors.HexColor("#f97316")
_COLOR_DIFF_BG = colors.HexColor("#fffbeb")
_COLOR_TEXT = colors.HexColor("#1f2937")
_COLOR_MUTED = colors.HexColor("#4b5563")
_COLOR_HEADING = colors.HexColor("#111827")

_ = _ASCII_TRANSLITERATIONS  # re-exported compatibility symbol

_UNICODE_FONT_CANDIDATES: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "ArodonataDejaVu",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-BoldOblique.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ),
    (
        "ArodonataDejaVuTTF",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Oblique.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-BoldOblique.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    ),
    (
        "ArodonataLiberation",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ),
    (
        "ArodonataNoto",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Italic.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-BoldItalic.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
    ),
    (
        "ArodonataArialMac",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold Italic.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
    ),
    (
        "ArodonataArialWin",
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/ariali.ttf",
        "C:/Windows/Fonts/arialbi.ttf",
        "C:/Windows/Fonts/cour.ttf",
    ),
)


@dataclass(frozen=True)
class _PdfFontFamily:
    regular: str
    bold: str
    italic: str
    bold_italic: str
    mono: str
    is_unicode: bool
    unicode_symbols: bool


_BUILTIN_FONT_FAMILY = _PdfFontFamily(
    regular="Helvetica",
    bold="Helvetica-Bold",
    italic="Helvetica-Oblique",
    bold_italic="Helvetica-BoldOblique",
    mono="Courier",
    is_unicode=False,
    unicode_symbols=False,
)


def _register_ttf_if_needed(font_name: str, font_path: str) -> TTFont:
    if font_name in pdfmetrics.getRegisteredFontNames():
        registered = pdfmetrics.getFont(font_name)
        if isinstance(registered, TTFont):
            return registered
    tt_font = TTFont(font_name, font_path)
    pdfmetrics.registerFont(tt_font)
    return tt_font


@lru_cache(maxsize=1)
def _discover_unicode_font_family() -> _PdfFontFamily:
    for prefix, reg_p, bold_p, ital_p, bi_p, mono_p in _UNICODE_FONT_CANDIDATES:
        paths = (reg_p, bold_p, ital_p, bi_p, mono_p)
        if not all(Path(p).is_file() for p in paths):
            continue
        try:
            reg_name = f"{prefix}"
            bold_name = f"{prefix}-Bold"
            ital_name = f"{prefix}-Italic"
            bi_name = f"{prefix}-BoldItalic"
            mono_name = f"{prefix}-Mono"
            reg_font = _register_ttf_if_needed(reg_name, reg_p)
            bold_font = _register_ttf_if_needed(bold_name, bold_p)
            _register_ttf_if_needed(ital_name, ital_p)
            _register_ttf_if_needed(bi_name, bi_p)
            _register_ttf_if_needed(mono_name, mono_p)
            pdfmetrics.registerFontFamily(
                reg_name,
                normal=reg_name,
                bold=bold_name,
                italic=ital_name,
                boldItalic=bi_name,
            )
            has_symbols = all(
                ord(ch) in reg_font.face.charToGlyph and ord(ch) in bold_font.face.charToGlyph
                for ch in ("→", "✗", "✓", "▾", "●")
            )
            return _PdfFontFamily(
                regular=reg_name,
                bold=bold_name,
                italic=ital_name,
                bold_italic=bi_name,
                mono=mono_name,
                is_unicode=True,
                unicode_symbols=has_symbols,
            )
        except Exception:
            continue
    return _BUILTIN_FONT_FAMILY


def _resolve_pdf_fonts(*, force_builtin: bool = False) -> _PdfFontFamily:
    if force_builtin:
        return _BUILTIN_FONT_FAMILY
    return _discover_unicode_font_family()


@dataclass(frozen=True)
class _PdfStyles:
    h1: ParagraphStyle
    h2: ParagraphStyle
    h3: ParagraphStyle
    h4: ParagraphStyle
    meta: ParagraphStyle
    banner: ParagraphStyle
    warning: ParagraphStyle
    th: ParagraphStyle
    th_center: ParagraphStyle
    cell: ParagraphStyle
    cell_center: ParagraphStyle
    section_row: ParagraphStyle


def _build_styles(fonts: _PdfFontFamily) -> _PdfStyles:
    return _PdfStyles(
        h1=ParagraphStyle(
            "AroH1",
            fontName=fonts.bold,
            fontSize=14,
            leading=18,
            textColor=_COLOR_HEADING,
            spaceAfter=6,
        ),
        h2=ParagraphStyle(
            "AroH2",
            fontName=fonts.bold,
            fontSize=11.5,
            leading=15,
            textColor=_COLOR_HEADING,
            spaceBefore=4,
            spaceAfter=3,
            keepWithNext=True,
        ),
        h3=ParagraphStyle(
            "AroH3",
            fontName=fonts.bold,
            fontSize=9.5,
            leading=12.5,
            textColor=_COLOR_HEADING,
            spaceBefore=6,
            spaceAfter=4,
            keepWithNext=True,
        ),
        h4=ParagraphStyle(
            "AroH4",
            fontName=fonts.bold,
            fontSize=8.5,
            leading=11,
            textColor=_COLOR_HEADING,
            spaceBefore=5,
            spaceAfter=2,
            keepWithNext=True,
        ),
        meta=ParagraphStyle(
            "AroMeta",
            fontName=fonts.regular,
            fontSize=8,
            leading=11,
            textColor=_COLOR_MUTED,
        ),
        banner=ParagraphStyle(
            "AroBanner",
            fontName=fonts.regular,
            fontSize=8,
            leading=10.5,
            textColor=colors.HexColor("#1e40af"),
        ),
        warning=ParagraphStyle(
            "AroWarning",
            fontName=fonts.regular,
            fontSize=8,
            leading=10.5,
            textColor=_COLOR_TEXT,
        ),
        th=ParagraphStyle(
            "AroTh",
            fontName=fonts.bold,
            fontSize=7.5,
            leading=9.5,
            textColor=colors.white,
        ),
        th_center=ParagraphStyle(
            "AroThCenter",
            fontName=fonts.bold,
            fontSize=7.5,
            leading=9.5,
            textColor=colors.white,
            alignment=1,
        ),
        cell=ParagraphStyle(
            "AroCell",
            fontName=fonts.regular,
            fontSize=7.5,
            leading=9.5,
            textColor=_COLOR_TEXT,
        ),
        cell_center=ParagraphStyle(
            "AroCellCenter",
            fontName=fonts.regular,
            fontSize=7.5,
            leading=9.5,
            textColor=_COLOR_TEXT,
            alignment=1,
        ),
        section_row=ParagraphStyle(
            "AroSectionRow",
            fontName=fonts.bold,
            fontSize=8,
            leading=10.5,
            textColor=colors.HexColor("#262626"),
        ),
    )


class _NumberedCanvas(canvas.Canvas):
    """Two-pass canvas adding a muted footer with `Page X of Y` to every Landscape A4 page."""

    def __init__(
        self,
        *args: Any,
        footer_left: str = "",
        footer_font: str = "Helvetica",
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []
        self._footer_left = footer_left
        self._footer_font = footer_font

    def showPage(self) -> None:  # noqa: N802
        self._saved_page_states.append(dict(self.__dict__))
        cast(Any, super())._startPage()

    def save(self) -> None:
        total_pages = len(self._saved_page_states)
        for page_num, state in enumerate(self._saved_page_states, start=1):
            self.__dict__.update(state)
            self._draw_footer(page_num, total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, page_num: int, total_pages: int) -> None:
        page_w = _PAGE_SIZE[0]
        self.saveState()
        self.setStrokeColor(_COLOR_CELL_BORDER)
        self.setLineWidth(0.5)
        self.line(_MARGIN_H, 9 * mm, page_w - _MARGIN_H, 9 * mm)
        self.setFont(self._footer_font, 7.5)
        self.setFillColor(_COLOR_MUTED)
        self.drawString(_MARGIN_H, 5.5 * mm, self._footer_left)
        self.drawRightString(page_w - _MARGIN_H, 5.5 * mm, f"Page {page_num} of {total_pages}")
        self.restoreState()


def _p(xml_markup: str, style: ParagraphStyle, _fonts: _PdfFontFamily | None = None) -> Paragraph:
    return Paragraph(xml_markup, style)


def _badge_markup(label: str, *, bg: str, fg: str) -> str:
    return f'<font backColor="{bg}" color="{fg}"><b> {label} </b></font>'


def _operation_badge_pdf(rc: RuleChangeEntry, esc_fn: Callable[[Any], str]) -> str:
    badges: list[str] = []
    if rc.operation == "added":
        badges.append(_badge_markup("NEW", bg="#dcfce7", fg="#166534"))
    elif rc.operation == "deleted":
        badges.append(_badge_markup("DELETED", bg="#fee2e2", fg="#991b1b"))
    elif rc.operation == "moved":
        badges.append(_badge_markup("MOVED", bg="#e0e7ff", fg="#3730a3"))
    else:
        badges.append(_badge_markup("MODIFIED", bg="#fef9c3", fg="#854d0e"))

    if rc.moved and rc.operation != "moved":
        move_lbl = f"MOVED (from #{esc_fn(rc.old_rule_number)})" if rc.old_rule_number else "MOVED"
        badges.append(_badge_markup(move_lbl, bg="#e0e7ff", fg="#3730a3"))
    return " ".join(badges)


def _format_action_token_pdf(action_val: str, *, unicode_symbols: bool, esc_fn: Callable[[Any], str]) -> str:
    low = action_val.strip().lower()
    escaped = esc_fn(action_val)
    dot = "●" if unicode_symbols else "*"
    if low == "accept":
        return f'<font color="#16a34a"><b>{dot}</b></font> {escaped}'
    if low in ("drop", "reject"):
        return f'<font color="#dc2626"><b>{dot}</b></font> {escaped}'
    return escaped


def _render_action_cell_pdf(
    current_val: Any,
    diff: FieldDiff | None,
    pdf_fmt: _CellFormatter,
    *,
    unicode_symbols: bool,
) -> tuple[str, bool]:
    curr_str = str(current_val) if current_val is not None else ""
    if diff is None:
        return _format_action_token_pdf(curr_str, unicode_symbols=unicode_symbols, esc_fn=pdf_fmt.esc), False
    return _render_scalar_cell(curr_str, diff, pdf_fmt)


def _can_keep_field_diffs_together(diffs: Sequence[FieldDiff]) -> bool:
    """Keep small `FieldDiff` blocks together without risking single-page Landscape A4 overflow."""
    if len(diffs) > 8:
        return False
    total_chars = 0
    for d in diffs:
        if len(d.added_items) + len(d.removed_items) > 15:
            return False
        old_txt = "" if d.old_value is None else str(d.old_value)
        new_txt = "" if d.new_value is None else str(d.new_value)
        if old_txt.count("\n") > 3 or new_txt.count("\n") > 3:
            return False
        total_chars += (
            len(d.field_name)
            + len(old_txt)
            + len(new_txt)
            + sum(len(x) for x in d.added_items)
            + sum(len(x) for x in d.removed_items)
        )
        if total_chars > 800:
            return False
    return True


def _build_field_diffs_flowables(
    heading_xml: str,
    diffs: Sequence[FieldDiff],
    styles: _PdfStyles,
    fonts: _PdfFontFamily,
    pdf_fmt: _CellFormatter,
) -> list[Flowable]:
    esc = pdf_fmt.esc
    heading = _p(heading_xml, styles.h4, fonts)
    col_widths = [w * _USABLE_WIDTH for w in (0.14, 0.24, 0.24, 0.19, 0.19)]
    rows: list[list[Paragraph]] = [
        [
            _p("Field", styles.th, fonts),
            _p("Before", styles.th, fonts),
            _p("After", styles.th, fonts),
            _p("Added", styles.th, fonts),
            _p("Removed", styles.th, fonts),
        ]
    ]
    for d in diffs:
        rows.append(
            [
                _p(f'<font backColor="#fef08a">{esc(d.field_name)}</font>', styles.cell, fonts),
                _p(esc(d.old_value), styles.cell, fonts),
                _p(f'<font backColor="#fef08a">{esc(d.new_value)}</font>', styles.cell, fonts),
                _p(esc(d.added_items), styles.cell, fonts),
                _p(esc(d.removed_items), styles.cell, fonts),
            ]
        )
    table = Table(rows, colWidths=col_widths, repeatRows=1, splitByRow=1, splitInRow=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _COLOR_HEADER_BG),
                ("BACKGROUND", (0, 1), (-1, -1), _COLOR_DIFF_BG),
                ("GRID", (0, 0), (-1, 0), 0.5, _COLOR_HEADER_BORDER),
                ("GRID", (0, 1), (-1, -1), 0.5, _COLOR_CELL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    spacer = Spacer(1, 4)
    if _can_keep_field_diffs_together(diffs):
        return [KeepTogether([heading, table, spacer])]
    return [heading, table, spacer]


def _build_rule_changes_flowables(
    s: SessionChangeReport,
    options: RenderOptions,
    styles: _PdfStyles,
    fonts: _PdfFontFamily,
    pdf_fmt: _CellFormatter,
) -> list[Flowable]:
    esc = pdf_fmt.esc
    out: list[Flowable] = [_p("Rule Changes", styles.h3, fonts)]
    col_widths = [w * _USABLE_WIDTH for w in (0.045, 0.088, 0.048, 0.115, 0.164, 0.164, 0.144, 0.068, 0.064, 0.100)]
    rows: list[list[Paragraph]] = [
        [
            _p("No.", styles.th_center, fonts),
            _p("Status", styles.th, fonts),
            _p("Enabled", styles.th_center, fonts),
            _p("Name", styles.th, fonts),
            _p("Source", styles.th, fonts),
            _p("Destination", styles.th, fonts),
            _p("Services &amp; Applications", styles.th, fonts),
            _p("Action", styles.th, fonts),
            _p("Track", styles.th, fonts),
            _p("Comments", styles.th, fonts),
        ]
    ]
    style_cmds: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, 0), _COLOR_HEADER_BG),
        ("GRID", (0, 0), (-1, 0), 0.5, _COLOR_HEADER_BORDER),
        ("GRID", (0, 1), (-1, -1), 0.5, _COLOR_CELL_BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]

    last_section_key: tuple[str, str, str] | None = None
    arrow = "→" if fonts.unicode_symbols else "-&gt;"
    caret = "▾" if fonts.unicode_symbols else "&gt;"

    for rc in s.rule_changes:
        layer_label = rc.layer_name or rc.package_name or rc.layer_uid or "Policy"
        section_key = (layer_label, rc.section_name or "", rc.section_range or "")
        if section_key != last_section_key:
            sec_idx = len(rows)
            if rc.section_name:
                sec_r = f" ({esc(rc.section_range)})" if rc.section_range else ""
                sec_xml = f'{caret} {esc(rc.section_name)}{sec_r} <font color="#57534e">[{esc(layer_label)}]</font>'
            else:
                sec_xml = f"{caret} {esc(layer_label)}"
            empty_p = _p("", styles.section_row, fonts)
            rows.append([_p(sec_xml, styles.section_row, fonts)] + [empty_p] * 9)
            style_cmds.extend(
                [
                    ("SPAN", (0, sec_idx), (9, sec_idx)),
                    ("BACKGROUND", (0, sec_idx), (9, sec_idx), _COLOR_SECTION_BG),
                    ("LINEABOVE", (0, sec_idx), (9, sec_idx), 0.75, _COLOR_SECTION_BORDER),
                    ("LINEBELOW", (0, sec_idx), (9, sec_idx), 0.75, _COLOR_SECTION_BORDER),
                ]
            )
            last_section_key = section_key

        cells = _render_rule_row_cells(
            rc,
            pdf_fmt,
            nat_arrow=arrow,
            render_action=lambda val, diff: _render_action_cell_pdf(
                val, diff, pdf_fmt, unicode_symbols=fonts.unicode_symbols
            ),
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

        def _hl(cell_xml: str, is_annotated: bool, *field_names: str, _cf: set[str] = changed_f) -> str:
            if not is_annotated and any(fn in _cf for fn in field_names):
                return f'<font backColor="#fef08a">{cell_xml}</font>'
            return cell_xml

        row_idx = len(rows)
        rows.append(
            [
                _p(esc(rc.rule_number or "—"), styles.cell_center, fonts),
                _p(_operation_badge_pdf(rc, esc), styles.cell, fonts),
                _p(_hl(en_cell, en_ann, "enabled"), styles.cell_center, fonts),
                _p(_hl(name_str, name_ann, "name"), styles.cell, fonts),
                _p(
                    _hl(src_str, src_ann, "source", "source-negate", "original-source", "translated-source"),
                    styles.cell,
                    fonts,
                ),
                _p(
                    _hl(
                        dst_str,
                        dst_ann,
                        "destination",
                        "destination-negate",
                        "original-destination",
                        "translated-destination",
                    ),
                    styles.cell,
                    fonts,
                ),
                _p(
                    _hl(svc_str, svc_ann, "service", "service-negate", "original-service", "translated-service"),
                    styles.cell,
                    fonts,
                ),
                _p(_hl(act_str, act_ann, "action", "method"), styles.cell, fonts),
                _p(_hl(track_str, track_ann, "track"), styles.cell, fonts),
                _p(_hl(comments_str, comments_ann, "comments"), styles.cell, fonts),
            ]
        )
        style_cmds.append(("BACKGROUND", (0, row_idx), (0, row_idx), _COLOR_NUM_BG))

    table = Table(rows, colWidths=col_widths, repeatRows=1, splitByRow=1, splitInRow=1)
    table.setStyle(TableStyle(style_cmds))
    out.append(table)
    out.append(Spacer(1, 6))

    if options.include_field_diffs:
        for rc in s.rule_changes:
            if rc.field_diffs:
                heading_xml = f"Field Diffs for Rule #{esc(rc.rule_number or rc.uid)} ({esc(rc.name or rc.uid)})"
                out.extend(_build_field_diffs_flowables(heading_xml, rc.field_diffs, styles, fonts, pdf_fmt))
    return out


def _build_object_changes_flowables(
    s: SessionChangeReport,
    options: RenderOptions,
    styles: _PdfStyles,
    fonts: _PdfFontFamily,
    pdf_fmt: _CellFormatter,
) -> list[Flowable]:
    esc = pdf_fmt.esc
    out: list[Flowable] = [_p("Object Changes", styles.h3, fonts)]
    col_widths = [w * _USABLE_WIDTH for w in (0.09, 0.12, 0.17, 0.22, 0.40)]
    rows: list[list[Paragraph]] = [
        [
            _p("Status", styles.th, fonts),
            _p("Type", styles.th, fonts),
            _p("Name", styles.th, fonts),
            _p("UID", styles.th, fonts),
            _p("Details", styles.th, fonts),
        ]
    ]
    for oc in s.object_changes:
        if oc.operation == "added":
            op_badge = _badge_markup("NEW", bg="#dcfce7", fg="#166534")
        elif oc.operation == "deleted":
            op_badge = _badge_markup("DELETED", bg="#fee2e2", fg="#991b1b")
        else:
            op_badge = _badge_markup("MODIFIED", bg="#fef9c3", fg="#854d0e")
        oc_diffs_map: dict[str, FieldDiff] = (
            {d.field_name.strip().lower(): d for d in oc.field_diffs} if oc.operation == "modified" else {}
        )
        oc_name_xml, _ = _render_scalar_cell(oc.name, oc_diffs_map.get("name"), pdf_fmt)
        rows.append(
            [
                _p(op_badge, styles.cell, fonts),
                _p(esc(oc.object_type), styles.cell, fonts),
                _p(oc_name_xml, styles.cell, fonts),
                _p(
                    f'<font name="{esc(fonts.mono)}" backColor="#f3f4f6">{esc(oc.uid)}</font>',
                    styles.cell,
                    fonts,
                ),
                _p(_render_object_details(oc, pdf_fmt), styles.cell, fonts),
            ]
        )
    table = Table(rows, colWidths=col_widths, repeatRows=1, splitByRow=1, splitInRow=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _COLOR_HEADER_BG),
                ("GRID", (0, 0), (-1, 0), 0.5, _COLOR_HEADER_BORDER),
                ("GRID", (0, 1), (-1, -1), 0.5, _COLOR_CELL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    out.append(table)
    out.append(Spacer(1, 6))

    if options.include_field_diffs:
        for oc in s.object_changes:
            if oc.field_diffs:
                heading_xml = f"Field Diffs for Object {esc(oc.name or oc.uid)} ({esc(oc.object_type)})"
                out.extend(_build_field_diffs_flowables(heading_xml, oc.field_diffs, styles, fonts, pdf_fmt))
    return out


def _render_session_flowables(
    s: SessionChangeReport,
    options: RenderOptions,
    styles: _PdfStyles,
    fonts: _PdfFontFamily,
    pdf_fmt: _CellFormatter,
) -> list[Flowable]:
    esc = pdf_fmt.esc
    dom_str = s.domain_name or "default"
    out: list[Flowable] = [
        _p(
            f"Session: {esc(s.session_name or s.session_uid)} ({esc(s.mgmt_name)} / {esc(dom_str)})",
            styles.h2,
            fonts,
        )
    ]
    meta_parts = [
        f'<b>UID:</b> <font name="{esc(fonts.mono)}" backColor="#f3f4f6">{esc(s.session_uid)}</font>',
        f"<b>Admin:</b> {esc(s.user_name or 'N/A')}",
        f"<b>State:</b> {esc(s.state)}",
        f"<b>Published:</b> {esc(_format_dt_utc(s.published_at))}",
    ]
    meta_xml = " | ".join(meta_parts)
    if s.description:
        meta_xml += f"<br/><b>Description:</b> {esc(s.description)}"
    out.append(_p(meta_xml, styles.meta, fonts))
    out.append(Spacer(1, 4))

    if s.rule_changes and s.numbering_basis:
        banner_tbl = Table(
            [[_p(esc(s.numbering_basis), styles.banner, fonts)]],
            colWidths=[_USABLE_WIDTH],
            splitByRow=1,
            splitInRow=1,
        )
        banner_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), _COLOR_BASIS_BG),
                    ("LINEBEFORE", (0, 0), (0, -1), 3, _COLOR_BASIS_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        out.append(banner_tbl)
        out.append(Spacer(1, 5))

    if s.rule_changes:
        out.extend(_build_rule_changes_flowables(s, options, styles, fonts, pdf_fmt))
    if options.include_object_changes and s.object_changes:
        out.extend(_build_object_changes_flowables(s, options, styles, fonts, pdf_fmt))
    return out


def _render_pdf_document(
    report: ChangeReport,
    options: RenderOptions,
    *,
    force_builtin_fonts: bool = False,
    known_sids: Sequence[str] | None = None,
) -> bytes:
    """Render `report` strictly offline into Landscape A4 PDF bytes using ReportLab."""
    norm_sids = _normalize_known_sids(known_sids)
    fonts = _resolve_pdf_fonts(force_builtin=force_builtin_fonts)
    styles = _build_styles(fonts)
    pdf_fmt = _make_pdf_formatter(
        is_unicode=fonts.is_unicode,
        unicode_symbols=fonts.unicode_symbols,
        known_sids=norm_sids,
    )
    esc = pdf_fmt.esc

    eff_title_raw, eff_headers = _prepare_report_header(report, options, known_sids=norm_sids)

    story: list[Flowable] = [
        _p(
            render_safe_inline_markdown_pdf(
                eff_title_raw,
                mono_font=fonts.mono,
                is_unicode=fonts.is_unicode,
                unicode_symbols=fonts.unicode_symbols,
                known_sids=norm_sids,
            ),
            styles.h1,
            fonts,
        )
    ]

    meta_items: list[str] = [
        f"<b>Generated At:</b> {esc(_format_dt_utc(report.generated_at))}",
        f"<b>Format Version:</b> {esc(report.format_version)}",
        f"<b>Sessions:</b> {len(report.sessions)}",
    ]
    for k, v in eff_headers.items():
        safe_k = esc(redact_sid(str(k), known_sids=norm_sids))
        safe_v = render_safe_inline_markdown_pdf(
            redact_sid(str(v), known_sids=norm_sids),
            mono_font=fonts.mono,
            is_unicode=fonts.is_unicode,
            unicode_symbols=fonts.unicode_symbols,
            known_sids=norm_sids,
        )
        meta_items.append(f"<b>{safe_k}:</b> {safe_v}")

    cols = 3
    meta_rows: list[list[Paragraph]] = []
    for i in range(0, len(meta_items), cols):
        chunk = [_p(item, styles.meta, fonts) for item in meta_items[i : i + cols]]
        while len(chunk) < cols:
            chunk.append(_p("", styles.meta, fonts))
        meta_rows.append(chunk)
    meta_tbl = Table(meta_rows, colWidths=[_USABLE_WIDTH / cols] * cols, splitByRow=1, splitInRow=1)
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _COLOR_META_BG),
                ("BOX", (0, 0), (-1, -1), 0.5, _COLOR_META_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 8))

    if options.include_warnings and report.warnings:
        bullet = "•" if fonts.unicode_symbols else "-"
        warn_rows: list[list[Paragraph]] = [[_p("<b>Warnings</b>", styles.warning, fonts)]]
        for w in report.warnings:
            ctx_bits = [b for b in (w.mgmt_name, w.domain, w.session_uid) if b]
            prefix = f"[{esc(':'.join(ctx_bits))}] " if ctx_bits else ""
            warn_rows.append([_p(f"{bullet} <b>{esc(w.code)}</b>: {prefix}{esc(w.message)}", styles.warning, fonts)])
        warn_tbl = Table(warn_rows, colWidths=[_USABLE_WIDTH], splitByRow=1, splitInRow=1)
        warn_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), _COLOR_WARN_BG),
                    ("LINEBEFORE", (0, 0), (0, -1), 3, _COLOR_WARN_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("TOPPADDING", (0, 0), (-1, 0), 5),
                    ("BOTTOMPADDING", (0, -1), (-1, -1), 5),
                ]
            )
        )
        story.append(warn_tbl)
        story.append(Spacer(1, 8))

    for idx, sess in enumerate(report.sessions):
        if idx > 0:
            story.append(PageBreak())
        story.extend(_render_session_flowables(sess, options, styles, fonts, pdf_fmt))

    clean_title = (
        _prepare_pdf_text(
            redact_sid(eff_title_raw, known_sids=norm_sids),
            is_unicode=fonts.is_unicode,
            unicode_symbols=fonts.unicode_symbols,
        )
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
    )
    gen_str = _format_dt_utc(report.generated_at)
    footer_title = clean_title if len(clean_title) <= 80 else f"{clean_title[:77]}..."
    footer_left = (
        _prepare_pdf_text(
            f"{footer_title} | Generated: {gen_str}",
            is_unicode=fonts.is_unicode,
            unicode_symbols=fonts.unicode_symbols,
        )
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=_PAGE_SIZE,
        leftMargin=_MARGIN_H,
        rightMargin=_MARGIN_H,
        topMargin=_MARGIN_TOP,
        bottomMargin=_MARGIN_BOTTOM,
        title=clean_title,
        author="Arodonata",
        subject="Check Point Policy Change Report",
    )
    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _NumberedCanvas(
            *args,
            footer_left=footer_left,
            footer_font=fonts.regular,
            **kwargs,
        ),
    )
    return buf.getvalue()
