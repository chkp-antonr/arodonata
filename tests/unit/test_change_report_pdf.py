"""Unit tests for offline Landscape A4 PDF change report rendering (`arodonata.reports._renderer_pdf`)."""

from __future__ import annotations

import io
from datetime import UTC, datetime
from typing import Any

import pytest
from pypdf import PdfReader

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.errors import UnsupportedFormat
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.cpcrud.models import FieldChange, Outcome, Plan, PlannedAction
from arodonata.reports import (
    SUPPORTED_REPORT_FORMATS,
    ChangeReport,
    FieldDiff,
    ObjectChangeEntry,
    RenderOptions,
    ReportWarning,
    RuleChangeEntry,
    SessionChangeReport,
    SessionScope,
    build_change_report,
    build_change_report_from_plan,
    render_change_report,
)
from arodonata.reports import _renderer_pdf as pdf_mod
from arodonata.reports._renderer_formatting import _esc_pdf, render_safe_inline_markdown_pdf


def _extract_pages_text(pdf_bytes: bytes) -> tuple[PdfReader, list[str]]:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    pages_text = [page.extract_text() or "" for page in reader.pages]
    return reader, pages_text


def _sample_multi_session_report() -> ChangeReport:
    long_sources = [f"host_src_{idx:03d}" for idx in range(65)]
    many_diffs = [
        FieldDiff(
            field_name=f"attr_{idx}",
            old_value=f"old_{idx}",
            new_value=f"new_{idx}",
        )
        for idx in range(14)
    ]

    sess1 = SessionChangeReport(
        mgmt_name="mds-prod",
        domain_name="DomainA",
        session_uid="sess-a-001",
        session_name="RITM-1001 DomainA",
        description="Security policy update for DomainA",
        user_name="secops_admin",
        state="published",
        published_at=datetime(2026, 12, 10, 10, 30, 0, tzinfo=UTC),
        numbering_basis="Numbering from cached rulebase snapshot",
        numbering_source="cache",
        rule_changes=[
            RuleChangeEntry(
                uid="r-new-1",
                name="Allow Web Ingress",
                operation="added",
                rulebase_type="access",
                layer_uid="lay-1",
                layer_name="Standard Network",
                section_name="External DMZ",
                section_range="1-2",
                rule_number="1",
                enabled=True,
                action="Accept",
                source=["net_dmz"],
                destination=["srv_web"],
                service=["https"],
                track="Log",
                comments="New HTTPS access rule",
            ),
            RuleChangeEntry(
                uid="r-mod-2",
                name="Modified Legacy Rule",
                operation="modified",
                rulebase_type="access",
                layer_uid="lay-1",
                layer_name="Standard Network",
                section_name="External DMZ",
                section_range="1-2",
                rule_number="2",
                old_rule_number="4",
                moved=True,
                enabled=False,
                action="Drop",
                source=long_sources,
                destination=["srv_db"],
                service=["ssh"],
                source_negate=True,
                track="None",
                comments="Disabled and moved rule",
                field_diffs=[
                    FieldDiff(field_name="enabled", old_value=True, new_value=False),
                    FieldDiff(field_name="action", old_value="Accept", new_value="Drop"),
                    FieldDiff(
                        field_name="source",
                        old_value=["host_old"],
                        new_value=long_sources,
                        added_items=["host_src_000"],
                        removed_items=["host_old"],
                    ),
                    *many_diffs,
                ],
            ),
            RuleChangeEntry(
                uid="r-nat-3",
                name="DMZ Outbound NAT",
                operation="moved",
                rulebase_type="nat",
                layer_uid="lay-nat",
                layer_name="Standard NAT",
                rule_number="1",
                method="hide",
                original_source="net_internal",
                translated_source="gw_ext_ip",
                original_destination="Any",
                translated_destination="Original",
                original_service="Any",
                translated_service="Original",
                track="Log",
                comments="NAT hide rule",
            ),
            RuleChangeEntry(
                uid="r-del-4",
                name="Obsolete Rule",
                operation="deleted",
                rulebase_type="access",
                layer_uid="lay-2",
                layer_name="Cleanup Layer",
                rule_number="9",
                enabled=True,
                action="Reject",
                source=["Any"],
                destination=["Any"],
                service=["telnet"],
                comments="Removed telnet",
            ),
        ],
        object_changes=[
            ObjectChangeEntry(
                uid="obj-host-1",
                name="srv_web",
                object_type="host",
                operation="added",
                summary="ipv4-address=198.51.100.10",
                summary_fields={"ipv4-address": "198.51.100.10"},
            ),
            ObjectChangeEntry(
                uid="obj-grp-2",
                name="grp_dmz",
                object_type="group",
                operation="modified",
                summary="members=[srv_web]",
                summary_fields={"members": ["srv_web"]},
                field_diffs=[
                    FieldDiff(
                        field_name="members",
                        added_items=["srv_web"],
                        removed_items=["srv_old"],
                    )
                ],
            ),
            ObjectChangeEntry(
                uid="obj-del-3",
                name="srv_old",
                object_type="host",
                operation="deleted",
                summary="ipv4-address=198.51.100.99",
                summary_fields={"ipv4-address": "198.51.100.99"},
            ),
        ],
    )

    sess2 = SessionChangeReport(
        mgmt_name="mds-prod",
        domain_name="DomainB",
        session_uid="sess-b-002",
        session_name="RITM-1002 DomainB",
        user_name="netops",
        state="open",
        numbering_source="not_applicable",
        numbering_basis="",
        object_changes=[
            ObjectChangeEntry(
                uid="obj-b-1",
                name="net_branch_b",
                object_type="network",
                operation="added",
                summary="subnet4=10.20.0.0/16",
                summary_fields={"subnet4": "10.20.0.0", "mask-length4": 16},
            )
        ],
    )

    return ChangeReport(
        generated_at=datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC),
        title="Default Title",
        header_fields={"Env": "Prod"},
        sessions=[sess1, sess2],
        warnings=[
            ReportWarning(
                code="names_unresolved",
                message="Resolved 200/205 UIDs",
                mgmt_name="mds-prod",
                domain="DomainA",
                session_uid="sess-a-001",
            )
        ],
    )


@pytest.mark.spec("SCN-REPORT-013-1")
def test_pdf_landscape_a4_multidomain_layout_and_overflow() -> None:
    """Verify Landscape A4 PDF output, bundle accessors, per-session pagination, and large-cell splitting."""
    report = _sample_multi_session_report()
    options = RenderOptions(
        title="Evidence for **RITM-1001** — *Multi-Domain*",
        header_fields={
            "Ticket": "[CHG-42](https://tickets.corp.local/CHG-42)",
            "Owner": "`secops`",
            "Scope": "DomainA & DomainB",
        },
    )

    bundle = render_change_report(report, formats=["PDF"], options=options)
    assert "pdf" in SUPPORTED_REPORT_FORMATS
    assert bundle.pdf is not None
    assert bundle.pdf.startswith(b"%PDF-")
    assert "pdf" in bundle
    assert bundle["pdf"] == bundle.pdf
    assert bundle.html is None
    assert bundle.markdown is None
    assert bundle.json_text is None
    assert "html" not in bundle

    reader, pages_text = _extract_pages_text(bundle.pdf)
    assert len(reader.pages) >= 2
    for page in reader.pages:
        assert abs(float(page.mediabox.width) - 841.89) < 1.0
        assert abs(float(page.mediabox.height) - 595.28) < 1.0

    full_text = "\n".join(pages_text)
    assert "RITM-1001" in full_text
    assert "CHG-42" in full_text
    assert "secops" in full_text
    assert "RITM-1001 DomainA" in pages_text[0]
    assert "Allow Web Ingress" in full_text
    assert "Modified Legacy Rule" in full_text
    assert "host_src_064" in full_text
    assert "DMZ Outbound NAT" in full_text
    assert "Obsolete Rule" in full_text
    assert "NEW" in full_text
    assert "DELETED" in full_text
    assert "MOVED" in full_text
    assert "srv_web" in full_text
    assert "names_unresolved" in full_text
    assert f"Page 1 of {len(reader.pages)}" in pages_text[0]

    # Second session MUST start on a later page than Session 1 (never on page 0)
    sess2_pages = [idx for idx, txt in enumerate(pages_text) if "RITM-1002 DomainB" in txt]
    assert sess2_pages
    assert sess2_pages[0] > 0
    # Object-only Session 2 omits numbering basis banner
    assert "Numbering from cached rulebase snapshot" not in pages_text[sess2_pages[0]]

    # Empty sessions report renders cleanly to a single Landscape A4 page
    empty_bundle = render_change_report(
        ChangeReport(title="Empty Scope Report"),
        formats=("pdf",),
        options=RenderOptions(title="A" * 100),
    )
    assert empty_bundle.pdf is not None
    empty_reader, empty_pages = _extract_pages_text(empty_bundle.pdf)
    assert len(empty_reader.pages) == 1
    assert "Page 1 of 1" in empty_pages[0]

    # Options toggling field diffs, object changes, and warnings off
    minimal_opts = RenderOptions(
        title="Minimal PDF",
        include_field_diffs=False,
        include_object_changes=False,
        include_warnings=False,
    )
    minimal_bundle = render_change_report(report, formats=("pdf",), options=minimal_opts)
    assert minimal_bundle.pdf is not None
    _, min_pages = _extract_pages_text(minimal_bundle.pdf)
    min_text = "\n".join(min_pages)
    assert "Field Diffs" not in min_text
    assert "Object Changes" not in min_text
    assert "names_unresolved" not in min_text


@pytest.mark.spec("SCN-REPORT-013-2")
def test_pdf_xml_escaping_sid_redaction_and_unicode_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify strict XML escaping, SID redaction, Unicode TTF rendering, and Helvetica fallback."""
    secret_sid = "sid=secret_pdf_token_998877"
    report = ChangeReport(
        title=f"Title <script>alert(1)</script> & {secret_sid}",
        header_fields={
            "X-chkp-sid": "secret_header_token",
            "Link": "[bad](javascript:alert(1))",
            "Beacon": "![img](https://evil.invalid/track.png)",
            "Note": "A & B <font color='red'>raw</font> \r\nLine2",
        },
        sessions=[
            SessionChangeReport(
                mgmt_name="mds1",
                domain_name="Corp",
                session_uid="s-sec-1",
                session_name="Кириллица & <xml>",
                description="Проверка кириллицы\nвторая строка",
                user_name="admin",
                state="published",
                rule_changes=[
                    RuleChangeEntry(
                        uid="r-sec-1",
                        name="Правило & <tag>",
                        operation="modified",
                        layer_name="Standard",
                        rule_number="1",
                        enabled=False,
                        action="Ask",
                        source=["host_1", "host_2"],
                        destination=["Any"],
                        service=["https"],
                        track="Log",
                        comments=f"Комментарий <xml> {secret_sid}",
                        field_diffs=[
                            FieldDiff(
                                field_name="comments",
                                old_value="старое & <old>",
                                new_value="новое & <new>",
                            ),
                            FieldDiff(
                                field_name="enabled",
                                old_value=True,
                                new_value=False,
                            ),
                            FieldDiff(
                                field_name="source-negate",
                                old_value=False,
                                new_value=True,
                            ),
                        ],
                    )
                ],
            )
        ],
    )
    opts = RenderOptions(
        title=f"Safe **Corp** & <script> {secret_sid}",
        header_fields={
            "X-chkp-sid": "must_be_redacted",
            "BadLink": "[click](javascript:alert(1))",
            "GoodLink": "[ticket](https://tickets.corp.local/123)",
        },
    )

    # Inline formatter unit assertions
    assert _esc_pdf(None) == ""
    assert _esc_pdf(["a", "b"]) == "a, b"
    assert render_safe_inline_markdown_pdf("") == ""
    safe_inline = render_safe_inline_markdown_pdf(
        "Text `a&b` **bold** *it* [x](javascript:alert(1)) ![b](https://x/y.png)"
    )
    assert "<b>bold</b>" in safe_inline
    assert "<i>it</i>" in safe_inline
    assert "a&amp;b" in safe_inline
    assert "href=" not in safe_inline

    # 1. Default system font resolution path
    unicode_bundle = render_change_report(report, formats=("pdf",), options=opts)
    assert unicode_bundle.pdf is not None
    assert b"secret_pdf_token_998877" not in unicode_bundle.pdf
    assert b"secret_header_token" not in unicode_bundle.pdf
    assert b"must_be_redacted" not in unicode_bundle.pdf
    _, u_pages = _extract_pages_text(unicode_bundle.pdf)
    u_text = "\n".join(u_pages)
    assert "secret_pdf_token_998877" not in u_text
    assert "must_be_redacted" not in u_text
    assert "<script>" in u_text
    assert "tickets.corp.local/123" in u_text or "ticket" in u_text

    # 2. Explicit builtin Helvetica fallback path (exercises non-Unicode and ASCII transliterations)
    fallback_pdf = pdf_mod._render_pdf_document(report, opts, force_builtin_fonts=True)
    assert fallback_pdf.startswith(b"%PDF-")
    assert b"secret_pdf_token_998877" not in fallback_pdf
    _, fb_pages = _extract_pages_text(fallback_pdf)
    fb_text = "\n".join(fb_pages)
    assert "YES -> NO" in fb_text
    assert "<script>" in fb_text

    # 3. Simulated minimal container with zero system TTFs available
    pdf_mod._discover_unicode_font_family.cache_clear()
    try:
        monkeypatch.setattr(pdf_mod, "_UNICODE_FONT_CANDIDATES", ())
        discovered = pdf_mod._resolve_pdf_fonts(force_builtin=False)
        assert discovered == pdf_mod._BUILTIN_FONT_FAMILY
    finally:
        pdf_mod._discover_unicode_font_family.cache_clear()


class _MiniPdfApi:
    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = False,
        timeout: float | None = None,
    ) -> ApiCallResult:
        if command == "show-session":
            return ApiCallResult(
                success=True,
                command=command,
                data={"uid": "s-live-1", "name": "Live Sess", "state": "published", "user-name": "ops"},
            )
        if command == "show-changes":
            return ApiCallResult(
                success=True,
                command=command,
                data={
                    "tasks": [
                        {
                            "task-details": [
                                {
                                    "operations": {
                                        "added-objects": [
                                            {
                                                "uid": "h-1",
                                                "name": "web_01",
                                                "type": "host",
                                                "new-object": {
                                                    "uid": "h-1",
                                                    "name": "web_01",
                                                    "ipv4-address": "10.1.1.10",
                                                },
                                            }
                                        ]
                                    }
                                }
                            ]
                        }
                    ]
                },
            )
        return ApiCallResult(success=True, command=command, data={})

    async def query(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        limit: int = 500,
    ) -> ApiQueryResult:
        return ApiQueryResult(success=True, command=command, total=0, objects=[])


@pytest.mark.spec("SCN-REPORT-013-3")
@pytest.mark.asyncio
async def test_pdf_dry_run_plan_json_roundtrip_default_formats_and_errors() -> None:
    """Verify dry-run Plan PDF, JSON round-trip, default formats unchanged, and UnsupportedFormat."""
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="add",
                object_type="host",
                name="app_host_1",
                outcome=Outcome.CREATE,
                payload={"ipv4-address": "10.0.0.10", "comments": "App server"},
            ),
            PlannedAction(
                action_id="a2",
                mgmt_name="mds1",
                domain_name="Corp",
                operation="set",
                object_type="access-rule",
                name="Allow App",
                layer="Network",
                outcome=Outcome.UPDATE,
                desired_spec={"rule_number": "2.1", "layer": "Network"},
                payload={"source": {"add": ["app_host_1"]}, "comments": "Updated comment"},
                field_changes=[
                    FieldChange(field="comments", before="Old", after="Updated comment"),
                ],
            ),
        ]
    )
    dry_report = build_change_report_from_plan(plan, title="Dry Run Preview", header_fields={"Env": "Stage"})

    # Default formats leave pdf=None
    default_bundle = render_change_report(dry_report)
    assert default_bundle.pdf is None
    assert "pdf" not in default_bundle
    with pytest.raises(KeyError):
        _ = default_bundle["pdf"]
    assert 123 not in default_bundle  # type: ignore[operator]

    # Explicit pdf renders offline from dry-run plan and JSON round-trip
    dry_pdf_bundle = render_change_report(dry_report, formats=("pdf",))
    assert dry_pdf_bundle.pdf is not None
    assert dry_pdf_bundle.pdf.startswith(b"%PDF-")

    json_bundle = render_change_report(dry_report, formats=("json",))
    assert json_bundle.json_text is not None
    reloaded = ChangeReport.model_validate_json(json_bundle.json_text)
    roundtrip_pdf_bundle = render_change_report(reloaded, formats=("pdf",))
    assert roundtrip_pdf_bundle.pdf is not None
    _, rt_pages = _extract_pages_text(roundtrip_pdf_bundle.pdf)
    rt_text = "\n".join(rt_pages)
    assert "Dry Run Preview" in rt_text
    assert "app_host_1" in rt_text
    assert "Allow App" in rt_text

    # Unrecognized formats still raise UnsupportedFormat
    with pytest.raises(UnsupportedFormat):
        render_change_report(dry_report, formats=("docx",))

    # End-to-end build_change_report(..., formats=["pdf"])
    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        built = await build_change_report(
            _MiniPdfApi(),
            cache,
            [SessionScope(mgmt_name="mds1", domain="Corp", session_uids=["s-live-1"])],
            formats=("pdf",),
        )
        assert built.pdf is not None
        assert "pdf" in built
        _, built_pages = _extract_pages_text(built.pdf)
        built_text = "\n".join(built_pages)
        assert "web_01" in built_text
    finally:
        await db.close()


@pytest.mark.spec("SCN-REPORT-014-1")
def test_pdf_large_first_rule_and_many_warnings_paginate_without_layout_error() -> None:
    """SCN-REPORT-014-1 (DA-005, DA-011): 120-host section-first rule, 80+ warnings, and bullet transliteration fit cleanly."""
    from arodonata.reports._renderer_pdf import _render_pdf_document
    from arodonata.reports.models import ReportWarning

    many_hosts = [f"Host_Internal_Segment_Prod_{i:03d}" for i in range(120)]
    many_warnings = [
        ReportWarning(
            code="changes_fetch_failed",
            mgmt_name="mds1",
            domain="Corp",
            session_uid=f"sess-w-{i:03d}",
            message=f"Transient warning #{i:03d} while inspecting session details.",
        )
        for i in range(85)
    ]
    report = ChangeReport(
        title="Large PDF Pagination Test",
        warnings=many_warnings,
        sessions=[
            SessionChangeReport(
                session_uid="sess-large-1",
                session_name="Large_Policy_Change",
                mgmt_name="mds1",
                domain_name="Corp",
                state="published",
                user_name="ops",
                published_at=datetime(2026, 12, 11, 10, 0, tzinfo=UTC),
                numbering_basis="Published numbering",
                rule_changes=[
                    RuleChangeEntry(
                        uid="r-huge-first",
                        operation="added",
                        rule_number="1",
                        name="HugeFirstRuleInSection",
                        section_name="Giant Section",
                        section_range="1-1",
                        layer_name="Network",
                        rulebase_type="access",
                        source=many_hosts,
                        destination=["Any"],
                        service=["Any"],
                        action="Accept",
                        track="Log",
                    )
                ],
            )
        ],
    )
    pdf_bytes = render_change_report(report, formats=("pdf",)).pdf
    assert pdf_bytes is not None and pdf_bytes.startswith(b"%PDF-")
    _, pages_text = _extract_pages_text(pdf_bytes)
    assert len(pages_text) >= 2
    full_text = "\n".join(pages_text)
    assert "Host_Internal_Segment_Prod_119" in full_text.replace("\n", "")
    assert "Transient warning #084" in full_text

    # Builtin Type1 Helvetica fallback must transliterate bullet U+2022 to '-' rather than black box
    builtin_bytes = _render_pdf_document(report, RenderOptions(), force_builtin_fonts=True)
    assert builtin_bytes.startswith(b"%PDF-")
    _, builtin_pages = _extract_pages_text(builtin_bytes)
    builtin_text = "\n".join(builtin_pages)
    assert "\u2022" not in builtin_text
    assert "- changes_fetch_failed:" in builtin_text


@pytest.mark.spec("SCN-REPORT-016-1")
def test_pdf_pre_escape_transliteration_keep_together_guard_and_footer_newlines() -> None:
    """SCN-REPORT-016-1: transliteration runs pre-XML, oversized FieldDiff skips KeepTogether, footer strips CR/LF."""
    # 1. Pre-escape transliteration keeps <a href="..."> intact under unicode_symbols=False
    link_xml = render_safe_inline_markdown_pdf(
        "[▾ Go →](https://example.test/x?a=1&b=2)",
        is_unicode=False,
        unicode_symbols=False,
    )
    assert '<a href="https://example.test/x?a=1&amp;b=2"' in link_xml
    assert "&gt; Go -&gt;" in link_xml

    # 2. Single 150-item FieldDiff + multiline title/footer renders cleanly under force_builtin_fonts=True
    big_items = [f"Host_Item_{i:03d}" for i in range(150)]
    rep = ChangeReport(
        title="Line1\r\nLine2 ▾ → [safe](https://example.test)",
        sessions=[
            SessionChangeReport(
                session_uid="sess-kt-1",
                mgmt_name="mds1",
                domain_name="Corp",
                rule_changes=[
                    RuleChangeEntry(
                        uid="r-kt-1",
                        name="Rule_KT",
                        operation="modified",
                        rule_number="1",
                        source=big_items,
                        field_diffs=[
                            FieldDiff(
                                field_name="source",
                                old_value=["Any"],
                                new_value=big_items,
                                added_items=big_items,
                            )
                        ],
                    )
                ],
            )
        ],
    )
    opts = RenderOptions(title="Title\r\nWith\rNewlines ▾ → [docs](https://example.test/a?x=1&y=2)")
    pdf_bytes = pdf_mod._render_pdf_document(rep, opts, force_builtin_fonts=True)
    assert pdf_bytes.startswith(b"%PDF-")
    _, pages = _extract_pages_text(pdf_bytes)
    assert len(pages) >= 1
    assert "Host_Item_149" in "\n".join(pages).replace("\n", "")
    assert not pdf_mod._can_keep_field_diffs_together(rep.sessions[0].rule_changes[0].field_diffs)
