"""Hypothesis property invariants for multi-format offline ChangeReport rendering (`INV-REP-001`, `INV-REP-004`)."""

from __future__ import annotations

import io
import logging
import re
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pypdf import PdfReader

from arodonata.core.errors import REDACTED_PLACEHOLDER
from arodonata.reports import (
    ChangeOp,
    ChangeReport,
    ChangeReportService,
    FieldDiff,
    NumberingSource,
    ObjectChangeEntry,
    RawResponse,
    RenderOptions,
    ReportWarning,
    ReportWarningCode,
    RuleChangeEntry,
    SessionChangeReport,
    render_change_report,
)
from arodonata.reports._renderer_pdf import _render_pdf_document

CANARY_SID = "canary-sid-report-9f8e7d6c"

_HOSTILE_SNIPPETS = (
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "a & b > c < d \"q\" 's'",
    "col1 | col2 || col3",
    "trail\\|pipe\\end\\",
    "line1\r\nline2\rline3\nline4",
    "[click](javascript:alert(1))",
    "**[phish](javascript:alert(1))**",
    "*![beacon](https://evil.example/a.png)*",
    "[safe](https://example.test/path?a=1&b=2)",
    "`code | pipe & <tag>`",
    "`multi\n<script>alert(1)</script>`",
    "▾ Section → Host ● ✗ ✓ — – …",
    "Кириллица | комментарий & тест",
    f"leak sid={CANARY_SID}",
    f"raw_{CANARY_SID}_tail",
)

_HOSTILE_TEXT = st.one_of(
    st.sampled_from(_HOSTILE_SNIPPETS),
    st.text(
        alphabet=st.characters(
            blacklist_categories=("Cs",),
        ),
        min_size=1,
        max_size=40,
    ),
    st.builds(
        lambda a, b: f"{a} {b}",
        st.sampled_from(_HOSTILE_SNIPPETS),
        st.sampled_from(_HOSTILE_SNIPPETS),
    ),
)

_INLINE_CODE_SPAN_RE = re.compile(r"`[^`\r\n]+`")


def _count_unescaped_pipes(line: str) -> int:
    collapsed_pairs = re.sub(r"\\\\", "", line)
    return len(re.findall(r"(?<!\\)\|", collapsed_pairs))


@pytest.mark.property
@pytest.mark.spec("SCN-REPORT-017-2")
@pytest.mark.invariant("INV-REP-001", "INV-REP-004")
@settings(max_examples=20, deadline=None)
@given(
    title=_HOSTILE_TEXT,
    header_val=_HOSTILE_TEXT,
    rule_name=_HOSTILE_TEXT,
    rule_comment=_HOSTILE_TEXT,
    section_name=_HOSTILE_TEXT,
    obj_name=_HOSTILE_TEXT,
    warn_msg=_HOSTILE_TEXT,
    extra_diff_count=st.sampled_from((0, 3, 15, 125)),
    use_nat=st.booleans(),
)
def test_reports_all_formats_escaping_pdf_resilience_json_parity_and_sid_hygiene(
    title: str,
    header_val: str,
    rule_name: str,
    rule_comment: str,
    section_name: str,
    obj_name: str,
    warn_msg: str,
    extra_diff_count: int,
    use_nat: bool,
) -> None:
    """INV-REP-001 / INV-REP-004: hostile inputs render safely in HTML/MD/JSON/PDF with zero CANARY_SID leaks."""
    big_items = [f"Host_{i:03d}_|_<tag>_{CANARY_SID}" for i in range(max(2, extra_diff_count))]
    diffs = [
        FieldDiff(
            field_name=f"attr_{i}",
            old_value=f"old_{i}_{rule_comment}",
            new_value=f"new_{i}_{rule_name}",
            added_items=big_items[:2] if i > 0 else big_items,
            removed_items=[f"rem_{i}_{CANARY_SID}"],
        )
        for i in range(max(1, min(extra_diff_count, 10)))
    ]

    rule_entry = RuleChangeEntry(
        uid="rule-prop-1",
        name=rule_name,
        operation=ChangeOp.MODIFIED,
        rulebase_type="nat" if use_nat else "access",
        layer_name=f"Layer_{section_name}",
        section_name=section_name,
        section_range="1-1",
        rule_number="1",
        enabled=False,
        action="Accept",
        source=[f"Src_{CANARY_SID}", "10.0.0.1|2"],
        destination=[f"Dst_{obj_name}"],
        service=["https"],
        original_source=f"OrigSrc_{rule_name}",
        translated_source=f"TransSrc_{CANARY_SID}",
        track="Log",
        comments=rule_comment,
        field_diffs=diffs,
    )
    obj_entry = ObjectChangeEntry(
        uid="obj-prop-1",
        name=obj_name,
        object_type="group",
        operation=ChangeOp.MODIFIED,
        summary=f"members=[Mem1, Mem2_{CANARY_SID}], comments={rule_comment}",
        summary_fields={"members": ["Mem1", f"Mem2_{CANARY_SID}"], "comments": rule_comment},
        field_diffs=[
            FieldDiff(
                field_name="members",
                old_value=["Mem1"],
                new_value=["Mem1", f"Mem2_{CANARY_SID}"],
                added_items=[f"Mem2_{CANARY_SID}"],
            )
        ],
    )
    pattern_key_secret = "pattern_canary_key_99"
    warning_entry = ReportWarning(
        code=ReportWarningCode.NAMES_UNRESOLVED,
        message=warn_msg,
        mgmt_name="mds1",
        domain="Corp",
        session_uid="sess-1",
        details={
            "raw": warn_msg,
            "canary": CANARY_SID,
            f"key_{CANARY_SID}": "val",
            f"meta sid={pattern_key_secret}": "val2",
        },
    )
    raw_resp = RawResponse(
        mgmt_name="mds1",
        domain="Corp",
        session_uid="sess-1",
        command="show-changes",
        payload={"uid": "sess-1", "token_probe": CANARY_SID},
        response={"nested": {"note": f"embedded {CANARY_SID}", f"k_{CANARY_SID}": "v"}},
    )
    report = ChangeReport(
        generated_at=datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC),
        title=f"{title} {CANARY_SID}",
        header_fields={
            "Ticket": header_val,
            "SecretNote": CANARY_SID,
            f"Header_{CANARY_SID}": "hval",
            f"Attr sid={pattern_key_secret}": "hval2",
        },
        sessions=[
            SessionChangeReport(
                mgmt_name="mds1",
                domain_name="Corp",
                session_uid="sess-1",
                session_name=f"Sess_{rule_name}_{CANARY_SID}",
                description=f"{rule_comment}_{CANARY_SID}",
                user_name=f"admin_{CANARY_SID}",
                state="published",
                published_at=datetime(2026, 12, 13, 11, 59, 0, tzinfo=UTC),
                numbering_source=NumberingSource.CACHE,
                numbering_basis="Numbering from cached rulebase snapshot",
                rule_changes=[rule_entry],
                object_changes=[obj_entry],
            )
        ],
        warnings=[warning_entry],
        raw_responses=[raw_resp],
    )
    opts = RenderOptions(
        title=title,
        header_fields={"OperatorNote": header_val, "Inline": f"[safe](https://example.test) {CANARY_SID}"},
        include_object_changes=True,
        include_field_diffs=True,
        include_warnings=True,
    )

    svc = ChangeReportService()
    log_buf = io.StringIO()
    handler = logging.StreamHandler(log_buf)
    handler.setLevel(logging.DEBUG)
    root_logger = logging.getLogger()
    prev_level = root_logger.level
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.DEBUG)
    try:
        bundle = svc.render(
            report,
            formats=("html", "markdown", "json", "pdf"),
            options=opts,
            known_sids=(CANARY_SID,),
        )
        builtin_pdf = _render_pdf_document(report, opts, force_builtin_fonts=True, known_sids=(CANARY_SID,))
    finally:
        root_logger.removeHandler(handler)
        root_logger.setLevel(prev_level)

    # Caller's original report object must not be mutated by JSON redaction
    assert CANARY_SID in report.raw_responses[0].response["nested"]["note"]

    # 1. HTML invariants
    assert bundle.html is not None
    html_str = bundle.html.decode("utf-8")
    assert "<script" not in html_str.lower()
    assert 'href="javascript:' not in html_str.lower()
    assert CANARY_SID not in html_str
    assert pattern_key_secret not in html_str

    # 2. Markdown invariants (no unescaped script/javascript outside single-line inline code spans; exact GFM pipe count)
    assert bundle.markdown is not None
    md_str = bundle.markdown
    assert CANARY_SID not in md_str
    assert pattern_key_secret not in md_str
    md_outside_code = _INLINE_CODE_SPAN_RE.sub("`CODE`", md_str)
    assert "<script" not in md_outside_code.lower()
    # Active Markdown javascript: links require unescaped [...](javascript:...)
    md_unescaped_pairs = re.sub(r"\\\\", "", md_outside_code)
    assert not re.search(r"(?<!\\)\[[^\]\r\n]*\]\(\s*javascript:", md_unescaped_pairs, re.IGNORECASE)

    expected_cols: int | None = None
    for line in md_str.splitlines():
        if line.startswith("| ") and line.endswith(" |"):
            pipe_count = _count_unescaped_pipes(line)
            if line.startswith("| # | Status |"):
                expected_cols = 11
            elif line.startswith("| Status | Type |"):
                expected_cols = 5
            elif line.startswith("| Field | Before |"):
                expected_cols = 5
            assert expected_cols is not None
            assert pipe_count == expected_cols + 1, f"Broken Markdown row pipe count ({pipe_count}): {line!r}"
        else:
            expected_cols = None

    # 3. JSON invariants (round-trip parity + zero canary leaks)
    assert bundle.json_text is not None
    assert CANARY_SID not in bundle.json_text
    assert pattern_key_secret not in bundle.json_text
    assert REDACTED_PLACEHOLDER in bundle.json_text
    reloaded = ChangeReport.model_validate_json(bundle.json_text)
    rerendered = render_change_report(reloaded, formats=("html", "markdown"), options=opts, known_sids=(CANARY_SID,))
    assert rerendered.html == bundle.html
    assert rerendered.markdown == bundle.markdown

    # 4. PDF invariants (both Unicode and Type1 builtin fallback)
    assert bundle.pdf is not None
    for pdf_bytes in (bundle.pdf, builtin_pdf):
        assert pdf_bytes.startswith(b"%PDF-")
        assert CANARY_SID.encode("utf-8") not in pdf_bytes
        assert pattern_key_secret.encode("utf-8") not in pdf_bytes
        reader = PdfReader(io.BytesIO(pdf_bytes))
        assert len(reader.pages) >= 1
        extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
        assert CANARY_SID not in extracted
        assert pattern_key_secret not in extracted

    # 5. Log invariants
    assert CANARY_SID not in log_buf.getvalue()
    assert pattern_key_secret not in log_buf.getvalue()
