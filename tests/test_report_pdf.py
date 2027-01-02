"""Tests for building and encrypting the viewer PDF report."""

from __future__ import annotations

import json
from io import BytesIO
from itertools import product
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader
from pypdf.errors import WrongPasswordError
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph

from strix.interface.viewer.report_pdf import (
    _duration,
    _inline_md,
    _normalize_severity,
    build_encrypted_report,
    encrypt_pdf,
    generate_password,
    generate_report_pdf,
)
from strix.report.coverage import build_coverage_document, write_coverage


if TYPE_CHECKING:
    from pathlib import Path


def _make_run(base: Path, name: str = "sample") -> Path:
    run_dir = base / "strix_runs" / name
    run_dir.mkdir(parents=True)
    record = {
        "run_name": name,
        "targets_info": [{"original": "https://example.com"}],
        "scan_mode": "deep",
        "status": "completed",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:02:03Z",
        "scan_results": {
            "executive_summary": "Summary with an ampersand & an <angle> bracket.",
            "recommendations": "Patch things.",
        },
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    vulns = [
        {
            "title": "SQL Injection",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "description": "User input reaches the query.",
            "impact": "Full database read.",
            "technical_analysis": "Details here.",
            "poc_description": "Send a crafted parameter.",
            "poc_script_code": "print('exploit')",
            "evidence": "HTTP 500 with SQL error.",
            "remediation_steps": ["Use parameterized queries", "Validate input"],
            "target": "https://example.com",
            "endpoint": "/login",
            "method": "POST",
        },
        {"title": "Informational note", "severity": "info"},
    ]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")
    return run_dir


def _pdf_text(pdf: bytes) -> str:
    return "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf)).pages)


def _page_one(pdf: bytes) -> str:
    return " ".join((PdfReader(BytesIO(pdf)).pages[0].extract_text() or "").split())


_COVERAGE_ENTRY = {
    "surface": "GET /api/orders/{id}",
    "risk_area": "object-level authorization",
    "outcome": "no_issue_found",
    "evidence": "Two tenants tested; both received 403.",
    "agent_id": "agent-1",
    "agent_name": "authz-tester",
    "created_at": "2026-07-02 10:00:00 UTC",
}
_COVERAGE_GRAPH = {
    "statuses": {"agent-1": "completed"},
    "names": {"agent-1": "authz-tester"},
    "metadata": {"agent-1": {"skills": ["idor"], "task": "authz review"}},
}
_REQUIRED_TEST_OPEN = {
    "status": "closed",
    "obligations": {"version": 1, "essential_total": 1, "essential_unfulfilled": 1},
    "case_evaluations": [
        {
            "case_ref": "cross-tenant",
            "verdict": "missing",
            "cleanup_complete": True,
            "evidence": [],
        }
    ],
}
_INCOMPLETE_COVER = "Incomplete assessment"


def _write_coverage(
    run_dir: Path,
    *,
    status: str = "completed",
    exit_reason: str | None = "finished_by_tool",
    outcome: str = "no_issue_found",
    evidence_ledger: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    record["status"] = status
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    run_record: dict[str, Any] = {
        "run_id": run_dir.name,
        "run_name": run_dir.name,
        "status": status,
    }
    if evidence_ledger is not None:
        run_record["assessment_context"] = {"context": None}
        run_record["evidence_ledger"] = evidence_ledger
    coverage = build_coverage_document(
        run_record=run_record,
        entries=[{**_COVERAGE_ENTRY, "outcome": outcome}],
        agent_graph=_COVERAGE_GRAPH,
        vulnerability_reports=[],
        exit_reason=exit_reason,
    )
    write_coverage(run_dir, coverage)
    return coverage


def test_generate_report_pdf_has_pdf_header(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    pdf = generate_report_pdf(run_dir)
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000


def test_pdf_shows_what_a_reader_needs_to_weigh_a_finding(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    vulns = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    vulns[0].update(
        {
            "confidence": "high",
            "cwe": "CWE-89",
            "cve": "CVE-2024-0001",
            "counterevidence": "No WAF in front of the endpoint rewrote the payload.",
            "confidence_rationale": "The injected sleep delayed the response three times.",
            "severity_change_conditions": "Lower to high if the database user is read-only.",
            "assumptions": "The staging database mirrors production.",
        }
    )
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")

    text = " ".join(_pdf_text(generate_report_pdf(run_dir)).split())

    for expected in (
        "Confidence High",
        "CWE CWE-89",
        "CVE CVE-2024-0001",
        "COUNTEREVIDENCE",
        "No WAF in front of the endpoint rewrote the payload.",
        "CONFIDENCE RATIONALE",
        "The injected sleep delayed the response three times.",
        "WHAT WOULD CHANGE THIS SEVERITY",
        "Lower to high if the database user is read-only.",
        "ASSUMPTIONS",
        "The staging database mirrors production.",
    ):
        assert expected in text


def test_pdf_keeps_the_indentation_of_a_poc_script(tmp_path: Path) -> None:
    # A Paragraph collapses the whitespace at the start of each line, so a Python PoC came out of
    # the PDF flush left and would not run as printed (report ai-shvia-org_f076, 2026-11-10).
    run_dir = _make_run(tmp_path)
    vulns = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    vulns[0]["poc_script_code"] = (
        "```python\ndef probe(session):\n    if session:\n        return 1\n\treturn 0\n```"
    )
    vulns[0]["evidence"] = "HTTP/1.1 302 Found\n  Location: /painel"
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")

    text = _pdf_text(generate_report_pdf(run_dir)).replace("\u00a0", " ")

    assert "def probe(session):\n    if session:\n        return 1\n    return 0" in text
    assert "HTTP/1.1 302 Found\n  Location: /painel" in text


def test_pdf_leaves_out_the_trust_fields_a_finding_does_not_have(tmp_path: Path) -> None:
    text = " ".join(_pdf_text(generate_report_pdf(_make_run(tmp_path))).split())

    assert "SQL Injection" in text
    for label in (
        "Confidence",
        "CWE",
        "COUNTEREVIDENCE",
        "CONFIDENCE RATIONALE",
        "WHAT WOULD CHANGE THIS SEVERITY",
        "ASSUMPTIONS",
    ):
        assert label not in text


def test_generate_password_is_long_and_random() -> None:
    first = generate_password()
    second = generate_password()
    assert len(first) >= 20
    assert first != second


def test_encrypt_pdf_roundtrip(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    pdf = generate_report_pdf(run_dir)
    password = generate_password()
    encrypted = encrypt_pdf(pdf, password)

    reader = PdfReader(BytesIO(encrypted))
    assert reader.is_encrypted
    assert reader.decrypt(password)
    # A correct password unlocks the pages.
    assert len(reader.pages) >= 1


def test_wrong_password_is_rejected(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    encrypted = encrypt_pdf(generate_report_pdf(run_dir), "correct-horse-battery")
    with pytest.raises(WrongPasswordError):
        PdfReader(BytesIO(encrypted), password="not-the-password")  # nosec B106


def test_build_encrypted_report(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, name="run-42")
    pdf_bytes, password, filename = build_encrypted_report(run_dir)

    assert filename == "shvia-report-run-42.pdf"
    assert len(password) >= 20
    reader = PdfReader(BytesIO(pdf_bytes))
    assert reader.is_encrypted
    assert reader.decrypt(password)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("**bold**", "<b>bold</b>"),
        ("__bold__", "<b>bold</b>"),
        ("*italic*", "<i>italic</i>"),
        ("***both***", "<i><b>both</b></i>"),
        ("**bold with *italic* inside**", "<b>bold with <i>italic</i> inside</b>"),
        ("*outer **bold** inner*", "<i>outer <b>bold</b> inner</i>"),
        (r"\*literal\*", "*literal*"),
        ("******", "******"),
        ("`a * < &`", '<font face="Courier" color="#b31d28">a * &lt; &amp;</font>'),
        (
            "![alt](https://example.invalid/image.png)",
            "![alt](https://example.invalid/image.png)",
        ),
        ("<https://example.invalid>", "&lt;https://example.invalid&gt;"),
    ],
)
def test_inline_md_emits_only_safe_balanced_markup(text: str, expected: str) -> None:
    markup = _inline_md(text)
    assert markup == expected
    Paragraph(markup, ParagraphStyle("test"))


@pytest.mark.parametrize(
    "text",
    [
        "*a **b* c**",
        "**a *b** c*",
        "*outer **inner* end**",
        "__a *b__ c*",
        "***__***__",
        "__***__***",
        "<b><i></b></i>",
        "<font size='999'>x</font>",
        "<img src='/definitely/missing.png'/>",
        "\x000\x00 `code` \x0099\x00",
        "\ud800",
    ],
)
def test_inline_md_survives_malformed_external_text(text: str) -> None:
    markup = _inline_md(text)
    assert "\x00" not in markup
    assert "\ud800" not in markup
    Paragraph(markup, ParagraphStyle("test"))


def test_inline_md_generated_corpus_never_breaks_reportlab() -> None:
    style = ParagraphStyle("test")
    for length in range(1, 6):
        for chars in product("*_`a ", repeat=length):
            Paragraph(_inline_md("".join(chars)), style)


def test_generate_report_pdf_survives_hostile_run_fields(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    hostile = "****** <b><i></b></i> <img src='/definitely/missing.png'/> \x000\x00 \ud800"
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    record.update(
        {
            "run_name": hostile,
            "targets_info": [{"original": hostile}],
            "scan_mode": hostile,
            "status": hostile,
            "start_time": hostile,
            "end_time": hostile,
            "scan_results": {
                "executive_summary": hostile,
                "methodology": hostile,
                "technical_analysis": hostile,
                "recommendations": hostile,
            },
        }
    )
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")

    text = _pdf_text(generate_report_pdf(run_dir))
    assert "******" in text
    assert "<b><i></b></i>" in text
    assert "<img src='/definitely/missing.png'/>" in text


def test_generate_report_pdf_survives_hostile_finding_fields(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    hostile = "****** <b><i></b></i> <img src='/definitely/missing.png'/> \x000\x00 \ud800"
    vulnerability = {
        "title": hostile,
        "severity": hostile,
        "cvss": hostile,
        "description": hostile,
        "impact": hostile,
        "technical_analysis": hostile,
        "poc_description": hostile,
        "poc_script_code": hostile,
        "evidence": hostile,
        "remediation_steps": [hostile],
        "target": hostile,
        "endpoint": hostile,
        "method": hostile,
    }
    (run_dir / "vulnerabilities.json").write_text(json.dumps([vulnerability]), encoding="utf-8")

    text = _pdf_text(generate_report_pdf(run_dir))
    assert "******" in text
    assert "<b><i></b></i>" in text
    assert "<img src='/definitely/missing.png'/>" in text
    assert text.count("LOW") == 2  # severity grid label plus canonicalized finding badge


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CRITICAL", "critical"),
        (" info ", "info"),
        ("informational", "info"),
        ("<b><i></b></i>", "low"),
        ({"severity": "critical"}, "low"),
        (None, "low"),
    ],
)
def test_normalize_severity_restricts_badge_markup(value: object, expected: str) -> None:
    assert _normalize_severity(value) == expected


def test_duration_rejects_mixed_timezone_awareness() -> None:
    assert _duration("2026-01-01T00:00:00", "2026-01-01T01:00:00Z") == "n/a"


@pytest.mark.parametrize(
    ("name", "status", "exit_reason", "outcome", "evidence_ledger", "incomplete"),
    [
        ("complete", "completed", "finished_by_tool", "no_issue_found", None, False),
        ("budget-exhausted", "stopped", "budget_exhausted", "no_issue_found", None, True),
        ("error", "failed", "finished_by_tool", "no_issue_found", None, True),
        (
            "required-test-open",
            "completed",
            "finished_by_tool",
            "no_issue_found",
            _REQUIRED_TEST_OPEN,
            True,
        ),
    ],
    ids=["complete", "budget-exhausted", "error", "required-test-open"],
)
def test_the_cover_states_whether_the_assessment_finished(
    tmp_path: Path,
    name: str,
    status: str,
    exit_reason: str,
    outcome: str,
    evidence_ledger: dict[str, Any] | None,
    incomplete: bool,
) -> None:
    run_dir = _make_run(tmp_path, name=name)
    coverage = _write_coverage(
        run_dir,
        status=status,
        exit_reason=exit_reason,
        outcome=outcome,
        evidence_ledger=evidence_ledger,
    )

    assert coverage["completeness"]["complete"] is not incomplete
    assert (_INCOMPLETE_COVER in _page_one(generate_report_pdf(run_dir))) is incomplete


def test_a_complete_assessment_with_a_follow_up_surface_has_no_cover_warning(
    tmp_path: Path,
) -> None:
    run_dir = _make_run(tmp_path)
    coverage = _write_coverage(run_dir, outcome="needs_follow_up")

    assert coverage["completeness"]["complete"] is True
    assert [gap["kind"] for gap in coverage["gaps"]] == ["needs_follow_up"]
    assert _INCOMPLETE_COVER not in _page_one(generate_report_pdf(run_dir))


@pytest.mark.parametrize(
    "contents",
    [
        None,
        "{not json",
        json.dumps(["not", "an", "object"]),
        json.dumps({"completeness": {"complete": "true"}}),
    ],
    ids=["missing", "unreadable", "not-an-object", "not-boolean-true"],
)
def test_a_coverage_record_that_is_missing_or_unreadable_counts_as_incomplete(
    tmp_path: Path, contents: str | None
) -> None:
    run_dir = _make_run(tmp_path)
    if contents is not None:
        (run_dir / "coverage.json").write_text(contents, encoding="utf-8")

    assert _INCOMPLETE_COVER in _page_one(generate_report_pdf(run_dir))


def test_an_incomplete_assessment_without_findings_does_not_read_as_clean(
    tmp_path: Path,
) -> None:
    run_dir = _make_run(tmp_path)
    (run_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
    _write_coverage(run_dir, status="stopped", exit_reason="budget_exhausted")

    pages = [
        page.extract_text() or "" for page in PdfReader(BytesIO(generate_report_pdf(run_dir))).pages
    ]
    text = " ".join(" ".join(page.split()) for page in pages)
    findings_page = " ".join(pages[-1].split())

    assert "No findings were recorded for this run." not in text
    assert "did not finish" in findings_page


def test_a_complete_assessment_without_findings_says_so_without_a_warning(
    tmp_path: Path,
) -> None:
    run_dir = _make_run(tmp_path)
    (run_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
    _write_coverage(run_dir)

    text = " ".join(_pdf_text(generate_report_pdf(run_dir)).split())

    assert "No findings were recorded for this run." in text
    assert _INCOMPLETE_COVER not in text
