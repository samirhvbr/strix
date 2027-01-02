"""Tests for the standalone report-pdf-v1 renderer (strix/report/package_pdf.py)."""

from __future__ import annotations

import ast
import copy
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from pypdf import PdfReader

from strix.report import package_pdf
from strix.report.package_pdf import DocumentError, main, render_package_pdf


MODULE = Path(package_pdf.__file__)

EN = {
    "title": "Security Assessment",
    "confidential": "CONFIDENTIAL",
    "executive_summary": "Executive Summary",
    "methodology": "Methodology and Scope",
    "technical_analysis": "Technical Analysis",
    "coverage": "Coverage and Follow-up",
    "recommendations": "Recommendations",
    "findings": "Detailed Findings",
    "appendix": "AI Execution and Accounting",
    "authorization": "Authorization",
    "unknown": "Not recorded",
    "incomplete": "Incomplete evidence. Missing coverage does not establish a clean target.",
    "ai": "This assessment was executed by AI agents.",
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "reported": "Finding reported",
    "no_issue_found": "No issue identified",
    "ruled_out": "Ruled out",
    "not_applicable": "Not applicable",
    "needs_follow_up": "Requires further review",
    "scan_id": "Run",
    "scan_mode": "Mode",
    "status": "Status",
    "started_at": "Started",
    "ended_at": "Ended",
    "duration_s": "Duration (s)",
    "strix_version": "Pentest version",
    "operator": "Operator",
    "authorization_ref": "Authorization reference",
    "empty": "No findings were recorded in the supplied artifact.",
    "omitted": "Unsupported source fields were omitted; review the original evidence.",
    "page": "Page",
    "provenance": "Provenance",
    "gaps": "Coverage gaps",
    "models": "Model accounting",
    "incidents": "Incidents",
    "source_hash": "Source revision digest",
    "translation_notice": "English is the source of truth.",
    "description": "Description",
    "evidence": "Evidence",
    "poc_script_code": "Proof of Concept Code",
    "catalog": "Assessment Catalog",
    "catalog_intro": "Informational. Shows which checks the runtime evidence closed.",
    "catalog_unavailable": "The catalog plan was not available for this run.",
    "catalog_covered": "Covered",
    "catalog_partially_covered": "Partially covered",
    "catalog_open": "Open",
    "catalog_consultative": "Consultative",
    "catalog_limits": "What is left",
    "catalog_reason": "Reason",
    "catalog_catalog": "Checks in the catalog",
    "catalog_selected": "Selected for this run",
    "catalog_essential": "Essential",
    "catalog_unmet_facts": "Curated checks that do not apply to this target",
    "catalog_not_selected": "Not selected",
}
PT = {
    **EN,
    "title": "Avaliação de Segurança",
    "confidential": "CONFIDENCIAL",
    "executive_summary": "Sumário Executivo",
    "methodology": "Metodologia e Escopo",
    "technical_analysis": "Análise Técnica",
    "coverage": "Cobertura e Acompanhamento",
    "recommendations": "Recomendações",
    "findings": "Achados Detalhados",
    "appendix": "Execução por IA e Consumo",
    "unknown": "Não registrado",
    "critical": "Crítica",
    "high": "Alta",
    "page": "Página",
    "description": "Descrição",
    "evidence": "Evidência",
    "translation_notice": "O inglês é a fonte de verdade.",
    "catalog": "Catálogo de Verificações",
    "catalog_partially_covered": "Parcialmente coberta",
    "catalog_limits": "O que falta",
}
FINDING = {
    "id": "F-1",
    "title": "SQL injection in the login form",
    "severity": "critical",
    "description": "User input reaches the query.\n\n- first step\n- second step",
    "evidence": {"request": "POST /login", "status": 500},
    "poc_script_code": 'curl -d "user=\' or 1=1" https://example.test/login',
}


CATALOG = {
    "status": "ready",
    "totals": {
        "catalog": 171,
        "selected": 3,
        "essential": 2,
        "covered": 1,
        "partially_covered": 1,
        "open": 0,
        "consultative": 1,
        "unmet_facts": 5,
        "not_selected": 163,
    },
    "groups": [
        {
            "status": "covered",
            "items": [
                {
                    "id": "5.13.5",
                    "title": "Single-use credit under concurrency",
                    "scope": "full",
                    "limits": "Covers the one resource.",
                    "reason": None,
                }
            ],
        },
        {
            "status": "partially_covered",
            "items": [
                {
                    "id": "5.12.1",
                    "title": "Cross-tenant private object read",
                    "scope": "partial",
                    "limits": "Exercises read access only.",
                    "reason": None,
                }
            ],
        },
        {
            "status": "consultative",
            "items": [
                {
                    "id": "5.17.4",
                    "title": "Controllable redirects",
                    "scope": None,
                    "limits": None,
                    "reason": None,
                }
            ],
        },
    ],
}


def _document(language: str = "en", **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "version": 1,
        "language": language,
        "labels": copy.deepcopy(PT if language == "pt-BR" else EN),
        "source_sha256": "a" * 64,
        "incomplete": False,
        "omitted_fields": False,
        "counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        "metadata": {
            "target": "https://example.test",
            "scan_id": "run-1",
            "scan_mode": "deep",
            "status": "completed",
            "started_at": "2026-10-14T10:00:00Z",
            "ended_at": "2026-10-14T11:00:00Z",
            "duration_s": 3600,
            "strix_version": "1.2.35",
            "operator": "operator@example.test",
            "authorization_ref": "AUTH-1",
            "scope": {"hosts": ["example.test"]},
            "accounting": {
                "provenance": {"source": "native"},
                "models": [{"model": "m1", "calls": 3}],
                "incidents": [],
            },
        },
        "scan_results": {
            "executive_summary": "The target has **one** critical issue.",
            "methodology": "Authenticated black-box testing.",
            "technical_analysis": "Details in the findings.",
            "recommendations": "1. Use parameterized queries.",
        },
        "coverage": {
            "entries": [{"outcome": "reported", "surface": "login"}],
            "gaps": [],
            "completeness": {"complete": True},
            "machine_observed": {"requests": 12},
        },
        "findings": [copy.deepcopy(FINDING)],
    }
    document.update(overrides)
    return document


def _text(pdf: bytes) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf)).pages)


def _cover_text(pdf: bytes) -> str:
    return " ".join((PdfReader(BytesIO(pdf)).pages[0].extract_text() or "").split())


SECTIONS = (
    "executive_summary",
    "methodology",
    "technical_analysis",
    "recommendations",
    "findings",
)


def _flat(item: Any) -> list[Any]:
    return [entry for child in item for entry in _flat(child)] if isinstance(item, list) else [item]


def test_english_document_has_every_section_and_the_finding() -> None:
    pdf = render_package_pdf(_document())

    assert pdf.startswith(b"%PDF-")
    text = _text(pdf)
    for number, key in enumerate(SECTIONS, start=1):
        assert f"{number}. {EN[key]}" in text
    assert "Finding 1 \u2014 SQL injection in the login form" in text
    assert "F-1" in text
    assert "CRITICAL" in text
    assert "first step" in text
    assert "POST /login" in text
    assert "example.test" in text
    assert "Page 1 of" not in text, "the cover carries no page number"


def test_a_short_report_is_not_padded_with_blank_pages() -> None:
    pages = PdfReader(BytesIO(render_package_pdf(_document()))).pages

    assert len(pages) <= 7


def test_the_contents_the_outline_and_the_page_total_match_the_pages() -> None:
    document = _document()
    document["scan_results"]["technical_analysis"] = "\n\n".join(["paragraph text " * 40] * 40)
    document["findings"] = [
        {**copy.deepcopy(FINDING), "id": f"F-{i}", "title": f"Problem number {i}"}
        for i in range(1, 6)
    ]

    reader = PdfReader(BytesIO(render_package_pdf(document)))
    texts = [page.extract_text() for page in reader.pages]

    entries = [entry for item in reader.outline for entry in _flat(item)]
    assert len(entries) == len(SECTIONS) + 5
    for entry in entries:
        page = reader.get_destination_page_number(entry)
        assert page is not None
        assert page > 1, "nothing points at the cover or at the contents"
        assert str(entry.title) in texts[page]
        # The dots and the page number are drawn before the entry's own text.
        listed = rf"\b{page + 1}\n{re.escape(str(entry.title))}"
        assert re.search(listed, texts[1]), (entry.title, page + 1)
    for number, text in enumerate(texts[1:], start=2):
        assert f"Page {number} of {len(texts)}" in text


def test_no_page_is_blank_or_ends_on_a_heading_whatever_the_page_boundary() -> None:
    headings = {EN[key].upper() for key in (*SECTIONS, "coverage", "catalog", "description")}
    headings |= {EN["evidence"].upper(), EN["poc_script_code"].upper()}
    seen = set()
    # One line more each time moves the headings after the text over a whole page.
    for count in range(1, 56):
        document = _document(catalog=CATALOG)
        filler = "\\\n".join(f"line {i}" for i in range(count))
        document["scan_results"]["methodology"] = filler
        document["findings"][0]["description"] = filler
        for page in PdfReader(BytesIO(render_package_pdf(document))).pages[2:]:
            lines = [line.strip() for line in page.extract_text().splitlines() if line.strip()]
            body = [line for line in lines if "Performed by Blue3" not in line]
            body = [line for line in body if not line.startswith("Page ")]
            assert body, (count, "a blank page")
            seen |= {line.upper() for line in body} & headings
            assert re.sub(r"^\d\. ", "", body[-1]).upper() not in headings, (count, body[-1])
    assert EN["coverage"].upper() in seen, "the headings are found by this name"


def test_portuguese_document_uses_its_glossary_and_the_readers_words() -> None:
    document = _document("pt-BR")
    document["findings"][0].update(confidence="medium", fix_effort="low")

    text = _text(render_package_pdf(document))

    for expected in (
        "Avaliação de Segurança",
        "1. Sumário Executivo",
        "Análise Técnica",
        "Página 2 de",
        "Profundo (deep)",
        "Concluído",
        "14/10/2026 10:00 UTC",
        "1h 0min 0s",
        "Média",
        "Baixo",
        "Texto traduzido do inglês",
    ):
        assert expected in text, expected


def test_the_report_carries_the_brands_and_nothing_only_the_operator_needs() -> None:
    # The client's document names ShvIA and Blue3. The metadata key stays `strix_version` (the
    # engine's own report-package field), and the run's bookkeeping stays in the Markdown report.
    document = _document()
    document["metadata"]["accounting"]["models"] = [{"model": "model-under-test"}]
    document["findings"][0]["update_history"] = [{"reason": "second look"}]
    pdf = render_package_pdf(document)
    reader = PdfReader(BytesIO(pdf))
    text = _text(pdf)

    assert reader.metadata is not None
    assert reader.metadata.author == "ShvIA \u00b7 Blue3"
    assert reader.metadata.title == "Penetration Test Report \u2014 example.test"
    assert "Penetration test performed by Blue3" in reader.pages[0].extract_text()
    assert "strix" not in text.lower()
    for internal in (
        "operator@example.test",
        "AUTH-1",
        "a" * 64,
        "model-under-test",
        "second look",
    ):
        assert internal not in text, internal


def test_the_pdf_is_dated_by_the_end_of_the_assessment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)

    metadata = PdfReader(BytesIO(render_package_pdf(_document()))).metadata

    assert metadata is not None
    assert metadata.creation_date == datetime(2026, 10, 14, 11, tzinfo=UTC)
    assert "SOURCE_DATE_EPOCH" not in os.environ


def test_output_is_deterministic() -> None:
    assert render_package_pdf(_document()) == render_package_pdf(_document())


def test_missing_findings_and_coverage_are_stated_not_hidden() -> None:
    document = _document(findings=None, coverage=None, counts=None, incomplete=True)

    text = _text(render_package_pdf(document))

    assert EN["incomplete"] in text
    assert text.count("Not recorded") >= 2


def test_the_reported_layout_is_three(capsys: pytest.CaptureFixture[str]) -> None:
    assert package_pdf.LAYOUT_VERSION == 3
    assert main(["--describe"]) == 0
    assert json.loads(capsys.readouterr().out)["layout"] == 3


@pytest.mark.parametrize(
    "findings",
    [[copy.deepcopy(FINDING)], []],
    ids=["with-findings", "no-findings"],
)
def test_a_complete_assessment_has_no_cover_warning(findings: list[dict[str, Any]]) -> None:
    document = _document(findings=findings)

    assert EN["incomplete"] not in _cover_text(render_package_pdf(document))


def _incomplete_cover_cases():
    def unknown_findings(document):
        document["findings"] = None

    def partial_metadata(document):
        document["metadata"]["partial"] = True

    def unknown_coverage(document):
        document["coverage"] = None

    def completeness_false(document):
        document["coverage"]["completeness"] = {"complete": False}

    def completeness_not_a_boolean(document):
        document["coverage"]["completeness"] = {"complete": "true"}

    def completeness_missing(document):
        document["coverage"].pop("completeness")

    def completeness_not_an_object(document):
        document["coverage"]["completeness"] = None

    return [
        ("unknown-findings", unknown_findings),
        ("partial-metadata", partial_metadata),
        ("unknown-coverage", unknown_coverage),
        ("completeness-false", completeness_false),
        ("completeness-not-a-boolean", completeness_not_a_boolean),
        ("completeness-missing", completeness_missing),
        ("completeness-not-an-object", completeness_not_an_object),
    ]


@pytest.mark.parametrize(
    ("name", "mutate"),
    _incomplete_cover_cases(),
    ids=[case[0] for case in _incomplete_cover_cases()],
)
def test_each_incomplete_cover_condition_adds_the_warning(name, mutate) -> None:
    document = _document(incomplete=False)
    mutate(document)

    assert EN["incomplete"] in _cover_text(render_package_pdf(document)), name


def _incomplete_scenario(name: str) -> dict[str, Any]:
    if name == "budget-stopped":
        document = _document(incomplete=True, findings=[])
        document["metadata"]["status"] = "stopped"
        document["coverage"] = {
            "entries": [{"outcome": "no_issue_found", "surface": "login"}],
            "gaps": [],
            "completeness": {
                "complete": False,
                "scan_status": "stopped",
                "exit_reason": "budget_exhausted",
                "caveats": [
                    "The scan ended with status 'stopped' rather than completing, so coverage "
                    "reflects only the work finished before it stopped."
                ],
            },
            "machine_observed": {"requests": 12},
        }
        return document
    if name == "run-failed":
        document = _document(incomplete=True)
        document["metadata"]["status"] = "failed"
        document["coverage"]["completeness"] = {
            "complete": False,
            "scan_status": "failed",
            "exit_reason": "finished_by_tool",
            "caveats": [
                "The scan ended with status 'failed' rather than completing, so coverage "
                "reflects only the work finished before it stopped."
            ],
        }
        return document
    if name == "required-test-open":
        document = _document(incomplete=True, findings=[])
        document["coverage"]["completeness"] = {
            "complete": False,
            "scan_status": "completed",
            "exit_reason": "finished_by_tool",
            "caveats": [
                "An essential executable case is missing, stale or inconclusive.",
                "Essential approved case/identity operations are missing, blocked, uncertain, "
                "truncated or lack valid runtime evidence.",
            ],
        }
        document["coverage"]["gaps"] = [
            {
                "kind": "essential_case_evaluation",
                "source": "runtime",
                "essential": True,
                "case_ref": "cross-tenant",
                "detail": "Essential case cross-tenant: missing.",
            }
        ]
        return document
    raise AssertionError(name)


@pytest.mark.parametrize("scenario", ["budget-stopped", "run-failed", "required-test-open"])
def test_the_cover_warns_for_each_incomplete_run_scenario(scenario: str) -> None:
    document = _incomplete_scenario(scenario)

    assert document["coverage"]["completeness"]["complete"] is False
    assert EN["incomplete"] in _cover_text(render_package_pdf(document)), scenario


def test_a_complete_assessment_with_a_follow_up_surface_keeps_the_cover_clean() -> None:
    document = _document(incomplete=True, findings=[])
    document["coverage"]["entries"] = [
        {"outcome": "no_issue_found", "surface": "login"},
        {"outcome": "needs_follow_up", "surface": "graphql"},
    ]
    document["coverage"]["gaps"] = [{"kind": "needs_follow_up", "surface": "graphql"}]

    assert document["incomplete"] is True
    assert document["coverage"]["completeness"] == {"complete": True}
    assert EN["incomplete"] not in _cover_text(render_package_pdf(document))


def test_the_executive_summary_uses_the_same_incompleteness_rule() -> None:
    document = _document(incomplete=False)
    document["coverage"]["completeness"] = {"complete": False}

    pages = [
        page.extract_text() or "" for page in PdfReader(BytesIO(render_package_pdf(document))).pages
    ]
    summary = next(
        " ".join(page.split())
        for page in pages
        if "1. Executive Summary" in page and "The target has one critical issue." in page
    )

    assert EN["incomplete"] in summary


_PT_INCOMPLETE = (
    "Evidência incompleta. Ausência de cobertura não comprova que o alvo esteja seguro."
)


@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_the_cover_warning_fits_with_a_120_character_target(language: str) -> None:
    document = _document(language, incomplete=True, findings=[])
    if language == "pt-BR":
        document["labels"]["incomplete"] = _PT_INCOMPLETE
    document["metadata"]["target"] = "https://example.test/" + "assessment/" * 9
    assert len(document["metadata"]["target"]) == 120
    document["coverage"]["completeness"] = {"complete": False}

    reader = PdfReader(BytesIO(render_package_pdf(document)))
    cover = " ".join((reader.pages[0].extract_text() or "").split())

    assert document["labels"]["incomplete"] in cover
    assert document["labels"]["confidential"] in cover
    contents = " ".join((reader.pages[1].extract_text() or "").split())
    assert ("Contents" if language == "en" else "Sumário") in contents


def test_empty_findings_and_omitted_fields_are_said_out_loud() -> None:
    text = _text(render_package_pdf(_document(findings=[], omitted_fields=True)))

    assert EN["empty"] in text
    assert EN["omitted"] in text


def test_the_coverage_is_summed_by_outcome_and_says_what_stays_open() -> None:
    document = _document(incomplete=True)
    document["coverage"]["entries"] = [
        {"outcome": "ruled_out", "surface": "ssh-banner"},
        {"outcome": "ruled_out", "surface": "smtp-banner"},
        {"outcome": "needs_follow_up", "surface": "graphql"},
    ]
    document["coverage"]["gaps"] = [
        {"kind": "needs_follow_up", "surface": "graphql"},
        {"kind": "unrecorded_risk_class", "risk_area": "ssti"},
    ]

    text = _text(render_package_pdf(document))

    assert "Surfaces assessed: 3." in text
    assert re.search(r"Ruled out\s+2\b", text)
    assert re.search(r"Requires further review\s+1\b", text)
    assert re.search(r"Surfaces to follow up\s+1\b", text)
    assert re.search(r"Topics with no test on record\s+1\b", text)
    assert EN["incomplete"] in text
    assert "ssh-banner" not in text, "the record of each surface stays in the Markdown report"


def test_everything_the_run_left_open_is_counted_whatever_its_kind() -> None:
    document = _document(incomplete=True)
    kinds = ["needs_follow_up"] + ["essential_case_evaluation"] * 12
    kinds += ["unreported_case_finding", "agent_recorded_no_coverage", "a_kind_from_the_future"]
    document["coverage"]["gaps"] = [{"kind": kind} for kind in kinds]
    document["coverage"]["completeness"] = {"complete": False, "caveats": ["The run stopped."]}

    text = _text(render_package_pdf(document))

    for name, count in (
        ("Surfaces to follow up", 1),
        ("Essential cases without a conclusion", 12),
        ("Findings the run confirmed and this report does not carry", 1),
        ("Agents that recorded no coverage", 1),
        ("Caveats about how the run ended", 1),
        ("Other", 1),
    ):
        assert re.search(rf"{name}\s+{count}\b", text), name
    # A confirmed finding that is missing is said on the first page a reader opens, not only there.
    assert "this report does not carry: 1. Review the run" in " ".join(text.split())


def test_a_table_with_a_narrow_column_beside_wide_ones_renders() -> None:
    wide = "ordinary words, enough of them to fill the width of a column in a table"
    document = _document()
    document["findings"][0]["description"] = (
        "| # | URL | Problem | Evidence | Fix | Note |\n|---|---|---|---|---|---|\n| 1 |"
        + f" {wide} |" * 5
    )

    assert "ordinary" in _text(render_package_pdf(document))


def test_a_table_row_taller_than_a_page_prints_as_paragraphs() -> None:
    head, cell = ("word " * 60).strip(), ("word " * 70).strip()
    document = _document()
    document["findings"][0]["description"] = "\n".join(
        ["|" + f"{head}|" * 8, "|" + "---|" * 8, "|" + f"{cell}|" * 7 + "LASTWORD|"]
    )

    assert "LASTWORD" in _text(render_package_pdf(document))


def test_a_numbered_list_keeps_the_numbers_the_text_refers_to() -> None:
    document = _document()
    document["findings"][0]["description"] = "1. open\n5. sign in\n9. repeat step 5"
    document["findings"][0]["remediation_steps"] = "1. first\n1. second"

    text = " ".join(_text(render_package_pdf(document)).split())

    for expected in ("1. open", "5. sign in", "9. repeat step 5", "1. first", "2. second"):
        assert expected in text, expected


def test_a_target_too_long_for_the_cover_prints_in_full_under_the_scope() -> None:
    document = _document()
    document["metadata"]["target"] = "https://example.test/" + "path/" * 100 + "LASTWORD"

    pages = PdfReader(BytesIO(render_package_pdf(document))).pages

    assert "Contents" in pages[1].extract_text()  # the cover is still one page
    assert "LASTWORD" in "".join("".join(page.extract_text() for page in pages).split())


@pytest.mark.parametrize(
    "markdown",
    [
        "| Input | Status |\n|---|---|\n| `' || 1=1 --` | 200 | LASTWORD |",
        ">" * 24 + " LASTWORD",
        ">" * 90 + " LASTWORD",
        "*" * 3000 + "LASTWORD" + "*" * 3000,
        "```HTTP/1.1 LASTWORD\nbody\n```",
    ],
    ids=[
        "pipe-in-a-cell",
        "nested",
        "nested-past-the-limit",
        "emphasis-flood",
        "on-the-fence-line",
    ],
)
def test_markdown_the_parser_would_drop_is_printed(markdown: str) -> None:
    # The target writes part of this text, so what the parser discards is a way to hide a finding.
    document = _document()
    document["findings"][0]["description"] = markdown

    assert "LASTWORD" in _text(render_package_pdf(document))


def test_code_is_literal_and_long_facts_print_in_full() -> None:
    document = _document()
    document["findings"][0].update(
        poc_script_code='body = """\n```js\n__proto__ * 2\n```\n"""\nprint(__name__)',
        endpoint=", ".join(f"/route/{i}" for i in range(200)),
        code_locations=[
            {"file": "a.py", "snippet": "SEEN", "fix_before": "BEFORE", "fix_after": "AFTER"}
        ],
    )

    text = _text(render_package_pdf(document))

    for expected in ("```js", "__proto__ * 2", "print(__name__)", "/route/199", "SEEN", "BEFORE"):
        assert expected in text, expected


def test_narrative_and_fenced_fields_are_markdown_and_other_fields_are_literal() -> None:
    document = _document()
    document["findings"][0].update(
        description="Has **strong** and `code` text.\n\n| Route | Code |\n|---|---|\n| /a | 200 |",
        evidence="**not bold** here",
        poc_script_code="```python\nprint('**kept**')\n```",
    )

    text = _text(render_package_pdf(document))

    assert "Has strong and code text." in text
    assert "| Route |" not in text
    assert "/a" in text
    assert "**not bold** here" in text
    assert "print('**kept**')" in text
    assert "```" not in text


def test_long_unbroken_token_is_wrapped_inside_the_page() -> None:
    document = _document()
    document["findings"][0]["evidence"] = "Q" * 5000

    text = _text(render_package_pdf(document))

    runs = re.findall(r"Q{2,}", text)
    assert max(len(run) for run in runs) <= 108
    assert sum(len(run) for run in runs) == 5000


HOSTILE = [
    '<img src="file:///etc/passwd"/>',
    '<a href="http://evil.example/x">click</a>',
    '<font color="red" size="400">big</font>',
    "<para><b>unclosed",
    "</b></i></font></para>",
    "&nonexistent; &#0; &#x110000; &amp;amp;",
    "[link](http://evil.example) ![img](http://evil.example/p.png) <http://evil.example>",
    "<![CDATA[x]]> <!-- c --> <?php echo 1; ?>",
    "<script>alert(1)</script>",
    "NUL\x00 BEL\x07 DEL\x7f C1\x85 lone-surrogate\ud800",
    "日本語 😀 ключ → ≥ ✓",
    "```\n<img src='x'>\n```",
    "\n".join(f"- item {i}" for i in range(50)),
]
FORBIDDEN_IN_PDF = (b"/URI", b"/Launch", b"/JavaScript", b"/JS", b"/EmbeddedFile", b"/OpenAction")


def _objects(pdf: bytes) -> bytes:
    """The PDF without its compressed streams, whose bytes spell a short name now and then."""
    return re.sub(rb"stream\r?\n.*?endstream", b"", pdf, flags=re.DOTALL)


@pytest.mark.parametrize("payload", HOSTILE)
def test_hostile_text_neither_breaks_the_render_nor_adds_actions(payload: str) -> None:
    document = _document()
    document["metadata"]["target"] = payload
    document["metadata"]["operator"] = payload
    document["metadata"]["scope"] = {"free": payload}
    document["scan_results"] = dict.fromkeys(document["scan_results"], payload)
    document["coverage"]["entries"] = [{"outcome": "reported", "surface": payload}]
    document["findings"][0].update(title=payload, description=payload, evidence=payload)
    document["labels"]["description"] = payload

    pdf = render_package_pdf(document)

    assert pdf.startswith(b"%PDF-")
    for forbidden in FORBIDDEN_IN_PDF:
        assert forbidden not in _objects(pdf)


def test_markup_in_text_is_printed_not_interpreted() -> None:
    document = _document()
    document["findings"][0]["title"] = '<img src="file:///etc/passwd"/> & <b>bold</b>'
    document["findings"][0]["description"] = "<font color='red'>x</font> [l](http://evil.example)"

    text = _text(render_package_pdf(document))

    assert '<img src="file:///etc/passwd"/> & <b>bold</b>' in text
    assert "<font color='red'>x</font>" in text
    assert "[l](http://evil.example)" in text


def test_many_large_findings_still_render() -> None:
    document = _document()
    document["findings"] = [
        {**copy.deepcopy(FINDING), "id": f"F-{i}", "description": "paragraph text " * 200}
        for i in range(128)
    ]

    reader = PdfReader(BytesIO(render_package_pdf(document)))

    assert len(reader.pages) > 50


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": "1"},
        {"language": "fr"},
        {"labels": ["not", "an", "object"]},
        {"labels": {"title": 5}},
        {"metadata": None},
        {"scan_results": "text"},
        {"findings": {"id": "x"}},
        {"findings": ["not an object"]},
        {"coverage": "text"},
        {"counts": []},
        {"narrative_fields": "description"},
        {"narrative_fields": [1]},
    ],
)
def test_contract_violations_are_refused(change: dict[str, Any]) -> None:
    with pytest.raises(DocumentError):
        render_package_pdf(_document(**change))


def test_coverage_entries_must_be_a_list() -> None:
    document = _document()
    document["coverage"]["entries"] = {"outcome": "reported"}

    with pytest.raises(DocumentError):
        render_package_pdf(document)


def _write(path: Path, document: Any) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_cli_writes_a_private_pdf_and_leaves_nothing_else(tmp_path: Path) -> None:
    source = _write(tmp_path / "in.json", _document())
    target = tmp_path / "out.pdf"

    assert main(["--input", str(source), "--output", str(target)]) == 0

    assert target.read_bytes().startswith(b"%PDF-")
    assert target.stat().st_mode & 0o777 == 0o600
    assert sorted(path.name for path in tmp_path.iterdir()) == ["in.json", "out.pdf"]


def test_cli_exit_codes_for_invalid_input_leave_no_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "out.pdf"
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    wrong = _write(tmp_path / "wrong.json", _document(version=9))
    listing = _write(tmp_path / "list.json", [1, 2])

    for source in (broken, wrong, listing, tmp_path / "missing.json"):
        assert main(["--input", str(source), "--output", str(target)]) == 2

    assert not target.exists()
    assert "invalid input" in capsys.readouterr().err


def test_cli_refuses_an_oversized_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _write(tmp_path / "in.json", _document())
    monkeypatch.setattr(package_pdf, "MAX_INPUT_BYTES", 10)

    assert main(["--input", str(source), "--output", str(tmp_path / "out.pdf")]) == 2


def test_cli_reports_a_render_failure_with_its_own_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write(tmp_path / "in.json", _document())

    def explode(_: Any) -> bytes:
        raise RuntimeError("renderer fault")

    monkeypatch.setattr(package_pdf, "render_package_pdf", explode)

    assert main(["--input", str(source), "--output", str(tmp_path / "out.pdf")]) == 3


def test_cli_runs_as_a_plain_script_in_isolated_mode(tmp_path: Path) -> None:
    source = _write(tmp_path / "in.json", _document("pt-BR"))
    target = tmp_path / "out.pdf"

    result = subprocess.run(  # noqa: S603 - fixed argv, no shell, our own file
        [sys.executable, "-I", str(MODULE), "--input", str(source), "--output", str(target)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "Sumário Executivo" in _text(target.read_bytes())


def test_describe_tells_the_web_which_copy_this_is(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The WEB reads this line to say that the copy on its server is outdated.
    caches = (package_pdf._fonts, package_pdf._only_in_mono)
    monkeypatch.setattr(package_pdf, "_FONT_DIRS", ())
    for cache in caches:
        cache.cache_clear()
    try:
        assert main(["--describe"]) == 0
        assert json.loads(capsys.readouterr().out) == {
            "document": 1,
            "layout": package_pdf.LAYOUT_VERSION,
            "fonts_embedded": False,
        }
        assert "SQL injection" in _text(render_package_pdf(_document()))
    finally:
        for cache in caches:
            cache.cache_clear()


def test_the_renderer_stays_a_leaf_that_never_imports_strix() -> None:
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "no relative imports: the file must run on its own"
            imported.add((node.module or "").split(".")[0])

    allowed = set(sys.stdlib_module_names) | {"reportlab", "markdown_it"}
    assert imported <= allowed, sorted(imported - allowed)


def test_the_catalog_is_summed_and_a_partial_check_never_counts_as_covered() -> None:
    text = _text(render_package_pdf(_document(catalog=CATALOG)))

    assert "Informational. Shows which checks the runtime evidence closed." in text
    assert re.search(r"Selected for this run\s+3\b", text)
    assert re.search(r"\bCovered\s+1\b", text)
    assert re.search(r"Partially covered\s+1\b", text)
    assert "Assessment Catalog" not in _text(render_package_pdf(_document(catalog=None)))


def test_an_unavailable_catalog_is_stated() -> None:
    text = _text(render_package_pdf(_document(catalog={"status": "unavailable", "reason": "x"})))

    assert "The catalog plan was not available for this run." in text


@pytest.mark.parametrize(
    "catalog",
    [
        "text",
        [],
        {"status": "maybe"},
        {"status": "ready"},
        {"status": "ready", "totals": {}, "groups": {}},
        {"status": "ready", "totals": [], "groups": []},
        {"status": "ready", "totals": {}, "groups": ["x"]},
        {"status": "ready", "totals": {}, "groups": [{"status": "done", "items": []}]},
        {"status": "ready", "totals": {}, "groups": [{"status": "open", "items": "x"}]},
        {"status": "ready", "totals": {}, "groups": [{"status": "open", "items": ["x"]}]},
    ],
)
def test_catalog_contract_violations_are_refused(catalog: Any) -> None:
    with pytest.raises(DocumentError):
        render_package_pdf(_document(catalog=catalog))


@pytest.mark.parametrize("payload", HOSTILE)
def test_hostile_catalog_text_neither_breaks_the_render_nor_adds_actions(payload: str) -> None:
    catalog = copy.deepcopy(CATALOG)
    for group in catalog["groups"]:
        for item in group["items"]:
            item.update(id=payload, title=payload, limits=payload, reason=payload, scope="partial")
    catalog["totals"] = dict.fromkeys(catalog["totals"], payload)
    document = _document(catalog=catalog)
    document["labels"]["catalog_limits"] = payload

    pdf = render_package_pdf(document)

    assert pdf.startswith(b"%PDF-")
    for forbidden in FORBIDDEN_IN_PDF:
        assert forbidden not in _objects(pdf)
