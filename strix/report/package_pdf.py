"""Standalone SHVIA report PDF renderer (replaces the WEB's headless Chromium).

The SHVIA WEB validates, redacts and translates a report package, then builds one JSON document
(``report-pdf-v1``) from it. This module turns that document into the client's PDF with reportlab.

It is a leaf on purpose: it imports only reportlab, markdown-it and the standard library, never
``strix``. Importing ``strix.interface`` pulls in the whole agent stack, so the WEB host could not
run it without installing all of Strix. As a file it runs from a small virtualenv::

    python -I package_pdf.py --input document.json --output report.pdf

The layout is the ShvIA + Blue3 report: a cover, a contents page, then executive summary,
methodology (with the coverage in short), technical analysis, recommendations and one page run per
finding. It is a client document, so what only the operator needs (full coverage records, model
accounting, revision history, digests) stays out; the Markdown report carries all of it.

The file is copied to the server by hand, so ``--describe`` prints ``LAYOUT_VERSION`` and the WEB
compares it with the one it expects. Raise it whenever the printed document changes.

Every dynamic string is escaped before it reaches reportlab's markup parser, and Markdown is parsed
with HTML, links, autolinks and images switched off, so report text cannot add tags, links or file
references. It deliberately shares nothing with the viewer's ``report_pdf.py``, which comes from
upstream: a refactor would conflict on every sync.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from io import BytesIO
from itertools import groupby
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from markdown_it import MarkdownIt
from markdown_it.token import Token
from markdown_it.tree import SyntaxTreeNode
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.pdfgen.canvas import FILL_EVEN_ODD
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    HRFlowable,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    XPreformatted,
)
from reportlab.platypus.tableofcontents import TableOfContents


if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence


__all__ = [
    "DOCUMENT_VERSION",
    "LAYOUT_VERSION",
    "MAX_INPUT_BYTES",
    "DocumentError",
    "main",
    "render_package_pdf",
]

DOCUMENT_VERSION = 1
# What the PDF looks like, not what the input holds. 1 was the plain layout of 1.2.36 to 1.3.0;
# 2 was the ShvIA + Blue3 layout of 1.3.1; 3 adds the incomplete-assessment warning to the cover.
LAYOUT_VERSION = 3
MAX_INPUT_BYTES = 16 * 1024 * 1024
LANGUAGES = ("en", "pt-BR")

EXIT_OK = 0
EXIT_INVALID_INPUT = 2
EXIT_RENDER_FAILED = 3

_SEVERITIES = ("critical", "high", "medium", "low", "info")
# What the coverage record can leave open (strix/report/coverage.py), worst first.
_GAP_KINDS = (
    "unreported_case_finding",
    "needs_follow_up",
    "unrecorded",
    "agent_recorded_no_coverage",
    "essential_case_evaluation",
    "essential_assessment_operation",
    "essential_plan_unavailable",
    "caveats",
    "other",
)
_CATALOG_STATUSES = ("covered", "partially_covered", "open", "consultative")
_OUTCOMES = ("reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up")
_DEFAULT_NARRATIVE = frozenset(
    {
        "title",
        "description",
        "impact",
        "counterevidence",
        "confidence_rationale",
        "severity_change_conditions",
        "technical_analysis",
        "poc_description",
        "remediation_steps",
        "fix_verification",
        "assumptions",
        "executive_summary",
        "methodology",
        "recommendations",
        "contextual_cvss_reasoning",
        "label",
        "reason",
        "detail",
    }
)
# The short facts of a finding, in the two-column grid under its title.
_FINDING_GRID = (
    "id",
    "cvss",
    "cwe",
    "confidence",
    "fix_effort",
    "timestamp",
    "method",
    "endpoint",
    "cve",
    "cvss_vector",
    "target",
)
_FINDING_BODY = (
    "description",
    "evidence",
    "impact",
    "counterevidence",
    "confidence_rationale",
    "severity_change_conditions",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "code_locations",
    "fix_verification",
    "assumptions",
    "dependency_metadata",
)
_LOCATION = frozenset(
    {"file", "start_line", "end_line", "label", "snippet", "fix_before", "fix_after"}
)
# Bookkeeping of the run, kept in the Markdown report and out of the client's document.
_FINDING_INTERNAL = frozenset({"finding_class", "assessment_evidence", "update_history"})

# The wording of the layout itself. Section and field names come from the document's `labels`.
_WORDING: dict[str, dict[str, str]] = {
    "en": {
        "kind": "Penetration Test Report",
        "subject": "Security assessment of {target}",
        "contents": "Contents",
        "target": "Target",
        "scan_id": "Run",
        "scan_mode": "Scan mode",
        "status": "Status",
        "started_at": "Started",
        "ended_at": "Completed",
        "duration_s": "Duration",
        "partner_1": "Penetration test performed by <b>Blue3</b>,",
        "partner_2": "a <b>ShvIA</b> partner.",
        "footer": "{kind} · {target} · Confidential  —  Performed by Blue3, a ShvIA partner",
        "page": "Page {page} of {total}",
        "finding": "Finding {number}",
        "full_title": "Full finding title: {title}",
        "total_one": "<b>1</b> finding in total in this assessment.",
        "total_many": "<b>{count}</b> findings in total in this assessment.",
        "number": "No.",
        "severity": "Severity",
        "title": "Finding",
        "id": "ID",
        "cvss": "CVSS",
        "cwe": "CWE",
        "cve": "CVE",
        "cvss_vector": "CVSS vector",
        "confidence": "Confidence",
        "fix_effort": "Fix effort",
        "timestamp": "Identified on",
        "method": "Method",
        "endpoint": "Endpoint",
        "coverage_total": "Surfaces assessed: <b>{count}</b>. "
        "The Markdown report carries the full record of each one.",
        "open": "Left open",
        "amount": "Count",
        "unreported_case_finding": "Findings the run confirmed and this report does not carry",
        "needs_follow_up": "Surfaces to follow up",
        "unrecorded": "Topics with no test on record",
        "agent_recorded_no_coverage": "Agents that recorded no coverage",
        "essential_case_evaluation": "Essential cases without a conclusion",
        "essential_assessment_operation": "Essential operations not observed",
        "essential_plan_unavailable": "Plan of essential checks unavailable",
        "caveats": "Caveats about how the run ended",
        "other": "Other",
        "unreported": "Findings the run confirmed and this report does not carry: {count}. "
        "Review the run before relying on this report.",
        "outcome": "Outcome",
        "surfaces": "Surfaces",
        "check": "Check status",
        "checks": "Checks",
        "ai": "This assessment was executed by AI agents.",
        "translated": "",
        "fix_before": "Code to replace",
        "suggested_fix": "Suggested fix",
    },
    "pt-BR": {
        "kind": "Relatório de Teste de Intrusão",
        "subject": "Avaliação de segurança de {target}",
        "contents": "Sumário",
        "target": "Alvo",
        "scan_id": "Execução",
        "scan_mode": "Modo de varredura",
        "status": "Situação",
        "started_at": "Início",
        "ended_at": "Conclusão",
        "duration_s": "Duração",
        "partner_1": "Teste de intrusão executado pela <b>Blue3</b>,",
        "partner_2": "parceira da <b>ShvIA</b>.",
        "footer": "{kind} · {target} · Confidencial  —  Executado pela Blue3, parceira da ShvIA",
        "page": "Página {page} de {total}",
        "finding": "Achado {number}",
        "full_title": "Título completo do achado: {title}",
        "total_one": "<b>1</b> achado no total nesta avaliação.",
        "total_many": "<b>{count}</b> achados no total nesta avaliação.",
        "number": "Nº",
        "severity": "Severidade",
        "title": "Achado",
        "id": "ID",
        "cvss": "CVSS",
        "cwe": "CWE",
        "cve": "CVE",
        "cvss_vector": "Vetor CVSS",
        "confidence": "Confiança",
        "fix_effort": "Esforço de correção",
        "timestamp": "Identificado em",
        "method": "Método",
        "endpoint": "Endpoint",
        "coverage_total": "Superfícies avaliadas: <b>{count}</b>. "
        "O relatório em Markdown traz o registro completo de cada uma.",
        "open": "Em aberto",
        "amount": "Quantidade",
        "unreported_case_finding": "Achados confirmados na execução e ausentes deste relatório",
        "needs_follow_up": "Superfícies a acompanhar",
        "unrecorded": "Temas sem teste registrado",
        "agent_recorded_no_coverage": "Agentes que não registraram cobertura",
        "essential_case_evaluation": "Casos essenciais sem conclusão",
        "essential_assessment_operation": "Operações essenciais não observadas",
        "essential_plan_unavailable": "Plano de verificações essenciais indisponível",
        "caveats": "Ressalvas sobre o término da execução",
        "other": "Outros",
        "unreported": "Achados confirmados na execução e ausentes deste relatório: {count}. "
        "Revise a execução antes de usar este relatório.",
        "outcome": "Resultado",
        "surfaces": "Superfícies",
        "check": "Situação da verificação",
        "checks": "Verificações",
        "ai": "Esta avaliação foi executada por agentes de IA.",
        "translated": "Texto traduzido do inglês; em caso de divergência, vale o original.",
        "fix_before": "Código a substituir",
        "suggested_fix": "Correção sugerida",
    },
}
# Fixed vocabulary of the engine, in the reader's words. A value outside it prints as it came.
_VALUES: dict[str, dict[str, dict[str, str]]] = {
    "en": {
        "scan_mode": {"quick": "Quick", "standard": "Standard", "deep": "Deep"},
        "status": {
            "completed": "Completed",
            "stopped": "Stopped",
            "failed": "Failed",
            "crashed": "Interrupted by a failure",
        },
        "confidence": {"low": "Low", "medium": "Medium", "high": "High"},
        "fix_effort": {"trivial": "Trivial", "low": "Low", "medium": "Medium", "high": "High"},
    },
    "pt-BR": {
        "scan_mode": {
            "quick": "Rápido (quick)",
            "standard": "Padrão (standard)",
            "deep": "Profundo (deep)",
        },
        "status": {
            "completed": "Concluído",
            "stopped": "Interrompido",
            "failed": "Falhou",
            "crashed": "Interrompido por falha",
        },
        "confidence": {"low": "Baixa", "medium": "Média", "high": "Alta"},
        "fix_effort": {"trivial": "Trivial", "low": "Baixo", "medium": "Médio", "high": "Alto"},
    },
}

_INK = colors.HexColor("#111317")
_TEXT = colors.HexColor("#1f2328")
_MUTED = colors.HexColor("#5b6470")
_FAINT = colors.HexColor("#8b93a0")
_BORDER = colors.HexColor("#e1e5ea")
_LIGHT_BG = colors.HexColor("#f5f6f8")
_ACCENT = colors.HexColor("#2350e6")
_WARN_BG = colors.HexColor("#fef3c7")
_WARN_BORDER = colors.HexColor("#d97706")
_CODE_RED = "#b31d28"
_SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#6b7280"),
}

_PAGE_W, _PAGE_H = A4
_MARGIN = 20 * mm
_CONTENT_W = _PAGE_W - 2 * _MARGIN
_TOP = 27 * mm
_BOTTOM = 22 * mm
_BODY_H = _PAGE_H - _TOP - _BOTTOM
_COVER_TOP = 80 * mm
_COVER_BOTTOM = 85 * mm
_CODE_COLUMNS = 108
_HEADING_ROOM = 76
_SECTION_ROOM = 90 * mm
_TITLE_LIMIT = 110
# A table row cannot split across pages, so a fact in the grid is short; a longer one prints below.
_FACT_LIMIT = 300
# The cover is one page; a longer target prints in full under the scope.
_COVER_LIMIT = 160
_MAX_INDENT = 96
# markdown-it drops, in silence, whatever is nested deeper than its limit (20 in this preset).
_MAX_NESTING = 60

# The marks as vector paths (SVG commands M L H V Q C Z, absolute), so the file needs no image
# beside it. ShvIA: brand/atual/logo-on-light.svg of the WEB, 224 x 64. Blue3: traced from its
# logo, 1000 x 295.
_Shape = tuple[str, str]
_SHIELD = "M32 4C40 8.7 47.7 10.3 54 10.3V31C54 44 45.1 53.9 32 60C18.9 53.9 10 44 10 31V10.3C16.3 "
_SHIELD += "10.3 24 8.7 32 4Z"
_SHIELD_LEFT = "M32 4C24 8.7 16.3 10.3 10 10.3V31C10 44 18.9 53.9 32 60Z"
_BRAIN_LEFT = (
    "M30.8 20.4C27.7 17.5 22.4 18.2 21.7 22C18.4 22.8 17 26.8 19.1 29.1"
    "C17.6 32.2 20 35.4 23.3 34.9C24.5 37.6 28.3 38.3 30.9 36.1Z"
)
_BRAIN_RIGHT = (
    "M33.2 20.4C36.3 17.5 41.6 18.2 42.3 22C45.6 22.8 47 26.8 44.9 29.1"
    "C46.4 32.2 44 35.4 40.7 34.9C39.5 37.6 35.7 38.3 33.1 36.1Z"
)
_SHVIA_SIZE = (224.0, 64.0)
_WORDMARK: tuple[_Shape, ...] = (
    (
        "#2a2d32",
        "M87.8 46.4C82.4 45.6 78.9 42.5 77.9 37.4C77.5 35.6 77.3 35.8 80.3 35.5"
        "C84 35.1 83.7 35 84.1 36.4C84.8 38.9 86.3 40.3 88.6 40.9C92.9 42 97.1 39.8 96.7 36.5"
        "C96.5 34.6 95.4 33.9 90.1 32.5C81.5 30.3 78.9 28 78.9 22.8C78.9 17 83.4 13.7 91.1 14.1"
        "C97.8 14.3 102.2 17.8 102.2 22.9L102.2 23.6L100.5 23.6C99.5 23.6 98.1 23.7 97.4 23.7"
        "C96.3 23.8 96 23.8 95.9 23.6C95 20.5 93.9 19.5 90.9 19.3C86.8 18.9 83.9 21 85.1 23.4"
        "C85.7 24.6 86.9 25.1 92.2 26.5C100.2 28.6 102.8 30.9 103.1 36C103.6 43.2 97 47.7 87.8 46.4"
        "ZM106.4 30.3L106.4 14.6L109.5 14.6L112.6 14.6L112.6 20.2L112.6 25.8L113.8 24.9"
        "C118.8 20.8 125.9 22.6 127 28.4C127.1 29 127.2 33 127.2 37.7L127.2 46L124.2 46L121.2 46"
        "L121.2 38.5C121.2 30.6 121.1 29.5 120.5 28.6C119.3 27 115.8 26.9 114.2 28.5"
        "C112.8 29.9 112.7 30.3 112.6 38.6L112.6 46L109.5 46L106.4 46L106.4 30.3ZM133.1 34.8"
        "C130.6 28.6 128.6 23.4 128.6 23.3C128.6 23.3 130 23.2 131.7 23.2L134.8 23.3L136.7 28.4"
        "C137.8 31.2 139 34.7 139.5 36.1L140.3 38.7L141.4 35.7C141.9 34 143.2 30.6 144.1 28"
        "L145.9 23.3L149 23.2L152.2 23.2L147.8 34.2C145.3 40.3 143.3 45.5 143.3 45.7"
        "C143.2 46 142.9 46 140.4 46L137.7 46L133.1 34.8Z",
    ),
    (
        "#2350e6",
        "M155.8 30.3L155.8 14.6L158.9 14.6L162 14.6L162 30.3L162 46L158.9 46L155.8 46L155.8 30.3Z"
        "M163 45.9C163 45.8 165.7 38.7 169.1 30.2L175.1 14.7L178.5 14.6L182 14.6L188.2 30.1"
        "C191.6 38.7 194.4 45.8 194.4 45.9C194.4 45.9 192.9 46 191 46L187.6 45.9L186.2 42.4"
        "L184.9 38.9L178.6 38.8L172.3 38.8L171 42.4L169.7 46L166.4 46C164.5 46 163 45.9 163 45.9Z"
        "M182.7 33.4C182.7 33.2 181.7 30.6 180.6 27.5C179.3 24 178.5 22.1 178.4 22.3"
        "C178.2 22.5 177.3 25.1 175 31.5L174.2 33.6L178.5 33.6C181.9 33.6 182.8 33.5 182.7 33.4Z",
    ),
)
_BLUE3_SIZE = (1000.0, 295.0)
_BLUE3: tuple[_Shape, ...] = (
    (
        "#29abe2",
        "M54 294C39 292 30 287 20 278C11 268 5 260 2 248L0 242L0 140L0 39L11 39L23 39L23 83L23 127"
        "L28 124C42 115 48 114 76 114C101 114 105 115 117 123C133 134 143 150 146 168"
        "C147 176 147 240 145 246C140 270 118 290 94 294C89 295 58 295 54 294ZM205 294"
        "C180 290 158 269 153 244C153 240 152 228 152 139L152 39L164 39L175 39L175 136"
        "C175 239 175 234 178 244C182 261 198 272 222 272C224 272 226 272 226 272"
        "C227 273 227 293 226 294C224 295 211 295 205 294ZM277 294C253 290 236 274 227 248L224 242"
        "L224 179C224 119 225 117 225 116C227 115 246 115 247 116C248 117 248 122 248 177L248 236"
        "L250 241C256 264 270 272 301 271C321 271 329 268 338 258C348 246 348 245 348 171"
        "C348 129 349 116 349 116C350 115 370 115 370 116C372 117 371 241 370 246"
        "C367 260 359 272 345 283C337 289 330 292 319 294C312 295 284 295 277 294ZM434 295"
        "C434 295 432 294 430 294C417 292 408 287 397 277C386 266 380 254 378 240"
        "C377 233 378 170 379 164C384 141 398 125 421 117C433 113 465 112 479 116"
        "C496 120 515 138 521 156C526 171 525 181 518 186C515 189 424 230 405 237"
        "C401 239 401 239 403 245C407 256 418 267 430 269C452 275 479 271 489 261"
        "C497 252 500 244 501 226C501 223 502 220 502 220C503 219 523 219 524 220"
        "C524 221 524 240 523 244C519 268 497 290 472 294C468 295 435 295 434 295ZM91 270"
        "C109 266 119 256 122 238C124 230 124 177 122 170C119 154 110 144 96 139L92 138L75 138"
        "C60 137 56 138 53 138C42 140 34 148 27 160C23 168 23 171 23 208L23 236L25 241"
        "C29 259 41 269 59 271C66 272 86 271 91 270ZM451 191L500 170L500 168"
        "C500 161 493 151 482 143C475 138 470 137 452 137C428 137 418 141 410 152"
        "C401 164 401 166 401 193C401 212 401 213 402 213C402 213 425 203 451 191ZM679 135"
        "C678 135 678 134 678 134C679 133 712 118 753 101C794 83 863 53 906 34C951 15 985 0 986 0"
        "C988 1 986 4 968 26C947 53 915 87 897 103L893 106L886 107C882 108 872 109 863 111"
        "C854 112 823 116 794 120C764 124 727 129 711 131C695 134 681 136 681 136"
        "C680 136 679 136 679 135Z",
    ),
    (
        "#0071bc",
        "M797 220C677 145 677 145 680 144C680 143 995 227 997 228C998 229 1000 231 1000 233"
        "C1000 236 979 256 962 269C947 280 924 293 917 294C915 294 910 291 797 220Z",
    ),
    (
        "#a0a0a0",
        "M538 294C537 294 537 277 538 277C538 277 554 276 573 276C612 276 611 276 619 272"
        "C627 268 633 260 635 249C636 242 635 222 634 219C631 213 630 213 607 213"
        "C596 213 587 213 587 213C587 212 586 208 586 204C586 200 587 196 587 195"
        "C587 195 596 195 606 195C636 195 636 195 636 173C635 162 635 159 634 154"
        "C631 146 626 139 618 135C611 131 611 131 572 131C554 131 538 131 538 131"
        "C537 130 537 114 538 114C538 113 610 113 614 114C631 117 646 131 652 149"
        "C654 155 654 159 654 174C654 191 653 194 648 201L646 204L648 206C653 214 654 218 654 238"
        "L654 253L652 259C648 271 644 278 634 285C627 290 620 293 612 294C608 295 538 295 538 294Z"
        "M822 165C821 165 789 159 750 153C678 141 678 141 678 139C678 137 678 137 718 135"
        "C739 134 783 132 816 131C848 129 875 128 876 128C878 129 876 131 870 136"
        "C857 147 842 157 829 164C826 166 826 166 822 165Z",
    ),
)

_INLINE_RULES_OFF = ["autolink", "image", "link"]
_BLOCK_MD = (
    MarkdownIt("commonmark", {"html": False, "linkify": False, "maxNesting": _MAX_NESTING})
    .enable("table")
    .disable([*_INLINE_RULES_OFF, "reference", "lheading"])
)
_FENCE_RE = re.compile(r" {0,3}(`{3,})([^`]*)")
# The words a fence may open with and the reader does not miss. Any other prints with the code.
_LANGUAGE_RE = re.compile(
    r"(?:bash|c|cmd|console|cpp|cs|csharp|css|csv|curl|diff|dockerfile|go|graphql|html|http|ini"
    r"|java|javascript|js|json|jsx|kotlin|log|lua|markdown|md|nginx|none|output|perl|php|plain"
    r"|plaintext|powershell|ps1|py|python|python3|rb|ruby|rust|sh|shell|sql|swift|text|toml|ts"
    r"|tsx|txt|typescript|xml|yaml|yml|zsh)?",
    re.IGNORECASE,
)
_UNSAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")


class DocumentError(ValueError):
    """The input document does not follow the ``report-pdf-v1`` contract."""


# --- Fonts -------------------------------------------------------------------------------------


class _Fonts(NamedTuple):
    sans: str
    bold: str
    mono: str
    embedded: bool


_FONT_FILES = {
    "ShviaSans": "LiberationSans-Regular.ttf",
    "ShviaSans-Bold": "LiberationSans-Bold.ttf",
    "ShviaSans-Italic": "LiberationSans-Italic.ttf",
    "ShviaSans-BoldItalic": "LiberationSans-BoldItalic.ttf",
    "ShviaMono": "DejaVuSansMono.ttf",
}
_FONT_DIRS = (
    Path(__file__).resolve().parent / "fonts",
    Path("/usr/share/fonts/truetype/liberation"),
    Path("/usr/share/fonts/truetype/liberation2"),
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/liberation-sans"),
    Path("/usr/share/fonts/liberation-sans-fonts"),
    Path("/usr/share/fonts/dejavu-sans-mono-fonts"),
)


@lru_cache(maxsize=1)
def _fonts() -> _Fonts:
    """Embed Liberation Sans and DejaVu Sans Mono, or fall back to the PDF's standard fonts.

    A PDF that does not embed its fonts depends on the reader's machine to draw them. The fallback
    keeps the report readable on a host without the two packages; ``--describe`` says which it is.
    """
    standard = _Fonts("Helvetica", "Helvetica-Bold", "Courier", embedded=False)
    found: dict[str, Path] = {}
    for name, file in _FONT_FILES.items():
        path = next((folder / file for folder in _FONT_DIRS if (folder / file).is_file()), None)
        if path is None:
            return standard
        found[name] = path
    try:
        for name, path in found.items():
            pdfmetrics.registerFont(TTFont(name, str(path)))
    except (OSError, TTFError):
        return standard
    pdfmetrics.registerFontFamily(
        "ShviaSans",
        normal="ShviaSans",
        bold="ShviaSans-Bold",
        italic="ShviaSans-Italic",
        boldItalic="ShviaSans-BoldItalic",
    )
    pdfmetrics.registerFontFamily(
        "ShviaMono",
        normal="ShviaMono",
        bold="ShviaMono",
        italic="ShviaMono",
        boldItalic="ShviaMono",
    )
    return _Fonts("ShviaSans", "ShviaSans-Bold", "ShviaMono", embedded=True)


@lru_cache(maxsize=1)
def _only_in_mono() -> frozenset[int]:
    """Characters the text font cannot draw and the mono font can (check marks, some arrows)."""
    fonts = _fonts()
    if not fonts.embedded:
        return frozenset()
    sans = pdfmetrics.getFont(fonts.sans).face.charToGlyph
    mono = pdfmetrics.getFont(fonts.mono).face.charToGlyph
    return frozenset(set(mono) - set(sans))


# --- Text --------------------------------------------------------------------------------------


def _normalize_text(value: Any) -> str:
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return _UNSAFE_TEXT_RE.sub("\ufffd", text)


def _markup(text: str) -> str:
    """Escape for reportlab's Paragraph markup, in a font that has each character."""
    if text.isascii() or not _only_in_mono():
        return html.escape(text)
    mono_only = _only_in_mono()
    parts: list[str] = []
    for borrowed, run in groupby(text, key=lambda char: ord(char) in mono_only):
        chunk = html.escape("".join(run))
        parts.append(f'<font face="{_fonts().mono}">{chunk}</font>' if borrowed else chunk)
    return "".join(parts)


def _esc(value: Any) -> str:
    return _markup(_normalize_text(value)).replace("\n", "<br/>")


def _plain(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def _clip(value: Any, limit: int) -> str:
    """One-line text bounded for a table cell: a table row cannot split across pages."""
    text = " ".join(_normalize_text(value).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _clip_words(value: Any, limit: int) -> str:
    text = _clip(value, 1200)
    if len(text) <= limit:
        return text
    head = text[: limit - 1]
    cut = head.rfind(" ")
    return (head[:cut] if cut > limit // 2 else head).rstrip(" ,;:-\u2014") + "\u2026"


def _fit(text: str, font: str, size: float, width: float) -> str:
    """Shorten a one-line text until it is no wider than ``width``."""
    if stringWidth(text, font, size) <= width:
        return text
    while text and stringWidth(text + "\u2026", font, size) > width:
        text = text[:-1]
    return text.rstrip() + "\u2026"


def _host(target: Any) -> str:
    """The target as a reader names it: no scheme, no trailing slash."""
    text = " ".join(_normalize_text(target).split())
    return re.sub(r"^[a-z][a-z0-9+.-]*://", "", text, flags=re.IGNORECASE).rstrip("/")


def _parse_moment(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(_clip(value, 64).replace(" UTC", "+00:00"))
        return moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        return None


def _moment(value: Any, language: str) -> str:
    """A run's time in UTC, in the reader's date order; anything else prints as it came."""
    moment = _parse_moment(value)
    if moment is None:
        return _clip(value, 64)
    return moment.strftime("%d/%m/%Y %H:%M UTC" if language == "pt-BR" else "%Y-%m-%d %H:%M UTC")


def _duration(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value < 1e9:
        return _clip(value, 64)
    minutes, seconds = divmod(int(value), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}min {seconds}s"
    return f"{minutes}min {seconds}s" if minutes else f"{seconds}s"


# --- Drawing -----------------------------------------------------------------------------------


def _draw_shape(canvas: Any, commands: str, *, fill: Any = None, stroke: Any = None) -> None:
    """Draw one SVG path (absolute M L H V Q C Z) in the canvas's current coordinates."""
    path = canvas.beginPath()
    x = y = 0.0
    for command, arguments in re.findall(r"([MLHVQCZ])([^MLHVQCZ]*)", commands):
        numbers = [float(number) for number in re.findall(r"-?\d*\.?\d+", arguments)]
        if command in "ML":
            for i in range(0, len(numbers), 2):
                x, y = numbers[i : i + 2]
                # A pair after the first one of an M is a line, as in SVG.
                (path.moveTo if command == "M" and i == 0 else path.lineTo)(x, y)
        elif command == "H":
            x = numbers[0]
            path.lineTo(x, y)
        elif command == "V":
            y = numbers[0]
            path.lineTo(x, y)
        elif command == "Q":
            for i in range(0, len(numbers), 4):
                cx, cy, ex, ey = numbers[i : i + 4]
                path.curveTo(
                    x + (cx - x) * 2 / 3,
                    y + (cy - y) * 2 / 3,
                    ex + (cx - ex) * 2 / 3,
                    ey + (cy - ey) * 2 / 3,
                    ex,
                    ey,
                )
                x, y = ex, ey
        elif command == "C":
            for i in range(0, len(numbers), 6):
                path.curveTo(*numbers[i : i + 6])
                x, y = numbers[i + 4], numbers[i + 5]
        else:
            path.close()
    if fill is not None:
        canvas.setFillColor(fill)
    if stroke is not None:
        canvas.setStrokeColor(stroke)
    canvas.drawPath(path, fill=fill is not None, stroke=stroke is not None, fillMode=FILL_EVEN_ODD)


def _draw_shvia_mark(canvas: Any) -> None:
    graphite, titanium, mist = map(colors.HexColor, ("#2a2d32", "#bfc4ca", "#f4f5f7"))
    canvas.setLineWidth(2)
    _draw_shape(canvas, _SHIELD, fill=mist, stroke=titanium)
    _draw_shape(canvas, _SHIELD_LEFT, fill=graphite)
    canvas.setLineWidth(1.25)
    _draw_shape(canvas, "M32 6V58", stroke=titanium)
    _draw_shape(canvas, _BRAIN_LEFT, fill=_ACCENT)
    canvas.setLineWidth(1.2)
    _draw_shape(canvas, _BRAIN_RIGHT, fill=mist, stroke=_ACCENT)
    for color, commands in _WORDMARK:
        _draw_shape(canvas, commands, fill=colors.HexColor(color))


def _draw_blue3_mark(canvas: Any) -> None:
    for color, commands in _BLUE3:
        _draw_shape(canvas, commands, fill=colors.HexColor(color))


def _place_mark(canvas: Any, mark: str, *, x: float, top: float, width: float) -> None:
    """Draw a mark with its top left corner at ``x``, ``top`` points below the page's edge."""
    size, draw = {
        "shvia": (_SHVIA_SIZE, _draw_shvia_mark),
        "blue3": (_BLUE3_SIZE, _draw_blue3_mark),
    }[mark]
    if not canvas.hasForm(mark):
        canvas.beginForm(mark, 0, 0, *size)
        draw(canvas)
        canvas.endForm()
    scale = width / size[0]
    canvas.saveState()
    canvas.translate(x, _PAGE_H - top)
    canvas.scale(scale, -scale)
    canvas.doForm(mark)
    canvas.restoreState()


def _styles() -> dict[str, ParagraphStyle]:
    fonts = _fonts()

    def style(name: str, **kwargs: Any) -> ParagraphStyle:
        kwargs.setdefault("fontName", fonts.sans)
        kwargs.setdefault("textColor", _TEXT)
        return ParagraphStyle(name, **kwargs)

    bold = fonts.bold
    return {
        "eyebrow": style("Eyebrow", fontName=bold, fontSize=8.5, leading=12, textColor=_MUTED),
        "cover_title": style(
            "CoverTitle", fontName=bold, fontSize=34, leading=41, textColor=_INK, spaceBefore=11
        ),
        "cover_target": style(
            "CoverTarget", fontSize=14, leading=19, textColor=_MUTED, spaceBefore=3
        ),
        "partner": style("Partner", fontSize=11.5, leading=16, textColor=_INK),
        "meta_label": style("MetaLabel", fontName=bold, fontSize=7.8, leading=11, textColor=_MUTED),
        "meta_value": style("MetaValue", fontSize=10, leading=14),
        "section": style("Section", fontName=bold, fontSize=19, leading=23, textColor=_INK),
        "finding": style("Finding", fontName=bold, fontSize=15, leading=19, textColor=_INK),
        "full_title": style("FullTitle", fontSize=8.5, leading=12, textColor=_MUTED, spaceBefore=5),
        "field": style(
            "Field",
            fontName=bold,
            fontSize=12,
            leading=15,
            textColor=_ACCENT,
            spaceBefore=14,
            spaceAfter=3,
        ),
        "heading": style(
            "Heading",
            fontName=bold,
            fontSize=12.5,
            leading=16,
            textColor=_INK,
            spaceBefore=14,
            spaceAfter=3,
        ),
        "subheading": style(
            "Subheading",
            fontName=bold,
            fontSize=11,
            leading=14.5,
            textColor=_INK,
            spaceBefore=8,
            spaceAfter=3,
        ),
        "body": style("Body", fontSize=9.6, leading=14, spaceAfter=6),
        "quote": style("Quote", fontSize=9.6, leading=14, spaceAfter=6, textColor=_MUTED),
        "muted": style("Muted", fontSize=8.5, leading=12, textColor=_MUTED, spaceAfter=6),
        "cell": style("Cell", fontSize=8, leading=10.6),
        "cell_head": style("CellHead", fontName=bold, fontSize=8, leading=10.6, textColor=_INK),
        # spaceBefore/spaceAfter must exceed borderPadding: reportlab does not reserve a bordered
        # paragraph's padding, so a smaller gap lets the box bleed over the text around it.
        "code": style(
            "Code",
            fontName=fonts.mono,
            fontSize=7.2,
            leading=9.5,
            backColor=_LIGHT_BG,
            borderColor=_BORDER,
            borderWidth=0.5,
            borderPadding=5,
            spaceBefore=11,
            spaceAfter=14,
        ),
        "count": style("Count", fontName=bold, fontSize=26, leading=33, alignment=TA_CENTER),
        "count_label": style(
            "CountLabel",
            fontName=bold,
            fontSize=7.5,
            leading=10,
            textColor=_MUTED,
            alignment=TA_CENTER,
        ),
        "badge": style(
            "Badge",
            fontName=bold,
            fontSize=8.5,
            leading=11,
            textColor=colors.white,
            alignment=TA_CENTER,
        ),
        "warning": style("Warning", fontName=bold, fontSize=9, leading=13),
        "contents_section": style(
            "ContentsSection", fontName=bold, fontSize=10.5, leading=21, spaceBefore=10
        ),
        "contents_finding": style("ContentsFinding", fontSize=9.6, leading=19.5, leftIndent=16),
    }


# --- Markdown ----------------------------------------------------------------------------------


def _inline(node: SyntaxTreeNode, size: float) -> str:
    """Reportlab markup for one inline Markdown node; every text it holds is escaped."""
    if node.type in {"strong", "em"}:
        tag = "b" if node.type == "strong" else "i"
        return f"<{tag}>{''.join(_inline(child, size) for child in node.children)}</{tag}>"
    if node.type == "code_inline":
        content = html.escape(node.content)
        face = _fonts().mono
        return f'<font face="{face}" size="{size * 0.905:.1f}" color="{_CODE_RED}">{content}</font>'
    if node.type == "hardbreak":
        return "<br/>"
    if node.type == "softbreak":
        return " "
    if node.children:
        return "".join(_inline(child, size) for child in node.children)
    # Anything else stays escaped so a parser extension cannot expose reportlab tags.
    return _markup(node.content)


def _md_paragraph(node: SyntaxTreeNode, style: ParagraphStyle, **kwargs: Any) -> Paragraph:
    markup = "".join(_inline(child, style.fontSize) for child in node.children)
    try:
        return Paragraph(markup, style, **kwargs)
    except ValueError:
        source = " ".join(child.content for child in node.children)
        return Paragraph(_esc(source), style, **kwargs)


def _indented(style: ParagraphStyle, indent: float, **kwargs: Any) -> ParagraphStyle:
    if not indent and not kwargs:
        return style
    return ParagraphStyle(f"{style.name}At{indent:g}", parent=style, leftIndent=indent, **kwargs)


def _code_block(text: str, styles: dict[str, ParagraphStyle], indent: float = 0) -> Flowable:
    """Code as it is, wrapped at the column the box holds; a wrapped line starts with an arrow."""
    fonts = _fonts()
    columns = max(20, _CODE_COLUMNS - round(indent / 4.33))
    arrow = f'<font color="{_FAINT.hexval().replace("0x", "#")}">\u21aa</font> '
    lines: list[str] = []
    for source in _normalize_text(text).strip("\n").split("\n"):
        lines.append(html.escape(source[:columns]))
        lines.extend(
            (arrow if fonts.embedded else "  ") + html.escape(source[start : start + columns - 2])
            for start in range(columns, len(source), columns - 2)
        )
    return XPreformatted("\n".join(lines) or "\u00a0", _indented(styles["code"], indent))


def _column_widths(rows: list[SyntaxTreeNode], longest: list[int]) -> list[float]:
    """Share the page by the length of each column, and leave every one room for a word."""
    bold, size = _fonts().bold, 8
    floors = []
    for column in zip(*(row.children for row in rows), strict=False):
        words = " ".join(cell.children[0].content for cell in column if cell.children).split()
        widest = max((stringWidth(word[:20], bold, size) for word in words), default=0)
        floors.append(min(max(widest + 11, 28), 56))
    weights = [min(max(length, 6), 60) for length in longest]
    shares = [_CONTENT_W * weight / sum(weights) for weight in weights]
    spare = [max(share - floor, 0) for share, floor in zip(shares, floors, strict=True)]
    factor = (_CONTENT_W - sum(floors)) / sum(spare)
    return [floor + extra * factor for floor, extra in zip(floors, spare, strict=True)]


def _rows_fit(rows: list[list[Paragraph]], widths: Sequence[float]) -> bool:
    """Whether each row fits on a page of its own, under the header that repeats above it."""
    head, *body = [
        max(cell.wrap(width - 10, _BODY_H)[1] for cell, width in zip(row, widths, strict=True)) + 9
        for row in rows
    ]
    return bool(head + max(body, default=0) <= _BODY_H)


def _md_table(node: SyntaxTreeNode, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    rows = [row for part in node.children for row in part.children]
    columns = len(rows[0].children) if rows else 0
    if not columns:
        return []
    longest = [
        max(len(cell.children[0].content) if cell.children else 0 for cell in column)
        for column in zip(*(row.children for row in rows), strict=False)
    ]
    if columns <= 8 and max(longest) <= 400:
        cells = [
            [
                _md_paragraph(cell, styles["cell_head" if i == 0 else "cell"])
                for cell in row.children
            ]
            for i, row in enumerate(rows)
        ]
        widths = _column_widths(rows, longest)
        if _rows_fit(cells, widths):
            return [_grid(cells, widths), Spacer(1, 10)]
    # A table row cannot split across pages, so tall cells print one under the other.
    return [
        _md_paragraph(cell, styles["body"])
        for row in rows
        for cell in row.children
        if cell.children
    ]


def _md_list(
    node: SyntaxTreeNode, styles: dict[str, ParagraphStyle], style: ParagraphStyle, indent: float
) -> list[Flowable]:
    flow: list[Flowable] = []
    # The text may refer to a step by its number, so it prints as typed. "1. 1. 1." is how Markdown
    # leaves the count to the reader.
    typed = [item.info for item in node.children]
    counted = len(typed) > 1 and len(set(typed)) == 1
    start = int(node.attrs.get("start", 1))
    inner = min(indent + 16, _MAX_INDENT)
    for index, item in enumerate(node.children):
        marker = f"{start + index if counted else item.info}{item.markup}"
        if node.type == "bullet_list":
            marker = "\u2022"
        # Two digits start a little further left, so every item's text stays on one line down.
        outdent = 3.4 * max(0, len(marker) - 2)
        pending = marker
        for child in item.children:
            if pending and child.type == "paragraph":
                hanging = _indented(
                    style,
                    inner,
                    bulletIndent=indent - outdent,
                    bulletFontName=_fonts().sans,
                    bulletFontSize=style.fontSize,
                )
                flow.append(_md_paragraph(child, hanging, bulletText=pending))
                pending = ""
            else:
                flow.extend(_md_block(child, styles, style, inner))
    return flow


def _md_block(  # noqa: PLR0911 - one return per kind of block
    node: SyntaxTreeNode, styles: dict[str, ParagraphStyle], style: ParagraphStyle, indent: float
) -> list[Flowable]:
    if node.type == "heading":
        level = "heading" if style.name == "Narrative" else "subheading"
        return [CondPageBreak(_HEADING_ROOM), _md_paragraph(node, styles[level])]
    if node.type in {"fence", "code_block"}:
        # Only a language name may go: anything else on the fence's own line is content.
        info = node.info.strip()
        first = "" if _LANGUAGE_RE.fullmatch(info) else f"{info}\n"
        return [_code_block(first + node.content, styles, indent)]
    if node.type in {"bullet_list", "ordered_list"}:
        return _md_list(node, styles, style, indent)
    if node.type == "blockquote":
        return [
            flowable
            for child in node.children
            for flowable in _md_block(child, styles, styles["quote"], min(indent + 12, _MAX_INDENT))
        ]
    if node.type == "hr":
        return [HRFlowable(width="100%", thickness=0.5, color=_BORDER, spaceBefore=6, spaceAfter=8)]
    if node.type == "table":
        return _md_table(node, styles)
    if node.children:
        paragraph = _md_paragraph(node, _indented(style, indent))
        # A paragraph that is only a bold phrase is a heading in all but name.
        parts = node.children[0].children if node.children[0].type == "inline" else node.children
        if len(parts) == 1 and parts[0].type == "strong":
            return [CondPageBreak(_HEADING_ROOM), paragraph]
        return [paragraph]
    return [Paragraph(_esc(node.content), _indented(style, indent))] if node.content else []


def _cells(line: str) -> int:
    """How many cells a table row has as typed; the parser keeps only as many as the header."""
    cells = re.split(r"(?<!\\)\|", line.lstrip(" >").rstrip())
    return len(cells) - (cells[0] == "") - (len(cells) > 1 and cells[-1] == "")


def _keep_wide_tables(tokens: list[Token], text: str) -> list[Token]:
    """Replace a table that would lose cells by its source: an unescaped ``|`` splits a payload."""
    lines = text.split("\n")
    kept: list[Token] = []
    skipping: Token | None = None
    for index, token in enumerate(tokens):
        if skipping is not None:
            if token.type == "table_close" and token.level == skipping.level:
                skipping = None
            continue
        if token.type == "table_open" and token.map:
            start, end = token.map
            head = next(i for i in range(index, len(tokens)) if tokens[i].type == "thead_close")
            columns = sum(item.type == "th_open" for item in tokens[index:head])
            if any(_cells(line) > columns for line in lines[start + 2 : end]):
                source = "\n".join(lines[start:end])
                kept.append(Token("fence", "", 0, content=source, level=token.level))
                skipping = token
                continue
        kept.append(token)
    return kept


def _markdown(md: str, styles: dict[str, ParagraphStyle], *, narrative: bool) -> list[Flowable]:
    """Render Markdown to flowables. ``narrative`` text has larger headings than a finding field.

    Text the parser cannot hold (nested past its limit, or past Python's) prints as it was typed.
    """
    style = ParagraphStyle("Narrative", parent=styles["body"]) if narrative else styles["body"]
    text = _normalize_text(md)
    tokens = _BLOCK_MD.parse(text)
    if any(token.level >= _MAX_NESTING - 1 for token in tokens):
        return [_code_block(text, styles)]
    try:
        tree = SyntaxTreeNode(_keep_wide_tables(tokens, text))
        return [block for node in tree.children for block in _md_block(node, styles, style, 0)]
    except RecursionError:
        return [_code_block(text, styles)]


def _has_fenced_block(text: str) -> bool:
    opened = 0
    for line in text.split("\n"):
        fence = _FENCE_RE.fullmatch(line)
        if fence and not opened:
            opened = len(fence[1])
        elif fence and len(fence[1]) >= opened and not fence[2].strip():
            return True
    return False


def _unfenced(text: str) -> str:
    """The code inside a value that is one fenced block and nothing else; any other value as is."""
    lines = _normalize_text(text).strip().split("\n")
    opening, closing = _FENCE_RE.fullmatch(lines[0]), _FENCE_RE.fullmatch(lines[-1])
    if len(lines) < 2 or not opening or not closing or closing[2].strip():
        return text
    if len(closing[1]) < len(opening[1]) or not _LANGUAGE_RE.fullmatch(opening[2].strip()):
        return text
    return text if _has_fenced_block("\n".join(lines[:-1])) else "\n".join(lines[1:-1])


# --- Document ----------------------------------------------------------------------------------


def _check_catalog(catalog: Any) -> None:
    if not isinstance(catalog, dict) or catalog.get("status") not in {"ready", "unavailable"}:
        raise DocumentError("catalog must be null or an object with a ready or unavailable status")
    if catalog["status"] == "unavailable":
        return
    totals, groups = catalog.get("totals"), catalog.get("groups")
    if not isinstance(totals, dict) or not isinstance(groups, list):
        raise DocumentError("catalog needs totals and groups")
    for group in groups:
        if (
            not isinstance(group, dict)
            or group.get("status") not in _CATALOG_STATUSES
            or not isinstance(group.get("items"), list)
            or not all(isinstance(item, dict) for item in group["items"])
        ):
            raise DocumentError("catalog groups must hold a known status and a list of objects")


class _Document:
    """A validated ``report-pdf-v1`` document plus the small helpers the layout needs."""

    def __init__(self, raw: Mapping[str, Any]) -> None:
        if raw.get("version") != DOCUMENT_VERSION:
            raise DocumentError(f"unsupported document version: {raw.get('version')!r}")
        language = raw.get("language")
        if language not in LANGUAGES:
            raise DocumentError(f"unsupported language: {language!r}")
        labels = raw.get("labels")
        if not isinstance(labels, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in labels.items()
        ):
            raise DocumentError("labels must be an object of strings")
        metadata = raw.get("metadata")
        if not isinstance(metadata, dict):
            raise DocumentError("metadata must be an object")
        scan_results = raw.get("scan_results")
        if not isinstance(scan_results, dict):
            raise DocumentError("scan_results must be an object")
        findings = raw.get("findings")
        if findings is not None and not (
            isinstance(findings, list) and all(isinstance(item, dict) for item in findings)
        ):
            raise DocumentError("findings must be null or a list of objects")
        coverage = raw.get("coverage")
        if coverage is not None and not isinstance(coverage, dict):
            raise DocumentError("coverage must be null or an object")
        if isinstance(coverage, dict) and not isinstance(coverage.get("entries", []), list):
            raise DocumentError("coverage.entries must be a list")
        counts = raw.get("counts")
        if counts is not None and not isinstance(counts, dict):
            raise DocumentError("counts must be null or an object")
        catalog = raw.get("catalog")
        if catalog is not None:
            _check_catalog(catalog)
        narrative = raw.get("narrative_fields")
        if narrative is not None and not (
            isinstance(narrative, list) and all(isinstance(item, str) for item in narrative)
        ):
            raise DocumentError("narrative_fields must be a list of strings")

        self.language: str = language
        self.labels: Mapping[str, str] = labels
        self.metadata: Mapping[str, Any] = metadata
        self.scan_results: Mapping[str, Any] = scan_results
        self.findings: list[dict[str, Any]] | None = findings
        self.coverage: Mapping[str, Any] | None = coverage
        self.catalog: Mapping[str, Any] | None = catalog
        self.counts: Mapping[str, Any] = counts or {}
        self.incomplete = bool(raw.get("incomplete"))
        self.omitted_fields = bool(raw.get("omitted_fields"))
        self.source_sha256 = str(raw.get("source_sha256") or "")
        self.narrative = frozenset(narrative) if narrative is not None else _DEFAULT_NARRATIVE
        self.target = _host(metadata.get("target") or self.unknown())

    def label(self, key: str) -> str:
        value = self.labels.get(key)
        return value if value else key.replace("_", " ").upper()

    def unknown(self) -> str:
        return self.label("unknown")

    def word(self, key: str, **values: Any) -> str:
        return _WORDING[self.language][key].format(**values)

    def value(self, key: str, value: Any) -> str:
        """A short fact in the reader's words, bounded so its table row fits a page."""
        if value is None or value == "":
            return self.unknown()
        if key in {"started_at", "ended_at", "timestamp"}:
            return _moment(value, self.language)
        if key == "duration_s":
            return _duration(value)
        if isinstance(value, float):
            return f"{value:.1f}"  # a CVSS score has one decimal place
        known = _VALUES[self.language].get(key, {})
        return known.get(str(value).lower()) or _clip(_plain(value), _FACT_LIMIT)

    def count(self, level: str) -> int:
        value = self.counts.get(level, 0)
        return value if isinstance(value, int) else 0


def _assessment_incomplete(doc: _Document) -> bool:
    """Whether the run lacks a complete coverage record (the rule behind exit code 3).

    An unknown findings list or a partial package counts too. A surface left open by an
    assessment that did finish does not: a ``needs_follow_up`` gap leaves ``complete`` true, and
    the coverage section still lists it.
    """
    if doc.findings is None or doc.metadata.get("partial") or doc.coverage is None:
        return True
    completeness = doc.coverage.get("completeness")
    return not (isinstance(completeness, dict) and completeness.get("complete") is True)


def _severity(finding: Mapping[str, Any]) -> str:
    level = str(finding.get("severity")).lower().strip()
    return level if level in _SEVERITIES else "low"


# --- Blocks ------------------------------------------------------------------------------------


def _anchored(paragraph: Paragraph, level: int, title: str, key: str) -> Paragraph:
    """Mark a heading for the contents page and the PDF outline."""
    paragraph.contents_entry = (level, title, key)
    return paragraph


def _heading_rule() -> HRFlowable:
    return HRFlowable(width="100%", thickness=0.8, color=_ACCENT, spaceBefore=4, spaceAfter=10)


def _section(
    doc: _Document, styles: dict[str, ParagraphStyle], number: int, key: str
) -> list[Flowable]:
    title = f"{number}. {_clip(doc.label(key), 160)}"
    heading = Paragraph(_esc(title), styles["section"])
    return [_anchored(heading, 0, title, f"section-{number}"), _heading_rule()]


def _grid(rows: list[list[Any]], widths: Sequence[float]) -> Table:
    """A bordered table whose first row is its header, repeated on every page it reaches."""
    table = Table(rows, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def _warning(styles: dict[str, ParagraphStyle], text: str) -> Table:
    table = Table([[Paragraph(_esc(_clip(text, 600)), styles["warning"])]], colWidths=[_CONTENT_W])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _WARN_BG),
                ("LINEBEFORE", (0, 0), (0, -1), 3, _WARN_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return table


def _severity_badge(doc: _Document, styles: dict[str, ParagraphStyle], level: str) -> Table:
    label = _clip(doc.label(level).upper(), 40)
    width = max(52, stringWidth(label, _fonts().bold, 8.5) + 28)
    table = Table([[Paragraph(_esc(label), styles["badge"])]], colWidths=[width], rowHeights=[19])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _SEVERITY_COLORS[level]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    table.spaceBefore = 8
    table.spaceAfter = 8
    return table


def _severity_tiles(doc: _Document, styles: dict[str, ParagraphStyle]) -> Table:
    levels = [level for level in _SEVERITIES if level != "info" or doc.count("info")]
    cells: list[list[Flowable]] = []
    for level in levels:
        number = ParagraphStyle(
            f"Count{level}", parent=styles["count"], textColor=_SEVERITY_COLORS[level]
        )
        label = _clip(doc.label(level).upper(), 30)
        cells.append(
            [
                Paragraph(str(doc.count(level)), number),
                Paragraph(_esc(label), styles["count_label"]),
            ]
        )
    table = Table([cells], colWidths=[_CONTENT_W / len(levels)] * len(levels))
    rules: list[tuple[Any, ...]] = [
        ("TOPPADDING", (0, 0), (-1, -1), 11),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
    ]
    rules.extend(
        ("LINEABOVE", (index, 0), (index, 0), 3, _SEVERITY_COLORS[level])
        for index, level in enumerate(levels)
    )
    table.setStyle(TableStyle(rules))
    return table


def _findings_table(
    doc: _Document, styles: dict[str, ParagraphStyle], findings: list[dict[str, Any]]
) -> Table:
    keys = ("number", "severity", "cvss", "title", "fix_effort")
    rows = [[Paragraph(_esc(doc.word(key)), styles["cell_head"]) for key in keys]]
    for number, finding in enumerate(findings, start=1):
        level = _severity(finding)
        colored = ParagraphStyle(
            f"Cell{level}", parent=styles["cell_head"], textColor=_SEVERITY_COLORS[level]
        )
        cvss, effort = finding.get("cvss"), finding.get("fix_effort")
        cells = [
            Paragraph(str(number), styles["cell"]),
            Paragraph(_esc(_clip(doc.label(level).upper(), 30)), colored),
            Paragraph(
                _esc("\u2014" if cvss is None else _clip(doc.value("cvss", cvss), 12)),
                styles["cell"],
            ),
            Paragraph(_esc(_clip(finding.get("title") or doc.unknown(), 300)), styles["cell"]),
            Paragraph(
                _esc("\u2014" if effort is None else _clip(doc.value("fix_effort", effort), 40)),
                styles["cell"],
            ),
        ]
        rows.append(cells)
    return _grid(rows, [10 * mm, 28 * mm, 14 * mm, 92 * mm, _CONTENT_W - 144 * mm])


# --- Sections ----------------------------------------------------------------------------------


def _cover(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    """The part of the cover that can grow; ``_Template`` draws the marks and the partner's box."""
    rows = [("target", _clip(doc.target, _COVER_LIMIT))]
    rows += [
        (key, _clip(doc.value(key, doc.metadata.get(key)), 160))
        for key in ("scan_id", "scan_mode", "status", "started_at", "ended_at", "duration_s")
    ]
    table = Table(
        [
            [
                Paragraph(_esc(doc.word(key).upper()), styles["meta_label"]),
                Paragraph(_esc(value), styles["meta_value"]),
            ]
            for key, value in rows
        ],
        colWidths=[44 * mm, _CONTENT_W - 44 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, _BORDER),
            ]
        )
    )
    rule = HRFlowable(
        width=40 * mm,
        thickness=2.5,
        color=_ACCENT,
        lineCap="round",
        hAlign="LEFT",
        spaceBefore=9,
        spaceAfter=16,
    )
    story: list[Flowable] = [
        Paragraph(_esc(doc.word("kind").upper()), styles["eyebrow"]),
        Paragraph(_esc(_clip(doc.label("title"), 80)), styles["cover_title"]),
        Paragraph(_esc(_clip_words(doc.target, 120)), styles["cover_target"]),
        rule,
        table,
    ]
    if _assessment_incomplete(doc):
        story.extend([Spacer(1, 10), _warning(styles, doc.label("incomplete"))])
    return story


def _contents(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    contents = TableOfContents(
        levelStyles=[styles["contents_section"], styles["contents_finding"]],
        dotsMinLevel=0,
        tableStyle=TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        ),
    )
    return [Paragraph(_esc(doc.word("contents")), styles["section"]), _heading_rule(), contents]


def _prose(doc: _Document, styles: dict[str, ParagraphStyle], key: str) -> list[Flowable]:
    value = doc.scan_results.get(key)
    if not isinstance(value, str) or not value.strip():
        return [Paragraph(_esc(doc.unknown()), styles["body"])]
    return _markdown(value, styles, narrative=True)


def _summary(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    story = _section(doc, styles, 1, "executive_summary")
    if _assessment_incomplete(doc):
        story.extend([_warning(styles, doc.label("incomplete")), Spacer(1, 10)])
    if unreported := dict(_open_counts(doc)).get("unreported_case_finding"):
        story.append(_warning(styles, doc.word("unreported", count=unreported)))
        story.append(Spacer(1, 10))
    if doc.findings is None:
        story.append(Paragraph(_esc(doc.unknown()), styles["body"]))
    else:
        total = len(doc.findings)
        sentence = doc.word("total_one" if total == 1 else "total_many", count=total)
        story.extend([_severity_tiles(doc, styles), Spacer(1, 8)])
        if total:
            story.append(Paragraph(sentence, styles["body"]))
            story.extend([_findings_table(doc, styles, doc.findings), Spacer(1, 12)])
        else:
            story.append(Paragraph(_esc(doc.label("empty")), styles["body"]))
    story.extend(_prose(doc, styles, "executive_summary"))
    return story


def _open_counts(doc: _Document) -> list[tuple[str, int]]:
    """What the run left open, by kind, worst first. A kind this file does not know is 'other'."""
    if doc.coverage is None:
        return []
    gaps = doc.coverage.get("gaps")
    completeness = doc.coverage.get("completeness")
    caveats = completeness.get("caveats") if isinstance(completeness, dict) else None
    counts = dict.fromkeys(_GAP_KINDS, 0)
    for gap in gaps if isinstance(gaps, list) else []:
        kind = str(gap.get("kind")) if isinstance(gap, dict) else ""
        kind = "unrecorded" if kind.startswith("unrecorded_") else kind
        counts[kind if kind in counts else "other"] += 1
    counts["caveats"] = len(caveats) if isinstance(caveats, list) else 0
    return [(kind, count) for kind, count in counts.items() if count]


def _coverage(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    """The coverage in short: how much was assessed and how much stays open."""
    story: list[Flowable] = [
        CondPageBreak(60 * mm),
        Paragraph(_esc(_clip(doc.label("coverage"), 160)), styles["heading"]),
    ]
    if doc.coverage is None:
        story.append(_warning(styles, f"{doc.unknown()}. {doc.label('incomplete')}"))
        return story
    entries = [entry for entry in doc.coverage.get("entries", []) if isinstance(entry, dict)]
    story.append(Paragraph(doc.word("coverage_total", count=len(entries)), styles["body"]))
    outcomes = [
        (outcome, sum(entry.get("outcome") == outcome for entry in entries))
        for outcome in _OUTCOMES
    ]
    rows = [(doc.label(outcome), count) for outcome, count in outcomes if count]
    if unnamed := len(entries) - sum(count for _, count in outcomes):
        rows.append((doc.word("other"), unnamed))
    head = (doc.word("outcome"), doc.word("surfaces"))
    story.extend([_count_table(styles, head, rows), Spacer(1, 10)])
    if still_open := _open_counts(doc):
        rows = [(doc.word(kind), count) for kind, count in still_open]
        head = (doc.word("open"), doc.word("amount"))
        story.extend([_count_table(styles, head, rows), Spacer(1, 10)])
    if doc.incomplete:
        story.extend([_warning(styles, doc.label("incomplete")), Spacer(1, 10)])
    return story


def _count_table(
    styles: dict[str, ParagraphStyle], head: tuple[str, str], rows: list[tuple[str, Any]]
) -> Table:
    cells = [[Paragraph(_esc(text), styles["cell_head"]) for text in head]]
    cells.extend(
        [
            Paragraph(_esc(_clip(label, 160)), styles["cell"]),
            Paragraph(_esc(_clip(count, 12)), styles["cell"]),
        ]
        for label, count in rows
    )
    table = _grid(cells, [90 * mm, 30 * mm])
    table.hAlign = "LEFT"
    return table


def _catalog(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    """Informational: how many of the selected checks the runtime evidence closed."""
    if doc.catalog is None:
        return []
    story: list[Flowable] = [
        CondPageBreak(50 * mm),
        Paragraph(_esc(_clip(doc.label("catalog"), 160)), styles["heading"]),
    ]
    if doc.catalog.get("status") != "ready":
        story.append(Paragraph(_esc(doc.label("catalog_unavailable")), styles["body"]))
        return story
    totals = doc.catalog["totals"]
    rows = [
        (doc.label(f"catalog_{key}"), totals.get(key, 0))
        for key in ("selected", *_CATALOG_STATUSES)
    ]
    story.append(Paragraph(_esc(doc.label("catalog_intro")), styles["body"]))
    story.append(_count_table(styles, (doc.word("check"), doc.word("checks")), rows))
    story.append(Spacer(1, 10))
    return story


def _methodology(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    note = f"{doc.word('ai')} {doc.word('translated')}".strip()
    target = f"<b>{doc.word('target')}</b>: {_esc(doc.target)}"
    return [
        *_section(doc, styles, 2, "methodology"),
        *([Paragraph(target, styles["body"])] if len(doc.target) > _COVER_LIMIT else []),
        *_prose(doc, styles, "methodology"),
        Paragraph(_esc(note), styles["muted"]),
        *_coverage(doc, styles),
        *_catalog(doc, styles),
    ]


def _finding_grid(
    doc: _Document, styles: dict[str, ParagraphStyle], finding: Mapping[str, Any]
) -> list[Flowable]:
    cells: list[Any] = []
    for key in _FINDING_GRID:
        if finding.get(key) in (None, "", []):
            continue
        cells.extend(
            [
                Paragraph(_esc(doc.word(key).upper()), styles["meta_label"]),
                Paragraph(_esc(doc.value(key, finding[key])), styles["cell"]),
            ]
        )
    if not cells:
        return []
    if len(cells) % 4:
        cells.extend(["", ""])
    rows = [cells[start : start + 4] for start in range(0, len(cells), 4)]
    label, value = 33 * mm, _CONTENT_W / 2 - 33 * mm
    table = Table(rows, colWidths=[label, value, label, value])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return [table, Spacer(1, 6)]


def _code_locations(
    doc: _Document, styles: dict[str, ParagraphStyle], locations: Any
) -> list[Flowable]:
    if not isinstance(locations, list) or not all(isinstance(item, dict) for item in locations):
        return [_code_block(_plain(locations), styles)]
    flow: list[Flowable] = []
    for item in locations:
        lines = "-".join(str(item[key]) for key in ("start_line", "end_line") if item.get(key))
        place = f"{item.get('file') or doc.unknown()}{':' if lines else ''}{lines}"
        note = f" \u2014 {_plain(item['label'])}" if item.get("label") else ""
        flow.append(CondPageBreak(_HEADING_ROOM))
        flow.append(Paragraph(f"<b>{_esc(place)}</b>{_esc(note)}", styles["body"]))
        snippet, before = item.get("snippet"), item.get("fix_before")
        if snippet:
            flow.append(_code_block(_unfenced(_plain(snippet)), styles))
        if before and before != snippet:
            flow.append(Paragraph(_esc(doc.word("fix_before")), styles["body"]))
            flow.append(_code_block(_unfenced(_plain(before)), styles))
        if item.get("fix_after"):
            flow.append(Paragraph(_esc(doc.word("suggested_fix")), styles["body"]))
            flow.append(_code_block(_unfenced(_plain(item["fix_after"])), styles))
        if rest := {key: value for key, value in item.items() if key not in _LOCATION and value}:
            flow.append(_code_block(_plain(rest), styles))
    return flow


def _field(
    doc: _Document, styles: dict[str, ParagraphStyle], key: str, value: Any
) -> list[Flowable]:
    if key == "code_locations":
        return _code_locations(doc, styles, value)
    # Evidence is prose around fenced captures, or one raw capture. Any other field is literal.
    fenced = key == "evidence" and isinstance(value, str) and _has_fenced_block(value)
    if isinstance(value, str) and (key in doc.narrative or fenced):
        return _markdown(value, styles, narrative=False)
    return [_code_block(_unfenced(_plain(value)), styles)]


def _finding(
    doc: _Document, styles: dict[str, ParagraphStyle], number: int, finding: dict[str, Any]
) -> list[Flowable]:
    title = _clip(finding.get("title") or doc.unknown(), 1000)
    short = _clip_words(title, _TITLE_LIMIT)
    heading = f"{doc.word('finding', number=number)} \u2014 {short}"
    story: list[Flowable] = [
        _anchored(Paragraph(_esc(heading), styles["finding"]), 1, heading, f"finding-{number}")
    ]
    if short != title:
        story.append(Paragraph(_esc(doc.word("full_title", title=title)), styles["full_title"]))
    story.append(_severity_badge(doc, styles, _severity(finding)))
    story.extend(_finding_grid(doc, styles, finding))
    for key in _FINDING_GRID:
        whole = " ".join(_normalize_text(_plain(finding.get(key) or "")).split())
        if len(whole) > _FACT_LIMIT:
            story.extend([CondPageBreak(_HEADING_ROOM), Paragraph(doc.word(key), styles["field"])])
            story.append(Paragraph(_esc(whole), styles["body"]))
    printed = {"title", "severity", *_FINDING_GRID, *_FINDING_BODY, *_FINDING_INTERNAL}
    for key in (*_FINDING_BODY, *(key for key in finding if key not in printed)):
        value = finding.get(key)
        if value in (None, "", [], {}):
            continue
        # The proof's code follows its description, under one heading.
        if key != "poc_script_code" or not finding.get("poc_description"):
            label = doc.labels.get(f"finding_{key}") or doc.labels.get(key)
            name = _clip(label or key.replace("_", " ").capitalize(), 160)
            story.extend([CondPageBreak(_HEADING_ROOM), Paragraph(_esc(name), styles["field"])])
        story.extend(_field(doc, styles, key, value))
    return story


def _findings(doc: _Document, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    story = _section(doc, styles, 5, "findings")
    if doc.findings is None:
        story.append(_warning(styles, doc.unknown()))
    elif not doc.findings:
        story.append(Paragraph(_esc(doc.label("empty")), styles["body"]))
    if doc.omitted_fields:
        story.append(Paragraph(_esc(doc.label("omitted")), styles["muted"]))
    for number, finding in enumerate(doc.findings or [], start=1):
        if number > 1:
            story.append(PageBreak())
        story.extend(_finding(doc, styles, number, finding))
    return story


# --- Pages -------------------------------------------------------------------------------------


class _Template(BaseDocTemplate):  # type: ignore[misc]  # reportlab base is untyped
    """The cover and the report page, built in passes: the contents and 'Page X of N' need them."""

    def __init__(
        self, buffer: BytesIO, doc: _Document, styles: dict[str, ParagraphStyle], **kwargs: Any
    ) -> None:
        super().__init__(buffer, pagesize=A4, **kwargs)
        self._report = doc
        self._styles = styles
        self._total = 0
        padding = {"leftPadding": 0, "rightPadding": 0, "topPadding": 0, "bottomPadding": 0}
        cover_height = _PAGE_H - _COVER_TOP - _COVER_BOTTOM
        cover = Frame(_MARGIN, _COVER_BOTTOM, _CONTENT_W, cover_height, id="cover", **padding)
        body = Frame(_MARGIN, _BOTTOM, _CONTENT_W, _BODY_H, id="body", **padding)
        self.addPageTemplates(
            [
                PageTemplate("cover", [cover], onPage=self._draw_cover),
                PageTemplate("body", [body], onPage=self._draw_page),
            ]
        )

    def afterFlowable(self, flowable: Flowable) -> None:  # noqa: N802 - reportlab API
        entry = getattr(flowable, "contents_entry", None)
        if entry is None:
            return
        level, title, key = entry
        self.canv.bookmarkPage(key)
        self.canv.addOutlineEntry(title, key, level)
        style = self._styles["contents_finding" if level else "contents_section"]
        width = _CONTENT_W - style.leftIndent - 30
        line = _fit(title, style.fontName, style.fontSize, width)
        self.notify("TOCEntry", (level, _markup(line), self.page, key))

    def _allSatisfied(self) -> bool:  # noqa: N802 - reportlab API
        settled = self._total == self.page and bool(super()._allSatisfied())
        self._total = self.page
        return settled

    def _draw_cover(self, canvas: Any, _: Any) -> None:
        doc, fonts = self._report, _fonts()
        canvas.saveState()
        canvas.showOutline()
        canvas.setFillColor(_ACCENT)
        canvas.rect(0, _PAGE_H - 4 * mm, _PAGE_W, 4 * mm, stroke=0, fill=1)
        _place_mark(canvas, "shvia", x=_MARGIN, top=22 * mm, width=52.5 * mm)

        canvas.setFillColor(_LIGHT_BG)
        canvas.setStrokeColor(_BORDER)
        canvas.setLineWidth(0.6)
        canvas.rect(_MARGIN, _PAGE_H - 671.2, _CONTENT_W, 60.9, stroke=1, fill=1)
        _place_mark(canvas, "blue3", x=_MARGIN + 14, top=622.3, width=125)
        text = f"{doc.word('partner_1')}<br/>{doc.word('partner_2')}"
        partner = Paragraph(text, self._styles["partner"])
        partner.wrapOn(canvas, _CONTENT_W - 170, 60)
        partner.drawOn(canvas, 221.6, _PAGE_H - 656.8)

        canvas.setFillColor(_INK)
        canvas.rect((_PAGE_W - 130) / 2, _PAGE_H - 733.2, 130, 28, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont(fonts.bold, 9)
        label = _fit(_clip(doc.label("confidential"), 40), fonts.bold, 9, 116)
        canvas.drawCentredString(_PAGE_W / 2, _PAGE_H - 722.3, label)
        canvas.restoreState()

    def _draw_page(self, canvas: Any, _: Any) -> None:
        doc, fonts = self._report, _fonts()
        right = _PAGE_W - _MARGIN
        canvas.saveState()
        _place_mark(canvas, "shvia", x=_MARGIN, top=12 * mm, width=26.25 * mm)
        _place_mark(canvas, "blue3", x=right - 63.4, top=35.1, width=63.4)
        canvas.setStrokeColor(_BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(_MARGIN, _PAGE_H - 22.5 * mm, right, _PAGE_H - 22.5 * mm)
        canvas.line(_MARGIN, 17 * mm, right, 17 * mm)
        canvas.setFillColor(_FAINT)
        canvas.setFont(fonts.sans, 7.6)
        frame = doc.word("footer", kind=doc.word("kind"), target="")
        room = _CONTENT_W - 90 - stringWidth(frame, fonts.sans, 7.6)
        target = _fit(_clip(doc.target, 200), fonts.sans, 7.6, room)
        left = doc.word("footer", kind=doc.word("kind"), target=target)
        canvas.drawString(_MARGIN, 34.4, left)
        page = doc.word("page", page=canvas.getPageNumber(), total=self._total)
        canvas.drawRightString(right, 34.4, page)
        canvas.restoreState()


@contextmanager
def _dated(metadata_date: Any) -> Iterator[None]:
    """Date the PDF by the end of the assessment; reportlab reads it from the environment.

    The clock would make two renders of one report differ, and reportlab's own fixed date (1 January
    2000) is what the reader would see in the file's properties.
    """
    moment = _parse_moment(metadata_date)
    previous = os.environ.get("SOURCE_DATE_EPOCH")
    if moment is not None and moment.year >= 1970:
        os.environ["SOURCE_DATE_EPOCH"] = str(int(moment.timestamp()))
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("SOURCE_DATE_EPOCH", None)
        else:
            os.environ["SOURCE_DATE_EPOCH"] = previous


def _without_blank_pages(story: list[Flowable]) -> list[Flowable]:
    """Drop the space before a page break: when it does not fit, it takes a page of its own."""
    following = [*story[1:], None]
    return [
        block
        for block, after in zip(story, following, strict=True)
        if not (type(block) is Spacer and isinstance(after, PageBreak))
    ]


def render_package_pdf(raw: Mapping[str, Any]) -> bytes:
    """Render a ``report-pdf-v1`` document to PDF bytes.

    Raises ``DocumentError`` when the document does not follow the contract. The output is
    deterministic for a given input and set of fonts (no clock, a fixed document id).
    """
    doc = _Document(raw)
    styles = _styles()
    story: list[Flowable] = [
        *_cover(doc, styles),
        NextPageTemplate("body"),
        PageBreak(),
        *_contents(doc, styles),
        PageBreak(),
        *_summary(doc, styles),
        # The methodology follows the summary when there is room; the other sections open a page.
        CondPageBreak(_SECTION_ROOM),
        *_methodology(doc, styles),
        PageBreak(),
        *_section(doc, styles, 3, "technical_analysis"),
        *_prose(doc, styles, "technical_analysis"),
        PageBreak(),
        *_section(doc, styles, 4, "recommendations"),
        *_prose(doc, styles, "recommendations"),
        PageBreak(),
        *_findings(doc, styles),
    ]
    buffer = BytesIO()
    target = _clip(doc.target, 200)
    template = _Template(
        buffer,
        doc,
        styles,
        title=f"{doc.word('kind')} \u2014 {target}",
        author="ShvIA \u00b7 Blue3",
        subject=doc.word("subject", target=target),
        creator="ShvIA",
        keywords=[_clip(doc.source_sha256, 80)] if doc.source_sha256 else [],
        lang=doc.language,
        invariant=1,
    )
    with _dated(metadata_date=doc.metadata.get("ended_at")):
        template.multiBuild(_without_blank_pages(story))
    return buffer.getvalue()


# --- Command line ------------------------------------------------------------------------------


def _write_atomic(path: Path, data: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        Path(temporary).chmod(0o600)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _load_document(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise DocumentError("the input document is too large")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise DocumentError("the document must be a JSON object")
    return raw


def _fail(message: str) -> None:
    sys.stderr.write(f"{message}\n")


def _describe() -> str:
    """What this copy prints, for the WEB to tell an outdated copy from a current one."""
    return json.dumps(
        {
            "document": DOCUMENT_VERSION,
            "layout": LAYOUT_VERSION,
            "fonts_embedded": _fonts().embedded,
        }
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render a SHVIA report-pdf-v1 document to PDF.")
    parser.add_argument("--describe", action="store_true", help="print the versions and stop")
    parser.add_argument("--input", type=Path, help="JSON document to render")
    parser.add_argument("--output", type=Path, help="PDF file to write")
    args = parser.parse_args(argv)

    if args.describe:
        sys.stdout.write(f"{_describe()}\n")
        return EXIT_OK
    if args.input is None or args.output is None:
        parser.error("--input and --output are required")

    try:
        pdf = render_package_pdf(_load_document(args.input))
    except (OSError, ValueError) as error:
        _fail(f"invalid input: {type(error).__name__}: {error}")
        return EXIT_INVALID_INPUT
    except Exception as error:  # noqa: BLE001 - any renderer fault must exit with its own code
        _fail(f"render failed: {type(error).__name__}: {error}")
        return EXIT_RENDER_FAILED

    try:
        _write_atomic(args.output, pdf)
    except OSError as error:
        _fail(f"could not write the output: {error}")
        return EXIT_RENDER_FAILED
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
