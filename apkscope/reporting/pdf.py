"""Render a Report to PDF with reportlab (pure Python, no browser needed)."""

from __future__ import annotations

import io
import json
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from apkscope.reporting import Report

SEVERITY_COLOURS = {
    "critical": colors.HexColor("#7f1d1d"),
    "high": colors.HexColor("#dc2626"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#6b7280"),
}
MAX_ENDPOINT_ROWS = 300

_styles = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=_styles["Heading1"], fontSize=20, spaceAfter=6)
H2 = ParagraphStyle("h2", parent=_styles["Heading2"], fontSize=14, spaceBefore=10, spaceAfter=4)
H3 = ParagraphStyle("h3", parent=_styles["Heading3"], fontSize=11, spaceBefore=6, spaceAfter=2)
BODY = ParagraphStyle("body", parent=_styles["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.5, leading=9.5)
MONO = ParagraphStyle("mono", parent=SMALL, fontName="Courier")


def _p(text: object, style: ParagraphStyle = BODY) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)


def _table(rows: list[list], widths: list[float], header: bool = True, extra: list | None = None) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(style + (extra or [])))
    return t


def _sev(sev: str) -> Paragraph:
    colour = SEVERITY_COLOURS.get(sev, colors.black).hexval()[2:]
    return Paragraph(f'<font color="#{colour}"><b>{sev.upper()}</b></font>', SMALL)


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.grey)
    canvas.drawString(15 * mm, 10 * mm, "APKScope report. Authorised security testing only.")
    canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def render_pdf(report: Report) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=18 * mm, title=f"APKScope report: {report.scan.filename}")
    width = A4[0] - 30 * mm
    m = report.scan.manifest
    story: list = []

    # --- cover / summary
    story += [Paragraph("APKScope security report", H1)]
    meta = [
        ["File", report.scan.filename],
        ["SHA-256", report.scan.sha256],
        ["Package", m.package if m else report.scan.package or "-"],
        ["Version", f"{m.version_name} ({m.version_code})" if m else "-"],
        ["SDK", f"min {m.min_sdk}, target {m.target_sdk}" if m else "-"],
        ["Generated", report.generated_at.strftime("%Y-%m-%d %H:%M UTC") + f" by APKScope {report.version}"],
    ]
    story.append(_table([[_p(k, SMALL), _p(v, MONO if k == "SHA-256" else SMALL)] for k, v in meta], [30 * mm, width - 30 * mm], header=False))
    story.append(Spacer(1, 6))
    story.append(_p(report.ethics_note, SMALL))

    story.append(Paragraph("Summary", H2))
    sev_row = [[_sev(s) for s in report.severity_counts], [_p(n) for n in report.severity_counts.values()]]
    story.append(_table(sev_row, [width / 5] * 5, header=False))
    stats = report.scan.extraction_stats or {}
    story.append(Spacer(1, 4))
    story.append(_p(
        f"{len(report.findings)} findings · {len(report.hosts)} hosts · "
        f"{stats.get('likely_api_endpoints', len(report.endpoints))} API endpoints · {len(report.secrets)} hardcoded secrets · "
        f"{len(report.check_runs)} active check run(s)"
    ))
    if report.owasp_counts:
        story.append(Paragraph("OWASP API Security Top 10 (2023)", H3))
        from apkscope.owasp import API_TOP10_2023

        rows = [["Category", "Findings"]] + [[_p(f"{k} {API_TOP10_2023[k]}", SMALL), _p(v, SMALL)] for k, v in report.owasp_counts.items()]
        story.append(_table(rows, [width - 25 * mm, 25 * mm]))

    # --- findings
    story.append(PageBreak())
    story.append(Paragraph("Findings", H2))
    shown = [f for f in report.findings if f.triage != "false_positive"]
    dismissed = len(report.findings) - len(shown)
    if dismissed:
        story.append(_p(f"{dismissed} finding(s) marked as false positives by the reviewer are left out.", SMALL))
    if not shown:
        story.append(_p("No findings."))
    for i, f in enumerate(shown, 1):
        block = [
            Paragraph(f"{i}. {escape(f.title)}", H3),
            _table(
                [
                    [_p("Severity", SMALL), _sev(f.severity.value), _p("Source", SMALL), _p(f.source.value, SMALL)],
                    [_p("Rule", SMALL), _p(f.rule_id, MONO), _p("OWASP", SMALL), _p(f"{f.owasp} {f.owasp_name}" if f.owasp else "-", SMALL)],
                    [_p("Location", SMALL), _p(f.location or "-", MONO), "", ""],
                    [_p("Review", SMALL), _p(f.triage.replace("_", " ") + (f" - {f.triage_note}" if f.triage_note else ""), SMALL), "", ""],
                ],
                [22 * mm, width / 2 - 22 * mm, 18 * mm, width / 2 - 18 * mm],
                header=False,
                extra=[("SPAN", (1, 2), (3, 2)), ("SPAN", (1, 3), (3, 3))],
            ),
            Spacer(1, 3),
            _p(f.description),
        ]
        if f.evidence:
            block += [Spacer(1, 2), _p("Evidence", SMALL), _p(json.dumps(f.evidence, indent=1, default=str, ensure_ascii=False)[:1500], MONO)]
        if f.recommendation:
            block += [Spacer(1, 2), Paragraph(f"<b>Fix:</b> {escape(f.recommendation)}", BODY)]
        story.append(KeepTogether(block[:3]))
        story += block[3:]
        story.append(Spacer(1, 6))

    # --- hosts & endpoints
    story.append(PageBreak())
    story.append(Paragraph("Hosts", H2))
    rows = [["Host", "Schemes", "Endpoints", "Notes", "Confirmed"]] + [
        [_p(h.host, SMALL), _p(",".join(h.schemes), SMALL), _p(h.endpoint_count, SMALL),
         _p(", ".join(n for n, on in (("third-party", h.third_party), ("non-prod", h.non_production)) if on), SMALL),
         _p("yes" if h.confirmed else "", SMALL)]
        for h in report.hosts
    ]
    story.append(_table(rows, [width - 80 * mm, 20 * mm, 20 * mm, 20 * mm, 20 * mm]))

    api = [e for e in report.endpoints if e.likely_api]
    story.append(Paragraph(f"API endpoints ({len(api)})", H2))
    rows = [["Method", "URL", "Auth", "Found in"]]
    for e in api[:MAX_ENDPOINT_ROWS]:
        o = e.occurrences[0] if e.occurrences else None
        rows.append([_p(e.method, SMALL), _p(e.url, MONO), _p(e.auth_style.value, SMALL), _p(f"{o.file}:{o.line}" if o else "", MONO)])
    story.append(_table(rows, [16 * mm, width - 96 * mm, 18 * mm, 62 * mm]))
    if len(api) > MAX_ENDPOINT_ROWS:
        story.append(_p(f"{len(api) - MAX_ENDPOINT_ROWS} more endpoints are in the JSON report.", SMALL))

    if report.check_runs:
        story.append(Paragraph("Active check runs", H2))
        rows = [["Run", "Hosts", "Checks", "Requests", "Findings", "Status"]] + [
            [_p(r.id, SMALL), _p(", ".join(r.hosts), SMALL), _p(", ".join(r.checks), SMALL), _p(r.requests_sent, SMALL), _p(r.findings, SMALL), _p(r.status.value, SMALL)]
            for r in report.check_runs
        ]
        story.append(_table(rows, [12 * mm, 45 * mm, width - 117 * mm, 20 * mm, 20 * mm, 20 * mm]))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
