"""Human-readable PDF rendering for CYBER-64 verification reports.

Consumes the normalized report structure produced by
:func:`reporting.report.normalize_result` and renders a printable verdict
document: gate decision, requirement counts, per-finding detail, and the
evidence-integrity statement. The PDF deliberately mirrors the honesty rules
of the HTML report: hashes are digests, and signatures are only reported as
verified when the normalized payload says so.
"""
from __future__ import annotations

import html
from typing import Any, Mapping

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Spacer,
    Paragraph,
    Table,
    TableStyle,
    KeepTogether,
)

_STATUS_COLORS = {
    "PASS": colors.HexColor("#047857"),
    "FAIL": colors.HexColor("#b91c1c"),
    "UNVERIFIABLE": colors.HexColor("#b45309"),
    "ERROR": colors.HexColor("#b91c1c"),
    "HOLD": colors.HexColor("#7c3aed"),
    "NOT_APPLICABLE": colors.HexColor("#64748b"),
}

_DECISION_COLORS = {
    "ALLOW": colors.HexColor("#047857"),
    "PASS": colors.HexColor("#047857"),
    "HOLD": colors.HexColor("#b45309"),
    "BLOCK": colors.HexColor("#b91c1c"),
    "ERROR": colors.HexColor("#b91c1c"),
}

_BRAND = colors.HexColor("#3730a3")
_LIGHT = colors.HexColor("#eef2ff")


def _para_style(name: str, **kwargs: Any) -> ParagraphStyle:
    base = dict(fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=colors.HexColor("#1e293b"))
    base.update(kwargs)
    return ParagraphStyle(name, **base)


def _esc(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        import json

        value = json.dumps(value, ensure_ascii=False)
    return html.escape(str(value))


def _styled(text: str, size: int = 8.5, bold: bool = False, color: Any = colors.HexColor("#1e293b"), leading: float | None = None) -> Paragraph:
    return Paragraph(
        f'<font size="{size}">{text}</font>',
        ParagraphStyle("inline", fontName="Helvetica-Bold" if bold else "Helvetica", fontSize=size, leading=leading or size + 3, textColor=color),
    )


def render_pdf(report: Mapping[str, Any]) -> bytes:
    """Render a normalized report dict to PDF bytes."""
    from io import BytesIO

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
        title="CYBER-64 Verification Report",
        author="CYBER-64 AppSec Verification Platform",
        pageCompression=0,  # keep report text greppable for audit tooling
    )
    width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin

    story: list[Any] = []
    title = _para_style("title", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=_BRAND)
    sub = _para_style("sub", fontSize=9, leading=12, textColor=colors.HexColor("#475569"))

    story.append(Paragraph("CYBER-64 Application Security Verification Report", title))
    story.append(Paragraph("OWASP ASVS v%s &bull; Fail-closed 5-state decision contract &bull; Ed25519-signed evidence chain" % _esc(report.get("asvs_version", "5.0.0")), sub))
    story.append(Spacer(1, 6))

    decision = str(report.get("gate_decision", "HOLD")).upper()
    d_color = _DECISION_COLORS.get(decision, colors.HexColor("#7c3aed"))
    decision_tbl = Table(
        [[_styled(f"RESULTANT SECURITY STATUS: {decision}", size=13, bold=True, color=colors.white)]],
        colWidths=[width],
    )
    decision_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), d_color),
        ("BOX", (0, 0), (-1, -1), 0.75, d_color),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(decision_tbl)
    story.append(Spacer(1, 6))

    target = report.get("target") or {}
    meta_rows = [
        [_styled("Run ID", bold=True), _styled(_esc(report.get("run_id"))), _styled("Evidence ID", bold=True), _styled(_esc(report.get("evidence_id")))],
        [_styled("Target", bold=True), _styled(_esc(target.get("id"))), _styled("Target Version", bold=True), _styled(_esc(target.get("version")))],
        [_styled("Tested Application", bold=True), _styled(_esc(target.get("url") or "Not supplied")), _styled("ASVS Version", bold=True), _styled(_esc(report.get("asvs_version", "5.0.0")))],
    ]
    # When the target redirected (e.g. http -> https, or a canonical host),
    # show the URL the probes actually exercised so the report reader knows
    # exactly which application surface was verified.
    final_url = target.get("final_url")
    if final_url and final_url != target.get("url"):
        meta_rows.append([
            _styled("Resolved URL", bold=True),
            _styled(_esc(final_url)),
            _styled("Generated (UTC)", bold=True),
            _styled(_esc(report.get("generated_at"))),
        ])
    meta_rows.append([
        _styled("Generated (UTC)", bold=True),
        _styled(_esc(report.get("generated_at"))),
        _styled("Total Findings", bold=True),
        _styled(str(report.get("total_findings", 0))),
    ])
    meta = Table(meta_rows, colWidths=[width * 0.14, width * 0.36, width * 0.16, width * 0.34])
    meta.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(meta)
    story.append(Spacer(1, 6))
    story.append(Paragraph(_esc(report.get("rationale")), _para_style("rationale", fontSize=9.5, leading=13, textColor=colors.HexColor("#334155"))))
    story.append(Spacer(1, 8))

    counts = report.get("counts", {})
    count_cells = [
        _styled(f"<b>{counts.get(s, 0)}</b>&nbsp;{s}", size=10, bold=False, color=_STATUS_COLORS.get(s, colors.HexColor("#334155")))
        for s in ("PASS", "FAIL", "UNVERIFIABLE", "ERROR", "HOLD")
    ]
    counts_tbl = Table([count_cells], colWidths=[width / 5.0] * 5)
    counts_tbl.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(counts_tbl)
    story.append(Spacer(1, 10))

    story.append(Paragraph("Per-Requirement Verification Detail", _para_style("sec", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=_BRAND)))
    story.append(Spacer(1, 4))

    header_style = _para_style("th", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white)
    rows: list[list[Any]] = [[
        Paragraph("Requirement", header_style),
        Paragraph("Result", header_style),
        Paragraph("Severity", header_style),
        Paragraph("Finding &amp; Reason", header_style),
        Paragraph("Evidence Hash", header_style),
    ]]
    for f in report.get("findings", []):
        status = str(f.get("status", "ERROR")).upper()
        warn = " ".join(str(f[k]) for k in ("mapping_warning", "consistency_warning", "evidence_warning") if f.get(k))
        reason = f"<b>{_esc(f.get('title'))}</b><br/>{_esc(f.get('reason'))}"
        if warn:
            reason += f'<br/><font color="#b91c1c" size="7">{_esc(warn)}</font>'
        rows.append([
            Paragraph(f"{_esc(f.get('asvs_id') or f.get('reported_requirement_id'))}<br/><font size='6.5' color='#64748b'>{_esc(f.get('test_id'))}</font>", _para_style("c")),
            _styled(_esc(status), size=8.5, bold=True, color=_STATUS_COLORS.get(status, colors.HexColor("#334155"))),
            _styled(_esc(f.get("severity")), size=8.5),
            Paragraph(reason, _para_style("c2", fontSize=8, leading=10.5)),
            Paragraph(f"<font size='6.5' face='Courier'>{_esc(str(f.get('evidence_hash') or '')[:40])}</font>", _para_style("c3", fontSize=7, leading=9)),
        ])

    findings_tbl = Table(rows, colWidths=[width * 0.16, width * 0.09, width * 0.08, width * 0.55, width * 0.12], repeatRows=1)
    findings_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _BRAND),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(findings_tbl)
    story.append(Spacer(1, 10))

    integrity = report.get("integrity", {})
    story.append(KeepTogether([
        Paragraph("Evidence Integrity Statement", _para_style("sec2", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=_BRAND)),
        Spacer(1, 4),
        Paragraph(
            f"SHA-256 report digest: <font face='Courier' size='7.5'>{_esc(integrity.get('sha256'))}</font><br/>"
            f"Signature present: {_esc(integrity.get('signature_present'))} &nbsp;&bull;&nbsp; Signature verified: {_esc(integrity.get('signature_verified'))} &nbsp;&bull;&nbsp; Trust anchor verified: {_esc(integrity.get('trust_anchor_verified'))}<br/>"
            f"<i>{_esc(integrity.get('note'))}</i>",
            _para_style("integ", fontSize=8.5, leading=12, textColor=colors.HexColor("#334155")),
        ),
        Spacer(1, 8),
        Paragraph(
            "This report is a software verification output, not an OWASP certification or a substitute for manual review. "
            "Only requirements explicitly mapped to verified canonical IDs should be counted as ASVS coverage. "
            "Unverifiable checks never default to PASS; unresolved checks hold the release.",
            _para_style("disc", fontSize=8, leading=11, textColor=colors.HexColor("#64748b")),
        ),
    ]))

    doc.build(story)
    return buffer.getvalue()
