from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.app.services.reporting.exporter import AssessmentReportPayload


def export_report_pdf(payload: AssessmentReportPayload, output_path: Path) -> Path:
    """Render a clean executive and technical security posture PDF report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=letter)
    styles = getSampleStyleSheet()
    elements: list[object] = []

    elements.append(Paragraph(payload.report_title, styles["Title"]))
    elements.append(Spacer(1, 10))
    elements.append(
        Paragraph(
            f"<b>Run ID:</b> {payload.run_id} &nbsp;|&nbsp; "
            f"<b>Provider:</b> {payload.provider.upper()} &nbsp;|&nbsp; "
            f"<b>Scope:</b> {payload.scope_id} &nbsp;|&nbsp; "
            f"<b>Coverage:</b> {payload.coverage_percentage}%",
            styles["Normal"],
        )
    )
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary_data = [
        ["Metric", "Count"],
        ["Active Findings", str(len(payload.active_findings))],
        ["Resolved Findings", str(len(payload.resolved_findings))],
        ["Suppressed (Exceptions)", str(len(payload.suppressed_findings))],
        ["Compliance Controls Evaluated", str(len(payload.compliance_results))],
    ]
    summary_table = Table(summary_data, colWidths=[260, 140])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Active Findings", styles["Heading2"]))
    findings_rows = [["Severity", "Status", "Rule ID", "Resource", "Title"]]
    for item in payload.active_findings:
        f = item.finding
        findings_rows.append(
            [
                f.severity.value,
                f.status.value,
                f.rule_id,
                f.resource_id[:36],
                f.title[:55],
            ]
        )
    if len(findings_rows) == 1:
        findings_rows.append(["NONE", "PASS", "-", "-", "No active findings detected"])

    findings_table = Table(findings_rows, colWidths=[70, 75, 115, 130, 150])
    findings_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    )
    elements.append(findings_table)

    elements.append(Spacer(1, 16))
    elements.append(Paragraph("Finding Risk Explanations", styles["Heading2"]))
    for item in payload.active_findings:
        finding = item.finding
        elements.append(Paragraph(escape(finding.title), styles["Heading3"]))
        elements.append(
            Paragraph(
                f"<b>Validation status:</b> {finding.validation_status.value}",
                styles["BodyText"],
            )
        )
        elements.append(
            Paragraph(
                f"<b>Risk explanation:</b> {escape(finding.risk_explanation)}",
                styles["BodyText"],
            )
        )
        elements.append(Spacer(1, 8))

    doc.build(elements)
    return output_path
