"""Jinja2 autoescaped HTML renderer & ReportLab cross-platform enterprise PDF renderer (M17)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from tirinfra.core.config import TEMPLATES_DIR


def _safe_xml_text(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_html_report(context: dict[str, Any], destination: Path) -> Path:
    """Render air-gapped print-ready HTML report with Jinja2 autoescaping enabled."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "j2", "xml"]),
    )
    tpl = env.get_template("report.html.j2")
    html = tpl.render(**context)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(html, encoding="utf-8")
    return destination


def render_pdf_report(context: dict[str, Any], destination: Path) -> Path:
    """Generate a crisp, offline PDF report via pure-Python ReportLab (no OS DLL deps)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(destination),
        pagesize=A4,
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=f"TIRinfra Report - {context['engagement']['engagement_id']}",
        author="Staarken InfoSec",
    )
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0F2B46")
    accent = colors.HexColor("#0EA5E9")
    title_style = ParagraphStyle("TIRTitle", parent=styles["Heading1"], textColor=navy, fontSize=20, spaceAfter=6)
    h2_style = ParagraphStyle("TIRH2", parent=styles["Heading2"], textColor=navy, fontSize=13, spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("TIRBody", parent=styles["Normal"], fontSize=9, leading=12)
    small_style = ParagraphStyle("TIRSmall", parent=styles["Normal"], fontSize=7.5, leading=9.5)

    eng = context["engagement"]
    summary = context["summary"]
    story: list[Any] = [
        Paragraph("STAARKEN INFOSEC  |  TIRinfra v1.0.0", ParagraphStyle("Brand", parent=styles["Normal"], textColor=accent, fontSize=9, spaceAfter=4)),
        Paragraph("Infrastructure Security Assessment Report", title_style),
        Paragraph(
            f"<b>Client:</b> {_safe_xml_text(eng['client_name'])} &nbsp;&nbsp; "
            f"<b>Engagement:</b> {_safe_xml_text(eng['engagement_id'])} — {_safe_xml_text(eng['assessment_name'])}<br/>"
            f"<b>Profile:</b> {_safe_xml_text(eng['profile'])} &nbsp;&nbsp; "
            f"<b>Generated:</b> {_safe_xml_text(context['generated_at'])} &nbsp;&nbsp; "
            f"<b>Classification:</b> CONFIDENTIAL",
            body_style,
        ),
        Spacer(1, 10),
        Paragraph("1. Executive Summary &amp; Risk Metrics", h2_style),
    ]

    kpi_table = Table(
        [
            ["Assets", "Critical", "High", "Medium", "Low", "CISA KEV", "Seg. Violations", "Attack Paths"],
            [
                str(summary["total_assets"]),
                str(summary["by_severity"]["critical"]),
                str(summary["by_severity"]["high"]),
                str(summary["by_severity"]["medium"]),
                str(summary["by_severity"]["low"]),
                str(summary["kev_count"]),
                str(len(context["violations"])),
                str(len(context["attack_paths"])),
            ],
        ],
        colWidths=[2.1 * cm] * 8,
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F1F5F9")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 8))

    story.append(Paragraph("2–4. Scope, Authorization, Safety Guardrails &amp; Methodology", h2_style))
    story.append(
        Paragraph(
            f"<b>Auth Ref:</b> {_safe_xml_text(eng.get('authorization_ref') or 'Recorded in RoE')} | "
            f"<b>Approved By:</b> {_safe_xml_text(eng.get('authorized_by') or 'Client Signatory')} | "
            f"<b>OT Protected:</b> {summary['ot_protected_count']} | "
            f"<b>Excluded:</b> {summary['excluded_count']}<br/>"
            "Safety-by-default enforced: passive-first posture, zero automatic exploitation, zero password spraying, "
            "zero door/biometric commands, zero live video extraction, zero stored print-doc downloads.",
            body_style,
        )
    )

    # 5-6 Asset inventory table
    story.append(Paragraph("5–6. Asset Inventory &amp; Device Classification", h2_style))
    asset_rows: list[list[Any]] = [["IP", "Hostname", "Category", "Vendor / Model", "VLAN / Zone", "Risk"]]
    for a in context["assets"][:60]:
        asset_rows.append(
            [
                Paragraph(_safe_xml_text(a["ip"]), small_style),
                Paragraph(_safe_xml_text(a.get("hostname") or "—"), small_style),
                Paragraph(_safe_xml_text(f"{a['device_category']} ({int(a['classification_confidence']*100)}%)"), small_style),
                Paragraph(_safe_xml_text(f"{a.get('vendor','')} {a.get('model','')}".strip()), small_style),
                Paragraph(_safe_xml_text(f"{a.get('vlan') or '—'} / {a.get('zone','')}"), small_style),
                Paragraph(_safe_xml_text(f"{a['risk_score']} ({a['risk_rating']})"), small_style),
            ]
        )
    a_tbl = Table(asset_rows, colWidths=[2.6 * cm, 3.0 * cm, 3.1 * cm, 3.8 * cm, 2.8 * cm, 2.3 * cm], repeatRows=1)
    a_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(a_tbl)

    # 9-10 Findings summary table
    story.append(Paragraph("9–10. Vulnerability &amp; Configuration Findings (Top 80)", h2_style))
    f_rows: list[list[Any]] = [["ID / Sev", "Title &amp; Asset", "Risk / Conf.", "Status", "Remediation"]]
    for f in context["findings"][:80]:
        f_rows.append(
            [
                Paragraph(f"<b>{_safe_xml_text(f['finding_id'])}</b><br/>{_safe_xml_text(f['severity'].upper())}", small_style),
                Paragraph(f"<b>{_safe_xml_text(f['title'])}</b><br/>{_safe_xml_text(f['ip'])}{(':' + str(f['port'])) if f.get('port') else ''}", small_style),
                Paragraph(_safe_xml_text(f"{f['risk_score']} | {f['confidence_tier']}"), small_style),
                Paragraph(_safe_xml_text(f['status']), small_style),
                Paragraph(_safe_xml_text(f['remediation'][:180]), small_style),
            ]
        )
    f_tbl = Table(f_rows, colWidths=[2.3 * cm, 5.2 * cm, 2.7 * cm, 2.0 * cm, 5.4 * cm], repeatRows=1)
    f_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(f_tbl)

    # 11 Segmentation
    story.append(Paragraph("11. Network Segmentation Gaps", h2_style))
    if context["violations"]:
        s_rows: list[list[Any]] = [["Rule", "Sev", "Source -> Destination", "Recommended ACL"]]
        for v in context["violations"][:40]:
            s_rows.append(
                [
                    Paragraph(_safe_xml_text(v["rule_id"]), small_style),
                    Paragraph(_safe_xml_text(v["severity"].upper()), small_style),
                    Paragraph(_safe_xml_text(f"{v['src_ip']} [{v['src_zone']}] -> {v['dst_ip']}:{v['dst_port']} [{v['dst_zone']}]"), small_style),
                    Paragraph(_safe_xml_text(v["recommended_acl"]), small_style),
                ]
            )
        s_tbl = Table(s_rows, colWidths=[2.1 * cm, 1.8 * cm, 5.9 * cm, 7.8 * cm], repeatRows=1)
        s_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(s_tbl)
    else:
        story.append(Paragraph("No inter-VLAN policy violations observed from supplied flow evidence.", body_style))

    # 12-13 Attack paths
    story.append(Paragraph("12–13. Risk &amp; Attack Path Observations (Theoretical vs Validated)", h2_style))
    for p in context["attack_paths"][:25]:
        story.append(
            Paragraph(
                f"<b>{_safe_xml_text(p['path_id'])} [{_safe_xml_text(p['status'].upper())}]</b> — "
                f"{_safe_xml_text(p['title'])} (Risk {p['risk_score']}): {_safe_xml_text(p['remediation_priority'])}",
                small_style,
            )
        )

    # 14-17 Audit & Intelligence Footer
    story.append(Paragraph("14–17. Evidence Integrity, Remediation &amp; Intelligence Appendix", h2_style))
    story.append(
        Paragraph(
            f"Evidence artifacts hashed (SHA-256): {summary['evidence_count']} | "
            f"Audit chain: {_safe_xml_text(context['audit_status'])} | "
            f"Active Intel Pack: {_safe_xml_text(context['intel_status']['active_package_id'])} "
            f"v{_safe_xml_text(context['intel_status']['active_version'])} | "
            f"Skipped checks logged: {len(context['skipped_checks'])} | "
            f"Overdue open findings: {context['remediation_summary']['overdue']}",
            body_style,
        )
    )

    doc.build(story)
    return destination
