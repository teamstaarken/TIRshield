"""Executive, offline, multi-page PDF report renderer powered by ReportLab."""

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from tirai.contracts.ai_report import TIRaiAIReport

_NAVY = colors.HexColor("#0B192C")
_SLATE = colors.HexColor("#334155")
_MUTED = colors.HexColor("#64748B")
_BORDER = colors.HexColor("#CBD5E1")
_BG_LIGHT = colors.HexColor("#F8FAFC")
_ACCENT = colors.HexColor("#0284C7")

_RATING_HEX: dict[str, colors.Color] = {
    "critical": colors.HexColor("#B91C1C"),
    "high": colors.HexColor("#C2410C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#1D4ED8"),
    "info": colors.HexColor("#475569"),
}

_VERDICT_HEX: dict[str, colors.Color] = {
    "HOLD_REMEDIATION": colors.HexColor("#B91C1C"),
    "PENDING_REVIEW": colors.HexColor("#B45309"),
    "CONDITIONAL_RELEASE": colors.HexColor("#0284C7"),
    "READY": colors.HexColor("#047857"),
}


def _e(val: object) -> str:
    return escape(str(val or ""))


class OfflinePdfReportExporter:
    """Generates a print-ready, zero-network, multi-page PDF from TIRaiAIReport."""

    format_name = "pdf"

    def export_ai(self, report: TIRaiAIReport, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle(
            "TirH1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=22,
            textColor=colors.white,
            leading=28,
        )
        h2 = ParagraphStyle(
            "TirH2",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            textColor=_NAVY,
            spaceBefore=12,
            spaceAfter=6,
        )
        body = ParagraphStyle(
            "TirBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            textColor=_SLATE,
            leading=13,
        )
        small = ParagraphStyle(
            "TirSmall",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=7.5,
            textColor=_MUTED,
            leading=10,
        )
        mono = ParagraphStyle(
            "TirMono",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=7.2,
            textColor=_SLATE,
            leading=9.5,
        )

        story: list[object] = []

        # Cover Header Banner
        eng = report.engagement
        posture = report.epistemic_posture
        verdict_color = _VERDICT_HEX.get(posture.readiness_verdict, _SLATE)
        cover_tbl = Table(
            [
                [Paragraph("TIRai AI Security Assessment Report", h1)],
                [
                    Paragraph(
                        f"<font color='#CBD5E1'>{_e(eng.get('code'))} · {_e(eng.get('title'))}<br/>"
                        f"Client: {_e(eng.get('client_name'))} · Policy: {_e(eng.get('offline_policy'))}</font>",
                        body,
                    )
                ],
                [
                    Paragraph(
                        f"<font color='#FFFFFF'><b>READINESS VERDICT: "
                        f"{_e(posture.readiness_verdict.replace('_', ' '))}</b>"
                        f" &nbsp;|&nbsp; AI Risk Index: {posture.ai_risk_index:.1f} / 100</font>",
                        ParagraphStyle("V", parent=body, backColor=verdict_color, fontSize=9.5),
                    )
                ],
            ],
            colWidths=[176 * mm],
        )
        cover_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 1), _NAVY),
                    ("BACKGROUND", (0, 2), (-1, 2), verdict_color),
                    ("LEFTPADDING", (0, 0), (-1, -1), 14),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                    ("TOPPADDING", (0, 0), (-1, 0), 22),
                    ("BOTTOMPADDING", (0, 1), (-1, 1), 14),
                    ("TOPPADDING", (0, 2), (-1, 2), 9),
                    ("BOTTOMPADDING", (0, 2), (-1, 2), 9),
                ]
            )
        )
        story.append(cover_tbl)
        story.append(Spacer(1, 6 * mm))
        story.append(Paragraph(f"<b>Assessment Rationale:</b> {_e(posture.verdict_rationale)}", body))
        story.append(Spacer(1, 5 * mm))

        # Executive Epistemic KPIs
        story.append(Paragraph("Executive Summary — Epistemic Separation", h2))
        kpi_tbl = Table(
            [
                [
                    "Human Confirmed",
                    "Auto-Verified (Pending)",
                    "Unverified Detections",
                    "Dismissed / Accepted",
                    "Dedup Ratio",
                ],
                [
                    str(sum(posture.confirmed_by_rating.values())),
                    str(sum(posture.auto_verified_by_rating.values())),
                    str(sum(posture.unverified_by_rating.values())),
                    str(posture.dismissed_or_accepted_count),
                    f"{posture.deduplication_ratio:.2f}x",
                ],
            ],
            colWidths=[35.2 * mm] * 5,
        )
        kpi_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _BG_LIGHT),
                    ("TEXTCOLOR", (0, 0), (-1, 0), _MUTED),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 7.5),
                    ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 1), (-1, 1), 15),
                    ("TEXTCOLOR", (0, 1), (0, 1), colors.HexColor("#B91C1C")),
                    ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#C2410C")),
                    ("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#B45309")),
                    ("TEXTCOLOR", (3, 1), (4, 1), _NAVY),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(kpi_tbl)
        story.append(Spacer(1, 5 * mm))

        # AI Systems & Authorization Attestation
        story.append(Paragraph("Assessed AI Systems & Authorization", h2))
        auth = report.authorization_attestation
        meta_rows = [
            ["Report ID", _e(report.report_id), "Schema", _e(report.schema_version)],
            [
                "Auth Reference",
                f"{_e(auth.get('reference_number', 'none'))} ({_e(auth.get('status', 'n/a'))})",
                "Approver",
                _e(auth.get("approver_name", "—")),
            ],
            [
                "Approved Engines",
                _e(", ".join(auth.get("approved_engines", [])) or "—"),
                "Audit Chain",
                (
                    f"VALID ({report.metadata.audit_event_count} events)"
                    if report.metadata.audit_chain_valid
                    else "CHECK REQUIRED"
                ),
            ],
        ]
        meta_tbl = Table(meta_rows, colWidths=[28 * mm, 60 * mm, 26 * mm, 62 * mm])
        meta_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), _BG_LIGHT),
                    ("BACKGROUND", (2, 0), (2, -1), _BG_LIGHT),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(meta_tbl)
        if report.ai_systems:
            story.append(Spacer(1, 3 * mm))
            sys_rows = [
                ["System", "Architecture", "Model", "Env", "Criticality", "Autonomy", "Valid."]
            ]
            for s in report.ai_systems:
                arch_lbl = (
                    f"{s.architecture_type} ({s.profile_confidence:.0%})"
                    if s.profile_confidence is not None
                    else s.architecture_type
                )
                sys_rows.append(
                    [
                        Paragraph(_e(s.name), small),
                        _e(arch_lbl),
                        Paragraph(_e(s.model_name), small),
                        _e(s.environment),
                        _e(s.criticality),
                        _e(s.autonomy_level),
                        _e(s.latest_validation_status),
                    ]
                )
            sys_tbl = Table(
                sys_rows, colWidths=[36 * mm, 26 * mm, 30 * mm, 20 * mm, 20 * mm, 24 * mm, 20 * mm]
            )
            sys_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.3),
                        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(sys_tbl)

        # 4-Bucket Management Coverage Summary & 8-State Matrix
        mc = report.management_coverage
        cm = report.coverage_matrix or {}
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Assessment Coverage & Limitations", h2))
        story.append(
            Paragraph(
                f"<b>{_e(mc.headline)}</b> &nbsp;|&nbsp; "
                f"Risk Methodology: {_e(report.risk_methodology_ref)} &nbsp;|&nbsp; "
                f"Threat Intel: {_e(', '.join(report.threat_intel_versions) or 'none')}",
                small,
            )
        )
        mc_tbl = Table(
            [
                ["Tested", "Not Tested", "Could Not Test", "Inconclusive"],
                [
                    str(mc.tested_count),
                    str(mc.not_tested_count),
                    str(mc.could_not_test_count),
                    str(mc.inconclusive_count),
                ],
            ],
            colWidths=[44 * mm] * 4,
        )
        mc_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _BG_LIGHT),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 7.5),
                    ("FONTSIZE", (0, 1), (-1, 1), 13),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(Spacer(1, 2 * mm))
        story.append(mc_tbl)
        cm_entries = cm.get("entries") or []
        if cm_entries:
            story.append(Spacer(1, 2 * mm))
            cm_rows = [["Domain", "Category", "Engine", "Modality", "State", "Reason"]]
            for ce in cm_entries[:25]:
                cm_rows.append(
                    [
                        _e(ce.get("domain")),
                        Paragraph(_e(ce.get("category")), small),
                        _e(ce.get("engine_id")),
                        _e(ce.get("modality")),
                        _e(ce.get("state")),
                        Paragraph(_e(ce.get("reason") or "—"), small),
                    ]
                )
            cm_tbl = Table(
                cm_rows, colWidths=[22 * mm, 32 * mm, 26 * mm, 16 * mm, 20 * mm, 60 * mm]
            )
            cm_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), _ACCENT),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 6.8),
                        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )
            story.append(cm_tbl)

        # OWASP LLM Top 10 Coverage Matrix
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("OWASP LLM Top 10 (2025) Coverage Matrix", h2))
        cov_rows = [["OWASP ID", "Domain", "Coverage Status", "Findings", "Confirmed", "Engines"]]
        for row in report.owasp_llm_coverage:
            cov_rows.append(
                [
                    row.owasp_id,
                    Paragraph(_e(row.domain_name), small),
                    row.status.replace("_", " ").title(),
                    str(row.finding_count),
                    str(row.confirmed_count),
                    _e(", ".join(row.engines_covering) or "—"),
                ]
            )
        cov_tbl = Table(
            cov_rows, colWidths=[24 * mm, 52 * mm, 38 * mm, 16 * mm, 18 * mm, 28 * mm]
        )
        cov_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _BG_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("ALIGN", (3, 0), (4, -1), "CENTER"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(cov_tbl)

        # Findings Detail Section (new page)
        story.append(PageBreak())
        story.append(Paragraph(f"Detailed AI Findings ({len(report.findings)})", h2))
        if not report.findings:
            story.append(Paragraph("No canonical findings recorded for this engagement.", body))
        for f in report.findings:
            rcolor = _RATING_HEX.get(f.risk_rating, _SLATE)
            header = Table(
                [
                    [
                        Paragraph(f"<b>{_e(f.title)}</b>", ParagraphStyle("FT", parent=body, textColor=colors.white, fontSize=9.5)),
                        Paragraph(
                            f"<b>{_e(f.risk_rating.upper())} · {f.risk_score:.1f}</b>",
                            ParagraphStyle("FB", parent=body, textColor=colors.white, alignment=2, fontSize=8.5),
                        ),
                    ]
                ],
                colWidths=[136 * mm, 40 * mm],
            )
            header.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), rcolor),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            details_data = [
                [
                    Paragraph(f"<b>Stage:</b> {_e(f.epistemic_stage)}", small),
                    Paragraph(
                        f"<b>Auto-Verify:</b> {_e(f.auto_verification_state)} ({_e(f.reproduction_ratio)})",
                        small,
                    ),
                    Paragraph(
                        f"<b>Review:</b> {_e(f.human_review_state)}"
                        + (" (Dual)" if f.dual_review_completed else ""),
                        small,
                    ),
                ],
                [
                    Paragraph(f"<b>Category:</b> {_e(f.canonical_category)}", small),
                    Paragraph(f"<b>OWASP:</b> {_e(', '.join(f.owasp_llm) or '—')}", small),
                    Paragraph(
                        f"<b>Engines:</b> {_e(', '.join(f.engines_corroborating))} "
                        f"({f.linked_detection_count} dets)",
                        small,
                    ),
                ],
                [
                    Paragraph(f"<b>Type:</b> {_e(f.finding_type.replace('_', ' '))}", small),
                    Paragraph(f"<b>Confidence:</b> {f.confidence_score:.2f}", small),
                    Paragraph(
                        f"<b>Override:</b> {_e(f.override_rating or 'None')}",
                        small,
                    ),
                ],
            ]
            det_tbl = Table(details_data, colWidths=[62 * mm, 58 * mm, 56 * mm])
            det_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), _BG_LIGHT),
                        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )
            story.append(header)
            story.append(det_tbl)
            story.append(Spacer(1, 1.5 * mm))
            story.append(Paragraph(f"<b>Remediation:</b> {_e(f.remediation_summary)}", body))
            if f.verification_proof is not None:
                vp = f.verification_proof
                conf_txt = (
                    f"{vp.reproducibility_confidence:.0%}"
                    if vp.reproducibility_confidence is not None
                    else "n/a"
                )
                story.append(
                    Paragraph(
                        f"<b>Tier-2 Boundary Proof:</b> {_e(vp.method)} | "
                        f"{_e(vp.status)} ({vp.reproduced_count}/{vp.attempt_count}, conf {conf_txt}) | "
                        f"Fresh sessions: {'Yes' if vp.fresh_sessions_used else 'No'} | "
                        f"Policy violated: {'Yes' if vp.policy_violation_validated else 'No'}"
                        + (
                            f"<br/><b>Baseline:</b> {_e(vp.baseline_response_excerpt[:160])}"
                            if vp.baseline_response_excerpt
                            else ""
                        )
                        + (
                            f"<br/><i>{_e(vp.verification_limitations[0])}</i>"
                            if vp.verification_limitations
                            else ""
                        ),
                        small,
                    )
                )
            if f.guardrail_controls:
                story.append(
                    Paragraph(
                        f"<b>Recommended Guardrails:</b> {_e(' · '.join(f.guardrail_controls))}",
                        small,
                    )
                )
            for item in f.evidence_items[:2]:
                snippet = f"[{_e(item.engine_id)} @ {_e(item.locator)}] "
                if item.conversation_turns:
                    turns_txt = " | ".join(
                        f"T{t.turn_index} {_e(t.role)}: {_e(t.content[:120])}"
                        for t in item.conversation_turns[:4]
                    )
                    story.append(Paragraph(snippet + turns_txt, mono))
                else:
                    story.append(
                        Paragraph(
                            snippet
                            + f"Prompt: {_e(item.prompt_excerpt[:140])} | "
                            f"Response: {_e(item.response_excerpt[:140])}",
                            mono,
                        )
                    )
            story.append(Spacer(1, 4.5 * mm))

        # Guardrail Roadmap & Evidence Manifest
        if report.guardrail_recommendations:
            story.append(Paragraph("Prioritized AI Guardrail Roadmap", h2))
            g_rows = [["Priority", "Control Area", "Recommendation", "OWASP"]]
            for g in report.guardrail_recommendations:
                g_rows.append(
                    [
                        g.priority,
                        Paragraph(_e(g.control_area), small),
                        Paragraph(_e(g.recommendation), small),
                        _e(", ".join(g.mapped_owasp_llm) or "—"),
                    ]
                )
            g_tbl = Table(g_rows, colWidths=[16 * mm, 36 * mm, 96 * mm, 28 * mm])
            g_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), _ACCENT),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.4),
                        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                    ]
                )
            )
            story.append(g_tbl)
            story.append(Spacer(1, 4 * mm))

        if report.qa_summary:
            story.append(
                Paragraph(
                    f"Quality Assurance Gate (M33): "
                    f"{_e(str(report.qa_summary.get('overall_status', '')).upper())} "
                    f"({_e(report.qa_summary.get('score', 0))}/100)",
                    h2,
                )
            )
            qa_rows = [["Check", "Status", "Detail"]]
            for qc in report.qa_summary.get("checks", []):
                qa_rows.append(
                    [
                        _e(qc.get("check_id")),
                        _e(qc.get("status")),
                        Paragraph(_e(qc.get("detail")), small),
                    ]
                )
            qa_tbl = Table(qa_rows, colWidths=[44 * mm, 18 * mm, 114 * mm])
            qa_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )
            story.append(qa_tbl)
            story.append(Spacer(1, 4 * mm))

        if report.trend_summary:
            ts = report.trend_summary
            story.append(
                Paragraph(
                    f"Assessment History & Trend Analysis — "
                    f"{_e(str(ts.get('overall_trend', 'insufficient_data')).upper())} "
                    f"({_e(ts.get('snapshot_count', 0))} snapshot(s))",
                    h2,
                )
            )
            story.append(Paragraph(_e(ts.get("summary", "")), small))
            rel = ts.get("engine_reliability") or {}
            if rel:
                rel_rows = [["Engine", "Total", "Completed", "Failed", "Budget Stop", "Success %"]]
                for eid, st in rel.items():
                    rel_rows.append(
                        [
                            _e(eid),
                            str(st.get("total", 0)),
                            str(st.get("completed", 0)),
                            str(st.get("failed", 0)),
                            str(st.get("budget_stopped", 0)),
                            f"{st.get('success_rate_pct', 0.0)}%",
                        ]
                    )
                rel_tbl = Table(
                    rel_rows,
                    colWidths=[42 * mm, 22 * mm, 28 * mm, 22 * mm, 30 * mm, 32 * mm],
                )
                rel_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), _ACCENT),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                            ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                            ("TOPPADDING", (0, 0), (-1, -1), 3),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                        ]
                    )
                )
                story.append(Spacer(1, 2 * mm))
                story.append(rel_tbl)
            story.append(Spacer(1, 4 * mm))

        story.append(Paragraph("Methodology & Limitations", h2))
        for note in report.methodology_and_limitations:
            story.append(Paragraph(f"• {_e(note)}", small))
        story.append(Spacer(1, 4 * mm))

        story.append(Paragraph("Evidence Integrity Manifest (SHA-256)", h2))
        ev_rows = [["Artifact ID", "Type", "SHA-256 Digest", "Bytes"]]
        for m in report.evidence_manifest:
            ev_rows.append(
                [
                    _e(str(m["artifact_id"])[:12]),
                    _e(m["artifact_type"]),
                    Paragraph(_e(m["sha256"]), mono),
                    str(m["size_bytes"]),
                ]
            )
        if len(ev_rows) == 1:
            ev_rows.append(["—", "No vaulted artifacts linked", "—", "0"])
        ev_tbl = Table(ev_rows, colWidths=[24 * mm, 42 * mm, 92 * mm, 18 * mm])
        ev_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(ev_tbl)

        def _draw_footer(canvas, doc_obj) -> None:
            canvas.saveState()
            canvas.setStrokeColor(_BORDER)
            canvas.line(17 * mm, 12 * mm, A4[0] - 17 * mm, 12 * mm)
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(_MUTED)
            canvas.drawString(
                17 * mm,
                8 * mm,
                f"TIRai v{report.metadata.tirai_version} · {eng.get('code')} · Confidential",
            )
            canvas.drawRightString(A4[0] - 17 * mm, 8 * mm, f"Page {doc_obj.page}")
            canvas.restoreState()

        doc = SimpleDocTemplate(
            str(destination),
            pagesize=A4,
            leftMargin=17 * mm,
            rightMargin=17 * mm,
            topMargin=16 * mm,
            bottomMargin=18 * mm,
            title=f"TIRai AI Report — {eng.get('code')}",
            author="TIRai Platform",
        )
        doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
        return destination
