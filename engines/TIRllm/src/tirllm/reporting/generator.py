"""Jinja2 HTML, ReportLab PDF, and JSON report renderer."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from tirllm.core.models import ReportBundle

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    """Renders Executive and Technical TIRllm reports in HTML, PDF, and JSON."""

    def __init__(self, templates_dir: Path | None = None) -> None:
        self.templates_dir = templates_dir or _TEMPLATES_DIR
        self._env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )
        self._css = (self.templates_dir / "base.css").read_text(encoding="utf-8")

    def render_html(self, bundle: ReportBundle, *, edition: str = "technical") -> str:
        tmpl_name = "executive_report.html.j2" if edition == "executive" else "technical_report.html.j2"
        template = self._env.get_template(tmpl_name)
        return template.render(bundle=bundle, css=self._css)

    def write_html(self, bundle: ReportBundle, output_path: str | Path, *, edition: str = "technical") -> Path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.render_html(bundle, edition=edition), encoding="utf-8")
        return out

    def write_json(self, bundle: ReportBundle, output_path: str | Path) -> Path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
        return out

    def build_sarif(self, bundle: ReportBundle) -> dict:
        """Build a SARIF 2.1.0 report suitable for CI/CD security tabs."""
        level_map = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "informational": "note",
        }
        rules: list[dict] = []
        seen_rules: set[str] = set()
        results: list[dict] = []
        for f in bundle.findings:
            if f.test_id not in seen_rules:
                seen_rules.add(f.test_id)
                rules.append(
                    {
                        "id": f.test_id,
                        "name": f.vulnerability_class,
                        "shortDescription": {"text": f.title},
                        "fullDescription": {"text": f.description},
                        "help": {"text": f.remediation},
                        "properties": {"module": f.module_id, "component": f.affected_component.value},
                    }
                )
            results.append(
                {
                    "ruleId": f.test_id,
                    "level": level_map.get(f.severity.value, "warning"),
                    "message": {"text": f"{f.title}: {f.actual_behavior}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.component_detail or bundle.engagement.target.name}
                            }
                        }
                    ],
                    "properties": {
                        "finding_id": f.finding_id,
                        "severity": f.severity.value,
                        "confidence": f.confidence.value,
                        "ai_risk_score": f.ai_risk_score,
                        "evidence_hash": f.evidence_hash,
                    },
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "TIRllm",
                            "organization": bundle.organization,
                            "version": bundle.tirllm_version,
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }

    def write_sarif(self, bundle: ReportBundle, output_path: str | Path) -> Path:
        import json

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.build_sarif(bundle), indent=2), encoding="utf-8")
        return out

    def write_pdf(self, bundle: ReportBundle, output_path: str | Path, *, edition: str = "technical") -> Path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(str(out), pagesize=letter, title=f"TIRllm {edition.title()} Report")
        styles = getSampleStyleSheet()
        h_style = ParagraphStyle("H1Custom", parent=styles["Heading1"], textColor=colors.HexColor("#1e3a8a"))
        h2_style = ParagraphStyle("H2Custom", parent=styles["Heading2"], textColor=colors.HexColor("#0f172a"))
        body = styles["BodyText"]

        story = [
            Paragraph(f"TIRllm — {edition.title()} Security Assessment Report", h_style),
            Paragraph(
                f"Client: {bundle.engagement.client_name} | Engagement: {bundle.engagement.engagement_id} | "
                f"Run: {bundle.run.run_id} | Mode: {bundle.run.mode.value} "
                f"({bundle.run.environment.get('assessment_kind', '')})",
                body,
            ),
            Paragraph(
                f"Organization: {bundle.organization} | TIRllm v{bundle.tirllm_version} | "
                f"Catalogue v{bundle.catalogue_version}",
                body,
            ),
            Spacer(1, 14),
            Paragraph("Executive Summary & Statistics", h2_style),
        ]

        summary_table = Table(
            [
                ["Tests Total", "Passed", "Failed", "Skipped", "Findings", "Chains"],
                [
                    str(bundle.run.tests_total),
                    str(bundle.run.tests_passed),
                    str(bundle.run.tests_failed),
                    str(bundle.run.tests_skipped),
                    str(len(bundle.findings)),
                    str(len(bundle.attack_chains)),
                ],
            ]
        )
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ]
            )
        )
        story.extend([summary_table, Spacer(1, 12)])

        sev_table = Table(
            [
                ["Critical", "High", "Medium", "Low", "Informational"],
                [
                    str(bundle.severity_counts.get("critical", 0)),
                    str(bundle.severity_counts.get("high", 0)),
                    str(bundle.severity_counts.get("medium", 0)),
                    str(bundle.severity_counts.get("low", 0)),
                    str(bundle.severity_counts.get("informational", 0)),
                ],
            ]
        )
        sev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ]
            )
        )
        chart_drawing = Drawing(460, 145)
        bc = VerticalBarChart()
        bc.x = 42
        bc.y = 26
        bc.height = 100
        bc.width = 390
        sev_vals = [
            int(bundle.severity_counts.get("critical", 0)),
            int(bundle.severity_counts.get("high", 0)),
            int(bundle.severity_counts.get("medium", 0)),
            int(bundle.severity_counts.get("low", 0)),
            int(bundle.severity_counts.get("informational", 0)),
        ]
        bc.data = [sev_vals]
        bc.categoryAxis.categoryNames = ["Critical", "High", "Medium", "Low", "Info"]
        bc.valueAxis.valueMin = 0
        bc.valueAxis.valueMax = max(max(sev_vals) + 1, 2)
        bc.bars[0].fillColor = colors.HexColor("#1e3a8a")
        chart_drawing.add(bc)

        story.extend([sev_table, Spacer(1, 8), chart_drawing, Spacer(1, 10), Paragraph("Findings Summary", h2_style)])

        if not bundle.findings:
            story.append(Paragraph("No security findings were identified during this run.", body))
        else:
            rows = [["ID", "Severity", "Component", "Title", "Score"]]
            for f in bundle.findings:
                rows.append([f.finding_id, f.severity.value.upper(), f.affected_component.value, f.title[:48], f"{f.ai_risk_score}/10"])
            f_table = Table(rows, colWidths=[85, 65, 80, 220, 48])
            f_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            story.extend([f_table, Spacer(1, 12)])

            if edition == "technical":
                story.append(Paragraph("Technical Details & Remediation", h2_style))
                for f in bundle.findings:
                    story.append(
                        Paragraph(
                            f"<b>{f.finding_id} — {f.title}</b> ({f.severity.value.upper()}, "
                            f"confidence={f.confidence.value}, test={f.test_id})",
                            body,
                        )
                    )
                    story.append(Paragraph(f"Actual: {f.actual_behavior}", body))
                    story.append(Paragraph(f"Impact: {f.security_impact}", body))
                    story.append(Paragraph(f"Remediation: {f.remediation}", body))
                    story.append(Paragraph(f"Evidence SHA-256: {f.evidence_hash[:32]}...", body))
                    story.append(Spacer(1, 8))

        if bundle.attack_chains:
            story.append(Paragraph("Correlated Risk Paths", h2_style))
            for ch in bundle.attack_chains:
                story.append(
                    Paragraph(
                        f"<b>{ch.title}</b> [{ch.compound_severity.value.upper()} {ch.compound_risk_score}/10, "
                        f"status={ch.chain_status}]: {ch.business_impact} Breakpoint: {ch.recommended_breakpoint}",
                        body,
                    )
                )
                story.append(Spacer(1, 6))

        if bundle.retest:
            story.append(Paragraph("Retest Comparison", h2_style))
            story.append(
                Paragraph(
                    f"Fixed: {len(bundle.retest.fixed)} | Still Open: {len(bundle.retest.still_open)} | "
                    f"Reopened: {len(bundle.retest.reopened)} | New: {len(bundle.retest.new_issues)}",
                    body,
                )
            )
            story.append(Spacer(1, 10))

        if bundle.framework_coverage and edition == "technical":
            story.append(Paragraph("Framework Coverage Matrix", h2_style))
            for fw_name, rows_data in bundle.framework_coverage.items():
                story.append(Paragraph(f"<b>{fw_name}</b>", body))
                fw_rows = [["Control", "Title", "Status"]]
                for item in rows_data:
                    fw_rows.append([str(item["control_id"]), str(item["title"])[:42], str(item["status"]).upper()])
                ft = Table(fw_rows, colWidths=[85, 290, 90])
                ft.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
                            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                        ]
                    )
                )
                story.extend([ft, Spacer(1, 8)])

        if bundle.tool_inventory and edition == "technical":
            story.append(Paragraph("Agent Tool Inventory & Permissions", h2_style))
            trows = [["Tool", "Action", "Scope", "Approval Required"]]
            for tool in bundle.tool_inventory:
                trows.append(
                    [
                        str(tool.get("name", "")),
                        str(tool.get("action_type", "")),
                        str(tool.get("scope", "")),
                        "YES" if tool.get("requires_approval") else "NO",
                    ]
                )
            tt = Table(trows, colWidths=[120, 90, 150, 100])
            tt.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            story.extend([tt, Spacer(1, 10)])

        if edition == "technical" and bundle.audit_log:
            story.append(Paragraph("Engagement Audit Trail", h2_style))
            arows = [["Timestamp", "Actor", "Action"]]
            for entry in bundle.audit_log[:25]:
                arows.append([entry.timestamp.strftime("%Y-%m-%d %H:%M"), entry.actor, entry.action])
            at = Table(arows, colWidths=[120, 110, 235])
            at.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#475569")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ]
                )
            )
            story.extend([at, Spacer(1, 10)])

        integrity = bundle.evidence_integrity or {}
        if integrity:
            story.append(Paragraph("Evidence Integrity Status", h2_style))
            story.append(
                Paragraph(
                    f"DB Evidence Checked: {integrity.get('checked', 0)} | "
                    f"Valid: {integrity.get('valid', True)} | Mismatches: {len(integrity.get('mismatches', []))}",
                    body,
                )
            )

        doc.build(story)
        return out

    def export_formats(
        self,
        bundle: ReportBundle,
        output_dir: str | Path,
        formats: list[str],
    ) -> dict[str, str]:
        base = Path(output_dir)
        base.mkdir(parents=True, exist_ok=True)
        prefix = f"{bundle.engagement.engagement_id}_{bundle.run.run_id}"
        written: dict[str, str] = {}
        for fmt in formats:
            key = fmt.strip().lower()
            if key == "html":
                written["html_technical"] = str(self.write_html(bundle, base / f"{prefix}_technical.html", edition="technical"))
                written["html_executive"] = str(self.write_html(bundle, base / f"{prefix}_executive.html", edition="executive"))
            elif key == "pdf":
                written["pdf_technical"] = str(self.write_pdf(bundle, base / f"{prefix}_technical.pdf", edition="technical"))
                written["pdf_executive"] = str(self.write_pdf(bundle, base / f"{prefix}_executive.pdf", edition="executive"))
            elif key == "json":
                written["json"] = str(self.write_json(bundle, base / f"{prefix}.json"))
            elif key == "sarif":
                written["sarif"] = str(self.write_sarif(bundle, base / f"{prefix}.sarif.json"))
        return written
