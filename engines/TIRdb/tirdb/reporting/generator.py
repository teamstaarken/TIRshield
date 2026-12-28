"""Multi-format, multi-template Reporting Engine (PDF, HTML, JSON, CSV, Markdown + 10 specialized report types)."""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import importlib.metadata
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..core.compliance import ComplianceMapper
from ..core.correlation import TIREcosystemIntegrator
from ..core.models import DiscoveryAsset, EngagementRecord, EvidenceItem, Finding
from ..core.secrets import SecretRedactor
from ..core.storage import TIRdbStorage
from .branding import BrandingConfig

REPORT_TYPES: dict[str, dict[str, Any]] = {
    "complete": {"title": "Complete Database Security Penetration Testing Report", "modules": None},
    "executive": {"title": "Executive Summary Report", "modules": None},
    "technical": {"title": "Detailed Technical Findings Report", "modules": None},
    "inventory": {"title": "Database Inventory & Exposure Report", "modules": {"M01", "M11"}},
    "authentication": {"title": "Authentication & Access-Control Assessment Report", "modules": {"M02"}},
    "privilege_escalation": {"title": "Privilege Escalation & Role Boundary Report", "modules": {"M05", "M06", "M13"}},
    "encryption_backup": {"title": "Encryption & Backup Security Assessment Report", "modules": {"M07", "M08", "M09"}},
    "cve_patch": {"title": "CVE & Patch Management Assessment Report", "modules": {"M10"}},
    "compliance": {"title": "Database Security Compliance Mapping Report", "modules": None},
    "remediation": {"title": "Remediation Tracking Report", "modules": None},
    "retest": {"title": "Retesting & Closure Report", "modules": None},
}


class ReportGenerator:
    """Generates executive, technical, and specialized reports in PDF, HTML, JSON, CSV, and Markdown."""

    def __init__(
        self,
        storage: TIRdbStorage | None = None,
        branding: BrandingConfig | None = None,
        compliance_mapper: ComplianceMapper | None = None,
    ) -> None:
        self.storage = storage or TIRdbStorage()
        self.branding = branding or BrandingConfig()
        self.compliance_mapper = compliance_mapper or ComplianceMapper()
        tpl_dir = Path(__file__).resolve().parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(tpl_dir)),
            autoescape=select_autoescape(["html", "j2"]),
        )

    def _build_executive_summary(
        self,
        engagement: EngagementRecord,
        discovered: list[DiscoveryAsset],
        findings: list[Finding],
    ) -> dict[str, Any]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        crit_high = counts["Critical"] + counts["High"]

        if counts["Critical"] > 0:
            posture = "Critical Risk — Immediate Remediation Required"
        elif counts["High"] > 0:
            posture = "High Risk — Urgent Hardening Required"
        elif counts["Medium"] > 0:
            posture = "Moderate Risk — Targeted Remediation Recommended"
        elif counts["Low"] > 0:
            posture = "Low Risk — Generally Hardened"
        else:
            posture = "Strong Posture — No Exploitable Weaknesses Confirmed"

        platforms = sorted(
            {d.database_type for d in discovered if d.database_type}
            | {f.database_type for f in findings if f.database_type}
            | set(engagement.approved_database_types)
        )
        unique_instances = max(
            len({(d.target_host, d.port, d.database_type) for d in discovered}),
            len({(f.host, f.port, f.database_type) for f in findings}),
            len(self.storage.list_targets(engagement.engagement_id)),
        )

        key_risks = [f.title for f in findings if f.severity.value in ("Critical", "High")][:5]
        if not key_risks:
            key_risks = ["No critical or high-severity risks identified during the authorized scope."]

        priority_recs: list[str] = []
        seen_rec: set[str] = set()
        for f in findings:
            if f.remediation and f.remediation not in seen_rec:
                seen_rec.add(f.remediation)
                priority_recs.append(f"[{f.finding_id} / {f.severity.value}] {f.remediation}")
            if len(priority_recs) >= 6:
                break
        if not priority_recs:
            priority_recs.append("Maintain continuous patching, credential rotation, and periodic database assessments.")

        return {
            "platforms_assessed": platforms,
            "database_instances_count": unique_instances,
            "overall_posture": posture,
            "total_vulnerabilities": len(findings),
            "severity_counts": counts,
            "critical_and_high_count": crit_high,
            "key_business_risks": key_risks,
            "overall_conclusion": (
                f"Assessment of {unique_instances} database instance(s) for {engagement.client_name} "
                f"identified {len(findings)} finding(s) ({crit_high} Critical/High)."
            ),
            "priority_recommendations": priority_recs,
        }

    def _prepare_context(
        self,
        engagement_id: str,
        report_type: str = "complete",
    ) -> dict[str, Any]:
        rtype = report_type.strip().lower()
        if rtype not in REPORT_TYPES:
            raise ValueError(f"Unsupported report type '{report_type}'. Valid: {', '.join(REPORT_TYPES)}")

        engagement = self.storage.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError(f"Engagement '{engagement_id}' not found.")

        discovered = self.storage.list_discovered_databases(engagement_id)
        all_findings = self.storage.list_findings(engagement_id)
        evidence = self.storage.list_evidence(engagement_id)
        retests = self.storage.list_retests(engagement_id)

        mod_filter = REPORT_TYPES[rtype]["modules"]
        if mod_filter:
            filtered_findings = [f for f in all_findings if f.module_id in mod_filter]
        else:
            filtered_findings = list(all_findings)

        # Ensure every finding is scrubbed of any accidental secret string & resolve screenshot data URIs
        filtered_dicts: list[dict[str, Any]] = []
        for f in filtered_findings:
            f.evidence = SecretRedactor.redact_text(f.evidence)
            f.poc = SecretRedactor.redact_text(f.poc)
            fd = f.model_dump()
            uris: list[dict[str, str]] = []
            for spath in f.screenshots:
                p = Path(spath)
                if p.exists() and p.is_file():
                    ext = p.suffix.lower().lstrip(".") or "png"
                    mime = "image/svg+xml" if ext == "svg" else f"image/{'jpeg' if ext in ('jpg', 'jpeg') else ext}"
                    uris.append(
                        {
                            "name": p.name,
                            "data_uri": f"data:{mime};base64,{base64.b64encode(p.read_bytes()).decode('ascii')}",
                        }
                    )
            fd["screenshot_data_uris"] = uris
            filtered_dicts.append(fd)

        exec_summary = self._build_executive_summary(engagement, discovered, all_findings)
        compliance_matrix = self.compliance_mapper.build_compliance_matrix(filtered_findings or all_findings)
        correlations = TIREcosystemIntegrator.correlate_findings(all_findings)

        encryption_coverage: dict[str, str] = {}
        protocol_profiles: list[dict[str, Any]] = []
        for ev in evidence:
            p = Path(ev.file_path)
            if not p.exists():
                continue
            try:
                if ev.evidence_type == "encryption_coverage" or ev.finding_id == "M07-COVERAGE-MATRIX":
                    data = json.loads(p.read_text(encoding="utf-8"))
                    encryption_coverage = data.get("encryption_coverage", data)
                elif ev.evidence_type == "protocol_validation_profile":
                    protocol_profiles.append(json.loads(p.read_text(encoding="utf-8")))
            except Exception:
                pass
        if not encryption_coverage:
            for ev in evidence:
                p = Path(ev.file_path)
                if "ENC-COVERAGE-GAP" in ev.finding_id and p.exists():
                    try:
                        encryption_coverage = json.loads(p.read_text(encoding="utf-8")).get("encryption_coverage", {})
                    except Exception:
                        pass

        return {
            "report_type": rtype,
            "report_title": REPORT_TYPES[rtype]["title"],
            "tool_version": __version__,
            "branding": self.branding,
            "logo_data_uri": self.branding.resolve_logo_data_uri(),
            "generated_at": datetime.now(timezone(timedelta(hours=5, minutes=30), name="IST")).strftime("%Y-%m-%d %H:%M IST"),
            "generated_date": datetime.now(timezone(timedelta(hours=5, minutes=30), name="IST")).strftime("%Y-%m-%d"),
            "engagement": engagement.model_dump(),
            "executive": exec_summary,
            "discovered": [d.model_dump() for d in discovered],
            "filtered_findings": filtered_dicts,
            "all_findings": [f.model_dump() for f in all_findings],
            "evidence_metadata": [e.model_dump() for e in evidence],
            "encryption_coverage": encryption_coverage,
            "protocol_profiles": protocol_profiles,
            "retests": retests,
            "compliance_matrix": compliance_matrix,
            "compliance_note": self.compliance_mapper.interpretation_note,
            "correlations": correlations,
            "show_executive": rtype in ("complete", "executive", "remediation", "retest"),
            "show_inventory": rtype in ("complete", "inventory", "technical"),
            "show_findings": rtype not in ("executive", "compliance"),
            "show_compliance": rtype in ("complete", "compliance"),
            "show_retest": rtype in ("complete", "remediation", "retest"),
        }

    def generate(
        self,
        *,
        engagement_id: str,
        output_dir: Path,
        formats: list[str],
        report_type: str = "complete",
        filename_prefix: str | None = None,
    ) -> list[Path]:
        ctx = self._prepare_context(engagement_id, report_type=report_type)
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        prefix = filename_prefix or f"tirdb_{engagement_id}_{report_type}"
        generated_paths: list[Path] = []

        for fmt_raw in formats:
            fmt = fmt_raw.strip().lower()
            if fmt in ("markdown", "md"):
                fmt = "md"
            out_path = output_dir / f"{prefix}.{fmt}"

            if fmt == "html":
                html_str = self.env.get_template("report.html.j2").render(**ctx)
                out_path.write_text(html_str, encoding="utf-8")
            elif fmt == "pdf":
                html_str = self.env.get_template("report.html.j2").render(**ctx)
                self._write_pdf(html_str, out_path, ctx)
            elif fmt == "md":
                md_str = self.env.get_template("report.md.j2").render(**ctx)
                out_path.write_text(md_str, encoding="utf-8")
            elif fmt == "json":
                bundle = TIREcosystemIntegrator.export_engagement_bundle(
                    engagement=EngagementRecord.model_validate(ctx["engagement"]),
                    discovered=[DiscoveryAsset.model_validate(d) for d in ctx["discovered"]],
                    findings=[Finding.model_validate(f) for f in ctx["filtered_findings"]],
                    evidence=[EvidenceItem.model_validate(e) for e in ctx["evidence_metadata"]],
                )
                bundle["executive_summary"] = ctx["executive"]
                bundle["compliance_matrix"] = ctx["compliance_matrix"]
                bundle["retests"] = ctx["retests"]
                bundle["correlations"] = ctx["correlations"]
                out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
            elif fmt == "csv":
                self._write_csv(ctx["filtered_findings"], out_path)
            elif fmt == "sarif":
                self._write_sarif(ctx, out_path)
            else:
                raise ValueError(f"Unsupported report format '{fmt_raw}'. Supported: pdf, html, json, csv, md, sarif")

            digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
            self.storage.record_report(
                report_id=f"RPT-{uuid.uuid4().hex[:8].upper()}",
                engagement_id=engagement_id,
                report_type=report_type,
                report_format=fmt,
                output_path=str(out_path),
                sha256_hash=digest,
            )
            generated_paths.append(out_path)
        return generated_paths

    @staticmethod
    def _write_csv(findings: list[dict[str, Any]], output_path: Path) -> None:
        fieldnames = [
            "finding_id",
            "title",
            "severity",
            "cvss",
            "cvss4_score",
            "cvss4_vector",
            "cwe",
            "confidence_score",
            "injection_layer",
            "kev_listed",
            "epss_score",
            "database_type",
            "database_version",
            "host",
            "port",
            "database_name",
            "affected_component",
            "validation_status",
            "retest_status",
            "minimum_permission_changes",
            "description",
            "impact",
            "evidence",
            "poc",
            "root_cause",
            "remediation",
            "references",
        ]
        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for f in findings:
                writer.writerow(
                    {
                        "finding_id": f.get("finding_id", ""),
                        "title": f.get("title", ""),
                        "severity": f.get("severity", ""),
                        "cvss": f.get("cvss", ""),
                        "cvss4_score": f.get("cvss4_score", ""),
                        "cvss4_vector": f.get("cvss4_vector", ""),
                        "cwe": f.get("cwe", ""),
                        "confidence_score": f.get("confidence_score", ""),
                        "injection_layer": f.get("injection_layer", ""),
                        "kev_listed": f.get("kev_listed", False),
                        "epss_score": f.get("epss_score", ""),
                        "database_type": f.get("database_type", ""),
                        "database_version": f.get("database_version", ""),
                        "host": f.get("host", ""),
                        "port": f.get("port", 0),
                        "database_name": f.get("database_name", ""),
                        "affected_component": f.get("affected_component", ""),
                        "validation_status": f.get("validation_status", ""),
                        "retest_status": f.get("retest_status", ""),
                        "minimum_permission_changes": "; ".join(f.get("minimum_permission_changes", [])),
                        "description": f.get("description", ""),
                        "impact": f.get("impact", ""),
                        "evidence": f.get("evidence", ""),
                        "poc": f.get("poc", ""),
                        "root_cause": f.get("root_cause", ""),
                        "remediation": f.get("remediation", ""),
                        "references": "; ".join(f.get("references", [])),
                    }
                )

    @staticmethod
    def _write_pdf(html_str: str, output_path: Path, ctx: dict[str, Any]) -> None:
        try:
            from weasyprint import HTML

            HTML(string=html_str).write_pdf(str(output_path))
            return
        except Exception:
            # Pure-Python ReportLab fallback if OS GTK/Pango runtime is unavailable
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

            doc = SimpleDocTemplate(str(output_path), pagesize=A4)
            styles = getSampleStyleSheet()
            story = [
                Paragraph(f"{ctx['branding'].product_name} — {ctx['report_title']}", styles["Title"]),
                Paragraph(
                    f"Client: {ctx['engagement']['client_name']} | Engagement: {ctx['engagement']['engagement_id']}",
                    styles["Normal"],
                ),
                Spacer(1, 12),
                Paragraph(ctx["executive"]["overall_conclusion"], styles["Normal"]),
                Spacer(1, 12),
            ]
            for f in ctx["filtered_findings"]:
                story.append(
                    Paragraph(f"[{f['severity']}] {f['finding_id']}: {f['title']}", styles["Heading3"])
                )
                story.append(Paragraph(f"Target: {f['host']}:{f['port']} ({f['database_type']})", styles["Normal"]))
                story.append(Paragraph(f"Description: {f['description']}", styles["Normal"]))
                story.append(Paragraph(f"Remediation: {f['remediation']}", styles["Normal"]))
                story.append(Spacer(1, 8))
            doc.build(story)

    @staticmethod
    def _write_sarif(ctx: dict[str, Any], output_path: Path) -> None:
        level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}
        rules_index: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in ctx["filtered_findings"]:
            rid = str(f.get("check_id") or f.get("finding_id", "TIRDB-RULE"))
            if rid not in rules_index:
                rules_index[rid] = {
                    "id": rid,
                    "name": str(f.get("title", rid))[:120],
                    "shortDescription": {"text": str(f.get("title", rid))},
                    "help": {"text": str(f.get("remediation", ""))},
                    "properties": {"tags": ["database-security", str(f.get("cwe", "CWE-16"))]},
                }
            results.append(
                {
                    "ruleId": rid,
                    "level": level_map.get(str(f.get("severity", "Medium")), "warning"),
                    "message": {"text": f"{f.get('title')}: {f.get('description')}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f"{f.get('host')}:{f.get('port')}/{f.get('affected_component')}"}
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": str(f.get("fingerprint", ""))},
                }
            )
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "TIRdb",
                            "version": __version__,
                            "rules": list(rules_index.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        output_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")


def generate_cyclonedx_sbom(output_path: Path | None = None) -> dict[str, Any]:
    """Generate a CycloneDX v1.5 SBOM of TIRdb and installed runtime Python dependencies."""
    components: list[dict[str, Any]] = []
    for dist in sorted(importlib.metadata.distributions(), key=lambda d: str(d.metadata.get("Name", "")).lower()):
        name = str(dist.metadata.get("Name") or "")
        version = str(dist.version or "")
        if name:
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": version,
                    "purl": f"pkg:pypi/{name.lower()}@{version}",
                }
            )
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone(timedelta(hours=5, minutes=30), name="IST")).isoformat(),
            "component": {"type": "application", "name": "tirdb", "version": __version__},
        },
        "components": components,
    }
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return sbom


class TIRdbWebDashboard:
    """Lightweight offline-ready web interface for viewing engagements, findings, reports, and emergency stop."""

    def __init__(self, storage: TIRdbStorage, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.storage = storage
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        storage_ref = self.storage

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_html(self, status: int, body: str) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_json(self, status: int, obj: Any) -> None:
                raw = json.dumps(obj, indent=2).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/health":
                    self._send_json(200, {"status": "ok", "product": "TIRdb", "version": __version__})
                    return
                if self.path == "/api/engagements":
                    engs = [e.model_dump() for e in storage_ref.list_engagements()]
                    self._send_json(200, {"engagements": engs})
                    return
                if self.path.startswith("/engagement/"):
                    eid = self.path.split("/engagement/", 1)[1].split("?")[0].strip("/")
                    if storage_ref.get_engagement(eid) is None:
                        self._send_html(404, f"<h1>Engagement {html.escape(eid)} not found</h1>")
                        return
                    gen = ReportGenerator(storage=storage_ref)
                    ctx = gen._prepare_context(eid, report_type="complete")
                    html_doc = gen.env.get_template("report.html.j2").render(**ctx)
                    self._send_html(200, html_doc)
                    return

                engs = storage_ref.list_engagements()
                rows = "".join(
                    f"<tr><td><a href='/engagement/{html.escape(e.engagement_id)}'>{html.escape(e.engagement_id)}</a></td>"
                    f"<td>{html.escape(e.client_name)}</td><td>{html.escape(e.assessment_type.value)}</td>"
                    f"<td>{html.escape(e.assessment_status)}</td><td>{len(storage_ref.list_findings(e.engagement_id))}</td></tr>"
                    for e in engs
                )
                page = (
                    "<!doctype html><html><head><meta charset='utf-8'><title>TIRdb Assessment Console</title>"
                    "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:32px;background:#f8fafc;color:#0f172a;}"
                    "table{width:100%;border-collapse:collapse;background:#fff;}th,td{border:1px solid #cbd5e1;padding:10px;text-align:left;}"
                    "th{background:#1e3a8a;color:#fff;}</style></head><body>"
                    f"<h1>TIRdb v{__version__} — Interactive Assessment Dashboard</h1>"
                    "<p>Staarken / TIR Security Assessment Ecosystem</p>"
                    "<table><thead><tr><th>Engagement ID</th><th>Client</th><th>Type</th><th>Status</th><th>Findings</th></tr></thead>"
                    f"<tbody>{rows or '<tr><td colspan=5>No engagements recorded yet.</td></tr>'}</tbody></table></body></html>"
                )
                self._send_html(200, page)

        return Handler

    def start(self, blocking: bool = False) -> int:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        actual_port = self._server.server_address[1]
        if blocking:
            try:
                self._server.serve_forever()
            except KeyboardInterrupt:
                self.stop()
            return actual_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return actual_port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

