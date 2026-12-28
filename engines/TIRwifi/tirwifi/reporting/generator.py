"""Reporting & Evidence Engine (PDF via WeasyPrint/ReportLab, HTML, JSON, CSV, Dashboard, Historical Diff)."""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..core.compliance import ComplianceMapper
from ..core.coverage import AssessmentCoverageEngine
from ..core.ecosystem import TIREcosystemBridge
from ..core.evidence import EvidenceManifestSigner
from ..core.models import BluetoothDeviceRecord, EngagementRecord, Finding, OperatorRole, utc_now_iso
from ..core.privacy import (
    build_restricted_bt_annex_records,
    default_evidence_retention_policy,
    is_restricted_annex_authorized,
    mask_bluetooth_device_name,
    mask_evidence_for_executive,
    mask_finding_for_executive,
    mask_mac_executive,
    mask_text_with_bt_privacy,
)
from ..core.risk import RiskScoringEngine
from ..core.secrets import SecretRedactor
from ..core.storage import TIRwifiStorage
from ..core.version import get_version_metadata
from ..modules.m12_mapping import WirelessMappingModule
from .branding import BrandingConfig


class ReportGenerator:
    """Generates complete 18-section wireless reports in PDF, HTML, JSON, and CSV plus dashboards."""

    def __init__(
        self,
        storage: TIRwifiStorage | None = None,
        branding: BrandingConfig | None = None,
        compliance: ComplianceMapper | None = None,
    ) -> None:
        self.storage = storage or TIRwifiStorage()
        self.branding = branding or BrandingConfig()
        self.compliance = compliance or ComplianceMapper()
        tpl_dir = Path(__file__).resolve().parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(tpl_dir)),
            autoescape=select_autoescape(["html", "j2"]),
        )

    def _build_context(
        self,
        engagement_id: str,
        *,
        include_restricted_annex: bool = False,
        operator_role: OperatorRole | str | None = None,
    ) -> dict[str, Any]:
        eng = self.storage.get_engagement(engagement_id)
        if eng is None:
            raise KeyError(f"Engagement '{engagement_id}' not found.")
        networks = self.storage.list_wireless_networks(engagement_id)
        aps = self.storage.list_access_points(engagement_id)
        clients = self.storage.list_wireless_clients(engagement_id)
        bts = self.storage.list_bluetooth_devices(engagement_id)
        findings = self.storage.list_findings(engagement_id)
        evidence = self.storage.list_evidence(engagement_id)
        runs = self.storage.list_assessment_results(engagement_id)
        rf_obs = self.storage.list_rf_observations(engagement_id)
        net_svcs = self.storage.list_network_services(engagement_id)
        manifest = self.storage.get_latest_manifest(engagement_id)
        integrity = self.storage.verify_integrity()

        findings, risk_summary = RiskScoringEngine.score_engagement(findings, evidence)
        version_meta = get_version_metadata(db_schema_version=integrity["schema_version"])

        # Reuse persisted M34 / M35 artifacts if executed; otherwise compute pure read-only coverage summary
        m34_run = next((r for r in reversed(runs) if r.get("module_id") == "M34"), None)
        m34_art = (m34_run.get("artifacts") or m34_run.get("payload", {}).get("artifacts")) if m34_run else None
        if isinstance(m34_art, dict) and "areas" in m34_art:
            coverage = dict(m34_art)
        else:
            coverage = AssessmentCoverageEngine.build_coverage_report(
                eng,
                access_points=aps,
                bluetooth_devices=bts,
                clients=clients,
                rf_observations=rf_obs,
                network_services=net_svcs,
                findings=findings,
            )

        m35_run = next((r for r in reversed(runs) if r.get("module_id") == "M35"), None)
        m35_art = (m35_run.get("artifacts") or m35_run.get("payload", {}).get("artifacts")) if m35_run else None
        qa_verification = (
            {k: v for k, v in dict(m35_art).items() if k not in ("findings", "risk_summary")}
            if isinstance(m35_art, dict)
            else {
                "total_verified": len(findings),
                "quality_score_pct": 100.0 if findings else 0.0,
                "e1_overclaim_downgrades": 0,
                "rf_reclassified": 0,
                "unsupported_cve_downgrades": [],
                "attribution_gaps": [],
                "reviewer_approved_count": sum(1 for f in findings if f.reviewer_override_by),
                "remediation_tracked_count": sum(1 for f in findings if f.retest_status.value != "Open"),
                "adjustments": [],
            }
        )

        # Preserve M13 exact finalized score if M13 already scored identical inventory
        m13_run = next((r for r in reversed(runs) if r.get("module_id") == "M13"), None)
        m13_art = (m13_run.get("artifacts") or m13_run.get("payload", {}).get("artifacts")) if m13_run else None
        if m13_run is not None and isinstance(m13_art, dict) and isinstance(m13_art.get("risk_summary"), dict):
            m13_rs = m13_art["risk_summary"]
            if len(findings) == m13_run.get("findings_count", len(findings)):
                # Verify consistent single-source scoring alignment
                if m13_rs.get("engagement_risk_index") == risk_summary.get("engagement_risk_index"):
                    risk_summary = dict(m13_rs)

        matched_profile = self.storage.match_network_profile(
            ssid=(eng.corporate_ssids[0] if eng.corporate_ssids else (eng.authorized_ssids[0] if eng.authorized_ssids else "")),
            subnets=eng.authorized_cidrs,
        )

        manifest_valid, manifest_msg = (
            EvidenceManifestSigner.verify_manifest(manifest, evidence_items=evidence, findings=findings)
            if manifest is not None
            else (False, "No signed manifest recorded for engagement.")
        )

        # Generate pure read-only topology SVGs without mutating assessment_results or evidence inventory
        topology = WirelessMappingModule.build_topology_artifacts(
            access_points=aps,
            bluetooth_devices=bts,
        )

        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        by_module: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            by_module[f.module_id].append(f)

        non_mapping_runs = [r for r in runs if r.get("module_id") not in ("M12", "M34", "M35")]
        has_telemetry = bool(aps or bts or rf_obs or net_svcs or non_mapping_runs)
        crit_high = counts["Critical"] + counts["High"]
        if not has_telemetry:
            posture = "Not Assessed — No Assessment Telemetry Recorded"
        elif counts["Critical"] > 0:
            posture = "Critical Risk — Immediate Remediation Required"
        elif counts["High"] > 0:
            posture = "High Risk — Urgent Hardening Required"
        elif counts["Medium"] > 0:
            posture = "Moderate Risk — Targeted Hardening Recommended"
        elif counts["Low"] > 0:
            posture = "Low Risk — Generally Hardened"
        else:
            posture = "Strong Posture — No Exploitable Weaknesses Confirmed"

        recs: list[str] = []
        seen_rec: set[str] = set()
        for f in findings:
            if f.remediation and f.remediation not in seen_rec:
                seen_rec.add(f.remediation)
                recs.append(f"[{f.finding_id} | {f.severity.value}] {f.remediation}")
            if len(recs) >= 8:
                break
        if not has_telemetry:
            recs = [
                "Run wireless discovery and validation modules (e.g., `tirwifi validate run -e "
                f"{eng.engagement_id}` or `tirwifi wifi discover -e {eng.engagement_id}`) before generating final reports."
            ]
        elif not recs:
            recs.append("Maintain continuous rogue AP monitoring, WPA3/802.1X enforcement, and periodic isolation validation.")

        conclusion = (
            (
                f"No wireless discovery, monitoring, or active validation telemetry has been executed yet for "
                f"{eng.client_name} ({eng.engagement_id}). Findings count is 0 because assessment modules have not run."
            )
            if not has_telemetry
            else (
                f"Wireless security assessment of {eng.client_name} ({len(aps)} AP radio(s), {len(bts)} BT/BLE asset(s)) "
                f"identified {len(findings)} finding(s) ({crit_high} Critical/High); Engagement Risk Index: {risk_summary['engagement_risk_index']}/100."
            )
        )

        exec_summary = {
            "assessed": has_telemetry,
            "modules_executed": sorted({str(r.get("module_id", "")) for r in non_mapping_runs if r.get("module_id")}),
            "total_findings": len(findings),
            "severity_counts": counts,
            "critical_and_high": crit_high,
            "overall_posture": posture,
            "risk_summary": risk_summary,
            "priority_recommendations": recs,
            "overall_conclusion": conclusion,
        }

        bts_masked: list[BluetoothDeviceRecord] = [
            bt.model_copy(
                update={
                    "device_name": mask_bluetooth_device_name(
                        bt.device_name,
                        address=bt.address,
                        manufacturer=bt.manufacturer,
                        protocol_type=bt.protocol_type,
                    ),
                    "address": mask_mac_executive(bt.address),
                }
            )
            for bt in bts
        ]
        findings_masked: list[Finding] = [
            Finding.model_validate(mask_finding_for_executive(f, bts)) for f in findings
        ]
        evidence_masked = [mask_evidence_for_executive(ev, bts) for ev in evidence]
        restricted_annex_granted = is_restricted_annex_authorized(
            operator_role=operator_role,
            include_restricted_annex=include_restricted_annex,
        )
        restricted_bt_annex = build_restricted_bt_annex_records(bts) if restricted_annex_granted else []
        privacy_policy = default_evidence_retention_policy()

        by_module_masked: dict[str, list[Finding]] = defaultdict(list)
        for mf in findings_masked:
            by_module_masked[mf.module_id].append(mf)

        # Reconcile displayed assessment_runs with CoverageEngine module_statuses for 100% numeric consistency
        cov_by_mod = {
            str(m.get("module_id", "")): m
            for m in coverage.get("module_statuses", [])
            if isinstance(m, dict)
        }
        reconciled_runs: list[dict[str, Any]] = []
        for r in runs:
            row = dict(r)
            mid = str(row.get("module_id", ""))
            cm = cov_by_mod.get(mid)
            if cm:
                for k in (
                    "status",
                    "assets_discovered",
                    "assets_in_scope",
                    "assets_eligible",
                    "assets_tested",
                    "assets_assessed_ok",
                    "assets_skipped",
                    "assets_blocked",
                    "assets_unsupported",
                    "missing_inputs",
                    "coverage_pct",
                ):
                    if k in cm:
                        row[k] = cm[k]
            reconciled_runs.append(row)

        return {
            "engagement": eng,
            "networks": networks,
            "access_points": aps,
            "wireless_clients": clients,
            "bluetooth_devices": bts_masked,
            "_bts_raw": bts,
            "restricted_bt_annex": restricted_bt_annex,
            "restricted_annex_granted": restricted_annex_granted,
            "operator_role": (operator_role.value if isinstance(operator_role, OperatorRole) else str(operator_role or "")),
            "privacy_policy": privacy_policy,
            "rf_observations": rf_obs,
            "network_services": net_svcs,
            "findings": findings_masked,
            "findings_by_module": dict(by_module_masked),
            "evidence_items": evidence_masked,
            "assessment_runs": reconciled_runs,
            "topology": topology,
            "coverage": coverage,
            "qa_verification": qa_verification,
            "network_profile": matched_profile,
            "version_meta": version_meta,
            "exec_summary": exec_summary,
            "signed_manifest": manifest,
            "manifest_valid": manifest_valid,
            "manifest_msg": manifest_msg,
            "integrity": integrity,
            "compliance_matrix": self.compliance.build_compliance_matrix(findings_masked),
            "branding": self.branding,
            "logo_data_uri": self.branding.resolve_logo_data_uri(),
            "tool_version": version_meta["app_version"],
            "generated_at": utc_now_iso(),
        }

    def generate_html(
        self,
        engagement_id: str,
        out_path: Path,
        *,
        _ctx: dict[str, Any] | None = None,
        include_restricted_annex: bool = False,
        operator_role: OperatorRole | str | None = None,
    ) -> Path:
        ctx = _ctx or self._build_context(
            engagement_id,
            include_restricted_annex=include_restricted_annex,
            operator_role=operator_role,
        )
        rendered = self.env.get_template("report.html.j2").render(**ctx)
        rendered = SecretRedactor.redact_text(rendered)
        if not ctx["restricted_annex_granted"]:
            rendered = mask_text_with_bt_privacy(rendered, ctx.get("_bts_raw"))
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(rendered, encoding="utf-8")
        return Path(out_path)

    def generate_json(
        self,
        engagement_id: str,
        out_path: Path,
        *,
        _ctx: dict[str, Any] | None = None,
        include_restricted_annex: bool = False,
        operator_role: OperatorRole | str | None = None,
    ) -> Path:
        ctx = _ctx or self._build_context(
            engagement_id,
            include_restricted_annex=include_restricted_annex,
            operator_role=operator_role,
        )
        exec_block = {
            "assessed": ctx["exec_summary"]["assessed"],
            "overall_posture": ctx["exec_summary"]["overall_posture"],
            "overall_conclusion": ctx["exec_summary"]["overall_conclusion"],
            "modules_executed": ctx["exec_summary"]["modules_executed"],
            "risk_summary": ctx["exec_summary"]["risk_summary"],
            "severity_counts": ctx["exec_summary"]["severity_counts"],
            "coverage": ctx["coverage"],
            "quality_verification": ctx["qa_verification"],
            "network_profile": ctx["network_profile"].model_dump(mode="json") if ctx["network_profile"] else None,
            "release_metadata": ctx["version_meta"],
            "audit_chain_ok": ctx["integrity"]["audit_chain_ok"],
            "signed_manifest_valid": ctx["manifest_valid"],
            "privacy_controls": {
                "bluetooth_names_masked": True,
                "restricted_annex_included": ctx["restricted_annex_granted"],
                "retention_policy": ctx["privacy_policy"],
            },
        }
        if ctx["restricted_annex_granted"]:
            exec_block["restricted_bluetooth_annex"] = ctx["restricted_bt_annex"]
        bundle = TIREcosystemBridge.export_engagement_bundle(
            engagement=ctx["engagement"],
            networks=ctx["networks"],
            access_points=ctx["access_points"],
            clients=ctx["wireless_clients"],
            bluetooth_devices=ctx["bluetooth_devices"],
            findings=ctx["findings"],
            evidence=ctx["evidence_items"],
            execution_summary=exec_block,
        )
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        json_text = json.dumps(bundle, indent=2)
        if not ctx["restricted_annex_granted"]:
            json_text = mask_text_with_bt_privacy(json_text, ctx.get("_bts_raw"))
        Path(out_path).write_text(json_text, encoding="utf-8")
        return Path(out_path)

    def generate_inventory_csv(self, engagement_id: str, out_path: Path, *, _ctx: dict[str, Any] | None = None) -> Path:
        ctx = _ctx or self._build_context(engagement_id)
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        with Path(out_path).open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                [
                    "AssetType",
                    "Identifier_SSID_or_Name",
                    "MAC_BSSID",
                    "Vendor_Manufacturer",
                    "Band_Protocol",
                    "Channel",
                    "Width_MHz",
                    "RSSI_dBm",
                    "Security_or_Pairing",
                    "PMF",
                    "Classification",
                    "DetectionMethod",
                ]
            )
            for ap in ctx["access_points"]:
                writer.writerow(
                    [
                        "WiFi_AP",
                        ap.ssid,
                        ap.bssid,
                        ap.oui_vendor,
                        ap.band.value,
                        ap.channel,
                        ap.channel_width_mhz,
                        ap.rssi_dbm if ap.rssi_dbm is not None else "",
                        f"{ap.security_mode} ({ap.cipher_suite})",
                        ap.pmf_status.value,
                        ap.rogue_classification.value,
                        ap.detection_method.value,
                    ]
                )
            for bt in ctx["bluetooth_devices"]:
                writer.writerow(
                    [
                        "Bluetooth_BLE",
                        bt.device_name or "Unnamed",
                        bt.address,
                        bt.manufacturer,
                        bt.protocol_type,
                        "",
                        "",
                        bt.rssi_dbm if bt.rssi_dbm is not None else "",
                        bt.pairing_mode,
                        "",
                        bt.address_type,
                        bt.detection_method.value,
                    ]
                )
        return Path(out_path)

    def generate_pdf(self, engagement_id: str, out_path: Path, *, _ctx: dict[str, Any] | None = None) -> Path:
        ctx = _ctx or self._build_context(engagement_id)
        html_str = SecretRedactor.redact_text(self.env.get_template("report.html.j2").render(**ctx))
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            import weasyprint  # type: ignore[import-not-found]

            weasyprint.HTML(string=html_str).write_pdf(str(out))
            return out
        except Exception:
            return self._generate_reportlab_pdf(ctx, out)

    def _generate_reportlab_pdf(self, ctx: dict[str, Any], out: Path) -> Path:
        doc = SimpleDocTemplate(str(out), pagesize=A4, title=f"TIRwifi Report {ctx['engagement'].engagement_id}")
        styles = getSampleStyleSheet()
        story: list[Any] = []
        eng: EngagementRecord = ctx["engagement"]

        story.append(Paragraph(f"<b>TIRwifi Wireless Security Assessment Report (v{ctx['tool_version']})</b>", styles["Title"]))
        story.append(
            Paragraph(
                f"Engine v{ctx['version_meta']['engine_version']} | Schema v{ctx['version_meta']['db_schema_version']} | "
                f"Template v{ctx['version_meta']['report_template_version']} | Build {ctx['version_meta']['build_id']}",
                styles["Normal"],
            )
        )
        story.append(Paragraph(f"Client: {eng.client_name} | Engagement: {eng.engagement_id} | Location: {eng.location}", styles["Normal"]))
        story.append(Spacer(1, 10))

        story.append(Paragraph("<b>1. Executive Summary</b>", styles["Heading2"]))
        story.append(Paragraph(ctx["exec_summary"]["overall_conclusion"], styles["Normal"]))
        story.append(Paragraph(f"Posture: {ctx['exec_summary']['overall_posture']}", styles["Normal"]))
        story.append(Spacer(1, 8))

        story.append(Paragraph("<b>2. Scope &amp; 3. Methodology</b>", styles["Heading2"]))
        story.append(Paragraph(f"Authorized Targets: {', '.join(eng.authorized_targets) or 'N/A'}", styles["Normal"]))
        story.append(Paragraph("Evidentiary separation enforced across passive OS scan, PCAP capture, authenticated network probe, config audit, and controlled simulation.", styles["Normal"]))
        story.append(Spacer(1, 8))

        story.append(Paragraph("<b>4-5. Wireless Inventory (APs)</b>", styles["Heading2"]))
        ap_rows = [["SSID", "BSSID", "Vendor", "Band/Ch", "Security", "Classification"]]
        for ap in ctx["access_points"][:30]:
            ap_rows.append([ap.ssid[:22], ap.bssid, ap.oui_vendor[:20], f"{ap.band.value}/{ap.channel}", ap.security_mode[:20], ap.rogue_classification.value])
        if len(ap_rows) > 1:
            t = Table(ap_rows, repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")), ("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 7.5)]))
            story.append(t)
        story.append(Spacer(1, 8))

        story.append(Paragraph("<b>6-14. Security Findings &amp; Technical Evidence</b>", styles["Heading2"]))
        for f in ctx["findings"]:
            story.append(Paragraph(f"<b>{f.finding_id} [{f.severity.value}] {f.title}</b>", styles["Heading3"]))
            story.append(Paragraph(f"Asset: {f.affected_asset} | MAC/BSSID: {f.mac_bssid or 'N/A'} | IP: {f.ip_address or 'N/A'} | CVSS: {f.cvss} | CWE: {f.cwe}", styles["Normal"]))
            story.append(Paragraph(f"Evidence: {f.evidence[:400]}", styles["Normal"]))
            story.append(Paragraph(f"Impact: {f.impact}", styles["Normal"]))
            story.append(Paragraph(f"PoC: {f.poc}", styles["Normal"]))
            story.append(Paragraph(f"Remediation: {f.remediation}", styles["Normal"]))
            story.append(Spacer(1, 6))

        story.append(Paragraph("<b>15-18. Compliance, Business Impact, Recommendations &amp; Conclusion</b>", styles["Heading2"]))
        for rec in ctx["exec_summary"]["priority_recommendations"]:
            story.append(Paragraph(f"• {rec}", styles["Normal"]))
        story.append(Paragraph(f"Evidence items hashed (SHA-256): {len(ctx['evidence_items'])}.", styles["Normal"]))

        doc.build(story)
        return out

    def generate_all(
        self,
        *,
        engagement_id: str,
        output_dir: Path,
        formats: list[str] | None = None,
        include_restricted_annex: bool = False,
        operator_role: OperatorRole | str | None = None,
    ) -> dict[str, str]:
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        fmts = [f.lower().strip() for f in (formats or ["html", "json", "csv", "pdf"])]
        ctx = self._build_context(
            engagement_id,
            include_restricted_annex=include_restricted_annex,
            operator_role=operator_role,
        )
        produced: dict[str, str] = {}
        if "html" in fmts:
            produced["html"] = str(self.generate_html(engagement_id, out_dir / f"{engagement_id}_report.html", _ctx=ctx))
        if "json" in fmts:
            produced["json"] = str(self.generate_json(engagement_id, out_dir / f"{engagement_id}_report.json", _ctx=ctx))
        if "csv" in fmts:
            produced["csv"] = str(self.generate_inventory_csv(engagement_id, out_dir / f"{engagement_id}_inventory.csv", _ctx=ctx))
        if "pdf" in fmts:
            produced["pdf"] = str(self.generate_pdf(engagement_id, out_dir / f"{engagement_id}_report.pdf", _ctx=ctx))
        return produced

    def generate_dashboard(self, out_path: Path) -> Path:
        engs = self.storage.list_engagements()
        summaries = []
        for e in engs:
            findings = self.storage.list_findings(e.engagement_id)
            aps = self.storage.list_access_points(e.engagement_id)
            bts = self.storage.list_bluetooth_devices(e.engagement_id)
            crit_high = sum(1 for f in findings if f.severity.value in ("Critical", "High"))
            summaries.append(
                {
                    "engagement_id": e.engagement_id,
                    "client_name": e.client_name,
                    "location": e.location,
                    "status": e.status,
                    "ap_count": len(aps),
                    "bt_count": len(bts),
                    "total_findings": len(findings),
                    "crit_high": crit_high,
                }
            )
        rendered = self.env.get_template("dashboard.html.j2").render(
            summaries=summaries, generated_at=utc_now_iso()
        )
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(rendered, encoding="utf-8")
        return Path(out_path)

    def compare_engagements(self, baseline_id: str, current_id: str) -> dict[str, Any]:
        base_aps = {a.bssid: a for a in self.storage.list_access_points(baseline_id)}
        cur_aps = {a.bssid: a for a in self.storage.list_access_points(current_id)}
        base_f = {f.fingerprint: f for f in self.storage.list_findings(baseline_id)}
        cur_f = {f.fingerprint: f for f in self.storage.list_findings(current_id)}
        return {
            "baseline_engagement": baseline_id,
            "current_engagement": current_id,
            "new_bssids": sorted(set(cur_aps) - set(base_aps)),
            "removed_bssids": sorted(set(base_aps) - set(cur_aps)),
            "new_findings": [cur_f[fp].title for fp in sorted(set(cur_f) - set(base_f))],
            "resolved_findings": [base_f[fp].title for fp in sorted(set(base_f) - set(cur_f))],
            "persisting_findings": [cur_f[fp].title for fp in sorted(set(cur_f) & set(base_f))],
        }
