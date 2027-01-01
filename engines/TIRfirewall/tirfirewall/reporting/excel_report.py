"""Multi-sheet Excel assessment & remediation tracker exporter (openpyxl, formula-safe)."""

from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

from tirfirewall.core.config import BrandingConfig
from tirfirewall.core.finding import AssetAssessmentResult
from tirfirewall.security.sanitize import sanitize_spreadsheet_cell


def _style_header(ws: object, num_cols: int, hex_bg: str = "0F2B46") -> None:
    fill = PatternFill(start_color=hex_bg, end_color=hex_bg, fill_type="solid")
    font = Font(bold=True, color="FFFFFF", size=10)
    for col in range(1, num_cols + 1):
        cell = ws.cell(row=1, column=col)  # type: ignore[attr-defined]
        cell.fill = fill
        cell.font = font
        cell.alignment = Alignment(vertical="center", wrap_text=True)


def _auto_fit(ws: object, max_width: int = 55) -> None:
    for col in ws.columns:  # type: ignore[attr-defined]
        letter = col[0].column_letter
        best = max((len(str(c.value or "")) for c in col[:200]), default=10)
        ws.column_dimensions[letter].width = min(max_width, max(12, best + 2))  # type: ignore[attr-defined]


def export_excel(
    results: list[AssetAssessmentResult],
    output_path: Path,
    branding: BrandingConfig | None = None,
    failed_assets: list[dict[str, str]] | None = None,
    intel_info: dict[str, object] | None = None,
) -> Path:
    """Create executive + technical multi-sheet Excel workbook."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    brand = branding or BrandingConfig()
    wb = Workbook()

    # Sheet 1: Executive Summary
    ws_exec = wb.active
    ws_exec.title = "Executive Summary"
    exec_headers = ["Metric", "Value"]
    ws_exec.append(exec_headers)
    _style_header(ws_exec, len(exec_headers), brand.primary_color_hex.lstrip("#"))
    rows_exec = [
        ("Platform", f"{brand.product_name} v{brand.product_version} ({brand.provider_name})"),
        ("Client", brand.client_name),
        ("Classification", brand.classification),
        ("Total Firewalls Assessed", len(results)),
        ("Total Deduplicated Findings", sum(r.summary.total_findings for r in results)),
        ("Critical Findings", sum(r.summary.critical for r in results)),
        ("High Findings", sum(r.summary.high for r in results)),
        ("Medium Findings", sum(r.summary.medium for r in results)),
        ("Low Findings", sum(r.summary.low for r in results)),
        ("Informational Findings", sum(r.summary.informational for r in results)),
        ("Correlated Exposure Chains (not counted twice)", sum(r.summary.correlated_exposure_count for r in results)),
        ("Secrets Redacted During Ingestion", sum(r.summary.secrets_redacted for r in results)),
        ("Failed / Unassessed Assets (S-06)", len(failed_assets or [])),
        ("CVE Intel Data Date", str((intel_info or {}).get("data_date", "Offline reference catalog"))),
        ("CVE Intel Stale (>30d)?", "YES — refresh before delivery" if (intel_info or {}).get("stale") else "No"),
    ]
    if failed_assets:
        for fa_item in failed_assets:
            rows_exec.append((f"FAILED ASSET: {fa_item.get('file')}", fa_item.get("error", "")))
    for k, v in rows_exec:
        ws_exec.append([sanitize_spreadsheet_cell(k), sanitize_spreadsheet_cell(v)])
    _auto_fit(ws_exec)

    # Sheet 2: Detailed Findings & Remediation Tracker
    ws_f = wb.create_sheet("Findings Tracker")
    f_headers = [
        "Finding ID", "Asset", "Vendor", "Check ID", "Severity", "CVSS", "Internal Risk (0-100)",
        "EPSS", "CISA KEV", "CVE", "CWE", "CIS Ref", "CERT-In Ref", "Title",
        "Observation", "Technical Evidence (Redacted)", "Security Impact", "Business Impact",
        "Recommendation", "Priority", "Status", "Owner", "Target Date", "Validation", "Retest",
        "Evidence IDs", "Fingerprint",
    ]
    ws_f.append(f_headers)
    _style_header(ws_f, len(f_headers), brand.primary_color_hex.lstrip("#"))
    sev_fills = {
        "Critical": PatternFill("solid", fgColor="FEE2E2"),
        "High": PatternFill("solid", fgColor="FFEDD5"),
        "Medium": PatternFill("solid", fgColor="FEF9C3"),
        "Low": PatternFill("solid", fgColor="DBEAFE"),
        "Informational": PatternFill("solid", fgColor="F1F5F9"),
    }
    for res in results:
        for f in res.findings:
            row = [
                f.finding_id, f.asset_hostname, f.asset_vendor, f.check_id, f.severity.value,
                f.cvss_score if f.cvss_score is not None else "N/A",
                f.internal_risk.score if f.internal_risk else "N/A",
                f.epss_score if f.epss_score is not None else "Unavailable",
                "Yes" if f.cisa_kev else ("No" if f.cisa_kev is False else "N/A"),
                f.cve or "N/A", f.cwe or "N/A",
                "; ".join(f.cis_references), "; ".join(f.cert_in_references), f.title,
                f.observation, f.technical_evidence, f.security_impact, f.business_impact,
                f.recommendation, f.remediation_priority, f.status.value, f.owner or "",
                f.target_date or "", f.validation_status.value, f.retest_status.value,
                "; ".join(e.evidence_id for e in f.evidence_refs), f.fingerprint,
            ]
            ws_f.append([sanitize_spreadsheet_cell(v) for v in row])
            ws_f.cell(row=ws_f.max_row, column=5).fill = sev_fills.get(f.severity.value, sev_fills["Informational"])
    ws_f.auto_filter.ref = ws_f.dimensions
    _auto_fit(ws_f)

    # Sheet 3: Asset Inventory
    ws_a = wb.create_sheet("Asset Inventory")
    a_headers = [
        "Asset ID", "Hostname", "Vendor", "Platform", "Model", "Firmware", "Mgmt IP",
        "Profile", "Adapter Tier", "Risk Rating", "Risk Score", "CIS %", "Rules", "Attack Paths", "Raw SHA-256",
    ]
    ws_a.append(a_headers)
    _style_header(ws_a, len(a_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        s = r.summary
        ws_a.append([sanitize_spreadsheet_cell(v) for v in [
            r.asset_id, r.hostname, r.vendor, r.platform, r.model or "",
            r.firmware_version or "Unknown", r.management_ip or "", r.assessment_profile,
            r.adapter_tier, s.overall_risk_rating.value, s.overall_risk_score,
            s.cis_compliance_percent if s.cis_compliance_percent is not None else "N/A",
            s.rules_analyzed, s.attack_paths_found, r.raw_sha256,
        ]])
    _auto_fit(ws_a)

    # Sheet 4: CIS Compliance
    ws_c = wb.create_sheet("CIS Compliance")
    c_headers = ["Asset", "Benchmark", "Control ID", "Title", "Status", "Severity", "Type", "Reason", "CERT-In", "ISO 27001", "PCI DSS"]
    ws_c.append(c_headers)
    _style_header(ws_c, len(c_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        for c in r.controls:
            ws_c.append([sanitize_spreadsheet_cell(v) for v in [
                r.hostname, f"{c.benchmark_id} v{c.benchmark_version}", c.control_id, c.title,
                c.status.value, c.severity.value, c.assessment_type, c.reason,
                "; ".join(c.cert_in_refs), "; ".join(c.iso27001_refs), "; ".join(c.pci_dss_refs),
            ]])
    _auto_fit(ws_c)

    # Sheet 5: Vulnerabilities
    ws_v = wb.create_sheet("Vulnerabilities")
    v_headers = ["Asset", "CVE", "Product", "Applicability", "CVSS", "Vector", "EPSS", "KEV", "Fixed Version", "Source", "Reason"]
    ws_v.append(v_headers)
    _style_header(ws_v, len(v_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        for v in r.vulnerabilities:
            ws_v.append([sanitize_spreadsheet_cell(x) for x in [
                r.hostname, v.cve_id, v.product, v.applicability.value,
                v.cvss_score if v.cvss_score is not None else "N/A", v.cvss_vector or "",
                v.epss_score if v.epss_score is not None else (v.epss_reason_na or "Unavailable"),
                "Yes" if v.cisa_kev else "No", v.fixed_version or "Check vendor", v.source, v.applicability_reason,
            ]])
    _auto_fit(ws_v)

    # Sheet 6: Optimizations & Attack Paths
    ws_o = wb.create_sheet("Optimizations")
    o_headers = ["Asset", "Rule ID", "Category", "Current Condition", "Recommended Improvement", "Expected Benefit"]
    ws_o.append(o_headers)
    _style_header(ws_o, len(o_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        for o in r.optimizations:
            ws_o.append([sanitize_spreadsheet_cell(x) for x in [
                r.hostname, o.rule_id, o.category, o.current_condition, o.recommended_improvement, o.expected_benefit
            ]])
    _auto_fit(ws_o)

    ws_p = wb.create_sheet("Attack Paths")
    p_headers = ["Asset", "Path ID", "Severity", "Source Zone", "Dest Zone", "Hops", "Rules", "Services", "Confidence State", "Confidence Score", "SPOE"]
    ws_p.append(p_headers)
    _style_header(ws_p, len(p_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        for p in r.attack_paths:
            ws_p.append([sanitize_spreadsheet_cell(x) for x in [
                r.hostname, p.path_id, p.severity.value, p.source_zone, p.destination_zone,
                " -> ".join(p.hops), ", ".join(p.via_rules), ", ".join(p.exposed_services),
                p.confidence.value, p.confidence_score, "Yes" if p.single_point_of_exposure else "No",
            ]])
    _auto_fit(ws_p)

    # Sheet 8: Readiness, Coverage & Quality Gate (Gaps 1, 5, 10, 12, 15)
    ws_q = wb.create_sheet("Readiness & Quality")
    q_headers = ["Asset", "Readiness", "Config Completeness %", "Parser Confidence %", "Unresolved Refs", "Bench Eval Cov %", "Bench Compliance %", "Seg Score", "Recovery Rating", "Quality Gate"]
    ws_q.append(q_headers)
    _style_header(ws_q, len(q_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        ws_q.append([sanitize_spreadsheet_cell(x) for x in [
            r.hostname,
            r.readiness_report.readiness_status if r.readiness_report else "N/A",
            r.readiness_report.completeness_percent if r.readiness_report else "N/A",
            r.parser_coverage.get("parser_confidence_percent", "N/A"),
            len(r.readiness_report.unresolved_references) if r.readiness_report else 0,
            r.benchmark_coverage.evaluation_coverage_percent if r.benchmark_coverage else "N/A",
            r.benchmark_coverage.compliance_percent_of_evaluated if r.benchmark_coverage else "N/A",
            r.segmentation_score.score if r.segmentation_score else "N/A",
            r.recovery_readiness.readiness_rating if r.recovery_readiness else "N/A",
            "PASSED" if (r.quality_gate and r.quality_gate.passed) else "CHECK",
        ]])
    _auto_fit(ws_q)

    # Sheet 9: VPN Exposure Matrix (Gap 9)
    ws_vpm = wb.create_sheet("VPN Exposure Matrix")
    vm_headers = ["Asset", "Tunnel", "Type", "User Groups", "Reachable Networks", "MFA", "Split Tunnel", "Risk"]
    ws_vpm.append(vm_headers)
    _style_header(ws_vpm, len(vm_headers), brand.primary_color_hex.lstrip("#"))
    for r in results:
        for vm in r.vpn_exposure_matrix:
            ws_vpm.append([sanitize_spreadsheet_cell(x) for x in [
                r.hostname, vm.tunnel_name, vm.vpn_type, ", ".join(vm.user_groups),
                ", ".join(vm.reachable_networks), str(vm.mfa_enabled), str(vm.split_tunnel_enabled), vm.risk_level.value,
            ]])
    _auto_fit(ws_vpm)

    wb.save(output_path)
    return output_path
