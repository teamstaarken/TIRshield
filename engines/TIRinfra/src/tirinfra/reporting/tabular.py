"""Tabular & structured exporters: multi-sheet styled XLSX, formula-safe CSV, JSON (M17)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

from tirinfra.core.models import (
    AssetRecord,
    AttackPath,
    EngagementRecord,
    FindingRecord,
    SegmentationViolation,
)
from tirinfra.core.redaction import sanitize_spreadsheet_cell

_HEADER_FILL = PatternFill(start_color="0F2B46", end_color="0F2B46", fill_type="solid")
_HEADER_FONT = Font(color="FFFFFF", bold=True)


def _style_header(ws: Any) -> None:
    for cell in ws[1]:
        cell.fill = _HEADER_FILL
        cell.font = _HEADER_FONT
    ws.freeze_panes = "A2"


def export_report_json(context: dict[str, Any], destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(context, indent=2, default=str), encoding="utf-8")
    return destination


def export_findings_csv(findings: list[FindingRecord], destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "finding_id",
        "title",
        "asset_id",
        "ip",
        "port",
        "protocol",
        "vendor",
        "model",
        "device_category",
        "severity",
        "cvss_score",
        "epss_score",
        "kev_listed",
        "risk_score",
        "confidence_tier",
        "validation_status",
        "status",
        "priority",
        "owner",
        "target_date",
        "cve_id",
        "rule_id",
        "cis_refs",
        "nist_800_53",
        "iso_27001",
        "cert_in",
        "remediation",
    ]
    with destination.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for f in findings:
            row = [
                f.finding_id,
                f.title,
                f.asset_id,
                f.ip,
                f.port or "",
                f.protocol,
                f.vendor,
                f.model,
                f.device_category.value,
                f.severity.value,
                f.cvss_score if f.cvss_score is not None else "",
                f.epss_score if f.epss_score is not None else "",
                "yes" if f.kev_listed else "no",
                round(f.risk_score, 2),
                f.confidence_tier.value,
                f.validation_status.value,
                f.status.value,
                f.priority,
                f.owner,
                f.target_date,
                f.cve_id,
                f.rule_id,
                ";".join(f.compliance.cis),
                ";".join(f.compliance.nist_800_53),
                ";".join(f.compliance.iso_27001),
                ";".join(f.compliance.cert_in),
                f.remediation,
            ]
            writer.writerow([sanitize_spreadsheet_cell(v) for v in row])
    return destination


def export_report_xlsx(
    engagement: EngagementRecord,
    assets: list[AssetRecord],
    findings: list[FindingRecord],
    violations: list[SegmentationViolation],
    attack_paths: list[AttackPath],
    summary_stats: dict[str, Any],
    destination: Path,
) -> Path:
    """Export a multi-sheet executive & technical workbook (formula-injection safe)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()

    # Sheet 1: Executive Summary
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_sum.append(["Metric", "Value"])
    _style_header(ws_sum)
    rows = [
        ("Organization", "Staarken InfoSec"),
        ("Product", "TIRinfra v1.0.0"),
        ("Engagement ID", engagement.engagement_id),
        ("Client", engagement.client_name),
        ("Assessment", engagement.assessment_name),
        ("Profile", engagement.profile.value),
        ("Total Assets", len(assets)),
        ("Total Findings", len(findings)),
        ("Critical Findings", summary_stats["by_severity"].get("critical", 0)),
        ("High Findings", summary_stats["by_severity"].get("high", 0)),
        ("Medium Findings", summary_stats["by_severity"].get("medium", 0)),
        ("Low Findings", summary_stats["by_severity"].get("low", 0)),
        ("KEV Listed Findings", summary_stats.get("kev_count", 0)),
        ("Segmentation Violations", len(violations)),
        ("Attack Paths", len(attack_paths)),
        ("OT Protected Assets", summary_stats.get("ot_protected_count", 0)),
    ]
    for k, v in rows:
        ws_sum.append([sanitize_spreadsheet_cell(k), sanitize_spreadsheet_cell(v)])

    # Sheet 2: Asset Inventory
    ws_ast = wb.create_sheet("Assets")
    ws_ast.append(
        [
            "Asset ID",
            "IP",
            "MAC",
            "Hostname",
            "Vendor",
            "Model",
            "Category",
            "Confidence",
            "Profile",
            "Firmware",
            "VLAN",
            "Zone",
            "Criticality",
            "OT Protected",
            "Risk Score",
            "Risk Rating",
            "Open Ports",
            "Owner",
        ]
    )
    _style_header(ws_ast)
    for a in assets:
        ports = ",".join(f"{s.port}/{s.protocol}" for s in sorted(a.services, key=lambda x: x.port))
        ws_ast.append(
            [
                sanitize_spreadsheet_cell(v)
                for v in [
                    a.asset_id,
                    a.ip,
                    a.mac,
                    a.hostname,
                    a.vendor,
                    a.model,
                    a.device_category.value,
                    round(a.classification_confidence, 2),
                    a.profile_id,
                    a.firmware_version,
                    a.vlan,
                    a.zone.value,
                    a.criticality.value,
                    "yes" if a.ot_protected else "no",
                    round(a.risk_score, 2),
                    a.risk_rating.value,
                    ports,
                    a.business_owner,
                ]
            ]
        )

    # Sheet 3: Findings & Remediation Tracker
    ws_f = wb.create_sheet("Findings & Remediation")
    ws_f.append(
        [
            "Finding ID",
            "Title",
            "IP",
            "Port",
            "Severity",
            "Risk Score",
            "CVSS",
            "KEV",
            "Confidence",
            "Validation",
            "Status",
            "Priority",
            "Owner",
            "Target Date",
            "CVE",
            "Compliance (CIS/NIST/CERT-In)",
            "Remediation",
        ]
    )
    _style_header(ws_f)
    for f in findings:
        comp = ", ".join([*f.compliance.cis, *f.compliance.nist_800_53, *f.compliance.cert_in])
        ws_f.append(
            [
                sanitize_spreadsheet_cell(v)
                for v in [
                    f.finding_id,
                    f.title,
                    f.ip,
                    f.port or "",
                    f.severity.value,
                    round(f.risk_score, 2),
                    f.cvss_score if f.cvss_score is not None else "",
                    "yes" if f.kev_listed else "no",
                    f.confidence_tier.value,
                    f.validation_status.value,
                    f.status.value,
                    f.priority,
                    f.owner,
                    f.target_date,
                    f.cve_id,
                    comp,
                    f.remediation,
                ]
            ]
        )

    # Sheet 4: Segmentation Violations
    ws_s = wb.create_sheet("Segmentation Gaps")
    ws_s.append(["Violation ID", "Rule ID", "Severity", "Src IP", "Src Zone", "Dst IP", "Dst Zone", "Port", "Recommended ACL"])
    _style_header(ws_s)
    for v in violations:
        ws_s.append(
            [
                sanitize_spreadsheet_cell(x)
                for x in [
                    v.violation_id,
                    v.rule_id,
                    v.severity.value,
                    v.src_ip,
                    v.src_zone.value,
                    v.dst_ip,
                    v.dst_zone.value,
                    v.dst_port,
                    v.recommended_acl,
                ]
            ]
        )

    # Sheet 5: Attack Paths
    ws_ap = wb.create_sheet("Attack Paths")
    ws_ap.append(["Path ID", "Title", "Status", "Severity", "Risk Score", "Evidence Basis", "Remediation Priority"])
    _style_header(ws_ap)
    for p in attack_paths:
        ws_ap.append(
            [
                sanitize_spreadsheet_cell(x)
                for x in [
                    p.path_id,
                    p.title,
                    p.status.value,
                    p.severity.value,
                    round(p.risk_score, 2),
                    p.evidence_basis,
                    p.remediation_priority,
                ]
            ]
        )

    for ws in wb.worksheets:
        for col_cells in ws.columns:
            length = max(len(str(c.value or "")) for c in col_cells)
            ws.column_dimensions[col_cells[0].column_letter].width = min(48, max(12, length + 2))

    wb.save(destination)
    return destination
