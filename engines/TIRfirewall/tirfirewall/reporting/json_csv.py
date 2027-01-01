"""Machine-readable JSON and formula-safe CSV exporters (Module M19)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from tirfirewall.core.finding import AssetAssessmentResult
from tirfirewall.security.sanitize import sanitize_csv_cell


def export_json(result: AssetAssessmentResult, output_path: Path, extra: dict[str, Any] | None = None) -> Path:
    """Export versioned TIRsuite-compatible JSON envelope (`tirfirewall.export.v1`, Enhancement #7)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = result.model_dump(mode="json")
    payload["tirsuite_schema"] = "tirfirewall.export.v1"
    payload["tirsuite_producer"] = "TIRfirewall/1.0.0"
    if extra:
        payload["additional_context"] = extra
    output_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return output_path


def export_findings_csv(results: list[AssetAssessmentResult], output_path: Path) -> Path:
    """Export findings to CSV with CWE-1236 formula-injection neutralization."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "Finding ID", "Fingerprint", "Check ID", "Asset Hostname", "Vendor", "Model", "IP",
        "Severity", "Risk Score (Internal)", "CVSS Score", "CVSS Vector", "EPSS", "CISA KEV",
        "CWE", "CVE", "CIS Reference", "CERT-In Reference", "Status", "Validation",
        "Retest Status", "Title", "Observation", "Security Impact", "Business Impact",
        "Recommendation", "Priority", "Evidence IDs",
    ]
    with output_path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for res in results:
            for f in res.findings:
                row = [
                    f.finding_id, f.fingerprint, f.check_id, f.asset_hostname, f.asset_vendor,
                    f.asset_model, f.asset_ip or "", f.severity.value,
                    f.internal_risk.score if f.internal_risk else "",
                    f.cvss_score if f.cvss_score is not None else "N/A",
                    f.cvss_vector or (f.cvss_reason_na or "N/A"),
                    f.epss_score if f.epss_score is not None else (f.epss_reason_na or "Unavailable"),
                    "Yes" if f.cisa_kev else ("No" if f.cisa_kev is False else "N/A"),
                    f.cwe or "N/A", f.cve or "N/A",
                    "; ".join(f.cis_references), "; ".join(f.cert_in_references),
                    f.status.value, f.validation_status.value, f.retest_status.value,
                    f.title, f.observation, f.security_impact, f.business_impact,
                    f.recommendation, f.remediation_priority,
                    "; ".join(e.evidence_id for e in f.evidence_refs),
                ]
                writer.writerow([sanitize_csv_cell(v) for v in row])
    return output_path


def export_inventory_csv(results: list[AssetAssessmentResult], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "Asset ID", "Hostname", "Vendor", "Platform", "Model", "Firmware", "IP",
        "Profile", "Adapter Tier", "Risk Rating", "Risk Score", "CIS Compliance %",
        "Total Findings", "Critical", "High", "Medium", "Low", "Info",
        "Rules Analyzed", "Attack Paths", "Raw SHA-256",
    ]
    with output_path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for r in results:
            s = r.summary
            row = [
                r.asset_id, r.hostname, r.vendor, r.platform, r.model or "",
                r.firmware_version or "Unknown", r.management_ip or "",
                r.assessment_profile, r.adapter_tier, s.overall_risk_rating.value,
                s.overall_risk_score, s.cis_compliance_percent if s.cis_compliance_percent is not None else "N/A",
                s.total_findings, s.critical, s.high, s.medium, s.low, s.informational,
                s.rules_analyzed, s.attack_paths_found, r.raw_sha256,
            ]
            writer.writerow([sanitize_csv_cell(v) for v in row])
    return output_path
