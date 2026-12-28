from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from pydantic import BaseModel, Field

from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.compliance.mapper import ControlComplianceResult
from backend.app.services.evaluators.deduplicator import (
    DeduplicationSummary,
    TrackedFinding,
)

SENSITIVE_KEYS = {
    "secret",
    "password",
    "token",
    "access_key",
    "secret_key",
    "private_key",
    "client_secret",
    "session_token",
}


def sanitize_evidence(data: Any) -> Any:
    """Recursively redact sensitive keys before exporting evidence to reports."""
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            lower_k = str(k).lower()
            if any(token in lower_k for token in SENSITIVE_KEYS):
                cleaned[k] = "***REDACTED***"
            else:
                cleaned[k] = sanitize_evidence(v)
        return cleaned
    if isinstance(data, list):
        return [sanitize_evidence(item) for item in data]
    return data


class AssessmentReportPayload(BaseModel):
    report_title: str = "TIRcloud Cloud & IAM Security Posture Report"
    run_id: str
    provider: str
    scope_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    coverage_percentage: float = 100.0
    evaluated_rules: list[str] = Field(default_factory=list)
    active_findings: list[TrackedFinding] = Field(default_factory=list)
    resolved_findings: list[TrackedFinding] = Field(default_factory=list)
    suppressed_findings: list[TrackedFinding] = Field(default_factory=list)
    compliance_results: list[ControlComplianceResult] = Field(default_factory=list)

    @property
    def severity_summary(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for item in self.active_findings:
            if item.finding.status in {AssessmentStatus.FAIL, AssessmentStatus.WARNING}:
                counts[item.finding.severity.value] += 1
        return counts


def build_report_payload(
    run_id: str,
    provider: str,
    scope_id: str,
    dedup_summary: DeduplicationSummary,
    compliance_results: list[ControlComplianceResult],
    evaluated_rules: list[str] | None = None,
    coverage_percentage: float = 100.0,
) -> AssessmentReportPayload:
    def _clean_tracked(items: list[TrackedFinding]) -> list[TrackedFinding]:
        cleaned: list[TrackedFinding] = []
        for item in items:
            safe_finding = Finding(
                **{
                    **item.finding.model_dump(),
                    "evidence": sanitize_evidence(item.finding.evidence),
                }
            )
            cleaned.append(item.model_copy(update={"finding": safe_finding}))
        return cleaned

    return AssessmentReportPayload(
        run_id=run_id,
        provider=provider,
        scope_id=scope_id,
        coverage_percentage=coverage_percentage,
        evaluated_rules=sorted(evaluated_rules or []),
        active_findings=_clean_tracked(dedup_summary.active_findings),
        resolved_findings=_clean_tracked(dedup_summary.resolved_findings),
        suppressed_findings=_clean_tracked(dedup_summary.suppressed_findings),
        compliance_results=compliance_results,
    )


def export_report_json(payload: AssessmentReportPayload, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        payload.model_dump_json(indent=2),
        encoding="utf-8",
    )
    return output_path


def _spreadsheet_safe(value: str) -> str:
    if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return f"'{value}"
    return value


def export_report_csv(payload: AssessmentReportPayload, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "Finding ID",
        "Lifecycle",
        "Rule ID",
        "Rule Version",
        "Provider",
        "Scope ID",
        "Resource ID",
        "Status",
        "Severity",
        "Evidence Confidence",
        "Validation Status",
        "Title",
        "Risk Explanation",
        "Evidence (Sanitized)",
        "Remediation",
    ]
    with output_path.open("w", encoding="utf-8-sig", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=fieldnames)
        writer.writeheader()
        for item in payload.active_findings:
            finding = item.finding
            row = {
                "Finding ID": finding.finding_id,
                "Lifecycle": item.lifecycle_state.value,
                "Rule ID": finding.rule_id,
                "Rule Version": finding.rule_version,
                "Provider": finding.provider,
                "Scope ID": finding.scope_id,
                "Resource ID": finding.resource_id,
                "Status": finding.status.value,
                "Severity": finding.severity.value,
                "Evidence Confidence": finding.confidence,
                "Validation Status": finding.validation_status.value,
                "Title": finding.title,
                "Risk Explanation": finding.risk_explanation,
                "Evidence (Sanitized)": json.dumps(finding.evidence, sort_keys=True),
                "Remediation": finding.remediation,
            }
            writer.writerow(
                {
                    key: _spreadsheet_safe(value) if isinstance(value, str) else value
                    for key, value in row.items()
                }
            )
    return output_path


def export_report_excel(payload: AssessmentReportPayload, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()

    header_fill = PatternFill(start_color="1F3A5F", end_color="1F3A5F", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)

    # Tab 1: Executive Summary
    ws_exec = wb.active
    ws_exec.title = "Executive Summary"
    ws_exec.append(["Metric", "Value"])
    for cell in ws_exec[1]:
        cell.fill = header_fill
        cell.font = header_font

    summary_rows = [
        ("Report Title", payload.report_title),
        ("Assessment Run ID", payload.run_id),
        ("Cloud Provider", payload.provider.upper()),
        ("Scope ID", payload.scope_id),
        ("Generated At (IST)", payload.generated_at.astimezone(__import__("datetime").timezone(__import__("datetime").timedelta(hours=5, minutes=30), name="IST")).strftime("%d %b %Y, %H:%M:%S IST")),
        ("Permission Coverage (%)", payload.coverage_percentage),
        ("Active Findings", len(payload.active_findings)),
        ("Resolved Findings", len(payload.resolved_findings)),
        ("Suppressed (Approved Exceptions)", len(payload.suppressed_findings)),
    ]
    for k, v in summary_rows:
        ws_exec.append([k, v])

    ws_exec.append([])
    ws_exec.append(["Severity", "Active Issue Count"])
    for cell in ws_exec[ws_exec.max_row]:
        cell.fill = header_fill
        cell.font = header_font
    for sev, count in payload.severity_summary.items():
        ws_exec.append([sev, count])

    # Tab 2: Findings
    ws_fnd = wb.create_sheet(title="Findings")
    fnd_headers = [
        "Finding ID",
        "Lifecycle",
        "Rule ID",
        "Rule Version",
        "Status",
        "Severity",
        "Evidence Confidence",
        "Validation Status",
        "Resource ID",
        "Title",
        "Risk Explanation",
        "Evidence (Sanitized)",
        "Remediation",
    ]
    ws_fnd.append(fnd_headers)
    for cell in ws_fnd[1]:
        cell.fill = header_fill
        cell.font = header_font

    for item in payload.active_findings:
        f = item.finding
        ws_fnd.append(
            [
                f.finding_id,
                item.lifecycle_state.value,
                f.rule_id,
                f.rule_version,
                f.status.value,
                f.severity.value,
                f.confidence,
                f.validation_status.value,
                f.resource_id,
                f.title,
                f.risk_explanation,
                json.dumps(f.evidence, sort_keys=True),
                f.remediation,
            ]
        )

    # Tab 3: Compliance Mapping
    ws_comp = wb.create_sheet(title="Compliance Mapping")
    comp_headers = [
        "Framework",
        "Version",
        "Control ID",
        "Control Title",
        "Status",
        "Mapped Rules",
        "Finding IDs",
    ]
    ws_comp.append(comp_headers)
    for cell in ws_comp[1]:
        cell.fill = header_fill
        cell.font = header_font

    for ctrl in payload.compliance_results:
        ws_comp.append(
            [
                ctrl.framework,
                ctrl.framework_version,
                ctrl.control_id,
                ctrl.control_title,
                ctrl.status.value,
                ", ".join(ctrl.mapped_rules),
                ", ".join(ctrl.finding_ids),
            ]
        )

    # Tab 4: Exceptions & Resolved
    ws_hist = wb.create_sheet(title="Exceptions & Resolved")
    hist_headers = [
        "Lifecycle",
        "Finding ID",
        "Rule ID",
        "Resource ID",
        "Title",
        "Exception ID",
        "First Seen (UTC)",
        "Last Seen (UTC)",
    ]
    ws_hist.append(hist_headers)
    for cell in ws_hist[1]:
        cell.fill = header_fill
        cell.font = header_font

    for item in payload.suppressed_findings + payload.resolved_findings:
        f = item.finding
        ws_hist.append(
            [
                item.lifecycle_state.value,
                f.finding_id,
                f.rule_id,
                f.resource_id,
                f.title,
                item.exception_id or "",
                item.first_seen_at.isoformat(),
                item.last_seen_at.isoformat(),
            ]
        )

    # Basic column width & wrap formatting across tabs
    for ws in wb.worksheets:
        ws.freeze_panes = "A2"
        for col in ws.columns:
            max_len = max((len(str(cell.value or "")) for cell in col), default=12)
            ws.column_dimensions[col[0].column_letter].width = min(max(max_len + 3, 14), 55)
            for cell in col:
                cell.alignment = Alignment(vertical="top", wrap_text=True)

    wb.save(output_path)
    return output_path
