from __future__ import annotations

import json
import csv
from pathlib import Path

from openpyxl import load_workbook

from backend.app.models.finding import AssessmentStatus, Finding, Severity, ValidationStatus
from backend.app.services.compliance.mapper import ComplianceMapper
from backend.app.services.evaluators.deduplicator import deduplicate_and_track
from backend.app.services.reporting.exporter import (
    build_report_payload,
    export_report_csv,
    export_report_excel,
    export_report_json,
)
from backend.app.services.reporting.pdf_exporter import export_report_pdf


def test_compliance_mapper_and_report_exporters(tmp_path: Path) -> None:
    findings = [
        Finding(
            finding_id="fnd-001",
            rule_id="STORAGE-PUBLIC-EXPOSURE",
            rule_version="1.0.0",
            provider="aws",
            scope_id="111122223333",
            resource_id="arn:aws:s3:::public-bucket",
            title="Storage bucket is publicly accessible",
            status=AssessmentStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence="CONFIRMED",
            evidence={
                "fingerprint": "fp-storage-001",
                "public_access": True,
                "secret_token": "super-secret-value-123",
            },
            remediation="Enable S3 Block Public Access.",
        )
    ]

    dedup = deduplicate_and_track(findings)
    mapper = ComplianceMapper()
    controls = mapper.evaluate_controls(
        findings=findings,
        evaluated_rule_ids={"STORAGE-PUBLIC-EXPOSURE", "IAM-WILDCARD-PRIVILEGE"},
    )

    cis_s3 = next(c for c in controls if c.control_id == "2.1.4")
    cis_iam = next(c for c in controls if c.control_id == "1.16")
    assert cis_s3.status == AssessmentStatus.FAIL
    assert cis_iam.status == AssessmentStatus.PASS

    payload = build_report_payload(
        run_id="run-2026-q4",
        provider="aws",
        scope_id="111122223333",
        dedup_summary=dedup,
        compliance_results=controls,
        evaluated_rules=["STORAGE-PUBLIC-EXPOSURE", "IAM-WILDCARD-PRIVILEGE"],
        coverage_percentage=95.0,
    )

    json_file = export_report_json(payload, tmp_path / "tircloud_report.json")
    csv_finding = payload.active_findings[0].model_copy(
        update={
            "finding": payload.active_findings[0].finding.model_copy(
                update={"title": "=1+1"}
            )
        }
    )
    csv_payload = payload.model_copy(update={"active_findings": [csv_finding]})
    csv_file = export_report_csv(csv_payload, tmp_path / "tircloud_report.csv")
    xlsx_file = export_report_excel(payload, tmp_path / "tircloud_report.xlsx")
    pdf_file = export_report_pdf(payload, tmp_path / "tircloud_report.pdf")

    assert json_file.exists()
    raw_json = json.loads(json_file.read_text(encoding="utf-8"))
    assert raw_json["active_findings"][0]["finding"]["evidence"]["secret_token"] == "***REDACTED***"
    risk_explanation = raw_json["active_findings"][0]["finding"]["risk_explanation"]
    assert "Public storage access" in risk_explanation
    assert (
        raw_json["active_findings"][0]["finding"]["validation_status"]
        == ValidationStatus.CONFIGURATION_BASED.value
    )

    assert xlsx_file.exists()
    wb = load_workbook(xlsx_file)
    assert wb.sheetnames == [
        "Executive Summary",
        "Findings",
        "Compliance Mapping",
        "Exceptions & Resolved",
    ]
    assert wb["Findings"]["A2"].value == "fnd-001"
    headers = [cell.value for cell in wb["Findings"][1]]
    risk_explanation_column = headers.index("Risk Explanation") + 1
    assert wb["Findings"].cell(row=2, column=risk_explanation_column).value == risk_explanation
    validation_column = headers.index("Validation Status") + 1
    assert wb["Findings"].cell(row=2, column=validation_column).value == "CONFIGURATION_BASED"
    assert pdf_file.read_bytes().startswith(b"%PDF")
    with csv_file.open(encoding="utf-8-sig", newline="") as csv_input:
        csv_row = next(csv.DictReader(csv_input))
    assert csv_row["Risk Explanation"] == risk_explanation
    assert csv_row["Validation Status"] == "CONFIGURATION_BASED"
    assert csv_row["Title"] == "'=1+1"


def test_finding_risk_explanation_covers_not_assessed_and_unknown_rules() -> None:
    finding_data = {
        "finding_id": "fnd-risk",
        "rule_id": "STORAGE-PUBLIC-EXPOSURE",
        "rule_version": "1.0.0",
        "provider": "aws",
        "scope_id": "111122223333",
        "resource_id": "scope/111122223333",
        "title": "Storage exposure assessment not performed",
        "status": AssessmentStatus.NOT_ASSESSED,
        "severity": Severity.INFORMATIONAL,
    }

    not_assessed = Finding(**finding_data)
    assert "coverage limitation" in not_assessed.risk_explanation
    assert not_assessed.validation_status == ValidationStatus.NOT_ASSESSED

    unknown_rule = Finding(
        **{
            **finding_data,
            "rule_id": "UNREGISTERED-RULE",
            "status": AssessmentStatus.FAIL,
        }
    )
    assert "not defined for rule UNREGISTERED-RULE" in unknown_rule.risk_explanation
