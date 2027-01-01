"""Regression tests for TIRweb report clarity, PoC/evidence, Coverage Ledger, redaction, README hygiene, and UI reset."""

from __future__ import annotations

import json
from pathlib import Path

from tirshield.models import EngagementRecord, JobRecord, JobStatus
from tirshield.normalizer import normalize_payload
from tirshield.reporting import (
    build_report_bundle,
    render_html_report,
    render_markdown_report,
    write_pdf_report,
)
from tirshield.security import redact_secrets

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _synthetic_tirweb_payload() -> dict:
    # Synthetic mirror of real-world TIRweb output using example.com and a fake test token (never real creds/domains).
    fake_google_key = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
    return {
        "target": "https://app.example.com",
        "results": [
            {
                "check_id": "WSTG-ATHN-01",
                "module_id": "AUTH",
                "title": "Test Credentials Transported over Encrypted Channel",
                "severity": "Critical",
                "status": "NO_ISSUES_FOUND",
                "coverage_label": "0 of 1 bindings executed",
                "output_summary": "HTTPS enforced; HTTP redirected to HTTPS with 301.",
                "findings": [],
            },
            {
                "check_id": "WSTG-ATHZ-04",
                "module_id": "AUTHZ",
                "title": "Testing for Insecure Direct Object References (BOLA)",
                "severity": "Critical",
                "status": "SKIPPED_PRIMARY_AUTH",
                "coverage_label": "0 of 1 bindings executed",
                "output_summary": "Skipped: primary_auth not provided (re-run with --auth-file).",
                "findings": [],
            },
            {
                "check_id": "WSTG-API-99",
                "module_id": "API",
                "title": "Automated Nuclei Exposure Scan",
                "severity": "High",
                "status": "INCONCLUSIVE",
                "coverage_label": "0 of 1 bindings executed",
                "output_summary": "Tooling gap: nuclei binary not installed on PATH.",
                "findings": [],
            },
            {
                "check_id": "WSTG-CONF-06",
                "module_id": "CONF",
                "title": "Test HTTP Methods",
                "severity": "Medium",
                "status": "NO_ISSUES_FOUND",
                "coverage_label": "0 of 1 bindings executed",
                "output_summary": "Allowed / Observed methods on https://app.example.com -> GET: 200, HEAD: 200, OPTIONS: 200, TRACE: 405 | Allow header: GET, HEAD, OPTIONS",
                "findings": [],
            },
            {
                "check_id": "WSTG-CLNT-07",
                "module_id": "CORS",
                "title": "Cross Origin Resource Sharing",
                "severity": "Medium",
                "status": "FAIL",
                "coverage_label": "1 of 1 bindings executed",
                "output_summary": "Untrusted Origin reflected with credentials.",
                "findings": [
                    {
                        "id": "WEB-CORS-001",
                        "title": "Permissive CORS Origin Reflection",
                        "severity": "Medium",
                        "confidence": "CONFIRMED",
                        "cwe": "CWE-942",
                        "evidence": "OPTIONS https://app.example.com/api/profile reflected Access-Control-Allow-Origin: https://untrusted-origin-audit.example.invalid and ACAC: true",
                        "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist.",
                    }
                ],
            },
            {
                "check_id": "WSTG-INFO-02",
                "module_id": "INFO",
                "title": "Fingerprint Web Server & Build Headers",
                "severity": "Medium",
                "status": "FAIL",
                "findings": [
                    {
                        "id": "WEB-HDR-SERVER",
                        "title": "Web Server Version Disclosure",
                        "severity": "Medium",
                        "confidence": "CONFIRMED",
                        "cwe": "CWE-200",
                        "evidence": "GET https://app.example.com returned Server: nginx/1.18.0 (Ubuntu)",
                        "remediation": "Disable server_tokens in nginx.conf.",
                    },
                    {
                        "id": "WEB-HDR-CODEBUILD",
                        "title": "AWS CodeBuild Metadata Header Exposure",
                        "severity": "Low",
                        "confidence": "CONFIRMED",
                        "cwe": "CWE-200",
                        "evidence": "x-amz-meta-codebuild-buildarn: arn:aws:codebuild:us-east-1:111122223333:build/demo",
                        "remediation": "Strip internal x-amz-meta-* headers at the CDN/edge layer.",
                    },
                ],
            },
            {
                "check_id": "WSTG-INFO-05",
                "module_id": "INFO",
                "title": "Review Webpage Comments and Metadata",
                "severity": "Low",
                "status": "FAIL",
                "findings": [
                    {
                        "id": "WEB-KEY-001",
                        "title": "Information Leakage in Page Source: Public Client API Key (Verify Referrer Restrictions)",
                        "severity": "Low",
                        "confidence": "SIGNAL",
                        "cwe": "CWE-200",
                        "evidence": f"Pattern matched on https://app.example.com/static/main.js: '{fake_google_key}'",
                        "remediation": "Restrict the public browser key by HTTP referrer allowlist.",
                    }
                ],
            },
        ],
    }


def test_passed_skipped_and_tooling_gap_checks_stay_out_of_findings(tmp_path: Path) -> None:
    payload = _synthetic_tirweb_payload()
    findings = normalize_payload("tirweb", payload, engagement_id="ENG-WEB", run_id="RUN-1", job_id="JOB-1")

    # Only 4 real findings should be emitted; NO_ISSUES_FOUND / SKIPPED / INCONCLUSIVE never become Critical findings.
    titles = [f.title for f in findings]
    assert len(findings) == 4
    assert all("Encrypted Channel" not in t for t in titles)
    assert all("BOLA" not in t for t in titles)
    assert all("Nuclei" not in t for t in titles)
    assert all("Test HTTP Methods" not in t for t in titles)
    assert all(f.severity.value != "Critical" for f in findings)

    # Every real finding has safe read-only curl PoC, CVSS 4.0 vector/score, and redacted secret values.
    fake_google_key = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
    for f in findings:
        assert f.poc_command.startswith("curl "), f"Missing curl PoC for {f.title}"
        assert f.cvss_score is not None and f.cvss_vector.startswith("CVSS:4.0/")
        assert "bindings executed" not in f.evidence.lower()
        assert fake_google_key not in f.evidence
        assert fake_google_key not in f.poc_observed

    # Per-finding endpoint locations extracted from evidence URLs
    cors_f = next(f for f in findings if "CORS" in f.title)
    assert cors_f.location == "https://app.example.com/api/profile"
    assert "OPTIONS" in cors_f.poc_command
    assert cors_f.status.value == "Confirmed"

    key_f = next(f for f in findings if "Public Client API Key" in f.title)
    assert key_f.location == "https://app.example.com/static/main.js"
    assert key_f.status.value == "Needs Review"
    assert "[REDACTED_GOOGLE_API_KEY]" in key_f.evidence

    # Write JSON report and confirm Coverage Ledger renders cleanly in HTML, Markdown, and PDF
    rpt_json = tmp_path / "tirweb_report.json"
    rpt_json.write_text(json.dumps(payload), encoding="utf-8")
    eng = EngagementRecord(id="ENG-WEB", name="Web Audit", client="Example Corp")
    job = JobRecord(
        id="JOB-1",
        run_id="RUN-1",
        engagement_id="ENG-WEB",
        engine_id="tirweb",
        display_name="TIRweb",
        status=JobStatus.COMPLETED,
        finding_count=len(findings),
        report_paths=[str(rpt_json)],
    )
    bundle = build_report_bundle(eng, [], [job], findings)
    assert bundle["summary"]["severity_counts"]["Critical"] == 0
    assert bundle["summary"]["severity_counts"]["Medium"] == 2
    assert bundle["summary"]["severity_counts"]["Low"] == 2

    cov = bundle["summary"]["coverage_checks"]
    assert len(cov) == 7
    cov_by_id = {r["check_id"]: r for r in cov}
    assert cov_by_id["WSTG-ATHN-01"]["status_label"] == "Passed"
    assert cov_by_id["WSTG-ATHZ-04"]["status_label"] == "Not Tested — Auth Required"
    assert cov_by_id["WSTG-API-99"]["status_label"] == "Not Tested — Tool Missing"
    assert cov_by_id["WSTG-CONF-06"]["status_label"] == "Passed"
    assert "GET: 200, HEAD: 200, OPTIONS: 200, TRACE: 405" in cov_by_id["WSTG-CONF-06"]["output_summary"]

    html_doc = render_html_report(bundle)
    assert "Web/API Assessment Coverage Ledger" in html_doc
    assert "GET: 200, HEAD: 200, OPTIONS: 200, TRACE: 405" in html_doc
    assert "bindings executed" not in html_doc.lower()
    assert fake_google_key not in html_doc
    assert "Safe Proof of Concept" in html_doc
    assert "CVSS:4.0/" in html_doc

    md_doc = render_markdown_report(bundle)
    assert "Web/API Assessment Coverage Ledger" in md_doc
    assert "bindings executed" not in md_doc.lower()

    pdf_out = tmp_path / "tirweb_clean.pdf"
    write_pdf_report(html_doc, pdf_out)
    assert pdf_out.exists() and pdf_out.read_bytes().startswith(b"%PDF-")


def test_secret_redaction_and_readme_and_ui_reset() -> None:
    fake_google_key = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
    assert fake_google_key not in redact_secrets(f"key={fake_google_key}")
    assert "[REDACTED_GOOGLE_API_KEY]" in redact_secrets(f"key={fake_google_key}")

    root_readme = (WORKSPACE_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Safe Test Example Sites" in root_readme
    assert "https://example.com" in root_readme
    assert "https://staging.example.com" in root_readme

    web_readme = (WORKSPACE_ROOT / "TIRweb" / "README.md").read_text(encoding="utf-8")
    assert "docked.in" not in web_readme.lower()
    assert "example.com" in web_readme.lower()
    assert "Example Client" in web_readme

    app_js = (WORKSPACE_ROOT / "tirshield" / "web" / "static" / "app.js").read_text(encoding="utf-8")
    assert "function resetFormState()" in app_js
    assert "resetFormState();" in app_js
    assert "preserveForm: true" in app_js
