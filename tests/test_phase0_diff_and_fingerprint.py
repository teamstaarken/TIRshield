"""Phase 0 tests: UID collision elimination, Run Fingerprint metadata, raw HTTP evidence rendering, and Run Diff API."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from tirshield.app import create_app
from tirshield.config import Settings
from tirshield.models import EngagementRecord, JobRecord, JobStatus
from tirshield.normalizer import normalize_payload
from tirshield.reporting import (
    build_report_bundle,
    render_html_report,
    render_markdown_report,
)


def test_uid_collision_eliminated_and_http_evidence_included() -> None:
    payload = {
        "target": "https://app.example.com",
        "results": [
            {
                "check_id": "WEB-INF-001",
                "module_id": "TIR-INF",
                "title": "Security Headers",
                "severity": "Medium",
                "status": "FAIL",
                "findings": [
                    {
                        "rule_id": "WEB-INF-001:leak_header:x-powered-by",
                        "title": "Technology Stack Disclosure",
                        "severity": "Low",
                        "cwe": "CWE-200",
                        "evidence": "GET https://app.example.com -> X-Powered-By: Express",
                        "request_evidence": "GET / HTTP/1.1\nHost: app.example.com",
                        "response_evidence": "HTTP/1.1 200 OK\nX-Powered-By: Express\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig",
                        "remediation": "Remove X-Powered-By.",
                    },
                    {
                        "rule_id": "WEB-INF-001:leak_header:x-aspnet-version",
                        "title": "Technology Stack Disclosure",
                        "severity": "Low",
                        "cwe": "CWE-200",
                        "evidence": "GET https://app.example.com -> X-AspNet-Version: 4.0",
                        "remediation": "Remove X-AspNet-Version.",
                    },
                ],
            }
        ],
    }
    findings = normalize_payload("tirweb", payload, engagement_id="ENG-P0", run_id="RUN-1", job_id="JOB-1")
    assert len(findings) == 2
    assert findings[0].uid != findings[1].uid
    assert "--- HTTP Request ---" in findings[0].evidence
    assert "--- HTTP Response ---" in findings[0].evidence
    assert "eyJhbGciOiJIUzI1NiJ9" not in findings[0].evidence


def test_run_fingerprint_and_run_diff_api(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    app = create_app(cfg)
    storage = app.state.storage
    eng = storage.create_engagement(name="Diff Test", client="Example")

    from tirshield.models import RunRecord, RunStatus

    r1 = RunRecord(id="RUN-BASE", engagement_id=eng.id, prompt="scan 1", status=RunStatus.COMPLETED)
    r2 = RunRecord(id="RUN-CURR", engagement_id=eng.id, prompt="scan 2", status=RunStatus.COMPLETED)
    storage.create_run(r1)
    storage.create_run(r2)

    fp1 = tmp_path / "r1.json"
    fp2 = tmp_path / "r2.json"
    fp1.write_text(json.dumps({
        "target": "https://app.example.com",
        "reachability": {"reachable": True, "resolved_ips": ["93.184.216.34"], "waf_hint": "Cloudflare"},
        "run_fingerprint": {
            "checklist_name": "tirweb_checklist_v1.yaml",
            "profile": "core",
            "assessment_mode": "passive",
            "auth_state": "unauthenticated",
            "reachable": True,
            "waf_hint": "Cloudflare",
            "resolved_ips": ["93.184.216.34"],
        },
        "results": [
            {"check_id": "W1", "title": "CSP Missing", "severity": "Medium", "status": "FAIL", "findings": [{"id": "CSP-1", "title": "Missing CSP", "severity": "Medium", "evidence": "No CSP header"}]},
            {"check_id": "W2", "title": "Server Leak", "severity": "Low", "status": "FAIL", "findings": [{"id": "SRV-1", "title": "Server Header", "severity": "Low", "evidence": "Server: Apache"}]},
        ],
    }), encoding="utf-8")
    fp2.write_text(json.dumps({
        "target": "https://app.example.com",
        "reachability": {"reachable": True, "resolved_ips": ["93.184.216.34"], "waf_hint": "Cloudflare"},
        "run_fingerprint": {
            "checklist_name": "tirweb_wstg_v42_full.yaml",
            "profile": "core",
            "assessment_mode": "safe_active",
            "auth_state": "primary_only",
            "reachable": True,
            "waf_hint": "Cloudflare",
            "resolved_ips": ["93.184.216.34"],
        },
        "results": [
            {"check_id": "W1", "title": "CSP Missing", "severity": "Medium", "status": "FAIL", "findings": [{"id": "CSP-1", "title": "Missing CSP", "severity": "Medium", "evidence": "No CSP header"}]},
            {"check_id": "W3", "title": "CORS Reflection", "severity": "High", "status": "FAIL", "findings": [{"id": "CORS-1", "title": "Permissive CORS", "severity": "High", "evidence": "ACAO reflected"}]},
        ],
    }), encoding="utf-8")

    j1 = JobRecord(id="J1", run_id=r1.id, engagement_id=eng.id, engine_id="tirweb", display_name="TIRweb", status=JobStatus.COMPLETED, report_paths=[str(fp1)])
    j2 = JobRecord(id="J2", run_id=r2.id, engagement_id=eng.id, engine_id="tirweb", display_name="TIRweb", status=JobStatus.COMPLETED, report_paths=[str(fp2)])
    storage.create_job(j1)
    storage.create_job(j2)

    base_f = normalize_payload("tirweb", {
        "target": "https://app.example.com",
        "results": [
            {"check_id": "W1", "title": "CSP Missing", "severity": "Medium", "status": "FAIL", "findings": [{"id": "CSP-1", "title": "Missing CSP", "severity": "Medium", "evidence": "No CSP header"}]},
            {"check_id": "W2", "title": "Server Leak", "severity": "Low", "status": "FAIL", "findings": [{"id": "SRV-1", "title": "Server Header", "severity": "Low", "evidence": "Server: Apache"}]},
        ],
    }, engagement_id=eng.id, run_id=r1.id, job_id=j1.id)
    curr_f = normalize_payload("tirweb", {
        "target": "https://app.example.com",
        "results": [
            {"check_id": "W1", "title": "CSP Missing", "severity": "Medium", "status": "FAIL", "findings": [{"id": "CSP-1", "title": "Missing CSP", "severity": "Medium", "evidence": "No CSP header"}]},
            {"check_id": "W3", "title": "CORS Reflection", "severity": "High", "status": "FAIL", "findings": [{"id": "CORS-1", "title": "Permissive CORS", "severity": "High", "evidence": "ACAO reflected"}]},
        ],
    }, engagement_id=eng.id, run_id=r2.id, job_id=j2.id)
    storage.upsert_findings(base_f + curr_f)

    # Report renders Run Fingerprint
    bundle = build_report_bundle(eng, [r2], [j2], curr_f)
    assert len(bundle["summary"]["tirweb_fingerprints"]) == 1
    assert "TIRweb Run Fingerprint" in render_html_report(bundle)
    assert "TIRweb Run Fingerprint" in render_markdown_report(bundle)

    with TestClient(app) as client:
        resp = client.get(f"/api/engagements/{eng.id}/runs/diff?base_run_id={r1.id}&target_run_id={r2.id}")
        assert resp.status_code == 200
        diff = resp.json()
        assert diff["counts"] == {
            "base_total": 2,
            "target_total": 2,
            "added": 1,
            "fixed": 1,
            "unchanged": 1,
            "severity_changed": 0,
        }
        changed_fields = {c["field"] for c in diff["config_differences"]}
        assert {"checklist_name", "assessment_mode", "auth_state"}.issubset(changed_fields)
