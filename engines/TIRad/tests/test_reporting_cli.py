from __future__ import annotations

import ast
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tirad.core.database import db_stats
from tirad.core.guardrails import verify_guardrails
from tirad.core.schema import Confidence, Finding, FindingStatus, ScanReport, Severity
from tirad.core.vault import verify_no_unredacted_secrets
from tirad.engine import run_assessment
from tirad.integrations.siem import build_signed_webhook_payload, export_siem_bundle
from tirad.reporting.exporter import export_csv, export_html, seal_output_directory, verify_workspace_seal
from tirad.reporting.pdf import export_pdf_optional

ROOT = Path(__file__).resolve().parent.parent
HARDENED_FIXTURE = ROOT / "examples" / "hardened_domain_snapshot.json"
LAB_FIXTURE = ROOT / "examples" / "sample_lab_snapshot.json"


def test_codebase_hygiene_standalone_zero_blind_excepts_and_guardrails() -> None:
    tirad_root = ROOT / "tirad"
    blind_excepts = []
    for pf in tirad_root.rglob("*.py"):
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(("analyzer", "tirtcp")), f"{pf}: {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                assert not str(node.module or "").startswith(("analyzer", "tirtcp")), f"{pf}: {node.module}"
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    blind_excepts.append(f"{pf}:{node.lineno}")
    assert blind_excepts == []
    rep = verify_guardrails()
    assert rep["passed"] is True and rep["violation_count"] == 0


def test_manual_grade_html_xss_csv_formula_and_pdf_fallback(tmp_path: Path) -> None:
    f = Finding(
        finding_id="TIRAD-ACL-001", module="TIRAD-ACL",
        title="=CMD|' /C calc'!A0 <script>alert(1)</script>",
        asset="+evil-host.lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, impact="Impact <img src=x onerror=alert(1)>",
        remediation="Fix it", validation_steps=["Read ACL read-only"],
        evidence={"note": "<b>raw</b>", "cwe": "CWE-732", "cvss": 8.4},
        effort="Quick Win", owner_team="IAM Team", likelihood="High",
    )
    rep = ScanReport(
        engagement_id="MANUAL-REPORT", scope_summary="10.10.0.0/16", findings=[f],
        metadata={
            "coverage_report": {"coverage_score_pct": 75.0, "domains_assessed_count": 12, "domains_total": 16, "interpretation": "Moderate", "blind_spots": [{"domain": "ipv6_posture", "reason": "Missing"}]},
            "benchmark_report": {"controls": [{"benchmark": "CIS AD", "control_id": "AD-1.1", "title": "LDAP signing", "status": "non_compliant", "checked_finding_ids": ["TIRAD-LDAP-002"]}]},
            "auth_baseline_dashboard": {"baseline_score_pct": 60.0, "controls_passed": 3, "controls_assessed": 5, "controls": {"ldap_signing_enforced": False}},
            "remediation_simulation": {"simulations": [{"scenario": "Remove ACL", "edges_removed": 2, "paths_before": 5, "paths_remaining": 1, "paths_eliminated": 4, "risk_reduction_pct": 80.0, "shortest_path_remaining": 2}]},
            "manual_checklist": [{"id": "MAN-01", "area": "802.1X NAC", "status": "Manual Required", "procedure": "Test wall jack", "owner": "NetSec"}],
        },
    )
    html_p = export_html(rep, tmp_path / "r.html")
    html_txt = html_p.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_txt and "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt
    assert "<img src=x onerror=alert(1)>" not in html_txt
    for marker in (
        "Table of Contents",
        "1. Executive Summary &amp; Assessment Coverage",
        "Windows Authentication Security Baseline (M24)",
        "4. Attack Path Narratives (E3)",
        "5. What-If Remediation Simulator (M28)",
        "6. 4-Horizon Remediation Roadmap (E3)",
        "7. Network Segmentation Policy Matrix (M26)",
        "8. Security Benchmarks &amp; Compliance Matrix (D4)",
        "9. Findings Summary Index",
        "11. Manual Verification Checklist",
        "12. Appendix A — Unified Asset Inventory",
        "13. Appendix B — Methodology, Severity Ratings &amp; Glossary",
        "14. Appendix C — Evidence Integrity Hash Manifest",
        "802.1X NAC",
    ):
        assert marker in html_txt, f"Missing report section: {marker}"

    csv_p = export_csv([f], tmp_path / "f.csv")
    rows = list(csv.reader(csv_p.read_text(encoding="utf-8").splitlines()))
    header = rows[0]
    assert "cwe" in header and "cvss" in header and "effort" in header and "owner_team" in header
    assert rows[1][header.index("title")].startswith("'=CMD")
    assert rows[1][header.index("asset")].startswith("'+evil-host")

    ok, path_out, msg = export_pdf_optional(html_p, tmp_path / "r.pdf")
    assert isinstance(ok, bool) and bool(msg)
    if ok:
        assert path_out and Path(path_out).exists()
    else:
        assert "html" in msg.lower()


def test_siem_incremental_and_signed_webhook(tmp_path: Path) -> None:
    f = Finding(finding_id="TIRAD-ACL-001", module="TIRAD-ACL", title="ACL", asset="dc01", severity=Severity.CRITICAL, confidence=Confidence.HIGH, status=FindingStatus.FAIL, zone="tier0", risk_score_10=9.5, attack_path_ref="AP-0001")
    cursor = tmp_path / "siem_cursor.json"
    b1 = export_siem_bundle([f], tmp_path / "siem1", engagement_id="E1", cursor_path=cursor)
    b2 = export_siem_bundle([f], tmp_path / "siem2", engagement_id="E1", cursor_path=cursor)
    assert b1["exported_count"] == 1 and b2["exported_count"] == 0
    wh = build_signed_webhook_payload([f], engagement_id="E1", min_severity="High", hmac_secret="s")
    assert wh["payload"]["alert_count"] == 1 and len(wh["hmac_sha256"]) == 64


def test_workspace_seal_hmac_tamper_strip_traversal_and_secret_gate(tmp_path: Path) -> None:
    out = tmp_path / "ws"
    out.mkdir()
    (out / "report.json").write_text('{"ok": true}', encoding="utf-8")
    seal_output_directory(out, engagement_id="SEAL-TEST", hmac_key="lab-hmac-key")
    assert verify_workspace_seal(out, hmac_key="lab-hmac-key", require_hmac=True)[0] is True
    assert verify_workspace_seal(out, hmac_key="wrong-key", require_hmac=True)[0] is False
    assert verify_workspace_seal(out, hmac_key=None)[0] is False

    (out / "report.json").write_text('{"ok": false}', encoding="utf-8")
    assert verify_workspace_seal(out, hmac_key="lab-hmac-key", require_hmac=True)[0] is False
    (out / "report.json").write_text('{"ok": true}', encoding="utf-8")
    (out / "injected.txt").write_text("extra", encoding="utf-8")
    assert verify_workspace_seal(out, hmac_key="lab-hmac-key", require_hmac=True)[0] is False
    (out / "injected.txt").unlink()

    sp = out / "seal_manifest.json"
    man = json.loads(sp.read_text(encoding="utf-8"))
    man["files"].append({"path": "../outside.txt", "size_bytes": 1, "sha256": "0" * 64})
    sp.write_text(json.dumps(man), encoding="utf-8")
    assert verify_workspace_seal(out, hmac_key="lab-hmac-key")[0] is False

    bad_dir = tmp_path / "bad_secret_ws"
    bad_dir.mkdir()
    (bad_dir / "leak.txt").write_text("Authorization: Bearer leaked-token-value", encoding="utf-8")
    with pytest.raises(RuntimeError, match="redaction gate"):
        seal_output_directory(bad_dir, engagement_id="LEAK-TEST")


def test_hardened_zero_fp_and_injected_secret_redaction_and_scope_exclusions(tmp_path: Path) -> None:
    report_h, arts_h = run_assessment(
        engagement_id="HARDENED-BASELINE", out_dir=tmp_path / "hardened",
        snapshot_path=HARDENED_FIXTURE, allowlist=["10.20.0.0/16"],
        enable_live_service_probes=False, seal_workspace=True,
    )
    assert report_h.summary_counts()["fail"] == 0
    assert report_h.attack_paths["tier0_path_count"] == 0
    assert report_h.metadata["risk_summary"]["max_risk_10"] == 0.0
    assert arts_h["secret_redaction_passed"] is True
    assert verify_workspace_seal(tmp_path / "hardened")[0] is True

    dummy_secrets = [
        "DummyBearerTok987654", "DummyUriPass4321",
        "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        "DummyClientSecretXYZ", "MIIE_FAKE_KEY_BODY",
    ]
    snap = json.loads(LAB_FIXTURE.read_text(encoding="utf-8"))
    snap["assets"].append({"ip": "10.10.99.5", "hostname": "backup-prod.lab.local", "open_ports": [445, 3389]})
    snap["dns_security"]["note"] = (
        f"Authorization: Bearer {dummy_secrets[0]} ldap://svc:{dummy_secrets[1]}@dc01.lab.local "
        f"hash={dummy_secrets[2]} client_secret={dummy_secrets[3]} "
        f"-----BEGIN RSA PRIVATE KEY-----\n{dummy_secrets[4]}\n-----END RSA PRIVATE KEY-----"
    )
    snap_p = tmp_path / "snap_sec.json"
    snap_p.write_text(json.dumps(snap), encoding="utf-8")
    scope_p = tmp_path / "scope.txt"
    scope_p.write_text("10.10.0.0/16\n!10.10.99.0/24\n", encoding="utf-8")

    sec_out = tmp_path / "sec_out"
    rep_s, arts_s = run_assessment(
        engagement_id="SECRET-EXCL", out_dir=sec_out, snapshot_path=snap_p,
        scope_file=scope_p, enable_live_service_probes=False, seal_workspace=True,
    )
    assert arts_s["secret_redaction_passed"] is True
    assert any(f.finding_id == "TIRNET-SCOPE-001" for f in rep_s.findings)
    for p in sec_out.rglob("*"):
        if not p.is_file() or p.suffix.lower() in (".db", ".db-wal", ".db-shm", ".zip", ".pdf"):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for sec in dummy_secrets:
            assert sec not in txt, f"Leaked secret in {p.name}"
    assert verify_no_unredacted_secrets(rep_s.to_dict())[0] is True


def test_cli_full_e2e_hmac_sealed_release_and_docs_present(tmp_path: Path) -> None:
    for doc in ("DEVELOPER_MANUAL.md", "USER_MANUAL.md", "ARCHITECTURE.md", "ACCEPTANCE_MATRIX.md"):
        assert (ROOT / "docs" / doc).exists(), f"Missing docs/{doc}"

    env = dict(os.environ)
    env["TIRAD_TEST_HMAC"] = "cli-e2e-hmac-secret"
    out_dir = tmp_path / "e2e_run"
    proc = subprocess.run(
        [
            sys.executable, "-m", "tirad",
            "--snapshot", str(LAB_FIXTURE),
            "--allow", "10.10.0.0/16", "--deny", "10.10.99.0/24",
            "--engagement-id", "CLI-E2E",
            "--output", str(out_dir),
            "--compensating-control", "edr_monitored",
            "--export-evidence-zip", "--export-siem",
            "--format", "all,pdf", "--no-live-probes",
            "--seal", "--seal-key-env", "TIRAD_TEST_HMAC",
        ],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    summary = json.loads(proc.stdout)
    assert summary["tier0_attack_path_count"] >= 8 and summary["secret_redaction_passed"] is True
    for fname in (
        "tirad_report.json", "tirad_report.html", "tirad_findings.csv",
        "tirad_findings.sarif", "tirad_findings.cef",
        "attack_paths.json", "attack_paths_chokepoints.svg", "attack_paths_topology.svg",
        "validation_summary.json", "risk_summary.json", "coverage_report.json",
        "benchmark_report.json", "remediation_simulation.json",
        "evidence_manifest.json", "evidence_bundle.zip",
        "guardrails_audit.json", "scope_audit_evidence.json",
        "tirad.db", "seal_manifest.json",
    ):
        assert (out_dir / fname).exists(), f"Missing artifact: {fname}"
    assert db_stats(out_dir / "tirad.db")["counts"]["findings"] == summary["summary"]["total"]
    sarif = json.loads((out_dir / "tirad_findings.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and "cwe" in sarif["runs"][0]["results"][0]["properties"]

    vproc = subprocess.run(
        [sys.executable, "-m", "tirad", "--verify-seal", str(out_dir), "--seal-key-env", "TIRAD_TEST_HMAC", "--require-hmac"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    assert json.loads(vproc.stdout)["verified"] is True
