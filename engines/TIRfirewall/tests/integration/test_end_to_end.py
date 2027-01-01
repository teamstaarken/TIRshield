"""End-to-end integration, regression & acceptance tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig, BrandingConfig
from tirfirewall.core.constants import FindingStatus, ValidationStatus
from tirfirewall.core.exceptions import InvalidTransitionError
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.core.posture import analyze_fleet_posture
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.remediation.tracker import RemediationTracker
from tirfirewall.reporting.excel_report import export_excel
from tirfirewall.reporting.html_report import export_html
from tirfirewall.reporting.json_csv import export_findings_csv, export_inventory_csv, export_json
from tirfirewall.reporting.pdf_report import export_pdf
from tirfirewall.retest.engine import RetestEngine
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_batch_error_isolation_retest_reports_and_integrity(tmp_path: Path) -> None:
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn)
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)

    bad_file = tmp_path / "unknown.txt"
    bad_file.write_text("definitely not a firewall config", encoding="utf-8")

    try:
        # 1. Batch error isolation: bad file fails, good files succeed!
        results, failures = orch.assess_batch(
            [bad_file, EXAMPLES / "fortigate_enterprise.conf", EXAMPLES / "paloalto_edge.xml"],
            engagement_id="ENG-E2E",
            client_name="Staarken Test Client",
        )
        assert len(failures) == 1
        assert len(results) == 2

        fg_res = next(r for r in results if r.vendor == "Fortinet")
        pa_res = next(r for r in results if r.vendor == "Palo Alto Networks")

        # 2. Fleet posture consistency
        loaded_fg = repo.load_assessment(fg_res.assessment_id)
        loaded_pa = repo.load_assessment(pa_res.assessment_id)
        assert loaded_fg is not None and loaded_pa is not None
        posture = analyze_fleet_posture([loaded_fg, loaded_pa])
        assert posture["total_assets"] == 2

        # 3. Remediation lifecycle & accepted risk validation
        tracker = RemediationTracker(repo, audit)
        with pytest.raises(InvalidTransitionError):
            tracker.transition(fg_res.assessment_id, "FW-001", FindingStatus.ACCEPTED_RISK)
        updated = tracker.transition(
            fg_res.assessment_id, "FW-001", FindingStatus.IN_PROGRESS,
            owner="NetSec Team", target_date="2027-02-15", comment="Ticket CHG-123 opened",
            validation_status=ValidationStatus.CONFIRMED,
        )
        assert updated.status == FindingStatus.IN_PROGRESS
        assert updated.owner == "NetSec Team"

        # 4. Retest baseline vs remediated FortiGate config
        rem_res, rem_norm = orch.assess_file(
            EXAMPLES / "fortigate_remediated.conf",
            engagement_id="ENG-E2E",
            asset_id=fg_res.asset_id,
        )
        retest_engine = RetestEngine(repo, audit)
        rt = retest_engine.compare_assessments(loaded_fg, (rem_res, rem_norm))
        assert rt["resolved_count"] > 0
        assert rt["risk_delta"] < 0
        assert rt["config_drift"]["total_changes"] > 0

        # 5. Export ALL 5 report formats & verify non-empty valid artifacts
        out_dir = tmp_path / "reports"
        brand = BrandingConfig(client_name="Staarken Test Client")
        p_pdf = export_pdf(results, out_dir / "report.pdf", branding=brand, retest_records=[rt])
        p_xlsx = export_excel(results, out_dir / "report.xlsx", branding=brand)
        p_html = export_html(results, out_dir / "report.html", branding=brand)
        p_csv = export_findings_csv(results, out_dir / "findings.csv")
        p_inv = export_inventory_csv(results, out_dir / "inventory.csv")
        p_json = export_json(fg_res, out_dir / "fg.json")
        for p in (p_pdf, p_xlsx, p_html, p_csv, p_inv, p_json):
            assert p.exists() and p.stat().st_size > 200
        assert p_pdf.read_bytes().startswith(b"%PDF-")
        # Secrets never leak into reports
        assert "SuperWeakPsk1" not in p_html.read_text(encoding="utf-8")
        assert "SuperWeakPsk1" not in p_csv.read_text(encoding="utf-8")

        # 6. Evidence & Audit integrity verification
        ev_ok, ev_issues = ev.verify_integrity("ENG-E2E")
        assert ev_ok is True and not ev_issues
        au_ok, au_cnt, au_err = audit.verify_chain()
        assert au_ok is True and au_cnt >= 4 and au_err is None

        # 7. Dashboard read-only FastAPI smoke test (S-05: token is now mandatory!)
        import os

        from fastapi.testclient import TestClient

        from tirfirewall.dashboard.app import create_dashboard_app

        os.environ["TIRFIREWALL_DASHBOARD_TOKEN"] = "e2e-test-token-123456"  # noqa: S105
        try:
            client = TestClient(create_dashboard_app(cfg))
            r_idx = client.get("/", headers={"Authorization": "Bearer e2e-test-token-123456"})
            assert r_idx.status_code == 200
            assert "Content-Security-Policy" in r_idx.headers
            assert client.get("/api/summary", headers={"Authorization": "Bearer e2e-test-token-123456"}).json()["assets"] >= 2
        finally:
            os.environ.pop("TIRFIREWALL_DASHBOARD_TOKEN", None)
    finally:
        intel.close()
        conn.close()


def test_cli_workflow_smoke(tmp_path: Path) -> None:
    runner = CliRunner()
    ws = str(tmp_path / "cli_ws")
    out = str(tmp_path / "cli_out")

    r_ver = runner.invoke(cli_app, ["version"])
    assert r_ver.exit_code == 0 and "TIRfirewall v1.0.0" in r_ver.output

    r_vend = runner.invoke(cli_app, ["vendors", "--json"])
    assert r_vend.exit_code == 0 and "WatchGuard" in r_vend.output

    r_asm = runner.invoke(
        cli_app,
        ["assess", str(EXAMPLES / "fortigate_enterprise.conf"), "--workspace", ws, "--out-dir", out, "-f", "json,html,csv,excel,pdf"],
    )
    assert r_asm.exit_code == 0, r_asm.output

    r_aud = runner.invoke(cli_app, ["audit", "verify", "--workspace", ws])
    assert r_aud.exit_code == 0 and "valid" in r_aud.output.lower()

    r_ev = runner.invoke(cli_app, ["evidence", "verify", "--workspace", ws])
    assert r_ev.exit_code == 0 and "intact" in r_ev.output.lower()
