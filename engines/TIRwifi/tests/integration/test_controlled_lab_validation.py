"""Integration test: Reproducible Controlled Wireless Laboratory E2E Validation (SOW Section 9)."""

from __future__ import annotations

import json
from pathlib import Path

from tirwifi.core.models import RogueClassification
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.lab.simulator import run_controlled_lab_suite


def test_controlled_lab_e2e_validates_all_modules_reports_and_anti_fp(tmp_path: Path) -> None:
    db = TIRwifiStorage(db_path=tmp_path / "lab.db")
    out_dir = tmp_path / "lab_reports"
    result = run_controlled_lab_suite(engagement_id="ENG-LAB-QA", storage=db, output_dir=out_dir)

    val = result["validation"]
    assert len(val.findings) > 0
    reports = result["reports"]

    # Verify all 4 output formats generated and non-empty
    for fmt in ("html", "json", "csv", "pdf"):
        p = Path(reports[fmt])
        assert p.exists() and p.stat().st_size > 200, f"Report format {fmt} missing or empty."

    # Verify PDF magic header
    pdf_bytes = Path(reports["pdf"]).read_bytes()
    assert pdf_bytes.startswith(b"%PDF")

    # Verify JSON bundle schema & findings
    bundle = json.loads(Path(reports["json"]).read_text(encoding="utf-8"))
    assert bundle["schema_version"] == "2.0.0"
    assert bundle["tool"] == "TIRwifi"

    findings = db.list_findings("ENG-LAB-QA")
    modules_triggered = {f.module_id for f in findings}
    assert {"M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10", "M11", "M16", "M18", "M19", "M20", "M22", "M23", "M24"} <= modules_triggered

    # Anti-FP checks inside the lab:
    aps = {a.bssid: a for a in db.list_access_points("ENG-LAB-QA")}
    assert aps["50:C7:BF:99:88:77"].rogue_classification == RogueClassification.NEIGHBOR_UNKNOWN
    assert aps["00:0C:43:DE:AD:01"].rogue_classification == RogueClassification.SUSPICIOUS
    assert aps["02:AA:BB:CC:DD:EE"].rogue_classification == RogueClassification.CONFIRMED_ROGUE

    # Benign discoverable BLE beacon (Lobby-Wayfinder-Beacon) must NOT trigger BT finding
    assert not any("AA:BB:CC:11:22:01" in f.mac_bssid for f in findings)

    # Weak PSK 'CorpPass123' must NEVER leak into JSON/HTML/Evidence
    html_text = Path(reports["html"]).read_text(encoding="utf-8")
    assert "CorpPass123" not in html_text
    assert "CorpPass123" not in json.dumps(bundle)

    # Signed manifest & audit chain intact
    assert db.verify_integrity()["audit_chain_ok"] is True
    assert db.get_latest_manifest("ENG-LAB-QA") is not None

    # Verify all 18 SOW sections exist in HTML report
    for sec_num in range(1, 19):
        assert f"<h2>{sec_num}." in html_text
