"""Integration tests for TIRwifi CLI commands across M01..M15."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from tirwifi.cli import app
from tirwifi.lab.simulator import provision_controlled_lab

runner = CliRunner()


def test_cli_end_to_end_offline_workflow(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "cli_test.db"
    vault_dir = tmp_path / "vault"
    monkeypatch.setenv("TIRWIFI_DB_PATH", str(db_path))
    monkeypatch.setenv("TIRWIFI_VAULT_DIR", str(vault_dir))

    fix = provision_controlled_lab(tmp_path / "fixtures")
    rep_dir = tmp_path / "reports"

    r_ver = runner.invoke(app, ["--version"])
    assert r_ver.exit_code == 0
    assert "TIRwifi v2.0.0" in r_ver.stdout

    r_doc = runner.invoke(app, ["doctor"])
    assert r_doc.exit_code == 0
    assert "Offline CVE" in r_doc.stdout
    assert "Intelligence" in r_doc.stdout

    r_eng = runner.invoke(
        app,
        [
            "engagement",
            "create",
            "--engagement-id",
            "ENG-CLI-001",
            "--client",
            "CliTest Bank",
            "--corporate-ssids",
            "Corp-Enterprise,Corp-WiFi-Legacy",
            "--guest-ssids",
            "Guest-Lobby",
            "--evidence-dir",
            str(tmp_path / "evidence"),
            "--confirm-authorized",
        ],
    )
    assert r_eng.exit_code == 0

    assert runner.invoke(app, ["wifi", "discover", "-e", "ENG-CLI-001", "--capture", str(fix["pcap_path"])]).exit_code == 0
    assert runner.invoke(app, ["wifi", "inventory", "-e", "ENG-CLI-001"]).exit_code == 0
    assert runner.invoke(app, ["wifi", "rogue-ap", "-e", "ENG-CLI-001", "--controller-file", str(fix["controller_path"])]).exit_code == 0
    assert runner.invoke(app, ["wifi", "security", "-e", "ENG-CLI-001"]).exit_code == 0
    assert runner.invoke(app, ["wifi", "enterprise", "-e", "ENG-CLI-001", "--controller-file", str(fix["controller_path"])]).exit_code == 0
    assert runner.invoke(app, ["bluetooth", "discover", "-e", "ENG-CLI-001", "--capture", str(fix["bt_path"])]).exit_code == 0
    assert runner.invoke(app, ["bluetooth", "assess", "-e", "ENG-CLI-001", "--capture", str(fix["bt_path"])]).exit_code == 0
    assert runner.invoke(app, ["vulnerability", "assess", "-e", "ENG-CLI-001", "--controller-file", str(fix["controller_path"])]).exit_code == 0
    assert runner.invoke(app, ["monitor", "run", "-e", "ENG-CLI-001", "--capture", str(fix["pcap_path"])]).exit_code == 0
    assert runner.invoke(app, ["map", "generate", "-e", "ENG-CLI-001", "--output", str(tmp_path / "map.json")]).exit_code == 0

    # Active VLAN test without --confirm-active-validation must be blocked (exit code 3)
    r_blocked = runner.invoke(app, ["network", "isolation", "-e", "ENG-CLI-001", "--targets", "127.0.0.1"])
    assert r_blocked.exit_code == 3

    r_rep = runner.invoke(app, ["report", "generate", "-e", "ENG-CLI-001", "--format", "all", "--output-dir", str(rep_dir)])
    assert r_rep.exit_code == 0
    assert (rep_dir / "ENG-CLI-001_report.html").exists()
    assert (rep_dir / "ENG-CLI-001_report.pdf").exists()
    assert (rep_dir / "ENG-CLI-001_report.json").exists()
    assert (rep_dir / "ENG-CLI-001_inventory.csv").exists()

    dash = tmp_path / "dashboard.html"
    assert runner.invoke(app, ["report", "dashboard", "--output", str(dash)]).exit_code == 0
    assert dash.exists()

    bundle_out = tmp_path / "bundle.json"
    assert runner.invoke(app, ["integrate", "export", "-e", "ENG-CLI-001", "--output", str(bundle_out)]).exit_code == 0
    assert json.loads(bundle_out.read_text(encoding="utf-8"))["tool"] == "TIRwifi"

    assert runner.invoke(app, ["engagement", "complete", "-e", "ENG-CLI-001"]).exit_code == 0
