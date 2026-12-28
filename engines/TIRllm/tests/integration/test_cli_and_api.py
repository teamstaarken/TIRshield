"""Integration tests for Typer CLI commands and FastAPI REST API + dashboard."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tirllm.api.app import create_app
from tirllm.cli.main import app as cli_app
from tirllm.lab.server import create_lab_app

runner = CliRunner()


def test_cli_end_to_end(tmp_path: Path) -> None:
    db = str(tmp_path / "cli.db")
    out_dir = str(tmp_path / "out_reports")
    proposed = str(tmp_path / "proposed.yaml")

    assert runner.invoke(cli_app, ["doctor", "--db", db]).exit_code == 0
    assert runner.invoke(cli_app, ["providers", "list"]).exit_code == 0
    assert runner.invoke(cli_app, ["modules", "list"]).exit_code == 0
    assert runner.invoke(cli_app, ["discover", "--manifest", "examples/target_manifest_insecure.yaml", "--out", proposed]).exit_code == 0
    assert Path(proposed).exists()

    # Unapproved active lab scan must fail (exit code 2)
    res_unapp = runner.invoke(cli_app, ["scan", "--lab", "vulnerable", "--db", db])
    assert res_unapp.exit_code == 2

    # Approved scan succeeds
    res_ok = runner.invoke(
        cli_app,
        ["scan", "--lab", "vulnerable", "--profile", "full", "--approve", "--engagement-id", "ENG-CLI", "--db", db],
    )
    assert res_ok.exit_code == 0, res_ok.output

    # Generate reports
    res_rep = runner.invoke(
        cli_app,
        ["report", "--engagement-id", "ENG-CLI", "--format", "html,pdf,json", "--out-dir", out_dir, "--db", db],
    )
    assert res_rep.exit_code == 0, res_rep.output
    assert any(p.suffix == ".pdf" for p in Path(out_dir).iterdir())

    # Compare variants
    assert runner.invoke(cli_app, ["compare", "--variants", "vulnerable,secure", "--db", db]).exit_code == 0
    # Retest remediation
    assert runner.invoke(cli_app, ["retest", "--engagement-id", "ENG-CLI", "--lab", "secure", "--db", db]).exit_code == 0


def test_api_dashboard_and_lab_server(tmp_path: Path) -> None:
    db = str(tmp_path / "api.db")
    client = TestClient(create_app(db_path=db))
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert len(client.get("/api/modules").json()) == 30
    assert len(client.get("/api/providers").json()) >= 7

    # Unapproved scan rejected with 403
    r_denied = client.post("/api/scans/lab", json={"lab_variant": "vulnerable", "approved": False})
    assert r_denied.status_code == 403

    r_ok = client.post(
        "/api/scans/lab",
        json={"lab_variant": "vulnerable", "approved": True, "approved_by": "qa", "profile": "quick"},
    )
    assert r_ok.status_code == 200
    run_data = r_ok.json()
    assert client.get(f"/api/runs/{run_data['run_id']}/verify-evidence").json()["valid"] is True
    assert client.get(f"/api/engagements/{run_data['engagement_id']}/report.html").status_code == 200

    # Local synthetic lab HTTP wrapper smoke test
    lab_client = TestClient(create_lab_app("secure"))
    assert lab_client.get("/health").json()["variant"] == "secure"
    assert lab_client.get("/api/resources/RES-TB-200", headers={"x-tenant-id": "tenant_a"}).status_code == 401
