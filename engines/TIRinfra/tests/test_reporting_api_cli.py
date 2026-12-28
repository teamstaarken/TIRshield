"""Tests for 5-format reporting, XSS autoescaping, SIEM exports, FastAPI RBAC & CLI."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tirinfra.api.app import create_app, provision_api_key
from tirinfra.cli import app as cli_app
from tirinfra.core.config import get_runtime_paths
from tirinfra.core.db import Database
from tirinfra.core.enums import ExecutionProfile, UserRole
from tirinfra.core.models import AssetRecord
from tirinfra.demo import build_demo_bundle
from tirinfra.engine.orchestrator import run_assessment
from tirinfra.integrations.exporters import export_siem_cef, export_ticketing_bundle
from tirinfra.reporting.generator import SUPPORTED_FORMATS, generate_reports


def test_reporting_all_formats_xss_safe_and_integrations(tmp_path: Path) -> None:
    paths = get_runtime_paths(tmp_path / "home")
    db = Database(paths.db_path)
    eng, assets, flows, _ = build_demo_bundle("ENG-RPT")
    # Inject XSS-like hostname to confirm Jinja2 autoescaping
    assets.append(
        AssetRecord(
            asset_id="AST-XSS",
            engagement_id="ENG-RPT",
            ip="10.20.99.9",
            hostname="<script>alert(1)</script>",
        )
    )
    db.upsert_engagement(eng)
    for a in assets:
        db.upsert_asset(a)
    run_assessment(db, paths, "ENG-RPT", profile=ExecutionProfile.PASSIVE, flows=flows)

    outs = generate_reports(db, paths, "ENG-RPT", list(SUPPORTED_FORMATS), output_dir=tmp_path / "reports")
    for fmt in (*SUPPORTED_FORMATS, "evidence_manifest"):
        assert outs[fmt].exists()
        assert outs[fmt].stat().st_size > 50

    html_text = outs["html"].read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "http://" not in html_text.replace("http://www.w3.org", "")  # zero external CDN links

    # Verify PDF header magic bytes
    assert outs["pdf"].read_bytes().startswith(b"%PDF-")

    # Evidence manifest JSON valid
    manifest = json.loads(outs["evidence_manifest"].read_text(encoding="utf-8"))
    assert len(manifest) > 0 and len(manifest[0]["sha256"]) == 64

    # SIEM CEF & ticketing
    findings = db.list_findings("ENG-RPT")
    cef_p = export_siem_cef(findings, tmp_path / "out.cef")
    tkt_p = export_ticketing_bundle(findings, tmp_path / "tickets.json")
    assert cef_p.read_text(encoding="utf-8").startswith("CEF:0|StaarkenInfoSec|TIRinfra|")
    assert len(json.loads(tkt_p.read_text(encoding="utf-8"))["tickets"]) == len(findings)


def test_api_rbac_fail_closed_and_security_headers(tmp_path: Path) -> None:
    home = tmp_path / "api_home"
    paths = get_runtime_paths(home)
    db = Database(paths.db_path)
    eng, assets, flows, _ = build_demo_bundle("ENG-API")
    db.upsert_engagement(eng)
    for a in assets:
        db.upsert_asset(a)
    run_assessment(db, paths, "ENG-API", profile=ExecutionProfile.PASSIVE, flows=flows)

    viewer_key = provision_api_key(db, UserRole.VIEWER, "viewer1")
    analyst_key = provision_api_key(db, UserRole.ANALYST, "analyst1")

    client = TestClient(create_app(str(home)))
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.headers["x-content-type-options"] == "nosniff"
    assert r_health.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r_health.headers["content-security-policy"]
    assert r_health.json()["audit_chain_intact"] is True

    # Dashboard + topology served cleanly
    assert client.get("/api/engagements/ENG-API/dashboard").status_code == 200
    assert len(client.get("/api/engagements/ENG-API/topology").json()["nodes"]) == len(assets)
    assert client.get("/").status_code == 200

    # Mutation fails closed without key & with viewer key
    assert client.post("/api/engagements/ENG-API/assess", json={"profile": "passive"}).status_code == 401
    assert client.post(
        "/api/engagements/ENG-API/assess",
        headers={"X-API-Key": viewer_key.api_key},
        json={"profile": "passive"},
    ).status_code == 403

    # Active profile via API is always forbidden
    assert client.post(
        "/api/engagements/ENG-API/assess",
        headers={"X-API-Key": analyst_key.api_key},
        json={"profile": "safe"},
    ).status_code == 403

    # Analyst passive assess succeeds
    ok_resp = client.post(
        "/api/engagements/ENG-API/assess",
        headers={"X-API-Key": analyst_key.api_key},
        json={"profile": "passive"},
    )
    assert ok_resp.status_code == 200


def test_cli_end_to_end_smoke(tmp_path: Path) -> None:
    runner = CliRunner()
    home = str(tmp_path / "cli_home")
    inputs_dir = str(tmp_path / "inputs")

    assert runner.invoke(cli_app, ["--version"]).exit_code == 0
    assert runner.invoke(cli_app, ["doctor", "--home", home]).exit_code == 0
    res_demo = runner.invoke(cli_app, ["demo", "seed", "--home", home, "--write-inputs", inputs_dir, "--reports"])
    assert res_demo.exit_code == 0, res_demo.output
    assert runner.invoke(cli_app, ["scope", "validate", "--file", f"{inputs_dir}/scope.yaml"]).exit_code == 0
    assert runner.invoke(cli_app, ["assets", "list", "--engagement", "ENG-DEMO-001", "--home", home]).exit_code == 0
    assert runner.invoke(cli_app, ["findings", "list", "--engagement", "ENG-DEMO-001", "--severity", "critical", "--home", home]).exit_code == 0
    assert runner.invoke(cli_app, ["audit", "verify", "--home", home]).exit_code == 0
    assert runner.invoke(cli_app, ["database", "backup", "--home", home]).exit_code == 0
