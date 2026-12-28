"""Tests for SIIG CLI (`doctor`, `scan`) and FastAPI web UI endpoints."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

from siig.app import create_app
from siig.cli import main as cli_main
from siig.config import SIIGSettings


def test_cli_doctor_json(capsys) -> None:
    rc = cli_main(["doctor", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is True
    names = {c["name"] for c in payload["checks"]}
    assert "pkg:beautifulsoup4" in names
    assert "siig:phone_prefixes" in names
    assert "clean_room_isolation" in names


def test_cli_scan_offline(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("SIIG_LOG_DIR", str(tmp_path / "logs"))
    out_dir = tmp_path / "reports"
    rc = cli_main(
        [
            "scan",
            "--phone",
            "9820012345",
            "--email",
            "alice@example.com",
            "--offline",
            "--output-dir",
            str(out_dir),
            "--quiet",
        ]
    )
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert (out_dir / f"{info['scan_id']}.json").is_file()
    assert (out_dir / f"{info['scan_id']}.html").is_file()
    assert len(info["sha256"]) == 64


def test_cli_scan_profile_url_and_max_pivot_hops(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("SIIG_LOG_DIR", str(tmp_path / "logs"))
    out_dir = tmp_path / "reports"
    rc = cli_main(
        [
            "scan",
            "--domain",
            "fortifysolutions.in",
            "--profile-url",
            "https://github.com/octocat",
            "--max-pivot-hops",
            "0",
            "--offline",
            "--output-dir",
            str(out_dir),
            "--quiet",
        ]
    )
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    data = json.loads((out_dir / f"{info['scan_id']}.json").read_text(encoding="utf-8"))
    assert data["target"]["domain"]["normalized"] == "fortifysolutions.in"
    assert data["target"]["profile_urls"][0]["platform"] == "GitHub"
    assert data["target"]["profile_urls"][0]["handle"] == "octocat"
    html_text = (out_dir / f"{info['scan_id']}.html").read_text(encoding="utf-8")
    assert "fortifysolutions.in" in html_text
    assert "https://github.com/octocat" in html_text


def test_cli_scan_rejects_missing_target() -> None:
    assert cli_main(["scan"]) == 2


def test_fastapi_ui_and_scan_lifecycle(tmp_path: Path) -> None:
    settings = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports")
    app = create_app(settings)

    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "Staarken Infosec" in home.text

        doc = client.get("/api/doctor")
        assert doc.status_code == 200
        assert doc.json()["ready"] is True

        # Empty input -> 422
        assert client.post("/api/scan", json={}).status_code == 422
        # Invalid phone -> 422
        assert client.post("/api/scan", json={"phone": "invalid"}).status_code == 422
        # Invalid UUID / unknown UUID -> 422 / 404
        assert client.get("/api/scans/not-a-uuid").status_code == 422
        assert client.get(f"/api/scans/{uuid.uuid4()}").status_code == 404

        start = client.post(
            "/api/scan",
            json={
                "phone": "9820012345",
                "email": "alice@example.com",
                "usernames": "alice_sec, @alice_alt",
                "offline": True,
                "opsec_hash_only": True,
                "redact": True,
            },
        )
        assert start.status_code == 202
        scan_id = start.json()["scan_id"]

        data = None
        for _ in range(40):
            poll = client.get(f"/api/scans/{scan_id}")
            assert poll.status_code == 200
            data = poll.json()
            if data["status"] == "completed":
                break
            time.sleep(0.05)

        assert data is not None and data["status"] == "completed"
        assert data["report"]["redacted"] is True
        assert data["report"]["opsec_hash_only"] is True
        dumped = json.dumps(data["report"])
        assert "9820012345" not in dumped
        assert "2345" not in dumped
        assert "alice@example.com" not in dumped
        assert "alice%40example.com" not in dumped
        assert "alice" not in dumped
        assert "alice_sec" not in dumped
        assert hashlib.sha256(b"+919820012345").hexdigest() not in dumped
        assert hashlib.sha256(b"919820012345").hexdigest() not in dumped
        assert hashlib.sha256(b"alice@example.com").hexdigest() not in dumped
        assert "[REDACTED-HASH-OMITTED]" in dumped
        assert any(c["platform"] == "Facebook" for c in data["report"]["coverage_matrix"])

        # Analyst profile_urls + max_pivot_hops=0 via web API + redaction check
        seed_start = client.post(
            "/api/scan",
            json={
                "profile_urls": "https://github.com/janedoe_sec, https://www.linkedin.com/in/janedoe-sec",
                "max_pivot_hops": 0,
                "offline": True,
                "redact": True,
            },
        )
        assert seed_start.status_code == 202
        seed_id = seed_start.json()["scan_id"]
        seed_data = None
        for _ in range(40):
            poll = client.get(f"/api/scans/{seed_id}")
            assert poll.status_code == 200
            seed_data = poll.json()
            if seed_data["status"] == "completed":
                break
            time.sleep(0.05)
        assert seed_data is not None and seed_data["status"] == "completed"
        seed_dumped = json.dumps(seed_data["report"])
        assert "janedoe_sec" not in seed_dumped
        assert "https://redacted.invalid/profile" in seed_dumped

        html_resp = client.get(f"/api/scans/{scan_id}/report.html?download=1")
        assert html_resp.status_code == 200
        assert "attachment;" in html_resp.headers["content-disposition"]
        assert data["report"]["raw_findings_sha256"] in html_resp.text

        json_resp = client.get(f"/api/scans/{scan_id}/report.json?download=1")
        assert json_resp.status_code == 200
        assert "attachment;" in json_resp.headers["content-disposition"]
        assert json_resp.json()["scan_id"] == scan_id

        # Organization scan + Monitor API endpoints
        mon_create = client.post(
            "/api/monitors",
            json={"name": "Org Watch", "domain": "example.com", "company_name": "Example Corp"},
        )
        assert mon_create.status_code == 201
        mon_id = mon_create.json()["monitor_id"]

        mon_list = client.get("/api/monitors")
        assert mon_list.status_code == 200
        assert any(m["monitor_id"] == mon_id for m in mon_list.json()["monitors"])

        mon_run = client.post(f"/api/monitors/{mon_id}/run?offline=true")
        assert mon_run.status_code == 200
        assert mon_run.json()["is_baseline"] is True

        assert client.delete(f"/api/monitors/{mon_id}").status_code == 200
