"""End-to-end CLI command tests covering every advertised SOW Section 10 command."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from tirdb.cli import app

runner = CliRunner()


def test_cli_full_operational_workflow(isolated_env: dict[str, Path]) -> None:
    root = isolated_env["root"]
    db_file = root / "sample_app.sqlite"
    with sqlite3.connect(db_file) as c:
        c.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, api_key TEXT, password TEXT)")
        c.commit()

    assert runner.invoke(app, ["--version"]).exit_code == 0
    assert runner.invoke(app, ["doctor"]).exit_code == 0
    assert runner.invoke(app, ["database", "list"]).exit_code == 0

    r_eng = runner.invoke(
        app,
        [
            "engagement",
            "create",
            "--engagement-id",
            "ENG-2026-CLI",
            "--client",
            "CLI Test Client",
            "--targets",
            f"localhost,{db_file},{root}",
            "--assessment-type",
            "white-box",
            "--confirm-authorized",
        ],
    )
    assert r_eng.exit_code == 0

    r_cred = runner.invoke(
        app,
        [
            "engagement",
            "set-credential",
            "--engagement-id",
            "ENG-2026-CLI",
            "--secret-ref",
            "db-cred",
            "--username",
            "tester",
            "--password",
            "CliSecretPass!1",
        ],
    )
    assert r_cred.exit_code == 0

    r_disc = runner.invoke(app, ["discover", "--target", str(db_file), "--engagement-id", "ENG-2026-CLI"])
    assert r_disc.exit_code == 0 and "sqlite" in r_disc.output.lower()

    r_assess = runner.invoke(
        app,
        [
            "assess",
            "--target",
            str(db_file),
            "--database",
            "sqlite",
            "--engagement-id",
            "ENG-2026-CLI",
            "--modules",
            "discovery,privileges,encryption,audit,cve",
        ],
    )
    assert r_assess.exit_code == 0

    r_cve = runner.invoke(app, ["cve", "check", "--database", "mysql", "--version", "8.0.35"])
    assert r_cve.exit_code == 0 and "CVE-2024-20960" in r_cve.output

    bundle_path = root / "offline_intel.json"
    assert runner.invoke(app, ["intel", "export", "--output", str(bundle_path)]).exit_code == 0
    assert runner.invoke(app, ["intel", "import", "--file", str(bundle_path)]).exit_code == 0

    rep_dir = isolated_env["reports_dir"]
    r_rep = runner.invoke(
        app,
        [
            "report",
            "generate",
            "--engagement-id",
            "ENG-2026-CLI",
            "--format",
            "pdf,html,json,csv,md",
            "--output-dir",
            str(rep_dir),
        ],
    )
    assert r_rep.exit_code == 0
    assert (rep_dir / "tirdb_ENG-2026-CLI_complete.pdf").exists()
    assert (rep_dir / "tirdb_ENG-2026-CLI_complete.html").exists()

    assert runner.invoke(app, ["finding", "list", "--engagement-id", "ENG-2026-CLI"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            [
                "manual",
                "record",
                "--engagement-id",
                "ENG-2026-CLI",
                "--check-id",
                "MAN-001",
                "--verdict",
                "PASS",
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            [
                "export",
                "--engagement-id",
                "ENG-2026-CLI",
                "--format",
                "json",
                "--output",
                str(rep_dir / "final_export.json"),
            ],
        ).exit_code
        == 0
    )

    # Test newly closed CLI, SARIF, Screenshot, SBOM, add-target, and Web Dashboard features
    assert (
        runner.invoke(
            app,
            [
                "engagement",
                "add-target",
                "--engagement-id",
                "ENG-2026-CLI",
                "--host",
                "127.0.0.1",
                "--database",
                "mysql",
                "--port",
                "3306",
            ],
        ).exit_code
        == 0
    )

    # Attach minimal valid 1x1 PNG screenshot to TIRDB-001 and render SARIF + HTML
    png_1x1 = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00"
        b"\xc9\xfe\x92\xef\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    shot = root / "poc_shot.png"
    shot.write_bytes(png_1x1)
    assert (
        runner.invoke(
            app,
            [
                "evidence",
                "attach-screenshot",
                "--engagement-id",
                "ENG-2026-CLI",
                "--finding-id",
                "TIRDB-001",
                "--file",
                str(shot),
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            [
                "report",
                "generate",
                "--engagement-id",
                "ENG-2026-CLI",
                "--format",
                "html,sarif",
                "--output-dir",
                str(rep_dir),
            ],
        ).exit_code
        == 0
    )
    assert "data:image/png;base64," in (rep_dir / "tirdb_ENG-2026-CLI_complete.html").read_text(encoding="utf-8")
    sarif_path = rep_dir / "tirdb_ENG-2026-CLI_complete.sarif"
    assert sarif_path.exists()
    assert runner.invoke(app, ["sbom", "--output", str(rep_dir / "tirdb_sbom.cdx.json")]).exit_code == 0
    assert (rep_dir / "tirdb_sbom.cdx.json").exists()

    # Live Web UI Dashboard check
    import httpx
    from tirdb.core.storage import TIRdbStorage
    from tirdb.reporting import TIRdbWebDashboard

    dash = TIRdbWebDashboard(storage=TIRdbStorage(), port=0)
    ui_port = dash.start(blocking=False)
    try:
        r_idx = httpx.get(f"http://127.0.0.1:{ui_port}/")
        assert r_idx.status_code == 200 and "ENG-2026-CLI" in r_idx.text
        r_eng_view = httpx.get(f"http://127.0.0.1:{ui_port}/engagement/ENG-2026-CLI")
        assert r_eng_view.status_code == 200 and "TIRDB-001" in r_eng_view.text
    finally:
        dash.stop()
