"""Phase 6 E2E CLI test: demo-run -> correlate -> generate-report --format all -> audit."""

from pathlib import Path

from typer.testing import CliRunner

from tirai.cli.app import app


def test_cli_generate_all_report_formats(tmp_path: Path) -> None:
    runner = CliRunner()
    db_url = f"sqlite:///{(tmp_path / 'cli6.db').as_posix()}"
    work_dir = tmp_path / "runs"
    vault_dir = tmp_path / "vault"
    key_file = tmp_path / "master.key"
    out_dir = tmp_path / "reports"

    assert (
        runner.invoke(
            app,
            [
                "demo-run",
                "--db-url",
                db_url,
                "--work-dir",
                str(work_dir),
                "--vault-dir",
                str(vault_dir),
                "--key-file",
                str(key_file),
            ],
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["correlate", "--db-url", db_url]).exit_code == 0
    rep = runner.invoke(
        app,
        ["generate-report", "--format", "all", "--output-dir", str(out_dir), "--db-url", db_url],
    )
    assert rep.exit_code == 0, rep.output
    files = list(out_dir.iterdir())
    assert len(files) == 7
    for f in files:
        if f.suffix == ".pdf":
            raw = f.read_bytes()
            assert raw.startswith(b"%PDF-")
            assert len(raw) > 1500
            continue
        content = f.read_text(encoding="utf-8")
        assert content.strip()
        assert "sk-FAKE00000000000000000000" not in content
    assert runner.invoke(app, ["verify-audit", "--db-url", db_url]).exit_code == 0
