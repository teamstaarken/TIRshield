import json
from pathlib import Path

from typer.testing import CliRunner

from tirweb.cli import app

runner = CliRunner()


class TestCLI:
    def test_validate_command_succeeds(self, checklist_yaml_file: Path) -> None:
        result = runner.invoke(app, ["validate", "--checklist", str(checklist_yaml_file)])
        assert result.exit_code == 0
        assert "Valid TIRweb Checklist" in result.stdout

    def test_scan_dry_run_exports_html_report(
        self, checklist_yaml_file: Path, tmp_path: Path
    ) -> None:
        report_file = tmp_path / "out_report.html"
        result = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.fintech.in",
                "--checklist",
                str(checklist_yaml_file),
                "--client",
                "Acme Fintech Pvt Ltd",
                "--profile",
                "bfsi_fintech",
                "--dry-run",
                "--out",
                str(report_file),
            ],
        )

        assert result.exit_code == 0
        assert report_file.exists()
        html = report_file.read_text(encoding="utf-8")
        assert "Acme Fintech Pvt Ltd" in html
        assert "WEB-CRY-001" in html

    def test_scan_with_mocked_tools_and_automated_only(
        self,
        checklist_yaml_file: Path,
        tmp_path: Path,
        mock_subprocess_factory,
    ) -> None:
        mock_subprocess_factory(
            which_map={
                "testssl.sh": "/usr/bin/testssl.sh",
                "nuclei": "/usr/bin/nuclei",
            },
            returncode=0,
            stdout=b"",
        )
        report_file = tmp_path / "auto_report.html"

        result = runner.invoke(
            app,
            [
                "scan",
                "-t",
                "https://staging.fintech.in",
                "-c",
                str(checklist_yaml_file),
                "--client",
                "Acme Fintech Pvt Ltd",
                "-p",
                "bfsi_fintech",
                "--automated-only",
                "-o",
                str(report_file),
            ],
        )

        assert result.exit_code == 0
        assert report_file.exists()
        html = report_file.read_text(encoding="utf-8")
        assert "conclusively assessed" in html

    def test_scan_exports_json_directly_and_report_consumes_it(
        self, checklist_yaml_file: Path, tmp_path: Path
    ) -> None:
        json_file = tmp_path / "scan_out.json"
        html_file = tmp_path / "converted.html"

        scan_res = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.fintech.in",
                "--checklist",
                str(checklist_yaml_file),
                "--client",
                "Acme Fintech Pvt Ltd",
                "--dry-run",
                "--out",
                str(json_file),
            ],
        )
        assert scan_res.exit_code == 0
        assert json_file.exists()
        payload = json.loads(json_file.read_text(encoding="utf-8"))
        assert payload["target"] == "https://staging.fintech.in"
        assert "results" in payload

        rep_res = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(json_file),
                "--out",
                str(html_file),
                "--client",
                "Acme Fintech Pvt Ltd",
            ],
        )
        assert rep_res.exit_code == 0
        assert html_file.exists()
        assert "Acme Fintech Pvt Ltd" in html_file.read_text(encoding="utf-8")

    def test_scan_supports_json_out_alongside_html_and_transport_flags(
        self, checklist_yaml_file: Path, tmp_path: Path
    ) -> None:
        html_file = tmp_path / "report.html"
        json_file = tmp_path / "report.json"

        res = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.fintech.in",
                "--checklist",
                str(checklist_yaml_file),
                "--client",
                "Acme Fintech Pvt Ltd",
                "--dry-run",
                "--insecure",
                "--proxy",
                "http://127.0.0.1:8080",
                "--rate-limit",
                "10",
                "--strict-scope",
                "--out",
                str(html_file),
                "--json-out",
                str(json_file),
            ],
        )
        assert res.exit_code == 0
        assert html_file.exists()
        assert json_file.exists()