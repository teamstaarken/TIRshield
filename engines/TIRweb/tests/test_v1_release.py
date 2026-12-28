"""Release 1.0.0 verification tests: versioning, DB backup/restore, security hardening, and usability CLI."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tirweb import APP_NAME, RELEASE_TYPE, __version__
from tirweb.cli import app
from tirweb.platform.db import TIRwebDatabase
from tirweb.platform.web_ui import TirwebPlatformServer, render_dashboard_html

runner = CliRunner()


class TestReleaseVersionAndUsabilityCLI:
    def test_version_constant_and_cli_flags(self) -> None:
        assert APP_NAME == "TIRweb"
        assert __version__ == "1.0.0"
        assert RELEASE_TYPE == "Production"

        res_cmd = runner.invoke(app, ["version"])
        assert res_cmd.exit_code == 0, res_cmd.output
        assert "1.0.0" in res_cmd.output
        assert "Production" in res_cmd.output

        res_flag = runner.invoke(app, ["--version"])
        assert res_flag.exit_code == 0, res_flag.output
        assert "1.0.0" in res_flag.output

    def test_init_config_generates_templates(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "starter_configs"
        res = runner.invoke(app, ["init-config", "--out-dir", str(out_dir)])
        assert res.exit_code == 0, res.output
        assert (out_dir / "auth_sample.yaml").exists()
        assert (out_dir / "identities_sample.yaml").exists()
        assert (out_dir / "openapi_sample.yaml").exists()
        assert (out_dir / "workflow_sample.yaml").exists()

    def test_save_and_load_scan_profile_dry_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        profiles_dir = tmp_path / "profiles"
        monkeypatch.setattr("tirweb.cli.DEFAULT_PROFILES_DIR", profiles_dir)

        out_report = tmp_path / "profile_dry_run.html"
        res_save = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.example.test",
                "--checklist",
                "rules/tirweb_api_v1.yaml",
                "--client",
                "AcmeCorp",
                "--dry-run",
                "--save-profile",
                "staging_api",
                "--out",
                str(out_report),
            ],
        )
        assert res_save.exit_code == 0, res_save.output
        assert (profiles_dir / "staging_api.yaml").exists()

        res_list = runner.invoke(app, ["profile"])
        assert res_list.exit_code == 0, res_list.output
        assert "staging_api" in res_list.output

        out_loaded = tmp_path / "loaded_profile.html"
        res_load = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.example.test",
                "--checklist",
                "rules/tirweb_api_v1.yaml",
                "--client",
                "AcmeCorp",
                "--dry-run",
                "--load-profile",
                "staging_api",
                "--out",
                str(out_loaded),
            ],
        )
        assert res_load.exit_code == 0, res_load.output
        assert out_loaded.exists()

    def test_db_backup_restore_stats_and_user_list(self, tmp_path: Path) -> None:
        db_path = tmp_path / "tirweb.db"
        backup_path = tmp_path / "tirweb_backup.db"

        res_user = runner.invoke(
            app,
            [
                "user",
                "--db",
                str(db_path),
                "--add",
                "alice_admin",
                "--role",
                "admin",
                "--token",
                "tok-admin-123",
            ],
        )
        assert res_user.exit_code == 0, res_user.output

        res_list = runner.invoke(app, ["user", "--db", str(db_path), "--list"])
        assert res_list.exit_code == 0, res_list.output
        assert "alice_admin" in res_list.output
        assert "admin" in res_list.output

        res_backup = runner.invoke(
            app,
            ["db", "--db", str(db_path), "--backup", str(backup_path), "--stats"],
        )
        assert res_backup.exit_code == 0, res_backup.output
        assert backup_path.exists()
        assert "users" in res_backup.output

        # Mutate live DB and restore from verified backup
        store = TIRwebDatabase(db_path)
        try:
            store.upsert_user(username="temp_user", role="viewer", raw_token="tok-temp")
            assert len(store.list_users()) == 2
        finally:
            store.close()

        res_restore = runner.invoke(
            app,
            ["db", "--db", str(db_path), "--restore", str(backup_path)],
        )
        assert res_restore.exit_code == 0, res_restore.output

        restored = TIRwebDatabase(db_path)
        try:
            users = restored.list_users()
            assert [u["username"] for u in users] == ["alice_admin"]
        finally:
            restored.close()


class TestPlatformSecurityHardening:
    @pytest.mark.asyncio
    async def test_security_headers_health_path_traversal_and_oversize_body(self, tmp_path: Path) -> None:
        db = TIRwebDatabase(tmp_path / "sec.db")
        db.upsert_user(username="admin1", role="admin", raw_token="sec-admin-token")
        srv = TirwebPlatformServer(db, host="127.0.0.1", port=0)
        port = await srv.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=10.0) as client:
                health = await client.get("/api/health")
                assert health.status_code == 200
                body = health.json()
                assert body["status"] == "ok"
                assert body["version"] == "1.0.0"
                assert body["release_type"] == "Production"
                assert health.headers.get("x-content-type-options") == "nosniff"
                assert health.headers.get("x-frame-options") == "DENY"
                assert health.headers.get("referrer-policy") == "no-referrer"
                assert health.headers.get("cache-control") == "no-store"

                # Checklist path traversal outside rules/ must return 400
                traversal = await client.post(
                    "/api/scans",
                    headers={"Authorization": "Bearer sec-admin-token"},
                    json={
                        "target": "https://example.test",
                        "checklist": "../etc/passwd",
                        "client": "Acme",
                    },
                )
                assert traversal.status_code == 400

                # Oversized body (>10 MiB) must return 413
                oversized_payload = b"{" + (b" " * (10 * 1024 * 1024 + 64)) + b"}"
                oversized = await client.post(
                    "/api/scans",
                    headers={"Authorization": "Bearer sec-admin-token"},
                    content=oversized_payload,
                )
                assert oversized.status_code == 413
        finally:
            await srv.close()
            db.close()

    def test_dashboard_includes_version_and_app_filter(self, tmp_path: Path) -> None:
        db = TIRwebDatabase(tmp_path / "dash.db")
        try:
            html = render_dashboard_html(db)
            assert "1.0.0" in html
            assert "Production" in html
            assert 'id="fltApp"' in html
        finally:
            db.close()

    def test_self_security_static_scan_clean(self) -> None:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "verification" / "verify_release.py"
        spec = importlib.util.spec_from_file_location("verify_release", script_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        issues = mod.run_self_security_scan()
        assert issues == []
