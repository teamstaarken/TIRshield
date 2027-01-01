"""Tests for all 11 adapters (mocked + real sample schema normalizers)."""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tirshield.adapters.registry import create_default_registry
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import (
    ArtifactRecord,
    EngineStatus,
    JobExecutionSpec,
    JobStatus,
    Severity,
)
from tirshield.normalizer import correlate_cross_engine_findings, normalize_payload, normalize_report_file

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _make_spec(tmp_path: Path, artifacts: list[ArtifactRecord] | None = None, targets: list[str] | None = None, **kwargs) -> JobExecutionSpec:
    return JobExecutionSpec(
        job_id="JOB-1",
        run_id="RUN-1",
        engagement_id="ENG-1",
        client="Test Client",
        prompt="Security assessment",
        offline_mode=kwargs.get("offline_mode", True),
        authorized=kwargs.get("authorized", False),
        artifacts=artifacts or [],
        targets=targets or [],
        parameters=kwargs.get("parameters", {}),
        prior_findings=kwargs.get("prior_findings", []),
        prior_jobs=kwargs.get("prior_jobs", []),
    )


def test_registry_contains_all_14_engines(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=WORKSPACE_ROOT, data_dir=tmp_path / "data")
    reg = create_default_registry(cfg)
    assert set(reg.list_ids()) == set(DEFAULT_ENGINE_FOLDERS.keys())
    assert len(reg.list_ids()) == 15


def test_doctor_detects_real_workspace_and_broken_venv(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    # Create a fake broken venv inside SIIG
    siig_venv = cfg.workspace_root / "SIIG" / ".venv" / "Scripts"
    siig_venv.mkdir(parents=True)
    (siig_venv / "python.exe").write_bytes(b"stub")
    (cfg.workspace_root / "SIIG" / ".venv" / "pyvenv.cfg").write_text(
        f"home = {tmp_path / 'does_not_exist_python'}\n", encoding="utf-8"
    )
    reg = create_default_registry(cfg)
    health = reg.get("siig").doctor()
    assert health.status == EngineStatus.BROKEN_VENV
    assert health.available is False
    assert health.remediation is not None


def test_cli_adapters_build_safe_commands_without_shell(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    # Prepare fake engine dirs pointing to current test Python override
    for eid, (folder, _) in DEFAULT_ENGINE_FOLDERS.items():
        (cfg.workspace_root / folder).mkdir(parents=True, exist_ok=True)
        monkey_py = str(sys.executable)
        # Write env override via patch inside loop below
        _ = monkey_py

    zip_path = tmp_path / "src.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("main.py", "x = 1\n")

    apk = ArtifactRecord(id="A1", engagement_id="ENG-1", original_name="a.apk", stored_path=str(tmp_path / "a.apk"), extension=".apk", size_bytes=1, sha256="0"*64, detected_kind="android_package")
    ipa = ArtifactRecord(id="A2", engagement_id="ENG-1", original_name="a.ipa", stored_path=str(tmp_path / "a.ipa"), extension=".ipa", size_bytes=1, sha256="0"*64, detected_kind="ios_package")
    exe = ArtifactRecord(id="A3", engagement_id="ENG-1", original_name="a.pcap", stored_path=str(tmp_path / "a.pcap"), extension=".pcap", size_bytes=1, sha256="0"*64, detected_kind="thick_client_artifact")
    db = ArtifactRecord(id="A4", engagement_id="ENG-1", original_name="a.sqlite", stored_path=str(tmp_path / "a.sqlite"), extension=".sqlite", size_bytes=1, sha256="0"*64, detected_kind="database_file")
    src = ArtifactRecord(id="A5", engagement_id="ENG-1", original_name="src.zip", stored_path=str(zip_path), extension=".zip", size_bytes=1, sha256="0"*64, detected_kind="source_archive")

    env_overrides = {f"TIRSHIELD_{eid.upper()}_PYTHON": sys.executable for eid in DEFAULT_ENGINE_FOLDERS}
    with patch.dict("os.environ", env_overrides):
        reg = create_default_registry(cfg)
        out = tmp_path / "out"

        argv, _, _, _ = reg.get("tir").build_command(_make_spec(tmp_path, [apk]), out)
        assert "--apk" in argv and "--redact" in argv

        argv, _, _, _ = reg.get("tirweb").build_command(_make_spec(tmp_path, targets=["https://app.test"]), out)
        assert "--target" in argv and "--checklist" in argv and "core" in argv and "passive" in argv
        assert "-m" in argv and "tirweb.cli" in argv

        # Bare hostname promotes cleanly to https://
        argv_bare, _, _, _ = reg.get("tirweb").build_command(_make_spec(tmp_path, targets=["www.staarkeninfosec.com"]), out)
        assert "https://www.staarkeninfosec.com" in argv_bare

        argv, _, _, _ = reg.get("tir_ios").build_command(_make_spec(tmp_path, [ipa]), out)
        assert "scan" in argv and str(tmp_path / "a.ipa") in argv

        argv, _, _, _ = reg.get("tirwifi").build_command(_make_spec(tmp_path), out)
        assert "preflight" in argv

        argv, _, _, _ = reg.get("tirtcp").build_command(_make_spec(tmp_path, [exe]), out)
        assert "--no-active-probe" in argv and "--pcap" in argv

        argv, _, _, stdin_txt = reg.get("tirdb").build_command(_make_spec(tmp_path, [db], parameters={"password": "pw!"}), out)
        assert "--password-stdin" in argv and "pw!" not in argv and stdin_txt == "pw!"

        argv, _, _, _ = reg.get("tirscr").build_command(_make_spec(tmp_path, [src]), out)
        assert "tirscr_cli.py" in " ".join(argv)

        argv, _, _, _ = reg.get("siig").build_command(_make_spec(tmp_path, parameters={"domains": ["example.com"]}), out)
        assert "--offline" in argv and "example.com" in argv

        argv, _, _, _ = reg.get("tirinfra").build_command(_make_spec(tmp_path, parameters={"action": "demo"}), out)
        assert "demo" in argv and "seed" in argv and "--reports" in argv


@pytest.mark.asyncio
async def test_staarken_ai_offline_deterministic_fallback(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=WORKSPACE_ROOT,
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    reg = create_default_registry(cfg)
    adapter = reg.get("staarken_ai")
    spec = _make_spec(
        tmp_path,
        prior_findings=[
            {"severity": "Critical", "engine_id": "tirweb", "title": "BOLA on /api/orders", "cwe_ids": ["CWE-639"]},
            {"severity": "High", "engine_id": "tirscr", "title": "Hardcoded API key", "cwe_ids": ["CWE-798"]},
        ],
    )
    res = await adapter.execute(spec, tmp_path / "aai_out")
    assert res.status == JobStatus.COMPLETED
    assert res.worker_node == "offline-deterministic-fallback"
    assert "BOLA on /api/orders" in res.summary_text
    assert Path(res.report_paths[0]).exists()


@pytest.mark.asyncio
async def test_tir_ios_remote_macos_worker_dispatch(tmp_path: Path) -> None:
    ipa = tmp_path / "demo.ipa"
    ipa.write_bytes(b"fake-ipa")
    art = ArtifactRecord(
        id="A1", engagement_id="ENG-1", original_name="demo.ipa",
        stored_path=str(ipa), extension=".ipa", size_bytes=8, sha256="b"*64, detected_kind="ios_package",
    )
    cfg = Settings(
        workspace_root=tmp_path / "empty_ws",
        data_dir=tmp_path / "data",
        macos_worker_url="http://macos.local:8791",
        macos_worker_token="secret-tok",
    )
    reg = create_default_registry(cfg)
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "report": {
            "metadata": {"bundle_id": "com.example.ios"},
            "findings": [
                {"finding_id": "TIR-IOS-SAST-010", "title": "ATS Disabled", "severity": "High", "cvss_score": 7.4}
            ],
        }
    }
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value.post.return_value = mock_resp
    with patch("tirshield.adapters.engines.httpx.AsyncClient", return_value=mock_client):
        res = await reg.get("tir_ios").execute(_make_spec(tmp_path, [art], parameters={"worker_mode": "remote_macos"}), tmp_path / "ios_out")
    assert res.status == JobStatus.COMPLETED
    assert res.worker_node == "remote_macos"
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.HIGH


def test_normalizer_on_real_workspace_samples() -> None:
    ios_sample = WORKSPACE_ROOT / "TIRiOS" / "DVIA_SAST.json"
    if ios_sample.exists():
        findings = normalize_report_file("tir_ios", ios_sample, engagement_id="ENG-1", run_id="R1", job_id="J1")
        assert len(findings) > 5
        assert any(f.severity == Severity.HIGH for f in findings)

    web_sample = WORKSPACE_ROOT / "TIRweb" / "report.json"
    if web_sample.exists():
        findings = normalize_report_file("tirweb", web_sample, engagement_id="ENG-1", run_id="R1", job_id="J1")
        assert len(findings) > 0

    infra_sample = WORKSPACE_ROOT / "TIRinfra" / "samples" / "reports" / "ENG-DEMO-001_report.json"
    if infra_sample.exists():
        infra_findings = normalize_report_file("tirinfra", infra_sample, engagement_id="ENG-1", run_id="R1", job_id="J1")
        assert len(infra_findings) > 0
        assert any(f.severity == Severity.CRITICAL for f in infra_findings)
        assert any("ZKTeco" in f.asset or "Fortinet" in f.asset for f in infra_findings)

    # Synthetic SARIF + cross-engine correlation test
    sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "test", "rules": [{"id": "R1", "shortDescription": {"text": "SQLi CWE-89"}}]}},
            "results": [{"ruleId": "R1", "level": "error", "message": {"text": "Unparameterized query"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 42}}}]}],
        }],
    }
    f1 = normalize_payload("tirscr", sarif, engagement_id="E1", run_id="R1", job_id="J1")
    f2 = normalize_payload("tirdb", {"findings": [{"id": "DB-1", "title": "SQLi risk", "severity": "High", "cwe_id": "CWE-89", "evidence": "password=abc"}]}, engagement_id="E1", run_id="R1", job_id="J2")
    combined = correlate_cross_engine_findings(f1 + f2)
    assert "abc" not in combined[1].evidence
    assert set(combined[0].correlated_engines) == {"tirscr", "tirdb"}


def test_http_health_sync_rejects_redirects_and_wrong_services() -> None:
    from tirshield.adapters.engines import _http_health_sync

    def _mock_client(status_code: int, json_body: dict | None = None):
        resp = MagicMock()
        resp.status_code = status_code
        resp.json.return_value = json_body if json_body is not None else {}
        client = MagicMock()
        client.__enter__.return_value.get.return_value = resp
        return client

    with patch("tirshield.adapters.engines.httpx.Client", return_value=_mock_client(303)):
        ok, msg = _http_health_sync("http://127.0.0.1:8000/api/health", expected_key="ollama")
        assert ok is False and msg == "HTTP 303"

    with patch("tirshield.adapters.engines.httpx.Client", return_value=_mock_client(200, {"other": True})):
        ok, msg = _http_health_sync("http://127.0.0.1:8000/api/health", expected_key="ollama")
        assert ok is False and "unexpected service" in msg

    with patch("tirshield.adapters.engines.httpx.Client", return_value=_mock_client(200, {"status": "healthy", "ollama": {}})):
        ok, msg = _http_health_sync("http://127.0.0.1:8000/api/health", expected_key="ollama")
        assert ok is True and msg == "HTTP 200"


def test_siig_nested_domain_normalizes_cleanly() -> None:
    payload = {
        "target": {"domain": {"raw": "staarkeninfosec.com", "normalized": "staarkeninfosec.com"}},
        "findings": [
            {
                "entity_type": "record",
                "source_tool": "india_records",
                "platform": "india_public_records",
                "url": None,
                "metadata": {"note": "Manual links only."},
            }
        ],
    }
    findings = normalize_payload("siig", payload, engagement_id="ENG-1", run_id="R1", job_id="J1")
    assert len(findings) == 1
    assert findings[0].asset == "staarkeninfosec.com"
    assert findings[0].location == "staarkeninfosec.com"
    assert "{" not in findings[0].asset
    assert "india_records" in findings[0].title
    assert findings[0].description == "Manual links only."


@pytest.mark.asyncio
async def test_tircloud_adapter_uses_assessments_runs_prefix(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        tircloud_url="http://127.0.0.1:8010",
    )
    reg = create_default_registry(cfg)
    called_urls: list[str] = []

    async def fake_get(url: str, headers=None):
        called_urls.append(url)
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        resp.json.return_value = [] if url.endswith("/runs") else {"status": "ok"}
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value.get.side_effect = fake_get
    with patch("tirshield.adapters.engines.httpx.AsyncClient", return_value=mock_client):
        res = await reg.get("tircloud").execute(_make_spec(tmp_path), tmp_path / "cloud_out")
    assert res.status == JobStatus.COMPLETED
    assert "http://127.0.0.1:8010/api/v1/assessments/runs" in called_urls


def test_staarken_ai_prompt_includes_evidence_and_separates_skips(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=WORKSPACE_ROOT, data_dir=tmp_path / "data")
    adapter = create_default_registry(cfg).get("staarken_ai")
    spec = _make_spec(
        tmp_path,
        prior_findings=[
            {
                "severity": "Medium",
                "engine_id": "tirwifi",
                "title": "Suspected Rogue AP",
                "asset": "Corp-WiFi",
                "location": "60:32:B1:FE:D3:D9",
                "evidence": "Unlisted BSSID broadcasting protected SSID",
                "cwe_ids": ["CWE-290"],
            }
        ],
        prior_jobs=[
            {"engine_id": "tir", "status": "skipped", "finding_count": 0, "error_message": "Needs .apk"},
            {"engine_id": "tirweb", "status": "failed", "finding_count": 0, "error_message": "getaddrinfo failed"},
        ],
    )
    prompt = adapter._build_triage_prompt(spec)
    assert "ALERT: One or more engines hit DNS/network resolution failures" in prompt
    assert "60:32:B1:FE:D3:D9" in prompt
    assert "CWE-290" in prompt
    assert "Engines skipped (no matching artifact/target supplied): tir" in prompt


def test_new_offline_card_workflows_and_normalizers(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    for folder, _ in DEFAULT_ENGINE_FOLDERS.values():
        (cfg.workspace_root / folder).mkdir(parents=True, exist_ok=True)

    memdump = tmp_path / "memdump.data"
    memdump.write_text('{"password":"SecretValue!"}', encoding="utf-8")
    wifi_prof = tmp_path / "nuclias_profiles.json"
    wifi_prof.write_text('{"profiles":[],"aps":[]}', encoding="utf-8")
    dig_txt = tmp_path / "dig_dnssec.txt"
    dig_txt.write_text("flags: qr rd ra; QUERY: 1, ANSWER: 1", encoding="utf-8")
    gpo_inf = tmp_path / "secpol.inf"
    gpo_inf.write_text("[System Access]\nMinimumPasswordLength = 7\n", encoding="utf-8")

    env_overrides = {f"TIRSHIELD_{eid.upper()}_PYTHON": sys.executable for eid in DEFAULT_ENGINE_FOLDERS}
    with patch.dict("os.environ", env_overrides):
        reg = create_default_registry(cfg)
        out = tmp_path / "out"

        argv_mem, _, _, _ = reg.get("tir").build_command(_make_spec(tmp_path, parameters={"memdump_path": str(memdump)}), out)
        assert "memdump-scan" in argv_mem and "--dump" in argv_mem and "--redact" in argv_mem

        argv_wifi, _, _, _ = reg.get("tirwifi").build_command(
            _make_spec(tmp_path, parameters={"action": "profile_drift", "profile_file": str(wifi_prof)}), out
        )
        assert "profile-drift" in argv_wifi and "--file" in argv_wifi

        argv_dns, _, _, _ = reg.get("siig").build_command(
            _make_spec(tmp_path, parameters={"dnssec_dig_file": str(dig_txt)}), out
        )
        assert "dnssec" in argv_dns and "--dig-file" in argv_dns

        # Offline mode MUST block live LDAP opt-in flag
        argv_ad_off, _, _, _ = reg.get("tirinfra").build_command(
            _make_spec(
                tmp_path,
                offline_mode=True,
                authorized=True,
                parameters={"action": "ad_audit", "gpo_path": str(gpo_inf), "ldap_host": "10.0.0.5", "ldap_opt_in": True},
            ),
            out,
        )
        assert "ad-audit" in argv_ad_off and "--gpo" in argv_ad_off and "--ldap-opt-in" not in argv_ad_off

        # Authorized online mode permits explicit --ldap-opt-in
        argv_ad_on, _, _, _ = reg.get("tirinfra").build_command(
            _make_spec(
                tmp_path,
                offline_mode=False,
                authorized=True,
                parameters={"action": "ad_audit", "ldap_host": "10.0.0.5", "ldap_opt_in": True},
            ),
            out,
        )
        assert "--ldap-opt-in" in argv_ad_on

    # Normalizer checks for the 4 new payload shapes
    wifi_f = normalize_payload(
        "tirwifi",
        {"tool": "tirwifi", "mode": "profile_drift", "findings": [{"rule_id": "WIFI-OPEN-SSID", "title": "Open SSID", "severity": "High", "evidence": "Open", "remediation": "Use WPA3"}]},
        engagement_id="E1", run_id="R1", job_id="J1",
    )
    assert len(wifi_f) == 1 and wifi_f[0].engine_finding_id == "WIFI-OPEN-SSID" and wifi_f[0].severity == Severity.HIGH

    dns_f = normalize_payload(
        "siig",
        {"domain": "example.com", "dnssec_enabled": False, "records_found": [], "ad_flag": False, "severity": "Low", "cwe": "CWE-345", "summary": "DNSSEC missing", "remediation": "Enable DNSSEC"},
        engagement_id="E1", run_id="R1", job_id="J2",
    )
    assert len(dns_f) == 1 and dns_f[0].engine_finding_id == "SIIG-DNSSEC" and "CWE-345" in dns_f[0].cwe_ids

    mem_f = normalize_payload(
        "tir",
        {"tool": "tir", "mode": "memdump_scan", "source": "memdump.data", "findings": [{"check_id": "AND-STOR-10", "title": "Plaintext Password", "severity": "High", "status": "Fail", "cwe_id": "CWE-316", "evidence": 'password="[REDACTED]"'}]},
        engagement_id="E1", run_id="R1", job_id="J3",
    )
    assert len(mem_f) == 1 and mem_f[0].asset == "memdump.data" and "CWE-316" in mem_f[0].cwe_ids
