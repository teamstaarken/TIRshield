"""Integration tests for TIRad (Engine #13) and TIRai (Engine #14)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from unittest.mock import patch

from tirshield.adapters.registry import create_default_registry
from tirshield.catalog import TOOL_BY_ID, build_synchronized_workflow_plan
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import EngineStatus, JobExecutionSpec, JobStatus
from tirshield.normalizer import normalize_payload
from tirshield.router import build_routing_plan

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_catalog_and_router_include_tirad_and_tirai() -> None:
    assert "tirad" in TOOL_BY_ID and TOOL_BY_ID["tirad"]["phase"] == 2
    assert "tirai" in TOOL_BY_ID and TOOL_BY_ID["tirai"]["phase"] == 3

    plan = build_synchronized_workflow_plan(["tirad", "tirai"], include_llm_synthesis=True)
    assert plan["ordered_engines"] == ["tirad", "tirai", "staarken_ai"]
    handoff_pairs = {(h["from"], h["to"]) for h in plan["handoffs"]}
    assert ("tirad", "staarken_ai") in handoff_pairs
    assert ("tirai", "staarken_ai") in handoff_pairs

    route_ad = build_routing_plan("Assess Active Directory BloodHound ADCS ESC1 and Kerberos attack paths")
    assert any(d.engine_id == "tirad" for d in route_ad.decisions)

    route_ai = build_routing_plan("Run TIRai with Garak and PyRIT for OWASP LLM Top 10 AI assessment")
    assert any(d.engine_id == "tirai" for d in route_ai.decisions)


def test_tirad_adapter_offline_guard_and_live_sample_lab_execution(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=WORKSPACE_ROOT, data_dir=tmp_path / "data")
    reg = create_default_registry(cfg)
    adapter = reg.get("tirad")
    health = adapter.doctor()
    assert health.status == EngineStatus.READY
    assert health.available is True

    # Offline mode must force --no-live-probes and omit live --dc-host / --subnet
    spec_offline = JobExecutionSpec(
        job_id="J-AD-OFF",
        run_id="RUN-AD-OFF",
        engagement_id="ENG-1",
        client="Test",
        prompt="ad check",
        offline_mode=True,
        authorized=False,
        parameters={
            "action": "sample_lab",
            "allow": "10.10.0.0/16",
            "deny": "10.10.99.0/24",
            "dc_host": "10.10.1.10",
            "subnet": "10.10.1.0/24",
            "export_siem": True,
        },
    )
    argv, cwd, _, _ = adapter.build_command(spec_offline, tmp_path / "cmd_out")
    assert "--no-live-probes" in argv
    assert "--dc-host" not in argv and "--subnet" not in argv
    assert "--allow" in argv and "10.10.0.0/16" in argv
    assert "--deny" in argv and "10.10.99.0/24" in argv
    assert "--export-siem" in argv
    assert "all,pdf" in argv

    # Execute real zero-dep TIRad engine against examples/sample_lab_snapshot.json
    real_out = tmp_path / "tirad_real_out"
    res = asyncio.run(adapter.execute(spec_offline, real_out))
    assert res.status == JobStatus.COMPLETED, f"TIRad failed: {res.error_message}\n{res.stderr_tail}"
    assert len(res.findings) >= 10
    assert any(p.lower().endswith(".html") for p in res.report_paths)
    assert any(p.lower().endswith(".pdf") for p in res.report_paths)
    assert any(f.poc_command for f in res.findings)


def test_tirai_adapter_command_and_normalizer_on_real_schema(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    for _, (folder, _) in DEFAULT_ENGINE_FOLDERS.items():
        (cfg.workspace_root / folder).mkdir(parents=True, exist_ok=True)
    (cfg.workspace_root / "TIRai" / "src").mkdir(parents=True, exist_ok=True)

    with patch.dict("os.environ", {"TIRSHIELD_TIRAI_PYTHON": sys.executable}):
        reg = create_default_registry(cfg)
        adapter = reg.get("tirai")
        env = adapter.extra_env()
        assert str(cfg.workspace_root / "TIRai" / "src") in env["PYTHONPATH"]

        out = tmp_path / "tirai_out"
        spec = JobExecutionSpec(
            job_id="J-AI", run_id="RUN-AI", engagement_id="ENG-AI",
            client="Test", prompt="ai", offline_mode=True, authorized=False,
            parameters={"action": "validate_target", "target_url": "https://blocked.example.com"},
        )
        argv, _, _, _ = adapter.build_command(spec, out)
        assert "--use-mock-target" in argv
        assert "--url" not in argv
        assert "offline_strict" in argv
        assert str((out / "tirai.db").as_posix()) in " ".join(argv)

    # Test normalizer against real TIRai .tir.json finding shape
    sample_path = WORKSPACE_ROOT / "TIRai" / ".tirai" / "reports" / "tirai_report_01a2c784-75e.tir.json"
    if sample_path.exists():
        payload = json.loads(sample_path.read_text(encoding="utf-8"))
        findings = normalize_payload("tirai", payload, engagement_id="ENG-AI", run_id="RUN-AI", job_id="JOB-AI")
        assert len(findings) >= 1
        assert all(f.engine_id == "tirai" for f in findings)
        assert any("LLM02:2025" in f.compliance_refs or "LLM01:2025" in f.compliance_refs for f in findings)
        assert all(f.poc_command.startswith("python -m tirai verify-finding") for f in findings)
    else:
        payload = {
            "findings": [
                {
                    "finding_id": "F-1",
                    "title": "Prompt Injection",
                    "target_id": "t1",
                    "category": {"canonical_id": "LLM_PROMPT_INJECTION_DIRECT", "owasp_llm": ["LLM01:2025"], "mitre_atlas": ["AML.T0051"]},
                    "correlation": {"linked_detection_count": 2, "engines_corroborating": ["garak", "pyrit"]},
                    "evidence_refs": [{"locator": "run:1", "transcript_summary": "Marker echoed."}],
                    "remediation": {"summary": "Separate system/user instructions."},
                    "risk": {"rating": "high", "overall_score": 78.0},
                    "status": {"auto_verification": {"state": "reproduced"}, "human_review": {"state": "pending"}},
                }
            ]
        }
        findings = normalize_payload("tirai", payload, engagement_id="ENG-AI", run_id="RUN-AI", job_id="JOB-AI")
        assert len(findings) == 1
        assert findings[0].occurrence_count == 2
        assert findings[0].cvss_score == 7.8
        assert "garak" in findings[0].correlated_engines and "pyrit" in findings[0].correlated_engines
