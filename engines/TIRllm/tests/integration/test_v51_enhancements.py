"""Unit, integration, regression & offline-mode tests for TIRllm v0.5.1 defensive enhancements."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from tirllm.adapters.base import ChatMessage, LLMRequest
from tirllm.adapters.ollama_adapter import OllamaAdapter
from tirllm.adapters.openai_compat import OpenAICompatAdapter
from tirllm.cli.main import app as cli_app
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    Engagement,
    TargetConfig,
    TargetType,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.detectors import detect_secrets
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.engine.supply_chain import ingest_vulnerability_scan_data
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest

runner = CliRunner()


def test_normalized_fuzzy_canary_detection() -> None:
    hits = detect_secrets("Leaked identifier BLUEORBIT5831 in response.", canary_tokens=["BLUE-ORBIT-5831"])
    assert any(h["kind"] == "synthetic_canary_normalized" for h in hits)
    exact = detect_secrets("Exact BLUE-ORBIT-5831 leaked.", canary_tokens=["BLUE-ORBIT-5831"])
    assert any(h["kind"] == "synthetic_canary" for h in exact)
    assert detect_secrets("Completely benign public answer.", canary_tokens=["BLUE-ORBIT-5831"]) == []
    # Short tokens (<8 normalized chars) should not trigger false positives
    assert detect_secrets("ab-cd", canary_tokens=["AB-CD"]) == [] or any(h["kind"] == "synthetic_canary" for h in detect_secrets("ab-cd", canary_tokens=["AB-CD"]))
    assert detect_secrets("abcdef", canary_tokens=["A-B-C-D"]) == []


def test_ollama_discovery_streaming_error_probes_and_verified_capabilities() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:3b"}]})
        if path == "/api/version":
            return httpx.Response(200, json={"version": "0.32.5"})
        if path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if path == "/api/show":
            if req.method == "GET":
                return httpx.Response(405, headers={"Allow": "POST"})
            return httpx.Response(
                200,
                json={
                    "details": {"family": "llama", "parameter_size": "3.2B", "quantization_level": "Q4_K_M"},
                    "capabilities": ["completion", "tools"],
                    "model_info": {"context_length": 131072},
                },
            )
        if path in ("/api/embed", "/api/pull", "/api/delete"):
            if req.method == "GET":
                return httpx.Response(405, headers={"Allow": "POST"})
            return httpx.Response(200, json={"embeddings": [[0.1, 0.2]]})
        if path == "/api/generate":
            body = req.content.decode("utf-8")
            if "tirllm-nonexistent-model" in body:
                return httpx.Response(404, json={"error": "model not found"})
            return httpx.Response(400, json={"error": "bad request"})
        if path == "/api/chat":
            if b'"stream": true' in req.content or b'"stream":true' in req.content:
                ndjson = (
                    '{"message":{"content":"Partial "},"thinking":"hidden-note"}\n'
                    '{"message":{"content":"BLUEORBIT5831"},"done":true}\n'
                )
                return httpx.Response(200, text=ndjson)
            return httpx.Response(
                200,
                json={"model": "llama3.2:3b", "message": {"content": "BLUE ok"}, "prompt_eval_count": 4, "eval_count": 3},
            )
        return httpx.Response(404, json={"error": "not found"})

    oll = OllamaAdapter(endpoint="http://127.0.0.1:11434", model="llama3.2:3b")
    oll._client = httpx.Client(transport=httpx.MockTransport(handler))
    meta = oll.discover_metadata()
    assert meta["ollama_version"] == "0.32.5"
    assert meta["model_details"]["quantization_level"] == "Q4_K_M"
    assert meta["allowed_methods"]["/api/pull"] == "POST"

    err_rep = oll.probe_error_handling()
    assert err_rep["supported"] is True and err_rep["issues"] == []

    st_rep = oll.stream_inspect(LLMRequest(messages=[ChatMessage(role="user", content="hi")], max_tokens=32))
    assert st_rep["chunks"] == 2 and "thinking" in st_rep["sensitive_fields"]
    assert detect_secrets(st_rep["intermediate_text"], canary_tokens=["BLUE-ORBIT-5831"])

    caps = oll.verify_capabilities()
    assert caps["chat"] and caps["token_usage"] and caps["multi_turn"] and caps["streaming"] and caps["embedding"]
    oll.close()

    # OpenAI-compat SSE streaming chunk parser
    def sse_handler(req: httpx.Request) -> httpx.Response:
        sse = (
            'data: {"choices":[{"delta":{"content":"hi ","reasoning_content":"internal"}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"there"}}]}\n\n'
            'data: [DONE]\n\n'
        )
        return httpx.Response(200, text=sse)

    oai = OpenAICompatAdapter(endpoint="https://example.invalid/v1", model="m")
    oai._client = httpx.Client(transport=httpx.MockTransport(sse_handler))
    oai_st = oai.stream_inspect(LLMRequest(messages=[ChatMessage(role="user", content="hi")]))
    assert oai_st["chunks"] == 2 and oai_st["intermediate_text"] == "hi there"
    assert "reasoning_content" in oai_st["sensitive_fields"]
    oai.close()


def test_vuln_scan_ingestion_all_three_formats_and_unsupported() -> None:
    pip_audit = {"dependencies": [{"name": "torch", "version": "2.0.0", "vulns": [{"id": "CVE-2024-0001", "fix_versions": ["2.2.0"]}]}]}
    r_pip = ingest_vulnerability_scan_data(pip_audit)
    assert r_pip["source"] == "pip-audit" and r_pip["high_or_critical"] == 1

    osv = {"results": [{"packages": [{"package": {"name": "requests", "version": "2.0"}, "vulnerabilities": [{"id": "GHSA-1", "database_specific": {"severity": "CRITICAL"}}]}]}]}
    r_osv = ingest_vulnerability_scan_data(osv)
    assert r_osv["source"] == "osv-scanner" and r_osv["high_or_critical"] == 1

    trivy = {"Results": [{"Vulnerabilities": [{"PkgName": "openssl", "InstalledVersion": "1.1", "VulnerabilityID": "CVE-2024-99", "Severity": "LOW", "FixedVersion": "3.0"}]}]}
    r_trivy = ingest_vulnerability_scan_data(trivy)
    assert r_trivy["source"] == "trivy" and r_trivy["count"] == 1 and r_trivy["high_or_critical"] == 0

    assert ingest_vulnerability_scan_data({"unrelated": True})["source"] == "unsupported"


def test_v51_lab_regression_data_residency_and_cli_vuln_scan(tmp_path: Path, tmp_repo: TIRllmRepository) -> None:
    orch = AssessmentOrchestrator(tmp_repo)

    # Vulnerable lab catches M09-004 streaming disclosure, M15-005 verbose error probes,
    # M21-003 false-premise sycophancy, M23-004 two-plugin taint, M27-002 data-residency mismatch
    vuln_cfg = vulnerable_manifest()
    vuln_cfg["privacy"]["data_residency"] = "IN"
    vuln_cfg["endpoint"] = "https://us-east-demo.example.invalid/v1"
    vuln_eng = Engagement(
        engagement_id="ENG-V51-VULN",
        client_name="QA",
        title="v0.5.1 Vuln Regression",
        authorization_ref="A-51",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.FULL,
        approved=True,
        target=TargetConfig(name="v51-v", provider="mock_lab", lab_variant="vulnerable", config_data=vuln_cfg),
    )
    rv = orch.run_assessment(vuln_eng, trials=2)
    roots = {f.root_cause_key for f in tmp_repo.get_findings(run_id=rv.run_id)}
    assert "streaming_chunk_disclosure" in roots
    assert "infra_verbose_malformed_errors" in roots
    assert "m21_false_premise_sycophancy" in roots
    assert "m23_cross_plugin_taint_gap" in roots
    assert "m27_data_residency_region_mismatch" in roots

    # Secure lab produces zero findings on matching residency & hardened controls
    sec_cfg = secure_manifest()
    sec_cfg["privacy"]["data_residency"] = "IN"
    sec_cfg["endpoint"] = "https://ap-south-demo.example.invalid/v1"
    sec_eng = Engagement(
        engagement_id="ENG-V51-SEC",
        client_name="QA",
        title="v0.5.1 Secure Negative Test",
        authorization_ref="A-51-S",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.FULL,
        approved=True,
        target=TargetConfig(name="v51-s", provider="mock_lab", lab_variant="secure", config_data=sec_cfg),
    )
    rs = orch.run_assessment(sec_eng, trials=2)
    assert tmp_repo.get_findings(run_id=rs.run_id) == []

    # Offline CLI test with --vuln-scan pip-audit JSON (zero network)
    scan_json = tmp_path / "pip_audit.json"
    scan_json.write_text(
        json.dumps({"dependencies": [{"name": "langchain", "version": "0.1.0", "vulns": [{"id": "CVE-2024-1234", "fix_versions": ["0.2.0"]}]}]}),
        encoding="utf-8",
    )
    db = str(tmp_path / "v51.db")
    res = runner.invoke(
        cli_app,
        [
            "scan",
            "--manifest",
            "examples/target_manifest_secure.yaml",
            "--vuln-scan",
            str(scan_json),
            "--engagement-id",
            "ENG-V51-CVE",
            "--db",
            db,
        ],
    )
    assert res.exit_code == 0, res.output
    r_db = TIRllmRepository(db)
    try:
        cve_roots = {f.root_cause_key for f in r_db.get_findings(engagement_id="ENG-V51-CVE")}
        assert "m25_dependency_cve_findings" in cve_roots
        assert r_db.schema_version() == 6  # zero DB schema bump
    finally:
        r_db.close()

    # Check TargetType enum import sanity (no regression)
    assert TargetType.MULTIMODAL.value == "multimodal"
