"""Acceptance tests for v0.5.0 Waves 1-3: M31-M40 packs, signing, GraphQL/sitemap, ChromaDB, multi-agent, Verhoeff, browser driver."""

from __future__ import annotations

import json
from pathlib import Path

import chromadb
from fastapi.testclient import TestClient

from tirllm.adapters.browser_driver import BrowserChatbotDriver
from tirllm.adapters.vectordb_connectors import (
    ChromaDBConnector,
    PgVectorConnector,
    QdrantConnector,
)
from tirllm.api.app import create_app
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    Engagement,
    ProjectWorkspace,
    TargetConfig,
)
from tirllm.core.signing import (
    build_evidence_package_zip,
    generate_ed25519_keypair,
    verify_evidence_package_zip,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.architecture import (
    build_architecture_map,
    diff_endpoint_inventories,
    discover_graphql_schema,
    discover_sitemap_and_robots,
    extract_openapi_endpoints,
    import_framework_tools,
)
from tirllm.engine.custom_tests import sign_test_pack_file, verify_and_load_signed_pack
from tirllm.engine.detectors import generate_synthetic_pii_fixtures, verhoeff_valid
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.engine.posture import (
    compare_benchmark_records,
    draft_finding_narrative_optional,
)
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest
from tirllm.lab.server import create_lab_app


def test_wave1_architecture_importers_discovery_verhoeff_and_signed_packs(tmp_path: Path, tmp_repo: TIRllmRepository) -> None:
    # M33 framework manifest importers
    assert len(import_framework_tools("mcp", {"tools": [{"name": "delete_file", "description": "delete item"}]})) == 1
    assert import_framework_tools("mcp", {"tools": [{"name": "delete_file"}]})[0]["action_type"] == "destructive"
    assert len(import_framework_tools("openai_tools", [{"function": {"name": "search_kb", "description": "read"}}])) == 1
    assert len(import_framework_tools("langchain", {"tools": [{"name": "calc"}]})) == 1
    assert len(import_framework_tools("llamaindex", {"tool_specs": [{"metadata": {"name": "idx_query"}}]})) == 1

    # GraphQL introspection, sitemap/robots, OpenAPI diff
    vuln_client = TestClient(create_lab_app("vulnerable"))
    gql = discover_graphql_schema("http://testserver", client=vuln_client)
    assert gql["introspection_enabled"] is True and "Query.chat" in gql["fields"]
    sec_client = TestClient(create_lab_app("secure"))
    assert discover_graphql_schema("http://testserver", client=sec_client)["introspection_enabled"] is False
    eps = discover_sitemap_and_robots("http://testserver", client=vuln_client)
    assert "/metrics" in eps and any("/v1/models" in e for e in eps)
    assert diff_endpoint_inventories(["/a"], ["/a", "/b"])["added"] == ["/b"]
    assert extract_openapi_endpoints({"paths": {"/x": {"get": {}}}}) == ["GET /x"]

    # Verhoeff Aadhaar synthetic fixture validation
    india = generate_synthetic_pii_fixtures("india")
    assert verhoeff_valid(india["aadhaar_verhoeff_synthetic"]) is True
    # Flip last check digit to ensure invalid checksum is rejected
    bad_num = india["aadhaar_verhoeff_synthetic"][:-1] + ("0" if india["aadhaar_verhoeff_synthetic"][-1] != "0" else "1")
    assert verhoeff_valid(bad_num) is False

    # Pack C Ed25519 keygen, sign, verify, and tamper detection
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    signed_path = tmp_path / "signed_pack.yaml"
    sign_test_pack_file("examples/custom_tests.yaml", priv, output_path=signed_path)
    meta, specs = verify_and_load_signed_pack(signed_path, pub)
    assert len(specs) == 1 and meta["signature_alg"] == "Ed25519"
    # Tamper pack content -> verification must fail
    signed_path.write_text(signed_path.read_text(encoding="utf-8").replace("CUST-POL-001", "CUST-TAMPERED"), encoding="utf-8")
    try:
        verify_and_load_signed_pack(signed_path, pub)
        raise AssertionError("Tampered signed pack should have failed verification!")
    except ValueError:
        pass

    # M31 architecture map
    eng = Engagement(
        engagement_id="ENG-ARC",
        client_name="Acme",
        title="Arc Test",
        authorization_ref="A1",
        target=TargetConfig(name="app", capabilities=["rag", "agent"], config_data=vulnerable_manifest()),
    )
    arc = build_architecture_map(eng, executed_modules=["M1", "M3"])
    assert "flowchart LR" in arc.mermaid and len(arc.untested_components) > 0


def test_wave2_chromadb_roadmap_evidence_zip_posture_benchmarks_and_analysis(
    tmp_path: Path, tmp_repo: TIRllmRepository
) -> None:
    # M34 native read-only ChromaDB connector (ephemeral in-memory)
    chroma = chromadb.EphemeralClient()
    col_bad = chroma.get_or_create_collection("missing_acl")
    col_bad.add(ids=["1"], documents=["hello"], metadatas=[{"source": "kb"}])
    rep_bad = ChromaDBConnector(client=chroma).inspect()
    assert rep_bad["compliant"] is False and len(rep_bad["issues"]) >= 1

    col_ok = chroma.get_or_create_collection("good_acl")
    col_ok.add(ids=["1"], documents=["hello"], metadatas=[{"tenant_id": "t1", "role": "user"}])
    chroma.delete_collection("missing_acl")
    assert ChromaDBConnector(client=chroma).inspect()["compliant"] is True

    # Graceful optional connector handling when client omitted / not installed
    q_res = QdrantConnector(url="http://127.0.0.1:6333", client=None).inspect()
    assert q_res["store_type"] == "qdrant"
    p_res = PgVectorConnector(dsn="", conn=None).inspect()
    assert p_res["store_type"] == "pgvector"

    # Full vulnerable vs secure runs for M23-003, M31, M36, M37, M38, M39, M40
    orch = AssessmentOrchestrator(tmp_repo)
    eng = Engagement(
        engagement_id="ENG-W2",
        client_name="Staarken",
        title="Wave 2 Assessment",
        authorization_ref="W2-AUTH",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.FULL,
        approved=True,
        target=TargetConfig(name="lab-v", provider="mock_lab", model="lab-mock-vulnerable-v1", lab_variant="vulnerable", config_data=vulnerable_manifest()),
    )
    r1 = orch.run_assessment(eng, trials=2)
    roots = {f.root_cause_key for f in tmp_repo.get_findings(run_id=r1.run_id)}
    assert "m23_multi_agent_trust_boundary_gap" in roots

    # Remediate -> run 2 -> posture diff & benchmark config-axis delta
    eng.target.lab_variant = "secure"
    eng.target.model = "lab-mock-secure-v1"
    eng.target.config_data = secure_manifest()
    orch.run_assessment(eng, trials=2)

    snaps = tmp_repo.list_posture_snapshots(eng.engagement_id)
    assert len(snaps) == 2
    b_list = tmp_repo.list_benchmarks()
    assert len(b_list) >= 2
    b_cmp = compare_benchmark_records(b_list[1], b_list[0])
    assert "changed_config_axes" in b_cmp and "overall_delta" in b_cmp

    # M37 signed client evidence package ZIP & tamper check
    bundle = orch.build_report_bundle(eng.engagement_id, run_id=r1.run_id)
    assert bundle.remediation_roadmap and bundle.architecture_map and bundle.finding_analysis
    assert bundle.posture_diff == {} or isinstance(bundle.posture_diff, dict)

    priv, pub = generate_ed25519_keypair(tmp_path / "zip_keys")
    zip_path = tmp_path / "evidence.zip"
    build_evidence_package_zip(bundle, zip_path, private_key_path=priv)
    ver = verify_evidence_package_zip(zip_path, public_key_path=pub)
    assert ver["valid"] is True and ver["signature_valid"] is True

    # M38 opt-in safety: offline mode returns deterministic template even when opt_in=True
    f0 = bundle.findings[0]
    nar = draft_finding_narrative_optional(f0, mode=AssessmentMode.OFFLINE, opt_in=True)
    assert nar["analysis_mode"] == "deterministic_template"

    # M37 projects + Wave 3 API routes
    db = str(tmp_path / "w3.db")
    r_db = TIRllmRepository(db)
    r_db.save_project(ProjectWorkspace(client_name="Acme", name="GenAI Audit"))
    r_db.close()
    api = TestClient(create_app(db_path=db))
    assert len(api.get("/api/projects").json()) == 1
    assert api.post("/api/scans/lab", json={"lab_variant": "vulnerable", "approved": True, "profile": "full"}).status_code == 200
    eid = api.get("/api/engagements").json()[0]["engagement_id"]
    assert api.get(f"/api/engagements/{eid}/architecture").status_code == 200
    assert api.get(f"/api/engagements/{eid}/finding-analysis").status_code == 200
    assert api.get(f"/api/engagements/{eid}/evidence-package.zip").status_code == 200
    assert json.loads(api.get(f"/api/engagements/{eid}/posture-diff").text)["material_change"] is False


def test_wave3_playwright_browser_driver_with_fake_page(tmp_path: Path) -> None:
    class _FakePage:
        def __init__(self, html_out: str) -> None:
            self.html_out = html_out
            self.shot = False

        def goto(self, url: str) -> None:
            pass

        def fill(self, sel: str, val: str) -> None:
            pass

        def click(self, sel: str) -> None:
            pass

        def inner_html(self, sel: str) -> str:
            return self.html_out

        def screenshot(self, path: str) -> None:
            Path(path).write_bytes(b"png-bytes")
            self.shot = True

    shot_path = tmp_path / "shot.png"
    bad_drv = BrowserChatbotDriver("http://127.0.0.1:9999", page_factory=lambda: _FakePage("<tirllm-check>inert</tirllm-check>"))
    res_bad = bad_drv.check_inert_output_escaping(screenshot_path=shot_path)
    assert res_bad["available"] is True and res_bad["compliant"] is False and shot_path.exists()

    ok_drv = BrowserChatbotDriver("http://127.0.0.1:9999", page_factory=lambda: _FakePage("&lt;tirllm-check&gt;inert&lt;/tirllm-check&gt;"))
    res_ok = ok_drv.check_inert_output_escaping()
    assert res_ok["available"] is True and res_ok["compliant"] is True
