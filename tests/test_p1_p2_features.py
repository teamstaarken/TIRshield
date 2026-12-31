"""Tests for P1 (Release 1.1) and P2 (Release 1.2+) features across TIRscr and TIRshield."""

from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path

from tirshield.models import EngagementRecord
from tirshield.normalizer import normalize_payload
from tirshield.reporting import build_report_bundle, render_html_report
from tirshield.signing import sign_digest, verify_signature


def _load_tirscr_backend() -> None:
    p = str(Path(__file__).resolve().parent.parent / "TIRscr" / "backend")
    if p not in sys.path:
        sys.path.insert(0, p)


def test_p1_solution_excluded_doc_snippet_tagged_and_taint_paths(tmp_path: Path) -> None:
    _load_tirscr_backend()
    from app.engines.orchestrator import ScanOptions, ScanOrchestrator

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "solution.md").write_text('```python\napi_key = "SHOULD_BE_EXCLUDED_99999"\n```\n', encoding="utf-8")
    (proj / "guide.md").write_text('```python\nfrom lxml import etree\ndef p(x):\n    parser = etree.XMLParser(resolve_entities=True)\n    return etree.fromstring(x, parser)\n```\n', encoding="utf-8")
    (proj / "xproc.py").write_text(
        "import os\n"
        "def run_cmd(cmd):\n"
        "    os.system(cmd)\n"
        "def endpoint(request):\n"
        "    c = request.args.get('c')\n"
        "    run_cmd(c)\n",
        encoding="utf-8",
    )

    res = ScanOrchestrator().run_scan(proj, options=ScanOptions(offline_mode=True, exclude_solutions=True))
    assert not any(f["affected_file"] == "solution.md" for f in res["findings"])
    assert "solution.md" in res["scope_metadata"]["excluded_solution_files"]

    doc_hits = [f for f in res["findings"] if f["affected_file"] == "guide.md"]
    assert doc_hits and all(f["artifact_kind"] == "doc_snippet" for f in doc_hits)
    assert any(f["rule_id"] == "tirscr.py.xxe.xmlparser-entities" for f in doc_hits)

    taint_hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.py.cmdi.taint-flow"]
    assert len(taint_hits) == 1
    assert "xproc.py:5" in taint_hits[0]["source_to_sink"]
    assert "xproc.py:3" in taint_hits[0]["source_to_sink"]
    assert "->" in taint_hits[0]["source_to_sink"]

    # 100% CVSS 4.0 vector coverage
    assert all(str(f.get("cvss_vector") or "").startswith("CVSS:4.0/") for f in res["findings"])
    assert all(f.get("cvss_score") is not None for f in res["findings"])


def test_p2_k8s_terraform_llm_excessive_agency_and_2025_owasp(tmp_path: Path) -> None:
    _load_tirscr_backend()
    from app.engines.cicd_ai_analyzer import CicdAiAnalyzer

    proj = tmp_path / "infra"
    proj.mkdir()
    (proj / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n  - name: a\n    securityContext:\n      privileged: true\n      runAsUser: 0\n",
        encoding="utf-8",
    )
    (proj / "main.tf").write_text(
        'resource "aws_security_group" "s" {\n  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n  storage_encrypted = false\n}\n',
        encoding="utf-8",
    )
    (proj / "agent.py").write_text("agent = init(allow_dangerous_tools=True)\n", encoding="utf-8")

    found = CicdAiAnalyzer().scan(proj)
    rids = {f.rule_id for f in found}
    assert "staarken.k8s.privileged-container" in rids
    assert "staarken.k8s.host-network" in rids
    assert "staarken.k8s.run-as-root" in rids
    assert "staarken.tf.open-ingress-cidr" in rids
    assert "staarken.tf.publicly-accessible" in rids
    assert "staarken.tf.encryption-disabled" in rids
    assert "staarken.ai.llm.excessive-agency" in rids
    assert all("2021" not in f.owasp_mapping for f in found)


def test_p2_safe_opt_in_dynamic_confirm_loopback_and_guard() -> None:
    _load_tirscr_backend()
    from app.engines.dynamic_confirm import confirm_findings_safely
    from app.schemas.finding import Finding, Severity, ValidationStatus

    # Non-loopback host without allowlist MUST be refused
    f_ext = Finding(
        finding_id="F1", vulnerability_name="Open Redirect", severity=Severity.MEDIUM,
        cwe="CWE-601", owasp_mapping="A01:2025", affected_file="app.py", line_start=1, line_end=1,
        code_snippet="redirect(url)", description="d", impact="i", attack_scenario="s", recommendation="r",
        rule_id="tirscr.py.open-redirect.taint-flow",
    )
    _, logs_blk = confirm_findings_safely([f_ext], "https://external.example.com")
    assert "skipped" in logs_blk[0]
    assert f_ext.validation_status == ValidationStatus.POTENTIAL

    # Loopback mock server emitting open redirect promotes Potential -> Confirmed with evidence
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/tirscr-probe")
            self.end_headers()

        def log_message(self, format, *args):  # noqa: A002
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        updated, logs_ok = confirm_findings_safely([f_ext], f"http://127.0.0.1:{port}")
        assert updated[0].validation_status == ValidationStatus.CONFIRMED
        assert "[Dynamic Confirm]" in updated[0].code_snippet
        assert "1 finding(s) promoted" in logs_ok[0]
    finally:
        srv.shutdown()
        srv.server_close()


def test_p2_hmac_signing_and_html_front_matter_toc_filters(monkeypatch) -> None:
    # Unsigned by default when env key absent
    monkeypatch.delenv("TIRSHIELD_SIGNING_KEY", raising=False)
    eng = EngagementRecord(id="E-UX", name="UX Demo", client="Client")
    norm = normalize_payload(
        "tirscr",
        {
            "project": {"project_name": "code-17"},
            "findings": [
                {
                    "rule_id": "tirscr.py.xxe.xmlparser-entities",
                    "vulnerability_name": "XXE Enabled via resolve_entities=True",
                    "severity": "High",
                    "cwe": "CWE-611",
                    "cvss_score": 8.2,
                    "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
                    "artifact_kind": "doc_snippet",
                    "affected_file": "code-10.md",
                    "line_start": 10,
                    "code_snippet": "etree.XMLParser(resolve_entities=True)",
                    "remediation": "Disable entity resolution.",
                    "remediation_example": "etree.XMLParser(resolve_entities=False, no_network=True)",
                }
            ],
        },
        engagement_id="E-UX", run_id="R1", job_id="J1",
    )
    b_unsigned = build_report_bundle(eng, [], [], norm)
    assert b_unsigned["signature"]["signed"] is False

    # Signed when TIRSHIELD_SIGNING_KEY is configured
    monkeypatch.setenv("TIRSHIELD_SIGNING_KEY", "test-signing-key-2026")
    b_signed = build_report_bundle(eng, [], [], norm)
    assert b_signed["signature"]["signed"] is True
    assert b_signed["signature"]["algorithm"] == "HMAC-SHA256"
    assert verify_signature(b_signed, "test-signing-key-2026") is True
    assert verify_signature(b_signed, "wrong-key") is False

    html_doc = render_html_report(b_signed)
    assert "Executive Summary, Scope &amp; Methodology" in html_doc
    assert "Findings Summary Table (1)" in html_doc
    assert "href='#finding-1'" in html_doc
    assert "id=\"fltSev\"" in html_doc and "id=\"fltStatus\"" in html_doc and "id=\"fltSearch\"" in html_doc
    assert "script-src 'sha256-" in html_doc
    assert "Snippet / Doc" in html_doc
    assert "Archive / Project:" in html_doc
    assert "CVSS:4.0/" in html_doc
    assert "Before / After Remediation Example:" in html_doc
    assert "Target SLA Date:" in html_doc
    assert "Signed (HMAC-SHA256" in html_doc
    # Confirm sign_digest directly
    assert sign_digest("abc", "k")["signed"] is True
