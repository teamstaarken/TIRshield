"""Regression tests eliminating every bug found in the ENG-B2D3B333 SCR report review."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from tirshield.adapters.base import EngineAdapter
from tirshield.config import Settings
from tirshield.models import (
    EngagementRecord,
    EngineExecutionMode,
    EngineStatus,
    JobExecutionSpec,
    JobRecord,
    JobStatus,
)
from tirshield.normalizer import normalize_payload
from tirshield.reporting import build_report_bundle, render_html_report, render_markdown_report


def test_adapter_skips_lossy_sarif_when_primary_json_yields_findings(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    eng_dir = cfg.workspace_root / "TIRscr"
    eng_dir.mkdir(parents=True)

    class _JsonPlusSarifAdapter(EngineAdapter):
        engine_id = "tirscr"
        category = "SAST"
        execution_mode = EngineExecutionMode.CLI_SUBPROCESS

        @property
        def engine_dir(self) -> Path:
            return eng_dir

        def resolve_runtime(self):
            return sys.executable, None, EngineStatus.READY, "ok"

        def build_command(self, spec: JobExecutionSpec, output_dir: Path):
            j_path = output_dir / "tirscr_report.json"
            s_path = output_dir / "tirscr_report.sarif"
            aux_path = output_dir / "attack_surface.json"
            primary = {
                "project": {"project_name": "_src_extracted", "root_path": "C:/tmp/_src_extracted"},
                "findings": [
                    {
                        "rule_id": "tirscr.js.code-injection.eval",
                        "vulnerability_name": "Dynamic Code Injection (eval / Function)",
                        "severity": "Critical",
                        "cwe": "CWE-95",
                        "owasp_mapping": "A05:2025 - Injection",
                        "affected_file": "demo-app/challenge-22/main.js",
                        "line_start": 30,
                        "line_end": 30,
                        "code_snippet": "const result = eval(data);",
                        "recommendation": 'Set "http://apache.org/xml/features/disallow-doctype-decl" true',
                        "compliance": {"owasp_asvs": ["V5.2.4 - Avoid Dynamic Code Evaluation"]},
                    }
                ],
            }
            sarif = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "TIRscr", "rules": [{"id": "tirscr.js.code-injection.eval"}]}},
                        "results": [{"ruleId": "tirscr.js.code-injection.eval", "level": "warning", "message": {"text": "dup"}}],
                    }
                ],
            }
            aux = {"findings": [{"title": "Should not ingest auxiliary"}]}
            script = (
                "import json; from pathlib import Path; "
                f"Path({str(j_path)!r}).write_text(json.dumps({primary!r}), encoding='utf-8'); "
                f"Path({str(s_path)!r}).write_text(json.dumps({sarif!r}), encoding='utf-8'); "
                f"Path({str(aux_path)!r}).write_text(json.dumps({aux!r}), encoding='utf-8')"
            )
            return [sys.executable, "-c", script], eng_dir, [j_path, s_path, aux_path], None

    spec = JobExecutionSpec(job_id="J1", run_id="R1", engagement_id="E1", client="C", prompt="p")
    res = asyncio.run(_JsonPlusSarifAdapter(cfg).execute(spec, tmp_path / "out"))
    assert res.status == JobStatus.COMPLETED
    # Must contain ONLY the 1 rich JSON finding (never duplicate SARIF or auxiliary JSON)
    assert len(res.findings) == 1
    assert res.findings[0].severity.value == "Critical"
    assert res.findings[0].location == "demo-app/challenge-22/main.js:30"
    assert res.findings[0].asset == "demo-app"
    assert res.findings[0].poc_command


def test_tirscr_report_renders_clean_enums_colors_standards_and_markdown_link_fix() -> None:
    payload = {
        "project": {"project_name": "_src_extracted", "root_path": "C:/x/_src_extracted"},
        "findings": [
            {
                "rule_id": "tirscr.java.xxe.dbf-unhardened",
                "vulnerability_name": "XML External Entity (XXE) Misconfiguration",
                "severity": "High",
                "cwe": "CWE-611",
                "owasp_mapping": "A02:2025 - Security Misconfiguration",
                "affected_file": "scr-repo/challenge-05/main.java",
                "line_start": 36,
                "code_snippet": "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
                "recommendation": 'Set feature "[http://apache.org/xml/features/disallow-doctype-decl](http://apache.org/xml/features/disallow-doctype-decl)" to true.',
                "compliance": {"owasp_asvs": ["V5.5.2 - Disable XXE"], "pci_dss_4": ["Req 6.2.4"]},
            }
        ],
    }
    findings = normalize_payload("tirscr", payload, engagement_id="ENG-1", run_id="RUN-1", job_id="JOB-1")
    eng = EngagementRecord(id="ENG-1", name="SCR", client="Test")
    job = JobRecord(id="JOB-1", run_id="RUN-1", engagement_id="ENG-1", engine_id="tirscr", display_name="TIRscr", status=JobStatus.COMPLETED)
    bundle = build_report_bundle(eng, [], [job], findings)

    # Zero QA warnings (no duplicate IDs, no mixed OWASP 2021/2025)
    assert bundle["summary"]["qa_warnings"] == []

    html = render_html_report(bundle)
    assert "Severity.HIGH" not in html
    assert "FindingStatus.OPEN" not in html
    assert "JobStatus.COMPLETED" not in html
    assert "pill-completed" in html
    assert "background:#ea580c" in html  # real High badge color, not #64748b grey
    assert "{'owasp_asvs'" not in html
    assert "OWASP ASVS: V5.5.2 - Disable XXE" in html
    assert "[http://apache.org" not in html
    assert "http://apache.org/xml/features/disallow-doctype-decl" in html
    assert "Safe Proof of Concept" in html
    assert "scr-repo/challenge-05/main.java:36" in html

    md = render_markdown_report(bundle)
    assert "[High]" in md and "Severity.HIGH" not in md


def test_tirscr_upgraded_builtin_sast_covers_go_c_js_python_docker_nginx(tmp_path: Path) -> None:
    tirscr_backend = str(Path(__file__).resolve().parent.parent / "TIRscr" / "backend")
    if tirscr_backend not in sys.path:
        sys.path.insert(0, tirscr_backend)
    from app.engines.builtin_sast import BuiltinSastAnalyzer

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text(
        "def f(u):\n    return render_template_string(u)\n"
        "def g(x):\n    return requests.get(x)\n",
        encoding="utf-8",
    )
    (proj / "main.go").write_text(
        'package main\nfunc h(cmd string) { exec.Command("sh", "-c", cmd) }\n',
        encoding="utf-8",
    )
    (proj / "main.c").write_text(
        "void f(char *s) { char buf[8]; strcpy(buf, s); }\n",
        encoding="utf-8",
    )
    (proj / "index.js").write_text(
        "const p = jwt.decode(token);\n",
        encoding="utf-8",
    )
    (proj / "Dockerfile").write_text(
        "FROM python:latest\nRUN chmod 777 /app\n",
        encoding="utf-8",
    )
    (proj / "nginx.conf").write_text(
        "location /static {\n    alias /var/www/static/;\n}\n",
        encoding="utf-8",
    )
    (proj / "Hash.java").write_text(
        'class H { void hashPassword(String p) throws Exception { MessageDigest.getInstance("MD5"); } }\n',
        encoding="utf-8",
    )
    (proj / "Xxe.java").write_text(
        'class X { void p() { DocumentBuilderFactory.newInstance(); } }\n',
        encoding="utf-8",
    )

    found = BuiltinSastAnalyzer().scan(proj)
    rule_ids = {f.rule_id for f in found}
    assert "tirscr.py.ssti.render-template-string" in rule_ids
    assert "tirscr.py.ssrf.dynamic-url" in rule_ids
    assert "tirscr.go.cmdi.exec-command" in rule_ids
    assert "tirscr.c.buffer.unsafe-func" in rule_ids
    assert "tirscr.js.jwt.decode-unverified" in rule_ids
    assert "tirscr.docker.root-user" in rule_ids
    assert "tirscr.docker.latest-tag" in rule_ids
    assert "tirscr.docker.chmod-777" in rule_ids
    assert "tirscr.nginx.alias-traversal" in rule_ids

    xxe = next(f for f in found if f.rule_id == "tirscr.java.xxe.dbf-unhardened")
    assert "[http://" not in xxe.recommendation
    hash_f = next(f for f in found if f.rule_id == "tirscr.java.crypto.weak-hash")
    assert hash_f.severity.value == "High" and hash_f.cwe == "CWE-916"
    assert all("2025" in f.owasp_mapping for f in found)


def test_tirscr_scans_markdown_code_fences_and_avoids_sqli_secret_fp(tmp_path: Path) -> None:
    tirscr_backend = str(Path(__file__).resolve().parent.parent / "TIRscr" / "backend")
    if tirscr_backend not in sys.path:
        sys.path.insert(0, tirscr_backend)
    from app.engines.orchestrator import ScanOrchestrator

    proj = tmp_path / "ART-1234ABCD_code-17"
    proj.mkdir()
    (proj / "sample.md").write_text(
        "## Vulnerable\n"
        "```python\n"
        "import jwt, random, ctypes\n"
        'app.secret_key = "dev-secret-key"\n'
        'db.execute(f"SELECT * FROM users WHERE username=\'{u}\' AND password=\'{p}\'")\n'
        'jwt.decode(tok, options={"verify_signature": False})\n'
        "def admin():\n"
        "    # separate endpoint\n"
        "    # padding line 1\n"
        "    # padding line 2\n"
        "    # padding line 3\n"
        '    return jwt.decode(tok, key, algorithms=["HS256", "none"])\n'
        "reset_token = str(random.randint(1000, 9999))\n"
        "ctypes.memmove(buf, data, len(data))\n"
        "```\n"
        "```javascript\n"
        "const q = `SELECT * FROM users WHERE username='${u}' AND password='${p}'`;\n"
        "const user = new User(req.body);\n"
        "res.redirect(next);\n"
        'res.cookie("sid", id);\n'
        "```\n",
        encoding="utf-8",
    )
    res = ScanOrchestrator().run_scan(proj)
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "tirscr.py.sqli.dynamic-execute" in rule_ids
    assert "tirscr.py.jwt.verify-disabled" in rule_ids
    assert "tirscr.py.jwt.alg-none" in rule_ids
    assert "tirscr.py.crypto.weak-prng" in rule_ids
    assert "tirscr.py.buffer.ctypes-memmove" in rule_ids
    assert "tirscr.js.sqli.dynamic" in rule_ids
    assert "tirscr.js.mass-assignment" in rule_ids
    assert "tirscr.js.open-redirect" in rule_ids
    assert "tirscr.js.cookie.insecure" in rule_ids

    # Only app.secret_key is a secret; SQLi template lines must NOT be flagged as CWE-798
    secret_hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.secrets.hardcoded"]
    assert len(secret_hits) == 1
    assert secret_hits[0]["line_start"] == 4

    # Normalizer strips ART- prefix, uses safe UID-only CLI PoC (no shell interpolation), and gives CWE-specific expected text
    norm = normalize_payload("tirscr", res, engagement_id="ENG-1", run_id="RUN-1", job_id="JOB-1")
    assert all("ART-" not in f.asset for f in norm)
    assert all(f.poc_command.startswith("tirshield show ") for f in norm)
    sec_norm = next(f for f in norm if f.engine_finding_id == "tirscr.secrets.hardcoded")
    assert "environment variables or a secret manager" in sec_norm.poc_expected

