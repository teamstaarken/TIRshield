"""Curated QA-01..QA-20 regression corpus for TIRscr P0/P1 quality specification."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.engines.builtin_sast import BuiltinSastAnalyzer
from app.engines.orchestrator import ScanOrchestrator
from app.engines.secret_classifier import classify_secret_line
from app.schemas.finding import Confidence, Finding, Severity, ValidationStatus
from app.services.sarif_merge import compute_fingerprint, correlate_and_deduplicate


def _scan_single(tmp_path: Path, filename: str, content: str) -> dict:
    proj = tmp_path / "proj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / filename).write_text(content, encoding="utf-8")
    return ScanOrchestrator().run_scan(proj)


def test_qa01_hardcoded_api_key_detected_and_redacted(tmp_path: Path) -> None:
    secret_val = "Zx9vQpLmK2rTn8wYb4cJf7Hs"
    res = _scan_single(tmp_path, "config.py", f'api_key = "{secret_val}"\n')
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.secrets.hardcoded"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "High"
    assert hits[0]["confidence"] == "High"
    assert hits[0]["validation_status"] in {"Potential", "Confirmed"}
    # Zero plaintext leakage (100% redaction)
    assert secret_val not in hits[0]["code_snippet"]
    assert "***REDACTED***" in hits[0]["code_snippet"]


def test_qa02_env_var_api_key_not_flagged(tmp_path: Path) -> None:
    code = (
        "import os\n"
        'api_key = os.environ.get("API_KEY")\n'
        'db_password = os.getenv("DB_PASSWORD")\n'
        'secret_key = vault_client.get_secret_value("vault://prod/app")\n'
    )
    res = _scan_single(tmp_path, "config.py", code)
    assert [f for f in res["findings"] if f["rule_id"] == "tirscr.secrets.hardcoded"] == []


def test_qa03_sql_password_var_not_flagged_as_secret(tmp_path: Path) -> None:
    code = (
        'def auth(cursor, username, password):\n'
        '    q = f"SELECT id FROM users WHERE username=\'{username}\' AND password=\'{password}\'"\n'
        '    cursor.execute(q)\n'
    )
    res = _scan_single(tmp_path, "auth.py", code)
    assert [f for f in res["findings"] if f["rule_id"] == "tirscr.secrets.hardcoded"] == []


def test_qa04_sqli_string_concat_detected(tmp_path: Path) -> None:
    code = (
        "def find(cursor, request):\n"
        "    user = request.args.get('u')\n"
        '    cursor.execute("SELECT * FROM users WHERE name = \'" + user + "\'")\n'
    )
    res = _scan_single(tmp_path, "vuln.py", code)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.py.sqli.dynamic-execute"]
    assert len(hits) == 1
    assert hits[0]["validation_status"] == "Confirmed"
    assert hits[0]["severity_rationale"]


def test_qa05_parameterized_sql_not_flagged(tmp_path: Path) -> None:
    code = (
        "def find(cursor, user):\n"
        '    cursor.execute("SELECT * FROM users WHERE name = %s", (user,))\n'
    )
    res = _scan_single(tmp_path, "safe_sql.py", code)
    assert [f for f in res["findings"] if "sqli" in (f.get("rule_id") or "")] == []


def test_qa06_js_eval_attacker_input_detected(tmp_path: Path) -> None:
    res = _scan_single(tmp_path, "calc.js", "function run(req) { return eval(req.query.expr); }\n")
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.js.code-injection.eval"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "Critical"
    assert hits[0]["source_to_sink"]


def test_qa07_js_eval_static_literal_downgraded(tmp_path: Path) -> None:
    res = _scan_single(tmp_path, "static.js", 'const x = eval("2 + 2");\n')
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.js.code-injection.eval"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "Low"
    assert hits[0]["validation_status"] == "Requires Review"


def test_qa08_js_jwt_decode_auth_decision_high(tmp_path: Path) -> None:
    code = (
        "function guard(req, res, next) {\n"
        "  const payload = jwt.decode(req.headers.authorization);\n"
        "  if (payload && payload.role === 'admin') return next();\n"
        "}\n"
    )
    res = _scan_single(tmp_path, "auth.js", code)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.js.jwt.decode-unverified"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "High"
    assert hits[0]["validation_status"] == "Potential"


def test_qa09_js_jwt_decode_display_only_low_review(tmp_path: Path) -> None:
    code = (
        "function showBanner(token) {\n"
        "  const info = jwt.decode(token);\n"
        "  return info.displayName;\n"
        "}\n"
    )
    res = _scan_single(tmp_path, "ui.js", code)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.js.jwt.decode-unverified"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "Low"
    assert hits[0]["validation_status"] == "Requires Review"


def test_qa10_go_cmdi_attacker_input_detected(tmp_path: Path) -> None:
    code = 'package main\nfunc h(w http.ResponseWriter, r *http.Request) { exec.Command("sh", "-c", r.URL.Query().Get("c")) }\n'
    res = _scan_single(tmp_path, "cmd.go", code)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.go.cmdi.exec-command"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "High"


def test_qa11_go_cmdi_controlled_args_not_flagged(tmp_path: Path) -> None:
    code = (
        "package main\n"
        "func runTool(bin string, arg string) {\n"
        "  switch bin {\n"
        '  case "/usr/bin/ls":\n'
        "    exec.Command(bin, arg)\n"
        "  }\n"
        "}\n"
    )
    res = _scan_single(tmp_path, "safe_cmd.go", code)
    assert [f for f in res["findings"] if f["rule_id"] == "tirscr.go.cmdi.exec-command"] == []


def test_qa12_go_reflected_xss_detected(tmp_path: Path) -> None:
    code = 'package main\nfunc h(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "<h1>%s</h1>", r.URL.Query().Get("q")) }\n'
    res = _scan_single(tmp_path, "xss.go", code)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.go.xss.reflected"]
    assert len(hits) == 1
    assert hits[0]["cwe"] == "CWE-79"


def test_qa13_go_escaped_html_not_flagged(tmp_path: Path) -> None:
    code = 'package main\nfunc h(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.URL.Query().Get("q"))) }\n'
    res = _scan_single(tmp_path, "safe_xss.go", code)
    assert [f for f in res["findings"] if f["rule_id"] == "tirscr.go.xss.reflected"] == []


def test_qa14_java_xxe_unhardened_detected(tmp_path: Path) -> None:
    code = "class P { void parse() { DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); } }\n"
    res = _scan_single(tmp_path, "Xml.java", code)
    assert any(f["rule_id"] == "tirscr.java.xxe.dbf-unhardened" for f in res["findings"])


def test_qa15_java_xxe_hardened_not_flagged(tmp_path: Path) -> None:
    code = (
        "class SafeXml {\n"
        "  void parse() throws Exception {\n"
        "    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
        '    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        "    dbf.setExpandEntityReferences(false);\n"
        "  }\n"
        "}\n"
    )
    res = _scan_single(tmp_path, "SafeXml.java", code)
    assert not any(f["rule_id"] == "tirscr.java.xxe.dbf-unhardened" for f in res["findings"])


def test_qa16_dockerfile_final_stage_root_detected(tmp_path: Path) -> None:
    df = "FROM python:3.12-slim AS builder\nUSER 1000\nFROM python:3.12-slim\nCMD [\"python\", \"app.py\"]\n"
    res = _scan_single(tmp_path, "Dockerfile", df)
    hits = [f for f in res["findings"] if f["rule_id"] == "tirscr.docker.root-user"]
    assert len(hits) == 1
    assert hits[0]["line_start"] == 3


def test_qa17_dockerfile_multistage_nonroot_final_not_flagged(tmp_path: Path) -> None:
    df = (
        "FROM python:3.12-slim AS builder\n"
        "RUN pip install flask\n"
        "FROM python:3.12-slim AS runtime\n"
        "RUN useradd -m -u 10001 appuser\n"
        "USER 10001\n"
        'CMD ["python", "app.py"]\n'
    )
    res = _scan_single(tmp_path, "Dockerfile", df)
    assert [f for f in res["findings"] if f["rule_id"] == "tirscr.docker.root-user"] == []


def test_qa18_python_ssrf_dynamic_url_detected_and_guard_downgraded(tmp_path: Path) -> None:
    vuln = "import requests\ndef fetch(request):\n    return requests.get(request.args.get('url'))\n"
    res_v = _scan_single(tmp_path / "v", "ssrf.py", vuln)
    hits_v = [f for f in res_v["findings"] if f["rule_id"] == "tirscr.py.ssrf.dynamic-url"]
    assert len(hits_v) == 1 and hits_v[0]["severity"] == "High"

    guarded = (
        "import requests, ipaddress\n"
        "ALLOWED_HOSTS = {'api.example.com'}\n"
        "def fetch(url, host, ip):\n"
        "    if host not in ALLOWED_HOSTS or ipaddress.ip_address(ip).is_private:\n"
        "        raise ValueError('blocked')\n"
        "    return requests.get(url)\n"
    )
    res_g = _scan_single(tmp_path / "g", "ssrf_safe.py", guarded)
    hits_g = [f for f in res_g["findings"] if f["rule_id"] == "tirscr.py.ssrf.dynamic-url"]
    assert len(hits_g) == 1
    assert hits_g[0]["severity"] == "Low"
    assert hits_g[0]["validation_status"] == "Requires Review"


def test_qa19_duplicate_fingerprint_deduplicated() -> None:
    f1 = Finding(
        finding_id="F1", vulnerability_name="Eval", severity=Severity.HIGH, cwe="CWE-95",
        owasp_mapping="A05:2025", affected_file="app/a.js", line_start=12, line_end=12,
        code_snippet="eval(req.body.x);", description="d", impact="i", attack_scenario="s",
        recommendation="r", rule_id="tirscr.js.code-injection.eval", source_engine="TIRscr-SAST",
    )
    f2 = f1.model_copy(update={"finding_id": "F2", "source_engine": "Opengrep", "severity": Severity.CRITICAL})
    assert compute_fingerprint(f1) == compute_fingerprint(f2)
    merged, stats = correlate_and_deduplicate([f1, f2])
    assert len(merged) == 1
    assert merged[0].severity == Severity.CRITICAL
    assert stats["raw_count"] == 2
    assert stats["unique_instances"] == 1
    assert stats["merged_count"] == 1
    assert stats["excluded_records"][0]["reason"] == "exact_fingerprint"


def test_qa20_same_rule_different_locations_retained() -> None:
    f1 = Finding(
        finding_id="F1", vulnerability_name="Eval", severity=Severity.CRITICAL, cwe="CWE-95",
        owasp_mapping="A05:2025", affected_file="app/a.js", line_start=12, line_end=12,
        code_snippet="eval(req.body.a);", description="d", impact="i", attack_scenario="s",
        recommendation="r", rule_id="tirscr.js.code-injection.eval",
    )
    f2 = f1.model_copy(update={"finding_id": "F2", "affected_file": "app/b.js", "line_start": 40, "line_end": 40, "code_snippet": "eval(req.body.b);"})
    merged, stats = correlate_and_deduplicate([f1, f2])
    assert len(merged) == 2
    assert stats["raw_count"] == 2
    assert stats["unique_instances"] == 2
    assert stats["consolidated_groups"] == 1
    assert stats["merged_count"] == 0


def test_secret_placeholder_and_nginx_safe_vs_unsafe(tmp_path: Path) -> None:
    cls_ph = classify_secret_line('api_key = "YOUR_API_KEY_HERE"', "config.py")
    assert cls_ph is not None
    assert cls_ph.classification == "placeholder_value"
    assert cls_ph.severity == Severity.LOW
    assert cls_ph.confidence == Confidence.LOW
    assert cls_ph.validation_status == ValidationStatus.REQUIRES_REVIEW

    assert classify_secret_line('password = process.env.DB_PASS', "app.js") is None
    assert classify_secret_line('password = os.getenv("PWD")', "app.py") is None

    proj = tmp_path / "nginx_proj"
    proj.mkdir()
    (proj / "safe-nginx.conf").write_text(
        "location /static/ {\n    alias /var/www/static/;\n}\n"
        "return 301 https://$server_name$request_uri;\n",
        encoding="utf-8",
    )
    (proj / "vuln-nginx.conf").write_text(
        "location /static {\n    alias /var/www/static/;\n}\n"
        "add_header X-Echo $arg_foo;\n",
        encoding="utf-8",
    )
    hits = BuiltinSastAnalyzer().scan(proj)
    assert [h for h in hits if h.affected_file == "safe-nginx.conf"] == []
    vuln_rules = {h.rule_id for h in hits if h.affected_file == "vuln-nginx.conf"}
    assert "tirscr.nginx.alias-traversal" in vuln_rules
    assert "tirscr.nginx.crlf-var" in vuln_rules
