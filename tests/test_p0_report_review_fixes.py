"""Regression tests covering all 7 P0 defects, HTML/CSP escaping, and compliance fixes from the ENG-532EAACB report review."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from tirshield.models import EngagementRecord, JobRecord, JobStatus, UnifiedFinding
from tirshield.normalizer import _make_finding, consolidate_findings_by_rule, normalize_payload
from tirshield.reporting import build_report_bundle, render_html_report
from tirshield.security import redact_secrets


def _load_tirscr_backend() -> None:
    p = str(Path(__file__).resolve().parent.parent / "TIRscr" / "backend")
    if p not in sys.path:
        sys.path.insert(0, p)


def test_p0_1_redaction_preserves_valid_code_and_fix_examples() -> None:
    # Code expressions, comparisons, and SQL placeholders MUST remain intact
    assert redact_secrets('token = request.headers.get("Authorization")') == 'token = request.headers.get("Authorization")'
    assert redact_secrets("if [[ $SECURE_PASSWORD == $1 ]]; then") == "if [[ $SECURE_PASSWORD == $1 ]]; then"
    assert redact_secrets("SELECT * FROM users WHERE password=?") == "SELECT * FROM users WHERE password=?"
    assert redact_secrets("SELECT * FROM users WHERE password=%s") == "SELECT * FROM users WHERE password=%s"
    assert redact_secrets('password = os.environ.get("DB_PASS")') == 'password = os.environ.get("DB_PASS")'
    assert redact_secrets("token = raw_token") == "token = raw_token"

    # Real hardcoded secrets MUST still be redacted cleanly with valid syntax
    assert redact_secrets('PASSWORD = "SuperAdmin@123"') == 'PASSWORD = "[REDACTED]"'
    assert redact_secrets("api_key: 'live_secret_value'") == "api_key: '[REDACTED]'"
    assert redact_secrets("db_password=S3cr3t!123") == "db_password=[REDACTED]"

    # Fix examples are never passed through redact_secrets
    f = _make_finding(
        engagement_id="E1",
        run_id="R1",
        job_id="J1",
        engine_id="tirscr",
        engine_finding_id="tirscr.py.sqli.dynamic-execute",
        title="SQLi",
        severity="Critical",
        remediation_example='cursor.execute("SELECT * FROM users WHERE password=?", (pw,))',
    )
    assert f.remediation_example == 'cursor.execute("SELECT * FROM users WHERE password=?", (pw,))'


def test_p0_2_reconciliation_and_title_location_parity(tmp_path: Path) -> None:
    # Job 1 has reconciliation JSON (26 raw), Job 2 has NO JSON on disk (52 unique)
    j1_json = tmp_path / "j1.json"
    j1_json.write_text(json.dumps({"reconciliation": {"raw_before_suppression": 26, "merged_count": 0, "suppressed_count": 0}}), encoding="utf-8")

    j1 = JobRecord(id="J1", run_id="R1", engagement_id="E1", engine_id="tirscr", display_name="TIRscr", status=JobStatus.COMPLETED, report_paths=[str(j1_json)])
    j2 = JobRecord(id="J2", run_id="R2", engagement_id="E1", engine_id="tirscr", display_name="TIRscr", status=JobStatus.COMPLETED, report_paths=[])

    findings: list[UnifiedFinding] = []
    for i in range(52):
        findings.append(
            _make_finding(
                engagement_id="E1", run_id="R2", job_id="J2", engine_id="tirscr",
                engine_finding_id="tirscr.docker.root-user", title="Dockerfile Final Runtime Stage Runs as Root",
                severity="Medium", status="Potential", asset="repo", location=f"svc-{i}/Dockerfile:1",
            )
        )
    for i in range(26):
        findings.append(
            _make_finding(
                engagement_id="E1", run_id="R1", job_id="J1", engine_id="tirscr",
                engine_finding_id="tirscr.secrets.hardcoded", title="Hardcoded Password / Secret Assignment",
                severity="Medium", status="Potential", asset="code-17", location=f"code-{i}.md:5",
                affected_locations=[f"code-{i}.md:5", f"code-{i}.md:6"] if i == 0 else [f"code-{i}.md:5"],
            )
        )
    # Safe variant must stay separate from vulnerable files
    findings.append(
        _make_finding(
            engagement_id="E1", run_id="R2", job_id="J2", engine_id="tirscr",
            engine_finding_id="tirscr.secrets.hardcoded", title="Hardcoded Password / Secret Assignment",
            severity="Medium", status="Potential", asset="repo", location="challenge-26/safe.js:11",
        )
    )

    eng = EngagementRecord(id="E1", name="Multi-Run", client="Acme")
    bundle = build_report_bundle(eng, [], [j1, j2], findings)
    r = bundle["summary"]["reconciliation"]
    assert r["raw_detection_events"] >= r["unique_instances"] >= r["consolidated_groups"]
    assert r["unique_instances"] == 79
    assert r["raw_detection_events"] == 79

    # Title occurrence count MUST equal affected_locations length for every grouped TIRscr finding
    for gf in bundle["findings"]:
        m = re.search(r"\((\d+)\s+occurrences\)$", gf["title"])
        if m:
            assert int(m.group(1)) == len(gf["affected_locations"])
    # safe.js must not merge into non-safe secrets group
    sec_groups = [gf for gf in bundle["findings"] if gf["engine_finding_id"] == "tirscr.secrets.hardcoded"]
    assert len(sec_groups) == 2
    assert any("safe.js" in str(x) for x in sec_groups[1]["affected_locations"]) or any("safe.js" in str(x) for x in sec_groups[0]["affected_locations"])


def test_p0_3_4_5_and_alpine_compliance_rules(tmp_path: Path) -> None:
    _load_tirscr_backend()
    from app.engines.builtin_sast import _REMEDIATION_EXAMPLES, BuiltinSastAnalyzer
    from app.services.compliance import map_cwe_to_compliance

    # P0 #3: Challenge 12 Bash glob-pattern auth bypass rated High (CWE-287)
    sh_dir = tmp_path / "sh_proj"
    sh_dir.mkdir()
    (sh_dir / "validate_password.sh").write_text(
        '#!/bin/bash\nSECURE_PASSWORD="dummy"\nif [[ $SECURE_PASSWORD == $1 ]]; then\n  echo "true"\nfi\n',
        encoding="utf-8",
    )
    hits = BuiltinSastAnalyzer().scan(sh_dir)
    glob_hits = [h for h in hits if h.rule_id == "tirscr.sh.glob-password-bypass"]
    assert len(glob_hits) == 1
    assert glob_hits[0].severity.value == "High"
    assert glob_hits[0].cwe == "CWE-287"
    assert '[[ "$1" == "$SECURE_PASSWORD" ]]' in glob_hits[0].recommendation
    assert not any(h.rule_id == "tirscr.sh.unquoted-var-test" for h in hits)

    # P0 #4: Go XSS example uses html/template without html.EscapeString double-escaping
    go_ex = _REMEDIATION_EXAMPLES["tirscr.go.xss.reflected"]
    assert "html/template" in go_ex and 'tmpl.Execute(w, userInput)' in go_ex
    assert "tmpl.Execute(w, html.EscapeString" not in go_ex

    # P0 #5: Python path traversal examples never rely on assert
    for rid in ("tirscr.py.path-traversal.dynamic-file", "tirscr.py.path-traversal.file-write-delete"):
        ex = _REMEDIATION_EXAMPLES[rid]
        assert "assert " not in ex
        assert "raise ValueError" in ex

    # P1 quick win: Dockerfile Alpine variant included
    assert "adduser -D" in _REMEDIATION_EXAMPLES["tirscr.docker.root-user"]

    # Compliance framework versions & DPDP split & PCI 8.6.2
    comp_798 = map_cwe_to_compliance("CWE-798")
    assert "owasp_asvs_v4_0_3" in comp_798
    assert "owasp_masvs" not in comp_798
    assert any("Req 8.6.2" in x for x in comp_798["pci_dss_4"])
    assert not any("Req 3.6.1" in x for x in comp_798["pci_dss_4"])
    comp_89 = map_cwe_to_compliance("CWE-89")
    assert any("DPDP Act, 2023" in x and "DPDP Rules, 2025" in x for x in comp_89["dpdp_india"])


def test_p0_6_7_hostile_filename_poc_once_html_escape_and_csp() -> None:
    hostile_file = "$(id);<script>alert(1)</script>.py"
    payload = {
        "project": {"project_name": "evil-repo"},
        "findings": [
            {
                "rule_id": "tirscr.py.code-injection.eval-exec",
                "vulnerability_name": "Eval Injection",
                "severity": "Critical",
                "cwe": "CWE-95",
                "affected_file": hostile_file,
                "line_start": 3,
                "code_snippet": "eval('<script>alert(1)</script>')",
                "remediation": "Avoid eval",
            }
        ],
    }
    norm = normalize_payload("tirscr", payload, engagement_id="E1", run_id="R1", job_id="J1")
    assert len(norm) == 1
    cmd = norm[0].poc_command
    assert re.fullmatch(r"tirshield show [0-9a-f]{24}", cmd)
    assert "$(id)" not in cmd and "<script>" not in cmd
    assert norm[0].reproduction_sequence == []

    eng = EngagementRecord(id="E1", name='Test <img src=x onerror=alert(1)>', client='Evil "Client" <script>alert(2)</script>')
    bundle = build_report_bundle(eng, [], [], norm)
    html_doc = render_html_report(bundle)

    # P0 #7: PoC command printed exactly ONCE
    assert html_doc.count(cmd) == 1
    # CSP meta tag present
    assert 'http-equiv="Content-Security-Policy"' in html_doc
    # Hostile HTML payloads escaped everywhere
    assert "<script>alert(1)</script>" not in html_doc
    assert "<script>alert(2)</script>" not in html_doc
    assert "<img src=x onerror=alert(1)>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    # Full 64-char evidence hash present in Integrity Appendix
    assert norm[0].evidence_hash in html_doc
    assert len(norm[0].evidence_hash) == 64
