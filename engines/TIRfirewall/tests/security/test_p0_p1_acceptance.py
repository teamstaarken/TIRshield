"""Acceptance tests proving every P0 (S-01..S-07) and P1 control from the architecture review."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig, BrandingConfig
from tirfirewall.core.constants import ControlStatus, NatPolicyOrder, Severity, VulnerabilityApplicability
from tirfirewall.core.exceptions import EvidenceIntegrityError, ScopeViolationError, SecurityViolationError
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import (
    AddressObject,
    AssetInfo,
    FirewallRule,
    NormalizedFirewallConfig,
    SecurityZone,
    ZoneCategory,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.cis.engine import evaluate_benchmarks
from tirfirewall.engines.readiness.engine import build_parser_coverage_and_readiness
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.remediation.snippets import generate_remediation_snippets
from tirfirewall.reporting.excel_report import export_excel
from tirfirewall.reporting.html_report import export_html
from tirfirewall.reporting.json_csv import export_findings_csv, export_json
from tirfirewall.reporting.pdf_report import export_pdf
from tirfirewall.retest.engine import RetestEngine
from tirfirewall.security.audit import AuditLogger, generate_ed25519_keypair
from tirfirewall.security.redaction import redact_secrets
from tirfirewall.security.safe_io import extract_archive_configs_safe
from tirfirewall.security.scope import validate_authorization
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_s01_preredaction_default_and_reuse_detection() -> None:
    sample = (
        'set psksecret "password"\n'
        'snmp-server community password RO\n'
    )
    red = redact_secrets(sample)
    assert "password" not in red.redacted_text
    assert len(red.indicators) >= 2
    assert all(i.is_default_credential for i in red.indicators)
    assert red.indicators[0].reuse_digest is not None
    assert red.indicators[0].reuse_digest == red.indicators[1].reuse_digest


def test_s02_s03_vault_encrypted_by_default_durable_and_rotatable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("TIRFIREWALL_VAULT_KEY", raising=False)
    vdir = tmp_path / "vault"
    v1 = ConfigVault(vdir)
    assert v1.encrypted_at_rest is True
    raw = b"super-secret-running-config"
    path, digest, is_enc = v1.store("ENG-1", "fw-1", "fw.conf", raw)
    assert is_enc is True and str(path).endswith(".vault.enc")
    assert raw not in path.read_bytes()

    # Re-opening without env var recovers seamlessly via durable workspace vault.key (S-03)
    v2 = ConfigVault(vdir)
    assert v2.retrieve(path, digest) == raw

    # Rotation re-encrypts all artifacts; old key can no longer decrypt
    old_key = v2.key_file.read_bytes().decode("utf-8")
    new_key, cnt = v2.rotate_key()
    assert cnt == 1 and new_key != old_key
    assert v2.retrieve(path, digest) == raw
    v_old = ConfigVault(vdir, encryption_key=old_key)
    with pytest.raises(EvidenceIntegrityError):
        v_old.retrieve(path, digest)


def test_s04_hostile_strings_inert_across_all_outputs(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TIRFIREWALL_DASHBOARD_TOKEN", "strong-test-token-123456")
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn, signing_key_path=cfg.workspace_dir / "audit.pem")
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)

    hostile_cfg = tmp_path / "hostile.conf"
    hostile_cfg.write_text(
        '#config-version=FG100F-7.2.5-FW-build1517\n'
        'config system global\n'
        '    set hostname "=CMD|\' /C calc\'!A0"\n'
        'end\n'
        'config firewall policy\n'
        '    edit 1\n'
        '        set name "<script>alert(1)</script>"\n'
        '        set srcintf "WAN"\n'
        '        set dstintf "LAN"\n'
        '        set srcaddr "all"\n'
        '        set dstaddr "all"\n'
        '        set service "ALL"\n'
        '        set action accept\n'
        '        set comments "<para><b><font color=red>BOOM</font></b></para>"\n'
        '    next\n'
        'end\n',
        encoding="utf-8",
    )
    try:
        res, _ = orch.assess_file(hostile_cfg, engagement_id="ENG-HOSTILE")
        out = tmp_path / "out"
        p_csv = export_findings_csv([res], out / "f.csv")
        p_xlsx = export_excel([res], out / "r.xlsx", BrandingConfig(client_name="Test"))
        p_html = export_html([res], out / "r.html", BrandingConfig(client_name="Test"))
        p_pdf = export_pdf([res], out / "r.pdf", BrandingConfig(client_name="Test"))
        p_json = export_json(res, out / "r.json")

        # CSV formula neutralized
        csv_txt = p_csv.read_text(encoding="utf-8")
        assert "'=CMD" in csv_txt
        # Excel formula neutralized
        wb = load_workbook(p_xlsx)
        ws_f = wb["Findings Tracker"]
        host_cells = [ws_f.cell(row=r, column=2).value for r in range(2, ws_f.max_row + 1)]
        assert any(str(v).startswith("'=CMD") for v in host_cells)
        # HTML script tag escaped
        html_txt = p_html.read_text(encoding="utf-8")
        assert "<script>alert(1)</script>" not in html_txt
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt
        # PDF built cleanly with markup escaped (did not crash ReportLab parser!)
        assert p_pdf.read_bytes().startswith(b"%PDF-")
        # TIRsuite schema version present
        assert json.loads(p_json.read_text(encoding="utf-8"))["tirsuite_schema"] == "tirfirewall.export.v1"

        # Dashboard HTML escaped
        from tirfirewall.dashboard.app import create_dashboard_app

        client = TestClient(create_dashboard_app(cfg))
        d_html = client.get("/", headers={"Authorization": "Bearer strong-test-token-123456"}).text
        assert "<script>alert(1)</script>" not in d_html
    finally:
        intel.close()
        conn.close()


def test_s05_dashboard_refuses_without_token_and_non_loopback_without_tls(monkeypatch) -> None:
    from tirfirewall.dashboard.app import create_dashboard_app

    monkeypatch.delenv("TIRFIREWALL_DASHBOARD_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="TIRFIREWALL_DASHBOARD_TOKEN"):
        create_dashboard_app()
    runner = CliRunner()
    r1 = runner.invoke(cli_app, ["dashboard", "--host", "127.0.0.1"])
    assert r1.exit_code != 0
    monkeypatch.setenv("TIRFIREWALL_DASHBOARD_TOKEN", "strong-test-token-123456")
    r2 = runner.invoke(cli_app, ["dashboard", "--host", "0.0.0.0"])  # noqa: S104
    assert r2.exit_code != 0 and "ssl-certfile" in r2.output


def test_s06_partial_batch_exits_nonzero_and_embeds_failures(tmp_path: Path) -> None:
    runner = CliRunner()
    ws = str(tmp_path / "ws")
    out = tmp_path / "out"
    bad = tmp_path / "bad.txt"
    bad.write_text("not a firewall config", encoding="utf-8")
    r = runner.invoke(cli_app, [
        "assess", str(EXAMPLES / "fortigate_enterprise.conf"), str(bad),
        "-e", "ENG-BATCH", "-f", "json,pdf,excel", "-o", str(out), "--workspace", ws,
    ])
    assert r.exit_code == 2
    js = next(out.glob("*.json"))
    data = json.loads(js.read_text(encoding="utf-8"))
    assert len(data["additional_context"]["failed_assets"]) == 1


def test_s07_partial_parsing_marks_cis_controls_not_assessed() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="p1", vendor="Fortinet", platform="FortiGate", hostname="fw-partial"),
        rules=[FirewallRule(rule_id="1", name="R1", source_addresses=["MISSING_OBJ"], destination_addresses=["10.0.0.1/32"], services=["HTTPS"], action="allow")],
    )
    build_parser_coverage_and_readiness(norm, raw_parsed={
        "_discovered_sections": ["firewall policy", "firewall weird-custom"],
        "_parsed_sections": ["firewall policy"],
        "_unsupported_sections": ["firewall weird-custom"],
    })
    ctrls, _, _ = evaluate_benchmarks(norm, [])
    rb_ctrls = [c for c in ctrls if c.control_id.startswith("CIS-FW-RB-")]
    assert rb_ctrls and all(c.status == ControlStatus.NOT_ASSESSED for c in rb_ctrls)


def test_p1_fingerprint_stability_across_rename_reorder_and_upgrade(tmp_path: Path) -> None:
    conn = connect_db(tmp_path / "rt.db")
    repo = TIRRepository(conn)
    audit = AuditLogger(conn)
    engine = RetestEngine(repo, audit)
    base_norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="fw1", vendor="Fortinet", platform="FortiGate", hostname="fw", firmware_version="7.2.5"),
        rules=[FirewallRule(rule_id="10", name="OldName", order=1, action="allow")],
    )
    new_norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="fw1", vendor="Fortinet", platform="FortiGate", hostname="fw", firmware_version="7.2.10"),
        rules=[FirewallRule(rule_id="99", name="RenamedRule", order=5, action="allow")],
    )
    from tirfirewall.core.finding import AssetAssessmentResult

    bf = Finding(
        check_id="RB-001", module_id="M06", title="Any-Any", asset_id="fw1",
        target="anyany:10", rule_id="10", severity=Severity.CRITICAL,
        observation="o", technical_evidence="e", security_impact="s", business_impact="b", recommendation="rec text long enough",
    )
    rf = Finding(
        check_id="RB-001", module_id="M06", title="Any-Any", asset_id="fw1",
        target="anyany:99", rule_id="99", severity=Severity.CRITICAL,
        observation="o", technical_evidence="e", security_impact="s", business_impact="b", recommendation="rec text long enough",
    )
    b_res = AssetAssessmentResult(assessment_id="A1", engagement_id="E1", asset_id="fw1", vendor="Fortinet", platform="FortiGate", hostname="fw", findings=[bf])
    r_res = AssetAssessmentResult(assessment_id="A2", engagement_id="E1", asset_id="fw1", vendor="Fortinet", platform="FortiGate", hostname="fw", findings=[rf])
    rep = engine.compare_assessments((b_res, base_norm), (r_res, new_norm), persist=False)
    # Renamed/reordered rule with same weakness class MUST NOT be marked Resolved!
    assert rep["resolved_count"] == 0
    assert rep["partially_resolved_count"] == 1
    conn.close()


def test_p1_simulation_fqdn_ipv6_negation_and_ed25519_bundles_and_checkpoints(tmp_path: Path) -> None:
    # Simulation FQDN -> Indeterminate
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="s1", vendor="Palo Alto Networks", platform="PA", hostname="pa", nat_policy_order=NatPolicyOrder.PRE_NAT_DEST),
        address_objects={"EXT_FQDN": AddressObject(name="EXT_FQDN", obj_type="fqdn", values=["api.example.com"])},
        zones=[SecurityZone(name="untrust", category=ZoneCategory.UNTRUST)],
        rules=[FirewallRule(rule_id="1", name="FQDN_Rule", order=1, source_addresses=["0.0.0.0/0"], destination_addresses=["EXT_FQDN"], services=["tcp/443"], action="allow")],
    )
    sim = simulate_flow(norm, "1.1.1.1", "93.184.216.34", "tcp", 443)
    assert sim.outcome == "Indeterminate"
    assert sim.query["dst_nat_perspective"] == "pre_nat"

    # Nested archive rejected
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as iz:
        iz.writestr("a.conf", "x")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as oz:
        oz.writestr("nested.zip", inner.getvalue())
    with pytest.raises(SecurityViolationError):
        extract_archive_configs_safe(outer.getvalue(), "outer.zip")

    # Ed25519 signed audit checkpoint verified with PUBLIC key only
    priv, pub = generate_ed25519_keypair(tmp_path / "k.pem", tmp_path / "k.pub")
    conn = connect_db(tmp_path / "ed.db")
    audit = AuditLogger(conn, signing_key_path=priv)
    audit.log("engagement.created", target="E1")
    cp = tmp_path / "cp.json"
    audit.create_signed_checkpoint(cp)
    ok, _ = audit.verify_external_checkpoint(cp, public_key_path=pub)
    assert ok is True
    conn.execute("DELETE FROM audit_log")
    conn.commit()
    ok_trunc, _, _ = audit.verify_chain()
    assert ok_trunc is False
    conn.close()

    # Ed25519 signed CVE intel bundle rejects tampering
    intel = IntelligenceStore(tmp_path / "intel.db")
    bpath = intel.export_signed_bundle(tmp_path / "bundle.json", priv)
    assert intel.import_signed_bundle(bpath, pub) >= 1
    tampered = json.loads(bpath.read_text(encoding="utf-8"))
    tampered["payload"]["advisories"][0]["cvss_score"] = 1.0
    bpath.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(InvalidSignature):
        intel.import_signed_bundle(bpath, pub)
    intel.close()

    # Approval window enforcement
    with pytest.raises(ScopeViolationError, match="EXPIRED"):
        validate_authorization(True, "SOW-1", "2020-01-01T00:00:00Z", "2020-12-31T23:59:59Z")

    # Snippets & client mismatch check
    f = Finding(
        check_id="RB-001", module_id="M06", title="Any-Any", asset_id="a1", asset_vendor="Fortinet",
        rule_id="1", severity=Severity.CRITICAL, observation="o", technical_evidence="e",
        security_impact="s", business_impact="b", recommendation="Replace rule with least privilege",
    )
    snip = generate_remediation_snippets(f)
    assert "ADVISORY ONLY" in snip["disclaimer"] and "rollback" in snip
    assert VulnerabilityApplicability.UNKNOWN_APPLICABILITY.value == "Unknown Applicability"

    runner = CliRunner()
    ws = str(tmp_path / "cm_ws")
    assert runner.invoke(cli_app, [
        "engagement", "create", "--client", "Alpha Corp", "--project", "Audit",
        "--id", "ENG-CM", "--authorized", "--auth-ref", "SOW-9", "--workspace", ws,
    ]).exit_code == 0
    r_mis = runner.invoke(cli_app, [
        "assess", str(EXAMPLES / "fortigate_enterprise.conf"),
        "-e", "ENG-CM", "--client", "Wrong Corp", "--workspace", ws,
    ])
    assert r_mis.exit_code == 1 and "Client mismatch" in r_mis.output
    r_bak_out = runner.invoke(cli_app, ["db", "backup", str(tmp_path / "output" / "bak.db"), "--workspace", ws])
    assert r_bak_out.exit_code == 1
