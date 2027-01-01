"""Tests for 2027 deep audit fixes & modern capabilities (PQC, Shadow AI, DoT/QUIC, RMM, SARIF, Trend, HTML parity)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig, BrandingConfig
from tirfirewall.core.models import (
    AssetInfo,
    FirewallRule,
    NormalizedFirewallConfig,
    SecurityZone,
    VpnTunnel,
    ZoneCategory,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.core.trend import compute_engagement_trend
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.engines.vpn.engine import analyze_vpn_security
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.reporting.html_report import export_html
from tirfirewall.reporting.sarif_report import export_sarif
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_modern_2027_rulebase_and_pqc_checks() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="m27", vendor="Fortinet", platform="FortiGate", hostname="fw-2027"),
        zones=[
            SecurityZone(name="LAN", category=ZoneCategory.INTERNAL),
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="OT", category=ZoneCategory.OT),
            SecurityZone(name="MGMT", category=ZoneCategory.MANAGEMENT),
        ],
        rules=[
            FirewallRule(rule_id="1", name="OT_to_MGMT", order=1, source_zones=["OT"], destination_zones=["MGMT"], source_addresses=["10.50.0.0/24"], destination_addresses=["172.16.0.10/32"], services=["SSH"], action="allow"),
            FirewallRule(rule_id="2", name="Allow_OpenAI_API", order=2, source_zones=["LAN"], destination_zones=["WAN"], source_addresses=["10.0.0.0/24"], destination_addresses=["api.openai.com"], services=["tcp/443"], action="allow"),
            FirewallRule(rule_id="3", name="Allow_DoT_QUIC", order=3, source_zones=["LAN"], destination_zones=["WAN"], source_addresses=["10.0.0.0/24"], destination_addresses=["0.0.0.0/0"], services=["tcp/853", "udp/443"], action="allow"),
            FirewallRule(rule_id="4", name="Allow_WireGuard_Out", order=4, source_zones=["LAN"], destination_zones=["WAN"], source_addresses=["10.0.0.0/24"], destination_addresses=["0.0.0.0/0"], services=["udp/51820"], action="allow"),
        ],
        vpn_tunnels=[
            VpnTunnel(name="corp-s2s", vpn_type="ipsec_s2s", ike_version="ikev2", phase1_encryption=["aes256-cbc"], certificate_key_bits=2048),
        ],
    )
    rb_ids = {f.check_id for f in analyze_rulebase(norm)[0]}
    assert {"RB-040", "RB-043", "RB-044", "RB-045"}.issubset(rb_ids)

    vpn_ids = {f.check_id for f in analyze_vpn_security(norm)[0]}
    assert {"VPN-017", "VPN-018"}.issubset(vpn_ids)


def test_simulator_enforces_user_and_app_allowlists() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="simu", vendor="Palo Alto Networks", platform="PA", hostname="pa-sim"),
        rules=[
            FirewallRule(rule_id="1", name="Admin_SSH", order=1, source_addresses=["10.0.0.0/8"], destination_addresses=["10.20.0.0/24"], services=["tcp/22"], user_identities=["domain-admins"], applications=["ssh"], action="allow"),
        ],
    )
    assert simulate_flow(norm, "10.1.1.1", "10.20.0.5", "tcp", 22, user="domain-admins", application="ssh").outcome == "Allowed"
    assert simulate_flow(norm, "10.1.1.1", "10.20.0.5", "tcp", 22, user="contractor", application="ssh").outcome == "Denied"
    assert simulate_flow(norm, "10.1.1.1", "10.20.0.5", "tcp", 22, user="domain-admins", application="ssl").outcome == "Denied"


def test_paloalto_cisco_parser_coverage_sarif_html_parity_and_trend(tmp_path: Path) -> None:
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn, signing_key_path=cfg.workspace_dir / "audit.pem")
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)
    try:
        pa_res, _ = orch.assess_file(EXAMPLES / "paloalto_edge.xml", engagement_id="ENG-TREND")
        asa_res, _ = orch.assess_file(EXAMPLES / "cisco_asa_dc.cfg", engagement_id="ENG-TREND")
        fg1, _ = orch.assess_file(EXAMPLES / "fortigate_enterprise.conf", engagement_id="ENG-TREND")
        fg2, _ = orch.assess_file(EXAMPLES / "fortigate_remediated.conf", engagement_id="ENG-TREND")

        # Palo Alto & Cisco emit real parser coverage!
        assert pa_res.parser_coverage["total_sections_discovered"] >= 3
        assert asa_res.parser_coverage["total_sections_discovered"] >= 5
        assert fg1.hygiene_summary  # hygiene wired into orchestrator

        # SARIF v2.1.0 valid structure
        sarif_path = export_sarif([fg1, pa_res], tmp_path / "report.sarif")
        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) == len(fg1.findings) + len(pa_res.findings)

        # HTML parity includes failed_assets, stale intel badge & readiness
        html_path = export_html(
            [fg1], tmp_path / "report.html", BrandingConfig(client_name="Acme"),
            failed_assets=[{"file": "bad.cfg", "error": "Parse failure"}],
            intel_info={"data_date": "2026-01-01", "stale": True},
        )
        ht = html_path.read_text(encoding="utf-8")
        assert "bad.cfg" in ht and "STALE" in ht and "Parser Confidence" in ht

        # Trend engine computes trajectory
        trend = compute_engagement_trend(repo, "ENG-TREND")
        assert trend["assessment_runs"] == 4
        assert fg2.summary.overall_risk_score < fg1.summary.overall_risk_score

        runner = CliRunner()
        assert runner.invoke(cli_app, ["trend", "ENG-TREND", "--workspace", str(cfg.workspace_dir)]).exit_code == 0
    finally:
        intel.close()
        conn.close()
