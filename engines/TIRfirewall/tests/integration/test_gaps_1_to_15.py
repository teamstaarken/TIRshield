"""Comprehensive tests verifying Gaps 1-15, M25-M35, signed checkpoints, DB v2 & dashboard auth."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig
from tirfirewall.core.constants import (
    MODULE_REGISTRY,
    BaselineProfile,
    DriftClassification,
    VulnerabilityApplicability,
)
from tirfirewall.core.models import (
    AdminAccount,
    AdminSecurityConfig,
    AssetInfo,
    FirewallRule,
    HaBackupConfig,
    LoggingConfig,
    NatRule,
    NetworkInterface,
    NormalizedFirewallConfig,
    RouteEntry,
    SecurityZone,
    VpnTunnel,
    ZoneCategory,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import (
    backup_db,
    check_db_integrity,
    connect_db,
    find_interrupted_assessments,
)
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.admin.engine import analyze_admin_security
from tirfirewall.engines.attack_path.engine import analyze_attack_paths, find_cross_firewall_paths
from tirfirewall.engines.drift.engine import compute_config_drift
from tirfirewall.engines.ha_backup.engine import analyze_ha_backup
from tirfirewall.engines.logging.engine import analyze_logging
from tirfirewall.engines.nat.engine import analyze_nat_security
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.engines.vpn.engine import analyze_vpn_security
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_module_registry_includes_m25_to_m35() -> None:
    for i in range(1, 36):
        assert f"M{i:02d}" in MODULE_REGISTRY


def test_gap1_readiness_and_parser_coverage(tmp_path: Path) -> None:
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn, signing_key_path=cfg.workspace_dir / "audit.key")
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)
    try:
        res, _ = orch.assess_file(EXAMPLES / "fortigate_enterprise.conf", baseline_profile=BaselineProfile.ENTERPRISE_PERIMETER)
        assert res.parser_coverage["total_sections_discovered"] >= 10
        assert res.readiness_report is not None
        assert res.benchmark_coverage is not None
        assert res.quality_gate is not None
        assert res.quality_gate.passed is True
        assert res.baseline_comparison["profile"] == "enterprise_perimeter"
        assert res.recovery_readiness is not None
        assert res.segmentation_score is not None
        assert res.attack_surface["management_exposed"] is True
    finally:
        intel.close()
        conn.close()


def test_gap2_rb029_to_rb042_and_gap3_dedicated_nat() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="n1", vendor="Fortinet", platform="FortiGate", hostname="fw-adv"),
        zones=[
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="INTERNAL", category=ZoneCategory.INTERNAL),
            SecurityZone(name="DMZ", category=ZoneCategory.DMZ),
            SecurityZone(name="MGMT", category=ZoneCategory.MANAGEMENT),
        ],
        rules=[
            FirewallRule(
                rule_id="1", name="Stateless_Broad_App", order=1,
                source_zones=["WAN"], destination_zones=["INTERNAL"],
                source_addresses=["0.0.0.0/0"], destination_addresses=["10.0.0.0/24"],
                services=["tcp/443"], applications=["any"], stateful=False,
                user_identities=["Domain Users"], action="allow", is_exception=True,
                rule_age_days=500, schedule="business-hours",
            ),
            FirewallRule(
                rule_id="2", name="Reverse_Allow", order=2,
                source_zones=["INTERNAL"], destination_zones=["WAN"],
                source_addresses=["10.0.0.0/24"], destination_addresses=["0.0.0.0/0"],
                services=["ALL"], action="allow",
            ),
            FirewallRule(
                rule_id="3", name="DMZ_to_MGMT", order=3,
                source_zones=["DMZ"], destination_zones=["MGMT"],
                source_addresses=["192.168.100.10/32"], destination_addresses=["172.16.0.10/32"],
                services=["SSH"], action="allow",
            ),
        ],
        nat_rules=[
            NatRule(rule_id="N1", name="RDP_Forward", nat_type="dnat", original_destination=["203.0.113.1"], translated_destination=["10.0.0.5"], original_service=["tcp/3389"]),
            NatRule(rule_id="N2", name="Dup_RDP", nat_type="dnat", original_destination=["203.0.113.1"], translated_destination=["10.0.0.6"], original_service=["tcp/3389"]),
            NatRule(rule_id="N3", name="Hairpin", nat_type="dnat", source_zones=["INTERNAL"], destination_zones=["INTERNAL"], original_destination=["203.0.113.2"], translated_destination=["10.0.0.7"], original_service=["tcp/443"]),
        ],
    )
    rb_f, _, _ = analyze_rulebase(norm)
    rb_ids = {f.check_id for f in rb_f}
    assert {"RB-029", "RB-030", "RB-031", "RB-034", "RB-035", "RB-039", "RB-040", "RB-041", "RB-042"}.issubset(rb_ids)
    nat_f = analyze_nat_security(norm)
    nat_ids = {f.check_id for f in nat_f}
    assert {"NAT-001", "NAT-003", "NAT-004"}.issubset(nat_ids)


def test_gap4_m29_policy_simulation_and_cross_firewall_paths() -> None:
    fw_a = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="a", vendor="Fortinet", platform="FortiGate", hostname="FW-A"),
        interfaces=[NetworkInterface(name="port1", zone="WAN"), NetworkInterface(name="port2", zone="DMZ")],
        zones=[SecurityZone(name="WAN", category=ZoneCategory.UNTRUST), SecurityZone(name="DMZ", category=ZoneCategory.DMZ)],
        routes=[RouteEntry(destination="192.168.100.0/24", gateway="192.168.100.1", interface="port2")],
        nat_rules=[NatRule(rule_id="V1", name="WebVIP", nat_type="vip", original_destination=["203.0.113.10"], translated_destination=["192.168.100.10"], original_service=["tcp/443"])],
        rules=[FirewallRule(rule_id="10", name="Allow_Web", order=1, source_zones=["WAN"], destination_zones=["DMZ"], source_addresses=["0.0.0.0/0"], destination_addresses=["192.168.100.10/32"], services=["tcp/443"], action="allow")],
    )
    fw_b = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="b", vendor="Fortinet", platform="FortiGate", hostname="FW-B"),
        rules=[FirewallRule(rule_id="20", name="DMZ_Internal", order=1, source_zones=["DMZ"], destination_zones=["DB"], services=["tcp/5432"], action="allow")],
    )
    paths = analyze_attack_paths(fw_a)
    assert paths == []  # DMZ is not critical
    cross = find_cross_firewall_paths([fw_a, fw_b])
    assert len(cross) == 1 and cross[0]["bridging_zones"] == ["dmz"]

    # Policy simulation (M29)
    sim_allow = simulate_flow(fw_a, "1.2.3.4", "192.168.100.10", "tcp", 443, "WAN", "DMZ")
    assert sim_allow.outcome == "Allowed" and sim_allow.matched_rule_id == "10" and sim_allow.matched_route is not None
    sim_deny = simulate_flow(fw_a, "1.2.3.4", "192.168.100.10", "tcp", 22, "WAN", "DMZ")
    assert sim_deny.outcome == "Denied"


def test_gap8_9_11_12_13_admin_vpn_logging_recovery_drift() -> None:
    old_login = datetime.now(UTC) - timedelta(days=120)
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="x1", vendor="Fortinet", platform="FortiGate", hostname="fw-x"),
        admin=AdminSecurityConfig(accounts=[
            AdminAccount(username="shared_ops", is_shared_account=True, api_key_present=True),
            AdminAccount(username="dormant_verified", last_login=old_login, last_login_available=True),
            AdminAccount(username="unknown_activity", last_login=old_login, last_login_available=False),
        ]),
        vpn_tunnels=[
            VpnTunnel(name="ra-ssl", vpn_type="ssl_vpn", mfa_enabled=False, split_tunnel_enabled=True, allowed_users_or_groups=["Contractors"], reachable_internal_networks=["10.0.0.0/8"], vpn_to_vpn_allowed=True, logging_enabled=False),
            VpnTunnel(name="s2s-cert", vpn_type="ipsec_s2s", auth_method="certificate", crl_ocsp_configured=False, phase1_encryption=["aes256gcm"], phase2_encryption=["3des"], phase1_phase2_mismatch=True),
        ],
        logging=LoggingConfig(log_retention_days=90, failed_log_alerting=False, log_integrity_protection=False, log_access_restricted=False, cert_in_scope_applicable=None),
        ha_backup=HaBackupConfig(ha_enabled=True, ha_peer_consistent=False, backup_integrity_verified=False),
    )
    adm_ids = {f.check_id for f in analyze_admin_security(norm)}
    assert {"ADM-016", "ADM-017", "ADM-018"}.issubset(adm_ids)
    # unknown_activity MUST NOT be flagged as inactive!
    adm17 = [f for f in analyze_admin_security(norm) if f.check_id == "ADM-017"]
    assert "unknown_activity" not in adm17[0].observation

    vpn_f, matrix = analyze_vpn_security(norm)
    assert {"VPN-013", "VPN-014", "VPN-015", "VPN-016"}.issubset({f.check_id for f in vpn_f})
    assert len(matrix) == 1 and matrix[0].user_groups == ["Contractors"]

    log_f = analyze_logging(norm)
    assert {"LOG-008", "LOG-009", "LOG-010", "LOG-011"}.issubset({f.check_id for f in log_f})
    log8 = next(f for f in log_f if f.check_id == "LOG-008")
    assert "Confirm Regulatory Scope" in log8.title  # No blanket 180-day violation!

    ha_f, rec = analyze_ha_backup(norm)
    assert {"HA-007", "BAK-004"}.issubset({f.check_id for f in ha_f})
    assert "NOT constitute proof" in rec.verification_disclaimer

    # Semantic Drift classification (Gap 13)
    norm_b = norm.model_copy(deep=True)
    norm_b.rules = [FirewallRule(rule_id="r1", name="New_Allow", action="allow", enabled=True)]
    drift = compute_config_drift(norm, norm_b)
    assert drift["classification_summary"][DriftClassification.SECURITY_DEGRADING.value] >= 1


def test_signed_audit_checkpoints_and_db_backup_recovery(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TIRFIREWALL_AUDIT_KEY", "test-signing-key-2027")
    db_path = tmp_path / "tir.db"
    conn = connect_db(db_path)
    audit = AuditLogger(conn)
    audit.log("engagement.created", target="ENG-1")
    cp_file = tmp_path / "cp.json"
    audit.create_signed_checkpoint(cp_file)
    ok, _ = audit.verify_external_checkpoint(cp_file)
    assert ok is True
    # Tamper & recompute chain would still break checkpoint match!
    conn.execute("UPDATE audit_log SET action='rewritten' WHERE seq=1")
    conn.commit()
    ok_after, _, err_after = audit.verify_chain()
    assert ok_after is False and err_after is not None

    # DB integrity, backup, interrupted check
    db_ok, _ = check_db_integrity(conn)
    assert db_ok is True
    bak = backup_db(db_path, tmp_path / "bak.db")
    assert bak.exists()
    assert find_interrupted_assessments(conn) == []
    conn.close()


def test_dashboard_bearer_auth_and_csrf_guard(tmp_path: Path, monkeypatch) -> None:
    from tirfirewall.dashboard.app import create_dashboard_app

    monkeypatch.setenv("TIRFIREWALL_DASHBOARD_TOKEN", "s3cr3t-token")
    cfg = AppConfig(workspace_dir=tmp_path / "dash_ws")
    cfg.ensure_dirs()
    client = TestClient(create_dashboard_app(cfg))
    assert client.get("/api/summary").status_code == 401
    assert client.get("/api/summary", headers={"Authorization": "Bearer s3cr3t-token"}).status_code == 200
    assert client.post("/api/summary", headers={"Authorization": "Bearer s3cr3t-token"}).status_code == 405
    assert client.get(
        "/api/summary",
        headers={"Authorization": "Bearer s3cr3t-token", "Origin": "https://evil.example"},
    ).status_code == 403


def test_new_cli_commands_and_vuln_7_statuses(tmp_path: Path) -> None:
    assert VulnerabilityApplicability.FIXED_BY_VENDOR_PATCH.value == "Fixed by Vendor Patch"
    assert VulnerabilityApplicability.END_OF_SUPPORT.value == "End of Support"
    assert VulnerabilityApplicability.INTELLIGENCE_UNAVAILABLE.value == "Intelligence Unavailable"

    runner = CliRunner()
    ws = str(tmp_path / "ws")
    assert runner.invoke(cli_app, ["doctor"]).exit_code == 0
    assert runner.invoke(cli_app, ["guided"]).exit_code == 0
    r_rd = runner.invoke(cli_app, ["readiness", str(EXAMPLES / "fortigate_enterprise.conf"), "--workspace", ws])
    assert r_rd.exit_code == 0
    r_sim = runner.invoke(cli_app, ["simulate", str(EXAMPLES / "fortigate_enterprise.conf"), "--src", "1.2.3.4", "--dst", "192.168.100.10", "--port", "443", "--in-zone", "WAN", "--out-zone", "DMZ", "--workspace", ws])
    assert r_sim.exit_code == 0 and "Allowed" in r_sim.output
    assert runner.invoke(cli_app, ["db", "verify", "--workspace", ws]).exit_code == 0
