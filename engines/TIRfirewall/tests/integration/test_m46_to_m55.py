"""End-to-end tests covering Tufin-parity enterprise modules M46 through M55."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig
from tirfirewall.core.constants import MODULE_REGISTRY, NatPolicyOrder, ZoneCategory
from tirfirewall.core.models import (
    AssetInfo,
    FirewallRule,
    NetworkInterface,
    NormalizedFirewallConfig,
    RouteEntry,
    SecurityZone,
    VpnTunnel,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import CURRENT_SCHEMA_VERSION, connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.access_request.engine import AccessRequestManager
from tirfirewall.engines.app_map.engine import build_application_connectivity_map
from tirfirewall.engines.assurance.engine import run_continuous_assurance
from tirfirewall.engines.change_designer.engine import design_change_for_request
from tirfirewall.engines.change_verify.engine import verify_network_change
from tirfirewall.engines.hybrid.coverage import evaluate_hybrid_coverage
from tirfirewall.engines.ownership.engine import RuleOwnershipManager
from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.segmentation.unified import build_unified_segmentation_matrix
from tirfirewall.engines.topology.engine import build_dynamic_topology
from tirfirewall.engines.topology.path_calc import calculate_end_to_end_path
from tirfirewall.engines.topology.routing_nat import analyze_routing_and_nat_intelligence
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_module_registry_contains_m01_to_m55() -> None:
    assert CURRENT_SCHEMA_VERSION == 4
    for i in range(1, 56):
        assert f"M{i:02d}" in MODULE_REGISTRY


def test_topology_two_pass_and_default_route_not_same_subnet() -> None:
    """Verify forward-referenced peer links (M46) and that 0.0.0.0/0 never causes false SAME_SUBNET (M47)."""
    fw1 = NormalizedFirewallConfig(
        asset=AssetInfo(
            asset_id="fw1", hostname="fw-edge", vendor="fortinet", platform="FortiGate",
            nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
        ),
        interfaces=[
            NetworkInterface(name="wan", zone="untrust", ip_addresses=["203.0.113.1/24"]),
            NetworkInterface(name="transit", zone="transit", ip_addresses=["10.255.0.1/30"]),
        ],
        zones=[
            SecurityZone(name="untrust", category=ZoneCategory.UNTRUST),
            SecurityZone(name="transit", category=ZoneCategory.INTERNAL),
        ],
        routes=[
            RouteEntry(destination="0.0.0.0/0", gateway="203.0.113.254", interface="wan"),
            RouteEntry(destination="10.20.0.0/24", gateway="10.255.0.2", interface="transit"),
        ],
        vpn_tunnels=[VpnTunnel(name="to-dc", remote_peer="10.255.0.2", enabled=True)],
        rules=[
            FirewallRule(
                rule_id="1", name="allow-https", action="allow",
                source_zones=["untrust"], destination_zones=["transit"],
                source_addresses=["0.0.0.0/0"], destination_addresses=["10.20.0.0/24"],
                services=["tcp/443"], enabled=True,
            ),
            FirewallRule(
                rule_id="99", name="deny-all", action="deny",
                source_zones=["any"], destination_zones=["any"],
                source_addresses=["any"], destination_addresses=["any"],
                services=["any"], enabled=True,
            ),
        ],
    )
    fw2 = NormalizedFirewallConfig(
        asset=AssetInfo(
            asset_id="fw2", hostname="fw-dc", vendor="paloalto", platform="PA-Series",
            nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
        ),
        interfaces=[
            NetworkInterface(name="eth1/1", zone="transit", ip_addresses=["10.255.0.2/30"]),
            NetworkInterface(name="eth1/2", zone="app", ip_addresses=["10.20.0.1/24"]),
        ],
        zones=[
            SecurityZone(name="transit", category=ZoneCategory.INTERNAL),
            SecurityZone(name="app", category=ZoneCategory.INTERNAL),
        ],
        routes=[
            RouteEntry(destination="0.0.0.0/0", gateway="10.255.0.1", interface="eth1/1"),
        ],
        rules=[
            FirewallRule(
                rule_id="10", name="allow-app-443", action="allow",
                source_zones=["transit"], destination_zones=["app"],
                source_addresses=["any"], destination_addresses=["10.20.0.0/24"],
                services=["tcp/443"], enabled=True,
            ),
            FirewallRule(
                rule_id="99", name="deny-all", action="deny",
                source_zones=["any"], destination_zones=["any"],
                source_addresses=["any"], destination_addresses=["any"],
                services=["any"], enabled=True,
            ),
        ],
    )

    graph, summary = build_dynamic_topology([fw1, fw2])
    assert summary["firewall_nodes"] == 2
    assert "10.255.0.0/30" in summary["shared_transit_subnets"]
    assert "flowchart LR" in summary["mermaid"]
    # Forward-reference pass 2 resolved fw1 -> fw2 next_hop_peer and vpn_tunnel!
    edge_kinds = {attrs.get("kind") for _, _, attrs in graph.edges(data=True)}
    assert "next_hop_peer" in edge_kinds
    assert "vpn_tunnel" in edge_kinds

    # Two unrelated IPs matching only 0.0.0.0/0 must NOT report SAME_SUBNET
    ext_res = calculate_end_to_end_path([fw1, fw2], "198.51.100.5", "192.0.2.10", protocol="tcp", port=443)
    assert ext_res["overall_verdict"] != "SAME_SUBNET"

    # Multi-hop allowed path vs denied canary port
    allowed = calculate_end_to_end_path([fw1, fw2], "203.0.113.50", "10.20.0.10", protocol="tcp", port=443)
    assert allowed["overall_verdict"] == "ALLOWED"
    assert allowed["hop_count"] == 2
    assert allowed["confidence_state"] == "configuration_validated_path"

    denied = calculate_end_to_end_path([fw1, fw2], "203.0.113.50", "10.20.0.10", protocol="tcp", port=22)
    assert denied["overall_verdict"] == "DENIED"


def test_m46_to_m55_full_enterprise_workflow(tmp_path: Path) -> None:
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
        orch.assess_file(EXAMPLES / "fortigate_enterprise.conf", engagement_id="ENG-TF", asset_id="fg-hq")
        orch.assess_file(EXAMPLES / "paloalto_edge.xml", engagement_id="ENG-TF", asset_id="pa-edge")
        orch.assess_file(EXAMPLES / "aws_netfw.json", engagement_id="ENG-TF", asset_id="aws-egress")

        pol_repo = UnifiedPolicyRepository(conn, audit)
        norms = pol_repo.list_latest_normalized_for_engagement("ENG-TF")
        assert len(norms) == 3

        # M46: Dynamic topology
        _, topo = build_dynamic_topology(norms)
        assert topo["firewall_nodes"] == 3
        assert topo["total_edges"] >= 1
        assert "flowchart LR" in topo["mermaid"]

        # M47: Multi-hop path calc
        path_out = calculate_end_to_end_path(norms, "203.0.113.9", "10.20.0.10", protocol="tcp", port=443)
        assert path_out["overall_verdict"] in ("ALLOWED", "DENIED", "INDETERMINATE", "CONDITIONAL")
        assert "NOT proof of live packet delivery" in path_out["disclaimer"]

        # M48: Routing & NAT intelligence
        r_intel = analyze_routing_and_nat_intelligence(norms)
        assert r_intel["devices_analyzed"] == 3
        assert r_intel["nat_policy_orders_by_device"]

        # M49: App connectivity map joined with M41 rule ownership
        RuleOwnershipManager(conn, audit).set_owner("fg-hq", "2", owner="Payments", business_app="CorePay", department="FinTech")
        app_map = build_application_connectivity_map(conn, "ENG-TF")
        assert app_map["total_applications"] == 1
        core_pay = next(a for a in app_map["applications"] if a["business_app"] == "CorePay")
        assert "Payments" in core_pay["owners"]

        # M50: Unified segmentation matrix detects disallowed tier violations on insecure sample configs
        uni = build_unified_segmentation_matrix(norms)
        assert uni["firewalls_aggregated"] == 3
        assert uni["allowed_zone_pairs"] >= 1
        assert uni["policy_violations_count"] >= 1

        # M51: Network Access Request lifecycle
        arm = AccessRequestManager(conn, audit, pol_repo)
        with pytest.raises(ValueError, match="justification"):
            arm.submit("ENG-TF", "alice", "10.1.1.5", "10.20.0.10", "tcp", 443, "   ")
        nar = arm.submit(
            "ENG-TF", "alice", "10.1.1.5", "10.20.0.10", "tcp", 443,
            "Need HTTPS access for CorePay API",
            business_app="CorePay", src_zone="port2", dst_zone="port3",
        )
        assert nar["request_id"].startswith("NAR-") and nar["status"] == "RISK_ASSESSED"

        # M52: Designer MUST refuse unapproved requests
        with pytest.raises(ValueError, match="APPROVED"):
            design_change_for_request(conn, audit, nar["request_id"], vendor="fortinet")

        dec = arm.decide(nar["request_id"], "APPROVED", approver="sec-lead", comment="Scoped to /32")
        assert dec["status"] == "APPROVED"

        for vendor, needle in (
            ("fortinet", "config firewall policy"),
            ("paloalto", "set rulebase security rules"),
            ("cisco", "access-list"),
            ("juniper", "set security policies"),
        ):
            design = design_change_for_request(conn, audit, nar["request_id"], vendor=vendor, rule_id="900")
            assert needle in design["apply_cli"]
            assert "NEVER auto-deployed" in design["disclaimer"]

        # M53: Verify network change checks requested port + canary port
        ver = verify_network_change(conn, audit, pol_repo, nar["request_id"], verifier="auditor")
        assert ver["status"] in ("VERIFIED", "VERIFICATION_FAILED")
        assert ver["canary_port_checked"] == 22

        # M54: Hybrid coverage accurately reports honest support statuses
        hyb = evaluate_hybrid_coverage(norms)
        status_by_domain = {d["domain"]: d["support_status"] for d in hyb["domains"]}
        assert status_by_domain["Cloud-Native Firewalls (AWS/Azure/GCP/Cloudflare)"] == "BETA_OFFLINE_EXPORT"
        assert status_by_domain["SASE / SSE (Zscaler / Netskope / Prisma Access)"] == "NOT_COVERED_PLANNED"
        assert status_by_domain["Routers & Switches (IOS-XE / NX-OS / EOS)"] == "NOT_COVERED_PLANNED"

        # M55: Continuous security assurance persists run and fails on insecure baseline
        asr = run_continuous_assurance(conn, audit, pol_repo, intel, "ENG-TF")
        assert asr["run_id"].startswith("ASR-")
        assert asr["overall_status"] == "FAIL"
        assert len(asr["checks"]) == 6
        assert conn.execute("SELECT COUNT(*) FROM assurance_runs WHERE engagement_id='ENG-TF'").fetchone()[0] == 1

        # CLI smoke check for all M46-M55 commands
        runner = CliRunner()
        ws = str(cfg.workspace_dir)
        assert runner.invoke(cli_app, ["topology", "ENG-TF", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["path", "ENG-TF", "--src", "10.1.1.5", "--dst", "10.20.0.10", "--proto", "tcp", "-p", "443", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["routing-intel", "ENG-TF", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["app-map", "ENG-TF", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["unified-matrix", "ENG-TF", "--workspace", ws]).exit_code == 0
        sub_res = runner.invoke(
            cli_app,
            ["access-req", "submit", "ENG-TF", "--requester", "bob", "--src", "10.1.1.9", "--dst", "10.20.0.10", "--port", "443", "--justification", "CLI test", "--workspace", ws],
        )
        assert sub_res.exit_code == 0
        cli_nar_id = json.loads(sub_res.stdout)["request_id"]
        assert runner.invoke(cli_app, ["access-req", "list", "-e", "ENG-TF", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["access-req", "decide", cli_nar_id, "--decision", "APPROVED", "--approver", "ciso", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["design-change", cli_nar_id, "-v", "paloalto", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["verify-change", cli_nar_id, "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["hybrid-coverage", "ENG-TF", "--workspace", ws]).exit_code == 0
        # M55 exits 1 on FAIL so CI/cron can gate on it!
        asr_res = runner.invoke(cli_app, ["assurance", "run", "ENG-TF", "--workspace", ws])
        assert asr_res.exit_code == 1
        assert json.loads(asr_res.stdout)["overall_status"] == "FAIL"

        # Audit chain intact across all M46-M55 actions
        ok, cnt, err = audit.verify_chain()
        assert ok is True and cnt >= 10 and err is None
    finally:
        intel.close()
        conn.close()
