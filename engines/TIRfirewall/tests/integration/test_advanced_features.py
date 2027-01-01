"""Tests for object/rule hygiene, segmentation matrix, what-if analysis, log hits, STIG CKL & opt-in live validator."""

from __future__ import annotations

import socket
from pathlib import Path

import defusedxml.ElementTree as SafeET
import pytest
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig
from tirfirewall.core.exceptions import ScopeViolationError
from tirfirewall.core.models import (
    AddressObject,
    AssetInfo,
    FirewallRule,
    NormalizedFirewallConfig,
    SecurityZone,
    ServiceObject,
    ZoneCategory,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.hygiene.engine import analyze_hygiene
from tirfirewall.engines.rulebase.log_usage import import_rule_hits
from tirfirewall.engines.segmentation.matrix import evaluate_segmentation_matrix, load_segmentation_matrix
from tirfirewall.engines.simulation.whatif import run_whatif_analysis
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.integrations.live_validator import LiveProbeSpec, validate_blocked_traffic
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.reporting.stig_ckl import export_stig_ckl
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_hygiene_detects_unused_empty_duplicates_and_mergeable_rules() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="h1", vendor="Fortinet", platform="FortiGate", hostname="fw-hyg"),
        address_objects={
            "WEB_A": AddressObject(name="WEB_A", obj_type="subnet", values=["10.0.0.10/32"]),
            "WEB_B": AddressObject(name="WEB_B", obj_type="subnet", values=["10.0.0.10/32"]),  # duplicate of WEB_A
            "ORPHAN": AddressObject(name="ORPHAN", obj_type="subnet", values=["10.9.9.0/24"]),  # unused
            "EMPTY_GRP": AddressObject(name="EMPTY_GRP", obj_type="group", members=[]),
        },
        service_objects={
            "SVC_HTTPS_1": ServiceObject(name="SVC_HTTPS_1", protocol="tcp", dst_ports=["443"]),
            "SVC_HTTPS_2": ServiceObject(name="SVC_HTTPS_2", protocol="tcp", dst_ports=["443"]),
            "UNUSED_SVC": ServiceObject(name="UNUSED_SVC", protocol="tcp", dst_ports=["9999"]),
            "EMPTY_SVC": ServiceObject(name="EMPTY_SVC", obj_type="group", members=[]),
        },
        rules=[
            FirewallRule(rule_id="1", name="Allow_Web_A", order=1, source_zones=["WAN"], destination_zones=["DMZ"], source_addresses=["0.0.0.0/0"], destination_addresses=["WEB_A"], services=["SVC_HTTPS_1"], action="allow", logging_enabled=True),
            FirewallRule(rule_id="2", name="Allow_Web_B", order=2, source_zones=["WAN"], destination_zones=["DMZ"], source_addresses=["0.0.0.0/0"], destination_addresses=["WEB_B"], services=["SVC_HTTPS_1"], action="allow", logging_enabled=True),
            FirewallRule(rule_id="3", name="Dup_Allow_Web_A", order=3, source_zones=["WAN"], destination_zones=["DMZ"], source_addresses=["0.0.0.0/0"], destination_addresses=["WEB_A"], services=["SVC_HTTPS_1"], action="allow", logging_enabled=True),
        ],
    )
    rep = analyze_hygiene(norm)
    assert "ORPHAN" in rep["unused_address_objects"]
    assert "UNUSED_SVC" in rep["unused_service_objects"]
    assert "EMPTY_GRP" in rep["empty_address_groups"]
    assert "EMPTY_SVC" in rep["empty_service_groups"]
    assert rep["summary"]["duplicate_address_sets"] == 1
    assert rep["summary"]["duplicate_service_sets"] == 1
    assert rep["summary"]["duplicate_rules"] == 1
    assert rep["summary"]["mergeable_rule_pairs"] >= 1


def test_segmentation_matrix_pci_dss_sample() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="m1", vendor="Fortinet", platform="FortiGate", hostname="fw-mat"),
        zones=[
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="DMZ", category=ZoneCategory.DMZ),
            SecurityZone(name="PROD-DB", category=ZoneCategory.CRITICAL),
            SecurityZone(name="INTERNAL", category=ZoneCategory.INTERNAL),
        ],
        rules=[
            FirewallRule(rule_id="1", name="WAN_DMZ_HTTPS", order=1, source_zones=["WAN"], destination_zones=["DMZ"], source_addresses=["0.0.0.0/0"], destination_addresses=["192.168.100.10/32"], services=["tcp/443"], action="allow"),
            FirewallRule(rule_id="2", name="WAN_SSH_BAD", order=2, source_zones=["WAN"], destination_zones=["INTERNAL"], source_addresses=["0.0.0.0/0"], destination_addresses=["10.10.1.0/24"], services=["tcp/22"], action="allow"),
        ],
    )
    mat = load_segmentation_matrix(EXAMPLES / "pci_dss_matrix.yaml")
    rep = evaluate_segmentation_matrix(norm, mat)
    assert rep["passed"] == 2  # DMZ HTTPS allowed + DB MySQL denied
    assert rep["failed"] == 1  # Internal SSH unexpectedly allowed!
    assert rep["compliance_percent_of_determinate"] == 66.7


def test_whatif_does_not_mutate_original_and_flags_risky_change() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="w1", vendor="Fortinet", platform="FortiGate", hostname="fw-wi"),
        zones=[
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="PROD-DB", category=ZoneCategory.CRITICAL),
        ],
        rules=[
            FirewallRule(rule_id="99", name="Deny_All", order=1, source_zones=["any"], destination_zones=["any"], source_addresses=["0.0.0.0/0"], destination_addresses=["0.0.0.0/0"], services=["any"], action="deny"),
        ],
    )
    orig_count = len(norm.rules)
    rep = run_whatif_analysis(norm, {
        "operation": "add",
        "rule": {
            "rule_id": "900", "name": "Bad_DB_Exposure", "order": 1,
            "source_zones": ["WAN"], "destination_zones": ["PROD-DB"],
            "source_addresses": ["0.0.0.0/0"], "destination_addresses": ["10.20.0.10/32"],
            "services": ["tcp/3306"], "action": "allow", "logging_enabled": False,
        },
    })
    assert len(norm.rules) == orig_count  # Original MUST remain untouched!
    assert rep["verdict"] == "REJECT_OR_TIGHTEN"
    assert rep["risk_score_delta"] > 0
    assert any("WAN -> PROD-DB" in p for p in rep["newly_opened_attack_paths"])


def test_import_hits_updates_rb004_usage_status(tmp_path: Path) -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="l1", vendor="Fortinet", platform="FortiGate", hostname="fw-hits"),
        rules=[
            FirewallRule(rule_id="1", name="Unused_R1", order=1, source_addresses=["10.0.0.1/32"], destination_addresses=["10.0.0.2/32"], services=["HTTPS"], action="allow"),
            FirewallRule(rule_id="2", name="Busy_R2", order=2, source_addresses=["10.0.0.3/32"], destination_addresses=["10.0.0.4/32"], services=["HTTPS"], action="allow"),
        ],
    )
    hits_csv = tmp_path / "hits.csv"
    hits_csv.write_text("rule_id,hit_count\n1,0\n2,5000\n999,42\n", encoding="utf-8")
    rep = import_rule_hits(norm, hits_csv, observation_window_days=120.0)
    assert rep["rules_matched"] == 2
    assert rep["confirmed_unused_count"] == 1
    assert rep["unmatched_log_entries"] == ["999"]
    assert rep["top_hit_rules"][0]["rule_id"] == "2"


def test_stig_ckl_export_valid_xml_and_escaped(tmp_path: Path) -> None:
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
        res, _ = orch.assess_file(EXAMPLES / "fortigate_enterprise.conf")
        ckl_path = export_stig_ckl(res, tmp_path / "fw.ckl")
        root = SafeET.fromstring(ckl_path.read_bytes())
        assert root.tag == "CHECKLIST"
        vulns = root.findall(".//VULN")
        assert len(vulns) >= 10
        assert any(v.findtext("./STIG_DATA[VULN_ATTRIBUTE='Vuln_Num']/ATTRIBUTE_DATA", "").startswith("STIG-FW-") for v in vulns)
    finally:
        intel.close()
        conn.close()


def test_live_validator_enforces_opt_in_scope_and_works_on_loopback() -> None:
    # Refuses without opt_in_active_probe
    with pytest.raises(ScopeViolationError, match="opt_in_active_probe"):
        validate_blocked_traffic(LiveProbeSpec(
            targets=[("127.0.0.1", 80)], authorized=True, authorization_ref="SOW-1", allowed_scope=["127.0.0.1"],
        ))
    # Refuses target outside scope
    with pytest.raises(ScopeViolationError, match="NOT within authorized"):
        validate_blocked_traffic(LiveProbeSpec(
            targets=[("8.8.8.8", 443)], opt_in_active_probe=True, authorized=True,
            authorization_ref="SOW-1", allowed_scope=["127.0.0.1"],
        ))
    # Dry-run succeeds cleanly
    dry = validate_blocked_traffic(LiveProbeSpec(
        targets=[("127.0.0.1", 443)], opt_in_active_probe=True, dry_run=True,
        authorized=True, authorization_ref="SOW-1", allowed_scope=["127.0.0.1"],
    ))
    assert dry["mode"] == "dry_run" and dry["results"][0]["status"] == "DRY_RUN"

    # Active loopback check: open ephemeral socket fails `expected_blocked=True`!
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        active = validate_blocked_traffic(LiveProbeSpec(
            targets=[("127.0.0.1", port)], expected_blocked=True, opt_in_active_probe=True,
            dry_run=False, authorized=True, authorization_ref="SOW-1", allowed_scope=["127.0.0.1"],
        ))
        assert active["failed_expectations"] == 1
        assert active["results"][0]["verdict"] == "FAIL"


def test_cli_new_commands_smoke(tmp_path: Path) -> None:
    runner = CliRunner()
    ws = str(tmp_path / "ws")
    assert runner.invoke(cli_app, ["hygiene", str(EXAMPLES / "fortigate_enterprise.conf"), "--workspace", ws]).exit_code == 0
    assert runner.invoke(cli_app, ["what-if", str(EXAMPLES / "fortigate_enterprise.conf"), str(EXAMPLES / "whatif_proposed_rule.json"), "--workspace", ws]).exit_code == 0
    assert runner.invoke(cli_app, ["import-hits", str(EXAMPLES / "fortigate_enterprise.conf"), str(EXAMPLES / "sample_hits.csv"), "--window-days", "90", "--workspace", ws]).exit_code == 0
    # PCI DSS matrix fails against intentionally insecure fortigate_enterprise.conf -> exit 1!
    r_mat = runner.invoke(cli_app, ["seg-matrix", str(EXAMPLES / "fortigate_enterprise.conf"), str(EXAMPLES / "pci_dss_matrix.yaml"), "--workspace", ws])
    assert r_mat.exit_code == 1
    out = tmp_path / "ckl_out"
    r_ckl = runner.invoke(cli_app, ["assess", str(EXAMPLES / "fortigate_enterprise.conf"), "-f", "stig-ckl", "-o", str(out), "--workspace", ws])
    assert r_ckl.exit_code == 0 and list(out.glob("*.ckl"))
