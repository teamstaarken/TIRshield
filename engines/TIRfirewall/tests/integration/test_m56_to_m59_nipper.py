"""Integration tests for P0 Nipper-parity enhancements M56 through M59 + HTML report views."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirfirewall.core.config import AppConfig, BrandingConfig
from tirfirewall.core.constants import MODULE_REGISTRY, RiskDomain, Severity
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import (
    AdminAccount,
    AdminSecurityConfig,
    AssetInfo,
    NormalizedFirewallConfig,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.cis.engine import evaluate_benchmarks, load_benchmarks
from tirfirewall.engines.readiness.defaults import evaluate_vendor_defaults
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.remediation.snippets import generate_remediation_snippets
from tirfirewall.reporting.html_report import export_html
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_module_registry_contains_m01_to_m59() -> None:
    for i in range(1, 60):
        assert f"M{i:02d}" in MODULE_REGISTRY


def test_m56_vendor_default_intelligence() -> None:
    # FortiGate with omitted trusthost & pre-login-banner
    fgt = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="fg1", hostname="fg", vendor="Fortinet", platform="FortiGate"),
        admin=AdminSecurityConfig(accounts=[AdminAccount(username="admin")]),
    )
    items, findings = evaluate_vendor_defaults(fgt)
    assert any(i["setting"] == "system.admin.trusthost" and i["source"] == "implicit_vendor_default" for i in items)
    assert any(f.check_id == "DEF-FGT-001" and f.metadata["default_source"] == "implicit_vendor_default" for f in findings)
    assert any(f.check_id == "DEF-FGT-003" for f in findings)
    assert fgt.vendor_extensions["default_config_intelligence"]

    # Palo Alto omitted idle-timeout & password complexity
    pa = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="pa1", hostname="pa", vendor="Palo Alto", platform="PA-3220"),
    )
    _, pa_f = evaluate_vendor_defaults(pa)
    assert {f.check_id for f in pa_f} >= {"DEF-PA-001", "DEF-PA-002"}

    # Cisco ASA omitted ssh version
    asa = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="asa1", hostname="asa", vendor="Cisco", platform="ASA"),
    )
    _, asa_f = evaluate_vendor_defaults(asa)
    assert any(f.check_id == "DEF-ASA-001" for f in asa_f)

    # Juniper SRX omitted idle timeout
    srx = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="srx1", hostname="srx", vendor="Juniper", platform="SRX"),
    )
    _, srx_f = evaluate_vendor_defaults(srx)
    assert any(f.check_id == "DEF-SRX-001" for f in srx_f)

    # MikroTik no native MFA default
    mtk = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="mtk1", hostname="mtk", vendor="MikroTik", platform="RouterOS"),
    )
    _, mtk_f = evaluate_vendor_defaults(mtk)
    assert any(f.check_id == "DEF-MTK-002" for f in mtk_f)

    # F5 BIG-IP omitted idle timeout default
    f5 = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="f51", hostname="f5", vendor="F5", platform="BIG-IP AWAF"),
    )
    _, f5_f = evaluate_vendor_defaults(f5)
    assert any(f.check_id == "DEF-F5-001" for f in f5_f)


def test_m57_expanded_vendor_benchmark_packs() -> None:
    packs = load_benchmarks()
    by_id = {p["benchmark_id"]: len(p["controls"]) for p in packs}
    assert by_id["TIR-CIS-FORTIGATE"] >= 10
    assert by_id["TIR-CIS-PALOALTO"] >= 8
    assert by_id["TIR-CIS-CISCO-ASA"] >= 8
    assert by_id["TIR-CIS-JUNIPER-SRX"] >= 6
    assert by_id["TIR-CIS-CHECKPOINT"] >= 6
    assert by_id["TIR-CIS-SOPHOS-XGS"] >= 5
    assert by_id["TIR-CIS-BSD-PF"] >= 5
    assert by_id["TIR-CIS-MIKROTIK"] >= 5

    # OPNsense must also match TIR-CIS-BSD-PF
    opn = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="opn1", hostname="opn", vendor="OPNsense", platform="OPNsense"),
    )
    ctrls, _, _ = evaluate_benchmarks(opn, [])
    assert any(c.benchmark_id == "TIR-CIS-BSD-PF" for c in ctrls)


def test_m58_control_level_evidence_and_report_views(tmp_path: Path) -> None:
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
        res, _ = orch.assess_file(EXAMPLES / "fortigate_enterprise.conf", engagement_id="ENG-NP", asset_id="fg-np")
        assert res.benchmark_coverage is not None
        assert res.benchmark_coverage.domain_breakdown
        assert "administrative_security" in res.benchmark_coverage.domain_breakdown

        failed_ctrl = next(c for c in res.controls if c.status.value == "FAIL" and c.finding_ids)
        assert failed_ctrl.evidence_snapshot
        assert failed_ctrl.evidence_summary.startswith("FAIL evidence:")
        assert failed_ctrl.evaluation_basis in ("finding_correlation", "includes_vendor_default")

        # Verify custom HTML report views (full, executive, technical, compliance, assessor)
        brand = BrandingConfig(client_name="Acme", primary_color_hex="#112233")
        exec_html = export_html([res], tmp_path / "exec.html", brand, report_view="executive").read_text(encoding="utf-8")
        assert "View: executive" in exec_html
        assert "Detailed Technical Findings" not in exec_html
        assert "CIS-Aligned Benchmark Compliance" not in exec_html

        comp_html = export_html([res], tmp_path / "comp.html", brand, report_view="compliance").read_text(encoding="utf-8")
        assert "CIS-Aligned Benchmark Compliance" in comp_html
        assert "Detailed Technical Findings" not in comp_html

        tech_html = export_html([res], tmp_path / "tech.html", brand, report_view="technical").read_text(encoding="utf-8")
        assert "Detailed Technical Findings" in tech_html
        assert "CIS-Aligned Benchmark Compliance" not in tech_html

        with pytest.raises(ValueError, match="Unsupported report view"):
            export_html([res], tmp_path / "bad.html", brand, report_view="invalid")
    finally:
        intel.close()
        conn.close()


@pytest.mark.parametrize(
    ("vendor", "check_id", "expected_substr"),
    [
        ("Fortinet", "RB-001", "config firewall policy"),
        ("Fortinet", "VPN-003", "aes256gcm-prfsha384"),
        ("Fortinet", "LOG-001", "enc-algorithm high"),
        ("Palo Alto", "RB-016", "application"),
        ("Palo Alto", "DEF-PA-001", "idle-timeout 10"),
        ("Cisco", "DEF-ASA-001", "ssh version 2"),
        ("Juniper", "RB-001", "deactivate security policies"),
        ("Check Point", "RB-012", "track.type"),
        ("Sophos", "ADM-001", "Device access"),
        ("pfSense", "RB-001", "pfctl -sr"),
        ("OPNsense", "RB-001", "pfctl -sr"),
        ("MikroTik", "ADM-002", "/ip service disable"),
        ("AWS", "RB-001", "aws network-firewall"),
    ],
)
def test_m59_vendor_remediation_library(vendor: str, check_id: str, expected_substr: str) -> None:
    f = Finding(
        check_id=check_id,
        module_id="M06",
        title=f"Test {check_id}",
        asset_id="a1",
        asset_hostname="fw",
        asset_vendor=vendor,
        rule_id="42",
        target="port1",
        severity=Severity.HIGH,
        risk_domain=RiskDomain.CONFIGURATION,
        observation="obs",
        technical_evidence="ev",
        security_impact="imp",
        business_impact="biz",
        recommendation="rec",
    )
    sn = generate_remediation_snippets(f)
    combined = sn["apply"] + "\n" + sn["verify"]
    assert expected_substr in combined
    assert sn["rollback"]
    assert "ADVISORY ONLY" in sn["disclaimer"]
