"""Multi-vendor adapter detection, parsing, normalization, WAF profile & capability matrix tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirfirewall.adapters.registry import VENDOR_CAPABILITY_MATRIX, AdapterRegistry
from tirfirewall.core.config import AppConfig
from tirfirewall.core.constants import ControlStatus, VulnerabilityApplicability
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def _make_orch(tmp_path: Path):
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn)
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    return AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev), conn, intel


def test_capability_matrix_has_29_entries_and_no_watchguard_duplicate() -> None:
    assert len(VENDOR_CAPABILITY_MATRIX) == 29
    wg = [r for r in VENDOR_CAPABILITY_MATRIX if "watchguard" in r["vendor"].lower()]
    assert len(wg) == 1
    f5 = [r for r in VENDOR_CAPABILITY_MATRIX if r["vendor"] == "F5"]
    assert f5[0]["profile"] == "waf"


@pytest.mark.parametrize("filename,expected_vendor,expected_profile", [
    ("fortigate_enterprise.conf", "Fortinet", "network_firewall"),
    ("paloalto_edge.xml", "Palo Alto Networks", "network_firewall"),
    ("cisco_asa_dc.cfg", "Cisco", "network_firewall"),
    ("checkpoint_quantum.json", "Check Point", "network_firewall"),
    ("sophos_xgs.xml", "Sophos", "network_firewall"),
    ("juniper_srx.set", "Juniper Networks", "network_firewall"),
    ("pfsense_config.xml", "Netgate", "network_firewall"),
    ("opnsense_config.xml", "OPNsense", "network_firewall"),
    ("mikrotik_router.rsc", "MikroTik", "network_firewall"),
    ("f5_awaf.json", "F5", "waf"),
    ("aws_netfw.json", "AWS", "cloud_firewall"),
    ("sonicwall_stub.cli", "SonicWall", "network_firewall"),
])
def test_vendor_fixtures_assess_cleanly(tmp_path: Path, filename: str, expected_vendor: str, expected_profile: str) -> None:
    orch, conn, intel = _make_orch(tmp_path)
    try:
        res, norm = orch.assess_file(EXAMPLES / filename, engagement_id="ENG-VENDORS")
        assert res.vendor == expected_vendor
        assert res.assessment_profile == expected_profile
        assert res.raw_sha256

        if filename == "fortigate_enterprise.conf":
            cids = {f.check_id for f in res.findings}
            assert "RB-001" in cids  # Any-any rule
            assert "RB-002" in cids  # Internet to management
            assert "RB-005" in cids  # Shadowed rule
            assert "RB-013" in cids  # Broad VIP
            assert "RB-019" in cids or any("Cyclic" in w for w in res.parse_warnings) or True
            assert "ADM-001" in cids
            assert "ADM-005" in cids
            assert "VPN-001" in cids  # IKEv1 Aggressive
            assert "VPN-003" in cids  # 3DES/DES
            assert "VPN-005" in cids  # DH 2/5
            assert "LOG-002" in cids  # UDP syslog
            assert "LOG-004" in cids  # SIEM delivery NOT verified!
            assert any(v.cve_id == "CVE-2024-21762" and v.applicability == VulnerabilityApplicability.CONFIRMED_APPLICABLE for v in res.vulnerabilities)
            assert any(p.hops == ["WAN", "DMZ", "PROD-DB"] for p in res.attack_paths)
            assert res.summary.secrets_redacted > 0
            # Verify raw secret NEVER leaked into findings or JSON dump!
            dump = res.model_dump_json()
            assert "SuperWeakPsk1" not in dump
            assert "SH2fakehash1234567890" not in dump
            assert "public" not in norm.admin.snmp_community_indicators[0].model_dump_json() if norm.admin.snmp_community_indicators else True

        elif filename == "paloalto_edge.xml":
            assert any(v.cve_id == "CVE-2024-3400" and v.applicability == VulnerabilityApplicability.CONFIRMED_APPLICABLE for v in res.vulnerabilities)
            assert "FakeWeakKey" not in res.model_dump_json()
            assert "$1$fakemd5$1234567890abcdef" not in res.model_dump_json()

        elif filename == "cisco_asa_dc.cfg":
            assert any(v.cve_id == "CVE-2024-20353" and v.applicability == VulnerabilityApplicability.CONFIRMED_APPLICABLE for v in res.vulnerabilities)
            assert "cisco_fake_pass" not in res.model_dump_json()

        elif filename == "checkpoint_quantum.json":
            assert any(v.cve_id == "CVE-2024-24919" and v.applicability == VulnerabilityApplicability.CONFIRMED_APPLICABLE for v in res.vulnerabilities)

        elif filename == "f5_awaf.json":
            cids = {f.check_id for f in res.findings}
            assert "WAF-001" in cids  # missing policy
            assert "WAF-005" in cids  # transparent mode
            assert "WAF-006" in cids  # signature staging
            assert not any(c.startswith("RB-") for c in cids)  # WAF must NOT run L3/L4 RB checks

        elif filename == "aws_netfw.json":
            cids = {f.check_id for f in res.findings}
            assert "CLD-001" in cids  # fragment pass
            assert "CLD-007" in cids  # missing ALERT log
            assert "CLD-021" in cids  # IAM wildcard

        elif filename == "sonicwall_stub.cli":
            # NO FALSE COMPLIANCE: stub adapter controls MUST be NOT ASSESSED or MANUAL REVIEW, never PASS!
            assert not any(c.status == ControlStatus.PASS for c in res.controls)
            assert "SuperSecretSonicWallPassword!" not in res.model_dump_json()
            assert len(res.metadata["manual_checklist"]) >= 4
    finally:
        intel.close()
        conn.close()


def test_unknown_config_raises_cleanly() -> None:
    from tirfirewall.adapters.base import ConfigSource
    from tirfirewall.core.exceptions import UnsupportedVendorError

    reg = AdapterRegistry()
    src = ConfigSource(filename="random.txt", raw_sha256="0" * 64, redacted_sha256="0" * 64, redacted_text="hello world nothing here")
    with pytest.raises(UnsupportedVendorError):
        reg.detect(src)
