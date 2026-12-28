"""Unit tests for offline/online CVE manager, compliance mapping, and TIR ecosystem bundle exchange."""

from __future__ import annotations

import json
from pathlib import Path

from tirwifi.core.compliance import ComplianceMapper
from tirwifi.core.ecosystem import TIREcosystemBridge
from tirwifi.core.models import Finding, Severity
from tirwifi.intel.cve_manager import CVEIntelManager, version_in_range


def test_cve_version_matching_and_offline_bundle_import(tmp_path: Path, temp_storage) -> None:
    assert version_in_range("8.10.0.5", "8.0.0", "8.10.0.9") is True
    assert version_in_range("8.10.0.10", "8.0.0", "8.10.0.9") is False

    mgr = CVEIntelManager(temp_storage)
    assert len(mgr.list_cves()) >= 10
    assert mgr.match_firmware_cves(vendor="Aruba", product="", firmware_version="8.10.0.5") == []

    custom_bundle = tmp_path / "extra_cves.json"
    custom_bundle.write_text(
        json.dumps(
            {
                "cves": [
                    {
                        "cve_id": "CVE-2026-99999",
                        "category": "firmware",
                        "vendor": "Ruckus",
                        "product": "SmartZone",
                        "min_version": "6.0.0",
                        "max_version": "6.1.2",
                        "cvss_score": 8.1,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        "cwe": "CWE-287",
                        "title": "Test Offline Bundle Advisory",
                        "description": "Offline bundle test.",
                        "remediation": "Upgrade to 6.1.3",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert mgr.import_bundle_file(custom_bundle) == 1
    assert len(mgr.match_firmware_cves(vendor="Ruckus", product="SmartZone", firmware_version="6.1.1")) == 1


def test_compliance_mapper_and_tir_ecosystem_exchange(tmp_path: Path, authorized_engagement) -> None:
    mapper = ComplianceMapper()
    f = Finding(
        finding_id="TIRWIFI-001",
        title="Rogue AP",
        severity=Severity.HIGH,
        affected_asset="Corp-WiFi",
        evidence="ev",
        description="desc",
        impact="imp",
        poc="poc",
        remediation="rem",
        module_id="M02",
    )
    mapper.enrich_finding(f)
    fws = {r.framework for r in f.compliance_refs}
    assert {"ISO/IEC 27001:2022", "NIST CSF 2.0", "CIS Controls v8", "DPDP Act, 2023 (India)"} <= fws

    # Import simulated TIRtcp & SARIF reports into TIRwifi
    tirtcp_json = tmp_path / "tirtcp.json"
    tirtcp_json.write_text(
        json.dumps({"findings": [{"title": "SNMP Exposed on WLC", "severity": "High", "host": "10.0.0.5", "cwe": "CWE-200"}]}),
        encoding="utf-8",
    )
    imported = TIREcosystemBridge.import_external_bundle(
        source_tool="tirtcp", file_path=tirtcp_json, engagement_id=authorized_engagement.engagement_id
    )
    assert len(imported) == 1
    assert imported[0].source_tool == "TIRTCP"
