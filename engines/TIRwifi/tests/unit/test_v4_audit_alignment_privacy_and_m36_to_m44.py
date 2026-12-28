"""Unit & integration tests for v4 expert audit alignment, BT privacy masking, and M36..M44."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from tirwifi.core.models import (
    AccessPointRecord,
    Band,
    BluetoothDeviceRecord,
    EngagementRecord,
    EvidenceLevel,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    OperatorRole,
    PMFStatus,
    ValidationStatus,
)
from tirwifi.core.risk import RiskScoringEngine
from tirwifi.core.secrets import EncryptedSecretVault
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.engine.orchestrator import AssessmentOrchestrator
from tirwifi.modules.m02_rogue_ap import RogueAPDetectionModule
from tirwifi.modules.m04_enterprise_eap import EnterpriseEAPModule
from tirwifi.modules.m08_infrastructure_cfg import InfrastructureConfigModule
from tirwifi.modules.m13_pentest_validation import PentestValidationModule
from tirwifi.modules.m16_protocol_security import AdvancedProtocolModule
from tirwifi.modules.m17_rf_spectrum import RFSpectrumModule
from tirwifi.modules.m26_attack_surface import WirelessAttackSurfaceModule
from tirwifi.modules.m28_resilience import WirelessResilienceModule
from tirwifi.modules.m33_compliance_benchmark import ComplianceBenchmarkModule
from tirwifi.modules.m34_coverage import AssessmentCoverageModule
from tirwifi.modules.m36_network_autodiscovery import IntelligentAutoDiscoveryModule
from tirwifi.modules.m37_credential_management import AutomatedCredentialManagementModule
from tirwifi.modules.m38_controller_integration import WirelessControllerIntegrationModule
from tirwifi.modules.m39_client_assessment import AutomatedClientAssessmentModule
from tirwifi.modules.m40_radius_nac_assessment import AdvancedRADIUSNACModule
from tirwifi.modules.m41_segmentation_reachability import SegmentationReachabilityModule
from tirwifi.modules.m42_config_drift import WirelessConfigDriftModule
from tirwifi.modules.m43_continuous_monitoring import ContinuousMonitoringAlertModule
from tirwifi.modules.m44_evidence_qa import AutomatedEvidenceQAModule
from tirwifi.reporting.generator import ReportGenerator


def _make_sample_aps() -> list[AccessPointRecord]:
    return [
        AccessPointRecord(
            ssid="CorpWiFi",
            bssid="60:32:B1:FE:D3:D9",
            band=Band.BAND_2_4GHZ,
            channel=4,
            security_mode="WPA2-Personal",
            pmf_status=PMFStatus.CAPABLE,
            network_role="corporate",
            rssi_dbm=-48,
        ),
        AccessPointRecord(
            ssid="",
            bssid="66:32:B1:FE:D3:D9",  # sibling virtual LAA BSSID sharing lower 5 octets
            band=Band.BAND_2_4GHZ,
            channel=8,
            security_mode="WPA2-Personal",
            pmf_status=PMFStatus.CAPABLE,
            network_role="unknown",
            rssi_dbm=-50,
        ),
        AccessPointRecord(
            ssid="NeighborNet",
            bssid="11:22:33:44:55:66",
            band=Band.BAND_2_4GHZ,
            channel=10,
            security_mode="WPA2-Personal",
            pmf_status=PMFStatus.DISABLED,
            network_role="unknown",
            rssi_dbm=-68,
        ),
    ]


def test_module_counters_and_coverage_math_consistency(tmp_path: Path, authorized_engagement: EngagementRecord) -> None:
    db = TIRwifiStorage(tmp_path / "cov_math.db")
    db.save_engagement(authorized_engagement)
    aps = _make_sample_aps()

    # M04 with 0 enterprise APs / profiles must be NOT_APPLICABLE (never COMPLETED 0/0)
    m04 = EnterpriseEAPModule(db).run(authorized_engagement, access_points=aps)
    assert m04.status == ModuleExecutionStatus.NOT_APPLICABLE
    assert m04.assets_tested == 0

    # M08 without controller snapshot must be NOT_TESTED (never COMPLETED 0/0)
    m08 = InfrastructureConfigModule(db).run(authorized_engagement, access_points=aps, controller_snapshot=None)
    assert m08.status == ModuleExecutionStatus.NOT_TESTED
    assert m08.assets_in_scope == len(aps)
    assert m08.assets_tested == 0
    assert m08.coverage_pct == 0.0

    # Model invariant also prevents COMPLETED when 0 tested
    forced = ModuleExecutionResult(module_id="M08", module_name="Test", status="COMPLETED", assets_in_scope=5, assets_tested=0)
    assert forced.status == ModuleExecutionStatus.NOT_TESTED
    assert forced.coverage_pct == 0.0

    # M16 & M17 coverage math must never emit 10/10 (50%) or disagree with Coverage table
    m16 = AdvancedProtocolModule(db).run(authorized_engagement, access_points=aps, has_monitor_capture=False)
    assert m16.status == ModuleExecutionStatus.PARTIAL
    assert m16.assets_in_scope == len(aps)
    assert m16.assets_tested == len(aps)
    assert m16.coverage_pct == 100.0

    m17 = RFSpectrumModule(db).run(authorized_engagement, access_points=aps)
    assert m17.status == ModuleExecutionStatus.PARTIAL
    assert m17.assets_in_scope == len(aps)
    assert m17.assets_tested == len(aps)
    assert m17.coverage_pct == 100.0

    m34 = AssessmentCoverageModule(db).run(
        authorized_engagement,
        access_points=aps,
        rf_observations=db.list_rf_observations(authorized_engagement.engagement_id),
        module_results=[m04, m08, m16, m17],
    )
    rf_area = next(a for a in m34.artifacts["areas"] if a["area"] == "RF Spectrum & Interference")
    m17_row = next(m for m in m34.artifacts["module_statuses"] if m["module_id"] == "M17")
    assert rf_area["assets_in_scope"] == m17_row["assets_in_scope"] == m17.assets_in_scope
    assert rf_area["assets_tested"] == m17_row["assets_tested"] == m17.assets_tested
    assert rf_area["coverage_pct"] == m17_row["coverage_pct"] == m17.coverage_pct == 100.0


def test_finding_quality_anti_e5_overclaim_and_consolidated_rf(tmp_path: Path, authorized_engagement: EngagementRecord) -> None:
    db = TIRwifiStorage(tmp_path / "quality.db")
    authorized_engagement.corporate_ssids = ["CorpWiFi"]
    authorized_engagement.approved_aps = []
    db.save_engagement(authorized_engagement)
    aps = _make_sample_aps()

    # 1. M02 unlisted corporate SSID -> Operational Weakness / Suspected Unauthorized Asset
    m02 = RogueAPDetectionModule(db).run(authorized_engagement, access_points=aps)
    f_unlisted = next(f for f in m02.findings if f.check_id == "M02-SUSPICIOUS-CORP-SSID")
    assert f_unlisted.category == FindingCategory.OPERATIONAL_WEAKNESS
    assert f_unlisted.finding_classification == FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET
    assert f_unlisted.validation_status == ValidationStatus.SUSPECTED

    # 2. M26 must NOT flag sibling virtual LAA BSSID (66:32:B1:FE:D3:D9 vs 60:32:B1:FE:D3:D9)
    m26 = WirelessAttackSurfaceModule(db).run(authorized_engagement, access_points=aps)
    hotspot_findings = [f for f in m26.findings if f.check_id == "M26-MOBILE-HOTSPOT"]
    assert not any("66:32:B1:FE:D3:D9" in f.mac_bssid for f in hotspot_findings)

    # 3. M28 must NOT report single-AP lack of redundancy from passive single-scan without controller inventory
    m28 = WirelessResilienceModule(db).run(authorized_engagement, access_points=aps, controller_snapshot=None)
    assert m28.status == ModuleExecutionStatus.NOT_TESTED
    assert not any(f.check_id == "M28-AP-SINGLE-POINT-OF-FAILURE" for f in m28.findings)

    # 4. M17 consolidates Channels 4, 8, 10 into ONE parent finding without fake est_utilization claims
    m17 = RFSpectrumModule(db).run(authorized_engagement, access_points=aps)
    rf_parents = [f for f in m17.findings if f.check_id == "M17-OVERLAPPING-24GHZ"]
    assert len(rf_parents) == 1
    assert "4, 8, 10" in rf_parents[0].affected_asset
    assert len(rf_parents[0].consolidated_children) == 3
    assert "est_utilization" not in rf_parents[0].evidence

    # 5. M33 passive PSK finding + passive M16 on same BSSID must NEVER inflate M33 to E5 / Validated Vulnerability
    m16 = AdvancedProtocolModule(db).run(authorized_engagement, access_points=aps)
    m33 = ComplianceBenchmarkModule(db).run(authorized_engagement, access_points=aps, controller_snapshot=None)
    f_psk = next(f for f in m33.findings if f.check_id == "M33-BASELINE-8021X")
    scored, _ = RiskScoringEngine.score_engagement(list(m16.findings) + [f_psk])
    f_psk_scored = next(f for f in scored if f.check_id == "M33-BASELINE-8021X")
    assert f_psk_scored.evidence_level == EvidenceLevel.E1
    assert f_psk_scored.finding_classification == FindingClassification.CONFIGURATION_GAP
    assert f_psk_scored.validation_status == ValidationStatus.SUSPECTED


def test_provisional_auto_scope_and_bt_privacy_masking(tmp_path: Path) -> None:
    db = TIRwifiStorage(tmp_path / "privacy_auto.db")
    orch = AssessmentOrchestrator(db)
    fake_ctx = {
        "ssid": "CorpLab",
        "bssid": "00:11:22:33:44:55",
        "connected": True,
        "ip_configuration": {
            "ipv4_addresses": ["192.168.10.50"],
            "subnets_cidr": ["172.31.64.0/20", "192.168.10.0/24"],
            "default_gateways": ["192.168.10.1"],
        },
        "dns": {"dns_servers": [], "dns_suffixes": []},
        "dhcp": {"dhcp_servers": []},
        "adapters": [],
        "network_type": "corporate",
        "network_signature": "sig-test",
    }
    bt = BluetoothDeviceRecord(
        address="E4:50:EB:78:D3:D9",
        address_type="Public",
        device_name="Savita's MacBook Pro",
        protocol_type="BR/EDR",
        manufacturer="Apple, Inc.",
        pairing_mode="Legacy",
        bluetooth_version="2.0",
    )
    ap = AccessPointRecord(
        ssid="CorpLab",
        bssid="00:11:22:33:44:55",
        band=Band.BAND_5GHZ,
        channel=36,
        security_mode="WPA2-Personal",
    )
    res = orch.run_auto_assessment(
        engagement_id="ENG-AUTO-PRIV",
        host_context_override=fake_ctx,
        preloaded_aps=[ap],
        preloaded_bt=[bt],
        output_dir=tmp_path / "auto_rep",
        live_scan=False,
    )
    eng = db.get_engagement("ENG-AUTO-PRIV")
    assert eng is not None
    assert eng.authorization_confirmed is False
    assert eng.authorized_cidrs == []
    assert eng.corporate_test_targets == []

    html_default = Path(res["reports"]["html"]).read_text(encoding="utf-8")
    json_default = Path(res["reports"]["json"]).read_text(encoding="utf-8")
    csv_default = Path(res["reports"]["csv"]).read_text(encoding="utf-8")

    # Clean authorization/scope wording
    assert "Confirmed (Confirmed=False)" not in html_default
    assert "Not Supplied — Provisional Discovery Only" in html_default
    assert "172.31.64.0/20" not in html_default

    # Executive BT privacy masking enforced across all default outputs
    for content in (html_default, json_default, csv_default):
        assert "Savita's MacBook Pro" not in content
        assert "E4:50:EB:78:D3:D9" not in content
        assert "Masked-BT-D3D9" in content

    # Non-privileged role cannot unlock Restricted Technical Annexure
    gen = ReportGenerator(db)
    unauth_out = gen.generate_all(
        engagement_id="ENG-AUTO-PRIV",
        output_dir=tmp_path / "rep_auditor",
        formats=["html", "json"],
        include_restricted_annex=True,
        operator_role=OperatorRole.AUDITOR,
    )
    assert "Savita's MacBook Pro" not in Path(unauth_out["html"]).read_text(encoding="utf-8")

    # Privileged Lead Assessor with explicit --include-restricted-annex receives the annex
    auth_out = gen.generate_all(
        engagement_id="ENG-AUTO-PRIV",
        output_dir=tmp_path / "rep_lead",
        formats=["html", "json"],
        include_restricted_annex=True,
        operator_role=OperatorRole.LEAD_ASSESSOR,
    )
    html_auth = Path(auth_out["html"]).read_text(encoding="utf-8")
    assert "Restricted Technical Annexure" in html_auth
    assert "Savita's MacBook Pro" in html_auth or "Savita&#39;s MacBook Pro" in html_auth
    auth_json = json.loads(Path(auth_out["json"]).read_text(encoding="utf-8"))
    assert auth_json["execution_summary"]["restricted_bluetooth_annex"][0]["device_name"] == "Savita's MacBook Pro"


def test_modules_m36_to_m44_end_to_end(tmp_path: Path, authorized_engagement: EngagementRecord) -> None:
    db = TIRwifiStorage(tmp_path / "m36_44.db")
    db.save_engagement(authorized_engagement)
    aps = _make_sample_aps()

    # M36 Intelligent Auto-Discovery
    m36 = IntelligentAutoDiscoveryModule(db).run(
        authorized_engagement,
        host_context_override={
            "ssid": "CorpWiFi",
            "bssid": "60:32:B1:FE:D3:D9",
            "connected": True,
            "ip_configuration": {
                "ipv4_addresses": ["192.168.1.50"],
                "subnets_cidr": ["192.168.1.0/24"],
                "default_gateways": ["192.168.1.1"],
            },
            "dns": {"dns_servers": [], "dns_suffixes": []},
            "dhcp": {"dhcp_servers": []},
            "network_signature": "sig1",
        },
        preloaded_aps=aps,
    )
    assert m36.module_id == "M36"
    assert m36.assets_tested > 0

    # M37 Credential Vault Health, Expiry & Audit Trail
    vault = EncryptedSecretVault(tmp_path / "vault", use_os_protection=False)
    past_exp = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    soon_exp = (datetime.now(UTC) + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    vault.set_secret(authorized_engagement.engagement_id, "old_token", "api", "super-secret-value-1", expires_at=past_exp)
    vault.set_secret(authorized_engagement.engagement_id, "soon_token", "api", "super-secret-value-2", expires_at=soon_exp)
    m37 = AutomatedCredentialManagementModule(db).run(authorized_engagement, vault=vault)
    assert any(f.check_id == "M37-CREDENTIAL-INVALID-EXPIRED" for f in m37.findings)
    assert any(f.check_id == "M37-CREDENTIAL-EXPIRING-SOON" for f in m37.findings)
    assert "super-secret-value-1" not in json.dumps(m37.artifacts)

    # M38 Multi-Vendor Controller API Integration
    def _mock_wlc(request: httpx.Request) -> httpx.Response:
        if "rogue" in request.url.path:
            return httpx.Response(200, json={"rogues": [{"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "EvilCorp"}]})
        if "/aps" in request.url.path or "network-device" in request.url.path:
            return httpx.Response(200, json={"aps": [{"bssid": "60:32:B1:FE:D3:D9", "ssid": "CorpWiFi", "channel": 6}]})
        return httpx.Response(200, json={"data": {"firmware_version": "8.10.0.5"}})

    m38 = WirelessControllerIntegrationModule(db).run(
        authorized_engagement,
        vendor="aruba",
        controller_url="https://wlc.example.local",
        api_token="tok123456",
        transport=httpx.MockTransport(_mock_wlc),
    )
    assert m38.status == ModuleExecutionStatus.COMPLETED
    assert m38.artifacts["ap_count"] == 1
    assert any(f.check_id == "M38-CONTROLLER-ROGUE-ALERT" for f in m38.findings)

    # M39 Automated Client Assessment
    xml_prof = tmp_path / "corp.xml"
    xml_prof.write_text(
        "<WLANProfile><name>CorpWiFi</name><connectionMode>auto</connectionMode>"
        "<MSM><security><authEncryption><authentication>WPA2</authentication>"
        "<encryption>TKIP</encryption></authEncryption></security></MSM></WLANProfile>",
        encoding="utf-8",
    )
    m39 = AutomatedClientAssessmentModule(db).run(
        authorized_engagement,
        access_points=aps,
        client_profile_paths=[xml_prof],
        collect_local_os_profiles=False,
    )
    assert m39.status == ModuleExecutionStatus.COMPLETED
    assert m39.assets_tested >= 1

    # M40 Unified RADIUS & NAC
    m40 = AdvancedRADIUSNACModule(db).run(
        authorized_engagement,
        controller_snapshot={
            "radius_servers": [{"host": "10.0.0.5", "radsec_enabled": False, "shared_secret": "short"}],
            "nac_policy": {"mab_enabled": True, "mab_strict_device_profiling": False},
        },
    )
    assert m40.status == ModuleExecutionStatus.COMPLETED
    assert len(m40.findings) >= 1

    # M41 Segmentation & Approved Service Allowlist (PARTIAL when policy-only without live guest probe)
    m41 = SegmentationReachabilityModule(db).run(
        authorized_engagement,
        controller_snapshot={"segmentation_policy": {"guest_to_corp_isolated": False, "client_to_client_isolated": True}},
    )
    assert m41.status in (ModuleExecutionStatus.PARTIAL, ModuleExecutionStatus.COMPLETED)
    assert len(m41.findings) >= 1

    # M42 Comprehensive Drift Detection
    m42 = WirelessConfigDriftModule(db).run(
        authorized_engagement,
        access_points=aps,
        baseline_snapshot={
            "firmware_version": "17.9.1",
            "wlan_profiles": [{"ssid": "CorpWiFi", "security_mode": "WPA3-Enterprise", "vlan_id": 10}],
            "access_points": [{"bssid": "AA:AA:AA:AA:AA:AA"}],
        },
        controller_snapshot={
            "firmware_version": "17.9.4",
            "wlan_profiles": [
                {"ssid": "CorpWiFi", "security_mode": "WPA2-Personal", "vlan_id": 20},
                {"ssid": "ShadowSSID", "security_mode": "Open", "vlan_id": 99},
            ],
        },
    )
    cids = {f.check_id for f in m42.findings}
    assert {"M42-DRIFT-SSID-INVENTORY", "M42-DRIFT-VLAN-CHANGE", "M42-DRIFT-FIRMWARE-CHANGE"} <= cids

    # M43 Continuous Monitoring & Alerting
    m43 = ContinuousMonitoringAlertModule(db).run(
        authorized_engagement,
        current_aps=aps,
        baseline_aps=aps[:1],
        bluetooth_devices=[BluetoothDeviceRecord(address="11:22:33:44:55:99", device_name="NewDev")],
        baseline_bt_addresses=[],
    )
    assert m43.status == ModuleExecutionStatus.COMPLETED
    assert len(m43.alerts) >= 1

    # M44 Automated Evidence & Report QA Gate (end-to-end via M13 too)
    m13 = PentestValidationModule(db).run(
        authorized_engagement,
        preloaded_aps=aps,
        live_scan=False,
    )
    assert "evidence_qa" in m13.artifacts
    m44 = AutomatedEvidenceQAModule(db).run(
        authorized_engagement,
        findings=m13.findings,
        module_results=[m36, m37, m38, m39, m40, m41, m42, m43],
    )
    assert m44.artifacts["summary_reconciled"] is True
    assert m44.artifacts["compliance_reconciled"] is True
