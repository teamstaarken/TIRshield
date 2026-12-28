"""Comprehensive QA suite for Critical Report Audit Issues 1-8 and Modules M26-M35."""

from __future__ import annotations

import json
from pathlib import Path

from tirwifi import __version__, get_version_metadata
from tirwifi.core.lifecycle import FindingLifecycleEngine
from tirwifi.core.models import (
    AccessPointRecord,
    ApprovedAPEntry,
    Band,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    EvilTwinClassification,
    Finding,
    FindingCategory,
    ModuleExecutionStatus,
    NetworkServiceRecord,
    PMFStatus,
    RogueClassification,
    Severity,
    ValidationStatus,
    WirelessClientRecord,
)
from tirwifi.core.verification import FindingQualityVerifier
from tirwifi.modules.m05_evil_twin import EvilTwinAssessmentModule
from tirwifi.modules.m09_vulnerability import WirelessVulnerabilityModule
from tirwifi.modules.m10_client_security import ClientSecurityModule
from tirwifi.modules.m13_pentest_validation import PentestValidationModule
from tirwifi.modules.m17_rf_spectrum import RFSpectrumModule
from tirwifi.modules.m26_attack_surface import WirelessAttackSurfaceModule
from tirwifi.modules.m27_radius_auth import RADIUSAuthInfrastructureModule
from tirwifi.modules.m28_resilience import WirelessResilienceModule
from tirwifi.modules.m29_config_drift import ConfigurationDriftModule
from tirwifi.modules.m30_credential_exposure import CredentialSecretExposureModule
from tirwifi.modules.m31_segmentation import AdvancedSegmentationModule
from tirwifi.modules.m32_asset_fingerprinting import AssetFingerprintingModule
from tirwifi.modules.m33_compliance_benchmark import ComplianceBenchmarkModule
from tirwifi.modules.m34_coverage import AssessmentCoverageModule
from tirwifi.reporting.generator import ReportGenerator


def test_issue1_authoritative_version_consistency(temp_storage, authorized_engagement, tmp_path: Path) -> None:
    meta = get_version_metadata()
    assert meta["app_version"] == __version__
    assert "engine_version" in meta and "report_template_version" in meta and "db_schema_version" in meta
    assert meta["build_id"]

    j_path = tmp_path / "ver_report.json"
    ReportGenerator(temp_storage).generate_json(authorized_engagement.engagement_id, j_path)
    bundle = json.loads(j_path.read_text(encoding="utf-8"))
    assert bundle["tool_version"] == meta["app_version"]
    assert bundle["execution_summary"]["release_metadata"]["engine_version"] == meta["engine_version"]
    assert bundle["execution_summary"]["release_metadata"]["build_id"] == meta["build_id"]


def test_issue2_evil_twin_5tier_ladder_never_confirms_from_e1_alone() -> None:
    eng = EngagementRecord(
        engagement_id="ENG-ET-LADDER",
        client_name="Bank Corp",
        corporate_ssids=["Corp-WiFi"],
        authorization_confirmed=True,
    )
    # Pure E1 security + OUI divergence WITHOUT controller/LAN/NAC corroboration -> MUST remain SUSPECTED!
    e1_aps = [
        AccessPointRecord(
            ssid="Corp-WiFi",
            bssid="00:0B:86:11:22:33",
            oui_vendor="Aruba",
            band=Band.BAND_5GHZ,
            channel=36,
            security_mode="WPA3-Enterprise",
            pmf_status=PMFStatus.REQUIRED,
            rogue_classification=RogueClassification.APPROVED,
        ),
        AccessPointRecord(
            ssid="Corp-WiFi",
            bssid="00:0C:43:DE:AD:99",
            oui_vendor="MediaTek",
            band=Band.BAND_2_4GHZ,
            channel=6,
            security_mode="Open",
            pmf_status=PMFStatus.DISABLED,
            rogue_classification=RogueClassification.SUSPICIOUS,
        ),
    ]
    res_e1 = EvilTwinAssessmentModule().run(eng, access_points=e1_aps)
    et_finding = next(f for f in res_e1.findings if f.check_id == "M05-EVIL-TWIN-INDICATOR")
    assert et_finding.validation_status == ValidationStatus.SUSPECTED
    assert et_finding.evil_twin_classification == EvilTwinClassification.SUSPECTED_EVIL_TWIN.value
    assert et_finding.evidence_level == EvidenceLevel.E1


def test_issue3_krack_requires_vendor_firmware_and_dedups_unverified() -> None:
    eng = EngagementRecord(
        engagement_id="ENG-KRACK-01",
        client_name="KRACK Test",
        corporate_ssids=["Office-WPA2"],
        authorization_confirmed=True,
    )
    # Dual-band radios of same physical AP WITHOUT firmware -> 1 deduplicated UNVERIFIED Informational check
    unverified_aps = [
        AccessPointRecord(ssid="Office-WPA2", bssid="44:99:5B:4D:BC:33", oui_vendor="Unknown", band=Band.BAND_2_4GHZ, channel=6, security_mode="WPA2-Personal"),
        AccessPointRecord(ssid="Office-WPA2", bssid="44:99:5B:4D:BC:37", oui_vendor="Unknown", band=Band.BAND_5GHZ, channel=48, security_mode="WPA2-Personal"),
    ]
    m09_unv = WirelessVulnerabilityModule().run(eng, access_points=unverified_aps)
    krack_unv = [f for f in m09_unv.findings if "CVE-2017-13077" in f.cve_ids]
    assert len(krack_unv) == 1
    assert krack_unv[0].validation_status == ValidationStatus.UNVERIFIED
    assert krack_unv[0].patch_status == "Unverified"
    assert krack_unv[0].severity == Severity.INFORMATIONAL
    assert krack_unv[0].risk_score == 0.0

    # Vulnerable ArubaOS 8.1.0.0 -> Confirmed Affected
    vuln_ap = AccessPointRecord(
        ssid="Office-WPA2",
        bssid="00:0B:86:AA:00:01",
        oui_vendor="Aruba",
        vendor_model="Aruba ArubaOS",
        firmware_version="8.1.0.0",
        band=Band.BAND_5GHZ,
        channel=36,
        security_mode="WPA2-Enterprise",
    )
    m09_vuln = WirelessVulnerabilityModule().run(eng, access_points=[vuln_ap])
    krack_vuln = [f for f in m09_vuln.findings if "CVE-2017-13077" in f.cve_ids]
    assert krack_vuln and krack_vuln[0].validation_status == ValidationStatus.CONFIRMED_AFFECTED
    assert krack_vuln[0].patch_status == "Vulnerable"

    # Patched ArubaOS 8.10.0.5 -> Zero KRACK vulnerability findings
    patched_ap = vuln_ap.model_copy(update={"firmware_version": "8.10.0.5"})
    m09_ok = WirelessVulnerabilityModule().run(eng, access_points=[patched_ap])
    assert not any("CVE-2017-13077" in f.cve_ids for f in m09_ok.findings)


def test_issue4_and_issue7_lifecycle_4ids_and_rf_performance_taxonomy() -> None:
    eng = EngagementRecord(engagement_id="ENG-LIFECYCLE", client_name="QA", regulatory_region="IN", authorization_confirmed=True)
    f1 = Finding(
        finding_id="TEMP-AAAA1111",
        title="Rule X on Asset",
        severity=Severity.MEDIUM,
        affected_asset="Corp-WiFi (00:11:22:33:44:55)",
        mac_bssid="00:11:22:33:44:55",
        evidence="e1",
        description="d",
        impact="i",
        poc="p",
        remediation="r",
        engagement_id="ENG-LIFECYCLE",
        module_id="M03",
        check_id="RULE-X",
        affected_component="PSK Stack",
    )
    f2 = f1.model_copy(update={"finding_id": "TEMP-BBBB2222", "module_id": "M16", "evidence": "e2"})
    merged = FindingLifecycleEngine.deduplicate_and_assign_ids([f1, f2])
    assert len(merged) == 1
    assert merged[0].finding_id == "TIRWIFI-001"
    assert merged[0].detection_event_id.startswith("DET-")
    assert merged[0].retest_id.startswith("RET-")
    assert set(merged[0].corroborated_by_modules) == {"M03", "M16"}

    # Issue 7: Overlapping 2.4 GHz channel classified as Performance/Availability with region-qualified guidance
    ap_ch3 = AccessPointRecord(ssid="Corp-24", bssid="00:11:22:33:44:03", band=Band.BAND_2_4GHZ, channel=3)
    m17 = RFSpectrumModule().run(eng, access_points=[ap_ch3])
    rf_f = next(f for f in m17.findings if f.check_id == "M17-OVERLAPPING-24GHZ")
    assert rf_f.category == FindingCategory.PERFORMANCE_AVAILABILITY
    assert rf_f.risk_score == 0.0
    assert "IN" in rf_f.evidence and "RF spectrum" in rf_f.remediation


def test_issue5_issue6_issue8_unified_risk_execution_states_and_3_metrics(
    temp_storage, authorized_engagement, tmp_path: Path
) -> None:
    # Issue 6: Zero assets -> NOT_APPLICABLE (never marks Completed with 0 assets)
    m10_empty = ClientSecurityModule(temp_storage).run(authorized_engagement, clients=[])
    assert m10_empty.status == ModuleExecutionStatus.NOT_APPLICABLE

    m09_empty = WirelessVulnerabilityModule(temp_storage).run(authorized_engagement, access_points=[], bluetooth_devices=[])
    assert m09_empty.status == ModuleExecutionStatus.NOT_APPLICABLE

    # Issue 5 & Issue 8: Single risk score between M13 & ReportGenerator + distinct 3 metrics
    aps = [
        AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", band=Band.BAND_5GHZ, channel=36, security_mode="WPA2-Personal", pmf_status=PMFStatus.DISABLED),
    ]
    authorized_engagement.approved_aps = [ApprovedAPEntry(bssid="00:0B:86:11:22:33", ssid="Corp-WiFi", expected_security="WPA2-Personal", expected_channel=36)]
    res = PentestValidationModule(temp_storage).run(authorized_engagement, preloaded_aps=aps, live_scan=False)
    m13_score = res.artifacts["risk_summary"]["engagement_risk_index"]

    out = ReportGenerator(temp_storage).generate_all(engagement_id=authorized_engagement.engagement_id, output_dir=tmp_path / "rep", formats=["html", "json"])
    bundle = json.loads(Path(out["json"]).read_text(encoding="utf-8"))
    rs = bundle["execution_summary"]["risk_summary"]
    assert rs["engagement_risk_index"] == m13_score
    assert rs["average_validation_strength"] < 0.85  # Passive E1/E2 cannot claim 100% validation strength
    assert len(rs["risk_methodology"]) == 7

    html_txt = Path(out["html"]).read_text(encoding="utf-8")
    assert "Evidence Completeness" in html_txt and "Validation Strength" in html_txt and "Finding Confidence" in html_txt


def test_m26_to_m35_all_new_modules_and_engines(temp_storage, authorized_engagement, tmp_path: Path) -> None:
    # M26: Wireless Attack Surface
    aps = [
        AccessPointRecord(ssid="DIRECT-Printer", bssid="02:AA:BB:CC:DD:01", band=Band.BAND_2_4GHZ, channel=6, is_wifi_direct=True),
        AccessPointRecord(ssid="Corp-Repeater-Mesh", bssid="02:AA:BB:CC:DD:02", band=Band.BAND_2_4GHZ, channel=11, is_bridge_or_mesh=True),
    ]
    svcs = [NetworkServiceRecord(host="10.10.99.10", port=80, service_name="HTTP-Admin", device_category="ap_mgmt")]
    m26 = WirelessAttackSurfaceModule(temp_storage).run(
        authorized_engagement,
        access_points=aps,
        network_services=svcs,
        captive_portal={"url": "http://guest.corp.local/login", "http_only": True},
    )
    assert {"M26-WIFI-DIRECT", "M26-UNAUTHORIZED-BRIDGE", "M26-MGMT-INTERFACE-EXPOSURE", "M26-CAPTIVE-PORTAL-INSECURE"} <= {
        f.check_id for f in m26.findings
    }

    # M27: Advanced RADIUS & Authentication Infrastructure (with secret redaction!)
    m27 = RADIUSAuthInfrastructureModule(temp_storage).run(
        authorized_engagement,
        radius_config={
            "radius_servers": [
                {
                    "host": "10.10.99.25",
                    "protocol": "RADIUS_UDP",
                    "radsec_enabled": False,
                    "message_authenticator_enforced": False,
                    "accounting_enabled": False,
                    "dynamic_vlan_enabled": False,
                    "allowed_eap_methods": ["EAP-TLS", "LEAP"],
                }
            ],
            "radius_clients": [{"name": "AnyNAS", "ip_cidr": "0.0.0.0/0", "shared_secret": "testing123"}],
            "certificates": [{"subject_cn": "rad.corp.local", "chain_complete": False, "revocation_check_enabled": False, "days_to_expiry": -5}],
            "aaa_policy": {"fail_lockout_threshold": 0},
        },
    )
    m27_ids = {f.check_id for f in m27.findings}
    assert {
        "M27-RADIUS-NO-REDUNDANCY",
        "M27-RADSEC-AND-BLASTRADIUS",
        "M27-WILDCARD-NAS-CLIENT",
        "M27-WEAK-RADIUS-SHARED-SECRET",
        "M27-EAP-CERT-VALIDATION",
        "M27-WEAK-EAP-NEGOTIATION",
    } <= m27_ids
    assert all("testing123" not in f.evidence for f in m27.findings)

    # M28: Resilience & Availability
    m28 = WirelessResilienceModule(temp_storage).run(
        authorized_engagement,
        access_points=[AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:01:02:03", network_role="corporate"), AccessPointRecord(ssid="Guest-WiFi", bssid="00:0B:86:01:02:04", network_role="guest")],
        controller_snapshot={
            "controller_vendor": "Cisco",
            "management_config": {"ha_enabled": False, "backup_configured": False, "wips_enabled": False},
            "resilience_config": {"flexconnect_local_switching_acl": False},
        },
        services_telemetry={"dhcp_servers": ["10.0.0.1"], "dns_servers": ["10.0.0.2"]},
    )
    assert {"M28-CONTROLLER-NO-HA", "M28-FAILOVER-SEGMENTATION-LOSS", "M28-BACKUP-RECOVERY-GAP", "M28-DHCP-SINGLE-DEPENDENCY"} <= {
        f.check_id for f in m28.findings
    }

    # M29: Configuration Drift Detection
    baseline_snap = {
        "controller_vendor": "Aruba",
        "firmware_version": "8.10.0.10",
        "management_config": {"http_admin_enabled": False},
        "wlan_profiles": [{"ssid": "Corp-WiFi", "security_mode": "WPA3-Enterprise", "vlan_id": 10}],
    }
    ConfigurationDriftModule(temp_storage).run(authorized_engagement, controller_snapshot=baseline_snap, save_as_baseline=True)
    drifted_snap = {
        "controller_vendor": "Aruba",
        "firmware_version": "8.10.0.5",
        "management_config": {"http_admin_enabled": True},
        "wlan_profiles": [{"ssid": "Corp-WiFi", "security_mode": "WPA2-Personal", "vlan_id": 99}],
    }
    m29 = ConfigurationDriftModule(temp_storage).run(authorized_engagement, controller_snapshot=drifted_snap)
    assert {"M29-ENCRYPTION-DOWNGRADE", "M29-VLAN-DRIFT", "M29-ADMIN-CONFIG-DRIFT", "M29-FIRMWARE-DRIFT"} <= {
        f.check_id for f in m29.findings
    }

    # M30: Credential & Secret Exposure (Strictly Non-Disclosing!)
    secret_xml = tmp_path / "wlan_cleartext.xml"
    secret_xml.write_text("<WLANProfile><sharedKey><protected>false</protected><keyMaterial>SuperSecretPSK999</keyMaterial></sharedKey></WLANProfile>", encoding="utf-8")
    m30 = CredentialSecretExposureModule(temp_storage).run(
        authorized_engagement,
        client_profile_paths=[secret_xml],
        controller_snapshot={"controller_vendor": "Cisco", "management_config": {"backup_encrypted": False, "secret_masking_enabled": False}},
    )
    assert {"M30-PLAINTEXT-SECRET-EXPOSURE", "M30-INSECURE-CONFIG-BACKUP", "M30-SECRET-MASKING-DISABLED"} <= {
        f.check_id for f in m30.findings
    }
    assert all("SuperSecretPSK999" not in f.evidence for f in m30.findings)

    # M31: Advanced Network Segmentation Validation
    m31 = AdvancedSegmentationModule(temp_storage).run(
        authorized_engagement,
        segmentation_policy={"guest_to_corp_isolated": False, "iot_vlan_isolated": False, "vpn_split_zone_blocked": False, "ipv6_acl_parity": False},
    )
    assert {"M31-GUEST_TO_CORP_ISOLATED", "M31-IOT_VLAN_ISOLATED", "M31-VPN_SPLIT_ZONE_BLOCKED", "M31-IPV6_ACL_PARITY"} <= {
        f.check_id for f in m31.findings
    }

    # M32: Multi-Attribute Asset Fingerprinting (Randomized MAC never treated as permanent identity)
    m32 = AssetFingerprintingModule(temp_storage).run(
        authorized_engagement,
        access_points=aps,
        clients=[WirelessClientRecord(client_mac="DA:A1:19:11:22:33", mac_randomized=True, os_hint="Android 15", probed_ssids=["Corp-WiFi"])],
        bluetooth_devices=[BluetoothDeviceRecord(address="CA:11:22:33:44:55", address_type="Random Static", device_name="Smart-Badge", protocol_type="BLE")],
    )
    assert m32.artifacts["randomized_mac_count"] >= 2
    client_fp = next(fp for fp in m32.artifacts["fingerprints"] if fp["device_category"] == "client_station")
    assert client_fp["mac_randomized"] is True and client_fp["identity_confidence"] <= 0.55

    # M33: Compliance Benchmark (built-in + custom YAML org baseline)
    org_yaml = tmp_path / "org_baseline.yaml"
    org_yaml.write_text("require_wpa3_corporate: true\nrequire_pmf: true\n", encoding="utf-8")
    m33 = ComplianceBenchmarkModule(temp_storage).run(
        authorized_engagement,
        access_points=[AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:00:00:11", network_role="corporate", security_mode="WPA2-Personal", pmf_status=PMFStatus.DISABLED)],
        custom_benchmark_path=org_yaml,
    )
    assert {"M33-BASELINE-PMF", "M33-BASELINE-8021X", "M33-BASELINE-WPA3"} <= {f.check_id for f in m33.findings}

    # M34: Explicit Coverage Engine
    m34 = AssessmentCoverageModule(temp_storage).run(
        authorized_engagement,
        access_points=aps,
        module_results=[m26, m27, m28, m29, m30, m31, m32, m33],
        findings=m26.findings + m27.findings,
    )
    assert len(m34.artifacts["areas"]) >= 8 and len(m34.artifacts["missing_inputs"]) >= 1

    # M35: Finding Quality Verifier downgrades raw E1 vulnerability overclaim & fixes RF category
    raw_e1_vuln = Finding(
        finding_id="TEMP-E1BAD1",
        title="Claimed Confirmed from E1 Only",
        severity=Severity.HIGH,
        affected_asset="SSID: Test",
        evidence="passive only",
        description="desc",
        impact="imp",
        poc="poc",
        remediation="rem",
        engagement_id=authorized_engagement.engagement_id,
        module_id="M02",
        check_id="M02-TEST-E1",
        detection_method=DetectionMethod.PASSIVE_OS_SCAN,
        evidence_level=EvidenceLevel.E1,
        validation_status=ValidationStatus.CONFIRMED,
        category=FindingCategory.SECURITY_VULNERABILITY,
    )
    qa = FindingQualityVerifier.verify_findings([raw_e1_vuln])
    assert qa["e1_overclaim_downgrades"] == 1
    assert qa["findings"][0].validation_status == ValidationStatus.SUSPECTED


def test_cli_v3_version_and_m26_to_m35_help() -> None:
    from typer.testing import CliRunner

    from tirwifi.cli import app

    runner = CliRunner()
    ver = runner.invoke(app, ["--version"])
    assert ver.exit_code == 0
    assert f"TIRwifi v{__version__}" in ver.stdout
    assert "Engine:" in ver.stdout and "Template:" in ver.stdout and "Build:" in ver.stdout

    for cmd in (
        ["wifi", "attack-surface", "--help"],
        ["wifi", "radius", "--help"],
        ["wifi", "resilience", "--help"],
        ["wifi", "drift", "--help"],
        ["wifi", "secrets", "--help"],
        ["wifi", "fingerprint", "--help"],
        ["wifi", "compliance-benchmark", "--help"],
        ["network", "segmentation", "--help"],
        ["validate", "coverage", "--help"],
        ["validate", "verify-quality", "--help"],
    ):
        res = runner.invoke(app, cmd)
        assert res.exit_code == 0, f"Command failed: {cmd}"

