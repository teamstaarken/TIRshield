"""Unit tests for M16-M25, Plugin System, Risk Scorer, RBAC, and CycloneDX SBOM."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tirwifi.core.models import (
    AccessPointRecord,
    OperatorRole,
    PMFStatus,
    ReviewerDecision,
    Severity,
    ValidationStatus,
)
from tirwifi.core.rbac import RBACPermissionError, assert_role_permission
from tirwifi.core.risk import correlate_and_score_findings
from tirwifi.hardware.pcap_parser import build_beacon_frame, parse_pcap_capture, write_pcap
from tirwifi.modules.m16_protocol_security import AdvancedProtocolModule
from tirwifi.modules.m17_rf_spectrum import RFSpectrumModule
from tirwifi.modules.m18_nac_assessment import NACAssessmentModule
from tirwifi.modules.m19_network_services import NetworkServicesModule
from tirwifi.modules.m20_iot_security import WirelessIoTSecurityModule
from tirwifi.modules.m21_roaming_client import RoamingClientModule
from tirwifi.modules.m22_benchmarking import InfrastructureBenchmarkModule
from tirwifi.modules.m24_threat_correlation import ThreatCorrelationModule
from tirwifi.modules.m25_multisite_monitoring import MultiSiteMonitoringModule
from tirwifi.plugins.registry import PluginManager
from tirwifi.reporting.sbom import generate_cyclonedx_sbom


def test_m16_to_m25_all_modules_execute_and_produce_evidenced_outputs(
    temp_storage, authorized_engagement, tmp_path: Path
) -> None:
    # M16: 802.11r/k/v + Wi-Fi 7 MLO via PCAP roundtrip
    pcap = tmp_path / "mlo.pcap"
    write_pcap(
        pcap,
        [
            (1.0, build_beacon_frame(ssid="Corp-WiFi", bssid="00:0B:86:11:00:01", channel=36, security="WPA3-Enterprise", pmf="Capable", standard="802.11be", ft_80211r=True, rm_80211k=True, bss_80211v=True, mlo_be=True)),
            (1.1, build_beacon_frame(ssid="Guest-WiFi", bssid="00:0B:86:11:00:02", channel=3, security="Open", pmf="Disabled", standard="802.11n", bss_80211v=True)),
        ],
    )
    cap = parse_pcap_capture(pcap)
    assert cap.access_points[0].mlo_80211be_enabled is True
    assert cap.access_points[0].ft_80211r_enabled is True
    m16 = AdvancedProtocolModule(temp_storage).run(authorized_engagement, access_points=cap.access_points, has_monitor_capture=True)
    assert {"M16-WIFI7-MLO-SECURITY", "M16-80211V-NO-PMF"} <= {f.check_id for f in m16.findings}

    # M17: RF spectrum overlapping 2.4 GHz channel 3
    m17 = RFSpectrumModule(temp_storage).run(authorized_engagement, access_points=cap.access_points)
    assert any(f.check_id == "M17-OVERLAPPING-24GHZ" for f in m17.findings)
    assert any("REQUIRES_EXTERNAL_HARDWARE" in u for u in m17.unsupported_capabilities)

    # M18: NAC & MAB
    m18 = NACAssessmentModule(temp_storage).run(
        authorized_engagement,
        nac_data={"mab_enabled": True, "mab_strict_device_profiling": False, "dynamic_vlan_enabled": False},
    )
    assert {"M18-MAB-UNRESTRICTED", "M18-NO-DYNAMIC-VLAN"} <= {f.check_id for f in m18.findings}

    # M19: Network Services
    m19 = NetworkServicesModule(temp_storage).run(
        authorized_engagement,
        telemetry={"dhcp_servers": ["10.0.0.1", "10.0.0.99"], "approved_dhcp_servers": ["10.0.0.1"], "llmnr_observed": True},
    )
    assert {"M19-ROGUE-DHCP", "M19-LLMNR-NBTNS"} <= {f.check_id for f in m19.findings}

    # M20: IoT Security + Zigbee capture
    z_cap = tmp_path / "zigbee.json"
    z_cap.write_text(json.dumps({"zigbee_devices": [{"pan_id": "0x1A2B", "default_tc_link_key": True}]}), encoding="utf-8")
    m20 = WirelessIoTSecurityModule(temp_storage).run(
        authorized_engagement,
        iot_devices=[{"name": "Cam-1", "category": "cctv", "ip": "10.0.0.50", "vlan_segment": "corporate", "unauthenticated_admin_or_stream": True}],
        zigbee_capture_path=z_cap,
    )
    assert {"M20-IOT-ON-CORP-VLAN", "M20-IOT-INSECURE-SERVICE", "M20-ZIGBEE-DEFAULT-KEY"} <= {f.check_id for f in m20.findings}

    # M21: Roaming Client Behaviour
    p_corp = tmp_path / "corp.xml"
    p_corp.write_text("<WLANProfile xmlns='http://www.microsoft.com/networking/WLAN/profile/v1'><name>Corp-WiFi</name><connectionMode>auto</connectionMode></WLANProfile>", encoding="utf-8")
    p_guest = tmp_path / "guest.xml"
    p_guest.write_text("<WLANProfile xmlns='http://www.microsoft.com/networking/WLAN/profile/v1'><name>Guest-WiFi</name><connectionMode>auto</connectionMode></WLANProfile>", encoding="utf-8")
    m21 = RoamingClientModule(temp_storage).run(
        authorized_engagement,
        access_points=[
            AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:00:00:01", network_role="corporate", pmf_status=PMFStatus.REQUIRED),
            AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:00:00:02", network_role="corporate", pmf_status=PMFStatus.DISABLED),
        ],
        client_profile_paths=[p_corp, p_guest],
    )
    assert {"M21-ROAMING-MISMATCH", "M21-CORP-GUEST-AUTOROAM"} <= {f.check_id for f in m21.findings}

    # M22: Multi-Vendor Benchmarking & Drift
    m22 = InfrastructureBenchmarkModule(temp_storage).run(
        authorized_engagement,
        controller_snapshot={"controller_vendor": "Fortinet", "controller_product": "FortiGate", "firmware_version": "7.2.5", "management_config": {"http_admin_enabled": True, "telnet_enabled": True}},
        baseline_snapshot={"management_config": {"http_admin_enabled": False, "telnet_enabled": False}},
    )
    assert {"M22-BENCHMARK-FORTINET", "M22-CONFIG-DRIFT"} <= {f.check_id for f in m22.findings}

    # M24: Threat Pattern Correlation & Risk Scoring
    combined = m16.findings + m18.findings + m19.findings + m20.findings
    scored, risk_summary = correlate_and_score_findings(combined)
    assert risk_summary["engagement_risk_index"] > 0.0
    m24 = ThreatCorrelationModule(temp_storage).run(authorized_engagement, findings=scored)
    assert any(f.check_id == "M24-CHAIN-LATERAL-PIVOT" for f in m24.findings)

    # M25: Multi-Site Sensors
    m25 = MultiSiteMonitoringModule(temp_storage)
    s = m25.register_sensor(sensor_id="SNS-MUM-01", site_id="MUM-HQ", site_name="Mumbai HQ")
    assert s.sensor_id == "SNS-MUM-01"
    m25_res = m25.run(authorized_engagement)
    assert m25_res.artifacts["sensor_health"]["online"] >= 1


def test_rbac_reviewer_override_plugin_and_sbom(temp_storage, authorized_engagement, tmp_path: Path) -> None:
    assert_role_permission(OperatorRole.LEAD_ASSESSOR, "active_validate")
    with pytest.raises(RBACPermissionError):
        assert_role_permission(OperatorRole.AUDITOR, "active_validate")

    # Reviewer decision & risk suppression
    from tirwifi.core.models import Finding

    f = Finding(
        finding_id="TIRWIFI-001",
        title="Test Finding",
        severity=Severity.HIGH,
        affected_asset="Corp-WiFi",
        evidence="ev",
        description="desc",
        impact="imp",
        poc="poc",
        remediation="rem",
    )
    temp_storage.save_findings(authorized_engagement.engagement_id, [f])
    updated = temp_storage.apply_reviewer_decision(
        ReviewerDecision(
            engagement_id=authorized_engagement.engagement_id,
            finding_id="TIRWIFI-001",
            reviewer="Reviewer-Lead",
            decision="false_positive",
            reason="Verified authorized lab test device",
        )
    )
    assert updated.validation_status == ValidationStatus.FALSE_POSITIVE
    assert updated.risk_score == 0.0

    # Plugin discovery & execution
    plug_dir = tmp_path / "plugins"
    plug_dir.mkdir()
    (plug_dir / "custom_check.py").write_text(
        "class SamplePlugin:\n"
        "    plugin_id = 'sample_custom'\n"
        "    name = 'Sample Custom Wireless Check'\n"
        "    version = '1.0.0'\n"
        "    def run_check(self, engagement_id, context):\n"
        "        return [{'engagement_id': engagement_id, 'status': 'ok'}]\n"
        "def register_plugin():\n"
        "    return SamplePlugin()\n",
        encoding="utf-8",
    )
    pm = PluginManager(plug_dir)
    found = pm.discover()
    assert any(p["plugin_id"] == "sample_custom" for p in found)
    assert pm.execute_plugin("sample_custom", authorized_engagement.engagement_id, {})[0]["status"] == "ok"

    # CycloneDX SBOM generation
    sbom_path = generate_cyclonedx_sbom(tmp_path / "sbom.cdx.json")
    sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert sbom_data["bomFormat"] == "CycloneDX"
    assert sbom_data["metadata"]["component"]["name"] == "tirwifi"
