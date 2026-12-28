"""Unit tests for modules M06 through M12 (VLAN, BT/BLE anti-FP, Infra, CVE strict match, Client, Monitoring, Map)."""

from __future__ import annotations

from pathlib import Path

from tirwifi.core.models import AccessPointRecord, BluetoothDeviceRecord, ValidationStatus
from tirwifi.lab.simulator import start_lab_network_fixtures
from tirwifi.modules.m06_vlan_isolation import VLANIsolationModule
from tirwifi.modules.m07_bluetooth_ble import BluetoothSecurityModule
from tirwifi.modules.m08_infrastructure_cfg import InfrastructureConfigModule
from tirwifi.modules.m09_vulnerability import WirelessVulnerabilityModule
from tirwifi.modules.m10_client_security import ClientSecurityModule
from tirwifi.modules.m11_monitoring import WirelessMonitoringModule
from tirwifi.modules.m12_mapping import WirelessMappingModule


def test_m06_vlan_isolation_detects_open_internal_port_and_passes_isolated_port(
    temp_storage, authorized_engagement, tmp_path: Path
) -> None:
    with start_lab_network_fixtures(tmp_path / "vlan") as fix:
        res_open = VLANIsolationModule(temp_storage).run(
            authorized_engagement,
            target_hosts=[fix["reachable_target"]],
            active_confirmed=True,
        )
        assert len(res_open.findings) == 1
        assert res_open.findings[0].validation_status == ValidationStatus.CONFIRMED

        res_iso = VLANIsolationModule(temp_storage).run(
            authorized_engagement,
            target_hosts=[fix["isolated_target"]],
            active_confirmed=True,
        )
        assert len(res_iso.findings) == 0


def test_m07_bluetooth_never_flags_discoverability_alone(temp_storage, authorized_engagement) -> None:
    benign_bt = BluetoothDeviceRecord(
        address="AA:BB:CC:11:22:33",
        address_type="Resolvable Private",
        device_name="Conference-TV",
        protocol_type="BLE",
        manufacturer="Samsung",
        discoverable=True,
        connectable=False,
        bluetooth_version="5.3",
        pairing_mode="Numeric Comparison",
    )
    vuln_bt = BluetoothDeviceRecord(
        address="00:11:22:33:44:55",
        address_type="Public",
        device_name="Legacy-PIN-Reader",
        protocol_type="BR/EDR",
        manufacturer="Unknown",
        discoverable=True,
        connectable=True,
        bluetooth_version="2.1",
        pairing_mode="Legacy PIN",
    )
    res = BluetoothSecurityModule(temp_storage).run(
        authorized_engagement, preloaded_devices=[benign_bt, vuln_bt], live_scan=False
    )
    assets_flagged = {f.mac_bssid for f in res.findings}
    assert "AA:BB:CC:11:22:33" not in assets_flagged
    assert "00:11:22:33:44:55" in assets_flagged


def test_m08_m09_strict_cve_matching_no_generic_banner_false_positives(temp_storage, authorized_engagement) -> None:
    # Generic OUI AP without product/firmware must NEVER produce a Confirmed firmware CVE
    generic_ap = AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", oui_vendor="Aruba", security_mode="WPA3-Enterprise", sae_h2e_supported=True)
    m09_generic = WirelessVulnerabilityModule(temp_storage).run(authorized_engagement, access_points=[generic_ap])
    assert not any(f.validation_status == ValidationStatus.CONFIRMED_AFFECTED for f in m09_generic.findings)

    # Exact vendor + product + vulnerable firmware MUST match Confirmed Affected
    snap = {
        "controller_vendor": "Aruba",
        "controller_product": "ArubaOS",
        "firmware_version": "8.10.0.5",
        "management_config": {"mgmt_ip": "10.10.1.5", "http_admin_enabled": True, "snmp_v1_v2c_enabled": True},
    }
    m08 = InfrastructureConfigModule(temp_storage).run(authorized_engagement, controller_snapshot=snap)
    assert {f.check_id for f in m08.findings} >= {"M08-HTTP-ADMIN", "M08-SNMP-LEGACY"}

    m09_exact = WirelessVulnerabilityModule(temp_storage).run(authorized_engagement, controller_snapshot=snap)
    assert any("CVE-2023-42793" in f.cve_ids and f.validation_status == ValidationStatus.CONFIRMED_AFFECTED for f in m09_exact.findings)


def test_m10_m11_m12_client_monitoring_and_mapping(temp_storage, authorized_engagement, tmp_path: Path) -> None:
    open_xml = tmp_path / "open.xml"
    open_xml.write_text(
        "<WLANProfile xmlns='http://www.microsoft.com/networking/WLAN/profile/v1'>"
        "<name>Hotel-Free</name><connectionMode>auto</connectionMode>"
        "<MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption></authEncryption></security></MSM></WLANProfile>",
        encoding="utf-8",
    )
    m10 = ClientSecurityModule(temp_storage).run(authorized_engagement, client_profile_paths=[open_xml])
    assert any(f.check_id == "M10-AUTOCONNECT-OPEN" for f in m10.findings)

    # M11: below threshold (2 deauths) should NOT raise anomaly; above threshold (12) raises Suspected anomaly (not confirmed attack)
    cur_aps = [AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", channel=36, security_mode="Open")]
    base_aps = [AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", channel=36, security_mode="WPA3-Enterprise")]
    m11_low = WirelessMonitoringModule(temp_storage).run(
        authorized_engagement,
        current_aps=base_aps,
        baseline_aps=base_aps,
        deauth_events=[{"bssid": "00:0B:86:11:22:33"}] * 2,
        deauth_threshold=10,
    )
    assert len(m11_low.findings) == 0

    m11_high = WirelessMonitoringModule(temp_storage).run(
        authorized_engagement,
        current_aps=cur_aps,
        baseline_aps=base_aps,
        deauth_events=[{"bssid": "00:0B:86:11:22:33"}] * 12,
        deauth_threshold=10,
    )
    assert {f.check_id for f in m11_high.findings} >= {"M11-ENC-SHIFT", "M11-DEAUTH-ANOMALY"}
    deauth_finding = next(f for f in m11_high.findings if f.check_id == "M11-DEAUTH-ANOMALY")
    assert deauth_finding.validation_status == ValidationStatus.SUSPECTED

    m12 = WirelessMappingModule(temp_storage).run(authorized_engagement, access_points=base_aps)
    assert "<svg" in m12.artifacts["topology_svg"]
    assert "<svg" in m12.artifacts["channel_svg"]
