"""Accuracy, technical correction & false-negative/false-positive regression tests."""

from __future__ import annotations

from tirwifi.core.models import (
    AccessPointRecord,
    ApprovedAPEntry,
    Band,
    BluetoothDeviceRecord,
    PMFStatus,
    RogueClassification,
    Severity,
    ValidationStatus,
)
from tirwifi.modules.m02_rogue_ap import RogueAPDetectionModule
from tirwifi.modules.m03_wpa_security import WPASecurityModule
from tirwifi.modules.m04_enterprise_eap import EnterpriseEAPModule
from tirwifi.modules.m07_bluetooth_ble import BluetoothSecurityModule
from tirwifi.modules.m11_monitoring import WirelessMonitoringModule
from tirwifi.modules.m23_advanced_bluetooth import AdvancedBluetoothModule


def test_technical_corrections_prevent_misleading_false_positives(temp_storage, authorized_engagement) -> None:
    # 1. OUI+SSID mismatch alone -> SUSPICIOUS, NEVER CONFIRMED_ROGUE
    authorized_engagement.approved_aps = [ApprovedAPEntry(bssid="00:0B:86:11:22:33", ssid="Corp-WiFi", vendor="Aruba")]
    ap_oui_mismatch = AccessPointRecord(
        ssid="Corp-WiFi", bssid="50:C7:BF:01:02:03", oui_vendor="TP-Link", is_consumer_grade=True, band=Band.BAND_2_4GHZ, channel=6, security_mode="WPA2-Personal"
    )
    m02 = RogueAPDetectionModule(temp_storage).run(authorized_engagement, access_points=[ap_oui_mismatch])
    assert m02.access_points[0].rogue_classification == RogueClassification.SUSPICIOUS

    # 2. Missing WPA3 H2E on 2.4/5 GHz -> Potentially Affected (not blanket confirmed vulnerability)
    ap_sae = AccessPointRecord(
        ssid="Corp-WiFi", bssid="00:0B:86:22:33:44", band=Band.BAND_5GHZ, channel=36, security_mode="WPA3-Personal (SAE)", pmf_status=PMFStatus.REQUIRED, sae_h2e_supported=False
    )
    m03 = WPASecurityModule(temp_storage).run(authorized_engagement, access_points=[ap_sae])
    h2e_f = next(f for f in m03.findings if f.check_id == "M03-SAE-NO-H2E")
    assert h2e_f.validation_status == ValidationStatus.POTENTIALLY_AFFECTED

    # 3. 6 GHz must reject non-WPA3/OWE & missing PMF
    ap_6g_bad = AccessPointRecord(
        ssid="Corp-WiFi", bssid="00:0B:86:66:77:88", band=Band.BAND_6GHZ, channel=37, security_mode="WPA2-Personal", pmf_status=PMFStatus.DISABLED
    )
    m03_6g = WPASecurityModule(temp_storage).run(authorized_engagement, access_points=[ap_6g_bad])
    assert {"M03-6GHZ-NON-WPA3", "M03-6GHZ-PMF"} <= {f.check_id for f in m03_6g.findings}

    # 4. EAP-GTC inside TLS tunnel -> NOT flagged; isolated UDP RADIUS w/ Message-Authenticator -> Informational only
    m04 = EnterpriseEAPModule(temp_storage).run(
        authorized_engagement,
        eapol_events=[{"bssid": "00:0B:86:11:22:33", "eap_method": "EAP-GTC", "inside_tls_tunnel": True}],
        controller_snapshot={
            "radius_servers": [
                {"host": "10.0.0.2", "protocol": "RADIUS_UDP_PLAIN", "tls_enabled": False, "isolated_mgmt_vlan": True, "message_authenticator_enforced": True}
            ]
        },
    )
    assert not any(f.check_id == "M04-EAP-GTC-UNENCAPSULATED" for f in m04.findings)
    rad_f = next(f for f in m04.findings if f.check_id == "M04-RADIUS-UDP-CONTEXT")
    assert rad_f.severity == Severity.INFORMATIONAL

    # 5. Bluetooth Core v4.0 without legacy pairing or chipset/firmware CVE -> NOT confirmed vulnerable
    bt_v4 = BluetoothDeviceRecord(
        address="11:22:33:44:55:66",
        address_type="Public",
        device_name="Office-Headset",
        protocol_type="BLE",
        bluetooth_version="4.0",
        pairing_mode="Just Works",
        threat_model_context="audio_peripheral",
    )
    m07 = BluetoothSecurityModule(temp_storage).run(authorized_engagement, preloaded_devices=[bt_v4], live_scan=False)
    assert len(m07.findings) == 0
    # Just Works on benign audio peripheral is NOT automatically flagged in M23 either!
    m23 = AdvancedBluetoothModule(temp_storage).run(authorized_engagement, preloaded_devices=[bt_v4])
    assert not any(f.check_id == "M23-JUST-WORKS-SENSITIVE" for f in m23.findings)

    # 6. Deauth burst -> Suspected anomaly, NEVER confirmed attack
    m11 = WirelessMonitoringModule(temp_storage).run(
        authorized_engagement,
        current_aps=[ap_sae],
        baseline_aps=[ap_sae],
        deauth_events=[{"bssid": "00:0B:86:22:33:44", "dst": "FF:FF:FF:FF:FF:FF"}] * 15,
        deauth_threshold=10,
    )
    assert m11.findings[0].validation_status == ValidationStatus.SUSPECTED


def test_false_negative_fixtures_catch_real_weaknesses(temp_storage, authorized_engagement) -> None:
    # Ensure real exposures are NEVER missed (false negatives):
    # - Unencapsulated EAP-GTC
    m04 = EnterpriseEAPModule(temp_storage).run(
        authorized_engagement,
        eapol_events=[{"bssid": "00:0B:86:11:22:33", "eap_method": "EAP-GTC", "inside_tls_tunnel": False}],
    )
    assert any(f.check_id == "M04-EAP-GTC-UNENCAPSULATED" for f in m04.findings)

    # - Just Works on sensitive access_control lock
    lock_bt = BluetoothDeviceRecord(
        address="AA:11:22:33:44:55",
        address_type="Random Static",
        device_name="Vault-Door-Lock",
        protocol_type="BLE",
        pairing_mode="Just Works",
        le_secure_connections=False,
        rpa_rotation_observed=False,
        threat_model_context="access_control",
    )
    m23 = AdvancedBluetoothModule(temp_storage).run(authorized_engagement, preloaded_devices=[lock_bt])
    assert {"M23-JUST-WORKS-SENSITIVE", "M23-NO-LESC", "M23-BLE-NO-RPA-ROTATION"} <= {f.check_id for f in m23.findings}
