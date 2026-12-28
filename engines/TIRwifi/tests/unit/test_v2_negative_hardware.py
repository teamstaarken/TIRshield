"""Negative tests for unsupported hardware gating and formal authorization enforcement."""

from __future__ import annotations

import pytest

from tirwifi.core.models import AccessPointRecord, CapabilityStatus, EngagementRecord
from tirwifi.core.safety import AuthorizationError, SafetyGuard
from tirwifi.hardware.capabilities import parse_windows_driver_capabilities
from tirwifi.modules.m16_protocol_security import AdvancedProtocolModule
from tirwifi.modules.m17_rf_spectrum import RFSpectrumModule
from tirwifi.modules.m20_iot_security import WirelessIoTSecurityModule


def test_negative_unsupported_hardware_capabilities_never_overclaimed(temp_storage, authorized_engagement) -> None:
    drv_txt = """
Interface name : Wi-Fi
    Driver : Legacy Adapter
    Vendor : Intel Corporation
    Radio types supported : 802.11b 802.11g 802.11n
    802.11w Management Frame Protection supported : No
"""
    caps = parse_windows_driver_capabilities(drv_txt)
    mat = caps[0].feature_matrix
    assert mat["raw_80211_monitor_capture"] == CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE
    assert mat["packet_injection"] == CapabilityStatus.UNSUPPORTED
    assert mat["rf_non_wifi_spectrum"] == CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE
    assert mat["zigbee_thread_radio"] == CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE
    assert mat["band_6ghz"] == CapabilityStatus.UNSUPPORTED

    # M17 without SDR hardware must report PARTIAL & explicitly list limitation
    m17 = RFSpectrumModule(temp_storage).run(
        authorized_engagement,
        access_points=[AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", channel=36)],
        has_spectrum_hardware=False,
    )
    assert m17.capability_status == CapabilityStatus.PARTIAL
    assert any("non_wifi_rf_spectrum_analysis" in u for u in m17.unsupported_capabilities)

    # M20 without 802.15.4 radio must report Zigbee/Thread REQUIRES_EXTERNAL_HARDWARE
    m20 = WirelessIoTSecurityModule(temp_storage).run(authorized_engagement, iot_devices=[], has_zigbee_thread_radio=False)
    assert any("REQUIRES_EXTERNAL_HARDWARE" in u for u in m20.unsupported_capabilities)

    # M16 without monitor capture must report PARTIAL
    m16 = AdvancedProtocolModule(temp_storage).run(authorized_engagement, access_points=[], has_monitor_capture=False)
    assert m16.capability_status == CapabilityStatus.PARTIAL


def test_cli_flag_alone_rejected_without_written_authorization_reference() -> None:
    eng_cli_only = EngagementRecord(
        engagement_id="ENG-NO-DOC",
        authorization_confirmed=True,
        client_authorization_ref="",
        authorization_document_path="",
        signed_authorization_hash="",
    )
    with pytest.raises(AuthorizationError, match="CLI confirmation flag alone is not proof"):
        SafetyGuard(eng_cli_only).assert_authorized(
            active_test=True,
            active_confirmed=True,
            require_formal_auth_record=True,
        )
