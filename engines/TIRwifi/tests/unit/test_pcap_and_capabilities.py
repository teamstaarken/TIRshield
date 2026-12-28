"""Unit tests for PCAP parser, Windows/Linux parsers, capability detection, and regulatory domain checks."""

from __future__ import annotations

from pathlib import Path

from tirwifi.core.models import Band, PMFStatus
from tirwifi.hardware.capabilities import (
    CapabilityDetector,
    parse_linux_iw_capabilities,
    parse_windows_driver_capabilities,
    validate_channel_regulation,
)
from tirwifi.hardware.pcap_parser import (
    build_beacon_frame,
    build_deauth_frame,
    build_eapol_eap_frame,
    build_probe_request_frame,
    parse_pcap_capture,
    write_pcap,
)
from tirwifi.hardware.wifi_adapter import parse_linux_iw_scan, parse_netsh_networks


def test_pcap_roundtrip_parses_wpa2_wpa3_wps_pmf_hidden_eapol_clients_and_deauth(tmp_path: Path) -> None:
    pcap_file = tmp_path / "test.pcap"
    frames = [
        (10.0, build_beacon_frame(ssid="Corp-WPA3", bssid="00:0B:86:AA:00:01", channel=36, security="WPA3-Personal (SAE)", pmf="Required", sae_h2e=True, standard="802.11ax")),
        (10.1, build_beacon_frame(ssid="Legacy-WPS", bssid="50:C7:BF:AA:00:02", channel=6, security="WPA2-Personal", pmf="Disabled", wps=True, standard="802.11n")),
        (10.2, build_beacon_frame(ssid="<hidden>", bssid="00:1E:13:AA:00:03", channel=11, security="WPA2-Enterprise", pmf="Capable")),
        (10.3, build_probe_request_frame(client_mac="34:E6:AD:11:22:33", ssid="Corp-WPA3")),
        (10.4, build_eapol_eap_frame(bssid="00:1E:13:AA:00:03", client_mac="34:E6:AD:11:22:33", eap_type=17)),
        (10.5, build_deauth_frame(bssid="50:C7:BF:AA:00:02", src="50:C7:BF:AA:00:02", dst="34:E6:AD:11:22:33")),
    ]
    write_pcap(pcap_file, frames)
    summary = parse_pcap_capture(pcap_file)

    assert len(summary.access_points) == 3
    by_bssid = {ap.bssid: ap for ap in summary.access_points}
    wpa3 = by_bssid["00:0B:86:AA:00:01"]
    assert wpa3.band == Band.BAND_5GHZ
    assert wpa3.channel == 36
    assert wpa3.wifi_standard == "802.11ax"
    assert wpa3.pmf_status == PMFStatus.REQUIRED
    assert wpa3.sae_h2e_supported is True

    leg = by_bssid["50:C7:BF:AA:00:02"]
    assert leg.wps_enabled is True
    assert leg.pmf_status == PMFStatus.DISABLED
    assert leg.is_consumer_grade is True

    hid = by_bssid["00:1E:13:AA:00:03"]
    assert hid.is_hidden is True
    assert "Enterprise" in hid.security_mode

    assert len(summary.clients) == 1
    assert summary.clients[0].probed_ssids == ["Corp-WPA3"]
    assert summary.clients[0].mac_randomized is False
    assert summary.eapol_events[0]["eap_method"] == "LEAP"
    assert len(summary.deauth_events) == 1


def test_windows_and_linux_output_parsers_and_regulatory_checks() -> None:
    netsh_out = """
SSID 1 : CorpNet
    Network type            : Infrastructure
    Authentication          : WPA2-Enterprise
    Encryption              : CCMP
    BSSID 1                 : 00:0b:86:11:22:33
         Signal             : 92%
         Radio type         : 802.11ax
         Channel            : 36
"""
    aps = parse_netsh_networks(netsh_out)
    assert len(aps) == 1
    assert aps[0].ssid == "CorpNet"
    assert aps[0].band == Band.BAND_5GHZ
    assert aps[0].signal_percent == 92

    iw_out = """
BSS 00:1e:13:44:55:66(on wlan0)
    freq: 2437
    signal: -48.00 dBm
    SSID: BranchGuest
    RSN: * Version: 1 * Authentication suites: SAE PSK * Capabilities: MFPR
    HT capabilities:
"""
    iw_aps = parse_linux_iw_scan(iw_out)
    assert len(iw_aps) == 1
    assert iw_aps[0].security_mode == "WPA2/WPA3-Transition"
    assert iw_aps[0].pmf_status == PMFStatus.REQUIRED

    drv_txt = """
Interface name : Wi-Fi
    Driver : Intel(R) Dual Band Wireless-AC 3160
    Vendor : Intel Corporation
    Radio types supported : 802.11b 802.11g 802.11n 802.11a 802.11ac
    802.11w Management Frame Protection supported : Yes
"""
    win_caps = parse_windows_driver_capabilities(drv_txt)
    assert len(win_caps) == 1
    assert win_caps[0].monitor_mode_supported is False
    assert win_caps[0].supports_5ghz is True
    assert win_caps[0].supports_6ghz is False

    lin_caps = parse_linux_iw_capabilities("Interface wlan0mon\n addr 02:11:22:33:44:55", "* monitor\n 5180 MHz\n HE Capabilities")
    assert lin_caps[0].monitor_mode_supported is True
    assert "802.11ax" in lin_caps[0].supported_standards

    assert validate_channel_regulation("2.4 GHz", 6, "IN")[0] is True
    assert validate_channel_regulation("2.4 GHz", 14, "IN")[0] is False
    assert CapabilityDetector(allow_subprocess=False).detect_all()["pcap_parser_ready"] is True
