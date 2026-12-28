"""Unit tests for modules M01 through M05."""

from __future__ import annotations

from pathlib import Path

from tirwifi.core.models import (
    AccessPointRecord,
    ApprovedAPEntry,
    Band,
    PMFStatus,
    RogueClassification,
)
from tirwifi.lab.simulator import start_lab_network_fixtures
from tirwifi.modules.m01_discovery import WirelessDiscoveryModule
from tirwifi.modules.m02_rogue_ap import RogueAPDetectionModule
from tirwifi.modules.m03_wpa_security import WPASecurityModule
from tirwifi.modules.m04_enterprise_eap import EnterpriseEAPModule
from tirwifi.modules.m05_evil_twin import EvilTwinAssessmentModule


def test_m01_and_m02_distinguish_confirmed_rogue_suspicious_and_benign_neighbor(
    temp_storage, authorized_engagement
) -> None:
    authorized_engagement.approved_aps = [
        ApprovedAPEntry(bssid="00:0B:86:11:22:33", ssid="Corp-WiFi", vendor="Aruba", expected_security="WPA3-Enterprise")
    ]
    aps = [
        AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:33", oui_vendor="Aruba", band=Band.BAND_5GHZ, channel=36, security_mode="WPA3-Enterprise", pmf_status=PMFStatus.REQUIRED),
        AccessPointRecord(ssid="Corp-WiFi", bssid="50:C7:BF:AA:BB:CC", oui_vendor="TP-Link", is_consumer_grade=True, band=Band.BAND_2_4GHZ, channel=6, security_mode="Open", pmf_status=PMFStatus.DISABLED),
        AccessPointRecord(ssid="CoffeeShop-Public", bssid="B4:75:0E:11:22:33", oui_vendor="Linksys", is_consumer_grade=True, rssi_dbm=-84, band=Band.BAND_2_4GHZ, channel=1, security_mode="WPA2-Personal"),
    ]
    m01 = WirelessDiscoveryModule(temp_storage).run(authorized_engagement, preloaded_aps=aps, live_scan=False)
    assert len(m01.wireless_networks) == 2
    assert any(f.check_id == "M01-MIXED-SEC" for f in m01.findings)

    m02 = RogueAPDetectionModule(temp_storage).run(authorized_engagement, access_points=m01.access_points)
    by_bssid = {a.bssid: a for a in m02.access_points}
    assert by_bssid["00:0B:86:11:22:33"].rogue_classification == RogueClassification.APPROVED
    # Technical correction: OUI + SSID mismatch alone MUST be SUSPICIOUS until wired/controller/NAC corroborated!
    assert by_bssid["50:C7:BF:AA:BB:CC"].rogue_classification == RogueClassification.SUSPICIOUS
    # External neighbor must NEVER be flagged as rogue!
    assert by_bssid["B4:75:0E:11:22:33"].rogue_classification == RogueClassification.NEIGHBOR_UNKNOWN
    assert all("CoffeeShop-Public" not in f.title for f in m02.findings)

    # Corroborated via DHCP/NAC elevates to CONFIRMED_ROGUE
    m02_corr = RogueAPDetectionModule(temp_storage).run(
        authorized_engagement,
        access_points=m01.access_points,
        dhcp_nac_corroborated_bssids=["50:C7:BF:AA:BB:CC"],
    )
    assert {a.bssid: a for a in m02_corr.access_points}["50:C7:BF:AA:BB:CC"].rogue_classification == RogueClassification.CONFIRMED_ROGUE


def test_m03_wpa3_sae_transition_pmf_wps_and_non_disclosing_psk(temp_storage, authorized_engagement) -> None:
    aps = [
        AccessPointRecord(ssid="Corp-WiFi", bssid="00:1E:13:01:02:03", band=Band.BAND_5GHZ, channel=36, security_mode="WPA2/WPA3-Transition", akm_suites=["PSK", "SAE"], pmf_status=PMFStatus.DISABLED, wps_enabled=True, sae_h2e_supported=False),
    ]
    secret_input = "Corp-WiFi123"
    m03 = WPASecurityModule(temp_storage).run(
        authorized_engagement,
        access_points=aps,
        psk_audit_inputs={"Corp-WiFi": secret_input},
    )
    check_ids = {f.check_id for f in m03.findings}
    assert {"M03-TRANSITION-MODE", "M03-SAE-NO-H2E", "M03-NO-PMF", "M03-WPS-ENABLED", "M03-WEAK-PSK-POLICY"} <= check_ids
    # Ensure plaintext PSK is NEVER disclosed anywhere in finding text!
    for f in m03.findings:
        assert secret_input not in f.evidence
        assert secret_input not in f.description
        assert secret_input not in f.poc


def test_m04_and_m05_enterprise_cert_validation_and_controlled_evil_twin(
    temp_storage, authorized_engagement, tmp_path: Path
) -> None:
    xml_path = tmp_path / "corp_bad.xml"
    xml_path.write_text(
        "<WLANProfile xmlns='http://www.microsoft.com/networking/WLAN/profile/v1'>"
        "<name>Corp-WiFi</name><connectionMode>auto</connectionMode><MSM><security>"
        "<authEncryption><authentication>WPA2</authentication><encryption>AES</encryption></authEncryption>"
        "<OneX xmlns='http://www.microsoft.com/networking/OneX/v1'><EAPConfig><EapHostConfig>"
        "<EapMethod><Type>25</Type></EapMethod></EapHostConfig></EAPConfig></OneX>"
        "</security></MSM></WLANProfile>",
        encoding="utf-8",
    )

    m04 = EnterpriseEAPModule(temp_storage).run(
        authorized_engagement,
        eapol_events=[{"bssid": "00:0B:86:11:22:33", "src": "00:0B:86:11:22:33", "dst": "34:E6:AD:11:22:33", "eap_method": "LEAP"}],
        client_profile_paths=[xml_path],
    )
    cids = {f.check_id for f in m04.findings}
    assert "M04-WEAK-EAP-WIRE" in cids
    assert "M04-MISSING-CERT-VAL" in cids

    with start_lab_network_fixtures(tmp_path / "net") as fix:
        m05 = EvilTwinAssessmentModule(temp_storage).run(
            authorized_engagement,
            client_profile_paths=[xml_path],
            isolated_sim_endpoint=fix["evil_twin_tls_endpoint"],
            active_confirmed=True,
        )
        assert any(f.check_id == "M05-CLIENT-ACCEPTS-UNTRUSTED" for f in m05.findings)
