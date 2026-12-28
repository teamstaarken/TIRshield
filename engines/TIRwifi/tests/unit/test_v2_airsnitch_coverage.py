"""Unit & integration tests for AirSnitch (NDSS) cross-layer Wi-Fi client isolation bypass coverage."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from tirwifi.cli import app
from tirwifi.core.models import AccessPointRecord, Band, ValidationStatus
from tirwifi.lab.simulator import _LoopbackPortServer
from tirwifi.modules.m06_vlan_isolation import VLANIsolationModule
from tirwifi.modules.m09_vulnerability import WirelessVulnerabilityModule
from tirwifi.modules.m16_protocol_security import AdvancedProtocolModule
from tirwifi.modules.m19_network_services import NetworkServicesModule
from tirwifi.modules.m22_benchmarking import InfrastructureBenchmarkModule
from tirwifi.modules.m24_threat_correlation import ThreatCorrelationModule


def test_airsnitch_detects_shared_gtk_gateway_bounce_port_stealing_and_mbssid_chain(
    temp_storage, authorized_engagement
) -> None:
    # Shared physical AP BSSID prefix (00:0B:86:AA:BB:xx) hosting both Corporate & Guest
    corp_ap = AccessPointRecord(
        ssid="Corp-WiFi",
        bssid="00:0B:86:AA:BB:01",
        band=Band.BAND_5GHZ,
        channel=36,
        security_mode="WPA3-Enterprise",
        network_role="corporate",
    )
    guest_ap = AccessPointRecord(
        ssid="Guest-WiFi",
        bssid="00:0B:86:AA:BB:02",
        band=Band.BAND_5GHZ,
        channel=36,
        security_mode="Open",
        network_role="guest",
    )
    snap = {
        "controller_vendor": "Aruba",
        "controller_product": "ArubaOS",
        "firmware_version": "8.10.0.12",
        "management_config": {
            "client_isolation_enabled": True,
            "per_client_gtk_enabled": False,
            "l2_isolation_only": True,
            "l3_gateway_bounce_blocked": False,
            "pvlan_enforced": False,
            "arp_dai_enabled": False,
            "ip_source_guard_enabled": False,
            "mac_anti_spoofing": False,
        },
        "wlan_profiles": [
            {
                "ssid": "Guest-WiFi",
                "client_isolation_enabled": True,
                "per_client_gtk_enabled": False,
                "l3_gateway_bounce_blocked": False,
            }
        ],
    }

    m06 = VLANIsolationModule(temp_storage).audit_airsnitch_posture(
        authorized_engagement, controller_snapshot=snap, access_points=[corp_ap, guest_ap]
    )
    assert {
        "M06-AIRSNITCH-GTK-SHARED",
        "M06-AIRSNITCH-GATEWAY-BOUNCE",
        "M06-AIRSNITCH-PORT-STEALING-SURFACE",
    } <= {f.check_id for f in m06.findings}

    m16 = AdvancedProtocolModule(temp_storage).run(
        authorized_engagement, access_points=[corp_ap, guest_ap], controller_snapshot=snap
    )
    assert {"M16-AIRSNITCH-COHOSTED-MBSSID", "M16-AIRSNITCH-SHARED-GTK"} <= {f.check_id for f in m16.findings}

    m19 = NetworkServicesModule(temp_storage).run(
        authorized_engagement,
        telemetry={"gateway_icmp_redirect_enabled": True, "proxy_arp_enabled": True},
    )
    assert any(f.check_id == "M19-AIRSNITCH-GATEWAY-HAIRPIN" for f in m19.findings)

    m22 = InfrastructureBenchmarkModule(temp_storage).run(authorized_engagement, controller_snapshot=snap)
    assert any(f.check_id == "M22-AIRSNITCH-ISOLATION-BASELINE" for f in m22.findings)

    m09 = WirelessVulnerabilityModule(temp_storage).run(
        authorized_engagement, access_points=[corp_ap, guest_ap], controller_snapshot=snap
    )
    m09_air = [f for f in m09.findings if f.check_id == "M09-AIRSNITCH-NDSS-2026-POTENTIAL"]
    assert m09_air and m09_air[0].validation_status == ValidationStatus.POTENTIALLY_AFFECTED

    all_f = m06.findings + m16.findings + m19.findings + m22.findings + m09.findings
    m24 = ThreatCorrelationModule(temp_storage).run(authorized_engagement, findings=all_f)
    assert any(f.check_id == "M24-CHAIN-AIRSNITCH-BYPASS" for f in m24.findings)


def test_airsnitch_active_peer_and_cross_bssid_reachability_and_zero_fp_when_hardened(
    temp_storage, authorized_engagement
) -> None:
    srv = _LoopbackPortServer()
    try:
        m06_bypass = VLANIsolationModule(temp_storage).audit_airsnitch_posture(
            authorized_engagement,
            isolation_policy={
                "client_isolation_enabled": True,
                "per_client_gtk_enabled": True,
                "l3_gateway_bounce_blocked": True,
                "arp_dai_enabled": True,
                "ip_source_guard_enabled": True,
                "mac_anti_spoofing": True,
            },
            cross_bssid_targets=[f"127.0.0.1:{srv.port}"],
            active_confirmed=True,
        )
        assert any(f.check_id == "M06-AIRSNITCH-CROSS-BSSID-LEAK" for f in m06_bypass.findings)
    finally:
        srv.close()

    # Hardened defense-in-depth configuration must produce ZERO AirSnitch findings
    corp_ap = AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:AA:BB:01", band=Band.BAND_5GHZ, channel=36, network_role="corporate")
    guest_ap = AccessPointRecord(ssid="Guest-WiFi", bssid="00:0B:86:AA:BB:02", band=Band.BAND_5GHZ, channel=36, security_mode="OWE", network_role="guest")
    hardened_snap = {
        "controller_vendor": "Aruba",
        "controller_product": "ArubaOS",
        "firmware_version": "8.10.0.12",
        "management_config": {
            "client_isolation_enabled": True,
            "per_client_gtk_enabled": True,
            "l3_gateway_bounce_blocked": True,
            "pvlan_enforced": True,
            "arp_dai_enabled": True,
            "ip_source_guard_enabled": True,
            "mac_anti_spoofing": True,
            "gateway_icmp_redirect_enabled": False,
            "proxy_arp_enabled": False,
        },
        "wlan_profiles": [{"ssid": "Guest-WiFi", "client_isolation_enabled": True, "per_client_gtk_enabled": True}],
    }
    m06_ok = VLANIsolationModule(temp_storage).audit_airsnitch_posture(
        authorized_engagement, controller_snapshot=hardened_snap, access_points=[corp_ap, guest_ap]
    )
    m16_ok = AdvancedProtocolModule(temp_storage).run(
        authorized_engagement, access_points=[corp_ap, guest_ap], controller_snapshot=hardened_snap
    )
    m22_ok = InfrastructureBenchmarkModule(temp_storage).run(authorized_engagement, controller_snapshot=hardened_snap)
    assert not any("AIRSNITCH" in f.check_id for f in m06_ok.findings + m16_ok.findings + m22_ok.findings)


def test_cli_network_airsnitch_and_safety_gate(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TIRWIFI_DB_PATH", str(tmp_path / "airsnitch_cli.db"))
    monkeypatch.setenv("TIRWIFI_VAULT_DIR", str(tmp_path / "vault"))
    runner = CliRunner()

    assert (
        runner.invoke(
            app,
            [
                "engagement",
                "create",
                "-e",
                "ENG-AIR-1",
                "--evidence-dir",
                str(tmp_path / "ev"),
                "--auth-ref",
                "SOW-AIR-1",
                "--confirm-authorized",
            ],
        ).exit_code
        == 0
    )
    iso_file = tmp_path / "iso.json"
    iso_file.write_text(
        json.dumps({"ssid": "Guest-WiFi", "client_isolation_enabled": True, "per_client_gtk_enabled": False, "l2_isolation_only": True}),
        encoding="utf-8",
    )
    r_cfg = runner.invoke(app, ["network", "airsnitch", "-e", "ENG-AIR-1", "--isolation-file", str(iso_file)])
    assert r_cfg.exit_code == 0 and "2 finding(s)" in r_cfg.stdout

    # Active peer probe without --confirm-active-validation must be blocked by safety gate
    r_blk = runner.invoke(app, ["network", "airsnitch", "-e", "ENG-AIR-1", "--peer-ip", "127.0.0.1"])
    assert r_blk.exit_code == 3
