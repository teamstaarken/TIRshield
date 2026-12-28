"""Tests for v2.0 controller/NAC APIs, CLI parsers, SDR/Zigbee/bleak/M19/M20, M12 heatmap, RBAC, EPSS, updates & alerting."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from tirwifi.controllers import LiveControllerAPIClient, LiveNACAPIClient, WirelessControllerClient
from tirwifi.core.alerting import AlertDispatcher
from tirwifi.core.compliance import ComplianceMapper
from tirwifi.core.models import AlertRecord, OperatorRole, RBACOperator, Severity
from tirwifi.core.rbac import (
    RBACPermissionError,
    authorize_operator_action,
    hash_operator_secret,
    verify_operator_secret,
)
from tirwifi.core.updates import ReleaseUpdateVerifier
from tirwifi.engine.scheduler import ScheduledMonitorRunner
from tirwifi.hardware.bt_adapter import BluetoothCollector
from tirwifi.hardware.network_probe import BoundedNetworkProber, parse_arp_table_anomalies
from tirwifi.hardware.pcap_parser import (
    build_eapol_eap_frame,
    build_l2_service_packet,
    parse_pcap_capture,
    write_pcap,
)
from tirwifi.hardware.spectrum_adapter import parse_rtl_power_csv
from tirwifi.hardware.wifi_adapter import WiFiCollector
from tirwifi.hardware.zigbee_adapter import build_zep_802154_ethernet_packet, load_zigbee_capture
from tirwifi.intel.cve_manager import CVEIntelManager
from tirwifi.lab.simulator import _LoopbackPortServer
from tirwifi.modules.m03_wpa_security import WPASecurityModule
from tirwifi.modules.m12_mapping import WirelessMappingModule
from tirwifi.modules.m17_rf_spectrum import RFSpectrumModule
from tirwifi.modules.m18_nac_assessment import NACAssessmentModule
from tirwifi.modules.m19_network_services import NetworkServicesModule
from tirwifi.modules.m20_iot_security import WirelessIoTSecurityModule
from tirwifi.modules.m22_benchmarking import InfrastructureBenchmarkModule


def test_live_controller_and_nac_api_clients_and_cli_parsers(tmp_path: Path, temp_storage, authorized_engagement) -> None:
    def _wlc_handler(request: httpx.Request) -> httpx.Response:
        if "network-device/config" in request.url.path or "setting" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "firmware_version": "17.3.1",
                    "management_config": {
                        "http_admin_enabled": False,
                        "telnet_enabled": False,
                        "snmp_v1_v2c_enabled": True,
                        "wips_enabled": True,
                    },
                },
            )
        if "rogue" in request.url.path:
            return httpx.Response(200, json={"rogues": [{"bssid": "02:AA:BB:CC:DD:11", "ssid": "Corp-WiFi"}]})
        return httpx.Response(200, json={"response": [{"mac": "00:0B:86:11:22:33", "ssid": "Corp-WiFi", "channel": 36}]})

    client = LiveControllerAPIClient(
        vendor="cisco",
        base_url="https://wlc.lab.local",
        api_token="demo-token",
        transport=httpx.MockTransport(_wlc_handler),
    )
    snap = client.fetch_snapshot()
    assert snap["managed_aps"][0].bssid == "00:0B:86:11:22:33"
    assert snap["firmware_version"] == "17.3.1"

    # M22 should flag firmware 17.3.1 < Cisco min_firmware 17.9.5!
    m22 = InfrastructureBenchmarkModule(temp_storage).run(authorized_engagement, controller_snapshot=snap)
    assert any("Minimum Firmware" in f.evidence for f in m22.findings)

    # Native Cisco IOS-XE CLI config text file parser
    cfg_file = tmp_path / "cisco_wlc.cfg"
    cfg_file.write_text(
        "version 17.6.1\nip http server\nline vty 0 4\n transport input telnet ssh\nsnmp-server community public RO\nwlan corp 1 Corp-WiFi\nap-mac 00:1E:13:44:55:66 ssid Corp-WiFi channel 6\n",
        encoding="utf-8",
    )
    parsed_cfg = WirelessControllerClient.load_controller_snapshot(cfg_file)
    assert parsed_cfg["controller_vendor"] == "Cisco"
    assert parsed_cfg["management_config"]["telnet_enabled"] is True
    assert parsed_cfg["managed_aps"][0].bssid == "00:1E:13:44:55:66"

    # Live NAC API client + M18 assessment
    def _nac_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "nac_policy": {
                    "mab_enabled": True,
                    "mab_strict_device_profiling": False,
                    "mab_restricted_acl": False,
                    "dynamic_vlan_enabled": False,
                }
            },
        )

    nac_cli = LiveNACAPIClient(
        vendor="cisco_ise",
        base_url="https://ise.lab.local",
        api_token="ise-token",
        transport=httpx.MockTransport(_nac_handler),
    )
    m18 = NACAssessmentModule(temp_storage).run(authorized_engagement, nac_api_client=nac_cli)
    assert {"M18-MAB-UNRESTRICTED", "M18-NO-DYNAMIC-VLAN"} <= {f.check_id for f in m18.findings}


def test_rtl_power_csv_zep_zigbee_pcap_and_bleak_async(tmp_path: Path, temp_storage, authorized_engagement) -> None:
    # 1. rtl_power CSV parsing & M17
    csv_path = tmp_path / "sdr_sweep.csv"
    csv_path.write_text(
        "2026-12-24, 10:00:00, 2412000000, 2416000000, 1000000, 10, -25.0, -24.0, -26.0, -85.0, -84.0\n",
        encoding="utf-8",
    )
    obs = parse_rtl_power_csv(csv_path.read_text(encoding="utf-8"))
    assert obs and obs[0].non_wifi_interference_detected is True
    m17 = RFSpectrumModule(temp_storage).run(authorized_engagement, spectrum_capture_path=csv_path)
    assert any(f.check_id == "M17-NON-WIFI-INTERFERENCE" for f in m17.findings)

    # 2. IEEE 802.15.4 ZEP PCAP parsing & M20 unencrypted detection
    zep_pcap = tmp_path / "zigbee_zep.pcap"
    write_pcap(zep_pcap, [(100.0, build_zep_802154_ethernet_packet(pan_id=0x1A62, channel=15, sec_enabled=False))], linktype=1)
    z_parsed = load_zigbee_capture(zep_pcap)
    assert z_parsed["zigbee_devices"][0]["unencrypted_data_frames"] is True
    m20 = WirelessIoTSecurityModule(temp_storage).run(authorized_engagement, zigbee_capture_path=zep_pcap)
    assert any(f.check_id == "M20-ZIGBEE-UNENCRYPTED" for f in m20.findings)

    # 3. Bounded scoped M20 IoT service reachability probe
    iot_srv = _LoopbackPortServer()
    try:
        m20_live = WirelessIoTSecurityModule(temp_storage).run(
            authorized_engagement,
            iot_target_hosts=["127.0.0.1"],
            active_confirmed=True,
        )
        assert isinstance(m20_live.network_services, list)
    finally:
        iot_srv.close()

    # 4. Optional bleak async GATT inspection mock
    class _FakeChar:
        uuid = "00002a37-0000-1000-8000-00805f9b34fb"
        properties = ["read", "notify"]

    class _FakeSvc:
        uuid = "0000180d-0000-1000-8000-00805f9b34fb"
        characteristics = [_FakeChar()]

    class _FakeClient:
        services = [_FakeSvc()]

        def __init__(self, addr: str, timeout: float = 4.0) -> None:
            _ = (addr, timeout)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _FakeDev:
        address = "AA:BB:CC:DD:EE:01"
        name = "HR-Sensor"
        rssi = -55

    class _FakeScanner:
        @staticmethod
        async def discover(timeout: float = 4.0, return_adv: bool = True):
            return {"dev1": (_FakeDev(), None)}

    devs = asyncio.run(
        BluetoothCollector().collect_live_bleak_async(
            inspect_gatt_addresses=["AA:BB:CC:DD:EE:01"],
            scanner_cls=_FakeScanner,
            client_cls=_FakeClient,
        )
    )
    assert devs and devs[0].gatt_services and devs[0].gatt_services[0]["uuid"].startswith("00002a37")

    # 5. Monitor capture runner refuses missing monitor capability / binary safely
    with pytest.raises(RuntimeError):
        WiFiCollector().run_passive_capture(interface="NonExistent-NIC", monitor_mode=True)


def test_pcap_l2_services_m19_m03_eapol_m12_heatmap_and_arp(tmp_path: Path, temp_storage, authorized_engagement) -> None:
    # PCAP L2 service discovery (DHCP + LLMNR + IPv6 RA) -> M19
    svc_pcap = tmp_path / "l2_svcs.pcap"
    frames = [
        (1.0, build_l2_service_packet(src_ip="10.0.0.254", src_port=67, dst_port=68)),
        (1.1, build_l2_service_packet(src_ip="10.0.0.50", src_port=5355, dst_port=5355)),
        (1.2, build_l2_service_packet(ipv6_ra=True)),
    ]
    write_pcap(svc_pcap, frames, linktype=1)
    cap = parse_pcap_capture(svc_pcap)
    assert cap.network_services["ipv6_ra_observed"] is True
    assert "10.0.0.254" in cap.network_services["dhcp_servers"]

    m19 = NetworkServicesModule(temp_storage).run(authorized_engagement, pcap_path=svc_pcap)
    assert any(f.check_id == "M19-LLMNR-NBTNS" for f in m19.findings)

    # ARP duplicate MAC binding check
    arp_res = parse_arp_table_anomalies("10.0.0.1 00-11-22-33-44-55 dynamic\n10.0.0.2 00-11-22-33-44-55 dynamic\n")
    assert "00:11:22:33:44:55" in arp_res["duplicate_mac_bindings"]

    # Captive portal read-only HTTP downgrade detection via MockTransport
    from tirwifi.core.safety import SafetyGuard

    guard = SafetyGuard(authorized_engagement)
    prober = BoundedNetworkProber(guard)
    cp_res = prober.check_captive_portal_security(
        "http://portal.corp.local/login",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="Login")),
    )
    assert cp_res["http_only"] is True

    # M03 non-cracking EAPOL handshake exposure & external attestation
    eapol_pcap = tmp_path / "eapol.pcap"
    raw_eapol_frame = build_eapol_eap_frame(bssid="00:1E:13:44:55:66", client_mac="34:E6:AD:11:22:33", eap_type=1)
    write_pcap(eapol_pcap, [(2.0, raw_eapol_frame)], linktype=127)
    m03 = WPASecurityModule(temp_storage).run(
        authorized_engagement,
        audit_attestations=[{"ssid": "Corp-WiFi", "weak_psk_confirmed": True, "audit_ref": "AUD-2026"}],
    )
    assert any(f.check_id == "M03-ATTESTED-WEAK-PSK" for f in m03.findings)

    # M12 spatial floorplan RF heatmap SVG generation
    m12 = WirelessMappingModule(temp_storage).run(
        authorized_engagement,
        survey_points=[
            {"x": 0.0, "y": 0.0, "rssi_dbm": -48, "zone": "Lobby"},
            {"x": 20.0, "y": 15.0, "rssi_dbm": -82, "zone": "Corner-Vault"},
        ],
    )
    assert "<svg" in m12.artifacts["heatmap_svg"]
    assert "Corner-Vault" in m12.artifacts["heatmap_svg"]


def test_rbac_auth_signed_updates_epss_compliance_and_alert_dispatcher(tmp_path: Path, temp_storage, authorized_engagement) -> None:
    # 1. PBKDF2-SHA256 Operator RBAC verification
    h = hash_operator_secret("StrongOpPass!99")
    assert verify_operator_secret("StrongOpPass!99", h)
    assert not verify_operator_secret("WrongPass!", h)
    temp_storage.save_rbac_operator(RBACOperator(username="rev1", role=OperatorRole.REVIEWER, credential_hash=h))
    authorize_operator_action(
        temp_storage, action="reviewer_override", username="rev1", secret="StrongOpPass!99", require_registered_operator=True
    )
    with pytest.raises(RBACPermissionError):
        authorize_operator_action(
            temp_storage, action="db_sanitize", username="rev1", secret="StrongOpPass!99", require_registered_operator=True
        )
    with pytest.raises(RBACPermissionError):
        authorize_operator_action(
            temp_storage, action="reviewer_override", username="rev1", secret="BadSecret", require_registered_operator=True
        )

    # 2. Signed software release manifest verification + anti-rollback + tamper check
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    whl = tmp_path / "tirwifi-2.1.0.whl"
    whl.write_bytes(b"FAKE_WHEEL_BINARY_CONTENT")
    sig_manifest = ReleaseUpdateVerifier.sign_release_manifest(whl, version="2.1.0", private_key_pem=priv_pem)
    ok, _ = ReleaseUpdateVerifier.verify_release_artifact(sig_manifest, whl, min_version="2.0.0")
    assert ok is True
    whl.write_bytes(b"TAMPERED_WHEEL")
    ok_bad, _ = ReleaseUpdateVerifier.verify_release_artifact(sig_manifest, whl)
    assert ok_bad is False

    # 3. Online EPSS & signed advisory feed sync
    intel = CVEIntelManager(temp_storage)
    cnt = intel.sync_epss_online(
        cve_ids=["CVE-2019-9494"],
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"data": [{"cve": "CVE-2019-9494", "epss": 0.91}]})),
    )
    assert cnt == 1

    # 4. Compliance M16-M25 coverage & Scheduler templates
    comp = ComplianceMapper()
    for mid in ("M16", "M17", "M18", "M19", "M20", "M21", "M22", "M23", "M24", "M25"):
        assert len(comp.refs_for_module(mid)) >= 1
    assert "OnCalendar" in ScheduledMonitorRunner.generate_service_template(target_os="linux", engagement_id="ENG-1")

    # 5. Real-time AlertDispatcher (Syslog UDP loopback + Webhook + suppressed skip)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_port = udp_sock.getsockname()[1]
    udp_sock.settimeout(1.5)
    try:
        alerts = [
            AlertRecord(alert_id="A1", engagement_id="E1", alert_type="rogue", severity=Severity.HIGH, affected_asset="Corp", message="psk=SuperSecret123 detected"),
            AlertRecord(alert_id="A2", engagement_id="E1", alert_type="dup", severity=Severity.LOW, affected_asset="Corp", suppressed=True, message="Suppressed alert"),
        ]
        sent = AlertDispatcher.dispatch_syslog(alerts, host="127.0.0.1", port=udp_port)
        assert sent == 1
        pkt, _ = udp_sock.recvfrom(4096)
        assert b"[REDACTED]" in pkt and b"SuperSecret123" not in pkt
        wh = AlertDispatcher.dispatch_webhook(
            alerts,
            url="https://hooks.lab.local/alerts",
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
        )
        assert wh["sent"] == 1
    finally:
        udp_sock.close()
