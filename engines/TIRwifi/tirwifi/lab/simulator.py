"""Reproducible Controlled Wireless Laboratory Simulator (v2.0 covering M01..M25 & FN/FP fixtures)."""

from __future__ import annotations

import datetime
import json
import socket
import ssl
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ..core.models import ApprovedAPEntry, EngagementRecord
from ..core.storage import TIRwifiStorage
from ..engine.orchestrator import AssessmentOrchestrator
from ..hardware.pcap_parser import (
    build_beacon_frame,
    build_deauth_frame,
    build_eapol_eap_frame,
    build_probe_request_frame,
    write_pcap,
)
from ..modules.m15_engagement import EngagementManager


def _create_synthetic_untrusted_cert(cert_path: Path, key_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TIRwifi Lab Isolated Simulation"),
            x509.NameAttribute(NameOID.COMMON_NAME, "TIRWIFI-SYNTHETIC-UNTRUSTED-CA"),
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class _LoopbackPortServer:
    """Thread-safe ephemeral loopback server simulating reachable corporate/printer/TLS services."""

    def __init__(self, ssl_ctx: ssl.SSLContext | None = None) -> None:
        self.ssl_ctx = ssl_ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                if self.ssl_ctx is not None:
                    try:
                        with self.ssl_ctx.wrap_socket(conn, server_side=True) as tls:
                            tls.settimeout(0.3)
                            try:
                                tls.recv(16)
                            except OSError:
                                pass
                    except OSError:
                        pass
                else:
                    conn.close()
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


@contextmanager
def start_lab_network_fixtures(temp_dir: Path) -> Iterator[dict[str, Any]]:
    """Spin up local loopback servers for VLAN reachability and Evil Twin synthetic TLS trust checks."""
    temp_path = Path(temp_dir)
    temp_path.mkdir(parents=True, exist_ok=True)
    cert_file = temp_path / "synthetic_untrusted.crt"
    key_file = temp_path / "synthetic_untrusted.key"
    _create_synthetic_untrusted_cert(cert_file, key_file)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

    corp_server = _LoopbackPortServer()
    tls_sim_server = _LoopbackPortServer(ssl_ctx=ctx)
    closed_probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_probe_sock.bind(("127.0.0.1", 0))
    closed_port = int(closed_probe_sock.getsockname()[1])
    closed_probe_sock.close()

    try:
        yield {
            "reachable_target": f"127.0.0.1:{corp_server.port}",
            "isolated_target": f"127.0.0.1:{closed_port}",
            "evil_twin_tls_endpoint": ("127.0.0.1", tls_sim_server.port),
            "synthetic_cert_path": cert_file,
        }
    finally:
        corp_server.close()
        tls_sim_server.close()


def provision_controlled_lab(lab_dir: Path) -> dict[str, Any]:
    """Generate permanent v2.0 reproducible wireless lab fixtures covering M01..M25."""
    lab = Path(lab_dir)
    lab.mkdir(parents=True, exist_ok=True)

    frames: list[tuple[float, bytes]] = [
        # Approved Corp-Enterprise (Aruba OUI 00:0B:86) with 802.11r/k/v + Wi-Fi 7 MLO
        (1000.1, build_beacon_frame(ssid="Corp-Enterprise", bssid="00:0B:86:11:22:33", channel=36, rssi_dbm=-46, security="WPA3-Enterprise", pmf="Required", standard="802.11be", ft_80211r=True, rm_80211k=True, bss_80211v=True, mlo_be=True)),
        # Approved Corp-WiFi-Legacy (Cisco OUI 00:1E:13) -> WPA2-PSK + WPS + PMF Disabled
        (1000.2, build_beacon_frame(ssid="Corp-WiFi-Legacy", bssid="00:1E:13:44:55:66", channel=6, rssi_dbm=-50, security="WPA2-Personal", pmf="Disabled", wps=True, standard="802.11n")),
        # Approved Corp-WPA3-Lab -> WPA3-SAE without H2E
        (1000.3, build_beacon_frame(ssid="Corp-WPA3-Lab", bssid="00:0B:86:77:88:99", channel=149, rssi_dbm=-48, security="WPA3-Personal (SAE)", pmf="Required", sae_h2e=False, standard="802.11ax")),
        # Approved Guest-Lobby -> Open non-OWE
        (1000.4, build_beacon_frame(ssid="Guest-Lobby", bssid="00:0B:86:AA:BB:01", channel=11, rssi_dbm=-52, security="Open", pmf="Disabled", standard="802.11ac")),
        # OWE Enhanced Open Guest SSID
        (1000.45, build_beacon_frame(ssid="Guest-OWE", bssid="00:0B:86:AA:BB:02", channel=44, rssi_dbm=-55, security="OWE", pmf="Required", standard="802.11ax")),
        # Controller-corroborated Rogue AP -> Corp-Enterprise on Open lab rogue OUI
        (1000.5, build_beacon_frame(ssid="Corp-Enterprise", bssid="02:AA:BB:CC:DD:EE", channel=36, rssi_dbm=-34, security="Open", pmf="Disabled", standard="802.11n")),
        # OUI+SSID mismatch WITHOUT controller confirmation -> MUST remain SUSPICIOUS (not confirmed rogue!)
        (1000.55, build_beacon_frame(ssid="Corp-WiFi-Legacy", bssid="00:0C:43:DE:AD:01", channel=3, rssi_dbm=-60, security="WPA2-Personal", pmf="Disabled", standard="802.11n")),
        # Benign External Neighbor AP -> TP-Link far away, should NEVER trigger Rogue AP alert!
        (1000.6, build_beacon_frame(ssid="Airtel_Neighbor_5G", bssid="50:C7:BF:99:88:77", channel=1, rssi_dbm=-82, security="WPA2-Personal", pmf="Capable", standard="802.11n")),
        # Weak EAP (LEAP type 17) frame observed on Corp-Enterprise test exchange
        (1001.0, build_eapol_eap_frame(bssid="00:0B:86:11:22:33", client_mac="34:E6:AD:11:22:33", eap_type=17, channel=36)),
        # Client probe requests
        (1001.5, build_probe_request_frame(client_mac="34:E6:AD:11:22:33", ssid="Corp-Enterprise", channel=6)),
        (1001.6, build_probe_request_frame(client_mac="DA:A1:19:22:33:44", ssid="Guest-Lobby", channel=6)),
    ]
    for i in range(12):
        frames.append(
            (1002.0 + i * 0.05, build_deauth_frame(bssid="00:1E:13:44:55:66", src="00:1E:13:44:55:66", dst="34:E6:AD:11:22:33"))
        )

    pcap_path = lab / "lab_capture.pcap"
    write_pcap(pcap_path, frames)

    # 2. Authorized Controller & NAC Snapshot
    controller_path = lab / "lab_controller.json"
    controller_data = {
        "controller_vendor": "Aruba",
        "controller_product": "ArubaOS",
        "firmware_version": "8.10.0.5",
        "managed_aps": [
            {"bssid": "00:0B:86:11:22:33", "ssid": "Corp-Enterprise", "vendor": "Aruba", "expected_security": "WPA3-Enterprise", "channel": 36},
            {"bssid": "00:1E:13:44:55:66", "ssid": "Corp-WiFi-Legacy", "vendor": "Cisco", "expected_security": "WPA2-Personal", "channel": 6},
            {"bssid": "00:0B:86:77:88:99", "ssid": "Corp-WPA3-Lab", "vendor": "Aruba", "expected_security": "WPA3-Personal", "channel": 149},
            {"bssid": "00:0B:86:AA:BB:01", "ssid": "Guest-Lobby", "vendor": "Aruba", "expected_security": "Open", "channel": 11},
            {"bssid": "00:0B:86:AA:BB:02", "ssid": "Guest-OWE", "vendor": "Aruba", "expected_security": "OWE", "channel": 44},
        ],
        "controller_rogue_detections": [
            {"bssid": "02:AA:BB:CC:DD:EE", "ssid": "Corp-Enterprise", "wired_mac_match": True}
        ],
        "management_config": {
            "mgmt_ip": "10.10.99.10",
            "http_admin_enabled": True,
            "telnet_enabled": False,
            "snmp_v1_v2c_enabled": True,
            "management_vlan_isolated": False,
            "syslog_enabled": False,
            "ntp_enabled": True,
            "client_isolation_enabled": True,
            "per_client_gtk_enabled": False,
            "l3_gateway_bounce_blocked": False,
            "pvlan_enforced": False,
            "arp_dai_enabled": False,
            "ip_source_guard_enabled": False,
        },
        "wlan_profiles": [
            {
                "ssid": "Guest-Lobby",
                "client_isolation_enabled": True,
                "per_client_gtk_enabled": False,
                "l3_gateway_bounce_blocked": False,
            }
        ],
        "radius_servers": [
            {
                "host": "10.10.99.25",
                "protocol": "RADIUS_UDP_PLAIN",
                "tls_enabled": False,
                "isolated_mgmt_vlan": False,
                "message_authenticator_enforced": False,
                "allowed_eap_methods": ["EAP-TLS", "PEAP", "LEAP"],
            }
        ],
        "nac_policy": {
            "nac_server": "ClearPass-Lab",
            "mab_enabled": True,
            "mab_strict_device_profiling": False,
            "mab_restricted_acl": False,
            "dynamic_vlan_enabled": True,
            "quarantine_vlan_configured": True,
        },
    }
    controller_path.write_text(json.dumps(controller_data, indent=2), encoding="utf-8")

    # 3. Bluetooth & BLE Lab Devices
    bt_path = lab / "lab_bluetooth.json"
    bt_data = {
        "bluetooth_devices": [
            {
                "address": "AA:BB:CC:11:22:01",
                "address_type": "Resolvable Private",
                "device_name": "Lobby-Wayfinder-Beacon",
                "protocol_type": "BLE",
                "company_id": "0x004C",
                "discoverable": True,
                "connectable": False,
                "advertised_uuids": ["FEAA"],
                "bluetooth_version": "5.2",
                "pairing_mode": "Just Works",
                "threat_model_context": "beacon",
            },
            {
                "address": "00:11:22:33:44:55",
                "address_type": "Public",
                "device_name": "Legacy-Barcode-Scanner",
                "protocol_type": "BR/EDR",
                "company_id": "0x000A",
                "chipset": "CSR8811",
                "firmware_version": "2.1.4",
                "discoverable": True,
                "connectable": True,
                "bluetooth_version": "2.1",
                "pairing_mode": "Legacy PIN",
            },
            {
                "address": "DD:EE:FF:11:22:33",
                "address_type": "Random Static",
                "device_name": "Smart-Conference-Lock",
                "protocol_type": "BLE",
                "company_id": "0x0059",
                "discoverable": True,
                "connectable": True,
                "bluetooth_version": "4.2",
                "pairing_mode": "Just Works",
                "le_secure_connections": False,
                "rpa_rotation_observed": False,
                "threat_model_context": "access_control",
                "gatt_services": [{"uuid": "181C", "properties": ["read", "write"], "authentication_required": False}],
            },
        ]
    }
    bt_path.write_text(json.dumps(bt_data, indent=2), encoding="utf-8")

    # 4. Network Services & IoT Fixtures (M19 & M20)
    services_data = {
        "dhcp_servers": ["10.10.1.1", "10.10.1.250"],
        "approved_dhcp_servers": ["10.10.1.1"],
        "ipv6_ra_observed": True,
        "ra_guard_enabled": False,
        "llmnr_observed": True,
        "gateway_icmp_redirect_enabled": True,
        "captive_portal": {"url": "http://portal.guest.local", "http_only": True, "dns_tunnel_possible_pre_auth": True},
    }
    services_path = lab / "lab_services.json"
    services_path.write_text(json.dumps(services_data, indent=2), encoding="utf-8")

    iot_data = {
        "iot_devices": [
            {
                "name": "Lobby-IP-Camera-01",
                "category": "cctv",
                "ip": "10.10.20.45",
                "vendor": "Axis",
                "product": "M3045",
                "firmware_version": "9.80.1",
                "vlan_segment": "corporate",
                "unauthenticated_admin_or_stream": True,
                "services": [{"port": 554, "protocol": "tcp", "name": "RTSP", "authenticated": False, "encrypted": False}],
            },
            {
                "name": "Sensor-MQTT-Broker",
                "category": "mqtt",
                "ip": "10.10.30.12",
                "vlan_segment": "iot",
                "mqtt_anonymous_cleartext": True,
                "services": [{"port": 1883, "protocol": "tcp", "name": "MQTT", "authenticated": False, "encrypted": False}],
            },
        ]
    }
    iot_path = lab / "lab_iot.json"
    iot_path.write_text(json.dumps(iot_data, indent=2), encoding="utf-8")

    # 5. Multi-OS Endpoint Client Profiles (Windows, Linux, macOS, Android)
    win_insecure_xml = lab / "windows_corp_insecure.xml"
    win_insecure_xml.write_text(
        """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Corp-Enterprise</name>
  <connectionMode>auto</connectionMode>
  <autoSwitch>true</autoSwitch>
  <MSM><security>
    <authEncryption><authentication>WPA2</authentication><encryption>AES</encryption></authEncryption>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1">
      <EAPConfig><EapHostConfig><EapMethod><Type>25</Type></EapMethod>
      <Config><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation></Config>
      </EapHostConfig></EAPConfig>
    </OneX>
  </security></MSM>
</WLANProfile>""",
        encoding="utf-8",
    )

    win_open_xml = lab / "windows_open_autoconnect.xml"
    win_open_xml.write_text(
        """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Airport-Free-WiFi</name>
  <connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>open</authentication><encryption>none</encryption></authEncryption>
  </security></MSM>
</WLANProfile>""",
        encoding="utf-8",
    )

    linux_nm = lab / "linux_corp_hardened.nmconnection"
    linux_nm.write_text(
        "[connection]\nid=Corp-Enterprise\nautoconnect=true\n[802-1x]\neap=tls;\nca-cert=/etc/ssl/corp-ca.pem\ndomain-suffix-match=radius.corp.local\n",
        encoding="utf-8",
    )

    macos_prof = lab / "macos_guest.mobileconfig"
    macos_prof.write_text(
        "<plist><dict><key>PayloadType</key><string>com.apple.wifi.managed</string>"
        "<key>SSID_STR</key><string>Guest-Lobby</string><key>AutoJoin</key><true/>"
        "<key>EncryptionType</key><string>None</string></dict></plist>",
        encoding="utf-8",
    )

    return {
        "lab_dir": str(lab),
        "pcap_path": pcap_path,
        "controller_path": controller_path,
        "bt_path": bt_path,
        "services_path": services_path,
        "iot_path": iot_path,
        "services_data": services_data,
        "iot_devices": iot_data["iot_devices"],
        "profile_paths": [win_insecure_xml, win_open_xml, linux_nm, macos_prof],
    }


def run_controlled_lab_suite(
    *,
    engagement_id: str = "ENG-LAB-001",
    storage: TIRwifiStorage | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute end-to-end reproducible v2.0 lab validation covering M01..M25 & signed reports."""
    db = storage or TIRwifiStorage()
    with tempfile.TemporaryDirectory(prefix="tirwifi_lab_") as tmp:
        tmp_path = Path(tmp)
        artifacts = provision_controlled_lab(tmp_path / "fixtures")
        ev_dir = (output_dir or (tmp_path / "reports")) / "evidence"
        rep_dir = output_dir or (tmp_path / "reports")

        with start_lab_network_fixtures(tmp_path / "net") as net_fix:
            mgr = EngagementManager(db)
            eng: EngagementRecord = mgr.create_engagement(
                engagement_id=engagement_id,
                client_name="TIRwifi Controlled Wireless Laboratory",
                project_name="Full-Spectrum v2.0 Lab Validation",
                assessor_name="TIRwifi QA Harness",
                location="Isolated Test Bed",
                authorized_ssids=["Corp-Enterprise", "Corp-WiFi-Legacy", "Corp-WPA3-Lab", "Guest-Lobby", "Guest-OWE"],
                authorized_cidrs=["127.0.0.1/32"],
                corporate_ssids=["Corp-Enterprise", "Corp-WiFi-Legacy", "Corp-WPA3-Lab"],
                guest_ssids=["Guest-Lobby", "Guest-OWE"],
                corporate_test_targets=[net_fix["reachable_target"], net_fix["isolated_target"]],
                client_authorization_ref="LAB-AUTH-2026-001",
                authorization_confirmed=True,
                evidence_directory=str(ev_dir),
            )
            eng.permitted_tests.extend(["vlan_isolation", "controlled_evil_twin_simulation"])
            eng.approved_aps = [
                ApprovedAPEntry(bssid="00:0B:86:11:22:33", ssid="Corp-Enterprise", vendor="Aruba"),
                ApprovedAPEntry(bssid="00:1E:13:44:55:66", ssid="Corp-WiFi-Legacy", vendor="Cisco"),
                ApprovedAPEntry(bssid="00:0B:86:77:88:99", ssid="Corp-WPA3-Lab", vendor="Aruba"),
                ApprovedAPEntry(bssid="00:0B:86:AA:BB:01", ssid="Guest-Lobby", vendor="Aruba"),
                ApprovedAPEntry(bssid="00:0B:86:AA:BB:02", ssid="Guest-OWE", vendor="Aruba"),
            ]
            db.save_engagement(eng)

            orch = AssessmentOrchestrator(db)
            res = orch.run_full_assessment(
                eng,
                capture_path=artifacts["pcap_path"],
                bt_capture_path=artifacts["bt_path"],
                controller_path=artifacts["controller_path"],
                client_profile_paths=artifacts["profile_paths"],
                psk_audit_inputs={"Corp-WiFi-Legacy": "CorpPass123"},
                vlan_targets=[net_fix["reachable_target"], net_fix["isolated_target"]],
                isolated_sim_endpoint=net_fix["evil_twin_tls_endpoint"],
                services_telemetry=artifacts["services_data"],
                iot_devices=artifacts["iot_devices"],
                active_confirmed=True,
                require_formal_auth_record=True,
                live_scan=False,
                output_dir=rep_dir,
                report_formats=["html", "json", "csv", "pdf"],
            )
            return res
