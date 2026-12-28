"""Tests for Network Auto-Discovery, 3 Access Modes, Secure Network Profile Manager & Continuity."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from tirwifi.cli import app
from tirwifi.core.models import (
    AccessPointRecord,
    AssessmentAccessMode,
    Band,
    ModuleExecutionStatus,
    PMFStatus,
)
from tirwifi.core.secrets import EncryptedSecretVault
from tirwifi.engine.autodiscovery import (
    NetworkAutoDiscoveryEngine,
    NetworkChangeDetector,
    SecureNetworkProfileManager,
)
from tirwifi.engine.orchestrator import AssessmentOrchestrator
from tirwifi.engine.scheduler import ScheduledMonitorRunner
from tirwifi.hardware.network_probe import (
    parse_linux_network_info,
    parse_netsh_connected_interface_details,
    parse_windows_ipconfig_all,
)
from tirwifi.modules.m15_engagement import EngagementManager


def test_host_network_parsers_windows_and_linux() -> None:
    netsh_iface = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : ClientCorp-5G
    AP BSSID               : 00:0b:86:11:22:33
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA3-Enterprise
    Cipher                 : GCMP
    Channel                : 36
    Signal                 : 86%
    """
    w_id = parse_netsh_connected_interface_details(netsh_iface)
    assert w_id["connected"] is True
    assert w_id["ssid"] == "ClientCorp-5G"
    assert w_id["bssid"] == "00:0B:86:11:22:33"
    assert w_id["authentication"] == "WPA3-Enterprise"

    ipcfg = """
Ethernet adapter Ethernet 2:

   Connection-specific DNS Suffix  . : corp.example.local
   Description . . . . . . . . . . . : Intel(R) Ethernet Controller
   Physical Address. . . . . . . . . : 10-20-30-40-50-60
   Media State . . . . . . . . . . . : Media disconnected

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : wireless.corp.local
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6E AX210
   Physical Address. . . . . . . . . : 34-E6-AD-11-22-33
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv6 Address. . . . . . . . . . . : fe80::1234:abcd
   IPv4 Address. . . . . . . . . . . : 10.20.30.45(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Lease Obtained. . . . . . . . . . : Friday, December 25, 2026 09:00:00 AM
   Lease Expires . . . . . . . . . . : Saturday, December 26, 2026 09:00:00 AM
   Default Gateway . . . . . . . . . : 10.20.30.1
   DHCP Server . . . . . . . . . . . : 10.20.30.2
   DNS Servers . . . . . . . . . . . : 10.20.1.10
                                       10.20.1.11

Unknown adapter Corporate VPN WireGuard:

   Description . . . . . . . . . . . : WireGuard Tunnel
   IPv4 Address. . . . . . . . . . . : 172.30.0.5(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0

Ethernet adapter vEthernet (Default Switch):

   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Default Gateway . . . . . . . . . : 
   DNS Servers . . . . . . . . . . . : fec0:0:0:ffff::1
   IPv4 Address. . . . . . . . . . . : 172.17.0.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
"""
    parsed = parse_windows_ipconfig_all(ipcfg)
    cats = {i["name"]: i["category"] for i in parsed["interfaces"]}
    assert cats["Wi-Fi"] == "wifi"
    assert cats["Ethernet 2"] == "ethernet"
    assert "WireGuard" in cats["Corporate VPN WireGuard"] or cats["Corporate VPN WireGuard"] == "vpn"
    assert cats["vEthernet (Default Switch)"] == "virtual"
    assert "10.20.30.0/24" in parsed["subnets_cidr"]
    assert parsed["default_gateways"] == ["10.20.30.1"]
    assert parsed["dhcp_servers"] == ["10.20.30.2"]
    assert parsed["dns_servers"] == ["10.20.1.10", "10.20.1.11", "fec0:0:0:ffff::1"]
    assert parsed["dns_suffixes"] == ["corp.example.local", "wireless.corp.local"]

    lin = parse_linux_network_info(
        ip_addr_out="2: wlan0: <BROADCAST,UP> mtu 1500\n    link/ether aa:bb:cc:11:22:33\n    inet 192.168.50.10/24 brd 192.168.50.255\n3: tun0: <UP> mtu 1400\n    inet 10.99.0.2/24\n",
        ip_route_out="default via 192.168.50.1 dev wlan0\n",
        resolv_out="nameserver 192.168.50.2\nsearch branch.corp.local\n",
        iw_link_out="Connected to 00:0b:86:aa:bb:cc\n\tSSID: Branch-Corp\n",
    )
    assert lin["wifi_link"]["ssid"] == "Branch-Corp"
    assert lin["default_gateways"] == ["192.168.50.1"]
    assert any(i["category"] == "vpn" for i in lin["interfaces"])


def test_secure_profile_manager_vault_isolation_and_matching(temp_storage, tmp_path: Path) -> None:
    vault = EncryptedSecretVault(vault_dir=tmp_path / "vault", passphrase="test-master-passphrase")
    mgr = SecureNetworkProfileManager(temp_storage, vault)

    unknown_ctx = {
        "connected_ssid": "CoffeeShop-WiFi",
        "connected_bssid": "AA:11:22:33:44:55",
        "network_identity": {"connected": True, "ssid": "CoffeeShop-WiFi", "bssid": "AA:11:22:33:44:55"},
        "ip_configuration": {"ipv4_addresses": ["192.168.99.10"], "subnets_cidr": ["192.168.99.0/24"], "default_gateways": ["192.168.99.1"]},
        "dns": {"dns_servers": ["1.1.1.1"], "dns_suffixes": []},
        "dhcp": {"dhcp_servers": ["192.168.99.1"]},
        "interfaces": [{"name": "Wi-Fi", "category": "wifi", "status": "up"}],
        "network_signature": "sig-coffee-01",
    }
    matched, prov = mgr.match_or_create_provisional(unknown_ctx)
    assert matched is False
    # Network identity alone must NEVER authorize active testing!
    assert prov.authorization_verified is False
    assert prov.scope_type == "provisional"

    # Save named enterprise client profile + encrypted credential
    saved = mgr.save_profile(
        profile_name="Client A",
        ssid="ClientA-Corp",
        scope_type="corporate",
        gateway_ips=["10.20.0.1"],
        subnets_cidr=["10.20.0.0/24"],
        dns_suffixes=["clienta.local"],
        vlan_cidrs=["10.20.0.0/16"],
        vlan_targets=["10.20.10.10"],
        controller_vendor="aruba",
        controller_url="https://wlc.clienta.local",
        authorization_ref="SOW-CLIENTA-2026",
        authorization_verified=True,
    )
    secret_val = "UltraSecretWLC_Token_42!"
    mgr.store_credential(saved.profile_id, "controller_api_token", "api_admin", secret_val)

    # Confirm secret is NEVER stored in SQLite plaintext
    with sqlite3.connect(str(temp_storage.db_path)) as conn:
        raw_rows = conn.execute("SELECT payload_json FROM network_profiles").fetchall()
    assert all(secret_val not in r[0] for r in raw_rows)
    assert mgr.retrieve_credential(saved.profile_id, "controller_api_token") == ("api_admin", secret_val)

    # Subsequent connection to same network automatically matches Client A
    client_a_ctx = {
        "connected_ssid": "ClientA-Corp",
        "connected_bssid": "00:0B:86:AA:BB:CC",
        "network_identity": {"connected": True, "ssid": "ClientA-Corp", "bssid": "00:0B:86:AA:BB:CC"},
        "ip_configuration": {"ipv4_addresses": ["10.20.0.55"], "subnets_cidr": ["10.20.0.0/24"], "default_gateways": ["10.20.0.1"]},
        "dns": {"dns_servers": ["10.20.0.10"], "dns_suffixes": ["clienta.local"]},
        "dhcp": {"dhcp_servers": ["10.20.0.1"]},
        "interfaces": [{"name": "Wi-Fi", "category": "wifi", "status": "up"}],
        "network_signature": "sig-clienta-new",
    }
    matched_a, resolved_a = mgr.match_or_create_provisional(client_a_ctx)
    assert matched_a is True
    assert resolved_a.profile_id == saved.profile_id
    assert resolved_a.authorization_verified is True


def test_3_access_modes_preflight_and_intelligent_module_selection(
    temp_storage, authorized_engagement, tmp_path: Path
) -> None:
    vault = EncryptedSecretVault(vault_dir=tmp_path / "vault2", passphrase="test-pass-mode")
    engine = NetworkAutoDiscoveryEngine(temp_storage, vault)
    host_ctx = {
        "connected_ssid": "Guest-WiFi",
        "connected_bssid": "00:0B:86:11:22:33",
        "network_identity": {"connected": True, "ssid": "Guest-WiFi", "bssid": "00:0B:86:11:22:33", "network_type": "Infrastructure"},
        "ip_configuration": {"ipv4_addresses": ["192.168.50.25"], "subnets_cidr": ["192.168.50.0/24"], "default_gateways": ["192.168.50.1"]},
        "dns": {"dns_servers": ["192.168.50.2"], "dns_suffixes": ["guest.corp.local"]},
        "dhcp": {"dhcp_servers": ["192.168.50.1"], "dhcp_leases": []},
        "interfaces": [{"name": "Wi-Fi", "category": "wifi", "status": "up"}],
        "network_signature": "sig-guest-50",
    }
    caps = {"os": "Linux 6.8", "wifi_adapters": [], "bluetooth_adapters": [], "spectrum_hardware_available": False, "zigbee_thread_hardware_available": False, "global_feature_matrix": {}}
    aps = [AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:11:22:00", band=Band.BAND_5GHZ, channel=36, security_mode="WPA2-Enterprise", pmf_status=PMFStatus.REQUIRED)]

    # 1. Un-authorized provisional network -> Mode 1 Passive ONLY
    plan_m1, _ = engine.run_preflight(
        engagement=None,
        host_context_override=host_ctx,
        capabilities_override=caps,
        preloaded_aps=aps,
        active_confirmed=True,  # Even with flag, unverified network stays Mode 1!
    )
    assert plan_m1.selected_access_mode == AssessmentAccessMode.MODE_1_PASSIVE
    assert any(m.module_id == "M06" and m.predicted_status == ModuleExecutionStatus.BLOCKED for m in plan_m1.skipped_or_blocked_modules)
    assert any(m.module_id == "M10" and not m.selected and m.predicted_status == ModuleExecutionStatus.NOT_APPLICABLE for m in plan_m1.skipped_or_blocked_modules)

    # 2. Authorized engagement without --confirm-active-validation -> Mode 2 Authenticated
    authorized_engagement.client_authorization_ref = "SOW-AUTH-2026"
    temp_storage.save_engagement(authorized_engagement)
    plan_m2, _ = engine.run_preflight(
        engagement=authorized_engagement,
        host_context_override=host_ctx,
        capabilities_override=caps,
        preloaded_aps=aps,
        active_confirmed=False,
    )
    assert plan_m2.selected_access_mode == AssessmentAccessMode.MODE_2_AUTHENTICATED

    # 3. Formal authorization + --confirm-active-validation + Guest SSID -> Mode 3 Advanced + M06 selected
    plan_m3, _ = engine.run_preflight(
        engagement=authorized_engagement,
        host_context_override=host_ctx,
        capabilities_override=caps,
        preloaded_aps=aps,
        active_confirmed=True,
    )
    assert plan_m3.selected_access_mode == AssessmentAccessMode.MODE_3_ADVANCED
    assert any(m.module_id == "M06" and m.selected for m in plan_m3.selected_modules)


def test_network_change_detection_and_continuity(temp_storage, tmp_path: Path) -> None:
    ctx1 = {
        "connected_ssid": "Office-WiFi",
        "connected_bssid": "00:11:22:33:44:55",
        "network_identity": {"connected": True, "ssid": "Office-WiFi", "bssid": "00:11:22:33:44:55"},
        "ip_configuration": {"ipv4_addresses": ["10.0.0.5"], "subnets_cidr": ["10.0.0.0/24"], "default_gateways": ["10.0.0.1"]},
        "dns": {"dns_servers": ["10.0.0.2"], "dns_suffixes": ["office.local"]},
        "dhcp": {"dhcp_servers": ["10.0.0.1"], "dhcp_leases": []},
        "interfaces": [{"name": "Wi-Fi", "category": "wifi", "status": "up"}],
        "network_signature": "sig-office",
    }
    ctx2 = {
        "connected_ssid": "ClientB-Guest",
        "connected_bssid": "AA:BB:CC:DD:EE:FF",
        "network_identity": {"connected": True, "ssid": "ClientB-Guest", "bssid": "AA:BB:CC:DD:EE:FF"},
        "ip_configuration": {"ipv4_addresses": ["192.168.88.12"], "subnets_cidr": ["192.168.88.0/24"], "default_gateways": ["192.168.88.1"]},
        "dns": {"dns_servers": ["192.168.88.1"], "dns_suffixes": []},
        "dhcp": {"dhcp_servers": ["192.168.88.1"], "dhcp_leases": []},
        "interfaces": [{"name": "Wi-Fi", "category": "wifi", "status": "up"}],
        "network_signature": "sig-clientb",
    }
    ev = NetworkChangeDetector.compare_contexts(ctx1, ctx2, active_tests_running=True)
    assert ev.changed is True
    assert ev.action_taken == "abort_active_tests"
    assert any("SSID changed" in c for c in ev.changes)

    # Orchestrator continuity: transition mid-run emits continuity pause & audit record
    orch = AssessmentOrchestrator(temp_storage)
    aps = [AccessPointRecord(ssid="Office-WiFi", bssid="00:11:22:33:44:55", band=Band.BAND_5GHZ, channel=36, security_mode="WPA2-Personal")]
    auto_res = orch.run_auto_assessment(
        preloaded_aps=aps,
        live_scan=False,
        host_context_override=ctx1,
        post_host_context_override=ctx2,
        output_dir=tmp_path / "auto_reports",
    )
    assert auto_res["continuity"].changed is True
    assert auto_res["profile"].authorization_verified is False
    assert Path(auto_res["reports"]["json"]).exists()

    # Scheduler continuity: pauses monitoring cycles cleanly when network shifts
    mgr = EngagementManager(temp_storage)
    eng = mgr.create_engagement(engagement_id="ENG-CONT-01", client_name="Office", corporate_ssids=["Office-WiFi"], authorization_confirmed=True)
    runner = ScheduledMonitorRunner(temp_storage)
    cycles = runner.run_cycles(eng, cycles=2, live_scan=False, preloaded_aps=aps, cycle_contexts_override=[ctx1, ctx2])
    assert len(cycles) == 2
    assert cycles[1]["paused_due_to_network_change"] is True


def test_cli_profile_preflight_and_auto_commands(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TIRWIFI_DB_PATH", str(tmp_path / "cli_prof.db"))
    monkeypatch.setenv("TIRWIFI_VAULT_DIR", str(tmp_path / "cli_vault"))
    monkeypatch.setenv("TIRWIFI_VAULT_PASSPHRASE", "cli-test-vault-pass")

    runner = CliRunner()
    r1 = runner.invoke(
        app,
        [
            "profile",
            "save",
            "--name",
            "Office Network",
            "--ssid",
            "Office-Corp",
            "--vlan-cidrs",
            "10.10.0.0/24",
            "--vlan-targets",
            "10.10.0.1",
            "--auth-ref",
            "AUTH-OFFICE-1",
            "--confirm-authorized",
        ],
    )
    assert r1.exit_code == 0, r1.stdout
    pid = r1.stdout.split("(")[1].split(")")[0]

    r2 = runner.invoke(app, ["profile", "set-credential", "--profile-id", pid, "--secret-ref", "controller_api_token", "--username", "secadmin", "--secret", "SecretTok123"])
    assert r2.exit_code == 0, r2.stdout

    r3 = runner.invoke(app, ["profile", "list"])
    assert r3.exit_code == 0 and "Office" in r3.stdout and "Network" in r3.stdout
    assert "SecretTok123" not in r3.stdout
    r4 = runner.invoke(app, ["profile", "show", "--profile-id", pid])
    assert r4.exit_code == 0 and "Office Network" in r4.stdout and "SecretTok123" not in r4.stdout

    assert runner.invoke(app, ["preflight", "--help"]).exit_code == 0
    assert runner.invoke(app, ["auto", "--help"]).exit_code == 0
    assert runner.invoke(app, ["profile", "detect", "--help"]).exit_code == 0
