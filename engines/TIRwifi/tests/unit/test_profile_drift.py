"""Tests for wireless controller/profile drift auditor (TIRwifi)."""

from __future__ import annotations

from tirwifi.controllers.profile_drift import audit_wireless_controller_profiles


def test_audit_wireless_controller_profiles_detects_all_gaps() -> None:
    snap = {
        "admin_email": "",
        "profiles": [
            {
                "name": "OM_Are",
                "syslog_server": "",
                "vlan_enabled": True,
                "ssids": [
                    {"name": "Guest_WiFi", "encryption": "OPEN", "captive_portal": False},
                    {"name": "Corp_WiFi", "encryption": "WPA2-AES"},
                ],
            },
            {
                "name": "Oarpl_5G",
                "syslog_server": "",
                "vlan_enabled": False,
                "ssids": [{"name": "Areion", "encryption": "WPA3-SAE"}],
            },
        ],
        "aps": [
            {"ip": "192.0.2.201", "model": "DAP-X2850", "firmware": "v1.10B04"},
            {"ip": "192.0.2.202", "model": "DAP-X2850", "firmware": "v1.10B12"},
        ],
    }
    rids = {f["rule_id"] for f in audit_wireless_controller_profiles(snap)}
    assert {
        "WIFI-CTRL-EMAIL",
        "WIFI-CTRL-SYSLOG",
        "WIFI-VLAN-DISABLED",
        "WIFI-OPEN-SSID",
        "WIFI-WPA-DRIFT",
        "WIFI-AP-FW-DRIFT",
    }.issubset(rids)
