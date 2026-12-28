"""Wireless controller & profile configuration drift auditor (Nuclias Connect / generic JSON)."""

from __future__ import annotations

from typing import Any


def audit_wireless_controller_profiles(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Offline posture audit across wireless controller profiles & AP fleet (Supreme Wi-Fi findings):
    - Open Guest SSID without encryption or captive portal
    - VLAN disabled / co-mixed corporate, guest, and management on VLAN 1
    - Inconsistent WPA2-Only vs WPA3-Only encryption across SSIDs
    - AP firmware version drift across identical hardware models
    - Missing external syslog server per profile
    - Blank administrator notification e-mail
    """
    findings: list[dict[str, Any]] = []
    profiles: list[dict[str, Any]] = snapshot.get("profiles") or []
    aps: list[dict[str, Any]] = snapshot.get("aps") or []
    admin_email = str(snapshot.get("admin_email") or "").strip()

    if "admin_email" in snapshot and not admin_email:
        findings.append({
            "rule_id": "WIFI-CTRL-EMAIL",
            "title": "Controller Administrator Account Missing E-Mail Configuration",
            "severity": "Medium",
            "evidence": "admin_email field is blank; alerts and password-reset delivery disabled.",
            "remediation": "Configure a monitored organizational email address for administrative accounts.",
        })

    enc_modes: dict[str, list[str]] = {}
    for prof in profiles:
        pname = str(prof.get("name") or "unknown")
        if prof.get("syslog_server") in (None, ""):
            findings.append({
                "rule_id": "WIFI-CTRL-SYSLOG",
                "title": f"No Centralized Syslog Server Configured on Profile '{pname}'",
                "severity": "Medium",
                "evidence": f"Profile '{pname}' has blank syslog_server.",
                "remediation": "Forward AP/controller logs to a centralized SIEM over TLS/syslog.",
            })
        if prof.get("vlan_enabled") is False:
            findings.append({
                "rule_id": "WIFI-VLAN-DISABLED",
                "title": f"Wireless VLAN Segmentation Disabled on Profile '{pname}'",
                "severity": "High",
                "evidence": f"Profile '{pname}' operates with vlan_enabled=false (default VLAN 1 co-mixing).",
                "remediation": "Enable VLAN tagging and separate Corporate, Guest, and Management VLANs.",
            })
        for ssid in prof.get("ssids") or []:
            sname = str(ssid.get("name") or "SSID")
            enc = str(ssid.get("encryption") or "").upper()
            captive = bool(ssid.get("captive_portal"))
            if enc in {"OPEN", "NONE", ""} and not captive:
                findings.append({
                    "rule_id": "WIFI-OPEN-SSID",
                    "title": f"Open Unencrypted Wi-Fi SSID Without Captive Portal ('{sname}')",
                    "severity": "High",
                    "evidence": f"Profile '{pname}' SSID '{sname}' uses Open System with no encryption or captive portal.",
                    "remediation": "Enable WPA2/WPA3 or OWE encryption, captive portal AUP, client isolation, and strict guest VLAN firewalling.",
                })
            elif enc:
                enc_modes.setdefault("WPA3" if "WPA3" in enc else "WPA2" if "WPA2" in enc else enc, []).append(f"{pname}/{sname}")

    if "WPA2" in enc_modes and "WPA3" in enc_modes:
        findings.append({
            "rule_id": "WIFI-WPA-DRIFT",
            "title": "Inconsistent Wireless Encryption Posture (Mixed WPA2-Only vs WPA3 Profiles)",
            "severity": "Low",
            "evidence": f"WPA2 profiles={enc_modes['WPA2']} vs WPA3 profiles={enc_modes['WPA3']}.",
            "remediation": "Standardize compatible SSIDs to WPA3-SAE (or WPA2/WPA3 transition mode).",
        })

    by_model: dict[str, dict[str, list[str]]] = {}
    for ap in aps:
        model = str(ap.get("model") or "")
        fw = str(ap.get("firmware") or "")
        ip = str(ap.get("ip") or "")
        if model and fw:
            by_model.setdefault(model, {}).setdefault(fw, []).append(ip)
    for model, ver_map in by_model.items():
        if len(ver_map) > 1:
            findings.append({
                "rule_id": "WIFI-AP-FW-DRIFT",
                "title": f"Unpatched / Inconsistent AP Firmware Drift on Model '{model}'",
                "severity": "High",
                "evidence": f"Firmware versions detected across '{model}': {ver_map}",
                "remediation": "Upgrade all access points to the latest vendor-supported firmware consistently.",
            })

    return findings
