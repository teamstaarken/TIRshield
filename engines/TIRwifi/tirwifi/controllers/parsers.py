"""Native enterprise wireless controller CLI/text configuration parsers (Cisco, Aruba, Fortinet, Generic)."""

from __future__ import annotations

import re
from typing import Any

from ..core.models import ApprovedAPEntry
from ..core.oui import normalize_mac
from ..core.secrets import SecretRedactor


def _parse_ap_lines(text: str, vendor: str) -> list[ApprovedAPEntry]:
    aps: list[ApprovedAPEntry] = []
    seen: set[str] = set()
    # Matches patterns like "ap-mac 00:0b:86:11:22:33 ssid Corp-WiFi" or CSV/colon rows
    for line in text.splitlines():
        mac_m = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", line)
        if not mac_m:
            continue
        if not any(k in line.lower() for k in ("ap", "bssid", "radio", "mac", "managed")):
            continue
        bssid = normalize_mac(mac_m.group(1))
        if bssid in seen:
            continue
        seen.add(bssid)
        ssid_m = re.search(r"(?:ssid|essid)\s*[:=]?\s*[\"']?([A-Za-z0-9_.\-]+)[\"']?", line, re.IGNORECASE)
        ch_m = re.search(r"(?:ch|channel)\s*[:=]?\s*(\d+)", line, re.IGNORECASE)
        aps.append(
            ApprovedAPEntry(
                bssid=bssid,
                ssid=ssid_m.group(1) if ssid_m else "",
                vendor=vendor,
                expected_channel=int(ch_m.group(1)) if ch_m else None,
                controller_managed=True,
            )
        )
    return aps


def parse_cisco_ios_xe_config(text: str) -> dict[str, Any]:
    """Parse Cisco Catalyst 9800 / IOS-XE wireless controller CLI configuration text."""
    ver_m = re.search(r"(?im)^version\s+([0-9.]+)", text)
    http_on = bool(re.search(r"(?im)^ip http server\b", text) and not re.search(r"(?im)^no ip http server\b", text))
    telnet_on = bool(re.search(r"(?im)transport input.*\btelnet\b", text))
    snmp_legacy = bool(re.search(r"(?im)^snmp-server community\b", text))
    syslog_on = bool(re.search(r"(?im)^logging host\b|^logging \d+\.\d+\.\d+\.\d+", text))
    ntp_on = bool(re.search(r"(?im)^ntp server\b", text))
    mgmt_iso = bool(re.search(r"(?im)(?:wireless management interface|mgmt[-_]?vlan)", text))

    wlans: list[dict[str, Any]] = []
    for m in re.finditer(r"(?im)^wlan\s+(\S+)\s+\d+\s+(\S+)", text):
        wlans.append({"profile": m.group(1), "ssid": m.group(2)})

    return {
        "controller_vendor": "Cisco",
        "controller_product": "Catalyst 9800 WLC (IOS-XE CLI)",
        "firmware_version": ver_m.group(1) if ver_m else "Unknown",
        "managed_aps": _parse_ap_lines(text, "Cisco"),
        "controller_rogue_detections": [],
        "management_config": SecretRedactor.redact_mapping(
            {
                "http_admin_enabled": http_on,
                "telnet_enabled": telnet_on,
                "snmp_v1_v2c_enabled": snmp_legacy,
                "management_vlan_isolated": mgmt_iso if "management" in text.lower() else True,
                "syslog_enabled": syslog_on,
                "ntp_enabled": ntp_on,
                "default_credentials_present": False,
                "wips_enabled": "rogue" in text.lower(),
            }
        ),
        "radius_servers": [],
        "wlan_profiles": wlans,
        "nac_policy": {},
    }


def parse_arubaos_config(text: str) -> dict[str, Any]:
    """Parse HPE ArubaOS / Mobility Controller CLI configuration text."""
    ver_m = re.search(r"(?im)(?:version|arubaos)\s+([0-9.]+)", text)
    telnet_on = bool(re.search(r"(?im)^\s*telnet cli\b", text) and not re.search(r"(?im)^\s*no telnet cli\b", text))
    http_on = bool(re.search(r"(?im)^\s*web-server.*http\b", text) and not re.search(r"(?im)https[- ]only", text))
    snmp_legacy = bool(re.search(r"(?im)^\s*snmp-server community\b", text))
    syslog_on = bool(re.search(r"(?im)^\s*logging\s+", text))
    ntp_on = bool(re.search(r"(?im)^\s*ntp server\b", text))
    wips_on = bool(re.search(r"(?im)(?:ids\s+unauthorized-device-profile|rogue-ap)", text))

    wlans: list[dict[str, Any]] = []
    for m in re.finditer(r"(?im)^\s*essid\s+[\"']?([^\s\"']+)", text):
        wlans.append({"ssid": m.group(1)})

    return {
        "controller_vendor": "Aruba",
        "controller_product": "HPE Aruba Mobility Controller (ArubaOS)",
        "firmware_version": ver_m.group(1) if ver_m else "Unknown",
        "managed_aps": _parse_ap_lines(text, "Aruba"),
        "controller_rogue_detections": [],
        "management_config": SecretRedactor.redact_mapping(
            {
                "http_admin_enabled": http_on,
                "telnet_enabled": telnet_on,
                "snmp_v1_v2c_enabled": snmp_legacy,
                "management_vlan_isolated": "mgmt" in text.lower(),
                "syslog_enabled": syslog_on,
                "ntp_enabled": ntp_on,
                "default_credentials_present": False,
                "wips_enabled": wips_on or ("wips" in text.lower()),
            }
        ),
        "radius_servers": [],
        "wlan_profiles": wlans,
        "nac_policy": {},
    }


def parse_fortios_config(text: str) -> dict[str, Any]:
    """Parse Fortinet FortiGate / FortiWLC wireless CLI config text."""
    ver_m = re.search(r"#config-version=[^:]+-([0-9.]+)", text)
    telnet_on = "allowaccess" in text.lower() and "telnet" in text.lower()
    http_on = bool(re.search(r"allowaccess.*\bhttp\b", text, re.IGNORECASE))
    snmp_legacy = "config system snmp community" in text.lower()
    syslog_on = "config log syslogd setting" in text.lower() and "set status enable" in text.lower()
    ntp_on = "config system ntp" in text.lower()
    return {
        "controller_vendor": "Fortinet",
        "controller_product": "FortiGate / FortiAP Controller",
        "firmware_version": ver_m.group(1) if ver_m else "Unknown",
        "managed_aps": _parse_ap_lines(text, "Fortinet"),
        "controller_rogue_detections": [],
        "management_config": SecretRedactor.redact_mapping(
            {
                "http_admin_enabled": http_on,
                "telnet_enabled": telnet_on,
                "snmp_v1_v2c_enabled": snmp_legacy,
                "management_vlan_isolated": True,
                "syslog_enabled": syslog_on,
                "ntp_enabled": ntp_on,
                "default_credentials_present": False,
                "wips_enabled": "wids-profile" in text.lower() or "rogue" in text.lower(),
            }
        ),
        "radius_servers": [],
        "wlan_profiles": [],
        "nac_policy": {},
    }


def parse_vendor_text_config(text: str, vendor_hint: str = "") -> dict[str, Any]:
    """Auto-detect vendor CLI configuration text and parse into normalized snapshot."""
    low = (vendor_hint + "\n" + text).lower()
    if "config wireless-controller" in low or "#config-version=fgt" in low or "fortinet" in low:
        return parse_fortios_config(text)
    if "arubaos" in low or "wlan ssid-profile" in low or "aruba" in low:
        return parse_arubaos_config(text)
    if "cisco" in low or "catalyst" in low or re.search(r"(?im)^wlan\s+\S+\s+\d+", text):
        return parse_cisco_ios_xe_config(text)
    # Generic fallback reusing Cisco-style directives conservatively
    parsed = parse_cisco_ios_xe_config(text)
    parsed["controller_vendor"] = vendor_hint.title() if vendor_hint else "Generic"
    parsed["controller_product"] = "CLI Config Export"
    return parsed
