"""Multi-signal weighted device classifier & evidence-based profile resolver (M2, §4.1).

Never classifies a device solely on the basis of a single open port.
Assigns confidence levels, preserves manual overrides, auto-tags OT/life-safety
devices as strict passive-only, and resolves the safest applicable device profile.
"""

from __future__ import annotations

from collections import defaultdict

from tirinfra.classification.oui import lookup_vendor, normalize_mac
from tirinfra.core.enums import OT_SAFETY_PORTS, DeviceCategory
from tirinfra.core.models import AssetRecord

# Keyword signatures matched across vendor, model, hostname, banners, HTTP headers, cert CN/issuer
_VENDOR_CATEGORY_HINTS: list[tuple[tuple[str, ...], DeviceCategory, float, str]] = [
    (("fortinet", "fortigate", "fortios"), DeviceCategory.FIREWALL, 0.55, "vendor_fortinet"),
    (("sophos", "sfos", "xg firewall"), DeviceCategory.FIREWALL, 0.55, "vendor_sophos"),
    (("palo alto", "pan-os", "checkpoint"), DeviceCategory.FIREWALL, 0.55, "vendor_firewall"),
    (("cisco ios", "catalyst", "nexus"), DeviceCategory.SWITCH, 0.45, "vendor_cisco_switch"),
    (("cisco", "isr", "asr"), DeviceCategory.ROUTER, 0.30, "vendor_cisco"),
    (("juniper", "junos", "srx", "ex4"), DeviceCategory.ROUTER, 0.45, "vendor_juniper"),
    (("aruba", "ubiquiti", "unifi", "ruckus", "meraki"), DeviceCategory.WIRELESS_AP, 0.50, "vendor_wireless"),
    (("hp laserjet", "hewlett", "jetdirect", "officejet"), DeviceCategory.PRINTER, 0.55, "vendor_hp_printer"),
    (("canon", "imagerunner"), DeviceCategory.PRINTER, 0.55, "vendor_canon"),
    (("epson", "brother", "ricoh", "xerox", "kyocera"), DeviceCategory.PRINTER, 0.55, "vendor_printer"),
    (("hikvision", "ds-2cd", "dvr-webs", "ivms"), DeviceCategory.IP_CAMERA, 0.55, "vendor_hikvision"),
    (("hikvision nvr", "ds-76", "ds-77"), DeviceCategory.NVR_DVR, 0.65, "vendor_hikvision_nvr"),
    (("dahua", "ipc-hfw", "dh-nvr", "dh-xvr"), DeviceCategory.IP_CAMERA, 0.55, "vendor_dahua"),
    (("axis", "hanwha", "vivotek"), DeviceCategory.IP_CAMERA, 0.50, "vendor_cctv"),
    (("nvr", "dvr", "surveillance recorder"), DeviceCategory.NVR_DVR, 0.50, "keyword_nvr"),
    (("zkteco", "zksoftware", "inbio", "iclock"), DeviceCategory.BIOMETRIC, 0.65, "vendor_zkteco"),
    (("essl", "x990", "identix", "etimetrack"), DeviceCategory.BIOMETRIC, 0.65, "vendor_essl"),
    (("biometric", "fingerprint", "attendance"), DeviceCategory.BIOMETRIC, 0.50, "keyword_biometric"),
    (("access control", "hid vertigo", "door controller", "paxton"), DeviceCategory.ACCESS_CONTROL, 0.60, "keyword_access_control"),
    (("synology", "qnap", "diskstation", "truenas", "netapp"), DeviceCategory.NAS_STORAGE, 0.60, "vendor_nas"),
    (("apc", "smart-ups", "powerchute", "eaton", "vertiv", "liebert"), DeviceCategory.UPS_POWER, 0.60, "vendor_ups"),
    (("polycom", "yealink", "lifesize", "zoom room", "teams room"), DeviceCategory.VIDEO_CONF, 0.55, "vendor_vconf"),
    (("idrac", "ilo", "ipmi", "redfish", "supermicro bmc"), DeviceCategory.BMC_OOB, 0.65, "keyword_bmc"),
    (("esxi", "vmware vcenter", "proxmox", "hyper-v"), DeviceCategory.HYPERVISOR, 0.60, "keyword_hypervisor"),
    (("ssl-vpn", "openvpn", "pulse secure", "anyconnect"), DeviceCategory.VPN_GATEWAY, 0.50, "keyword_vpn"),
    (("smart tv", "tizen", "webos", "roku", "espressif", "tuya", "smart display", "bms", "hvac"), DeviceCategory.SMART_IOT, 0.45, "keyword_iot"),
    (("siemens", "modicon", "s7-", "allen-bradley", "bacnet", "modbus", "plc", "scada"), DeviceCategory.OT_ICS, 0.70, "keyword_ot_ics"),
]

# Multi-port corroborating hints (small weights so ONE port alone never crosses 0.45 threshold!)
_PORT_HINTS: dict[int, list[tuple[DeviceCategory, float]]] = {
    9100: [(DeviceCategory.PRINTER, 0.25)],
    631: [(DeviceCategory.PRINTER, 0.22)],
    515: [(DeviceCategory.PRINTER, 0.20)],
    554: [(DeviceCategory.IP_CAMERA, 0.22), (DeviceCategory.NVR_DVR, 0.18)],
    3702: [(DeviceCategory.IP_CAMERA, 0.15)],
    8000: [(DeviceCategory.IP_CAMERA, 0.12), (DeviceCategory.NVR_DVR, 0.14)],
    37777: [(DeviceCategory.IP_CAMERA, 0.22), (DeviceCategory.NVR_DVR, 0.20)],
    4370: [(DeviceCategory.BIOMETRIC, 0.30)],  # ZKTeco standard TCP
    623: [(DeviceCategory.BMC_OOB, 0.30)],
    17988: [(DeviceCategory.BMC_OOB, 0.25)],
    179: [(DeviceCategory.ROUTER, 0.22)],
    161: [(DeviceCategory.SWITCH, 0.10), (DeviceCategory.ROUTER, 0.10), (DeviceCategory.UPS_POWER, 0.08)],
    5000: [(DeviceCategory.NAS_STORAGE, 0.14)],
    2049: [(DeviceCategory.NAS_STORAGE, 0.18)],
    3260: [(DeviceCategory.NAS_STORAGE, 0.20)],
    902: [(DeviceCategory.HYPERVISOR, 0.25)],
    8006: [(DeviceCategory.HYPERVISOR, 0.25)],
    5060: [(DeviceCategory.VIDEO_CONF, 0.18)],
    10443: [(DeviceCategory.VPN_GATEWAY, 0.20), (DeviceCategory.FIREWALL, 0.15)],
    4444: [(DeviceCategory.FIREWALL, 0.18)],
}

_HOSTNAME_PREFIX_HINTS: list[tuple[tuple[str, ...], DeviceCategory, float, str]] = [
    (("fw-", "fw0", "firewall", "fg-", "xg-"), DeviceCategory.FIREWALL, 0.35, "hostname_fw"),
    (("rtr-", "core-rtr", "edge-rtr", "router"), DeviceCategory.ROUTER, 0.35, "hostname_rtr"),
    (("sw-", "switch", "dist-sw", "acc-sw"), DeviceCategory.SWITCH, 0.35, "hostname_sw"),
    (("ap-", "wap-", "wifi-"), DeviceCategory.WIRELESS_AP, 0.35, "hostname_ap"),
    (("prt-", "print", "mfp-"), DeviceCategory.PRINTER, 0.35, "hostname_prt"),
    (("cam-", "cctv-", "ipc-"), DeviceCategory.IP_CAMERA, 0.35, "hostname_cam"),
    (("nvr-", "dvr-"), DeviceCategory.NVR_DVR, 0.35, "hostname_nvr"),
    (("bio-", "att-", "zk-"), DeviceCategory.BIOMETRIC, 0.35, "hostname_bio"),
    (("acs-", "door-", "ctrl-"), DeviceCategory.ACCESS_CONTROL, 0.35, "hostname_acs"),
    (("nas-", "san-", "stor-"), DeviceCategory.NAS_STORAGE, 0.35, "hostname_nas"),
    (("ups-", "pdu-"), DeviceCategory.UPS_POWER, 0.35, "hostname_ups"),
    (("idrac-", "ilo-", "bmc-", "ipmi-"), DeviceCategory.BMC_OOB, 0.35, "hostname_bmc"),
    (("esxi-", "pve-", "hv-"), DeviceCategory.HYPERVISOR, 0.35, "hostname_hv"),
    (("vc-", "conf-", "room-"), DeviceCategory.VIDEO_CONF, 0.30, "hostname_vc"),
    (("plc-", "hmi-", "bms-", "rtu-"), DeviceCategory.OT_ICS, 0.45, "hostname_ot"),
]

PROFILE_RESOLUTION_RULES: list[tuple[tuple[str, ...], DeviceCategory | None, str]] = [
    (("cisco",), DeviceCategory.ROUTER, "cisco_ios"),
    (("cisco",), DeviceCategory.SWITCH, "cisco_ios"),
    (("fortinet", "fortigate"), None, "fortinet_fortigate"),
    (("sophos",), None, "sophos_firewall"),
    (("juniper", "junos"), None, "juniper_junos"),
    (("hp", "hewlett"), DeviceCategory.PRINTER, "hp_printer"),
    (("canon",), DeviceCategory.PRINTER, "canon_printer"),
    (("hikvision",), DeviceCategory.IP_CAMERA, "hikvision_cctv"),
    (("hikvision",), DeviceCategory.NVR_DVR, "hikvision_cctv"),
    (("dahua",), DeviceCategory.IP_CAMERA, "dahua_cctv"),
    (("dahua",), DeviceCategory.NVR_DVR, "dahua_cctv"),
    (("zkteco",), DeviceCategory.BIOMETRIC, "zkteco_biometric"),
    (("essl",), DeviceCategory.BIOMETRIC, "essl_biometric"),
]

CATEGORY_DEFAULT_PROFILE: dict[DeviceCategory, str] = {
    DeviceCategory.ROUTER: "cisco_ios",
    DeviceCategory.SWITCH: "cisco_ios",
    DeviceCategory.FIREWALL: "fortinet_fortigate",
    DeviceCategory.PRINTER: "generic_printer",
    DeviceCategory.IP_CAMERA: "hikvision_cctv",
    DeviceCategory.NVR_DVR: "hikvision_cctv",
    DeviceCategory.BIOMETRIC: "zkteco_biometric",
    DeviceCategory.ACCESS_CONTROL: "zkteco_biometric",
    DeviceCategory.SMART_IOT: "smart_office_iot",
    DeviceCategory.VIDEO_CONF: "smart_office_iot",
    DeviceCategory.WIRELESS_AP: "smart_office_iot",
    DeviceCategory.NAS_STORAGE: "nas_storage",
    DeviceCategory.UPS_POWER: "ups_power",
    DeviceCategory.BMC_OOB: "bmc_oob",
    DeviceCategory.HYPERVISOR: "hypervisor",
    DeviceCategory.OT_ICS: "ot_protected",
}

MIN_AUTO_CLASSIFY_CONFIDENCE = 0.40


def resolve_profile_id(asset: AssetRecord) -> str:
    """Resolve the safest assessment profile based on vendor, category, and confidence."""
    if asset.ot_protected or asset.device_category == DeviceCategory.OT_ICS:
        return "ot_protected"
    if asset.profile_id:
        return asset.profile_id
    if asset.classification_confidence < MIN_AUTO_CLASSIFY_CONFIDENCE and not asset.manual_category_override:
        return ""
    hay = f"{asset.vendor} {asset.model} {asset.os_name}".lower()
    for keywords, cat_filter, profile_id in PROFILE_RESOLUTION_RULES:
        if any(k in hay for k in keywords) and (cat_filter is None or asset.device_category == cat_filter):
            return profile_id
    return CATEGORY_DEFAULT_PROFILE.get(asset.device_category, "")


def classify_asset(asset: AssetRecord) -> AssetRecord:
    """Classify an asset using weighted multi-signal evidence and auto-tag OT safety."""
    mac = normalize_mac(asset.mac) if asset.mac else ""
    vendor = asset.vendor or lookup_vendor(mac)
    signals: list[str] = list(dict.fromkeys(asset.classification_signals))
    if mac and not asset.vendor and vendor:
        signals.append(f"oui:{vendor}")

    # Collect text corpus from vendor, model, hostname, OS, banners, HTTP headers, cert subjects
    parts = [vendor, asset.model, asset.hostname, asset.os_name]
    open_ports: set[int] = set()
    ot_hits: list[str] = []
    for svc in asset.services:
        open_ports.add(svc.port)
        parts.extend([svc.service_name, svc.product, svc.version, svc.banner, svc.cert_subject, svc.cert_issuer])
        parts.extend(str(v) for v in svc.http_headers.values())
        if svc.port in OT_SAFETY_PORTS:
            ot_hits.append(f"{svc.port}/{OT_SAFETY_PORTS[svc.port]}")
    corpus = " ".join(parts).lower()

    # Auto-tag OT/ICS/Medical life-safety devices as strictly passive-only
    ot_protected = asset.ot_protected or bool(ot_hits)
    if ot_hits:
        for hit in ot_hits:
            sig = f"ot_safety_port:{hit}"
            if sig not in signals:
                signals.append(sig)

    category = asset.device_category
    confidence = asset.classification_confidence
    if not asset.manual_category_override:
        scores: dict[DeviceCategory, float] = defaultdict(float)

        for keywords, cat, weight, sig in _VENDOR_CATEGORY_HINTS:
            if any(k in corpus for k in keywords):
                scores[cat] += weight
                if sig not in signals:
                    signals.append(sig)

        host_lower = asset.hostname.lower()
        for prefixes, cat, weight, sig in _HOSTNAME_PREFIX_HINTS:
            if any(p in host_lower for p in prefixes):
                scores[cat] += weight
                if sig not in signals:
                    signals.append(sig)

        # Port hints are capped so a single port NEVER produces high-confidence classification
        port_contrib: dict[DeviceCategory, float] = defaultdict(float)
        for port in open_ports:
            for cat, weight in _PORT_HINTS.get(port, []):
                port_contrib[cat] += weight
                sig = f"port:{port}"
                if sig not in signals:
                    signals.append(sig)
        for cat, weight in port_contrib.items():
            scores[cat] += min(0.35, weight)

        if scores:
            best_cat, best_score = max(scores.items(), key=lambda kv: kv[1])
            # Refuse to auto-classify from a single port signal with no corroboration
            has_non_port_signal = any(
                not s.startswith("port:") and s != "nmap_xml" for s in signals
            )
            if best_score >= MIN_AUTO_CLASSIFY_CONFIDENCE and (has_non_port_signal or len(open_ports) >= 2):
                category = best_cat
                confidence = min(0.99, round(best_score, 2))
            else:
                category = DeviceCategory.UNKNOWN
                confidence = round(min(0.35, best_score), 2)
        else:
            category = DeviceCategory.UNKNOWN
            confidence = 0.0

    if category == DeviceCategory.OT_ICS:
        ot_protected = True

    updated = asset.model_copy(
        update={
            "mac": mac,
            "vendor": vendor,
            "device_category": category,
            "classification_confidence": confidence,
            "classification_signals": signals,
            "ot_protected": ot_protected,
        }
    )
    resolved_profile = resolve_profile_id(updated)
    return updated.model_copy(update={"profile_id": resolved_profile})
