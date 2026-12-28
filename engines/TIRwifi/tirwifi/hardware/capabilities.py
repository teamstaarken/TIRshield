"""OS & wireless hardware capability detector plus Indian WPC/DoT regulatory domain checker."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from ..core.models import AdapterCapability, CapabilityStatus

_REG_INDIA_PATH = Path(__file__).resolve().parent.parent / "data" / "regulatory_india.yaml"


def load_regulatory_profile(region: str = "IN") -> dict[str, Any]:
    if region.upper() == "IN" and _REG_INDIA_PATH.exists():
        return dict(yaml.safe_load(_REG_INDIA_PATH.read_text(encoding="utf-8")) or {})
    return {"country_code": region.upper(), "bands": {}}


def validate_channel_regulation(band: str, channel: int, region: str = "IN") -> tuple[bool, str]:
    """Validate observed channel against regional spectrum rules (e.g., India WPC/DoT)."""
    if channel <= 0:
        return True, "Channel unknown"
    prof = load_regulatory_profile(region)
    bands = prof.get("bands", {})
    key = band.replace(" ", "")
    if key not in bands:
        return True, f"No explicit restriction table for {band} in {region}"
    rule = bands[key]
    if channel in rule.get("prohibited_channels", []):
        return False, f"Channel {channel} in {band} is prohibited in regulatory domain {region}."
    allowed = rule.get("allowed_channels", [])
    if allowed and channel not in allowed:
        min_rev = rule.get("review_required_channels_min")
        if min_rev and channel >= min_rev:
            return False, f"Channel {channel} in {band} falls outside lower license-exempt allocation in {region}."
        return False, f"Channel {channel} in {band} is not in standard {region} allowed channel list."
    return True, "Compliant"


def parse_windows_driver_capabilities(driver_text: str, iface_text: str = "") -> list[AdapterCapability]:
    """Parse `netsh wlan show drivers` and `show interfaces` text into AdapterCapability records."""
    caps: list[AdapterCapability] = []
    blocks = re.split(r"(?m)^\s*Interface name\s*:\s*", driver_text)
    mac_by_name: dict[str, str] = {}
    for name_m in re.finditer(
        r"Name\s*:\s*(.+?)\r?\n.*?Physical address\s*:\s*([0-9a-fA-F:]{17})",
        iface_text,
        re.DOTALL,
    ):
        mac_by_name[name_m.group(1).strip()] = name_m.group(2).strip().upper()

    for block in blocks:
        block = block.strip()
        if not block:
            continue
        lines = block.splitlines()
        iface_name = lines[0].strip() if lines else "Wi-Fi"
        if iface_name.lower().startswith("there is ") or ":" in iface_name and "driver" in iface_name.lower():
            continue
        driver = _extract_field(block, "Driver")
        vendor = _extract_field(block, "Vendor")
        radios_raw = _extract_field(block, "Radio types supported")
        radios = radios_raw.split() if radios_raw else []
        pmf_raw = _extract_field(block, "802.11w Management Frame Protection supported")
        supports_5 = any(r in radios for r in ("802.11a", "802.11ac", "802.11ax", "802.11be"))
        supports_6 = "802.11be" in radios or "6GHz" in block
        supports_wpa3 = "WPA3" in block
        desc = _extract_field(block, "Description") or iface_name
        supported_channels = list(range(1, 14)) + ([36, 40, 44, 48, 149, 153, 157, 161, 165] if supports_5 else [])
        widths = [20, 40] + ([80] if "802.11ac" in radios or "802.11ax" in radios or "802.11be" in radios else [])
        limitations = [
            "Windows native WLAN API does not expose raw 802.11 monitor mode or arbitrary frame injection.",
            "Hidden SSID probing & raw EAPOL/deauth rate telemetry require an external monitor-mode adapter or PCAP capture.",
        ]
        if not supports_6:
            limitations.append("Adapter/driver does not advertise 6 GHz (Wi-Fi 6E/7) radio support.")
        if not supports_wpa3:
            limitations.append("Driver capabilities list does not advertise WPA3-SAE authentication.")

        matrix = {
            "wifi_os_discovery": CapabilityStatus.SUPPORTED,
            "raw_80211_monitor_capture": CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "packet_injection": CapabilityStatus.UNSUPPORTED,
            "band_2_4ghz": CapabilityStatus.SUPPORTED if any(r in radios for r in ("802.11b", "802.11g", "802.11n")) else CapabilityStatus.UNSUPPORTED,
            "band_5ghz": CapabilityStatus.SUPPORTED if supports_5 else CapabilityStatus.UNSUPPORTED,
            "band_6ghz": CapabilityStatus.SUPPORTED if supports_6 else CapabilityStatus.UNSUPPORTED,
            "pmf_80211w": CapabilityStatus.SUPPORTED if pmf_raw.lower() == "yes" else CapabilityStatus.PARTIAL,
            "rf_non_wifi_spectrum": CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "rf_wifi_utilization_heuristic": CapabilityStatus.PARTIAL,
            "zigbee_thread_radio": CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "vlan_network_isolation": CapabilityStatus.SUPPORTED,
        }

        caps.append(
            AdapterCapability(
                adapter_name=iface_name,
                adapter_type="wifi",
                os_platform="Windows",
                driver=driver,
                vendor=vendor,
                model=desc,
                chipset=vendor,
                mac_address=mac_by_name.get(iface_name, ""),
                monitor_mode_supported=False,
                packet_injection_supported=False,
                supports_2_4ghz=any(r in radios for r in ("802.11b", "802.11g", "802.11n")),
                supports_5ghz=supports_5,
                supports_6ghz=supports_6,
                supports_80211w_pmf=pmf_raw.lower() == "yes",
                supports_wpa3_sae=supports_wpa3,
                supports_raw_mgmt_frames=False,
                supports_spectrum_analysis=False,
                supports_zigbee_thread=False,
                os_permissions_ok=True,
                supported_channels=supported_channels,
                supported_widths_mhz=widths,
                supported_standards=radios,
                feature_matrix=matrix,
                limitations=limitations,
                capability_tier="passive_os_scan",
            )
        )
    return caps


def _extract_field(block: str, label: str) -> str:
    m = re.search(rf"(?im)^\s*{re.escape(label)}\s*:\s*(.+)$", block)
    return m.group(1).strip() if m else ""


def parse_linux_iw_capabilities(iw_dev_text: str, iw_phy_text: str = "") -> list[AdapterCapability]:
    """Parse Linux `iw dev` and `iw phy` output into AdapterCapability records."""
    caps: list[AdapterCapability] = []
    monitor_ok = bool(re.search(r"(?m)^\s*\*\s+monitor\b", iw_phy_text))
    supports_5 = "5180" in iw_phy_text or "5200" in iw_phy_text or "Band 2:" in iw_phy_text
    supports_6 = "5955" in iw_phy_text or "Band 4:" in iw_phy_text or "6 GHz" in iw_phy_text
    standards: list[str] = ["802.11b/g"]
    if "HT" in iw_phy_text:
        standards.append("802.11n")
    if "VHT" in iw_phy_text:
        standards.append("802.11ac")
    if "HE Iftypes" in iw_phy_text or "HE Capabilities" in iw_phy_text:
        standards.append("802.11ax")
    if "EHT" in iw_phy_text:
        standards.append("802.11be")

    ifaces = re.findall(r"Interface\s+(\S+)(.*?)(?=Interface\s+\S+|\Z)", iw_dev_text, re.DOTALL)
    for name, body in ifaces:
        addr_m = re.search(r"addr\s+([0-9a-fA-F:]{17})", body)
        lims = []
        if not monitor_ok:
            lims.append("Driver/phy does not advertise monitor interface mode.")
        if not supports_6:
            lims.append("Phy does not expose 6 GHz band frequencies.")
        matrix = {
            "wifi_os_discovery": CapabilityStatus.SUPPORTED,
            "raw_80211_monitor_capture": CapabilityStatus.SUPPORTED if monitor_ok else CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "packet_injection": CapabilityStatus.PARTIAL if monitor_ok else CapabilityStatus.UNSUPPORTED,
            "band_2_4ghz": CapabilityStatus.SUPPORTED,
            "band_5ghz": CapabilityStatus.SUPPORTED if supports_5 else CapabilityStatus.UNSUPPORTED,
            "band_6ghz": CapabilityStatus.SUPPORTED if supports_6 else CapabilityStatus.UNSUPPORTED,
            "pmf_80211w": CapabilityStatus.SUPPORTED,
            "rf_non_wifi_spectrum": CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "rf_wifi_utilization_heuristic": CapabilityStatus.PARTIAL,
            "zigbee_thread_radio": CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
            "vlan_network_isolation": CapabilityStatus.SUPPORTED,
        }
        caps.append(
            AdapterCapability(
                adapter_name=name,
                adapter_type="wifi",
                os_platform="Linux",
                driver="mac80211/nl80211",
                mac_address=addr_m.group(1).upper() if addr_m else "",
                monitor_mode_supported=monitor_ok,
                packet_injection_supported=monitor_ok,
                supports_2_4ghz=True,
                supports_5ghz=supports_5,
                supports_6ghz=supports_6,
                supports_80211w_pmf=True,
                supports_wpa3_sae=True,
                supports_raw_mgmt_frames=monitor_ok,
                supports_spectrum_analysis=False,
                supports_zigbee_thread=False,
                os_permissions_ok=(os.geteuid() == 0) if hasattr(os, "geteuid") else True,
                supported_standards=standards,
                feature_matrix=matrix,
                limitations=lims,
                capability_tier="passive_packet_capture" if monitor_ok else "passive_os_scan",
            )
        )
    return caps


class CapabilityDetector:
    """Detects live Wi-Fi, Bluetooth/BLE, and offline analysis capabilities without overclaiming."""

    def __init__(self, *, allow_subprocess: bool = True) -> None:
        self.allow_subprocess = allow_subprocess

    def detect_all(self) -> dict[str, Any]:
        sys_name = platform.system()
        wifi_caps: list[AdapterCapability] = []
        bt_caps: list[AdapterCapability] = []
        notes: list[str] = []

        if self.allow_subprocess:
            if sys_name == "Windows":
                wifi_caps.extend(self._detect_windows_wifi())
                bt_caps.extend(self._detect_windows_bt())
            elif sys_name == "Linux":
                wifi_caps.extend(self._detect_linux_wifi())
                bt_caps.extend(self._detect_linux_bt())

        bleak_installed = False
        try:
            __import__("bleak")
            bleak_installed = True
        except ImportError:
            pass

        npcap_present = False
        if sys_name == "Windows":
            npcap_dll = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap" / "wpcap.dll"
            npcap_present = npcap_dll.exists()

        if not wifi_caps:
            notes.append("No active Wi-Fi adapter enumerated via OS utilities; offline PCAP/fixture mode ready.")

        from .spectrum_adapter import detect_spectrum_hardware
        from .zigbee_adapter import detect_zigbee_hardware

        spec_hw = detect_spectrum_hardware(allow_subprocess=self.allow_subprocess)
        zig_hw = detect_zigbee_hardware(allow_subprocess=self.allow_subprocess)

        return {
            "os": f"{sys_name} {platform.release()}",
            "machine": platform.machine(),
            "wifi_adapters": wifi_caps,
            "bluetooth_adapters": bt_caps,
            "bleak_available": bleak_installed,
            "npcap_available": npcap_present,
            "pcap_parser_ready": True,
            "spectrum_hardware_available": bool(spec_hw["available"]),
            "zigbee_thread_hardware_available": bool(zig_hw["available"]),
            "global_feature_matrix": {
                "wifi_discovery": CapabilityStatus.SUPPORTED if wifi_caps else CapabilityStatus.PARTIAL,
                "pcap_offline_analysis": CapabilityStatus.SUPPORTED,
                "raw_80211_capture": CapabilityStatus.SUPPORTED if any(w.monitor_mode_supported for w in wifi_caps) else CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
                "rf_spectrum_non_wifi": spec_hw["status"],
                "zigbee_thread_iot": zig_hw["status"],
                "bluetooth_discovery": CapabilityStatus.SUPPORTED if bt_caps else CapabilityStatus.PARTIAL,
                "ble_gatt_active": CapabilityStatus.SUPPORTED if bleak_installed else CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
                "vlan_network_isolation": CapabilityStatus.SUPPORTED,
            },
            "notes": notes,
        }

    def _run(self, cmd: list[str]) -> str:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6, check=False)
            return proc.stdout or ""
        except Exception:
            return ""

    def _detect_windows_wifi(self) -> list[AdapterCapability]:
        if not shutil.which("netsh"):
            return []
        drivers = self._run(["netsh", "wlan", "show", "drivers"])
        ifaces = self._run(["netsh", "wlan", "show", "interfaces"])
        return parse_windows_driver_capabilities(drivers, ifaces)

    def _detect_windows_bt(self) -> list[AdapterCapability]:
        out = self._run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
                "Where-Object { $_.InstanceId -match 'USB\\\\|BTH\\\\MS_BTHLE' } | "
                "Select-Object -ExpandProperty FriendlyName",
            ]
        )
        names = [line.strip() for line in out.splitlines() if line.strip()]
        if not names:
            return []
        bleak_ok = False
        try:
            __import__("bleak")
            bleak_ok = True
        except ImportError:
            pass
        return [
            AdapterCapability(
                adapter_name=names[0],
                adapter_type="bluetooth",
                os_platform="Windows",
                supports_ble=any("BTHLE" in n or "LE" in n or "Bluetooth" in n for n in names),
                supports_gatt_client=bleak_ok,
                limitations=[] if bleak_ok else ["Install optional 'bleak' extra for active WinRT GATT service enumeration."],
                capability_tier="passive_os_scan",
            )
        ]

    def _detect_linux_wifi(self) -> list[AdapterCapability]:
        if not shutil.which("iw"):
            return []
        dev_out = self._run(["iw", "dev"])
        phy_out = self._run(["iw", "phy"])
        return parse_linux_iw_capabilities(dev_out, phy_out)

    def _detect_linux_bt(self) -> list[AdapterCapability]:
        if not shutil.which("bluetoothctl") and not shutil.which("hciconfig"):
            return []
        out = self._run(["hciconfig"]) if shutil.which("hciconfig") else self._run(["bluetoothctl", "list"])
        if not out.strip():
            return []
        return [
            AdapterCapability(
                adapter_name=out.splitlines()[0].strip()[:60],
                adapter_type="bluetooth",
                os_platform="Linux",
                supports_ble=True,
                supports_gatt_client=bool(shutil.which("gatttool") or shutil.which("bluetoothctl")),
                capability_tier="passive_os_scan",
            )
        ]
