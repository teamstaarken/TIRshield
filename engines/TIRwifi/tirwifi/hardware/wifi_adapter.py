"""Multi-adapter Wi-Fi collector (Windows netsh, Linux iw/nmcli, PCAP/PCAPNG, Kismet/JSON)."""

from __future__ import annotations

import csv
import io
import json
import platform
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from ..core.models import AccessPointRecord, Band, DetectionMethod, PMFStatus
from ..core.oui import OUIEntrezRegistry, normalize_mac
from .capabilities import CapabilityDetector
from .pcap_parser import PcapCaptureSummary, channel_to_freq, freq_to_band_and_channel, parse_pcap_capture


def _signal_pct_to_dbm(pct: int) -> int:
    return int(round((pct / 2.0) - 100))


def _channel_to_band(ch: int) -> Band:
    if 1 <= ch <= 14:
        return Band.BAND_2_4GHZ
    if 32 <= ch <= 177:
        return Band.BAND_5GHZ
    return Band.UNKNOWN


_STRICT_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


def parse_netsh_networks(output: str, oui_registry: OUIEntrezRegistry | None = None) -> list[AccessPointRecord]:
    """Parse real Windows `netsh wlan show networks mode=bssid` output."""
    reg = oui_registry or OUIEntrezRegistry()
    records: list[AccessPointRecord] = []
    # Use horizontal whitespace `[ \t]*` only so blank/hidden `SSID N :` lines never swallow the following line.
    ssid_blocks = re.split(r"(?m)^SSID\s+\d+\s*:[ \t]*", output)

    for block in ssid_blocks[1:]:
        lines = block.splitlines()
        ssid_raw = lines[0].strip() if lines else ""
        is_hidden = ssid_raw == "" or ssid_raw.lower() == "<hidden>"
        ssid = "<hidden>" if is_hidden else ssid_raw

        auth_m = re.search(r"(?im)^\s*Authentication\s*:\s*(.+)$", block)
        enc_m = re.search(r"(?im)^\s*Encryption\s*:\s*(.+)$", block)
        sec_mode = auth_m.group(1).strip() if auth_m else "Unknown"
        cipher = enc_m.group(1).strip() if enc_m else "Unknown"

        bssid_chunks = re.split(r"(?m)^\s*BSSID\s+\d+\s*:[ \t]*", block)
        for chunk in bssid_chunks[1:]:
            b_lines = chunk.splitlines()
            bssid_raw = b_lines[0].strip() if b_lines else ""
            bssid = normalize_mac(bssid_raw)
            if not _STRICT_MAC_RE.match(bssid):
                continue
            sig_m = re.search(r"(?im)^\s*Signal\s*:\s*(\d+)%", chunk)
            radio_m = re.search(r"(?im)^\s*Radio type\s*:\s*(.+)$", chunk)
            ch_m = re.search(r"(?im)^\s*Channel\s*:\s*(\d+)", chunk)
            sig_pct = int(sig_m.group(1)) if sig_m else None
            ch = int(ch_m.group(1)) if ch_m else 0
            band = _channel_to_band(ch)
            freq = channel_to_freq(ch, band) if ch else 0
            oui = reg.lookup_mac(bssid)

            records.append(
                AccessPointRecord(
                    ssid=ssid,
                    is_hidden=is_hidden,
                    bssid=bssid,
                    oui_vendor=oui["vendor"],
                    is_consumer_grade=oui["consumer_grade"],
                    frequency_mhz=freq,
                    band=band,
                    channel=ch,
                    wifi_standard=radio_m.group(1).strip() if radio_m else "Unknown",
                    signal_percent=sig_pct,
                    rssi_dbm=_signal_pct_to_dbm(sig_pct) if sig_pct is not None else None,
                    security_mode=sec_mode,
                    auth_suite=sec_mode,
                    cipher_suite=cipher,
                    pmf_status=PMFStatus.REQUIRED if "WPA3" in sec_mode.upper() else PMFStatus.UNKNOWN,
                    detection_method=DetectionMethod.PASSIVE_OS_SCAN,
                )
            )
    return records


def parse_linux_iw_scan(output: str, oui_registry: OUIEntrezRegistry | None = None) -> list[AccessPointRecord]:
    """Parse Linux `iw dev <iface> scan` output."""
    reg = oui_registry or OUIEntrezRegistry()
    records: list[AccessPointRecord] = []
    bss_blocks = re.split(r"(?m)^BSS\s+([0-9a-fA-F:]{17})", output)
    for i in range(1, len(bss_blocks) - 1, 2):
        bssid = normalize_mac(bss_blocks[i])
        body = bss_blocks[i + 1]
        ssid_m = re.search(r"(?m)^\s*SSID:\s*(.*)$", body)
        ssid_raw = ssid_m.group(1).strip() if ssid_m else ""
        is_hidden = ssid_raw == ""
        ssid = "<hidden>" if is_hidden else ssid_raw
        freq_m = re.search(r"(?m)^\s*freq:\s*(\d+)", body)
        sig_m = re.search(r"(?m)^\s*signal:\s*(-?\d+)", body)
        freq = int(freq_m.group(1)) if freq_m else 0
        band, ch = freq_to_band_and_channel(freq)
        rssi = int(sig_m.group(1)) if sig_m else None

        has_rsn = "RSN:" in body
        has_wpa = "WPA:" in body
        has_wps = "WPS:" in body
        sae = "SAE" in body
        eap = "IEEE 802.1X" in body or "EAP" in body
        pmf = PMFStatus.REQUIRED if "MFPR" in body else (PMFStatus.CAPABLE if "MFPC" in body else PMFStatus.DISABLED)

        if sae and "PSK" in body:
            sec = "WPA2/WPA3-Transition"
        elif sae:
            sec = "WPA3-Personal (SAE)"
        elif has_rsn and eap:
            sec = "WPA2-Enterprise"
        elif has_rsn:
            sec = "WPA2-Personal"
        elif has_wpa:
            sec = "WPA-Personal"
        elif "Privacy" in body:
            sec = "WEP"
        else:
            sec = "Open"

        std = "802.11ax" if "HE capabilities" in body else ("802.11ac" if "VHT capabilities" in body else ("802.11n" if "HT capabilities" in body else "802.11a/g"))
        oui = reg.lookup_mac(bssid)
        records.append(
            AccessPointRecord(
                ssid=ssid,
                is_hidden=is_hidden,
                bssid=bssid,
                oui_vendor=oui["vendor"],
                is_consumer_grade=oui["consumer_grade"],
                frequency_mhz=freq,
                band=band,
                channel=ch,
                wifi_standard=std,
                rssi_dbm=rssi,
                security_mode=sec,
                auth_suite=sec,
                cipher_suite="CCMP" if has_rsn else ("TKIP" if has_wpa else "None"),
                pmf_status=pmf,
                wps_enabled=True if has_wps else None,
                detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            )
        )
    return records


def parse_airodump_csv(text: str, oui_registry: OUIEntrezRegistry | None = None) -> list[AccessPointRecord]:
    """Parse standard Airodump-ng CSV AP rows safely offline."""
    reg = oui_registry or OUIEntrezRegistry()
    ap_section = text.split("Station MAC")[0]
    reader = csv.DictReader(io.StringIO(ap_section.strip()))
    out: list[AccessPointRecord] = []
    for row in reader:
        norm_row = {str(k).strip(): (v or "").strip() for k, v in row.items() if k is not None}
        bssid = normalize_mac(norm_row.get("BSSID", ""))
        if not bssid or len(bssid) != 17:
            continue
        ch = int(norm_row.get("channel") or 0)
        band = _channel_to_band(ch)
        ssid_raw = norm_row.get("ESSID", "")
        is_hidden = ssid_raw == ""
        oui = reg.lookup_mac(bssid)
        priv = norm_row.get("Privacy", "")
        auth = norm_row.get("Authentication", "")
        cipher = norm_row.get("Cipher", "")
        sec = "Open" if "OPN" in priv else f"{priv} ({auth})".strip()
        out.append(
            AccessPointRecord(
                ssid="<hidden>" if is_hidden else ssid_raw,
                is_hidden=is_hidden,
                bssid=bssid,
                oui_vendor=oui["vendor"],
                is_consumer_grade=oui["consumer_grade"],
                frequency_mhz=channel_to_freq(ch, band) if ch else 0,
                band=band,
                channel=ch,
                rssi_dbm=int(norm_row["Power"]) if norm_row.get("Power", "").lstrip("-").isdigit() else None,
                security_mode=sec,
                auth_suite=auth or sec,
                cipher_suite=cipher or "Unknown",
                detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
            )
        )
    return out


class WiFiCollector:
    """Unified multi-source Wi-Fi telemetry collector (live adapters, PCAP/PCAPNG, CSV, JSON)."""

    def __init__(self, oui_registry: OUIEntrezRegistry | None = None) -> None:
        self.oui = oui_registry or OUIEntrezRegistry()

    def collect_live_os(self, interfaces: list[str] | None = None) -> list[AccessPointRecord]:
        return self.collect_multi_adapter(interfaces=interfaces, max_workers=4)

    def collect_multi_adapter(
        self,
        interfaces: list[str] | None = None,
        *,
        max_workers: int = 4,
    ) -> list[AccessPointRecord]:
        """Collect Wi-Fi scans concurrently across multiple physical adapters when available."""
        sys_name = platform.system()
        if sys_name == "Windows" and shutil.which("netsh"):
            targets: list[str | None] = [str(i) for i in interfaces] if interfaces else [str(i) for i in self._windows_ifaces()]
            if not targets:
                targets = [None]
            if len(targets) == 1:
                cmd = ["netsh", "wlan", "show", "networks", "mode=bssid"]
                if targets[0]:
                    cmd.append(f"interface={targets[0]}")
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
                return self._dedupe_aps(parse_netsh_networks(proc.stdout or "", self.oui))
            all_aps: list[AccessPointRecord] = []
            with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
                futs = {
                    pool.submit(
                        subprocess.run,
                        ["netsh", "wlan", "show", "networks", "mode=bssid", *([f"interface={t}"] if t else [])],
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    ): t
                    for t in targets
                }
                for fut in as_completed(futs):
                    proc = fut.result()
                    all_aps.extend(parse_netsh_networks(proc.stdout or "", self.oui))
            return self._dedupe_aps(all_aps)

        if sys_name == "Linux" and shutil.which("iw"):
            ifaces = interfaces or self._linux_ifaces()
            if not ifaces:
                return []
            all_aps = []
            with ThreadPoolExecutor(max_workers=min(max_workers, len(ifaces))) as pool:
                futs = {
                    pool.submit(
                        subprocess.run,
                        ["iw", "dev", iface, "scan"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    ): iface
                    for iface in ifaces
                }
                for fut in as_completed(futs):
                    proc = fut.result()
                    all_aps.extend(parse_linux_iw_scan(proc.stdout or "", self.oui))
            return self._dedupe_aps(all_aps)
        return []

    def _windows_ifaces(self) -> list[str]:
        proc = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True, timeout=5, check=False)
        return [m.strip() for m in re.findall(r"(?im)^\s*Name\s*:\s*(.+)$", proc.stdout or "") if m.strip()]

    def _linux_ifaces(self) -> list[str]:
        proc = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5, check=False)
        return re.findall(r"Interface\s+(\S+)", proc.stdout or "")

    def run_passive_capture(
        self,
        *,
        interface: str,
        duration_sec: int = 10,
        output_path: Path | None = None,
        monitor_mode: bool = True,
        runner: Any | None = None,
    ) -> tuple[Path, PcapCaptureSummary]:
        """Execute a strictly passive read-only packet capture via dumpcap/tshark/tcpdump on supported interfaces.

        Raises RuntimeError when monitor mode is requested on an interface lacking monitor hardware support.
        Never performs frame injection or deauthentication.
        """
        if monitor_mode:
            caps = CapabilityDetector().detect_all()
            wifi_caps = caps.get("wifi_adapters", [])
            matching = [w for w in wifi_caps if w.adapter_name == interface]
            if matching and not matching[0].monitor_mode_supported:
                raise RuntimeError(
                    f"Interface '{interface}' does not support native raw 802.11 monitor mode (REQUIRES_EXTERNAL_HARDWARE)."
                )
            if not wifi_caps and platform.system() == "Windows":
                raise RuntimeError("No monitor-mode capable 802.11 adapter detected (REQUIRES_EXTERNAL_HARDWARE).")

        cap_tool = shutil.which("dumpcap") or shutil.which("tshark") or shutil.which("tcpdump")
        if cap_tool is None and runner is None:
            raise RuntimeError("No passive capture binary (`dumpcap`, `tshark`, or `tcpdump`) installed on system.")

        tmp_dir = Path(tempfile.gettempdir())
        out_file = Path(output_path or (tmp_dir / "tirwifi_passive_capture.pcap"))
        out_file.parent.mkdir(parents=True, exist_ok=True)
        secs = max(1, min(int(duration_sec), 300))

        tool_name = Path(cap_tool).name.lower() if cap_tool else "tshark"
        if "tcpdump" in tool_name:
            cmd = [str(cap_tool), "-i", interface, *(["-I"] if monitor_mode else []), "-G", str(secs), "-W", "1", "-w", str(out_file)]
        else:
            cmd = [str(cap_tool), "-i", interface, *(["-I"] if monitor_mode else []), "-a", f"duration:{secs}", "-w", str(out_file)]

        exec_fn = runner or (lambda c: subprocess.run(c, capture_output=True, text=True, timeout=secs + 15, check=False))
        proc = exec_fn(cmd)
        if getattr(proc, "returncode", 0) != 0 and not out_file.exists():
            raise RuntimeError(f"Passive capture failed: {getattr(proc, 'stderr', '')}")

        summary = self.load_capture(out_file) if out_file.exists() else PcapCaptureSummary()
        return out_file, summary

    def load_capture(self, path: Path) -> PcapCaptureSummary:
        p = Path(path)
        suf = p.suffix.lower()
        if suf in (".pcap", ".cap", ".pcapng"):
            return parse_pcap_capture(p, self.oui)
        if suf == ".csv":
            aps = parse_airodump_csv(p.read_text(encoding="utf-8", errors="replace"), self.oui)
            return PcapCaptureSummary(access_points=aps)
        if suf == ".json":
            raw = json.loads(p.read_text(encoding="utf-8"))
            aps = []
            for item in raw.get("access_points", raw if isinstance(raw, list) else []):
                ap = AccessPointRecord.model_validate(item)
                if ap.oui_vendor == "Unknown" and ap.bssid:
                    info = self.oui.lookup_mac(ap.bssid)
                    ap.oui_vendor = info["vendor"]
                    ap.is_consumer_grade = info["consumer_grade"]
                aps.append(ap)
            return PcapCaptureSummary(
                access_points=aps,
                deauth_events=list(raw.get("deauth_events", [])) if isinstance(raw, dict) else [],
                eapol_events=list(raw.get("eapol_events", [])) if isinstance(raw, dict) else [],
            )
        raise ValueError(f"Unsupported capture format '{p.suffix}'. Supported: .pcap, .pcapng, .csv, .json")

    @staticmethod
    def _dedupe_aps(aps: list[AccessPointRecord]) -> list[AccessPointRecord]:
        seen: dict[tuple[str, str], AccessPointRecord] = {}
        for ap in aps:
            seen[(normalize_mac(ap.bssid), ap.ssid)] = ap
        return list(seen.values())
