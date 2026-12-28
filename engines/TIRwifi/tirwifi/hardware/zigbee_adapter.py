"""IEEE 802.15.4 / Zigbee & Thread Adapter (PCAP/ZEP frame parser + hardware detection)."""

from __future__ import annotations

import json
import platform
import struct
import subprocess
from pathlib import Path
from typing import Any

from ..core.models import CapabilityStatus
from .pcap_parser import _read_pcap_packets


def detect_zigbee_hardware(*, allow_subprocess: bool = True) -> dict[str, Any]:
    """Detect attached IEEE 802.15.4 / Zigbee / Thread radios (CC2531, ConBee, OpenThread RCP)."""
    devices: list[str] = []
    if allow_subprocess:
        if platform.system() == "Windows":
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
                    "Where-Object { $_.FriendlyName -match 'Zigbee|ConBee|CC2531|CC2652|OpenThread|802\\.15\\.4|Sonoff Zigbee' } | "
                    "Select-Object -ExpandProperty FriendlyName",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            devices.extend(ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip())
        else:
            dev_dir = Path("/dev")
            if dev_dir.exists():
                for cand in sorted(dev_dir.glob("ttyACM*")) + sorted(dev_dir.glob("ttyUSB*")):
                    if "zigbee" in cand.name.lower():
                        devices.append(str(cand))

    available = bool(devices)
    return {
        "available": available,
        "status": CapabilityStatus.SUPPORTED if available else CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
        "devices": devices,
    }


def _parse_802154_mac_payload(frame: bytes, *, channel: int = 0) -> dict[str, Any] | None:
    """Parse basic IEEE 802.15.4 MAC header (FCF, Seq, Dest PAN, Security Enabled)."""
    if len(frame) < 5:
        return None
    (fcf,) = struct.unpack_from("<H", frame, 0)
    frame_type = fcf & 0x07  # 0=Beacon, 1=Data, 2=Ack, 3=MAC Cmd
    sec_enabled = bool(fcf & 0x0008)
    dst_mode = (fcf >> 10) & 0x03
    pan_comp = bool(fcf & 0x0040)
    seq = frame[2]
    off = 3
    pan_id = ""
    if dst_mode in (2, 3) and off + 2 <= len(frame):
        (pan_val,) = struct.unpack_from("<H", frame, off)
        pan_id = f"0x{pan_val:04X}"
        off += 2
        off += 2 if dst_mode == 2 else 8
    src_mode = (fcf >> 14) & 0x03
    if src_mode in (2, 3) and not pan_comp and off + 2 <= len(frame):
        if not pan_id:
            (pan_val,) = struct.unpack_from("<H", frame, off)
            pan_id = f"0x{pan_val:04X}"

    return {
        "pan_id": pan_id or "0xFFFF",
        "channel": channel,
        "sequence": seq,
        "frame_type": {0: "beacon", 1: "data", 2: "ack", 3: "mac_command"}.get(frame_type, f"type_{frame_type}"),
        "security_enabled": sec_enabled,
        "unencrypted_non_ack": (frame_type in (1, 3)) and (not sec_enabled),
    }


def load_zigbee_capture(path: Path) -> dict[str, Any]:
    """Load IEEE 802.15.4 / Zigbee / Thread telemetry from JSON or `.pcap`/`.pcapng` (ZEP UDP/17754 or DLT 195/230)."""
    p = Path(path)
    if p.suffix.lower() in (".pcap", ".cap", ".pcapng"):
        packets = _read_pcap_packets(p)
        pans: dict[str, dict[str, Any]] = {}
        frame_count = 0
        for _, linktype, pkt in packets:
            mac_bytes: bytes | None = None
            ch = 0
            if linktype in (195, 230):  # LINKTYPE_IEEE802_15_4_WITHFCS / NOFCS
                mac_bytes = pkt[:-2] if (linktype == 195 and len(pkt) > 2) else pkt
            elif linktype == 1 and len(pkt) >= 42:  # Ethernet + IPv4 + UDP (check ZEP port 17754)
                eth_type = struct.unpack_from("!H", pkt, 12)[0]
                if eth_type == 0x0800 and len(pkt) >= 34:
                    ihl = (pkt[14] & 0x0F) * 4
                    proto = pkt[14 + 9]
                    udp_off = 14 + ihl
                    if proto == 17 and len(pkt) >= udp_off + 8:
                        _, dst_port, _udp_len, _ = struct.unpack_from("!HHHH", pkt, udp_off)
                        if dst_port == 17754:
                            zep = pkt[udp_off + 8 :]
                            # ZEP v2 starts with b"EX" (0x45, 0x58) + ver=2, 32-byte header
                            if len(zep) > 32 and zep[:2] == b"EX":
                                ch = zep[4]
                                mac_len = zep[31]
                                mac_bytes = zep[32 : 32 + mac_len]
            if not mac_bytes:
                continue
            parsed = _parse_802154_mac_payload(mac_bytes, channel=ch)
            if not parsed:
                continue
            frame_count += 1
            pid = parsed["pan_id"]
            rec = pans.setdefault(
                pid,
                {
                    "pan_id": pid,
                    "channel": ch,
                    "unencrypted_data_frames": False,
                    "default_tc_link_key": False,
                    "frames_observed": 0,
                },
            )
            rec["frames_observed"] += 1
            if parsed["unencrypted_non_ack"]:
                rec["unencrypted_data_frames"] = True
        return {"zigbee_devices": list(pans.values()), "frames_parsed": frame_count}

    raw = json.loads(p.read_text(encoding="utf-8"))
    return {
        "zigbee_devices": list(raw.get("zigbee_devices", [])),
        "thread_networks": list(raw.get("thread_networks", [])),
    }


def build_zep_802154_ethernet_packet(*, pan_id: int = 0x1A62, channel: int = 15, sec_enabled: bool = False) -> bytes:
    """Build Ethernet + IPv4 + UDP/17754 (ZEP v2) + IEEE 802.15.4 Data frame for offline testing."""
    fcf = 0x8841 | (0x0008 if sec_enabled else 0x0000)  # Data frame, pan compression, short addrs
    mac_frame = struct.pack("<HBHHH", fcf, 1, pan_id, 0x0000, 0x1234) + b"\x01\x02\x03\x04\x00\x00"
    zep = bytearray(32)
    zep[0:2] = b"EX"
    zep[2] = 2  # ZEP v2
    zep[3] = 1  # Type Data
    zep[4] = channel & 0xFF
    zep[31] = len(mac_frame)
    udp_payload = bytes(zep) + mac_frame
    udp_hdr = struct.pack("!HHHH", 17754, 17754, 8 + len(udp_payload), 0)
    ip_total = 20 + len(udp_hdr) + len(udp_payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 17, 0, b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
    eth_hdr = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth_hdr + ip_hdr + udp_hdr + udp_payload
