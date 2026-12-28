"""Pure-Python PCAP/PCAPNG + Radiotap + IEEE 802.11 IE, EAPOL, and Management-Frame parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import AccessPointRecord, Band, DetectionMethod, PMFStatus, WirelessClientRecord
from ..core.oui import OUIEntrezRegistry, is_locally_administered_mac, normalize_mac

_AKM_NAMES = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    12: "Suite-B-192",
    18: "OWE",
}

_CIPHER_NAMES = {
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP-128",
    5: "WEP-104",
    8: "GCMP-128",
    9: "GCMP-256",
    10: "CCMP-256",
}

_EAP_TYPES = {
    1: "Identity",
    4: "EAP-MD5",
    6: "EAP-GTC",
    13: "EAP-TLS",
    17: "LEAP",
    21: "EAP-TTLS",
    25: "PEAP",
    43: "EAP-FAST",
}


def freq_to_band_and_channel(freq_mhz: int) -> tuple[Band, int]:
    if 2412 <= freq_mhz <= 2484:
        ch = 14 if freq_mhz == 2484 else (freq_mhz - 2407) // 5
        return Band.BAND_2_4GHZ, ch
    if 5150 <= freq_mhz <= 5895:
        return Band.BAND_5GHZ, (freq_mhz - 5000) // 5
    if 5925 <= freq_mhz <= 7125:
        return Band.BAND_6GHZ, (freq_mhz - 5950) // 5
    return Band.UNKNOWN, 0


def channel_to_freq(channel: int, band_hint: Band | None = None) -> int:
    if band_hint == Band.BAND_6GHZ:
        return 5950 + channel * 5
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if channel == 14:
        return 2484
    if 32 <= channel <= 177:
        return 5000 + channel * 5
    return 0


@dataclass
class PcapCaptureSummary:
    """Structured passive packet capture telemetry extracted from PCAP/PCAPNG."""

    access_points: list[AccessPointRecord] = field(default_factory=list)
    clients: list[WirelessClientRecord] = field(default_factory=list)
    deauth_events: list[dict[str, Any]] = field(default_factory=list)
    eapol_events: list[dict[str, Any]] = field(default_factory=list)
    total_frames: int = 0
    management_frames: int = 0
    data_frames: int = 0
    duration_seconds: float = 0.0
    beacon_anomalies: list[dict[str, Any]] = field(default_factory=list)
    network_services: dict[str, Any] = field(default_factory=dict)
    eapol_handshake_indicators: list[dict[str, Any]] = field(default_factory=list)


def _read_pcap_packets(path: Path) -> list[tuple[float, int, bytes]]:
    raw = path.read_bytes()
    if len(raw) < 24:
        return []
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        # Try pcapng via python-pcapng
        return _read_pcapng_packets(path)

    _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHiIII", raw[:24])
    offset = 24
    packets: list[tuple[float, int, bytes]] = []
    ns_mode = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    while offset + 16 <= len(raw):
        ts_sec, ts_sub, incl_len, _ = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        pkt = raw[offset : offset + incl_len]
        offset += incl_len
        ts = ts_sec + (ts_sub / (1e9 if ns_mode else 1e6))
        packets.append((ts, linktype, pkt))
    return packets


def _read_pcapng_packets(path: Path) -> list[tuple[float, int, bytes]]:
    try:
        from pcapng import FileScanner
        from pcapng.blocks import EnhancedPacket, InterfaceDescription
    except ImportError:
        return []

    packets: list[tuple[float, int, bytes]] = []
    linktypes: dict[int, int] = {}
    with path.open("rb") as fh:
        scanner = FileScanner(fh)
        iface_idx = 0
        for block in scanner:
            if isinstance(block, InterfaceDescription):
                linktypes[iface_idx] = block.link_type
                iface_idx += 1
            elif isinstance(block, EnhancedPacket):
                lt = linktypes.get(block.interface_id, 127)
                ts = float(getattr(block, "timestamp", 0.0) or 0.0)
                packets.append((ts, lt, block.packet_data))
    return packets


def _parse_radiotap(pkt: bytes) -> tuple[int, int, int | None]:
    """Return (dot11_offset, freq_mhz, rssi_dbm)."""
    if len(pkt) < 8:
        return 0, 0, None
    version, _, rt_len, present = struct.unpack_from("<BBHI", pkt, 0)
    if version != 0 or rt_len > len(pkt) or rt_len < 8:
        return 0, 0, None

    # Walk optional extended present bitmasks
    off = 8
    last_present = present
    while last_present & 0x80000000 and off + 4 <= rt_len:
        (last_present,) = struct.unpack_from("<I", pkt, off)
        off += 4

    freq_mhz = 0
    rssi_dbm: int | None = None

    def _align(cur: int, align: int) -> int:
        return (cur + align - 1) & ~(align - 1)

    if present & (1 << 0):  # TSFT
        off = _align(off, 8) + 8
    if present & (1 << 1):  # Flags
        off += 1
    if present & (1 << 2):  # Rate
        off += 1
    if present & (1 << 3) and off + 4 <= rt_len:  # Channel
        off = _align(off, 2)
        if off + 4 <= rt_len:
            freq_mhz, _ = struct.unpack_from("<HH", pkt, off)
            off += 4
    if present & (1 << 4):  # FHSS
        off = _align(off, 2) + 2
    if present & (1 << 5) and off < rt_len:  # Antenna signal (dBm, int8)
        (rssi_dbm,) = struct.unpack_from("<b", pkt, off)
    return rt_len, freq_mhz, rssi_dbm


def _parse_ies(data: bytes) -> dict[int, list[bytes]]:
    ies: dict[int, list[bytes]] = {}
    i = 0
    while i + 2 <= len(data):
        tag_id = data[i]
        tag_len = data[i + 1]
        if i + 2 + tag_len > len(data):
            break
        val = data[i + 2 : i + 2 + tag_len]
        ies.setdefault(tag_id, []).append(val)
        i += 2 + tag_len
    return ies


def _parse_rsn_ie(rsn: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "group_cipher": "Unknown",
        "pairwise_ciphers": [],
        "akms": [],
        "pmf": PMFStatus.DISABLED,
    }
    if len(rsn) < 8:
        return out
    off = 2  # version
    if off + 4 <= len(rsn):
        if rsn[off : off + 3] == b"\x00\x0f\xac":
            out["group_cipher"] = _CIPHER_NAMES.get(rsn[off + 3], f"Cipher-{rsn[off + 3]}")
        off += 4
    if off + 2 <= len(rsn):
        (pw_cnt,) = struct.unpack_from("<H", rsn, off)
        off += 2
        for _ in range(pw_cnt):
            if off + 4 > len(rsn):
                break
            if rsn[off : off + 3] == b"\x00\x0f\xac":
                out["pairwise_ciphers"].append(_CIPHER_NAMES.get(rsn[off + 3], f"Cipher-{rsn[off + 3]}"))
            off += 4
    if off + 2 <= len(rsn):
        (akm_cnt,) = struct.unpack_from("<H", rsn, off)
        off += 2
        for _ in range(akm_cnt):
            if off + 4 > len(rsn):
                break
            if rsn[off : off + 3] == b"\x00\x0f\xac":
                out["akms"].append(_AKM_NAMES.get(rsn[off + 3], f"AKM-{rsn[off + 3]}"))
            off += 4
    if off + 2 <= len(rsn):
        (caps,) = struct.unpack_from("<H", rsn, off)
        mfpr = bool(caps & 0x0040)
        mfpc = bool(caps & 0x0080)
        if mfpr:
            out["pmf"] = PMFStatus.REQUIRED
        elif mfpc:
            out["pmf"] = PMFStatus.CAPABLE
        else:
            out["pmf"] = PMFStatus.DISABLED
    return out


def _classify_security(cap_info: int, rsn_info: dict[str, Any] | None, has_wpa1: bool) -> tuple[str, str, str]:
    privacy = bool(cap_info & 0x0010)
    if not rsn_info and not has_wpa1:
        if not privacy:
            return "Open", "Open", "None"
        return "WEP", "Legacy-WEP", "WEP"
    if rsn_info:
        akms = rsn_info.get("akms", [])
        pw = "/".join(rsn_info.get("pairwise_ciphers", [])) or "CCMP-128"
        if "OWE" in akms:
            return "OWE (Enhanced Open)", "OWE", pw
        has_sae = any("SAE" in a for a in akms)
        has_psk = any(a in ("PSK", "FT-PSK", "PSK-SHA256") for a in akms)
        has_eap = any("802.1X" in a or "Suite-B" in a for a in akms)
        if has_eap and has_sae and "Suite-B-192" in akms:
            return "WPA3-Enterprise", "/".join(akms), pw
        if has_eap:
            return "WPA2-Enterprise", "/".join(akms), pw
        if has_sae and has_psk:
            return "WPA2/WPA3-Transition", "/".join(akms), pw
        if has_sae:
            return "WPA3-Personal (SAE)", "/".join(akms), pw
        if has_wpa1 and has_psk:
            return "WPA/WPA2-Mixed", "PSK", pw
        if has_psk:
            return "WPA2-Personal", "/".join(akms), pw
    if has_wpa1:
        return "WPA-Personal", "WPA1-PSK", "TKIP"
    return "Unknown", "Unknown", "Unknown"


def parse_pcap_capture(path: Path, oui_registry: OUIEntrezRegistry | None = None) -> PcapCaptureSummary:
    """Parse an 802.11 PCAP/PCAPNG file into APs, clients, deauth events, and EAPOL/EAP telemetry."""
    reg = oui_registry or OUIEntrezRegistry()
    summary = PcapCaptureSummary()
    packets = _read_pcap_packets(Path(path))
    if not packets:
        return summary

    timestamps = [ts for ts, _, _ in packets if ts > 0]
    if len(timestamps) >= 2:
        summary.duration_seconds = max(0.01, max(timestamps) - min(timestamps))

    ap_map: dict[tuple[str, str], AccessPointRecord] = {}
    client_map: dict[str, WirelessClientRecord] = {}
    svc_obs: dict[str, Any] = {
        "dhcp_servers": set(),
        "ipv6_ra_observed": False,
        "mdns_observed": False,
        "llmnr_observed": False,
        "netbios_ns_observed": False,
        "ssdp_upnp_observed": False,
        "mqtt_cleartext_observed": False,
    }

    def _inspect_l3_payload(eth_type: int, l3: bytes) -> None:
        if eth_type == 0x0800 and len(l3) >= 20:
            ihl = (l3[0] & 0x0F) * 4
            proto = l3[9]
            src_ip = ".".join(str(b) for b in l3[12:16])
            if proto == 17 and len(l3) >= ihl + 8:
                src_p, dst_p = struct.unpack_from("!HH", l3, ihl)
                if src_p == 67 and dst_p == 68:
                    svc_obs["dhcp_servers"].add(src_ip)
                elif 5353 in (src_p, dst_p):
                    svc_obs["mdns_observed"] = True
                elif 5355 in (src_p, dst_p):
                    svc_obs["llmnr_observed"] = True
                elif 137 in (src_p, dst_p):
                    svc_obs["netbios_ns_observed"] = True
                elif 1900 in (src_p, dst_p):
                    svc_obs["ssdp_upnp_observed"] = True
            elif proto == 6 and len(l3) >= ihl + 20:
                src_p, dst_p = struct.unpack_from("!HH", l3, ihl)
                if 1883 in (src_p, dst_p):
                    svc_obs["mqtt_cleartext_observed"] = True
        elif eth_type == 0x86DD and len(l3) >= 40:
            next_hdr = l3[6]
            if next_hdr == 58 and len(l3) >= 44 and l3[40] == 134:  # ICMPv6 Type 134 Router Advertisement
                svc_obs["ipv6_ra_observed"] = True
            elif next_hdr == 17 and len(l3) >= 48:
                src_p, dst_p = struct.unpack_from("!HH", l3, 40)
                if 5353 in (src_p, dst_p):
                    svc_obs["mdns_observed"] = True
                elif 5355 in (src_p, dst_p):
                    svc_obs["llmnr_observed"] = True

    for ts, linktype, pkt in packets:
        summary.total_frames += 1
        if linktype == 1 and len(pkt) >= 14:  # DLT_EN10MB Ethernet
            (eth_type,) = struct.unpack_from("!H", pkt, 12)
            _inspect_l3_payload(eth_type, pkt[14:])
            continue
        if linktype == 127:
            off, freq_mhz, rssi = _parse_radiotap(pkt)
        elif linktype == 105:
            off, freq_mhz, rssi = 0, 0, None
        else:
            continue

        frame = pkt[off:]
        if len(frame) < 24:
            continue

        (fc,) = struct.unpack_from("<H", frame, 0)
        ftype = (fc >> 2) & 0x03
        subtype = (fc >> 4) & 0x0F
        to_ds = bool(fc & 0x0100)
        from_ds = bool(fc & 0x0200)

        addr1 = normalize_mac(frame[4:10].hex())
        addr2 = normalize_mac(frame[10:16].hex())
        addr3 = normalize_mac(frame[16:22].hex())

        if ftype == 0:  # Management
            summary.management_frames += 1
            if subtype in (8, 5):  # Beacon or Probe Response
                if len(frame) < 36:
                    continue
                (cap_info,) = struct.unpack_from("<H", frame, 34)
                ies = _parse_ies(frame[36:])
                raw_ssid = ies.get(0, [b""])[0]
                is_hidden = len(raw_ssid) == 0 or all(b == 0 for b in raw_ssid)
                ssid = "<hidden>" if is_hidden else raw_ssid.decode("utf-8", errors="replace")
                bssid = addr3 if addr3 != "FF:FF:FF:FF:FF:FF" else addr2

                ds_ch = ies[3][0][0] if 3 in ies and len(ies[3][0]) >= 1 else 0
                band, ch_from_freq = freq_to_band_and_channel(freq_mhz)
                channel = ds_ch or ch_from_freq
                if band == Band.UNKNOWN and channel:
                    freq_mhz = channel_to_freq(channel)
                    band, _ = freq_to_band_and_channel(freq_mhz)

                country = ""
                if 7 in ies and len(ies[7][0]) >= 2:
                    country = ies[7][0][:2].decode("ascii", errors="ignore").strip()

                rsn_info = _parse_rsn_ie(ies[48][0]) if 48 in ies else None
                has_wpa1 = False
                wps_enabled: bool | None = None
                wps_locked: bool | None = None
                for v in ies.get(221, []):
                    if v.startswith(b"\x00\x50\xf2\x01"):
                        has_wpa1 = True
                    elif v.startswith(b"\x00\x50\xf2\x04"):
                        wps_enabled = True
                        if b"\x10\x57\x00\x01\x01" in v:
                            wps_locked = True

                # 802.11r (Mobility Domain IE 54), 802.11k (RM Enabled Cap 70), 802.11v (Ext Cap 127), Wi-Fi Direct (DIRECT- / P2P IE)
                akm_list = rsn_info["akms"] if rsn_info else []
                ft_enabled = (54 in ies) or any("FT-" in a for a in akm_list)
                rm_enabled = 70 in ies
                bss_tm_enabled = False
                if 127 in ies and len(ies[127][0]) >= 3:
                    bss_tm_enabled = bool(ies[127][0][2] & 0x08)
                is_wifi_direct = ssid.startswith("DIRECT-") or any(v.startswith(b"\x50\x6f\x9a\x09") for v in ies.get(221, []))

                sae_h2e: bool | None = None
                if 244 in ies and len(ies[244][0]) >= 1:
                    sae_h2e = bool(ies[244][0][0] & 0x20)

                width = 20
                std = "802.11g" if band == Band.BAND_2_4GHZ else "802.11a"
                if 45 in ies:
                    std = "802.11n"
                    if len(ies[45][0]) >= 2 and (ies[45][0][0] & 0x02):
                        width = 40
                if 191 in ies:
                    std = "802.11ac"
                    width = 80
                mlo_enabled = False
                for ext in ies.get(255, []):
                    if ext and ext[0] == 35:
                        std = "802.11ax"
                    elif ext and ext[0] == 108:
                        std = "802.11be"
                    elif ext and ext[0] == 107:
                        mlo_enabled = True
                        std = "802.11be"

                # Detect Beacon vs Radiotap channel mismatch (manipulation indicator)
                if ds_ch and ch_from_freq and ds_ch != ch_from_freq:
                    summary.beacon_anomalies.append(
                        {
                            "bssid": bssid,
                            "ssid": ssid,
                            "type": "ds_channel_mismatch",
                            "ds_channel": ds_ch,
                            "radiotap_channel": ch_from_freq,
                        }
                    )

                sec_mode, auth_suite, cipher_suite = _classify_security(cap_info, rsn_info, has_wpa1)
                oui = reg.lookup_mac(bssid)
                key = (bssid, ssid)
                if key not in ap_map:
                    ap_map[key] = AccessPointRecord(
                        ssid=ssid,
                        is_hidden=is_hidden,
                        bssid=bssid,
                        oui_vendor=oui["vendor"],
                        is_consumer_grade=oui["consumer_grade"],
                        frequency_mhz=freq_mhz,
                        band=band,
                        channel=channel,
                        channel_width_mhz=width,
                        wifi_standard=std,
                        rssi_dbm=rssi,
                        security_mode=sec_mode,
                        auth_suite=auth_suite,
                        cipher_suite=cipher_suite,
                        akm_suites=akm_list,
                        pmf_status=rsn_info["pmf"] if rsn_info else PMFStatus.DISABLED,
                        wps_enabled=wps_enabled,
                        wps_locked=wps_locked,
                        sae_h2e_supported=sae_h2e,
                        ft_80211r_enabled=ft_enabled,
                        neighbor_report_80211k=rm_enabled,
                        bss_transition_80211v=bss_tm_enabled,
                        mlo_80211be_enabled=mlo_enabled,
                        is_wifi_direct=is_wifi_direct,
                        country_code=country,
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
            elif subtype == 4:  # Probe Request -> Client PNL & MAC randomization
                ies = _parse_ies(frame[24:])
                raw_ssid = ies.get(0, [b""])[0]
                probed = raw_ssid.decode("utf-8", errors="replace") if raw_ssid else ""
                src = addr2
                oui = reg.lookup_mac(src)
                cl = client_map.get(src)
                if cl is None:
                    cl = WirelessClientRecord(
                        client_mac=src,
                        mac_randomized=is_locally_administered_mac(src),
                        oui_vendor=oui["vendor"],
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
                    client_map[src] = cl
                if probed and probed not in cl.probed_ssids:
                    cl.probed_ssids.append(probed)
            elif subtype in (10, 12):  # Disassoc or Deauth
                (reason,) = struct.unpack_from("<H", frame, 24) if len(frame) >= 26 else (0,)
                summary.deauth_events.append(
                    {
                        "timestamp": ts,
                        "subtype": "deauth" if subtype == 12 else "disassoc",
                        "src": addr2,
                        "dst": addr1,
                        "bssid": addr3,
                        "reason_code": reason,
                    }
                )
        elif ftype == 2:  # Data frame (check LLC SNAP + EAPOL 0x888E or IPv4/IPv6 passive services)
            summary.data_frames += 1
            hdr_len = 26 if (subtype & 0x08) else 24
            if to_ds and from_ds:
                hdr_len += 6
            if len(frame) >= hdr_len + 8 and frame[hdr_len : hdr_len + 6] == b"\xaa\xaa\x03\x00\x00\x00":
                (eth_type,) = struct.unpack_from("!H", frame, hdr_len + 6)
                if eth_type == 0x888E:
                    eapol = frame[hdr_len + 8 :]
                    if len(eapol) >= 4:
                        eapol_type = eapol[1]
                        bssid = addr2 if from_ds and not to_ds else (addr1 if to_ds and not from_ds else addr3)
                        ev: dict[str, Any] = {
                            "timestamp": ts,
                            "bssid": bssid,
                            "src": addr2,
                            "dst": addr1,
                            "eapol_type": eapol_type,
                        }
                        if eapol_type == 0 and len(eapol) >= 9:  # EAP-Packet
                            eap_code = eapol[4]
                            eap_type = eapol[8]
                            ev["eap_code"] = eap_code
                            ev["eap_method"] = _EAP_TYPES.get(eap_type, f"EAP-{eap_type}")
                        elif eapol_type == 3:
                            ev["eapol_key"] = True
                            summary.eapol_handshake_indicators.append({"bssid": bssid, "src": addr2, "dst": addr1})
                        summary.eapol_events.append(ev)
                elif eth_type in (0x0800, 0x86DD):
                    _inspect_l3_payload(eth_type, frame[hdr_len + 8 :])

    summary.access_points = list(ap_map.values())
    summary.clients = list(client_map.values())
    if svc_obs["dhcp_servers"] or any(v is True for k, v in svc_obs.items() if k != "dhcp_servers"):
        summary.network_services = {
            "dhcp_servers": sorted(svc_obs["dhcp_servers"]),
            "ipv6_ra_observed": svc_obs["ipv6_ra_observed"],
            "mdns_observed": svc_obs["mdns_observed"],
            "llmnr_observed": svc_obs["llmnr_observed"],
            "netbios_ns_observed": svc_obs["netbios_ns_observed"],
            "ssdp_upnp_observed": svc_obs["ssdp_upnp_observed"],
            "mqtt_cleartext_observed": svc_obs["mqtt_cleartext_observed"],
        }
    return summary


# --- Pure-Python PCAP Builder (for controlled offline laboratory fixtures & testing) ---


def build_beacon_frame(
    *,
    ssid: str,
    bssid: str,
    channel: int,
    rssi_dbm: int = -48,
    security: str = "WPA2-Personal",
    pmf: str = "Capable",
    wps: bool = False,
    sae_h2e: bool = False,
    country: str = "IN",
    standard: str = "802.11ax",
    ft_80211r: bool = False,
    rm_80211k: bool = False,
    bss_80211v: bool = False,
    mlo_be: bool = False,
) -> bytes:
    """Construct a valid Radiotap + 802.11 Beacon frame bytes for reproducible offline lab PCAPs."""
    bssid_bytes = bytes.fromhex(bssid.replace(":", ""))
    bc = b"\xff\xff\xff\xff\xff\xff"
    fc = struct.pack("<HH", 0x0080, 0) + bc + bssid_bytes + bssid_bytes + struct.pack("<H", 0)

    cap = 0x0401 if security == "Open" else 0x0411
    fixed = struct.pack("<QHH", 0, 100, cap)

    ies = bytearray()
    ssid_b = ssid.encode("utf-8") if ssid != "<hidden>" else b""
    ies += bytes([0, len(ssid_b)]) + ssid_b
    ies += bytes([3, 1, channel & 0xFF])
    if country:
        c2 = country[:2].ljust(2).encode("ascii")
        ies += bytes([7, 6]) + c2 + b" \x01\x0d\x14"
    if standard in ("802.11n", "802.11ac", "802.11ax", "802.11be"):
        ies += bytes([45, 2, 0x02, 0x00])
    if standard in ("802.11ac", "802.11ax", "802.11be") and channel >= 36:
        ies += bytes([191, 4, 0, 0, 0, 0])
    if standard == "802.11ax":
        ies += bytes([255, 2, 35, 0])
    elif standard == "802.11be":
        ies += bytes([255, 2, 108, 0])
    if mlo_be:
        ies += bytes([255, 2, 107, 0])
    if ft_80211r:
        ies += bytes([54, 3, 0x11, 0x22, 0x01])
    if rm_80211k:
        ies += bytes([70, 5, 0x73, 0x00, 0x00, 0x00, 0x00])
    if bss_80211v:
        ies += bytes([127, 4, 0x00, 0x00, 0x08, 0x00])

    if security in ("WPA-Personal", "WPA/WPA2-Mixed"):
        ies += bytes([221, 8]) + b"\x00\x50\xf2\x01\x01\x00\x00\x00"

    if security not in ("Open", "WEP", "WPA-Personal"):
        akm_id = 2
        cipher_id = 4
        if security == "WPA2/WPA3-Transition":
            akms = [2, 8]
        elif security == "WPA3-Personal (SAE)":
            akms = [8]
        elif security == "WPA2-Enterprise":
            akms = [1]
        elif security == "WPA3-Enterprise":
            akms = [5, 12]
        elif security == "OWE":
            akms = [18]
        elif security == "WPA2-TKIP":
            akms = [2]
            cipher_id = 2
        else:
            akms = [akm_id]

        caps_bits = 0x0040 | 0x0080 if pmf == "Required" else (0x0080 if pmf == "Capable" else 0x0000)
        rsn = bytearray(struct.pack("<H", 1))
        rsn += b"\x00\x0f\xac" + bytes([cipher_id])
        rsn += struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([cipher_id])
        rsn += struct.pack("<H", len(akms))
        for a in akms:
            rsn += b"\x00\x0f\xac" + bytes([a])
        rsn += struct.pack("<H", caps_bits)
        ies += bytes([48, len(rsn)]) + bytes(rsn)

    if sae_h2e:
        ies += bytes([244, 1, 0x20])
    if wps:
        ies += bytes([221, 9]) + b"\x00\x50\xf2\x04\x10\x4a\x00\x01\x10"

    freq = channel_to_freq(channel, Band.BAND_6GHZ if "6G" in standard else None)
    # Radiotap present: Channel (bit 3) + Antenna Signal (bit 5) = 0x28
    rt = struct.pack("<BBHIHHb", 0, 0, 13, 0x00000028, freq, 0x00A0, rssi_dbm)
    return rt + fc + fixed + bytes(ies)


def build_deauth_frame(*, bssid: str, src: str, dst: str, reason: int = 7, channel: int = 6) -> bytes:
    freq = channel_to_freq(channel)
    rt = struct.pack("<BBHIHHb", 0, 0, 13, 0x00000028, freq, 0x00A0, -52)
    fc = (
        struct.pack("<HH", 0x00C0, 0)
        + bytes.fromhex(dst.replace(":", ""))
        + bytes.fromhex(src.replace(":", ""))
        + bytes.fromhex(bssid.replace(":", ""))
        + struct.pack("<HH", 0, reason)
    )
    return rt + fc


def build_probe_request_frame(*, client_mac: str, ssid: str, channel: int = 6) -> bytes:
    freq = channel_to_freq(channel)
    rt = struct.pack("<BBHIHHb", 0, 0, 13, 0x00000028, freq, 0x00A0, -60)
    bc = b"\xff\xff\xff\xff\xff\xff"
    fc = struct.pack("<HH", 0x0040, 0) + bc + bytes.fromhex(client_mac.replace(":", "")) + bc + struct.pack("<H", 0)
    ssid_b = ssid.encode("utf-8")
    ie = bytes([0, len(ssid_b)]) + ssid_b
    return rt + fc + ie


def build_eapol_eap_frame(*, bssid: str, client_mac: str, eap_type: int, channel: int = 36) -> bytes:
    freq = channel_to_freq(channel)
    rt = struct.pack("<BBHIHHb", 0, 0, 13, 0x00000028, freq, 0x00A0, -45)
    # Data frame from AP (FromDS=1 => 0x0208)
    fc = (
        struct.pack("<HH", 0x0208, 0)
        + bytes.fromhex(client_mac.replace(":", ""))
        + bytes.fromhex(bssid.replace(":", ""))
        + bytes.fromhex(bssid.replace(":", ""))
        + struct.pack("<H", 0)
    )
    llc = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
    eap_body = struct.pack("!BBHB", 1, 1, 5, eap_type)  # EAP Request, id=1, len=5, eap_type
    eapol = struct.pack("!BBH", 1, 0, len(eap_body)) + eap_body
    return rt + fc + llc + eapol


def build_l2_service_packet(
    *,
    src_ip: str = "192.168.50.250",
    src_port: int = 67,
    dst_port: int = 68,
    ipv6_ra: bool = False,
) -> bytes:
    """Construct an Ethernet DLT_EN10MB UDP or ICMPv6 RA frame for passive M19 PCAP testing."""
    eth = b"\xff" * 6 + b"\x02\x11\x22\x33\x44\x55"
    if ipv6_ra:
        # IPv6 + ICMPv6 Type 134 Router Advertisement
        icmpv6 = struct.pack("!BBH", 134, 0, 0) + b"\x40\x00\x07\x08" + b"\x00" * 8
        ip6 = struct.pack("!IHBB", 0x60000000, len(icmpv6), 58, 255) + (b"\xfe\x80" + b"\x00" * 14) + (b"\xff\x02" + b"\x00" * 13 + b"\x01")
        return eth + b"\x86\xdd" + ip6 + icmpv6
    octets = bytes(int(x) for x in src_ip.split("."))
    udp = struct.pack("!HHHH", src_port, dst_port, 12, 0) + b"TEST"
    ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, octets, b"\xff\xff\xff\xff")
    return eth + b"\x08\x00" + ip4 + udp


def write_pcap(path: Path, frames: list[tuple[float, bytes]], linktype: int = 127) -> None:
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for ts, frame in frames:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        buf += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    Path(path).write_bytes(bytes(buf))
